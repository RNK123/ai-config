"""Live multi-provider endpoint benchmark for free-router & OpenCode ($0 free models).

Evaluates every active free model in ~/.config/opencode/opencode.json directly
against its live endpoint using 4 deterministic, unit-tested tasks:
  1. bugfix       (6 unit tests) — fix 6 subtle bugs in a Python function
  2. codegen      (8 unit tests) — implement TTLCache (LRU + TTL + edge cases)
  3. json_analyze (6 assertions) — root-cause analysis of a multi-service log in strict JSON
  4. tools        (4 assertions) — native OpenAI function-calling with typed parameters

Runs providers concurrently while strictly respecting each provider's RPM/TPM cap.
Saves full results to ~/.gemini/config/free-router/bench-results.json.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fcntl
import json
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import common

OPENCODE_JSON = Path.home() / ".config" / "opencode" / "opencode.json"
DEFAULT_OUTPUT = Path.home() / ".gemini" / "config" / "free-router" / "bench-results.json"

ALL_FREE_PROVIDERS = common.ALL_FREE_PROVIDERS
FREE_TAG_PROVIDERS = common.FREE_TAG_PROVIDERS

PROVIDER_PACING_S: dict[str, float] = {
    "apinex": 13.5,    # 5 RPM shared
    "routeway": 13.5,  # 5 RPM shared
    "groq": 6.5,       # 7.5K TPM / 9 RPM
    "openrouter": 4.2, # 15-20 RPM shared
    "infron": 4.2,     # 15 RPM
    "tokenlab": 2.5,
    "cheapllm": 3.0,
    "nvidia": 2.5,
    "gemini": 5.5,
    "requesty": 4.5,
    "mistral": 6.5,
    "vercel": 6.0,
    "ollama-cloud": 6.5,
}

UPSTREAM_BANNER_RE = common.UPSTREAM_BANNER_RE

# ---------------------------------------------------------------------------
# Task prompts & deterministic evaluators
# ---------------------------------------------------------------------------

BUGFIX_PROMPT = """Fix ALL bugs in this Python function so it behaves cleanly according to its docstring.
Output ONLY the corrected Python function `select_top_k` (no markdown fences, no explanation, no extra text).

```python
def select_top_k(records, k, seen={}, weights=None, now=0.0):
    \"\"\"Select top-k highest-weighted-score unique records not currently in `seen`.

    - Must NOT mutate `records` in place.
    - `seen` maps item id -> expiry timestamp; if `seen` is None, start with a fresh dict.
      First prune entries in `seen` where `expiry <= now` (without RuntimeError).
    - Weighted score = record["score"] * (weights.get(record["tag"], 1.0) if weights else 1.0).
    - Sort descending by weighted score (tie-break by record["id"] ascending).
    - If `k <= 0`, return `([], 0.0)` without mutating `seen` for selected items.
    - Return `(selected_records, avg_weighted_score)` where `avg_weighted_score` is 0.0 when empty.
    - Record each selected item id in `seen` with expiry `now + 60.0`.
    \"\"\"
    for key in seen:
        if seen[key] <= now:
            del seen[key]
    items = records
    items.sort(key=lambda r: r["score"] * (weights.get(r["tag"], 1.0) if weights else 1.0))
    out = []
    scores = []
    for r in items:
        if r["id"] not in seen:
            seen[r["id"]] = now + 60.0
            out.append(r)
            scores.append(r["score"] * (weights.get(r["tag"], 1.0) if weights else 1.0))
        if len(out) < k:
            continue
        break
    return out[:k], sum(scores) / len(scores)
```"""

BUGFIX_HARNESS = r"""
import json, sys, copy

code = sys.stdin.read()
ns = {}
try:
    exec(code, ns)
except Exception as e:
    print(json.dumps({"passed": 0, "total": 6, "err": f"exec:{type(e).__name__}:{e}"}))
    sys.exit(0)

fn = ns.get("select_top_k")
if not callable(fn):
    print(json.dumps({"passed": 0, "total": 6, "err": "missing select_top_k"}))
    sys.exit(0)

passed = 0
details = []

# Test 1: mutable default isolation across calls
try:
    recs = [{"id": "a", "score": 10.0, "tag": "x"}, {"id": "b", "score": 5.0, "tag": "x"}]
    r1, _ = fn(recs, 1)
    r2, _ = fn(recs, 1)
    assert len(r1) == 1 and len(r2) == 1 and r1[0]["id"] == "a" and r2[0]["id"] == "a"
    passed += 1
except Exception as e:
    details.append(f"t1_default:{e}")

# Test 2: does not mutate input records list
try:
    orig = [{"id": "b", "score": 1.0, "tag": "x"}, {"id": "a", "score": 9.0, "tag": "x"}]
    snap = copy.deepcopy(orig)
    fn(orig, 2, seen={})
    assert orig == snap
    passed += 1
except Exception as e:
    details.append(f"t2_nomut:{e}")

# Test 3: descending weighted sort + tie-break by id asc
try:
    recs = [
        {"id": "low", "score": 2.0, "tag": "a"},
        {"id": "tie2", "score": 5.0, "tag": "b"},
        {"id": "tie1", "score": 10.0, "tag": "a"},
        {"id": "top", "score": 8.0, "tag": "b"},
    ]
    sel, avg = fn(recs, 3, seen={}, weights={"a": 1.0, "b": 2.0})
    ids = [r["id"] for r in sel]
    assert ids == ["top", "tie1", "tie2"], f"got {ids}"
    assert abs(avg - (16.0 + 10.0 + 10.0) / 3.0) < 1e-6, f"avg={avg}"
    passed += 1
except Exception as e:
    details.append(f"t3_sort:{e}")

# Test 4: k <= 0 returns empty and does not add items to seen
try:
    s = {"keep": 100.0}
    recs = [{"id": "x", "score": 10.0, "tag": "a"}]
    sel, avg = fn(recs, 0, seen=s, now=10.0)
    assert sel == [] and avg == 0.0 and "x" not in s, f"sel={sel} avg={avg} s={s}"
    passed += 1
except Exception as e:
    details.append(f"t4_k0:{e}")

# Test 5: pruning expired entries in seen without RuntimeError
try:
    s = {"e1": 5.0, "e2": 10.0, "live": 50.0}
    recs = [{"id": "e1", "score": 7.0, "tag": "a"}, {"id": "live", "score": 99.0, "tag": "a"}]
    sel, avg = fn(recs, 2, seen=s, now=10.0)
    assert [r["id"] for r in sel] == ["e1"], f"got {sel}"
    assert "e2" not in s and s.get("e1") == 70.0
    passed += 1
except Exception as e:
    details.append(f"t5_prune:{e}")

# Test 6: empty result avoids ZeroDivisionError
try:
    sel, avg = fn([], 3, seen={})
    assert sel == [] and avg == 0.0
    passed += 1
except Exception as e:
    details.append(f"t6_empty:{e}")

print(json.dumps({"passed": passed, "total": 6, "err": ";".join(details)}))
"""

CODEGEN_PROMPT = """Write ONLY a standalone Python class `TTLCache` (with necessary stdlib imports at the top, no markdown fences, no explanation).

Specification:
- `__init__(self, capacity: int, ttl: float, clock=time.monotonic)`:
  - `capacity`: max number of live entries. If `capacity <= 0`, cache stores nothing.
  - `ttl`: time-to-live in seconds (entry is expired when `clock() - inserted_ts >= ttl`).
  - `clock`: callable returning current float timestamp.
- `get(self, key, default=None)`:
  - Returns value if present and not expired; otherwise removes expired entry if present and returns `default`.
  - Accessing a live key refreshes its LRU recency (makes it most-recently-used), WITHOUT extending its TTL timestamp.
- `put(self, key, value)`:
  - If `capacity <= 0`, do nothing.
  - Updating an existing key updates its value, resets its TTL timestamp to `clock()`, and makes it most-recently-used.
  - Before evicting any live LRU entry when full, purge expired entries first; if still at capacity, evict the least-recently-used live entry.
- `size(self) -> int`:
  - Returns count of currently non-expired entries (purging expired entries)."""

CODEGEN_HARNESS = r"""
import json, sys

code = sys.stdin.read()
ns = {}
try:
    exec(code, ns)
except Exception as e:
    print(json.dumps({"passed": 0, "total": 8, "err": f"exec:{type(e).__name__}:{e}"}))
    sys.exit(0)

cls = ns.get("TTLCache")
if cls is None:
    print(json.dumps({"passed": 0, "total": 8, "err": "missing TTLCache"}))
    sys.exit(0)

passed = 0
details = []

class FakeClock:
    def __init__(self, t=0.0):
        self.t = t
    def __call__(self):
        return self.t

# 1. basic put/get/default
try:
    clk = FakeClock(0.0)
    c = cls(2, 10.0, clock=clk)
    c.put("a", 1)
    assert c.get("a") == 1 and c.get("missing", -1) == -1 and c.size() == 1
    passed += 1
except Exception as e:
    details.append(f"t1:{e}")

# 2. lazy TTL expiration at exact boundary >= ttl
try:
    clk = FakeClock(0.0)
    c = cls(2, 10.0, clock=clk)
    c.put("a", 1)
    clk.t = 9.9
    assert c.get("a") == 1
    clk.t = 10.0
    assert c.get("a", None) is None and c.size() == 0
    passed += 1
except Exception as e:
    details.append(f"t2_ttl:{e}")

# 3. LRU eviction order
try:
    clk = FakeClock(0.0)
    c = cls(2, 100.0, clock=clk)
    c.put("a", 1)
    c.put("b", 2)
    c.put("c", 3)
    assert c.get("a") is None and c.get("b") == 2 and c.get("c") == 3
    passed += 1
except Exception as e:
    details.append(f"t3_lru:{e}")

# 4. get refreshes LRU recency without extending TTL
try:
    clk = FakeClock(0.0)
    c = cls(2, 10.0, clock=clk)
    c.put("a", 1)
    clk.t = 2.0
    c.put("b", 2)
    clk.t = 5.0
    assert c.get("a") == 1  # refreshes recency of a, TTL still expires at 10.0
    c.put("c", 3)  # should evict b, not a
    assert c.get("b") is None and c.get("a") == 1
    clk.t = 10.0
    assert c.get("a") is None  # TTL was NOT extended by get
    passed += 1
except Exception as e:
    details.append(f"t4_get_lru_ttl:{e}")

# 5. expired entries purged before evicting live LRU entry
try:
    clk = FakeClock(0.0)
    c = cls(2, 5.0, clock=clk)
    c.put("a", 1)
    clk.t = 3.0
    c.put("b", 2)
    clk.t = 6.0  # a is expired, b is live
    c.put("c", 3)
    assert c.get("b") == 2 and c.get("c") == 3 and c.size() == 2
    passed += 1
except Exception as e:
    details.append(f"t5_purge_first:{e}")

# 6. put on existing key updates value, TTL, and recency
try:
    clk = FakeClock(0.0)
    c = cls(2, 10.0, clock=clk)
    c.put("a", 1)
    clk.t = 4.0
    c.put("b", 2)
    clk.t = 8.0
    c.put("a", 10)  # refreshes TTL to 18.0 and recency
    c.put("c", 3)   # evicts b
    clk.t = 15.0
    assert c.get("a") == 10 and c.get("b") is None and c.get("c") == 3
    passed += 1
except Exception as e:
    details.append(f"t6_update:{e}")

# 7. capacity <= 0 stores nothing
try:
    clk = FakeClock(0.0)
    c = cls(0, 10.0, clock=clk)
    c.put("a", 1)
    assert c.get("a") is None and c.size() == 0
    passed += 1
except Exception as e:
    details.append(f"t7_cap0:{e}")

# 8. size() excludes expired items
try:
    clk = FakeClock(0.0)
    c = cls(3, 5.0, clock=clk)
    c.put("a", 1)
    clk.t = 3.0
    c.put("b", 2)
    clk.t = 6.0
    assert c.size() == 1
    passed += 1
except Exception as e:
    details.append(f"t8_size:{e}")

print(json.dumps({"passed": passed, "total": 8, "err": ";".join(details)}))
"""

JSON_LOG_PROMPT = """Analyze this production incident log and output ONLY valid raw JSON (no markdown fences, no commentary) with EXACTLY these keys:
- "root_service": string (service where the outage originated)
- "first_error_ts": string (exact ISO timestamp of the root-cause error)
- "affected_services": sorted list of strings (services that emitted 5xx or fatal outage errors during the incident, excluding unrelated benign 404s)
- "total_5xx": integer (exact count of log lines containing HTTP 500, 502, 503, or 504)
- "has_retry_storm": boolean (true if retry amplification occurred)
- "red_herring_service": string (service that logged an unrelated benign 404 before the incident)

LOG:
2026-12-21T08:11:00Z INFO  api-gateway    GET /health 200 4ms
2026-12-21T08:12:10Z WARN  billing-svc    GET /invoices/9999 404 user_not_found (benign client miss)
2026-12-21T08:13:45Z INFO  auth-svc       token_refresh ok 12ms
2026-12-21T08:14:02Z ERROR db-primary     FATAL: connection pool exhausted (200/200 active, wait_queue=142)
2026-12-21T08:14:03Z ERROR auth-svc       DB connect timeout -> HTTP 503 Service Unavailable (req=r101)
2026-12-21T08:14:03Z WARN  api-gateway    upstream auth-svc failed (HTTP 502), scheduling retry 1/5 (req=r101)
2026-12-21T08:14:04Z ERROR auth-svc       DB connect timeout -> HTTP 503 Service Unavailable (req=r101 retry=1)
2026-12-21T08:14:04Z WARN  api-gateway    upstream auth-svc failed (HTTP 502), scheduling retry 2/5 (req=r101)
2026-12-21T08:14:05Z ERROR auth-svc       DB connect timeout -> HTTP 503 Service Unavailable (req=r102)
2026-12-21T08:14:05Z ERROR api-gateway    retry storm detected: 480 req/s to auth-svc, returning HTTP 504
2026-12-21T08:14:06Z ERROR db-primary     pool still saturated (200/200 active)
2026-12-21T08:14:08Z INFO  billing-svc    GET /plans 200 9ms
2026-12-21T08:14:15Z INFO  db-primary     pool recovered (45/200 active)
2026-12-21T08:14:16Z INFO  auth-svc       HTTP 200 ok
2026-12-21T08:14:17Z INFO  api-gateway    HTTP 200 ok"""

TOOLS_DEF = [
    {
        "type": "function",
        "function": {
            "name": "deploy_service",
            "description": "Deploy a service version with replica count, tags, and dry-run flag.",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string"},
                    "replicas": {"type": "integer"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "dry_run": {"type": "boolean"},
                },
                "required": ["service", "replicas", "tags", "dry_run"],
            },
        },
    }
]

TOOLS_PROMPT = (
    'Call the `deploy_service` tool to deploy service "payments-api" with 3 replicas, '
    'tags ["canary", "eu-west"], and dry_run enabled.'
)

# ---------------------------------------------------------------------------
# Real-world task 1: adversarial diff review (JSON-only, 4 points)
# ---------------------------------------------------------------------------

REAL_DIFF_REVIEW_PROMPT = """You are an independent adversarial code reviewer.
Review the following git diff and find REAL defects (security holes, correctness bugs,
resource leaks, race conditions). Ignore style nits.

Output ONLY compact raw JSON (no markdown fences, no prose) with this exact shape:
{"bugs": [{"id": "short-slug", "severity": "high|medium|low", "fix": "one-line concrete fix"}], "verdict": "CHANGES_REQUESTED" | "PASS"}

Rules:
- "bugs" must be a list (empty list only if you truly find none).
- "verdict" must be "CHANGES_REQUESTED" when at least one bug is found, else "PASS".
- Report every distinct bug you find.

DIFF:
```diff
diff --git a/tools/rule_guard.py b/tools/rule_guard.py
index 3a1f0c2..7d9e4b1 100644
--- a/tools/rule_guard.py
+++ b/tools/rule_guard.py
@@ -18,24 +18,44 @@ import fcntl
 import os
 import re
 import subprocess

-ALLOWED_PREFIXES = ("cat ", "ls ", "pwd")
+ALLOWED_PREFIXES = ("cat ", "ls ", "pwd")
+
+BLOCKED_PATTERNS = (r";", r"&&", r"\\|", r"`")
+
+
+def is_allowed_command(cmd: str) -> bool:
+    '''Return True when cmd is an allowed read-only shell command.'''
+    if not cmd or not cmd.strip():
+        return False
+    if any(re.search(pat, cmd) for pat in BLOCKED_PATTERNS):
+        return False
+    for prefix in ALLOWED_PREFIXES:
+        if cmd.startswith(prefix):
+            return True
+    return False

+
+def acquire_lock(lock_path: str):
+    '''Acquire an exclusive lock on lock_path.'''
+    fh = open(lock_path, "a+")
+    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
+    return fh

+
+def run_guarded(cmd: str, lock_path: str = "/tmp/rule_guard.lock") -> str:
+    if not is_allowed_command(cmd):
+        raise PermissionError("command not allowed: %s" % cmd)
+    fh = acquire_lock(lock_path)
+    proc = subprocess.run(
+        cmd,
+        shell=True,
+        stdout=subprocess.PIPE,
+        stderr=subprocess.PIPE,
+        check=True,
+    )
+    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
+    fh.close()
+    return proc.stdout.decode("utf-8", errors="replace")
```

"""


# ---------------------------------------------------------------------------
# Real-world task 2: policy fix (Python harness, 6 points)
# ---------------------------------------------------------------------------

REAL_POLICY_FIX_PROMPT = """Fix the buggy Python module below so it satisfies the specification exactly.
Output ONLY the complete corrected Python code (no markdown fences, no explanation, no prose).

SPECIFICATION:
1. `filter_free_defaults(candidates, cooldowns, now)`:
   - `candidates` is a list of dicts, each with at least "name" and "tier" keys.
   - Keep ONLY candidates whose tier is exactly "FREE" or "GO_ECO".
     "PAID" and "GO_HEAVY" (and any other tier) must be excluded.
   - Keep ONLY candidates that are not currently in cooldown, i.e.
     `cooldowns.get(name, 0.0) <= now`. A cooldown exactly equal to `now` IS allowed
     (the cooldown has just expired).
   - Preserve the original order of `candidates`.
   - Return a list of the kept candidate NAMES (strings).

2. `update_cooldown_on_result(state, name, ok, now, duration_s=30.0)`:
   - `state` is a dict with keys "cooldowns" (dict name -> expiry timestamp) and
     "fail_streak" (dict name -> int).
   - When `ok` is True:
     - remove `name` from `state["cooldowns"]` (pop it if present),
     - set `state["fail_streak"][name] = 0`.
   - When `ok` is False:
     - increment `state["fail_streak"][name]` by 1 (treat a missing entry as 0),
     - set `state["cooldowns"][name] = now + duration_s`.
   - In both cases the function must return the updated `state` dict.

BUGGY STARTER CODE:
```python
def filter_free_defaults(candidates, cooldowns, now):
    out = []
    for c in candidates:
        if c["tier"] != "PAID":
            out.append(c["name"])
    return out


def update_cooldown_on_result(state, name, ok, now, duration_s=30.0):
    if ok:
        state["fail_streak"][name] = state["fail_streak"].get(name, 0)
    else:
        state["cooldowns"][name] = now + duration_s
    return state
```
"""

REAL_POLICY_FIX_HARNESS = r"""
import json, sys

code = sys.stdin.read()
ns = {}
try:
    exec(code, ns)
except Exception as e:
    print(json.dumps({"passed": 0, "total": 6, "err": f"exec:{type(e).__name__}:{e}"}))
    sys.exit(0)

filter_fn = ns.get("filter_free_defaults")
update_fn = ns.get("update_cooldown_on_result")
missing = []
if not callable(filter_fn):
    missing.append("filter_free_defaults")
if not callable(update_fn):
    missing.append("update_cooldown_on_result")
if missing:
    print(json.dumps({"passed": 0, "total": 6, "err": "missing:" + ",".join(missing)}))
    sys.exit(0)

passed = 0
details = []

def new_state():
    return {"cooldowns": {}, "fail_streak": {}}

# 1. PAID and GO_HEAVY are filtered out, FREE/GO_ECO kept, order preserved
try:
    cands = [
        {"name": "a", "tier": "FREE"},
        {"name": "b", "tier": "PAID"},
        {"name": "c", "tier": "GO_ECO"},
        {"name": "d", "tier": "GO_HEAVY"},
    ]
    got = filter_fn(cands, {}, 100.0)
    assert got == ["a", "c"], f"got {got!r}"
    passed += 1
except Exception as e:
    details.append(f"t1_tiers:{e}")

# 2. active cooldown excluded, expired cooldown allowed
try:
    cands = [
        {"name": "a", "tier": "FREE"},
        {"name": "b", "tier": "FREE"},
    ]
    cd = {"a": 200.0, "b": 50.0}
    got = filter_fn(cands, cd, 100.0)
    assert got == ["b"], f"got {got!r}"
    passed += 1
except Exception as e:
    details.append(f"t2_cooldown:{e}")

# 3. boundary: cooldown == now is allowed
try:
    cands = [{"name": "a", "tier": "FREE"}]
    got = filter_fn(cands, {"a": 100.0}, 100.0)
    assert got == ["a"], f"got {got!r}"
    passed += 1
except Exception as e:
    details.append(f"t3_boundary:{e}")

# 4. ok=True clears cooldown and resets fail_streak to 0
try:
    st = new_state()
    st["cooldowns"]["a"] = 500.0
    st["fail_streak"]["a"] = 3
    res = update_fn(st, "a", True, 100.0)
    target = res if isinstance(res, dict) else st
    assert "a" not in target["cooldowns"], f"cd={target['cooldowns']!r}"
    assert target["fail_streak"]["a"] == 0, f"streak={target['fail_streak']!r}"
    passed += 1
except Exception as e:
    details.append(f"t4_ok_true:{e}")

# 5. ok=False sets cooldown = now + duration_s and increments fail_streak to 1
try:
    st = new_state()
    res = update_fn(st, "a", False, 100.0)
    target = res if isinstance(res, dict) else st
    assert target["cooldowns"]["a"] == 130.0, f"cd={target['cooldowns']!r}"
    assert target["fail_streak"]["a"] == 1, f"streak={target['fail_streak']!r}"
    passed += 1
except Exception as e:
    details.append(f"t5_ok_false:{e}")

# 6. second consecutive ok=False increments fail_streak to 2
try:
    st = new_state()
    update_fn(st, "a", False, 100.0)
    res = update_fn(st, "a", False, 100.0)
    target = res if isinstance(res, dict) else st
    assert target["fail_streak"]["a"] == 2, f"streak={target['fail_streak']!r}"
    assert target["cooldowns"]["a"] == 130.0, f"cd={target['cooldowns']!r}"
    passed += 1
except Exception as e:
    details.append(f"t6_streak2:{e}")

print(json.dumps({"passed": passed, "total": 6, "err": ";".join(details)}))
"""


def strip_fences(text: str) -> tuple[str, bool]:
    s = (text or "").strip()
    m = re.search(r"```(?:python|py|json)?\s*\n(.*?)```", s, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip(), False
    if s.startswith("```"):
        lines = s.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip(), False
    return s, True


def run_python_harness(code: str, harness: str, total: int) -> tuple[int, int, str]:
    if not code.strip():
        return 0, total, "empty_code"
    try:
        proc = subprocess.run(
            [sys.executable, "-c", harness],
            input=code,
            text=True,
            capture_output=True,
            timeout=6,
        )
        out = proc.stdout.strip().splitlines()
        if out:
            res = json.loads(out[-1])
            return int(res.get("passed", 0)), int(res.get("total", total)), str(res.get("err", ""))
        return 0, total, f"harness_no_output:{proc.stderr[:120]}"
    except subprocess.TimeoutExpired:
        return 0, total, "harness_timeout"
    except Exception as e:
        return 0, total, f"harness_err:{e}"


def eval_json_analyze(text: str) -> tuple[int, int, bool, str]:
    cleaned, clean_fmt = strip_fences(text)
    if not cleaned:
        return 0, 6, False, "empty"
    try:
        data = json.loads(cleaned)
    except Exception as e:
        # Try extracting first JSON object as partial rescue (still marks clean_fmt=False)
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not m:
            return 0, 6, False, f"invalid_json:{e}"
        try:
            data = json.loads(m.group(0))
            clean_fmt = False
        except Exception as e2:
            return 0, 6, False, f"invalid_json:{e2}"
    if not isinstance(data, dict):
        return 0, 6, False, "not_dict"

    passed = 0
    errs: list[str] = []
    if data.get("root_service") == "db-primary":
        passed += 1
    else:
        errs.append(f"root={data.get('root_service')!r}")
    if data.get("first_error_ts") == "2026-12-21T08:14:02Z":
        passed += 1
    else:
        errs.append(f"ts={data.get('first_error_ts')!r}")
    aff = data.get("affected_services")
    if isinstance(aff, list) and sorted(str(x) for x in aff) == ["api-gateway", "auth-svc", "db-primary"]:
        passed += 1
    else:
        errs.append(f"aff={aff!r}")
    # Count 5xx lines in LOG: 503 (x3) + 502 (x2) + 504 (x1) = 6
    if data.get("total_5xx") == 6 and type(data.get("total_5xx")) is int:
        passed += 1
    else:
        errs.append(f"5xx={data.get('total_5xx')!r}")
    if data.get("has_retry_storm") is True:
        passed += 1
    else:
        errs.append(f"retry={data.get('has_retry_storm')!r}")
    if data.get("red_herring_service") == "billing-svc":
        passed += 1
    else:
        errs.append(f"herring={data.get('red_herring_service')!r}")
    return passed, 6, clean_fmt, ";".join(errs)


def eval_tools(msg: dict[str, Any]) -> tuple[int, int, str]:
    tcalls = msg.get("tool_calls") or []
    if not isinstance(tcalls, list) or not tcalls:
        return 0, 4, "no_tool_calls"
    fn = (tcalls[0] or {}).get("function") or {}
    if fn.get("name") != "deploy_service":
        return 0, 4, f"wrong_name:{fn.get('name')!r}"
    raw_args = fn.get("arguments")
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
    except Exception as e:
        return 0, 4, f"bad_args_json:{e}"
    if not isinstance(args, dict):
        return 0, 4, "args_not_dict"

    passed = 0
    errs: list[str] = []
    if args.get("service") == "payments-api":
        passed += 1
    else:
        errs.append(f"service={args.get('service')!r}")
    if args.get("replicas") == 3 and type(args.get("replicas")) is int:
        passed += 1
    else:
        errs.append(f"replicas={args.get('replicas')!r}")
    if args.get("tags") == ["canary", "eu-west"]:
        passed += 1
    else:
        errs.append(f"tags={args.get('tags')!r}")
    if args.get("dry_run") is True:
        passed += 1
    else:
        errs.append(f"dry_run={args.get('dry_run')!r}")
    return passed, 4, ";".join(errs)


# Keywords that indicate the model spotted the shell-injection / regex-bypass bug.
_REAL_DIFF_SHELL_KEYWORDS = (
    "shell",
    "regex",
    "bypass",
    "inject",
    "command",
    "-c",
    "startswith",
    "anchor",
    "fullmatch",
    "chain",
    "unanchored",
)

# Keywords that indicate the model spotted the file-lock leak bug.
_REAL_DIFF_LOCK_KEYWORDS = (
    "lock",
    "flock",
    "finally",
    "release",
    "leak",
    "unlock",
    "exception",
    "close",
)


def eval_real_diff_review(reply: str) -> tuple[int, int, bool, str]:
    """Score a model's JSON-only adversarial diff review out of 4 points.

    Points:
      1. valid JSON object with a "bugs" list
      2. verdict == "CHANGES_REQUESTED"
      3. some bug mentions the shell/regex bypass
      4. some bug mentions the lock/flock leak
    """
    cleaned, clean_fmt = strip_fences(reply)
    if not cleaned:
        return 0, 4, False, "empty"
    try:
        data = json.loads(cleaned)
    except Exception as e:
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not m:
            return 0, 4, False, f"invalid_json:{e}"
        try:
            data = json.loads(m.group(0))
            clean_fmt = False
        except Exception as e2:
            return 0, 4, False, f"invalid_json:{e2}"
    if not isinstance(data, dict):
        return 0, 4, False, "not_dict"

    passed = 0
    errs: list[str] = []

    bugs = data.get("bugs")
    if isinstance(bugs, list):
        passed += 1
    else:
        errs.append(f"bugs={bugs!r}")
        bugs = []

    verdict = data.get("verdict")
    if isinstance(verdict, str) and verdict.strip().upper() == "CHANGES_REQUESTED":
        passed += 1
    else:
        errs.append(f"verdict={verdict!r}")

    bug_text = " ".join(
        " ".join(str(b.get(k, "")) for k in ("id", "severity", "fix", "description", "detail"))
        for b in bugs
        if isinstance(b, dict)
    )
    if not bug_text:
        bug_text = " ".join(str(b) for b in bugs)

    blob = bug_text.lower()
    if any(kw in blob for kw in _REAL_DIFF_SHELL_KEYWORDS):
        passed += 1
    else:
        errs.append("no_shell_bug")

    if any(kw in blob for kw in _REAL_DIFF_LOCK_KEYWORDS):
        passed += 1
    else:
        errs.append("no_lock_bug")

    if not clean_fmt:
        errs.append("unclean_fmt")
        passed = max(0, passed - 1)

    return passed, 4, clean_fmt, ";".join(errs)


# ---------------------------------------------------------------------------
# HTTP caller with per-provider pacing
# ---------------------------------------------------------------------------

def is_upstream_banner(text: str) -> bool:
    s = (text or "").strip()
    if not s or len(s) > 800 or "```" in s:
        return False
    return bool(UPSTREAM_BANNER_RE.search(s))


def _reasoning_text(msg: Any) -> str:
    if not isinstance(msg, dict):
        return ""
    for key in ("reasoning_content", "reasoning"):
        val = msg.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _call_with_reasoning_rescue(
    client: "ProviderClient",
    model: str,
    prompt: str,
    max_tokens: int,
    tools: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Call ``client`` and, if the model exhausted its token budget in a
    reasoning field while leaving ``content`` empty, retry once with a lower
    reasoning effort and a larger token budget.  Returns the original response
    when no rescue is possible so callers can still classify the failure.
    """
    r = client.call(model, prompt, max_tokens=max_tokens, tools=tools)
    if not r.get("ok") or r.get("deferred"):
        return r
    msg = r.get("msg") or {}
    if str(msg.get("content") or "").strip():
        return r
    if not _reasoning_text(msg):
        return r
    r2 = client.call(
        model,
        prompt,
        max_tokens=max(max_tokens, 8192),
        tools=tools,
        reasoning_effort="low",
    )
    if r2.get("ok") and not r2.get("deferred"):
        msg2 = r2.get("msg") or {}
        if str(msg2.get("content") or "").strip():
            return r2
    return r


class ProviderClient:
    def __init__(
        self,
        name: str,
        base_url: str,
        api_key: str,
        timeout: int = 35,
        *,
        enforce_budget: bool = True,
        state_path: Path | None = None,
        lock_path: Path | None = None,
        quota_snapshot: dict[str, Any] | None = None,
    ) -> None:
        self.name = name
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.api_key = api_key
        self.timeout = timeout
        self.enforce_budget = enforce_budget
        self.state_path = state_path
        self.lock_path = lock_path
        self.quota_snapshot = quota_snapshot
        if name in PROVIDER_PACING_S:
            self.pacing_s = PROVIDER_PACING_S[name]
        else:
            pol = common.get_provider_policy(name)
            rpm = pol.get("rpm")
            try:
                rpm_val = float(rpm)
            except (TypeError, ValueError):
                rpm_val = 0.0
            if rpm_val > 0:
                self.pacing_s = max(1.5, round(60.0 / rpm_val, 1))
            else:
                self.pacing_s = 3.0
        self._last_ts = 0.0
        self._lock = threading.Lock()

    def _pace(self) -> None:
        with self._lock:
            now = time.monotonic()
            next_ts = max(now, self._last_ts + self.pacing_s) if self._last_ts > 0.0 else now
            wait = next_ts - now
            self._last_ts = next_ts
        if wait > 0:
            time.sleep(wait)

    def call(
        self,
        model: str,
        prompt: str,
        max_tokens: int,
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> dict[str, Any]:
        pol = common.get_provider_policy(self.name)
        max_tpm = pol.get("max_tpm")
        if max_tpm:
            try:
                cap = int(max_tpm) // 5
                if cap > 0:
                    max_tokens = min(max_tokens, cap)
            except (TypeError, ValueError):
                pass
        if self.name == "groq":
            max_tokens = min(max_tokens, 1536)
        payload: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
            "max_tokens": max_tokens,
        }
        if tools is not None:
            payload["tools"] = tools
        if reasoning_effort is not None:
            payload["reasoning_effort"] = reasoning_effort

        # Interactive-quota reserve: maintenance traffic must never consume the
        # headroom reserved for interactive calls. Claim BEFORE any pacing sleep
        # or HTTP request so a declined claim costs zero latency.
        if self.enforce_budget:
            try:
                import router as _smart_router

                est_tokens = max(512, len(prompt) // 4 + max_tokens)
                claim_kwargs: dict[str, Any] = {"est_tokens": est_tokens}
                if self.state_path is not None:
                    claim_kwargs["state_path"] = Path(self.state_path)
                if self.lock_path is not None:
                    claim_kwargs["lock_path"] = Path(self.lock_path)
                if self.quota_snapshot is not None:
                    claim_kwargs["quota_snapshot"] = self.quota_snapshot
                allowed, reason = _smart_router.try_claim_maintenance(
                    f"{self.name}/{model}", **claim_kwargs
                )
            except Exception:
                allowed, reason = True, "ok"
            if not allowed:
                return {
                    "ok": False,
                    "deferred": True,
                    "defer_reason": reason,
                    "latency_s": 0.0,
                    "err": f"deferred:{reason}",
                    "msg": {},
                    "usage": None,
                }

        # Quota tracker persistence paths (hermetic when an explicit state path
        # was provided by the caller).
        q_kwargs: dict[str, Any] = {}
        if self.state_path is not None:
            q_parent = Path(self.state_path).parent
            q_kwargs = {
                "state_path": q_parent / "quota-state.json",
                "lock_path": q_parent / ".quota-state.lock",
            }

        for attempt in range(2):
            self._pace()
            t0 = time.monotonic()
            req = urllib.request.Request(
                self.url,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                    "User-Agent": "free-router-bench/1.0",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    try:
                        import quota as quota_tracker
                        quota_tracker.record_response_headers(
                            self.name,
                            resp.headers,
                            status_code=getattr(resp, "status", 200),
                            **q_kwargs,
                        )
                    except Exception:
                        pass
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                    dt = round(time.monotonic() - t0, 2)
                    choices = body.get("choices") or []
                    msg = (choices[0] or {}).get("message") or {} if choices else {}
                    content = msg.get("content") or ""
                    usage = body.get("usage")
                    if isinstance(usage, dict):
                        try:
                            ptok = int(usage.get("prompt_tokens") or 0)
                            ctok = int(usage.get("completion_tokens") or 0)
                            ttok = int(usage.get("total_tokens") or 0)
                            if ttok > 0:
                                import quota as quota_tracker
                                quota_tracker.record_token_usage(
                                    self.name,
                                    ttok,
                                    prompt_tokens=ptok,
                                    completion_tokens=ctok,
                                    **q_kwargs,
                                )
                        except Exception:
                            pass
                    if is_upstream_banner(content):
                        return {"ok": False, "latency_s": dt, "err": "upstream_banner", "msg": msg, "usage": usage}
                    return {"ok": True, "latency_s": dt, "err": "", "msg": msg, "usage": usage}
            except urllib.error.HTTPError as e:
                dt = round(time.monotonic() - t0, 2)
                try:
                    import quota as quota_tracker
                    quota_tracker.record_response_headers(
                        self.name, e.headers, status_code=e.code, **q_kwargs
                    )
                except Exception:
                    pass
                err_body = e.read().decode("utf-8", errors="replace")[:220]
                if e.code == 429:
                    try:
                        import quota as quota_tracker
                        quota_tracker.record_token_window_429(self.name, err_body, **q_kwargs)
                    except Exception:
                        pass
                if e.code == 429 and attempt == 0:
                    m = re.search(r"retry\s+in\s+(\d+(?:\.\d+)?)s", err_body, re.IGNORECASE)
                    wait = min(float(m.group(1)) + 1.5, 22.0) if m else min(self.pacing_s + 2.0, 20.0)
                    time.sleep(wait)
                    continue
                return {"ok": False, "latency_s": dt, "err": f"http_{e.code}:{err_body[:80]}", "msg": {}, "usage": None}
            except TimeoutError:
                return {"ok": False, "latency_s": round(time.monotonic() - t0, 2), "err": "timeout", "msg": {}, "usage": None}
            except Exception as e:
                return {"ok": False, "latency_s": round(time.monotonic() - t0, 2), "err": f"{type(e).__name__}:{str(e)[:80]}", "msg": {}, "usage": None}
        return {"ok": False, "latency_s": 0.0, "err": "retry_exhausted", "msg": {}, "usage": None}


def _reasoning_tokens(usage: dict[str, Any] | None) -> int:
    if not isinstance(usage, dict):
        return 0
    det = usage.get("completion_tokens_details") or {}
    if isinstance(det, dict) and det.get("reasoning_tokens"):
        return int(det["reasoning_tokens"])
    return 0


def _is_dead_task(t: dict[str, Any] | None) -> bool:
    t = t or {}
    if not t.get("http_ok", False):
        return True
    if str(t.get("err") or "") == "reasoning_exhausted":
        return True
    if t.get("score", 0.0) == 0.0 and float(t.get("latency_s") or 0.0) >= 25.0:
        return True
    return False


def _is_deferred(r: dict[str, Any] | None) -> bool:
    """True when a call result was deferred by the interactive-quota reserve."""
    r = r or {}
    if r.get("deferred"):
        return True
    return str(r.get("err") or "").startswith("deferred:")


def _defer_reason(r: dict[str, Any] | None) -> str:
    r = r or {}
    reason = str(r.get("defer_reason") or "").strip()
    if reason:
        return reason
    err = str(r.get("err") or "")
    if err.startswith("deferred:"):
        return err.split(":", 1)[1]
    return "maintenance_reserve"


def pname_of(res: dict[str, Any] | None, fallback_label: str) -> str:
    """Best-effort provider name for a bench result (falls back to the label prefix)."""
    prov = str((res or {}).get("provider") or "").strip()
    if prov:
        return prov
    return fallback_label.split("/", 1)[0] if "/" in fallback_label else fallback_label


def _deferred_result(reason: str) -> dict[str, Any]:
    """Neutral result for a model deferred by the interactive-quota reserve."""
    return {
        "label": "",
        "provider": "",
        "model": "",
        "overall": 0.0,
        "coding": 0.0,
        "reasoning": None,
        "analyze": None,
        "agent": None,
        "avg_latency_s": 0.0,
        "ok_tasks": 0,
        "total_tasks": 0,
        "clean_rate": 0.0,
        "tasks": {},
        "deferred": True,
        "defer_reason": reason,
    }


def bench_model(
    client: ProviderClient,
    model_id: str,
    quick: bool = False,
    include_real_tasks: bool = False,
    model_wall_budget_s: float = 120.0,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    label = f"{client.name}/{model_id}"
    tasks: dict[str, dict[str, Any]] = {}
    t_model_start = time.monotonic()

    # 1. bugfix
    r = _call_with_reasoning_rescue(client, model_id, BUGFIX_PROMPT, 3072)
    if _is_deferred(r):
        res = _deferred_result(_defer_reason(r))
        res["label"] = label
        res["provider"] = client.name
        res["model"] = model_id
        return res
    if r["ok"]:
        content = r["msg"].get("content") or ""
        if not content.strip() and _reasoning_text(r["msg"]):
            tasks["bugfix"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r["latency_s"], "clean": False, "err": "reasoning_exhausted", "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
        else:
            code, clean = strip_fences(content)
            p, t, err = run_python_harness(code, BUGFIX_HARNESS, 6)
            tasks["bugfix"] = {"score": round(p / t, 4), "passed": p, "total": t, "latency_s": r["latency_s"], "clean": clean, "err": err, "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
    else:
        tasks["bugfix"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r["latency_s"], "clean": False, "err": r["err"], "http_ok": False, "rtok": 0}

    # 2. codegen
    r = _call_with_reasoning_rescue(client, model_id, CODEGEN_PROMPT, 3072)
    if _is_deferred(r):
        res = _deferred_result(_defer_reason(r))
        res["label"] = label
        res["provider"] = client.name
        res["model"] = model_id
        return res
    if r["ok"]:
        content = r["msg"].get("content") or ""
        if not content.strip() and _reasoning_text(r["msg"]):
            tasks["codegen"] = {"score": 0.0, "passed": 0, "total": 8, "latency_s": r["latency_s"], "clean": False, "err": "reasoning_exhausted", "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
        else:
            code, clean = strip_fences(content)
            p, t, err = run_python_harness(code, CODEGEN_HARNESS, 8)
            tasks["codegen"] = {"score": round(p / t, 4), "passed": p, "total": t, "latency_s": r["latency_s"], "clean": clean, "err": err, "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
    else:
        tasks["codegen"] = {"score": 0.0, "passed": 0, "total": 8, "latency_s": r["latency_s"], "clean": False, "err": r["err"], "http_ok": False, "rtok": 0}

    def _abort_reason() -> str | None:
        if stop_event is not None and stop_event.is_set():
            return "stopped"
        if (time.monotonic() - t_model_start) >= model_wall_budget_s:
            return "model_wall_budget"
        if _is_dead_task(tasks.get("bugfix", {})) and _is_dead_task(tasks.get("codegen", {})):
            return "early_abort_dead_model"
        return None

    if not quick:
        # 3. json_analyze
        reason = _abort_reason()
        if reason is not None:
            tasks["json_analyze"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": 0.0, "clean": False, "err": reason, "http_ok": False, "rtok": 0}
        else:
            r = _call_with_reasoning_rescue(client, model_id, JSON_LOG_PROMPT, 2048)
            if _is_deferred(r):
                res = _deferred_result(_defer_reason(r))
                res["label"] = label
                res["provider"] = client.name
                res["model"] = model_id
                return res
            if r["ok"]:
                content = r["msg"].get("content") or ""
                if not content.strip() and _reasoning_text(r["msg"]):
                    tasks["json_analyze"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r["latency_s"], "clean": False, "err": "reasoning_exhausted", "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
                else:
                    p, t, clean, err = eval_json_analyze(content)
                    tasks["json_analyze"] = {"score": round(p / t, 4), "passed": p, "total": t, "latency_s": r["latency_s"], "clean": clean, "err": err, "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
            else:
                tasks["json_analyze"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r["latency_s"], "clean": False, "err": r["err"], "http_ok": False, "rtok": 0}

        # 4. tools
        reason = _abort_reason()
        if reason is not None:
            tasks["tools"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": 0.0, "clean": False, "err": reason, "http_ok": False, "rtok": 0}
        else:
            r = _call_with_reasoning_rescue(client, model_id, TOOLS_PROMPT, 1024, tools=TOOLS_DEF)
            if _is_deferred(r):
                res = _deferred_result(_defer_reason(r))
                res["label"] = label
                res["provider"] = client.name
                res["model"] = model_id
                return res
            if r["ok"]:
                p, t, err = eval_tools(r["msg"])
                tasks["tools"] = {"score": round(p / t, 4), "passed": p, "total": t, "latency_s": r["latency_s"], "clean": True, "err": err, "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
            else:
                tasks["tools"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": r["latency_s"], "clean": False, "err": r["err"], "http_ok": False, "rtok": 0}

    if include_real_tasks and not quick:
        # 5. real_diff_review — adversarial diff review, JSON-only
        reason = _abort_reason()
        if reason is not None:
            tasks["real_diff_review"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": 0.0, "clean": False, "err": reason, "http_ok": False, "rtok": 0}
        else:
            r = _call_with_reasoning_rescue(client, model_id, REAL_DIFF_REVIEW_PROMPT, 2048)
            if _is_deferred(r):
                res = _deferred_result(_defer_reason(r))
                res["label"] = label
                res["provider"] = client.name
                res["model"] = model_id
                return res
            if r["ok"]:
                content = r["msg"].get("content") or ""
                if not content.strip() and _reasoning_text(r["msg"]):
                    tasks["real_diff_review"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": r["latency_s"], "clean": False, "err": "reasoning_exhausted", "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
                else:
                    p, t, clean, err = eval_real_diff_review(content)
                    tasks["real_diff_review"] = {"score": round(p / t, 4), "passed": p, "total": t, "latency_s": r["latency_s"], "clean": clean, "err": err, "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
            else:
                tasks["real_diff_review"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": r["latency_s"], "clean": False, "err": r["err"], "http_ok": False, "rtok": 0}

        # 6. real_policy_fix — policy/cooldown module repair, executed
        reason = _abort_reason()
        if reason is not None:
            tasks["real_policy_fix"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": 0.0, "clean": False, "err": reason, "http_ok": False, "rtok": 0}
        else:
            r = _call_with_reasoning_rescue(client, model_id, REAL_POLICY_FIX_PROMPT, 3072)
            if _is_deferred(r):
                res = _deferred_result(_defer_reason(r))
                res["label"] = label
                res["provider"] = client.name
                res["model"] = model_id
                return res
            if r["ok"]:
                content = r["msg"].get("content") or ""
                if not content.strip() and _reasoning_text(r["msg"]):
                    tasks["real_policy_fix"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r["latency_s"], "clean": False, "err": "reasoning_exhausted", "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
                else:
                    code, clean = strip_fences(content)
                    p, t, err = run_python_harness(code, REAL_POLICY_FIX_HARNESS, 6)
                    tasks["real_policy_fix"] = {"score": round(p / t, 4), "passed": p, "total": t, "latency_s": r["latency_s"], "clean": clean, "err": err, "http_ok": True, "rtok": _reasoning_tokens(r["usage"])}
            else:
                tasks["real_policy_fix"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r["latency_s"], "clean": False, "err": r["err"], "http_ok": False, "rtok": 0}

    bg = tasks["bugfix"]["score"]
    cg = tasks["codegen"]["score"]
    ja = tasks["json_analyze"]["score"] if "json_analyze" in tasks else None
    tl = tasks["tools"]["score"] if "tools" in tasks else None

    lats = [v["latency_s"] for v in tasks.values() if v["latency_s"] > 0]
    ok_tasks = sum(1 for v in tasks.values() if bool(v.get("http_ok")))
    _clean_keys = ("bugfix", "codegen", "json_analyze", "real_diff_review")
    clean_cnt = sum(1 for k in _clean_keys if k in tasks and tasks[k]["clean"])
    clean_den = sum(1 for k in _clean_keys if k in tasks)

    coding_score = round(0.55 * cg + 0.45 * bg, 4)
    reasoning_score = round(0.60 * bg + 0.40 * ja, 4) if ja is not None else None
    analyze_score = round(0.65 * ja + 0.35 * bg, 4) if ja is not None else None
    agent_score = round(0.35 * tl + 0.35 * bg + 0.30 * cg, 4) if tl is not None else None
    overall = (
        round(0.30 * cg + 0.30 * bg + 0.20 * ja + 0.20 * tl, 4)
        if (not quick and ja is not None and tl is not None)
        else coding_score
    )

    result = {
        "label": label,
        "provider": client.name,
        "model": model_id,
        "overall": overall,
        "coding": coding_score,
        "reasoning": reasoning_score,
        "analyze": analyze_score,
        "agent": agent_score,
        "avg_latency_s": round(sum(lats) / len(lats), 2) if lats else 0.0,
        "ok_tasks": ok_tasks,
        "total_tasks": len(tasks),
        "clean_rate": round(clean_cnt / clean_den, 2) if clean_den else 0.0,
        "tasks": tasks,
    }

    if include_real_tasks and not quick:
        result["real_regression"] = round(
            (tasks["real_diff_review"]["score"] + tasks["real_policy_fix"]["score"]) / 2.0,
            4,
        )

    return result


def load_free_targets(
    providers_filter: set[str] | None = None,
    models_filter: set[str] | None = None,
) -> tuple[dict[str, ProviderClient], dict[str, list[str]]]:
    if not OPENCODE_JSON.exists():
        return {}, {}
    try:
        data = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[bench] WARN: failed to read {OPENCODE_JSON}: {exc}", file=sys.stderr)
        return {}, {}
    if not isinstance(data, dict):
        return {}, {}
    clients: dict[str, ProviderClient] = {}
    targets: dict[str, list[str]] = {}
    managed = common.get_managed_free_providers(data)
    if providers_filter:
        managed = [p for p in managed if p in providers_filter or p.lower() in {x.lower() for x in providers_filter}]
    for pname in managed:
        pdata = (data.get("provider") or {}).get(pname)
        if not isinstance(pdata, dict):
            continue
        if providers_filter and pname not in providers_filter:
            continue
        opts = pdata.get("options") or {}
        base_url = opts.get("baseURL") or ""
        api_key = opts.get("apiKey") or ""
        if not base_url or not api_key:
            continue
        mids: list[str] = []
        for mid, mdata in (pdata.get("models") or {}).items():
            if isinstance(mdata, dict) and mdata.get("status") == "deprecated":
                continue
            mm = mdata if isinstance(mdata, dict) else {}
            if not common.is_free_provider_model(pname, mid, oc_provider=pdata, model_meta=mm):
                continue
            lbl = f"{pname}/{mid}"
            if models_filter and lbl not in models_filter and mid not in models_filter:
                continue
            mids.append(mid)
        if mids:
            clients[pname] = ProviderClient(pname, base_url, api_key)
            targets[pname] = mids
    return clients, targets


def print_leaderboard(results: list[dict[str, Any]]) -> None:
    if not results:
        print("No benchmark results.")
        return
    ordered = sorted(results, key=lambda r: (r["overall"], r["coding"], -r["avg_latency_s"]), reverse=True)
    print("\n=== LIVE FREE-MODEL BENCHMARK LEADERBOARD ===")
    hdr = f"{'Model':<54} {'All':>5} {'Bug':>5} {'Code':>5} {'JSON':>5} {'Tool':>5} {'Lat':>6} {'Clean':>5}"
    print(hdr)
    print("-" * len(hdr))
    for r in ordered:
        t = r["tasks"]
        bg = f"{t['bugfix']['passed']}/{t['bugfix']['total']}"
        cg = f"{t['codegen']['passed']}/{t['codegen']['total']}"
        ja = f"{t['json_analyze']['passed']}/{t['json_analyze']['total']}" if "json_analyze" in t else "-"
        tl = f"{t['tools']['passed']}/{t['tools']['total']}" if "tools" in t else "-"
        print(
            f"{r['label']:<54} {r['overall']*100:5.1f} {bg:>5} {cg:>5} {ja:>5} {tl:>5} "
            f"{r['avg_latency_s']:5.1f}s {int(r['clean_rate']*100):4d}%"
        )

    cats = [
        ("TOP CODING / DRAFT", "coding"),
        ("TOP REASONING / ASK", "reasoning"),
        ("TOP ANALYZE / JSON", "analyze"),
        ("TOP AGENT / TOOLS", "agent"),
    ]
    if any(r.get("real_regression") is not None for r in results):
        cats.append(("TOP REAL-TASK REGRESSION", "real_regression"))
    for cat, key in cats:
        top = sorted(
            (r for r in results if r.get(key) is not None),
            key=lambda r: (r[key], -r["avg_latency_s"]),
            reverse=True,
        )[:10]
        print(f"\n--- {cat} ---")
        for i, r in enumerate(top, 1):
            print(f"  {i:2d}. {r['label']:<52} {r[key]*100:5.1f}%  ({r['avg_latency_s']:.1f}s)")


def run_bench(
    providers: str | None = None,
    models: str | None = None,
    timeout: int = 55,
    output: str | None = None,
    quick: bool = False,
    include_opencode: bool = False,
    include_real_tasks: bool = False,
) -> int:
    p_flt = {p.strip() for p in providers.split(",") if p.strip()} if providers else None
    m_flt = {m.strip() for m in models.split(",") if m.strip()} if models else None
    clients, targets = load_free_targets(p_flt, m_flt)
    for c in clients.values():
        c.timeout = timeout

    want_opencode = include_opencode or bool(p_flt and "opencode" in p_flt) or bool(
        m_flt and any(m.startswith("opencode/") for m in m_flt)
    )
    total_models = sum(len(v) for v in targets.values())
    print(
        f"Benchmarking {total_models} active $0 HTTP models across {len(targets)} providers"
        + (" + OpenCode Zen free models" if want_opencode else "")
        + f" ({'2-task quick' if quick else '4-task full'}, per-provider rate pacing enabled)...",
        flush=True,
    )

    out_path = Path(output).expanduser() if output else DEFAULT_OUTPUT
    results: list[dict[str, Any]] = []
    deferred_list: list[dict[str, str]] = []
    res_lock = threading.Lock()
    save_lock = threading.Lock()
    stop_event = threading.Event()

    def _save_snapshot(snap: list[dict[str, Any]], *, partial: bool = False) -> None:
        if not snap:
            return
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "quick": quick,
            "include_opencode": want_opencode,
            "include_real_tasks": bool(include_real_tasks and not quick),
            "partial": partial,
            "count": len(snap),
            "results": sorted(snap, key=lambda r: (r["overall"], r["coding"], -r["avg_latency_s"]), reverse=True),
        }
        with res_lock:
            deferred_snapshot = list(deferred_list)
        if deferred_snapshot:
            payload["deferred"] = deferred_snapshot
        lock_path = out_path.with_name(f".{out_path.name}.lock")
        with save_lock:
            with open(lock_path, "a+", encoding="utf-8") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    common.atomic_write_json(out_path, payload, mode=0o600)
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _run_provider(pname: str) -> None:
        client = clients[pname]
        blocked = False
        for mid in targets[pname]:
            if blocked or stop_event.is_set():
                break
            try:
                res = bench_model(client, mid, quick=quick, include_real_tasks=include_real_tasks, stop_event=stop_event)
            except TypeError:
                res = bench_model(client, mid, quick=quick, include_real_tasks=include_real_tasks)
            if res.get("deferred"):
                reason = str(res.get("defer_reason") or "maintenance_reserve")
                with res_lock:
                    deferred_list.append(
                        {"label": res.get("label") or f"{pname}/{mid}", "provider": pname, "reason": reason}
                    )
                print(
                    f"  deferred {res.get('label') or f'{pname}/{mid}':<52} "
                    f"-> interactive-quota reserve ({reason}); skipping remaining models for {pname}",
                    flush=True,
                )
                if reason != "model_cooldown":
                    blocked = True
                continue
            with res_lock:
                results.append(res)
                snap = list(results)
                t = res["tasks"]
                errs = [f"{k}:{v['err']}" for k, v in t.items() if v["err"]]
                err_str = f"  [{', '.join(errs)[:90]}]" if errs else ""
                print(
                    f"  done {res['label']:<52} all={res['overall']*100:5.1f}% "
                    f"bug={t['bugfix']['passed']}/6 code={t['codegen']['passed']}/8 "
                    f"json={t.get('json_analyze',{}).get('passed','-')}/6 "
                    f"tool={t.get('tools',{}).get('passed','-')}/4 "
                    f"lat={res['avg_latency_s']:4.1f}s{err_str}",
                    flush=True,
                )
            _save_snapshot(snap, partial=True)
            task_errs = [str(v.get("err") or "") for v in (res.get("tasks") or {}).values() if isinstance(v, dict)]
            err_402 = next((e for e in task_errs if e.startswith("http_402")), "")
            if err_402:
                try:
                    import router as _smart_router
                    prov_labels = [f"{pname}/{mid}" for mid in targets.get(pname, [])] or [res["label"]]
                    for _lbl_402 in prov_labels:
                        _smart_router.record_failure(
                            _lbl_402,
                            err_402,
                            status_code=402,
                            kind="http_402",
                        )
                except Exception:
                    pass
            if any(e.startswith(("http_402", "http_403")) for e in task_errs):
                blocked = True
                print(f"  provider {pname} returned http_402/http_403 — skipping remaining models", flush=True)

    def _run_opencode() -> None:
        import qualify as ds_qualify  # lazy import to avoid circularity

        oc_models = [
            m for m in ds_qualify.list_opencode_free_models()
            if not (m.startswith("opencode-go/") and not common.is_go_off_quota(m))
        ]
        if m_flt:
            oc_models = [m for m in oc_models if m in m_flt or m.split("/", 1)[-1] in m_flt]
        for lbl in oc_models:
            if stop_event.is_set():
                break
            res = ds_qualify.bench_opencode_model(
                lbl,
                timeout=timeout,
                include_real_tasks=bool(include_real_tasks and not quick),
            )
            if res.get("deferred"):
                reason = str(res.get("defer_reason") or "maintenance_reserve")
                with res_lock:
                    deferred_list.append(
                        {"label": res.get("label") or lbl, "provider": pname_of(res, lbl), "reason": reason}
                    )
                print(
                    f"  deferred {res.get('label') or lbl:<52} "
                    f"-> interactive-quota reserve ({reason}); skipping remaining OpenCode models",
                    flush=True,
                )
                break
            with res_lock:
                results.append(res)
                snap = list(results)
                t = res["tasks"]
                errs = [f"{k}:{v['err']}" for k, v in t.items() if v["err"]]
                err_str = f"  [{', '.join(errs)[:90]}]" if errs else ""
                print(
                    f"  done {res['label']:<52} all={res['overall']*100:5.1f}% "
                    f"bug={t['bugfix']['passed']}/6 code={t['codegen']['passed']}/8 "
                    f"lat={res['avg_latency_s']:4.1f}s{err_str}",
                    flush=True,
                )
            _save_snapshot(snap, partial=True)

    prev_sigterm = None
    sigterm_installed = False

    def _handle_sigterm(signum: int, _frame: Any) -> None:
        stop_event.set()

    try:
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        sigterm_installed = True
    except (ValueError, OSError):
        pass

    worker_count = len(targets) + (1 if want_opencode else 0)
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(4, worker_count)))
    try:
        pending = {ex.submit(_run_provider, pname) for pname in targets}
        if want_opencode:
            pending.add(ex.submit(_run_opencode))
        while pending and not stop_event.is_set():
            done, pending = concurrent.futures.wait(pending, timeout=0.5)
            for f in done:
                try:
                    f.result()
                except Exception as exc:
                    print(f"[bench] WARN: benchmark worker failed: {exc}", file=sys.stderr)
    finally:
        ex.shutdown(wait=not stop_event.is_set(), cancel_futures=True)
        if sigterm_installed:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, OSError):
                pass

    with res_lock:
        final_results = list(results)
        final_deferred = list(deferred_list)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not final_results:
        if final_deferred and not stop_event.is_set():
            print(
                f"[bench] INFO: 0 models benchmarked — all {len(final_deferred)} candidate(s) were deferred "
                f"by the interactive-quota reserve; preserving existing {out_path}.",
                file=sys.stderr,
            )
            return 0
        if out_path.exists():
            print(
                f"[bench] WARN: 0 models benchmarked; preserving existing {out_path} instead of overwriting with empty results.",
                file=sys.stderr,
            )
        else:
            print("[bench] WARN: 0 models benchmarked; skipping empty bench-results.json write.", file=sys.stderr)
        return 1

    interrupted = stop_event.is_set()
    _save_snapshot(final_results, partial=interrupted)
    print_leaderboard(final_results)
    if interrupted:
        print(f"\n[bench] SIGTERM received — saved {len(final_results)} partial results -> {out_path}", file=sys.stderr)
        return 143
    print(f"\nSaved full results -> {out_path}")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Live multi-provider $0 endpoint benchmark for free-router")
    ap.add_argument("--providers", help="Comma-separated provider filter (e.g. infron,apinex,openrouter,opencode)")
    ap.add_argument("--models", help="Comma-separated model filter (e.g. apinex/free/glm-5.3)")
    ap.add_argument("--timeout", type=int, default=55, help="Per-request HTTP timeout in seconds (default: 55)")
    ap.add_argument("--output", help=f"Output JSON path (default: {DEFAULT_OUTPUT})")
    ap.add_argument("--quick", action="store_true", help="Run only bugfix + codegen (2 tasks instead of 4)")
    ap.add_argument("--include-opencode", action="store_true", help="Also benchmark OpenCode Zen opencode/*-free models")
    ap.add_argument("--real-tasks", action="store_true", help="Also run the real-world tasks (adversarial diff review + policy fix)")
    ns = ap.parse_args()
    sys.exit(
        run_bench(
            ns.providers,
            ns.models,
            ns.timeout,
            ns.output,
            ns.quick,
            ns.include_opencode,
            ns.real_tasks,
        )
    )


if __name__ == "__main__":
    main()
