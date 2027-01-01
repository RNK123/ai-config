"""Live candidate qualification & OpenCode Zen benchmarking for free-router.

Provides:
- Discovery & live coding benchmark for OpenCode Zen `opencode/*-free` models
- Two-stage live qualification for newly discovered `$0` models across all 8 pools
- Persistent TTL cache (`candidate-cache.json`) so fake-free (`402`/`400`) or
  low-quality candidates are skipped for 14-30 days instead of hammering RPM caps,
  while transient failures (`429`/`5xx`/timeout) retry after 24 hours.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import bench as ds_bench
import common
import policy
import versions

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
CACHE_PATH = STATE_DIR / "candidate-cache.json"
OPENCODE_BIN = Path.home() / ".local" / "bin" / "opencode"

# Cache TTLs in seconds
TTL_REJECTED_HTTP_S = 14 * 86400      # 400 / 401 / 402 / 404 / fake-200 banner -> re-check every 14d
TTL_REJECTED_QUALITY_S = 30 * 86400   # HTTP 200 but < 75% quality -> re-check every 30d
TTL_RETRY_TRANSIENT_S = 24 * 3600     # 429 / 5xx / timeout -> retry after 24h
TTL_DEFERRED_S = 1800                 # deferred by interactive-quota reserve -> retry after 30m

MIN_QUALIFY_CODING = 0.75
MIN_QUALIFY_OVERALL = 0.75

SKIP_NOISE_RE = re.compile(
    r"(whisper|guard|tts|audio-transcri|embed|moderation|safeguard|orpheus|playai|"
    r"prompt-guard|allam|nano-banana|-(?:0\.5|1|1\.5|1\.7|2|3)b(?:\b|[-:])|"
    r"^clef$|^d3(?:-flash)?$)",
    re.IGNORECASE,
)

PROVIDER_WIDE_HTTP_ERRS = ("http_401", "http_402", "http_403")
HARD_HTTP_ERRS = ("http_400", "http_401", "http_402", "http_403", "http_404", "http_422", "upstream_banner")
TRANSIENT_ERR_PREFIXES = ("http_429", "http_5", "timeout", "URLError", "OSError", "retry_exhausted", "empty_response")


_atomic_write_json = common.atomic_write_json


@contextlib.contextmanager
def candidate_cache_lock(path: Path = CACHE_PATH, *, shared: bool = False) -> Iterator[None]:
    """Cross-process advisory lock for `candidate-cache.json` read-modify-write."""
    lock_path = Path(path).parent / ".candidate-cache.lock"
    with common.maintenance_lock(lock_path=lock_path, shared=shared):
        yield


def load_candidate_cache(path: Path = CACHE_PATH) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    with candidate_cache_lock(path, shared=True):
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("candidates"), dict):
                return data["candidates"]
            common.backup_corrupt_file(path, "missing or invalid 'candidates' object", label="candidate-cache")
        except Exception as exc:
            common.backup_corrupt_file(path, exc, label="candidate-cache")
    return {}


def save_candidate_cache(candidates: dict[str, dict[str, Any]], path: Path = CACHE_PATH) -> None:
    payload = {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "candidates": dict(sorted(candidates.items())),
    }
    with candidate_cache_lock(path, shared=False):
        _atomic_write_json(path, payload, mode=0o600)


def is_cache_fresh(entry: dict[str, Any] | None, now: float | None = None) -> bool:
    if not isinstance(entry, dict):
        return False
    ts = now if now is not None else time.time()
    retry_after = float(entry.get("retry_after") or 0.0)
    return retry_after > ts


def should_skip_candidate(
    provider: str,
    model_id: str,
    configured_provider_models: set[str] | None = None,
    *,
    profiles: dict[str, Any] | None = None,
    oc_provider: dict[str, Any] | None = None,
) -> str | None:
    """Return a skip reason if candidate is obvious noise/redundant, else None."""
    mid_leaf = model_id.split("/")[-1]
    if SKIP_NOISE_RE.search(model_id) or SKIP_NOISE_RE.search(mid_leaf):
        return "noise_or_tiny"
    if provider == "apinex" and not model_id.startswith("free/"):
        return "non_free_apinex"
    if provider in common.FREE_TAG_PROVIDERS and not model_id.endswith(":free"):
        return "non_free_tag"
    if provider in common.FREE_ALLOWLIST_PROVIDERS and model_id.lower() not in common.FREE_ALLOWLIST_PROVIDERS[provider]:
        return f"non_free_{provider}"
    if model_id == "openrouter/free" or model_id.startswith("~"):
        return "meta_router"
    if configured_provider_models:
        label = f"{provider}/{model_id}"
        peers = [f"{provider}/{mid}" for mid in configured_provider_models]
        if versions.is_superseded_for_add(
            label,
            peers,
            metadata=versions.load_go_supersede_metadata(),
            profiles=profiles,
        ):
            return "superseded_older_version"
    # Provider-specific non-free filtering using declarative policy.
    pol = common.get_provider_policy(provider, oc_provider)
    if provider == "gemini" or str(pol.get("free_mode") or "").lower() == "gemini_free":
        if policy.GEMINI_NON_CHAT_RE.search(model_id) or policy.GEMINI_NON_CHAT_RE.search(model_id.split("/")[-1]):
            return "non_chat_gemini"
    if policy.NON_CHAT_MODEL_RE.search(model_id) or policy.NON_CHAT_MODEL_RE.search(model_id.split("/")[-1]):
        return "non_chat_model"
    # For zero-price and credit-pool providers, candidate pricing is validated against live catalog
    # metadata by `_is_free_entry`, not against a not-yet-configured `opencode.json` entry.
    free_mode = str(pol.get("free_mode") or "").lower()
    if provider not in common.ZERO_PRICE_FREE_PROVIDERS and free_mode != "credit_pool":
        if not common.is_free_provider_model(provider, model_id, oc_provider=oc_provider):
            return f"non_free_{provider}"
    # Routeway hosts many identical 62K uncensored Gemma-4-26B RP clones; avoid clutter once >=2 exist.
    if (
        provider == "routeway"
        and model_id.startswith("gemma-4-26b-a4b-it-")
        and configured_provider_models
        and len(configured_provider_models) >= 2
    ):
        return "redundant_routeway_rp_variant"
    return None


_OPENCODE_MODELS_CACHE: tuple[list[str], list[str]] | None = None
_OPENCODE_MODELS_LAST_ERROR: str | None = None
_OPENCODE_MODELS_LOCK = threading.Lock()


def last_opencode_models_error() -> str | None:
    """Return the last CLI error from `list_opencode_models()`, or None when the last call succeeded."""
    with _OPENCODE_MODELS_LOCK:
        return _OPENCODE_MODELS_LAST_ERROR


def list_opencode_models(
    timeout: int = 15,
    *,
    force: bool = False,
    raise_on_error: bool = False,
) -> tuple[list[str], list[str]]:
    """Discover live `opencode/*-free` and `opencode-go/*` models via a single cached `opencode models` call."""
    global _OPENCODE_MODELS_CACHE, _OPENCODE_MODELS_LAST_ERROR
    with _OPENCODE_MODELS_LOCK:
        if _OPENCODE_MODELS_CACHE is not None and not force:
            return list(_OPENCODE_MODELS_CACHE[0]), list(_OPENCODE_MODELS_CACHE[1])
        oc_bin = str(OPENCODE_BIN) if OPENCODE_BIN.exists() else "opencode"
        try:
            proc = subprocess.run(
                [oc_bin, "models"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:200]
                _OPENCODE_MODELS_LAST_ERROR = f"opencode models exited {proc.returncode}: {detail}"
                print(f"[qualify] WARN: {_OPENCODE_MODELS_LAST_ERROR}", file=sys.stderr)
                if raise_on_error:
                    raise RuntimeError(_OPENCODE_MODELS_LAST_ERROR)
                return [], []
            lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            zen_free = sorted({line for line in lines if line.startswith("opencode/") and line.endswith("-free")})
            go_models = sorted({line for line in lines if line.startswith("opencode-go/")})
            _OPENCODE_MODELS_LAST_ERROR = None
            _OPENCODE_MODELS_CACHE = (zen_free, go_models)
            return list(zen_free), list(go_models)
        except Exception as exc:
            _OPENCODE_MODELS_LAST_ERROR = f"opencode models failed: {exc}"
            print(f"[qualify] WARN: {_OPENCODE_MODELS_LAST_ERROR}", file=sys.stderr)
            if raise_on_error:
                raise
            return [], []


def list_opencode_free_models(timeout: int = 15) -> list[str]:
    """Discover live `opencode/*-free` models via cached `opencode models`."""
    return list_opencode_models(timeout=timeout)[0]


def list_opencode_go_models(timeout: int = 15) -> list[str]:
    """Discover live `opencode-go/*` subscription models via cached `opencode models`."""
    return list_opencode_models(timeout=timeout)[1]


def _build_isolated_opencode_env(iso_data: str, iso_state: str, iso_config: str | None = None) -> dict[str, str]:
    """Build an isolated env for headless `opencode run` qualification calls."""
    try:
        import server as ds_server

        cfg = ds_server.load_config()
        return ds_server._build_headless_opencode_env(cfg, iso_data, iso_state, iso_config=iso_config)
    except Exception:
        child_env = os.environ.copy()
        child_env["OPENCODE_HEADLESS_WORKER"] = "1"
        child_env["XDG_DATA_HOME"] = iso_data
        child_env["XDG_STATE_HOME"] = iso_state
        if iso_config is not None:
            child_env["OPENCODE_CONFIG_DIR"] = iso_config
        go_key = str(child_env.get("OPENCODE_GO_API_KEY") or "").strip()
        if go_key and not child_env.get("OPENCODE_API_KEY"):
            child_env["OPENCODE_API_KEY"] = go_key
        return child_env


def _run_opencode_prompt(
    model_label: str,
    prompt: str,
    timeout: int = 55,
    *,
    enforce_budget: bool = True,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    quota_snapshot: dict[str, Any] | None = None,
) -> tuple[bool, str, float, str]:
    # Interactive-quota reserve: claim BEFORE spawning any subprocess so a
    # declined claim costs zero latency and zero upstream traffic.
    if enforce_budget:
        try:
            import router as _smart_router

            est_tokens = max(512, len(prompt) // 4 + 2048)
            claim_kwargs: dict[str, Any] = {"est_tokens": est_tokens}
            if state_path is not None:
                claim_kwargs["state_path"] = Path(state_path)
            if lock_path is not None:
                claim_kwargs["lock_path"] = Path(lock_path)
            if quota_snapshot is not None:
                claim_kwargs["quota_snapshot"] = quota_snapshot
            allowed, reason = _smart_router.try_claim_maintenance(model_label, **claim_kwargs)
        except Exception:
            allowed, reason = True, "ok"
        if not allowed:
            return False, "", 0.0, f"deferred:{reason}"

    oc_bin = str(OPENCODE_BIN) if OPENCODE_BIN.exists() else "opencode"
    t0 = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="free-router-qualify-opencode-") as iso_root:
            iso_data = os.path.join(iso_root, "data")
            iso_state = os.path.join(iso_root, "state")
            iso_config = os.path.join(iso_root, "config")
            os.makedirs(iso_data, mode=0o700, exist_ok=True)
            os.makedirs(iso_state, mode=0o700, exist_ok=True)
            os.makedirs(iso_config, mode=0o700, exist_ok=True)
            child_env = _build_isolated_opencode_env(iso_data, iso_state, iso_config=iso_config)
            proc = subprocess.run(
                [oc_bin, "run", "--standalone", "--archived", "-m", model_label, prompt],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                cwd=iso_root,
                env=child_env,
            )
        lat = round(time.monotonic() - t0, 2)
        out = (proc.stdout or "").strip()
        err_text = (proc.stderr or "").strip()
        if proc.returncode != 0:
            tag = _classify_cli_err(err_text or out)
            return False, "", lat, tag
        if not out:
            return False, "", lat, "empty_response"
        if ds_bench.is_upstream_banner(out):
            return False, "", lat, "upstream_banner"
        return True, out, lat, ""
    except subprocess.TimeoutExpired:
        return False, "", round(time.monotonic() - t0, 2), "timeout"
    except Exception as exc:
        return False, "", round(time.monotonic() - t0, 2), f"cli_err:{type(exc).__name__}"


_CLI_HTTP_CODE_RE = re.compile(
    r"(?:\bhttp(?:/\d(?:\.\d)?)?[ _/:-]+|\bstatus(?:\s+code)?\s*[:=]?\s*|\berror\s*[:=(]?\s*)"
    r"(400|401|402|404|429|500|502|503|504)\b"
    r"|\b(400|401|402|404|429|500|502|503|504)\s+(?:bad\s+request|unauthorized|payment\s+required|"
    r"not\s+found|too\s+many\s+requests|internal\s+server\s+error|bad\s+gateway|service\s+unavailable|"
    r"gateway\s+timeout)\b",
    re.IGNORECASE,
)


def _invoke_opencode_prompt(
    model_label: str,
    prompt: str,
    *,
    timeout: int,
    enforce_budget: bool,
    state_path: Path | None,
    lock_path: Path | None,
    quota_snapshot: dict[str, Any] | None,
) -> tuple[bool, str, float, str]:
    """Call `_run_opencode_prompt` preserving legacy 3-arg call parity.

    When every budget-related argument is left at its default the call is made
    with only the positional model/prompt plus `timeout`, so existing mocks of
    `_run_opencode_prompt(label, prompt, timeout=...)` keep working.
    """
    if enforce_budget is True and state_path is None and lock_path is None and quota_snapshot is None:
        return _run_opencode_prompt(model_label, prompt, timeout=timeout)
    return _run_opencode_prompt(
        model_label,
        prompt,
        timeout=timeout,
        enforce_budget=enforce_budget,
        state_path=state_path,
        lock_path=lock_path,
        quota_snapshot=quota_snapshot,
    )


def _classify_cli_err(text: str) -> str:
    low = (text or "").lower()
    m = _CLI_HTTP_CODE_RE.search(low)
    if m:
        code = m.group(1) or m.group(2)
        return f"http_{code}"
    if "not found" in low or "invalid model" in low or "unknown model" in low:
        return "http_404"
    if "rate limit" in low or "quota" in low:
        return "http_429"
    if "timeout" in low:
        return "timeout"
    return "cli_error"


def bench_opencode_model(
    model_label: str,
    timeout: int = 55,
    include_real_tasks: bool = False,
    *,
    enforce_budget: bool = True,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    quota_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run deterministic bugfix + codegen (+ optional real-task) harness against an OpenCode Zen model."""
    tasks: dict[str, dict[str, Any]] = {}
    provider_name = model_label.split("/", 1)[0] if "/" in model_label else "opencode"
    model_id = model_label.split("/", 1)[1] if "/" in model_label else model_label

    def _deferred(reason: str) -> dict[str, Any]:
        return {
            "label": model_label,
            "provider": provider_name,
            "model": model_id,
            "overall": 0.0,
            "coding": 0.0,
            "reasoning": 0.0,
            "analyze": 0.0,
            "agent": 0.0,
            "avg_latency_s": 0.0,
            "ok_tasks": 0,
            "total_tasks": 0,
            "clean_rate": 0.0,
            "tasks": tasks,
            "deferred": True,
            "defer_reason": reason,
        }

    ok, out, lat, err = _invoke_opencode_prompt(
        model_label,
        ds_bench.BUGFIX_PROMPT,
        timeout=timeout,
        enforce_budget=enforce_budget,
        state_path=state_path,
        lock_path=lock_path,
        quota_snapshot=quota_snapshot,
    )
    if not ok and str(err).startswith("deferred:"):
        return _deferred(str(err).split(":", 1)[1])
    if ok:
        code, clean = ds_bench.strip_fences(out)
        p, t, herr = ds_bench.run_python_harness(code, ds_bench.BUGFIX_HARNESS, 6)
        tasks["bugfix"] = {
            "score": round(p / t, 4),
            "passed": p,
            "total": t,
            "latency_s": lat,
            "clean": clean,
            "err": herr,
            "rtok": 0,
        }
    else:
        tasks["bugfix"] = {
            "score": 0.0,
            "passed": 0,
            "total": 6,
            "latency_s": lat,
            "clean": False,
            "err": err,
            "rtok": 0,
        }

    ok2, out2, lat2, err2 = _invoke_opencode_prompt(
        model_label,
        ds_bench.CODEGEN_PROMPT,
        timeout=timeout,
        enforce_budget=enforce_budget,
        state_path=state_path,
        lock_path=lock_path,
        quota_snapshot=quota_snapshot,
    )
    if not ok2 and str(err2).startswith("deferred:"):
        return _deferred(str(err2).split(":", 1)[1])
    if ok2:
        code2, clean2 = ds_bench.strip_fences(out2)
        p2, t2, herr2 = ds_bench.run_python_harness(code2, ds_bench.CODEGEN_HARNESS, 8)
        tasks["codegen"] = {
            "score": round(p2 / t2, 4),
            "passed": p2,
            "total": t2,
            "latency_s": lat2,
            "clean": clean2,
            "err": herr2,
            "rtok": 0,
        }
    else:
        tasks["codegen"] = {
            "score": 0.0,
            "passed": 0,
            "total": 8,
            "latency_s": lat2,
            "clean": False,
            "err": err2,
            "rtok": 0,
        }

    if include_real_tasks:
        ok3, out3, lat3, err3 = _invoke_opencode_prompt(
            model_label,
            ds_bench.REAL_DIFF_REVIEW_PROMPT,
            timeout=timeout,
            enforce_budget=enforce_budget,
            state_path=state_path,
            lock_path=lock_path,
            quota_snapshot=quota_snapshot,
        )
        if not ok3 and str(err3).startswith("deferred:"):
            return _deferred(str(err3).split(":", 1)[1])
        if ok3:
            p3, t3, clean3, herr3 = ds_bench.eval_real_diff_review(out3)
            tasks["real_diff_review"] = {"score": round(p3 / t3, 4), "passed": p3, "total": t3, "latency_s": lat3, "clean": clean3, "err": herr3, "rtok": 0}
        else:
            tasks["real_diff_review"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": lat3, "clean": False, "err": err3, "rtok": 0}

        ok4, out4, lat4, err4 = _invoke_opencode_prompt(
            model_label,
            ds_bench.REAL_POLICY_FIX_PROMPT,
            timeout=timeout,
            enforce_budget=enforce_budget,
            state_path=state_path,
            lock_path=lock_path,
            quota_snapshot=quota_snapshot,
        )
        if not ok4 and str(err4).startswith("deferred:"):
            return _deferred(str(err4).split(":", 1)[1])
        if ok4:
            code4, clean4 = ds_bench.strip_fences(out4)
            p4, t4, herr4 = ds_bench.run_python_harness(code4, ds_bench.REAL_POLICY_FIX_HARNESS, 6)
            tasks["real_policy_fix"] = {"score": round(p4 / t4, 4), "passed": p4, "total": t4, "latency_s": lat4, "clean": clean4, "err": herr4, "rtok": 0}
        else:
            tasks["real_policy_fix"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": lat4, "clean": False, "err": err4, "rtok": 0}

    bg = tasks["bugfix"]["score"]
    cg = tasks["codegen"]["score"]
    coding = round(0.55 * cg + 0.45 * bg, 4)
    lats = [v["latency_s"] for v in tasks.values() if v["latency_s"] > 0]
    ok_tasks = sum(
        1
        for v in tasks.values()
        if not str(v["err"]).startswith(("http_", "timeout", "upstream_", "cli_"))
    )
    clean_cnt = sum(1 for k in ("bugfix", "codegen") if tasks[k]["clean"])
    result: dict[str, Any] = {
        "label": model_label,
        "provider": "opencode",
        "model": model_id,
        "overall": coding,
        "coding": coding,
        "reasoning": round(bg, 4),
        "analyze": coding,
        "agent": coding,
        "avg_latency_s": round(sum(lats) / len(lats), 2) if lats else 0.0,
        "ok_tasks": ok_tasks,
        "total_tasks": len(tasks),
        "clean_rate": round(clean_cnt / 2.0, 2),
        "tasks": tasks,
    }
    if include_real_tasks:
        result["real_regression"] = round(
            (tasks["real_diff_review"]["score"] + tasks["real_policy_fix"]["score"]) / 2.0,
            4,
        )
    return result


def _err_category(err: str) -> str:
    e = str(err or "")
    for prefix in HARD_HTTP_ERRS:
        if e.startswith(prefix):
            return "rejected_http"
    for prefix in TRANSIENT_ERR_PREFIXES:
        if e.startswith(prefix):
            return "retry_transient"
    return "other"


def _is_deferred_response(r: dict[str, Any] | None) -> bool:
    """True when a provider call was deferred by the interactive-quota reserve."""
    r = r or {}
    if r.get("deferred"):
        return True
    return str(r.get("err") or "").startswith("deferred:")


def _deferred_reason(r: dict[str, Any] | None) -> str:
    r = r or {}
    reason = str(r.get("defer_reason") or "").strip()
    if reason:
        return reason
    err = str(r.get("err") or "")
    if err.startswith("deferred:"):
        return err.split(":", 1)[1]
    return "maintenance_reserve"


def qualify_http_candidate(
    client: ds_bench.ProviderClient,
    model_id: str,
) -> tuple[str, str, dict[str, Any] | None]:
    """Two-stage live qualification for an unconfigured HTTP candidate.

    Stage 1 runs `bugfix` (1 call) to cheaply reject fake-free 402/400/404,
    transient 429/5xx, or broken models. Only models passing bugfix >= 50%
    proceed to the remaining 3 benchmark tasks.
    Returns (verdict, reason, full_bench_result_or_none).
    """
    r = ds_bench._call_with_reasoning_rescue(client, model_id, ds_bench.BUGFIX_PROMPT, 3072)
    if _is_deferred_response(r):
        return "deferred", _deferred_reason(r), None
    if not r["ok"]:
        err = str(r["err"] or "error")
        cat = _err_category(err)
        verdict = cat if cat in ("rejected_http", "retry_transient") else "retry_transient"
        return verdict, err, None

    content = r["msg"].get("content") or ""
    if not content.strip() and ds_bench._reasoning_text(r["msg"]):
        return "rejected_quality", "reasoning_exhausted_on_bugfix", None

    code, clean = ds_bench.strip_fences(content)
    p, t, herr = ds_bench.run_python_harness(code, ds_bench.BUGFIX_HARNESS, 6)
    bg_score = round(p / t, 4)
    if bg_score < 0.5:
        return "rejected_quality", f"bugfix_{p}/{t}:{herr[:60]}", None

    # Stage 2: run remaining 3 tasks (codegen, json_analyze, tools) so we get a complete profile
    tasks: dict[str, dict[str, Any]] = {
        "bugfix": {
            "score": bg_score,
            "passed": p,
            "total": t,
            "latency_s": r["latency_s"],
            "clean": clean,
            "err": herr,
            "rtok": ds_bench._reasoning_tokens(r["usage"]),
        }
    }

    r2 = ds_bench._call_with_reasoning_rescue(client, model_id, ds_bench.CODEGEN_PROMPT, 3072)
    if _is_deferred_response(r2):
        return "deferred", _deferred_reason(r2), None
    if r2["ok"]:
        c2 = r2["msg"].get("content") or ""
        if not c2.strip() and ds_bench._reasoning_text(r2["msg"]):
            tasks["codegen"] = {"score": 0.0, "passed": 0, "total": 8, "latency_s": r2["latency_s"], "clean": False, "err": "reasoning_exhausted", "rtok": ds_bench._reasoning_tokens(r2["usage"])}
        else:
            code2, cl2 = ds_bench.strip_fences(c2)
            p2, t2, e2 = ds_bench.run_python_harness(code2, ds_bench.CODEGEN_HARNESS, 8)
            tasks["codegen"] = {"score": round(p2 / t2, 4), "passed": p2, "total": t2, "latency_s": r2["latency_s"], "clean": cl2, "err": e2, "rtok": ds_bench._reasoning_tokens(r2["usage"])}
    else:
        tasks["codegen"] = {"score": 0.0, "passed": 0, "total": 8, "latency_s": r2["latency_s"], "clean": False, "err": r2["err"], "rtok": 0}

    # Short-circuit before spending 2 more calls if coding already failed hard
    cg_score = tasks["codegen"]["score"]
    coding_score = round(0.55 * cg_score + 0.45 * bg_score, 4)
    if not r2["ok"]:
        cat2 = _err_category(r2["err"])
        return (cat2 if cat2 in ("rejected_http", "retry_transient") else "retry_transient"), f"codegen:{r2['err']}", None
    if coding_score < MIN_QUALIFY_CODING:
        return "rejected_quality", f"coding_{coding_score*100:.0f}%_below_{MIN_QUALIFY_CODING*100:.0f}%", None

    r3 = ds_bench._call_with_reasoning_rescue(client, model_id, ds_bench.JSON_LOG_PROMPT, 2048)
    if _is_deferred_response(r3):
        return "deferred", _deferred_reason(r3), None
    if r3["ok"]:
        c3 = r3["msg"].get("content") or ""
        if not c3.strip() and ds_bench._reasoning_text(r3["msg"]):
            tasks["json_analyze"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r3["latency_s"], "clean": False, "err": "reasoning_exhausted", "rtok": ds_bench._reasoning_tokens(r3["usage"])}
        else:
            p3, t3, cl3, e3 = ds_bench.eval_json_analyze(c3)
            tasks["json_analyze"] = {"score": round(p3 / t3, 4), "passed": p3, "total": t3, "latency_s": r3["latency_s"], "clean": cl3, "err": e3, "rtok": ds_bench._reasoning_tokens(r3["usage"])}
    else:
        tasks["json_analyze"] = {"score": 0.0, "passed": 0, "total": 6, "latency_s": r3["latency_s"], "clean": False, "err": r3["err"], "rtok": 0}

    r4 = ds_bench._call_with_reasoning_rescue(client, model_id, ds_bench.TOOLS_PROMPT, 1024, tools=ds_bench.TOOLS_DEF)
    if _is_deferred_response(r4):
        return "deferred", _deferred_reason(r4), None
    if r4["ok"]:
        p4, t4, e4 = ds_bench.eval_tools(r4["msg"])
        tasks["tools"] = {"score": round(p4 / t4, 4), "passed": p4, "total": t4, "latency_s": r4["latency_s"], "clean": True, "err": e4, "rtok": ds_bench._reasoning_tokens(r4["usage"])}
    else:
        tasks["tools"] = {"score": 0.0, "passed": 0, "total": 4, "latency_s": r4["latency_s"], "clean": False, "err": r4["err"], "rtok": 0}

    ja = tasks["json_analyze"]["score"]
    tl = tasks["tools"]["score"]
    lats = [v["latency_s"] for v in tasks.values() if v["latency_s"] > 0]
    ok_tasks = sum(
        1 for v in tasks.values()
        if not str(v["err"]).startswith(("http_", "timeout", "upstream_", "URLError"))
    )
    clean_cnt = sum(1 for k in ("bugfix", "codegen", "json_analyze") if tasks[k]["clean"])
    overall = round(0.30 * cg_score + 0.30 * bg_score + 0.20 * ja + 0.20 * tl, 4)

    res = {
        "label": f"{client.name}/{model_id}",
        "provider": client.name,
        "model": model_id,
        "overall": overall,
        "coding": coding_score,
        "reasoning": round(0.60 * bg_score + 0.40 * ja, 4),
        "analyze": round(0.65 * ja + 0.35 * bg_score, 4),
        "agent": round(0.35 * tl + 0.35 * bg_score + 0.30 * cg_score, 4),
        "avg_latency_s": round(sum(lats) / len(lats), 2) if lats else 0.0,
        "ok_tasks": ok_tasks,
        "total_tasks": 4,
        "clean_rate": round(clean_cnt / 3.0, 2),
        "tasks": tasks,
    }
    if overall >= MIN_QUALIFY_OVERALL and coding_score >= MIN_QUALIFY_CODING and ok_tasks >= 3:
        return "qualified", f"overall={overall*100:.0f}% coding={coding_score*100:.0f}% lat={res['avg_latency_s']}s", res
    return "rejected_quality", f"overall={overall*100:.0f}% coding={coding_score*100:.0f}%", res


def qualify_opencode_candidate(
    model_label: str,
    timeout: int = 55,
    *,
    enforce_budget: bool = True,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    quota_snapshot: dict[str, Any] | None = None,
) -> tuple[str, str, dict[str, Any] | None]:
    """Two-stage live qualification for a new OpenCode Zen `opencode/*-free` model."""
    # Stage 1: bugfix first (short-circuits immediately on timeout/error/<50%)
    ok1, out1, lat1, err1 = _invoke_opencode_prompt(
        model_label,
        ds_bench.BUGFIX_PROMPT,
        timeout=timeout,
        enforce_budget=enforce_budget,
        state_path=state_path,
        lock_path=lock_path,
        quota_snapshot=quota_snapshot,
    )
    if not ok1 and str(err1).startswith("deferred:"):
        return "deferred", str(err1).split(":", 1)[1], None
    if not ok1:
        cat = _err_category(err1)
        return (cat if cat in ("rejected_http", "retry_transient") else "retry_transient"), err1, None
    code1, clean1 = ds_bench.strip_fences(out1)
    p1, t1, herr1 = ds_bench.run_python_harness(code1, ds_bench.BUGFIX_HARNESS, 6)
    bg = round(p1 / t1, 4)
    if bg < 0.5:
        return "rejected_quality", f"bugfix_{p1}/{t1}:{herr1[:60]}", None

    # Stage 2: codegen
    ok2, out2, lat2, err2 = _invoke_opencode_prompt(
        model_label,
        ds_bench.CODEGEN_PROMPT,
        timeout=timeout,
        enforce_budget=enforce_budget,
        state_path=state_path,
        lock_path=lock_path,
        quota_snapshot=quota_snapshot,
    )
    if not ok2 and str(err2).startswith("deferred:"):
        return "deferred", str(err2).split(":", 1)[1], None
    if not ok2:
        cat2 = _err_category(err2)
        return (cat2 if cat2 in ("rejected_http", "retry_transient") else "retry_transient"), f"codegen:{err2}", None
    code2, clean2 = ds_bench.strip_fences(out2)
    p2, t2, herr2 = ds_bench.run_python_harness(code2, ds_bench.CODEGEN_HARNESS, 8)
    cg = round(p2 / t2, 4)
    coding = round(0.55 * cg + 0.45 * bg, 4)
    avg_lat = round((lat1 + lat2) / 2.0, 2)
    provider_name = model_label.split("/", 1)[0] if "/" in model_label else "opencode"
    model_id = model_label.split("/", 1)[1] if "/" in model_label else model_label
    res = {
        "label": model_label,
        "provider": provider_name,
        "model": model_id,
        "overall": coding,
        "coding": coding,
        "reasoning": bg,
        "analyze": coding,
        "agent": coding,
        "avg_latency_s": avg_lat,
        "ok_tasks": 2,
        "total_tasks": 2,
        "clean_rate": round(((1 if clean1 else 0) + (1 if clean2 else 0)) / 2.0, 2),
        "tasks": {
            "bugfix": {"score": bg, "passed": p1, "total": t1, "latency_s": lat1, "clean": clean1, "err": herr1, "rtok": 0},
            "codegen": {"score": cg, "passed": p2, "total": t2, "latency_s": lat2, "clean": clean2, "err": herr2, "rtok": 0},
        },
    }
    if coding >= MIN_QUALIFY_CODING:
        return "qualified", f"coding={coding*100:.0f}% lat={avg_lat}s", res
    return "rejected_quality", f"coding={coding*100:.0f}%", res


def cache_ttl_for_verdict(verdict: str, reason: str = "") -> float:
    if verdict == "deferred":
        return TTL_DEFERRED_S
    if verdict == "rejected_http":
        if str(reason or "").startswith(("http_402", "http_403")):
            return 6 * 3600
        return TTL_REJECTED_HTTP_S
    if verdict == "rejected_quality":
        return TTL_REJECTED_QUALITY_S
    if verdict == "retry_transient":
        return TTL_RETRY_TRANSIENT_S
    return TTL_REJECTED_QUALITY_S
