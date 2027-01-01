#!/usr/bin/env python3
"""Zero-leak end-to-end verification for the ai-config stack.

Exit 0 iff every check is PASS or SKIP; exit 1 if any check is FAIL.
Never prints raw contents of protected secret files.
"""
from __future__ import annotations

import argparse
import ast
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

HOME = Path.home()
HOME_STR = str(HOME)
REPO_DIR = Path(__file__).resolve().parent.parent
PY_UNIT_TEST_TIMEOUT_S = 90
NODE_UNIT_TEST_TIMEOUT_S = 45
LEAK_SCAN_TIMEOUT_S = 30
_GIT_HOOK_ENV_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CEILING_DIRECTORIES",
)
SRC_DIR = REPO_DIR / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
import claude_codex_support  # noqa: E402

PROTECTED_BASENAMES = {
    "free-router.env", "service.json", ".credentials.yaml",
    "byok-secrets.json", ".netrc", ".credentials.json", "auth.json",
}
# High-volume roles stay on renewing-free / 0%-quota models.
NON_HEAVY_AGENTS = (
    "worker", "general", "explore", "vision",
    "fast", "uncensored", "summarizer", "compaction",
)
# Rare high-stakes roles may use metered OpenCode Go (eco/pro).
HIGH_STAKES_METERED_AGENTS = ("reviewer", "architect", "boss", "mega")
GO_SNAPSHOT_KEYS = (
    "mode", "rate_limited", "pace_limited", "monthly_pace_cap",
    "weekly_pace_cap", "rolling", "weekly", "monthly",
)


@dataclass
class CheckResult:
    name: str
    status: str  # PASS | FAIL | SKIP
    detail: str = ""
    errors: list[str] = field(default_factory=list)

    def add(self, msg: str) -> None:
        self.errors.append(_redact_secrets(msg))

    @property
    def final_detail(self) -> str:
        if self.errors:
            return _redact_secrets("; ".join(self.errors))
        return _redact_secrets(self.detail)


_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"Bearer\s+[A-Za-z0-9._~+/\-]{8,}", re.I), "Bearer [REDACTED]"),
    (re.compile(r"\bsk-(?:or-v1-|ant-|proj-|svcacct-)?[A-Za-z0-9_\-]{8,}", re.I), "[REDACTED]"),
    (re.compile(r"\bgsk_[A-Za-z0-9_]{8,}"), "[REDACTED]"),
    (re.compile(r"\bnvapi-[A-Za-z0-9_\-]{16,}"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{24,}"), "[REDACTED]"),
    (re.compile(r"\bAQ\.[A-Za-z0-9_\-]{20,}"), "[REDACTED]"),
    (re.compile(r"\bvck_[A-Za-z0-9_\-]{20,}"), "[REDACTED]"),
    (re.compile(r"\brqsty-sk-[A-Za-z0-9_\-]{16,}"), "[REDACTED]"),
    (re.compile(r"\bmstrl_[A-Za-z0-9_\-]{16,}"), "[REDACTED]"),
    (re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9_\-]{16,}\b"), "[REDACTED]"),
    (re.compile(r"\bghp_[A-Za-z0-9_]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgho_[A-Za-z0-9_]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{8,}"), "[REDACTED]"),
    (re.compile(r"\bxoxe-[A-Za-z0-9\-]{8,}"), "[REDACTED]"),
    (re.compile(r"((?:api[_-]?key|apikey)\s*[=:]\s*)[^\s\"',;]+", re.I), r"\1[REDACTED]"),
    (re.compile(r"((?:API_KEY)\s*[=:]\s*)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"([?&](?:key|token|api[_-]?key|access_token|auth|password)\s*[=:])[^&\s\"']+", re.I), r"\1[REDACTED]"),
    (re.compile(r"((?:key|token)\s*=\s*)[^\s\"',;&]+", re.I), r"\1[REDACTED]"),
    (re.compile(r"(Authorization\s*:\s*)[^\s\"']+", re.I), r"\1[REDACTED]"),
    (re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----"), "[REDACTED]"),
]


def _redact_secrets(text: str) -> str:
    """Mask bearer/sk/gsk/ghp/xox/apiKey/API_KEY/key=/token= secrets in *text*."""
    if not isinstance(text, str):
        text = str(text)
    out = text
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _is_protected(path: Path) -> bool:
    if path.name in PROTECTED_BASENAMES:
        return True
    parts = set(path.parts)
    return ".ssh" in parts and path.name.startswith("id_")


def _pass(name: str, detail: str = "") -> CheckResult:
    return CheckResult(name, "PASS", _redact_secrets(detail))


def _fail(name: str, errors: list[str]) -> CheckResult:
    return CheckResult(name, "FAIL", "", [_redact_secrets(e) for e in errors])


def _skip(name: str, detail: str = "") -> CheckResult:
    return CheckResult(name, "SKIP", _redact_secrets(detail))


def _sanitized_test_env() -> dict[str, str]:
    """Return os.environ without Git hook repo-override vars that could pollute temp repos."""
    return {k: v for k, v in os.environ.items() if k not in _GIT_HOOK_ENV_VARS}


_MAX_CAPTURE_BYTES = 2 * 1024 * 1024
_CAPTURE_HALF_BYTES = _MAX_CAPTURE_BYTES // 2


def _read_stream_bounded(stream: Any, limit: int = _MAX_CAPTURE_BYTES) -> str:
    """Read a binary pipe with bounded RAM, keeping head+tail on truncation."""
    if stream is None:
        return ""
    half = max(1, limit // 2)
    head = bytearray()
    tail = bytearray()
    total = 0
    chunk_size = 65536
    try:
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if len(head) < half:
                need = half - len(head)
                head.extend(chunk[:need])
                rem = chunk[need:]
                if rem:
                    tail.extend(rem)
                    if len(tail) > half:
                        del tail[:-half]
            else:
                tail.extend(chunk)
                if len(tail) > half:
                    del tail[:-half]
    finally:
        try:
            stream.close()
        except OSError:
            pass
    if total <= limit:
        return (bytes(head) + bytes(tail)).decode("utf-8", errors="replace")
    omitted = total - len(head) - len(tail)
    marker = f"\n... [truncated {omitted} bytes; cap={limit} bytes] ...\n"
    return (
        bytes(head).decode("utf-8", errors="replace")
        + marker
        + bytes(tail).decode("utf-8", errors="replace")
    )


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 300.0,
    env: dict[str, str] | None = None,
    max_output_bytes: int = _MAX_CAPTURE_BYTES,
) -> subprocess.CompletedProcess[str]:
    import threading

    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    out_box: list[str] = [""]
    err_box: list[str] = [""]

    def _drain(stream: Any, box: list[str]) -> None:
        box[0] = _read_stream_bounded(stream, limit=max_output_bytes)

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_box), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_box), daemon=True)
    t_out.start()
    t_err.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        raise subprocess.TimeoutExpired(cmd, timeout, output=out_box[0], stderr=err_box[0])
    t_out.join(timeout=5.0)
    t_err.join(timeout=5.0)
    return subprocess.CompletedProcess(cmd, rc, stdout=out_box[0], stderr=err_box[0])


def _tail(text: str, max_chars: int = 1200) -> str:
    t = _redact_secrets(text or "")
    return t[-max_chars:] if len(t) > max_chars else t


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _load_module_from_path(path: Path, mod_name: str) -> Any:
    loader = importlib.machinery.SourceFileLoader(mod_name, str(path))
    spec = importlib.util.spec_from_loader(mod_name, loader)
    if spec is None:
        raise ImportError(f"cannot create spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        loader.exec_module(mod)
    except Exception:
        sys.modules.pop(mod_name, None)
        raise
    return mod


# ---------------------------------------------------------------------------
# Check 1: unit tests
# ---------------------------------------------------------------------------

def check_unit_tests(skip: bool) -> CheckResult:
    name = "unit_tests"
    if skip:
        return _skip(name, "--skip-tests given")
    errors: list[str] = []
    tests_dir = REPO_DIR / "tests"
    if not tests_dir.is_dir():
        return _fail(name, [f"missing tests directory: {tests_dir}"])
    test_env = _sanitized_test_env()
    node_tests = sorted(tests_dir.glob("test_*.mjs"))

    def _python_unit_errors() -> list[str]:
        py_errors: list[str] = []
        try:
            r = _run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
                     cwd=REPO_DIR, timeout=PY_UNIT_TEST_TIMEOUT_S, env=test_env)
            if r.returncode != 0:
                py_errors.append(f"python unittest rc={r.returncode}: {_tail(r.stderr or r.stdout)}")
        except subprocess.TimeoutExpired:
            py_errors.append("python unittest timed out")
        except OSError as exc:
            py_errors.append(f"python unittest failed to run: {exc}")
        return py_errors

    def _node_unit_errors() -> list[str]:
        node_errors: list[str] = []
        if not node_tests:
            node_errors.append("no node tests found: tests/test_*.mjs is empty")
            return node_errors
        try:
            with tempfile.TemporaryDirectory(prefix="ai-config-verify-rg-") as rg_tmp:
                node_env = dict(test_env)
                node_env["RULE_GUARD_STATE_DIR"] = rg_tmp
                r = _run(["node", "--test", "--test-concurrency=4", *[str(p) for p in node_tests]],
                         cwd=REPO_DIR, timeout=NODE_UNIT_TEST_TIMEOUT_S, env=node_env)
            if r.returncode != 0:
                node_errors.append(f"node --test rc={r.returncode}: {_tail(r.stderr or r.stdout)}")
        except subprocess.TimeoutExpired:
            node_errors.append("node --test timed out")
        except OSError as exc:
            node_errors.append(f"node --test failed to run: {exc}")
        return node_errors

    if node_tests:
        with ThreadPoolExecutor(max_workers=2) as pool:
            py_fut = pool.submit(_python_unit_errors)
            node_fut = pool.submit(_node_unit_errors)
            errors.extend(py_fut.result())
            errors.extend(node_fut.result())
    else:
        errors.extend(_python_unit_errors())
        errors.extend(_node_unit_errors())
    return _fail(name, errors) if errors else _pass(name, "python unittest + node --test passed")


# ---------------------------------------------------------------------------
# Check 2: dashboard snapshot + UI
# ---------------------------------------------------------------------------

def check_dashboard() -> CheckResult:
    name = "dashboard_snapshot_and_ui"
    errors: list[str] = []
    server_path = HOME / ".gemini/config/plugins/free-router-dashboard/bin/dashboard-server"
    mod: Any = None
    try:
        mod = _load_module_from_path(server_path, "free_router_dashboard_server_verify")
    except Exception as exc:  # never crash main()
        return _fail(name, [f"dashboard-server import/load failed: {type(exc).__name__}: {exc}"])
    snap: Any = None
    try:
        snap = mod.build_dashboard_snapshot(refresh_quota=False)
    except Exception as exc:
        errors.append(f"build_dashboard_snapshot raised {type(exc).__name__}: {exc}")
        return _fail(name, errors)
    if not isinstance(snap, dict):
        errors.append("dashboard snapshot is not a dict")
        return _fail(name, errors)
    for key in ("providers", "models", "chains", "summary"):
        if not snap.get(key):
            errors.append(f"snapshot.{key} missing or empty")
    system_block = snap.get("system")
    if not isinstance(system_block, dict) or not isinstance(system_block.get("timers"), list):
        errors.append("snapshot.system.timers is not a list")
    providers = snap.get("providers") if isinstance(snap.get("providers"), list) else []
    prov = next((p for p in providers if isinstance(p, dict) and
                 (p.get("id") == "opencode-go" or p.get("provider") == "opencode-go")), None)
    if prov is None:
        errors.append("provider opencode-go not found in snapshot")
    else:
        lq = prov.get("live_quota")
        if isinstance(lq, dict) and lq.get("kind") == "opencode_go":
            for k in GO_SNAPSHOT_KEYS:
                if k not in lq:
                    errors.append(f"opencode-go live_quota missing key: {k}")
    ui_path = HOME / ".gemini/config/plugins/free-router-dashboard/ui/app.html"
    if not ui_path.is_file():
        errors.append(f"missing dashboard UI: {ui_path}")
    else:
        try:
            html = _read_text(ui_path)
        except OSError as exc:
            errors.append(f"cannot read dashboard UI: {exc}")
            html = ""
        m = re.search(r'<script\s+type="module"[^>]*>(.*?)</script>', html, re.S | re.I)
        if not m:
            errors.append("no <script type=\"module\"> block in dashboard UI")
        else:
            tmp_path: Path | None = None
            try:
                fd, tmp_name = tempfile.mkstemp(suffix=".mjs", prefix="dashboard-ui-")
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(m.group(1))
                try:
                    r = _run(["node", "--check", str(tmp_path)], timeout=60)
                    if r.returncode != 0:
                        errors.append(f"node --check on UI module rc={r.returncode}: {_tail(r.stderr or r.stdout)}")
                except subprocess.TimeoutExpired:
                    errors.append("node --check on UI module timed out")
                except OSError as exc:
                    errors.append(f"node --check failed to run: {exc}")
            except OSError as exc:
                errors.append(f"cannot write temp UI module: {exc}")
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
            for field in ("avg_s", "bench_latency_s", "median_latency_s", "weighted_latency_s"):
                if field in m.group(1):
                    errors.append(f"dashboard UI module references latency field: {field}")
    return _fail(name, errors) if errors else _pass(name, "snapshot shape, opencode-go quota keys, UI syntax/cleanliness OK")


# ---------------------------------------------------------------------------
# Check 3: live config invariants
# ---------------------------------------------------------------------------

def _parse_env_file(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE in memory; strip quotes and inline # comments. Never printed raw."""
    out: dict[str, str] = {}
    for raw in _read_text(path).splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] in "\"'" and val[-1] == val[0]:
            val = val[1:-1]
        else:
            # strip inline comment outside quotes (simple: ' #')
            if " #" in val:
                val = val.split(" #", 1)[0].strip()
            val = val.strip("\"'")
        if key:
            out[key] = val
    return out


def _cordis_defaults(path: Path) -> list[str]:
    """Return provider/model labels for agent-default-model and subagent defaultModel."""
    labels: list[str] = []
    text = _read_text(path)
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
    except ImportError:
        data = None
    except Exception:
        data = None
    if isinstance(data, dict):
        def walk(obj: Any, ctx: str = "") -> None:
            if isinstance(obj, dict):
                if ctx in ("agent-default-model", "defaultModel", "subagent-model-selection-settings"):
                    prov, model = obj.get("provider"), obj.get("model")
                    if isinstance(prov, str) and isinstance(model, str) and prov and model:
                        labels.append(f"{prov}/{model}")
                for k, v in obj.items():
                    walk(v, str(k))
            elif isinstance(obj, list):
                for item in obj:
                    walk(item, ctx)
        walk(data)
        if labels:
            return labels
    # Fallback block parser: track current section by known keys.
    section = ""
    prov: str | None = None
    model: str | None = None

    def flush() -> None:
        nonlocal prov, model
        if prov and model:
            labels.append(f"{prov}/{model}")
        prov = model = None

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "agent-default-model" in stripped:
            flush(); section = "agent-default-model"; continue
        if "subagent-model-selection-settings" in stripped:
            flush(); section = "subagent"; continue
        if "defaultModel" in stripped and section == "subagent":
            flush(); section = "defaultModel"; continue
        m = re.match(r"(provider|model)\s*:\s*(.+)$", stripped)
        if m and section in ("agent-default-model", "defaultModel"):
            val = m.group(2).split(" #", 1)[0].strip().strip("\"'")
            if m.group(1) == "provider":
                prov = val
            else:
                model = val
                if prov and model:
                    labels.append(f"{prov}/{model}"); prov = model = None
    flush()
    return labels


def _is_opencode_go_label(model_str: str) -> bool:
    return (model_str or "").strip().lower().startswith("opencode-go/")


def _high_stakes_model_ok(policy: Any, model_str: str) -> bool:
    """High-stakes defaults may use metered Go, but never paid OpenRouter credit."""
    if _is_opencode_go_label(model_str):
        return True
    return policy.provider_cost_bucket(model_str) == policy.BUCKET_RENEWING_FREE


def opencode_model_invariant_errors(policy: Any, oc: dict) -> list[str]:
    """Return live opencode.json default-model invariant violations."""
    errors: list[str] = []
    if isinstance(oc.get("model"), str) and oc["model"]:
        model_str = oc["model"]
        if policy.provider_cost_bucket(model_str) != policy.BUCKET_RENEWING_FREE:
            errors.append(f"opencode.json model={model_str} bucket != BUCKET_RENEWING_FREE")
    agents = oc.get("agents") if isinstance(oc.get("agents"), dict) else {}
    for role, cfg in agents.items():
        if not isinstance(cfg, dict) or not isinstance(cfg.get("model"), str) or not cfg["model"]:
            continue
        model_str = cfg["model"]
        if role in HIGH_STAKES_METERED_AGENTS:
            if not _high_stakes_model_ok(policy, model_str):
                errors.append(
                    f"opencode.json agents.{role}.model={model_str} "
                    "must be opencode-go/* or BUCKET_RENEWING_FREE"
                )
        elif policy.provider_cost_bucket(model_str) != policy.BUCKET_RENEWING_FREE:
            errors.append(
                f"opencode.json agents.{role}.model={model_str} bucket != BUCKET_RENEWING_FREE"
            )
    return errors


def _is_forbidden_infron_label(label: str) -> bool:
    """Return True if label is a non-:free Infron model or malformed/bare free slug."""
    norm = (label or "").strip().lower()
    if not norm:
        return False
    if norm.startswith("infron_paid/"):
        return True
    if norm.startswith(("infron/", "infron.ai/")):
        _, _, mid = norm.partition("/")
        mid = mid.strip()
        if (
            not mid
            or mid in ("free", "infron/free", "infron.ai/free", ":free")
            or mid.startswith("~")
            or mid.endswith("/:free")
            or not mid.endswith(":free")
        ):
            return True
    return False


def _is_openrouter_paid_label(policy: Any, label: str) -> bool:
    """Return True if label routes to paid OpenRouter credits."""
    norm = (label or "").strip().lower()
    if not norm:
        return False
    prov, sep, _ = norm.partition("/")
    if prov == "openrouter_paid":
        return True
    if prov == "openrouter" and sep:
        return policy.provider_cost_bucket(norm) == policy.BUCKET_PAID
    return False


def _env_routing_invariant_errors(policy: Any, env: dict[str, str], source_label: str) -> list[str]:
    """Validate zero Infron credits and OpenRouter paid last-resort ordering in env configs."""
    errors: list[str] = []
    for key, val in env.items():
        tokens = [t.strip() for t in val.split(",") if t.strip()]
        if not tokens:
            continue
        for tok in tokens:
            if _is_forbidden_infron_label(tok):
                errors.append(f"{source_label} {key}: forbidden non-:free Infron model {tok}")
        is_primary = (
            key == "PRIMARY_MODELS"
            or key.endswith("_PRIMARY")
            or key in ("OPENCODE_MODEL", "OPENCODE_PRIMARY_MODELS")
        )
        if is_primary:
            for tok in tokens:
                if _is_openrouter_paid_label(policy, tok):
                    errors.append(f"{source_label} {key}: forbidden openrouter_paid in primary: {tok}")
        is_chain = (
            (key.startswith("DEEPSEEK_") and key.endswith("_MODELS"))
            or key in ("DEEPSEEK_FALLBACKS", "OPENCODE_FALLBACK_MODELS")
        )
        if is_chain:
            first_paid: str | None = None
            for tok in tokens:
                if _is_openrouter_paid_label(policy, tok):
                    if first_paid is None:
                        first_paid = tok
                elif first_paid is not None and policy.provider_cost_bucket(tok) != policy.BUCKET_PAID:
                    errors.append(
                        f"{source_label} {key}: openrouter_paid ({first_paid}) appears before non-paid model ({tok})"
                    )
                    break
    return errors


def _opencode_infron_and_routing_errors(policy: Any, oc: dict[str, Any], source_label: str) -> list[str]:
    """Validate zero non-:free Infron models and no openrouter_paid in OpenCode plugin chains."""
    errors: list[str] = []
    providers = oc.get("provider") if isinstance(oc.get("provider"), dict) else {}
    if "infron_paid" in providers:
        errors.append(f"{source_label}: forbidden infron_paid provider definition")
    for pkey in ("infron", "infron.ai"):
        pcfg = providers.get(pkey)
        if isinstance(pcfg, dict) and isinstance(pcfg.get("models"), dict):
            for mid, mcfg in pcfg["models"].items():
                cand = mid if str(mid).lower().startswith(("infron/", "infron.ai/", "infron_paid/")) else f"{pkey}/{mid}"
                if _is_forbidden_infron_label(cand):
                    errors.append(f"{source_label}: forbidden non-:free Infron model {cand}")
                if isinstance(mcfg, dict) and isinstance(mcfg.get("id"), str):
                    cid = mcfg["id"]
                    cand2 = cid if cid.lower().startswith(("infron/", "infron.ai/", "infron_paid/")) else f"{pkey}/{cid}"
                    if _is_forbidden_infron_label(cand2):
                        errors.append(f"{source_label}: forbidden non-:free Infron model {cand2}")
    plugins = oc.get("plugins") if isinstance(oc.get("plugins"), list) else []
    for item in plugins:
        if isinstance(item, dict) and isinstance(item.get("options"), dict):
            chain = item["options"].get("chain")
            if isinstance(chain, list):
                for entry in chain:
                    if isinstance(entry, str) and _is_openrouter_paid_label(policy, entry):
                        errors.append(f"{source_label}: forbidden openrouter_paid in plugin chain: {entry}")

    def walk(obj: Any) -> None:
        if isinstance(obj, str):
            if not any(c.isspace() for c in obj) and _is_forbidden_infron_label(obj):
                errors.append(f"{source_label}: forbidden non-:free Infron model {obj}")
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("description", "name"):
                    continue
                walk(v)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(oc)
    return errors


def _cordis_invariant_errors(policy: Any, text: str, source_label: str) -> list[str]:
    """Validate zero non-:free Infron models and no openrouter_paid in cordis defaultModel/allowedModels."""
    errors: list[str] = []
    data: Any = None
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
    except Exception:
        data = None
    if isinstance(data, (dict, list)):
        def walk(obj: Any) -> None:
            if isinstance(obj, str):
                if not any(c.isspace() for c in obj) and _is_forbidden_infron_label(obj):
                    errors.append(f"{source_label}: forbidden non-:free Infron model {obj}")
            elif isinstance(obj, dict):
                providers = obj.get("providers")
                if isinstance(providers, dict):
                    for prov_key, prov_cfg in providers.items():
                        pkey = str(prov_key).strip().lower()
                        if pkey == "infron_paid":
                            errors.append(f"{source_label}: forbidden infron_paid provider")
                        if pkey in ("infron", "infron.ai", "infron_paid") and isinstance(prov_cfg, dict):
                            for m in (prov_cfg.get("models") or []):
                                mid = m.get("id") if isinstance(m, dict) else (m if isinstance(m, str) else None)
                                if isinstance(mid, str) and _is_forbidden_infron_label(f"{pkey}/{mid}"):
                                    errors.append(f"{source_label}: forbidden non-:free Infron model {pkey}/{mid}")
                prov = obj.get("provider")
                model = obj.get("model")
                if isinstance(prov, str) and isinstance(model, str) and prov.strip() and model.strip():
                    lbl = f"{prov.strip()}/{model.strip()}"
                    if _is_forbidden_infron_label(lbl):
                        errors.append(f"{source_label}: forbidden non-:free Infron model {lbl}")
                sec_id = obj.get("id")
                cfg = obj.get("config")
                if sec_id == "agent-default-model" and isinstance(cfg, dict):
                    p2, m2 = cfg.get("provider"), cfg.get("model")
                    if isinstance(p2, str) and isinstance(m2, str) and p2.strip() and m2.strip():
                        lbl = f"{p2.strip()}/{m2.strip()}"
                        if _is_openrouter_paid_label(policy, lbl):
                            errors.append(f"{source_label}: forbidden openrouter_paid in agent-default-model: {lbl}")
                if sec_id == "subagent-model-selection-settings" and isinstance(cfg, dict):
                    dm = cfg.get("defaultModel")
                    if isinstance(dm, dict) and isinstance(dm.get("provider"), str) and isinstance(dm.get("model"), str):
                        lbl = f"{dm['provider'].strip()}/{dm['model'].strip()}"
                        if _is_openrouter_paid_label(policy, lbl):
                            errors.append(f"{source_label}: forbidden openrouter_paid in defaultModel: {lbl}")
                    for am in (cfg.get("allowedModels") or []):
                        if isinstance(am, dict) and isinstance(am.get("provider"), str) and isinstance(am.get("model"), str):
                            lbl = f"{am['provider'].strip()}/{am['model'].strip()}"
                            if _is_openrouter_paid_label(policy, lbl):
                                errors.append(f"{source_label}: forbidden openrouter_paid in allowedModels: {lbl}")
                for v in obj.values():
                    walk(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item)

        walk(data)
        return errors

    # Fallback text scanner when PyYAML is unavailable.
    in_restricted = False
    in_infron_models = False
    prov_cur: str | None = None
    for raw in text.splitlines():
        code = raw.split(" #", 1)[0]
        stripped = code.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- id:"):
            sec_name = stripped.split(":", 1)[1].strip().strip("\"'")
            in_restricted = sec_name in ("agent-default-model", "subagent-model-selection-settings")
            in_infron_models = False
            prov_cur = None
        if re.match(r"^(infron|infron\.ai|infron_paid)\s*:\s*$", stripped, re.I):
            in_infron_models = True
        elif in_infron_models and re.match(r"^[a-z0-9_.-]+\s*:\s*$", stripped, re.I) and not stripped.startswith(("models:", "compat:")):
            in_infron_models = False
        if in_infron_models:
            m_id = re.match(r"^-\s*id\s*:\s*(.+)$", stripped)
            if m_id:
                mid = m_id.group(1).strip().strip("\"'")
                if _is_forbidden_infron_label(f"infron/{mid}"):
                    errors.append(f"{source_label}: forbidden non-:free Infron model infron/{mid}")
        for tok in stripped.split():
            if _is_forbidden_infron_label(tok.strip("\"',[]")):
                errors.append(f"{source_label}: forbidden non-:free Infron model {tok}")
        m_pm = re.match(r"^-?\s*(provider|model)\s*:\s*(.+)$", stripped)
        if m_pm:
            k_pm, v_pm = m_pm.group(1), m_pm.group(2).strip().strip("\"'")
            if k_pm == "provider":
                prov_cur = v_pm
            elif prov_cur:
                lbl = f"{prov_cur}/{v_pm}"
                if _is_forbidden_infron_label(lbl):
                    errors.append(f"{source_label}: forbidden non-:free Infron model {lbl}")
                if in_restricted and _is_openrouter_paid_label(policy, lbl):
                    errors.append(f"{source_label}: forbidden openrouter_paid in restricted cordis settings: {lbl}")
                prov_cur = None
    return errors


def _dynamic_routes_infron_errors(obj: Any, source_label: str) -> list[str]:
    """Validate zero non-:free Infron models anywhere in dynamic-routes.json."""
    errors: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, str):
            if not any(c.isspace() for c in node) and _is_forbidden_infron_label(node):
                errors.append(f"{source_label}: forbidden non-:free Infron model {node}")
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and not any(c.isspace() for c in k) and _is_forbidden_infron_label(k):
                    errors.append(f"{source_label}: forbidden non-:free Infron model key {k}")
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return errors


def check_live_config(policy: Any, quota: Any) -> CheckResult:
    name = "live_config_invariants"
    errors: list[str] = []
    q_snap: Any = None
    # --- free-router.env: primaries must not contain metered opencode-go
    env_path = HOME / ".gemini/config/free-router.env"
    if not env_path.is_file():
        errors.append(f"missing live free-router.env: {env_path}")
    else:
        try:
            env = _parse_env_file(env_path)
        except OSError as exc:
            errors.append(f"cannot read free-router.env: {exc}"); env = {}
        primary_keys = [k for k in env if k == "PRIMARY_MODELS" or k.endswith("_PRIMARY")]
        if not primary_keys:
            errors.append("free-router.env: zero *_PRIMARY / PRIMARY_MODELS keys found")
        for key in primary_keys:
            for label in (p.strip() for p in env.get(key, "").split(",") if p.strip()):
                if label.lower().startswith("opencode-go/") and not policy.is_go_off_quota(label):
                    errors.append(f"free-router.env {key}: metered Go model in primary: {label}")
        errors.extend(_env_routing_invariant_errors(policy, env, "free-router.env"))
    env_tpl_path = REPO_DIR / "free-router" / "free-router.env.template"
    if env_tpl_path.is_file():
        try:
            tpl_env = _parse_env_file(env_tpl_path)
            errors.extend(_env_routing_invariant_errors(policy, tpl_env, "free-router.env.template"))
        except OSError as exc:
            errors.append(f"cannot read free-router.env.template: {exc}")
    # --- opencode.json: default + high-volume agents must be RENEWING_FREE;
    # high-stakes agents may use metered opencode-go/* but never paid OpenRouter.
    oc_path = HOME / ".config/opencode/opencode.json"
    if not oc_path.is_file():
        errors.append(f"missing live opencode.json: {oc_path}")
    else:
        try:
            oc = json.loads(_read_text(oc_path))
            if not isinstance(oc, dict):
                raise ValueError("top level is not an object")
        except Exception as exc:
            errors.append(f"opencode.json corrupt/unparseable: {exc}"); oc = {}
        errors.extend(opencode_model_invariant_errors(policy, oc))
        errors.extend(_opencode_infron_and_routing_errors(policy, oc, "opencode.json"))
    oc_tpl_path = REPO_DIR / "opencode" / "opencode.json.template"
    if oc_tpl_path.is_file():
        try:
            tpl_oc = json.loads(_read_text(oc_tpl_path))
            if not isinstance(tpl_oc, dict):
                raise ValueError("top level is not an object")
            errors.extend(f"opencode.json.template: {e}" for e in opencode_model_invariant_errors(policy, tpl_oc))
            errors.extend(_opencode_infron_and_routing_errors(policy, tpl_oc, "opencode.json.template"))
        except Exception as exc:
            errors.append(f"opencode.json.template corrupt/unparseable: {exc}")
    # --- cordis.patch.yml (optional): defaults must be RENEWING/SECONDARY free
    cordis_path = HOME / ".dsh/profiles/desktop/cordis.patch.yml"
    if cordis_path.is_file():
        try:
            cordis_txt = _read_text(cordis_path)
            labels = _cordis_defaults(cordis_path)
        except Exception as exc:
            errors.append(f"cordis.patch.yml unparseable: {exc}"); labels = []; cordis_txt = ""
        if not labels:
            errors.append("cordis.patch.yml: no agent-default-model/subagent defaultModel found")
        for lbl in labels:
            if policy.provider_cost_bucket(lbl) not in (policy.BUCKET_RENEWING_FREE, policy.BUCKET_SECONDARY_FREE):
                errors.append(f"cordis.patch.yml default {lbl} in forbidden bucket (GO_ECO/GO_PRO/PAID)")
        if cordis_txt:
            errors.extend(_cordis_invariant_errors(policy, cordis_txt, "cordis.patch.yml"))
    cordis_tpl_path = REPO_DIR / "dsh" / "cordis.patch.yml.template"
    if cordis_tpl_path.is_file():
        try:
            errors.extend(_cordis_invariant_errors(policy, _read_text(cordis_tpl_path), "cordis.patch.yml.template"))
        except Exception as exc:
            errors.append(f"cordis.patch.yml.template unparseable: {exc}")
    # --- quota-state.json + pacing
    q_path = HOME / ".gemini/config/free-router/quota-state.json"
    if not q_path.is_file():
        errors.append(f"missing quota-state.json: {q_path}")
    else:
        try:
            q_snap = json.loads(_read_text(q_path))
            if not isinstance(q_snap, dict):
                raise ValueError("top level is not an object")
        except Exception as exc:
            errors.append(f"quota-state.json corrupt/unparseable: {exc}"); q_snap = {}
        go = q_snap.get("opencode_go") if isinstance(q_snap, dict) else None
        if not isinstance(go, dict) or not go:
            errors.append("quota-state.json: opencode_go dict missing/empty")
        else:
            for k in GO_SNAPSHOT_KEYS + ("fetched_at",):
                if k not in go:
                    errors.append(f"quota-state.json opencode_go missing key: {k}")
            try:
                now_ts = float(go.get("fetched_at") or 0.0)
            except (TypeError, ValueError):
                now_ts = 0.0; errors.append("quota-state.json opencode_go.fetched_at is not numeric")
            try:
                p_free = quota.get_provider_pacing(q_snap, "opencode-go", "opencode-go/beam-contributor", now=now_ts)
                if not (p_free.get("mode") == "normal" and p_free.get("demote_primary") is False and p_free.get("rank") == 0):
                    errors.append(f"off-quota Go pacing wrong: mode={p_free.get('mode')} demote={p_free.get('demote_primary')} rank={p_free.get('rank')}")
            except Exception as exc:
                errors.append(f"quota.get_provider_pacing(off-quota) raised: {exc}")
            def _pct(win: Any) -> float | None:
                if isinstance(win, dict):
                    try:
                        val = win.get("percent")
                        return float(val) if val is not None else None
                    except (TypeError, ValueError):
                        return None
                return None

            def _hours_left(win: Any) -> float | None:
                if isinstance(win, dict):
                    hl = win.get("hours_left")
                    if hl is not None:
                        try:
                            return float(hl)
                        except (TypeError, ValueError):
                            pass
                    rt = win.get("reset_ts")
                    if rt is not None and now_ts > 0.0:
                        try:
                            return max(0.0, (float(rt) - now_ts) / 3600.0)
                        except (TypeError, ValueError):
                            pass
                return None

            def _is_win_rl(win: Any) -> bool:
                if not isinstance(win, dict):
                    return False
                if str(win.get("status") or "").lower() == "rate-limited":
                    return True
                p = _pct(win)
                return p is not None and p >= 98.0

            m_win, w_win, r_win = go.get("monthly"), go.get("weekly"), go.get("rolling")
            m_pct, w_pct, r_pct = _pct(m_win), _pct(w_win), _pct(r_win)
            m_h, w_h, r_h = _hours_left(m_win), _hours_left(w_win), _hours_left(r_win)
            m_cap, w_cap = go.get("monthly_pace_cap"), go.get("weekly_pace_cap")
            rate_limited = bool(go.get("rate_limited")) or any(_is_win_rl(w) for w in (r_win, w_win, m_win))
            rolling_conserve_pct = float(getattr(policy, "GO_ROLLING_CONSERVE_PCT", 80.0))
            weekly_hard_pct = float(getattr(policy, "GO_WEEKLY_HARD_CONSERVE_PCT", 93.0))
            monthly_hard_pct = float(getattr(policy, "GO_MONTHLY_HARD_CONSERVE_PCT", 95.0))
            monthly_cycle_h = float(getattr(policy, "GO_MONTHLY_CYCLE_HOURS", 720.0))

            hard_conserve_win = (
                (r_pct is not None and r_pct >= rolling_conserve_pct and (r_h is None or r_h > 1.0))
                or (w_pct is not None and w_pct >= weekly_hard_pct and (w_h is None or w_h > 12.0))
                or (
                    m_pct is not None
                    and (
                        (m_pct >= monthly_hard_pct and (m_h is None or m_h > 36.0))
                        or (m_pct >= 90.0 and (m_h is None or m_h > 72.0))
                    )
                )
            )
            # monthly_pace_cap / weekly_pace_cap are rounded to 1 decimal place (±0.05)
            # after quota.py compares against the unrounded float.
            m_def_over = m_pct is not None and isinstance(m_cap, (int, float)) and m_pct > float(m_cap) + 0.05
            m_poss_over = m_pct is not None and isinstance(m_cap, (int, float)) and m_pct >= float(m_cap) - 0.05
            w_def_over = w_pct is not None and isinstance(w_cap, (int, float)) and w_pct > float(w_cap) + 0.05
            w_poss_over = w_pct is not None and isinstance(w_cap, (int, float)) and w_pct >= float(w_cap) - 0.05

            m_days_left = (m_h / 24.0) if m_h is not None else None
            m_rem = (100.0 - m_pct) if m_pct is not None else None
            m_elapsed_pct = (
                max(0.0, min(100.0, (1.0 - (m_h / monthly_cycle_h)) * 100.0))
                if m_h is not None else None
            )
            sustainable_base = (
                not rate_limited
                and not hard_conserve_win
                and m_pct is not None
                and m_pct < 85.0
                and m_days_left is not None
                and m_days_left >= 2.0
                and m_rem is not None
                and (m_rem / m_days_left) >= 2.2
                and (r_pct is None or r_pct < 70.0)
            )
            definitely_sustainable = sustainable_base and (
                not isinstance(w_cap, (int, float))
                or (w_pct is not None and w_pct <= float(w_cap) - 0.05)
            )
            possibly_sustainable = sustainable_base and (
                not isinstance(w_cap, (int, float))
                or (w_pct is not None and w_pct <= float(w_cap) + 0.05)
            )
            definitely_early_spike = (
                m_elapsed_pct is not None and m_elapsed_pct < 9.95 and m_pct is not None and m_pct > 20.0
            )
            possibly_early_spike = (
                m_elapsed_pct is not None and m_elapsed_pct <= 10.05 and m_pct is not None and m_pct > 20.0
            )

            definitely_hard_pace = (not rate_limited) and (
                hard_conserve_win
                or w_def_over
                or (m_def_over and not possibly_sustainable)
            )
            possibly_hard_pace = (not rate_limited) and (
                hard_conserve_win
                or w_poss_over
                or (m_poss_over and not definitely_sustainable)
            )

            if definitely_hard_pace or (possibly_hard_pace and go.get("pace_limited") is True):
                if go.get("pace_limited") is not True:
                    errors.append("over pace cap without sustainable budget but pace_limited is not True")
                if go.get("mode") != "conserve":
                    errors.append("over pace cap without sustainable budget but mode != conserve")
                try:
                    p_m = quota.get_provider_pacing(q_snap, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=now_ts)
                    if not (p_m.get("demote_primary") is True and isinstance(p_m.get("rank"), (int, float)) and p_m["rank"] >= 2):
                        errors.append(f"over-cap metered pacing wrong: demote={p_m.get('demote_primary')} rank={p_m.get('rank')}")
                except Exception as exc:
                    errors.append(f"quota.get_provider_pacing(metered) raised: {exc}")
            elif (m_def_over or (m_poss_over and not rate_limited)) and definitely_sustainable:
                if go.get("pace_limited") is not False:
                    errors.append("sustainable monthly Go budget should keep pace_limited False")
                if definitely_early_spike:
                    if go.get("mode") != "conserve":
                        errors.append("early-cycle Go spike should emit soft conserve mode")
                    try:
                        p_m = quota.get_provider_pacing(q_snap, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=now_ts)
                        if not (p_m.get("mode") == "conserve" and p_m.get("demote_primary") is False and p_m.get("rank") == 1):
                            errors.append(
                                f"early-cycle Go spike pacing wrong: mode={p_m.get('mode')} demote={p_m.get('demote_primary')} rank={p_m.get('rank')}"
                            )
                    except Exception as exc:
                        errors.append(f"quota.get_provider_pacing(early-spike) raised: {exc}")
                elif not possibly_early_spike:
                    if go.get("mode") == "conserve":
                        errors.append("sustainable non-spike Go budget should not be in conserve mode")
                    try:
                        p_m = quota.get_provider_pacing(q_snap, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=now_ts)
                        if p_m.get("demote_primary") is not False:
                            errors.append(f"sustainable Go budget should not demote primary: demote={p_m.get('demote_primary')}")
                    except Exception as exc:
                        errors.append(f"quota.get_provider_pacing(sustainable) raised: {exc}")
            elif not possibly_hard_pace and not rate_limited:
                if go.get("pace_limited") is not False:
                    errors.append("under pace caps but pace_limited is not False")
    # --- dynamic-routes.json: must exist and contain populated live pools
    dr_path = HOME / ".gemini/config/free-router/dynamic-routes.json"
    if not dr_path.is_file():
        errors.append(f"missing dynamic-routes.json: {dr_path}")
    else:
        dr: dict[str, Any] | None = None
        try:
            parsed_dr = json.loads(_read_text(dr_path))
            if not isinstance(parsed_dr, dict):
                raise ValueError("top level is not an object")
            dr = parsed_dr
        except Exception as exc:
            errors.append(f"dynamic-routes.json corrupt/unparseable: {exc}")
        if dr is not None:
            free_routes = dr.get("free_routes")
            if not isinstance(free_routes, list) or not free_routes:
                errors.append("dynamic-routes.json: free_routes missing or empty")
            builtin_defaults = dr.get("builtin_agent_defaults")
            if not isinstance(builtin_defaults, dict) or not builtin_defaults:
                errors.append("dynamic-routes.json: builtin_agent_defaults missing or empty")
            elif any(v is None or not str(v).strip() for v in builtin_defaults.values()):
                errors.append("dynamic-routes.json: builtin_agent_defaults contains empty/null model")
            go_active_cfg = isinstance(q_snap.get("opencode_go") if isinstance(q_snap, dict) else None, dict) and bool(
                (q_snap.get("opencode_go") or {}) if isinstance(q_snap, dict) else False
            )
            if go_active_cfg:
                has_go_pool = any(
                    isinstance(dr.get(k), list) and len(dr[k]) > 0
                    for k in ("go_off_quota", "go_eco", "go_pro")
                )
                if not has_go_pool:
                    errors.append("dynamic-routes.json: all Go pools (go_off_quota/go_eco/go_pro) are empty while Go is active")
            errors.extend(_dynamic_routes_infron_errors(dr, "dynamic-routes.json"))
    dr_tpl_path = REPO_DIR / "free-router" / "dynamic-routes.json"
    if dr_tpl_path.is_file():
        try:
            tpl_dr = json.loads(_read_text(dr_tpl_path))
            errors.extend(_dynamic_routes_infron_errors(tpl_dr, "free-router/dynamic-routes.json"))
        except Exception as exc:
            errors.append(f"free-router/dynamic-routes.json corrupt/unparseable: {exc}")

    t3_settings = HOME / ".t3/userdata/settings.json"
    t3_managed_path = REPO_DIR / "t3-code/settings.managed.json"
    t3_managed = None
    if t3_managed_path.is_file():
        try:
            t3_managed = json.loads(t3_managed_path.read_text(encoding="utf-8"))
            if not isinstance(t3_managed, dict):
                t3_managed = None
        except Exception:
            t3_managed = None
    if t3_settings.is_file():
        try:
            t3_cfg = json.loads(t3_settings.read_text(encoding="utf-8"))
            if not isinstance(t3_cfg, dict):
                errors.append("~/.t3/userdata/settings.json root is not a JSON object")
            else:
                mcp = t3_cfg.get("mcpServers") or {}
                for srv in ("free-router", "codegraph"):
                    entry = mcp.get(srv)
                    if not isinstance(entry, dict) or entry.get("enabled") is False:
                        errors.append(f"~/.t3/userdata/settings.json missing or disabled mcpServers.{srv}")
                pi = t3_cfg.get("providerInstances") or {}
                for prov in ("antigravity", "opencode", "claudeAgent", "codex"):
                    pentry = pi.get(prov)
                    if not isinstance(pentry, dict) or pentry.get("enabled") is not True:
                        errors.append(f"~/.t3/userdata/settings.json providerInstances.{prov} not enabled")
                dotc = t3_cfg.get("deleteOldToolCalls")
                if not isinstance(dotc, bool):
                    errors.append("~/.t3/userdata/settings.json deleteOldToolCalls is not a boolean")
                managed_dotc = t3_managed.get("deleteOldToolCalls") if isinstance(t3_managed, dict) else None
                if managed_dotc is not None and dotc != managed_dotc:
                    errors.append(f"~/.t3/userdata/settings.json deleteOldToolCalls drift (live={dotc!r}, managed={managed_dotc!r})")
                ic = t3_cfg.get("idleCompaction")
                managed_ic = t3_managed.get("idleCompaction") if isinstance(t3_managed, dict) else None
                if managed_ic is not None:
                    if ic != managed_ic:
                        errors.append(f"~/.t3/userdata/settings.json idleCompaction drift (live={ic!r}, managed={managed_ic!r})")
                elif not isinstance(ic, str) or not ic:
                    errors.append("~/.t3/userdata/settings.json idleCompaction is not a non-empty string")
                for _sel_key in ("fallbackModelSelection",):
                    managed_sel = t3_managed.get(_sel_key) if isinstance(t3_managed, dict) else None
                    if managed_sel is not None and t3_cfg.get(_sel_key) != managed_sel:
                        errors.append(
                            f"~/.t3/userdata/settings.json {_sel_key} drift (live={t3_cfg.get(_sel_key)!r}, managed={managed_sel!r})"
                        )
        except Exception as exc:
            errors.append(f"~/.t3/userdata/settings.json corrupt/unparseable: {exc}")

    if t3_settings.is_file():
        for _skill in ("blood-browser", "budget-models"):
            _skill_md = HOME / ".agents" / "skills" / _skill / "SKILL.md"
            if not _skill_md.is_file():
                errors.append(f"~/.agents/skills/{_skill}/SKILL.md missing")

    return _fail(name, errors) if errors else _pass(name, "live env/opencode/cordis/quota/dynamic-routes/t3-code invariants OK")


# ---------------------------------------------------------------------------
# Check 4: cross-layer rules audit
# ---------------------------------------------------------------------------

def _extract_block(text: str, start_marker: str) -> str | None:
    idx = text.find(start_marker)
    if idx < 0:
        return None
    brace = text.find("{", idx)
    if brace < 0:
        # const COMPACTION_TYPES = new Set([ ... ])
        end = text.find("]", idx)
        return text[idx:end + 1] if end >= 0 else text[idx:idx + 2000]
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[idx:i + 1]
    return text[idx:]


def _parse_systemd_sec(path: Path, key: str) -> float | None:
    if not path.is_file():
        return None
    m = re.search(
        rf"^\s*{re.escape(key)}\s*=\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|m|min|h|hr)?\s*$",
        _read_text(path),
        re.M,
    )
    if not m:
        return None
    val = float(m.group(1)); unit = (m.group(2) or "s").lower()
    mult = {"ms": 0.001, "s": 1.0, "sec": 1.0, "m": 60.0, "min": 60.0, "h": 3600.0, "hr": 3600.0}[unit]
    return val * mult


def _parse_boot_sec(path: Path) -> float | None:
    return _parse_systemd_sec(path, "OnBootSec")


def check_cross_layer() -> CheckResult:
    name = "cross_layer_rules_audit"
    errors: list[str] = []

    def req(rel: str) -> str | None:
        p = REPO_DIR / rel
        if not p.is_file():
            errors.append(f"missing required repo file: {rel}"); return None
        try:
            return _read_text(p)
        except OSError as exc:
            errors.append(f"unreadable {rel}: {exc}"); return None

    gemini = req("antigravity/GEMINI.md")
    if gemini is not None:
        if len(gemini.splitlines()) >= 40:
            errors.append("antigravity/GEMINI.md must be < 40 lines")
        if "ai-config-verify" not in gemini:
            errors.append("antigravity/GEMINI.md missing ai-config-verify")
    root_gemini_path = REPO_DIR / "GEMINI.md"
    if root_gemini_path.is_file():
        root_gemini = _read_text(root_gemini_path)
        if len(root_gemini.splitlines()) >= 40:
            errors.append("GEMINI.md must be < 40 lines")
        if "ai-config-verify" not in root_gemini:
            errors.append("GEMINI.md missing ai-config-verify")
    skill = req("antigravity/skills/swarm-routing/SKILL.md")
    if skill is not None and not any("Neon (xHigh)" in ln and "coordinator-only" in ln for ln in skill.splitlines()):
        errors.append("swarm-routing SKILL.md: 'Neon (xHigh)' + 'coordinator-only' not on same line")
    guard = req("antigravity/hooks/rule-guard.mjs")
    if guard is not None:
        head = "\n".join(guard.splitlines()[:25])
        for tok in ("> 250L", "> 200L", "> 180L", "> 150L", "> 110L", "> 45L", "> 75L", "2 per-edit", "215K"):
            if tok in head:
                errors.append(f"rule-guard.mjs first 25 lines contain stale token: {tok}")
        body = _extract_block(guard, "function handleInvokeSubagentGuard")
        if body is None:
            errors.append("rule-guard.mjs: handleInvokeSubagentGuard not found")
        else:
            if "flash_lite" not in body:
                errors.append("handleInvokeSubagentGuard missing flash_lite")
            if "flash" not in body:
                errors.append("handleInvokeSubagentGuard missing flash")
            if "Helium/Neon" in body:
                errors.append("handleInvokeSubagentGuard must NOT mention Helium/Neon")
        comp = _extract_block(guard, "const COMPACTION_TYPES")
        if comp is None:
            errors.append("rule-guard.mjs: COMPACTION_TYPES block not found")
        elif "CHECKPOINT" in comp or "SUMMARY" in comp:
            errors.append("COMPACTION_TYPES must NOT contain CHECKPOINT or SUMMARY")
        hascap = next((ln for ln in guard.splitlines() if "const hasCap =" in ln), None)
        if hascap is None:
            errors.append("rule-guard.mjs: 'const hasCap =' line not found")
        elif "140k" in hascap or "140,000" in hascap:
            errors.append("hasCap line must NOT contain 140k / 140,000")
        if "200_000" not in guard:
            errors.append("rule-guard.mjs missing 200_000 in context bucket ladder")
        if "230_000" not in guard:
            errors.append("rule-guard.mjs missing 230_000 in context bucket ladder")
    agy = req("antigravity/agy-guard.json")
    if agy is not None:
        try:
            parsed = json.loads(agy)
            if parsed.get("contextCapTokens") != 200000:
                errors.append("agy-guard.json contextCapTokens != 200000")
            if parsed.get("contextCapMidTurnTokens") != 230000:
                errors.append("agy-guard.json contextCapMidTurnTokens != 230000")
        except Exception as exc:
            errors.append(f"agy-guard.json unparseable: {exc}")
    shell = req("antigravity/hooks/rule-guard-shell.mjs")
    if shell is not None:
        if "buildProtectedSecretCmdRe" not in shell:
            errors.append("rule-guard-shell.mjs missing buildProtectedSecretCmdRe")
        if "PROTECTED_SECRET_CMD_RE = buildProtectedSecretCmdRe(" not in shell:
            errors.append("rule-guard-shell.mjs missing PROTECTED_SECRET_CMD_RE assignment")
        fn_body = _extract_block(shell, "function buildProtectedSecretCmdRe")
        assign = next((ln for ln in shell.splitlines() if "PROTECTED_SECRET_CMD_RE = buildProtectedSecretCmdRe(" in ln), "")
        combined = (fn_body or "") + assign
        if r"free-router\.env" in combined:
            errors.append(r"rule-guard-shell.mjs must NOT hardcode free-router\.env in builder/assignment")
    fr_boot = _parse_boot_sec(REPO_DIR / "free-router/systemd/free-router-sync.timer")
    ai_boot = _parse_boot_sec(REPO_DIR / "systemd/ai-config-sync.timer")
    bench_timer_path = REPO_DIR / "free-router/systemd/free-router-bench.timer"
    if fr_boot is None:
        errors.append("free-router-sync.timer OnBootSec missing/unparseable")
    if ai_boot is None:
        errors.append("ai-config-sync.timer OnBootSec missing/unparseable")
    if fr_boot is not None and ai_boot is not None and (ai_boot - fr_boot) < 900:
        errors.append(f"timer stagger <900s: ai={ai_boot}s free-router={fr_boot}s diff={ai_boot-fr_boot}s")
    if not bench_timer_path.is_file():
        errors.append("free-router-bench.timer missing")
    else:
        bench_text = _read_text(bench_timer_path)
        bench_boot = _parse_boot_sec(bench_timer_path)
        if bench_boot is not None:
            for label, other in (("free-router-sync", fr_boot), ("ai-config-sync", ai_boot)):
                if other is not None and abs(bench_boot - other) < 900:
                    errors.append(f"timer stagger <900s: bench={bench_boot}s {label}={other}s diff={abs(bench_boot-other)}s")
        cal_match = re.search(r"^\s*OnCalendar\s*=\s*(.+)$", bench_text, re.M)
        if not cal_match:
            errors.append("free-router-bench.timer OnCalendar missing/unparseable")
        else:
            time_match = re.search(r"(\d{2}):(\d{2})(?::\d{2})?\s*$", cal_match.group(1))
            if not time_match:
                errors.append(f"free-router-bench.timer OnCalendar time unparseable: {cal_match.group(1).strip()}")
            else:
                bench_min = int(time_match.group(1)) * 60 + int(time_match.group(2))
                for tname, tpath in (
                    ("free-router-sync", REPO_DIR / "free-router/systemd/free-router-sync.timer"),
                    ("ai-config-sync", REPO_DIR / "systemd/ai-config-sync.timer"),
                ):
                    if not tpath.is_file():
                        continue
                    om = re.search(r"^\s*OnCalendar\s*=.*?([0-9,]+):(\d{2})(?::\d{2})?\s*$", _read_text(tpath), re.M)
                    if om:
                        target_m = int(om.group(2))
                        for h_str in om.group(1).split(","):
                            if h_str.isdigit():
                                other_min = int(h_str) * 60 + target_m
                                diff = min(abs(bench_min - other_min), 1440 - abs(bench_min - other_min))
                                if diff < 15:
                                    errors.append(
                                        f"timer OnCalendar stagger <15m: free-router-bench vs {tname} (diff={diff}m)"
                                    )
    devtools_timer_path = REPO_DIR / "systemd/ai-config-devtools-update.timer"
    if not devtools_timer_path.is_file():
        errors.append("ai-config-devtools-update.timer missing")
    else:
        devtools_text = _read_text(devtools_timer_path)
        dt_cal = re.search(r"^\s*OnCalendar\s*=\s*(.+)$", devtools_text, re.M)
        if not dt_cal:
            errors.append("ai-config-devtools-update.timer OnCalendar missing/unparseable")
        else:
            dt_time_match = re.search(r"(\d{2}):(\d{2})(?::\d{2})?\s*$", dt_cal.group(1))
            if not dt_time_match:
                errors.append(f"ai-config-devtools-update.timer OnCalendar time unparseable: {dt_cal.group(1).strip()}")
            else:
                devtools_min = int(dt_time_match.group(1)) * 60 + int(dt_time_match.group(2))
                for tname, tpath in (
                    ("free-router-sync", REPO_DIR / "free-router/systemd/free-router-sync.timer"),
                    ("ai-config-sync", REPO_DIR / "systemd/ai-config-sync.timer"),
                    ("free-router-bench", REPO_DIR / "free-router/systemd/free-router-bench.timer"),
                ):
                    if not tpath.is_file():
                        continue
                    om = re.search(r"^\s*OnCalendar\s*=.*?([0-9,]+):(\d{2})(?::\d{2})?\s*$", _read_text(tpath), re.M)
                    if om:
                        target_m = int(om.group(2))
                        for h_str in om.group(1).split(","):
                            if h_str.isdigit():
                                other_min = int(h_str) * 60 + target_m
                                diff = min(abs(devtools_min - other_min), 1440 - abs(devtools_min - other_min))
                                if diff < 15:
                                    errors.append(
                                        f"timer OnCalendar stagger <15m: ai-config-devtools-update vs {tname} (diff={diff}m)"
                                    )
    # opencode template agents vs routes.ts BUILTIN_AGENT_DEFAULTS
    tmpl_raw = req("opencode/opencode.json.template")
    routes = req("opencode/plugins/subagent-model-guard/routes.ts")
    if tmpl_raw is not None and routes is not None:
        try:
            tmpl = json.loads(tmpl_raw)
            if not isinstance(tmpl, dict):
                raise ValueError("template not an object")
        except Exception as exc:
            errors.append(f"opencode.json.template unparseable: {exc}"); tmpl = {}
        block = _extract_block(routes, "BUILTIN_AGENT_DEFAULTS")
        if block is None:
            errors.append("routes.ts BUILTIN_AGENT_DEFAULTS not found")
        else:
            entries = re.findall(r"(\w+)\s*:\s*[\"']([^\"']+)[\"']", block)
            if not entries:
                errors.append("routes.ts BUILTIN_AGENT_DEFAULTS has no parseable entries")
            agents_t = tmpl.get("agents") if isinstance(tmpl.get("agents"), dict) else {}
            for role, model in entries:
                got = (agents_t.get(role) or {}).get("model") if isinstance(agents_t.get(role), dict) else None
                if got != model:
                    errors.append(f"agent default mismatch {role}: template={got!r} routes.ts={model!r}")
    # Push / pre-push verify / systemd TimeoutStartSec alignment & pre-push GIT_* isolation
    export_src = req("scripts/export-sync.py")
    sync_svc_path = REPO_DIR / "systemd/ai-config-sync.service"
    svc_timeout = _parse_systemd_sec(sync_svc_path, "TimeoutStartSec")
    if svc_timeout is None:
        errors.append("systemd/ai-config-sync.service TimeoutStartSec missing/unparseable")
    if export_src is not None:
        m_push = re.search(r"^\s*GIT_PUSH_TIMEOUT_S\s*=\s*(\d+(?:\.\d+)?)", export_src, re.M)
        m_pull = re.search(r"^\s*GIT_PULL_TIMEOUT_S\s*=\s*(\d+(?:\.\d+)?)", export_src, re.M)
        if not m_push or not m_pull:
            errors.append("scripts/export-sync.py missing GIT_PUSH_TIMEOUT_S or GIT_PULL_TIMEOUT_S")
        else:
            push_s = float(m_push.group(1))
            pull_s = float(m_pull.group(1))
            min_push_s = PY_UNIT_TEST_TIMEOUT_S + NODE_UNIT_TEST_TIMEOUT_S + 2 * LEAK_SCAN_TIMEOUT_S + 30
            if push_s < min_push_s:
                errors.append(
                    f"export-sync GIT_PUSH_TIMEOUT_S={push_s:g}s < verify/pre-push budget ({min_push_s:g}s)"
                )
            min_svc_s = 2 * push_s + pull_s + 60
            if svc_timeout is not None and svc_timeout < min_svc_s:
                errors.append(
                    f"ai-config-sync.service TimeoutStartSec={svc_timeout:g}s < push/rebase/retry budget ({min_svc_s:g}s)"
                )
    devtools_src = req("scripts/update-devtools.py")
    devtools_svc_path = REPO_DIR / "systemd/ai-config-devtools-update.service"
    devtools_svc_timeout = _parse_systemd_sec(devtools_svc_path, "TimeoutStartSec")
    if devtools_svc_timeout is None:
        errors.append("systemd/ai-config-devtools-update.service TimeoutStartSec missing/unparseable")
    if devtools_src is not None:
        m_dt_test = re.search(r"^\s*DEVTOOLS_TEST_TIMEOUT_S\s*=\s*(\d+(?:\.\d+)?)", devtools_src, re.M)
        m_dt_push = re.search(r"^\s*DEVTOOLS_PUSH_TIMEOUT_S\s*=\s*(\d+(?:\.\d+)?)", devtools_src, re.M)
        if not m_dt_test or not m_dt_push:
            errors.append("scripts/update-devtools.py missing DEVTOOLS_TEST_TIMEOUT_S or DEVTOOLS_PUSH_TIMEOUT_S")
        else:
            dt_test_s = float(m_dt_test.group(1))
            dt_push_s = float(m_dt_push.group(1))
            min_dt_push_s = PY_UNIT_TEST_TIMEOUT_S + NODE_UNIT_TEST_TIMEOUT_S + 2 * LEAK_SCAN_TIMEOUT_S + 30
            if dt_push_s < min_dt_push_s:
                errors.append(
                    f"update-devtools DEVTOOLS_PUSH_TIMEOUT_S={dt_push_s:g}s < verify/pre-push budget ({min_dt_push_s:g}s)"
                )
            min_dt_svc_s = dt_test_s + dt_push_s + 90
            if devtools_svc_timeout is not None and devtools_svc_timeout < min_dt_svc_s:
                errors.append(
                    f"ai-config-devtools-update.service TimeoutStartSec={devtools_svc_timeout:g}s < tests+push budget ({min_dt_svc_s:g}s)"
                )
    pre_push_src = req("git-hooks/pre-push")
    if pre_push_src is not None:
        idx_unset = pre_push_src.find("unset GIT_DIR")
        idx_verify = pre_push_src.find("verify-stack.py")
        if idx_unset < 0 or (idx_verify >= 0 and idx_unset > idx_verify):
            errors.append("git-hooks/pre-push must unset GIT_DIR before invoking verify-stack.py")
    errors.extend(claude_codex_support.check_claude_codex_cross_layer(REPO_DIR, req, run_fn=_run))
    return _fail(name, errors) if errors else _pass(name, "cross-layer rules audit OK")


# ---------------------------------------------------------------------------
# Check 5: repo <-> live parity
# ---------------------------------------------------------------------------

def _expand_home(text: str) -> str:
    return text.replace("$HOME", str(HOME))


def check_parity() -> CheckResult:
    name = "repo_live_parity"
    problems: list[str] = []

    def compare_text(src_rel: str, dst: Path, *, exec_bit: bool | None = None) -> None:
        src = REPO_DIR / src_rel
        if not src.is_file():
            problems.append(f"missing repo file: {src_rel}"); return
        if not dst.is_file():
            problems.append(f"missing live file for {src_rel}: {dst}"); return
        try:
            expected = _expand_home(_read_text(src))
            actual = _read_text(dst)
        except OSError as exc:
            problems.append(f"unreadable parity pair {src_rel}: {exc}"); return
        if expected != actual:
            problems.append(f"drift: {src_rel} -> {dst}")
        if exec_bit is True and not os.access(dst, os.X_OK):
            problems.append(f"non-executable live: {dst} (from {src_rel})")
        if exec_bit is not None and os.access(dst, os.X_OK) != os.access(src, os.X_OK):
            problems.append(f"exec-bit drift: {src_rel} -> {dst}")

    def compare_verbatim(src: Path, dst: Path, *, exec_bit: bool = False) -> None:
        rel = str(src.relative_to(REPO_DIR)) if str(src).startswith(str(REPO_DIR)) else str(src)
        if not dst.is_file():
            problems.append(f"missing live file for {rel}: {dst}"); return
        try:
            if src.read_bytes() != dst.read_bytes():
                problems.append(f"drift: {rel} -> {dst}")
        except OSError as exc:
            problems.append(f"unreadable parity pair {rel}: {exc}"); return
        if exec_bit and not os.access(dst, os.X_OK):
            problems.append(f"non-executable live: {dst} (from {rel})")

    def tree_text(src_dir_rel: str, dst_root: Path, *, exec_preserve: bool = False,
                  x_ok_match: bool = False, skip_parts: set[str] | None = None) -> None:
        src_root = REPO_DIR / src_dir_rel
        if not src_root.is_dir():
            problems.append(f"missing repo dir: {src_dir_rel}"); return
        skip_parts = skip_parts or set()
        for src in sorted(src_root.rglob("*")):
            if not src.is_file() or src.is_symlink():
                continue
            if any(p in skip_parts for p in src.parts) or src.suffix == ".pyc":
                continue
            rel = src.relative_to(src_root)
            dst = dst_root / rel
            eb: bool | None = None
            if x_ok_match:
                eb = os.access(src, os.X_OK)
            compare_text(str(src.relative_to(REPO_DIR)), dst, exec_bit=eb)
            if exec_preserve and dst.is_file() and os.access(src, os.X_OK) != os.access(dst, os.X_OK):
                problems.append(f"exec-bit drift: {src} -> {dst}")

    # Non-secret structural/key parity checks for template-merged configs (never prints secret values).
    # Run before directory loops so template drift is never truncated behind problems[:20].
    env_tmpl = REPO_DIR / "free-router/free-router.env.template"
    env_live = HOME / ".gemini/config/free-router.env"
    if env_tmpl.is_file() and env_live.is_file():
        try:
            tmpl_keys = set(_parse_env_file(env_tmpl).keys())
            live_keys = set(_parse_env_file(env_live).keys())
            missing_keys = sorted(tmpl_keys - live_keys)
            if missing_keys:
                problems.append(
                    f"template key drift: free-router.env missing {len(missing_keys)} key(s): {', '.join(missing_keys[:8])}"
                )
        except OSError as exc:
            problems.append(f"unreadable env parity pair: {exc}")

    oc_tmpl = REPO_DIR / "opencode/opencode.json.template"
    oc_live = HOME / ".config/opencode/opencode.json"
    if oc_tmpl.is_file() and oc_live.is_file():
        try:
            tmpl_obj = json.loads(_read_text(oc_tmpl))
            live_obj = json.loads(_read_text(oc_live))
            if isinstance(tmpl_obj, dict) and isinstance(live_obj, dict):
                missing_top = sorted(set(tmpl_obj.keys()) - set(live_obj.keys()))
                if missing_top:
                    problems.append(
                        f"template key drift: opencode.json missing key(s): {', '.join(missing_top[:8])}"
                    )
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"invalid opencode.json parity check: {exc}")

    for cordis_rel in ("dsh/cordis.patch.yml.template", "dsh/cordis.patch.yml"):
        cordis_tmpl = REPO_DIR / cordis_rel
        cordis_live = HOME / ".dsh/profiles/desktop/cordis.patch.yml"
        if cordis_tmpl.is_file() and cordis_live.is_file():
            try:
                tmpl_text = _read_text(cordis_tmpl)
                live_text = _read_text(cordis_live)
                if not live_text.strip():
                    problems.append(f"empty live config: {cordis_live}")
                tmpl_defs = _cordis_defaults(cordis_tmpl)
                live_defs = _cordis_defaults(cordis_live)
                if tmpl_defs and live_defs and tmpl_defs != live_defs:
                    problems.append(f"cordis.patch.yml default drift: template={tmpl_defs} vs live={live_defs}")
                for _label, _text in (("template", tmpl_text), ("live", live_text)):
                    if re.search(r"reasoningEfforts:\s*\n\s+false:\s*none", _text):
                        problems.append(f"cordis.patch.yml contains corrupted 'false: none' key in reasoningEfforts block ({_label})")
            except OSError as exc:
                problems.append(f"unreadable cordis.patch.yml: {exc}")
            break

    mcp_tmpl = REPO_DIR / "antigravity/mcp_config.free-router.json"
    mcp_live = HOME / ".gemini/config/mcp_config.json"
    if mcp_tmpl.is_file() and mcp_live.is_file():
        try:
            tmpl_mcp = json.loads(_read_text(mcp_tmpl))
            live_mcp = json.loads(_read_text(mcp_live))
            tmpl_servers = tmpl_mcp.get("mcpServers") if isinstance(tmpl_mcp, dict) else None
            live_servers = live_mcp.get("mcpServers") if isinstance(live_mcp, dict) else None
            if isinstance(tmpl_servers, dict) and isinstance(live_servers, dict):
                missing_srv = sorted(set(tmpl_servers.keys()) - set(live_servers.keys()))
                if missing_srv:
                    problems.append(
                        f"template key drift: mcp_config.json missing server(s): {', '.join(missing_srv[:8])}"
                    )
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"invalid mcp_config.json parity check: {exc}")

    compare_text("antigravity/GEMINI.md", HOME / ".gemini/config/GEMINI.md")
    compare_text("antigravity/agy-guard.json", HOME / ".gemini/config/agy-guard.json")
    compare_text("antigravity/hooks.json", HOME / ".gemini/config/hooks.json")
    tree_text("antigravity/hooks", HOME / ".gemini/config/hooks", x_ok_match=True)
    tree_text("antigravity/skills", HOME / ".gemini/config/skills", exec_preserve=True)
    tree_text("antigravity/plugins/free-router-dashboard",
              HOME / ".gemini/config/plugins/free-router-dashboard",
              x_ok_match=True, skip_parts={"__pycache__"})
    # free-router/src/*.py -> live (text-expanded; exec not required)
    fr_src = REPO_DIR / "free-router/src"
    if fr_src.is_dir():
        for src in sorted(fr_src.glob("*.py")):
            compare_text(str(src.relative_to(REPO_DIR)), HOME / ".gemini/config/free-router" / src.name)
    else:
        problems.append("missing repo dir: free-router/src")

    compare_text("free-router/bin/free-router", HOME / ".local/bin/free-router", exec_bit=True)
    compare_text("opencode/AGENTS.md", HOME / ".config/opencode/AGENTS.md")

    oc_plugins = REPO_DIR / "opencode/plugins"
    if oc_plugins.is_dir():
        for src in sorted(oc_plugins.rglob("*")):
            if not src.is_file() or src.is_symlink():
                continue
            if any(p in ("__pycache__", "node_modules", ".git") for p in src.parts) or src.suffix == ".pyc":
                continue
            compare_verbatim(src, HOME / ".config/opencode/plugins" / src.relative_to(oc_plugins))
    else:
        problems.append("missing repo dir: opencode/plugins")

    for tool in ("bg-build", "bench-run", "blood-browser", "ai-config-sync", "ai-config-verify", "ai-config-update-devtools", "agy-disk-cleanup"):
        src = REPO_DIR / "bin" / tool
        if not src.is_file():
            problems.append(f"missing repo bin: bin/{tool}")
        else:
            compare_verbatim(src, HOME / ".local/bin" / tool, exec_bit=True)

    for src_dir_rel, pattern in (("free-router/systemd", "free-router-*"), ("systemd", "ai-config-*"), ("systemd", "agy-disk-cleanup.*")):
        sdir = REPO_DIR / src_dir_rel
        if not sdir.is_dir():
            problems.append(f"missing repo dir: {src_dir_rel}")
            continue
        for unit in sorted(sdir.glob(pattern)):
            if unit.suffix in (".service", ".timer", ".path") and unit.is_file():
                compare_text(str(unit.relative_to(REPO_DIR)), HOME / ".config/systemd/user" / unit.name)

    compare_text("rtk/config.toml", HOME / ".config/rtk/config.toml")
    for hook in ("codegraph-auto-sync.sh", "post-commit", "post-merge", "post-checkout", "pre-push"):
        compare_text(f"git-hooks/{hook}", HOME / ".local/share/git-hooks" / hook, exec_bit=True)

    claude_codex_support.check_claude_codex_parity(
        REPO_DIR,
        HOME,
        expand_home_fn=_expand_home,
        compare_verbatim_fn=compare_verbatim,
        problems=problems,
    )

    t3_managed = REPO_DIR / "t3-code/settings.managed.json"
    t3_live = HOME / ".t3/userdata/settings.json"
    if t3_managed.is_file() and t3_live.is_file():
        try:
            exp_t3 = json.loads(_expand_home(t3_managed.read_text(encoding="utf-8")))
            act_t3 = json.loads(t3_live.read_text(encoding="utf-8"))
            for sname, sval in (exp_t3.get("mcpServers") or {}).items():
                if (act_t3.get("mcpServers") or {}).get(sname) != sval:
                    problems.append(f"t3-code/settings.managed.json drift in mcpServers.{sname}")
            for pname, pval in (exp_t3.get("providerInstances") or {}).items():
                live_p = (act_t3.get("providerInstances") or {}).get(pname) or {}
                for k, v in pval.items():
                    if live_p.get(k) != v:
                        problems.append(f"t3-code/settings.managed.json drift in providerInstances.{pname}.{k}")
            for _key in (
                "deleteOldToolCalls",
                "idleCompaction",
                "defaultTheme",
                "fallbackModelSelection",
            ):
                if _key in exp_t3 and act_t3.get(_key) != exp_t3.get(_key):
                    problems.append(f"t3-code/settings.managed.json drift in {_key}")
            if "disabledSkills" in exp_t3 and act_t3.get("disabledSkills") != exp_t3.get("disabledSkills"):
                problems.append("t3-code/settings.managed.json drift in disabledSkills")
        except Exception as exc:
            problems.append(f"t3-code parity check error: {exc}")

    # T3 Code themes parity
    t3_themes_src = REPO_DIR / "t3-code/themes"
    if t3_themes_src.is_dir() and (HOME / ".t3/userdata").is_dir():
        for _theme in sorted(t3_themes_src.glob("*.json")):
            if _theme.is_file():
                compare_text(str(_theme.relative_to(REPO_DIR)), HOME / ".t3/userdata/themes" / _theme.name)

    # T3 Code mirrored skills parity
    for _skill in ("blood-browser", "budget-models"):
        _src_dir = REPO_DIR / "antigravity/skills" / _skill
        if _src_dir.is_dir():
            for _src in sorted(_src_dir.rglob("*")):
                if _src.is_file():
                    _rel = _src.relative_to(_src_dir)
                    _dst = HOME / ".agents" / "skills" / _skill / _rel
                    compare_text(str(_src.relative_to(REPO_DIR)), _dst)

    # Grok Build (Cursor) parity
    if (REPO_DIR / "grok-build/AGENTS.md").is_file():
        compare_text("grok-build/AGENTS.md", HOME / ".cursor/AGENTS.md")
    if (REPO_DIR / "grok-build/rules/global.mdc").is_file():
        compare_text("grok-build/rules/global.mdc", HOME / ".cursor/rules/global.mdc")
    grok_mcp_tmpl = REPO_DIR / "grok-build/mcp_config.free-router.json"
    grok_mcp_live = HOME / ".cursor/mcp.json"
    if grok_mcp_tmpl.is_file() and grok_mcp_live.is_file():
        try:
            tmpl_mcp = json.loads(_read_text(grok_mcp_tmpl))
            live_mcp = json.loads(_read_text(grok_mcp_live))
            tmpl_servers = tmpl_mcp.get("mcpServers") if isinstance(tmpl_mcp, dict) else None
            live_servers = live_mcp.get("mcpServers") if isinstance(live_mcp, dict) else None
            if isinstance(tmpl_servers, dict) and isinstance(live_servers, dict):
                missing_srv = sorted(set(tmpl_servers.keys()) - set(live_servers.keys()))
                if missing_srv:
                    problems.append(
                        f"template key drift: .cursor/mcp.json missing server(s): {', '.join(missing_srv[:8])}"
                    )
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"invalid .cursor/mcp.json parity check: {exc}")

    if problems:
        return _fail(name, problems[:20])
    return _pass(name, "all managed repo files match live installation")


# ---------------------------------------------------------------------------
# Check 6: leak scan
# ---------------------------------------------------------------------------

def _import_policy_and_quota() -> tuple[Any | None, Any | None, list[str]]:
    errs: list[str] = []
    pol = qmod = None
    try:
        import policy as _policy  # type: ignore[import-not-found]
        pol = _policy
    except Exception as exc:
        errs.append(f"failed to import free-router/src/policy.py: {exc}")
    try:
        import quota as _quota  # type: ignore[import-not-found]
        qmod = _quota
    except Exception as exc:
        errs.append(f"failed to import free-router/src/quota.py: {exc}")
    return pol, qmod, errs


def check_leak_scan() -> CheckResult:
    name = "leak_scan"
    script = REPO_DIR / "scripts/export-sync.py"
    if not script.is_file():
        return _fail(name, ["missing scripts/export-sync.py"])
    try:
        proc = _run([sys.executable, str(script), "--scan-only"], cwd=REPO_DIR, timeout=LEAK_SCAN_TIMEOUT_S, env=_sanitized_test_env())
    except subprocess.TimeoutExpired:
        return _fail(name, ["export-sync --scan-only timed out"])
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    if proc.returncode != 0 or "[LEAK]" in combined or "ABORT:" in combined:
        return _fail(name, [f"export-sync --scan-only failed (rc={proc.returncode}): {_tail(combined, 600)}"])
    return _pass(name, "export-sync --scan-only clean (0 leaks)")


# ---------------------------------------------------------------------------
# Check 7: optional --live-ping (STRICTLY renewing-free / 0%-quota, zero metered Go)
# ---------------------------------------------------------------------------

def _read_metered_go_daily(state_path: Path) -> int:
    if not state_path.is_file():
        return 0
    try:
        data = json.loads(_read_text(state_path))
    except (OSError, json.JSONDecodeError):
        return 0
    if not isinstance(data, dict):
        return 0
    daily = data.get("provider_daily")
    if not isinstance(daily, dict):
        return 0
    val = daily.get("opencode-go", 0)
    return int(val) if isinstance(val, (int, float)) and not isinstance(val, bool) else 0


def check_live_ping(enabled: bool, policy: Any | None) -> CheckResult:
    name = "live_ping"
    if not enabled:
        return _skip(name, "pass --live-ping to execute live renewing-free LLM ping")
    if policy is None:
        return _fail(name, ["policy.py unavailable"])

    live_fr_dir = HOME / ".gemini/config/free-router"
    server_path = live_fr_dir / "server.py"
    if not server_path.is_file():
        return _fail(name, [f"missing live server.py: {server_path}"])

    state_path = live_fr_dir / "router-state.json"
    before_metered = _read_metered_go_daily(state_path)

    saved_path = list(sys.path)
    try:
        if str(live_fr_dir) not in sys.path:
            sys.path.insert(0, str(live_fr_dir))
        ds_server = _load_module_from_path(server_path, "_verify_live_free_router_server")
        cfg = ds_server.load_config()
    except Exception as exc:
        return _fail(name, [f"failed to load live free-router server/config: {exc}"])
    finally:
        sys.path[:] = saved_path

    raw_pool: list[str] = []
    for k in ("DEEPSEEK_ASK_PRIMARY", "DEEPSEEK_ASK_MODELS"):
        val = str(cfg.get(k) or "")
        for item in val.split(","):
            lbl = item.strip()
            if lbl and lbl not in raw_pool:
                raw_pool.append(lbl)

    free_candidates = [
        lbl for lbl in raw_pool
        if policy.provider_cost_bucket(lbl) == policy.BUCKET_RENEWING_FREE
    ]
    if not free_candidates:
        return _fail(name, ["no renewing-free / 0%-quota candidates found in live ASK chain"])

    ping_cfg = dict(cfg)
    chain_csv = ",".join(free_candidates)
    ping_cfg["VERIFY_PING_PRIMARY"] = chain_csv
    ping_cfg["VERIFY_PING_MODELS"] = chain_csv

    try:
        text, model_used = ds_server.call_openai_http(
            [{"role": "user", "content": "Reply with exactly OK."}],
            32,
            ping_cfg,
            chain_key="VERIFY_PING_MODELS",
            primary_key="VERIFY_PING_PRIMARY",
            allow_reasoning_fallback=False,
            per_attempt_timeout_override=25,
        )
    except Exception as exc:
        return _fail(name, [f"live renewing-free ping failed: {exc}"])

    errors: list[str] = []
    normalized_reply = str(text or "").strip().rstrip(".!").upper()
    if normalized_reply != "OK":
        errors.append(f"unexpected reply from {model_used}: {str(text or '').strip()!r} (expected OK)")
    if policy.provider_cost_bucket(str(model_used)) != policy.BUCKET_RENEWING_FREE:
        errors.append(f"ping routed to non-renewing-free model: {model_used}")

    after_metered = _read_metered_go_daily(state_path)
    if after_metered > before_metered:
        errors.append(
            f"metered opencode-go counter increased during free ping ({before_metered} -> {after_metered})"
        )

    if errors:
        return _fail(name, errors)
    return _pass(name, f"live renewing-free ping OK via {model_used} (0 metered Go calls)")


def check_security_and_timers() -> CheckResult:
    """Verify 0600 permissions on sensitive live config/state files and systemd user timers."""
    name = "permissions_and_timers"
    errors: list[str] = []
    sensitive_files = [
        HOME / ".gemini" / "config" / "free-router.env",
        HOME / ".gemini" / "config" / "mcp_config.json",
        HOME / ".config" / "opencode" / "opencode.json",
        HOME / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml",
        HOME / ".gemini" / "config" / "free-router" / "router-state.json",
        HOME / ".gemini" / "config" / "free-router" / "quota-state.json",
        HOME / ".gemini" / "config" / "free-router" / "opencode-cooldowns.json",
        HOME / ".gemini" / "config" / "free-router" / "dynamic-routes.json",
        HOME / ".gemini" / "config" / "free-router" / "bench-results.json",
        HOME / ".gemini" / "config" / "free-router" / "bench-zen-results.json",
        HOME / ".gemini" / "config" / "free-router" / "sync.log",
        HOME / ".gemini" / "config" / "free-router" / "bench.log",
        HOME / ".gemini" / "config" / "free-router" / "onboard.log",
        *claude_codex_support.extra_claude_codex_sensitive_files(HOME),
    ]
    checked_files = 0
    for path in sensitive_files:
        if not path.is_file():
            continue
        checked_files += 1
        mode = path.stat().st_mode & 0o777
        if mode not in (0o600, 0o400):
            errors.append(f"overly permissive mode {oct(mode)} on {path} (expected 0o600 or 0o400)")

    timers = (
        "free-router-sync.timer",
        "free-router-bench.timer",
        "free-router-onboard.path",
        "ai-config-sync.timer",
        "ai-config-devtools-update.timer",
        "agy-disk-cleanup.timer",
    )
    timer_note = "timers skipped (no systemd user bus)"
    systemctl = shutil.which("systemctl")
    if systemctl:
        lc_env = {**os.environ, "LC_ALL": "C"}
        try:
            probe = subprocess.run(
                [systemctl, "--user", "is-system-running"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
                env=lc_env,
            )
            bus_ok = probe.returncode == 0 or probe.stdout.strip() in {"running", "degraded", "starting"}
        except subprocess.TimeoutExpired:
            errors.append("systemctl --user is-system-running timed out after 10s")
            timer_note = "timers skipped (systemctl timeout)"
            bus_ok = False
        if bus_ok:
            enabled_count = 0
            for timer in timers:
                unit_file = HOME / ".config" / "systemd" / "user" / timer
                if not unit_file.is_file():
                    continue
                try:
                    res = subprocess.run(
                        [systemctl, "--user", "is-enabled", timer],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=10,
                        env=lc_env,
                    )
                except subprocess.TimeoutExpired:
                    errors.append(f"systemctl --user is-enabled {timer} timed out after 10s")
                    continue
                state = (res.stdout or res.stderr or "").strip()
                if res.returncode != 0 or state != "enabled":
                    errors.append(f"systemd user timer not enabled: {timer} (state={state or 'unknown'})")
                else:
                    enabled_count += 1
                # Verify the .path unit itself (e.g. trigger-limit-hit) and the backing .service unit have not failed.
                units_to_check: list[tuple[str, str]] = []
                if timer.endswith(".path"):
                    units_to_check.append((timer, "path"))
                if timer.endswith((".timer", ".path")):
                    units_to_check.append((timer.rsplit(".", 1)[0] + ".service", "service"))
                for unit_name, unit_kind in units_to_check:
                    try:
                        unit_res = subprocess.run(
                            [systemctl, "--user", "show", unit_name, "--property=ActiveState,Result"],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=10,
                            env=lc_env,
                        )
                    except subprocess.TimeoutExpired:
                        errors.append(f"systemctl --user show {unit_name} timed out after 10s")
                        continue
                    if unit_res.returncode == 0:
                        props: dict[str, str] = {}
                        for line in (unit_res.stdout or "").splitlines():
                            if "=" in line:
                                k, v = line.split("=", 1)
                                props[k.strip()] = v.strip()
                        active_state = props.get("ActiveState", "")
                        result_val = props.get("Result", "")
                        if active_state == "failed" or result_val not in ("", "success"):
                            errors.append(
                                f"systemd user {unit_kind} failed: {unit_name} (ActiveState={active_state or 'unknown'}, Result={result_val or 'unknown'})"
                            )
            timer_note = f"{enabled_count}/{len(timers)} timers enabled"

    if errors:
        return _fail(name, errors)
    detail = f"{checked_files} sensitive live file(s) 0600-safe; {timer_note}"
    state_file = HOME / ".local" / "state" / "ai-config" / "devtools-state.json"
    if state_file.is_file():
        try:
            data = json.loads(_read_text(state_file))
        except Exception:
            data = None
        if isinstance(data, dict):
            alerts = data.get("alerts")
            if isinstance(alerts, list):
                unread = sum(1 for a in alerts if isinstance(a, dict) and not a.get("acked"))
                if unread > 0:
                    detail += f"; {unread} devtools adaptation alert(s)"
    return _pass(name, detail)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def check_mcp_schema_parity() -> CheckResult:
    """Verify MCP tool literals referenced in rule-guard.mjs match server.py TOOLS (AST-only)."""
    server_path = REPO_DIR / "free-router" / "src" / "server.py"
    guard_path = REPO_DIR / "antigravity" / "hooks" / "rule-guard.mjs"
    errors: list[str] = []
    if not server_path.is_file():
        return CheckResult("mcp_schema_parity", "FAIL", "missing server.py", [f"Missing {server_path}"])
    if not guard_path.is_file():
        return CheckResult("mcp_schema_parity", "FAIL", "missing rule-guard.mjs", [f"Missing {guard_path}"])
    try:
        tree = ast.parse(server_path.read_text(encoding="utf-8"), filename=str(server_path))
    except (OSError, SyntaxError) as exc:
        return CheckResult("mcp_schema_parity", "FAIL", "failed to parse server.py", [str(exc)])

    schema_tools: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "TOOLS" for t in node.targets) and isinstance(node.value, ast.List):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Dict):
                        for k, v in zip(elt.keys, elt.values):
                            if isinstance(k, ast.Constant) and k.value == "name" and isinstance(v, ast.Constant) and isinstance(v.value, str):
                                schema_tools.add(v.value)
    if not schema_tools:
        return CheckResult("mcp_schema_parity", "FAIL", "no TOOLS found in server.py", ["TOOLS list empty or missing"])

    guard_text = guard_path.read_text(encoding="utf-8")
    referenced: set[str] = set(re.findall(r'ToolName=["\'](free_[a-z0-9_]+)["\']', guard_text))
    referenced.update(re.findall(r'\b(?:toolName|mcpTool)\s*===\s*["\'](free_[a-z0-9_]+)["\']', guard_text))
    for extra_path in claude_codex_support.extra_mcp_schema_files(REPO_DIR):
        if extra_path.is_file():
            extra_text = extra_path.read_text(encoding="utf-8", errors="replace")
            referenced.update(
                re.findall(r'(?:["\'`]|ToolName=["\'])(free_[a-z0-9_]+)["\'`]', extra_text)
            )
    unknown = sorted(referenced - schema_tools)
    if unknown:
        errors.append(f"hooks/guides reference unknown MCP tool(s): {unknown}")
    if not referenced:
        errors.append("no free_* MCP tool references found in rule-guard.mjs")
    if errors:
        return CheckResult("mcp_schema_parity", "FAIL", f"{len(errors)} mismatch(es)", errors)
    return CheckResult("mcp_schema_parity", "PASS", f"{len(referenced)} referenced tool(s) match {len(schema_tools)} schema TOOLS")


def check_cli_smoke() -> CheckResult:
    """Lightweight local-only free-router --help smoke check (+ non-blocking claude/codex --version)."""
    cli_bin = HOME / ".local" / "bin" / "free-router"
    cmd = (
        [str(cli_bin), "--help"]
        if cli_bin.is_file()
        else [sys.executable, str(REPO_DIR / "free-router" / "bin" / "free-router"), "--help"]
    )
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult("cli_smoke", "FAIL", f"exec error: {exc}", [str(exc)])
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return CheckResult(
            "cli_smoke",
            "FAIL",
            f"exit={proc.returncode}",
            [f"{' '.join(cmd)} failed: rc={proc.returncode} stderr={(proc.stderr or '')[:200]}"],
        )
    notes = [f"{Path(cmd[0]).name} --help ok"]
    for cli_name in ("claude", "codex"):
        cli_path = shutil.which(cli_name)
        if not cli_path:
            continue
        try:
            cproc = subprocess.run([cli_path, "--version"], capture_output=True, text=True, timeout=5, check=False)
            ver = (cproc.stdout or cproc.stderr or "").strip().splitlines()[0][:40] if (cproc.stdout or cproc.stderr) else ""
            notes.append(f"{cli_name}={ver}" if cproc.returncode == 0 and ver else f"{cli_name}=rc{cproc.returncode}")
        except (OSError, subprocess.TimeoutExpired):
            notes.append(f"{cli_name}=timeout")
    return CheckResult("cli_smoke", "PASS", ", ".join(notes))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="End-to-end verification of the ai-config stack.")
    parser.add_argument("--live-ping", action="store_true", help="Run a live renewing-free LLM ping (0 metered Go).")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output JSON report.")
    parser.add_argument("--quiet", action="store_true", help="Print failures and final summary only.")
    parser.add_argument("--skip-tests", action="store_true", help="Skip unit tests for quick config verification.")
    args = parser.parse_args(argv)

    policy, quota, imp_errs = _import_policy_and_quota()
    live_cfg_res = (
        _fail("live_config_invariants", imp_errs)
        if imp_errs
        else check_live_config(policy, quota)
    )

    with ThreadPoolExecutor(max_workers=4) as pool:
        fut_unit_tests = pool.submit(check_unit_tests, args.skip_tests)
        fut_dashboard = pool.submit(check_dashboard)
        fut_cross_layer = pool.submit(check_cross_layer)
        fut_parity = pool.submit(check_parity)
        fut_mcp_schema_parity = pool.submit(check_mcp_schema_parity)
        fut_cli_smoke = pool.submit(check_cli_smoke)
        fut_security_and_timers = pool.submit(check_security_and_timers)
        fut_leak_scan = pool.submit(check_leak_scan)
        fut_live_ping = pool.submit(check_live_ping, args.live_ping, policy)

        checks: list[CheckResult] = [
            fut_unit_tests.result(),
            fut_dashboard.result(),
            live_cfg_res,
            fut_cross_layer.result(),
            fut_parity.result(),
            fut_mcp_schema_parity.result(),
            fut_cli_smoke.result(),
            fut_security_and_timers.result(),
            fut_leak_scan.result(),
            fut_live_ping.result(),
        ]

    passed = sum(1 for c in checks if c.status == "PASS")
    failed = sum(1 for c in checks if c.status == "FAIL")
    skipped = sum(1 for c in checks if c.status == "SKIP")

    if args.as_json:
        payload = {
            "ok": failed == 0,
            "summary": {"pass": passed, "fail": failed, "skip": skipped},
            "checks": [asdict(c) for c in checks],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for c in checks:
            if args.quiet and c.status == "PASS":
                continue
            print(f"[{c.status}] {c.name}: {c.detail}")
            for err in c.errors:
                print(f"       - {err}")
        print(f"\nSummary: {passed} PASS, {failed} FAIL, {skipped} SKIP")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
