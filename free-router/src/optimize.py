"""Rolling health history, dynamic chain optimizer, and maintenance orchestrator.

Keeps free-router, OpenCode, and dsh continuously fresh without quality drops or
paid-budget violations:
- Stores rolling benchmark history (`bench-history.json`, last 8 runs)
- Computes hysteresis-smoothed scores so a single transient 429 never thrashes
  configs, while persistent degradation (2+ consecutive failures) auto-demotes
  or swaps out broken primaries/agents and auto-restores them once recovered
- Strictly enforces budget/role guardrails (never touches paid allowlists or
  paid OpenRouter tails, never assigns Groq to OpenCode agents, enforces 1M
  context for MEGA/boss/worker, preserves 0600 permissions)
- Validates JSON/YAML + `opencode debug config` after edits with auto-rollback
- Serializes all maintenance jobs via `flock` (`.maintenance.lock`)
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import common
import go_sync
import routes_sync
import versions

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
HISTORY_PATH = STATE_DIR / "bench-history.json"
BENCH_RESULTS_PATH = STATE_DIR / "bench-results.json"
BENCH_ZEN_RESULTS_PATH = STATE_DIR / "bench-zen-results.json"
MAINT_LOCK_PATH = STATE_DIR / ".maintenance.lock"
MAINT_STATE_PATH = STATE_DIR / "maintenance-state.json"
OPENCODE_JSON = Path.home() / ".config" / "opencode" / "opencode.json"
CORDIS_YML = Path.home() / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
ENV_FILE = Path.home() / ".gemini" / "config" / "free-router.env"

import json as _ar_json
import re as _ar_re

AGENTROUTER_LABEL = "agentrouter/deepseek-v4.1-flash"
AGENTROUTER_PRIORITY_CHAINS = (
    "DEEPSEEK_ASK_MODELS",
    "DEEPSEEK_DRAFT_MODELS",
    "DEEPSEEK_ANALYZE_MODELS",
    "DEEPSEEK_ANALYZE_MEGA_MODELS",
    "DEEPSEEK_FALLBACKS",
)
AGENTROUTER_CREDIT_FILE = Path.home() / ".gemini" / "config" / "free-router" / "agentrouter-credit.json"
AGENTROUTER_STATE_FILE = Path.home() / ".gemini" / "config" / "free-router" / "router-state.json"


def agentrouter_credit_status() -> tuple[bool, float, float]:
    """Retourne (priorité_active, dépensé_usd, restant_usd) depuis le crédit déclaré et les stats router."""
    credit_usd = 174.80
    threshold = 0.05
    in_price, out_price = 8.0, 32.0
    try:
        cfg = _ar_json.loads(AGENTROUTER_CREDIT_FILE.read_text(encoding="utf-8"))
        credit_usd = float(cfg.get("credit_usd", credit_usd))
        threshold = float(cfg.get("priority_threshold_usd", threshold))
        in_price = float(cfg.get("input_usd_per_mtok", in_price))
        out_price = float(cfg.get("output_usd_per_mtok", out_price))
    except Exception:
        pass
    spent = 0.0
    try:
        state = _ar_json.loads(AGENTROUTER_STATE_FILE.read_text(encoding="utf-8"))
        st = (state.get("stats") or {}).get(AGENTROUTER_LABEL) or {}
        in_tok = sum(float(st.get(k) or 0) for k in ("in_tok", "err_in_tok"))
        out_tok = sum(float(st.get(k) or 0) for k in ("out_tok", "err_out_tok"))
        spent = (in_tok * in_price + out_tok * out_price) / 1_000_000.0
    except Exception:
        pass
    remaining = credit_usd - spent
    return remaining > threshold, spent, remaining


def pin_agentrouter_family_priority(items: list[str]) -> list[str]:
    """Place AgentRouter en tête du groupe de modèles DeepSeek V4.1 Flash / 1214 déjà configurés."""
    label = AGENTROUTER_LABEL

    def _is_family(x: str) -> bool:
        return x == label or bool(_ar_re.search(r"v4\.1|1214", x, _ar_re.I))

    fam_others = [x for x in items if x != label and _is_family(x)]
    if not fam_others and label not in items:
        return items
    out: list[str] = []
    inserted = False
    for x in items:
        if _is_family(x):
            if not inserted:
                out.append(label)
                out.extend(y for y in fam_others if y != label)
                inserted = True
            continue
        out.append(x)
    if not inserted:
        out.append(label)
    res: list[str] = []
    seen: set[str] = set()
    for x in out:
        if x not in seen:
            seen.add(x)
            res.append(x)
    return res
OPENCODE_BIN = Path.home() / ".local" / "bin" / "opencode"
ROUTES_TS = Path.home() / ".config" / "opencode" / "plugins" / "subagent-model-guard" / "routes.ts"

MAX_HISTORY_RUNS = 8
ROLLING_WEIGHTS = (0.55, 0.30, 0.15)
HARD_DEAD_ERRS = ("http_400", "http_401", "http_402", "http_404", "upstream_banner")
UNCENSORED_TOKENS = ("uncensored", "abliterated", "darksoul", "chimerax")

# Cold-start fallback context windows & vision flags for OpenCode Zen models
# (primary lookup comes dynamically from opencode_catalog.py / opencode-catalog.json)
ZEN_META_HINTS: dict[str, dict[str, Any]] = {
    "opencode/muse-ember-1.1-free": {"ctx": 1000000, "vision": True},
    "opencode/deepseek-v4.1-flash-free": {"ctx": 1048576, "vision": True},
    "opencode/hy4-flash-free": {"ctx": 262144, "vision": False},
    "opencode/mimo-v2.6-flash-free": {"ctx": 262144, "vision": False},
    "opencode/nemotron-3.5-super-vl-free": {"ctx": 1000000, "vision": True},
    "opencode/nemotron-3.5-lightning-free": {"ctx": 1000000, "vision": False},
    "opencode/flint-v1.1-free": {"ctx": 262144, "vision": False},
}


@contextmanager
def maintenance_lock(timeout_s: float = 15.0) -> Iterator[bool]:
    """Acquire non-overlapping re-entrant exclusive flock shared with autoconfig/apply/export-sync."""
    legacy_lock = MAINT_LOCK_PATH.parent / "maintenance.lock"
    try:
        if legacy_lock.is_file() and legacy_lock.stat().st_size == 0:
            legacy_lock.unlink(missing_ok=True)
    except OSError:
        pass
    with common.try_maintenance_lock(lock_path=MAINT_LOCK_PATH, shared=False, timeout_s=timeout_s) as acquired:
        yield acquired


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600, backup: bool = True) -> Path | None:
    return common.atomic_write_text(path, text, mode=mode, backup=backup)


def _opt_score(val: Any) -> float | None:
    return round(float(val), 4) if val is not None else None


def _compact_entry(res: dict[str, Any]) -> dict[str, Any]:
    tasks = res.get("tasks") or {}
    errs = [str(v.get("err") or "") for v in tasks.values() if v.get("err")]
    return {
        "overall": round(float(res["overall"]), 4) if res.get("overall") is not None else 0.0,
        "coding": round(float(res["coding"]), 4) if res.get("coding") is not None else 0.0,
        "reasoning": _opt_score(res.get("reasoning")),
        "analyze": _opt_score(res.get("analyze")),
        "agent": _opt_score(res.get("agent")),
        "real_regression": _opt_score(res.get("real_regression")),
        "avg_latency_s": round(float(res.get("avg_latency_s", 0.0)), 2),
        "ok_tasks": int(res.get("ok_tasks", 0)),
        "total_tasks": int(res.get("total_tasks", 0)),
        "clean_rate": round(float(res.get("clean_rate", 0.0)), 2),
        "errors": errs[:4],
    }


def _seed_history_if_missing() -> dict[str, Any]:
    """Bootstrap bench-history.json from existing bench-results.json + bench-zen-results.json."""
    models: dict[str, dict[str, Any]] = {}
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if BENCH_RESULTS_PATH.exists():
        try:
            raw = json.loads(BENCH_RESULTS_PATH.read_text(encoding="utf-8"))
            ts = raw.get("timestamp") or ts
            for item in raw.get("results") or []:
                lbl = item.get("label")
                if lbl:
                    models[lbl] = _compact_entry(item)
        except Exception:
            pass
    if BENCH_ZEN_RESULTS_PATH.exists():
        try:
            zen_raw = json.loads(BENCH_ZEN_RESULTS_PATH.read_text(encoding="utf-8"))
            if isinstance(zen_raw, list):
                for item in zen_raw:
                    lbl = item.get("model")
                    if not lbl or lbl in models:
                        continue
                    coding = round(float(item.get("coding_pct", 0.0)) / 100.0, 4)
                    errs = [e for e in (item.get("bug_err"), item.get("code_err")) if e]
                    ok_cnt = (0 if item.get("bug_err") else 1) + (0 if item.get("code_err") else 1)
                    models[lbl] = {
                        "overall": coding,
                        "coding": coding,
                        "reasoning": coding,
                        "analyze": coding,
                        "agent": coding,
                        "avg_latency_s": round(float(item.get("avg_s", 0.0)), 2),
                        "ok_tasks": ok_cnt,
                        "total_tasks": 2,
                        "clean_rate": 1.0 if coding > 0 else 0.0,
                        "errors": errs,
                    }
        except Exception:
            pass
    runs = [{"timestamp": ts, "models": models}] if models else []
    return {"version": 1, "runs": runs}


def load_history(path: Path = HISTORY_PATH) -> dict[str, Any]:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("runs"), list):
                return data
        except Exception:
            pass
    seeded = _seed_history_if_missing()
    if seeded["runs"]:
        save_history(seeded, path)
    return seeded


def save_history(history: dict[str, Any], path: Path = HISTORY_PATH) -> None:
    history["runs"] = (history.get("runs") or [])[-MAX_HISTORY_RUNS:]
    _atomic_write_text(path, json.dumps(history, indent=2, ensure_ascii=False) + "\n", mode=0o600, backup=False)


def record_bench_run(results: list[dict[str, Any]], timestamp: str | None = None) -> dict[str, Any]:
    history = load_history()
    ts = timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    models = {r["label"]: _compact_entry(r) for r in results if r.get("label") and not r.get("deferred")}
    if models:
        history.setdefault("runs", []).append({"timestamp": ts, "models": models})
        save_history(history)
    return history


def upsert_single_result(result: dict[str, Any]) -> None:
    """Insert a newly qualified model's live score into the latest history snapshot."""
    lbl = result.get("label")
    if not lbl:
        return
    if result.get("deferred"):
        return
    history = load_history()
    runs = history.setdefault("runs", [])
    if not runs:
        runs.append({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "models": {}})
    runs[-1].setdefault("models", {})[lbl] = _compact_entry(result)
    save_history(history)


def _is_hard_dead_entry(entry: dict[str, Any]) -> bool:
    if int(entry.get("ok_tasks", 0)) > 0:
        return False
    errs = entry.get("errors") or []
    return bool(errs) and all(any(str(e).startswith(h) for h in HARD_DEAD_ERRS) for e in errs)


def _is_failed_entry(entry: dict[str, Any]) -> bool:
    return int(entry.get("ok_tasks", 0)) == 0 or float(entry.get("overall", 0.0)) < 0.25


def compute_rolling_profiles(history: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Aggregate up to the last 3 runs per model with exponential weights + streak counters."""
    runs = history.get("runs") or []
    per_model: dict[str, list[dict[str, Any]]] = {}
    for run in reversed(runs):
        for lbl, entry in (run.get("models") or {}).items():
            lst = per_model.setdefault(lbl, [])
            if len(lst) < len(ROLLING_WEIGHTS):
                lst.append(entry)

    profiles: dict[str, dict[str, Any]] = {}
    for lbl, samples in per_model.items():
        w_raw = ROLLING_WEIGHTS[: len(samples)]
        w_sum = sum(w_raw)
        ws = [w / w_sum for w in w_raw]

        def _wavg(field: str, fallback: float = 0.0) -> float:
            pairs = [(w, float(s[field])) for w, s in zip(ws, samples) if s.get(field) is not None]
            if not pairs:
                return round(fallback, 4)
            tw = sum(w for w, _ in pairs)
            return round(sum(w * v for w, v in pairs) / tw, 4)

        def _wavg_opt(field: str) -> float | None:
            pairs = [(w, float(s[field])) for w, s in zip(ws, samples) if s.get(field) is not None]
            if not pairs:
                return None
            tw = sum(w for w, _ in pairs)
            return round(sum(w * v for w, v in pairs) / tw, 4)

        consec_fail = 0
        for s in samples:
            if _is_failed_entry(s):
                consec_fail += 1
            else:
                break

        consec_hard_dead = 0
        for s in samples:
            if _is_hard_dead_entry(s):
                consec_hard_dead += 1
            else:
                break

        latest = samples[0]
        r_overall = _wavg("overall")
        r_coding = _wavg("coding")
        r_reasoning = _wavg("reasoning", fallback=r_coding)
        r_analyze = _wavg("analyze", fallback=r_coding)
        r_agent = _wavg("agent", fallback=r_coding)
        r_real_reg = _wavg_opt("real_regression")
        r_lat = round(sum(w * float(s.get("avg_latency_s", 0.0)) for w, s in zip(ws, samples)), 2)
        r_clean = _wavg("clean_rate")

        if consec_hard_dead >= 2:
            status = "hard_dead"
        elif consec_fail >= 2:
            status = "unhealthy"
        elif consec_fail == 1 or r_overall < 0.70:
            status = "degraded_temp"
        elif r_overall >= 0.85:
            status = "healthy"
        else:
            status = "ok"

        profiles[lbl] = {
            "overall": r_overall,
            "coding": r_coding,
            "reasoning": r_reasoning,
            "analyze": r_analyze,
            "agent": r_agent,
            "real_regression": r_real_reg,
            "avg_latency_s": r_lat,
            "clean_rate": r_clean,
            "latest_overall": float(latest.get("overall", 0.0)),
            "latest_ok": int(latest.get("ok_tasks", 0)) > 0,
            "latest_errors": latest.get("errors") or [],
            "consecutive_failures": consec_fail,
            "consecutive_hard_dead": consec_hard_dead,
            "samples": len(samples),
            "status": status,
        }

    # Provider-wide HTTP 402 auto-quarantine: if a provider returns an account
    # paywall/billing 402 (or >=2 models on the same provider return http_402),
    # immediately promote all failing models on that provider to hard_dead so they
    # do not linger as 'degraded_temp' zombies in ANALYZE/fallback chains.
    _paywall_tokens = common.PAYWALL_402_TOKENS
    _prov_402_count: dict[str, int] = {}
    _prov_402_paywall: set[str] = set()
    for lbl, prof in profiles.items():
        prov = lbl.split("/", 1)[0] if "/" in lbl else ""
        if not prov:
            continue
        errs_low = [str(e).lower() for e in (prof.get("latest_errors") or [])]
        if any("http_402" in e for e in errs_low):
            _prov_402_count[prov] = _prov_402_count.get(prov, 0) + 1
            if any(any(tok in e for tok in _paywall_tokens) for e in errs_low):
                _prov_402_paywall.add(prov)
    quarantined_402_provs = _prov_402_paywall | {p for p, cnt in _prov_402_count.items() if cnt >= 2}
    if quarantined_402_provs:
        for lbl, prof in profiles.items():
            prov = lbl.split("/", 1)[0] if "/" in lbl else ""
            if prov in quarantined_402_provs and not prof.get("latest_ok"):
                prof["status"] = "hard_dead"

    return profiles


def _is_local_base_url(url: str) -> bool:
    raw = (url or "").strip()
    if not raw:
        return False
    try:
        host = (urlparse(raw).hostname or "").lower()
    except Exception:
        return False
    return host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _local_providers_from_opencode(opencode_data: dict[str, Any] | None) -> frozenset[str]:
    out: set[str] = set()
    if not isinstance(opencode_data, dict):
        return frozenset()
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        if not isinstance(pdata, dict):
            continue
        opts = pdata.get("options") or {}
        if not isinstance(opts, dict):
            opts = {}
        base = ""
        for key in ("baseURL", "baseUrl", "apiBase"):
            val = opts.get(key)
            if isinstance(val, str) and val.strip():
                base = val.strip()
                break
        if base and _is_local_base_url(base):
            out.add(str(pname).strip().lower())
    return frozenset(out)


_OC_PROVIDERS_CACHE: tuple[str, int, dict[str, Any]] | None = None


def _load_opencode_providers_for_optimize() -> dict[str, Any]:
    global _OC_PROVIDERS_CACHE
    path = Path.home() / ".config" / "opencode" / "opencode.json"
    if not path.is_file():
        return {}
    try:
        st = path.stat()
        key = (str(path), st.st_mtime_ns)
        if _OC_PROVIDERS_CACHE is not None and _OC_PROVIDERS_CACHE[0] == key[0] and _OC_PROVIDERS_CACHE[1] == key[1]:
            return _OC_PROVIDERS_CACHE[2]
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        providers = data.get("provider") if isinstance(data, dict) else None
        out = providers if isinstance(providers, dict) else {}
        _OC_PROVIDERS_CACHE = (key[0], key[1], out)
        return out
    except Exception:
        return {}


def _resolve_oc_provider_and_meta(
    label: str,
    *,
    oc_providers: dict[str, Any] | None = None,
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    normalized = (label or "").strip().lower()
    prov, sep, model_id = normalized.partition("/")
    if not sep:
        prov, model_id = "tokenlab", normalized
    if oc_providers is None:
        oc_providers = _load_opencode_providers_for_optimize()
    if not isinstance(oc_providers, dict):
        oc_providers = {}
    if oc_provider is None and prov in oc_providers and isinstance(oc_providers.get(prov), dict):
        oc_provider = oc_providers.get(prov)
    if model_meta is None and isinstance(oc_provider, dict):
        models = oc_provider.get("models")
        if isinstance(models, dict):
            for mname, mmeta in models.items():
                if str(mname).strip().lower() == model_id.strip().lower():
                    model_meta = mmeta if isinstance(mmeta, dict) else None
                    break
    return oc_provider if isinstance(oc_provider, dict) else None, model_meta if isinstance(model_meta, dict) else None, oc_providers


def _is_infron_paid_label(label: str) -> bool:
    normalized = (label or "").strip().lower()
    if "/" in normalized:
        prov, mid = normalized.split("/", 1)
    else:
        prov, mid = normalized, ""
    if prov == "infron_paid":
        return True
    if not (prov in ("infron", "infron.ai") or prov.endswith(".infron.ai")):
        return False
    return (
        not mid.endswith(":free")
        or mid in ("free", "infron/free", "infron.ai/free", ":free")
        or mid.startswith((":free", "~"))
        or mid.rsplit("/", 1)[-1] in ("free", ":free")
    )


def _is_openrouter_paid_label(label: str) -> bool:
    normalized = (label or "").strip().lower()
    if not normalized.startswith("openrouter/"):
        return False
    mid = normalized.split("/", 1)[1].strip()
    return not (mid.endswith(":free") or mid in ("free", "openrouter/free"))


def _move_openrouter_paid_last(items: list[str], keep_openrouter_paid: bool = True) -> list[str]:
    """Keep automatic chains free of paid Infron and reserved multimodal labels, with OpenRouter paid last."""
    filtered: list[str] = []
    paid: list[str] = []
    for label in items:
        normalized = (label or "").strip().lower()
        if _is_infron_paid_label(normalized) or normalized == "openrouter/meta/muse-glimmer-1.5":
            continue
        if _is_openrouter_paid_label(normalized):
            if keep_openrouter_paid:
                paid.append(label)
            continue
        filtered.append(label)
    return filtered + paid


def _is_paid_label(
    label: str,
    *,
    local_providers: set[str] | frozenset[str] | None = None,
    oc_providers: dict[str, Any] | None = None,
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> bool:
    normalized = (label or "").strip().lower()
    if not normalized:
        return False
    if _is_infron_paid_label(normalized):
        return True
    if normalized.startswith("opencode-go/"):
        return True
    prov, sep, model_id = normalized.partition("/")
    if not sep:
        prov, model_id = "tokenlab", normalized
    if sep and local_providers:
        local_set = {str(x).strip().lower() for x in local_providers}
        if prov in local_set:
            return False
    oc_provider, model_meta, oc_providers = _resolve_oc_provider_and_meta(
        normalized,
        oc_providers=oc_providers,
        oc_provider=oc_provider,
        model_meta=model_meta,
    )
    if common.is_credit_pool_provider(prov, oc_provider):
        is_free = common.is_free_provider_model(prov, model_id, oc_provider=oc_provider, model_meta=model_meta)
        return not is_free
    if oc_provider is not None and common.is_custom_free_provider(prov, oc_provider):
        is_free = common.is_free_provider_model(prov, model_id, oc_provider=oc_provider, model_meta=model_meta)
        return not is_free
    return common.provider_cost_bucket(normalized, oc_provider=oc_provider, model_meta=model_meta) == common.BUCKET_PAID


def _is_uncensored_label(label: str) -> bool:
    low = label.lower()
    return any(tok in low for tok in UNCENSORED_TOKENS)


_CTX_NAME_TAG_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*([KkMm])\b")
_MEGA_1M_TOKENS = (
    "deepseek-v4",
    "glm-5.3",
    "qwen4-35b",
    "gemini-2",
    "gemini-3",
    "nemotron-3-ultra",
    "nemotron-3.5-lightning",
)
_LIGHTWEIGHT_AGENT_RE = re.compile(
    r"(?:^|[-_/])(?:nano|flash-lite|mini-lite)(?:$|[-_/:])",
    re.IGNORECASE,
)


def _is_lightweight_agent_label(label: str) -> bool:
    """Return True for ultra-small nano/flash-lite models better kept in fallback for autonomous agent tasks."""
    return bool(_LIGHTWEIGHT_AGENT_RE.search(label or ""))


def _extract_explicit_context(mdata: dict[str, Any] | None) -> int:
    """Return explicit positive context window from opencode.json model metadata, or 0 if unset."""
    if not isinstance(mdata, dict):
        return 0
    limit = mdata.get("limit")
    if isinstance(limit, dict):
        raw_lim = limit.get("context") or limit.get("context_length")
        if raw_lim is not None:
            try:
                val = int(raw_lim)
                if val > 0:
                    return val
            except (TypeError, ValueError):
                pass
    for field in ("contextWindow", "context_length", "context_window"):
        raw = mdata.get(field)
        if raw is not None:
            try:
                val = int(raw)
                if val > 0:
                    return val
            except (TypeError, ValueError):
                pass
    name = str(mdata.get("name") or "")
    if name:
        matches = _CTX_NAME_TAG_RE.findall(name)
        if matches:
            num_s, unit = matches[-1]
            try:
                num = float(num_s)
                if unit.lower() == "m" and 0.5 <= num <= 10.0:
                    return int(num * 1_000_000)
                if unit.lower() == "k" and 16.0 <= num <= 2048.0:
                    if int(num) == 131:
                        return 131072
                    if int(num) == 262:
                        return 262144
                    return int(num * 1000)
            except ValueError:
                pass
    return 0


def _infer_model_context(pname: str, mid: str, mdata: dict[str, Any] | None = None) -> int:
    """Resolve model context window from explicit metadata first, then safe heuristics."""
    explicit = _extract_explicit_context(mdata)
    if explicit > 0:
        return explicit
    prov = (pname or "").strip().lower()
    if prov == "groq":
        return 131072
    if prov == "routeway":
        return 62000
    low = (mid or "").strip().lower()
    if any(t in low for t in _MEGA_1M_TOKENS):
        return 1000000
    return 262144


def _build_model_metadata(
    opencode_data: dict[str, Any],
    cordis_docs: list[dict[str, Any]],
    zen_models: list[str],
    *,
    allowed_zen: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    meta: dict[str, dict[str, Any]] = {}

    local_providers = _local_providers_from_opencode(opencode_data)

    # Seed from cordis.patch.yml (has exact contextWindow + input modalities)
    for entry in cordis_docs:
        if not isinstance(entry, dict) or entry.get("id") != "llm-pi-ai":
            continue
        provs = (entry.get("config") or {}).get("providers") or {}
        for pname, pdata in provs.items():
            for m in pdata.get("models") or []:
                mid = str(m.get("id") or "")
                if not mid:
                    continue
                lbl = f"{pname}/{mid}"
                inp = m.get("input") or ["text"]
                meta[lbl] = {
                    "provider": pname,
                    "id": mid,
                    "ctx": int(m.get("contextWindow") or 131072),
                    "vision": "image" in inp or any(t in mid.lower() for t in ("-vl", "vision", "omni")),
                    "uncensored": _is_uncensored_label(lbl),
                    "paid": _is_paid_label(lbl, local_providers=local_providers),
                }

    # Ensure every active non-deprecated free model in opencode.json is represented
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        if not isinstance(pdata, dict):
            pdata = {}
        for mid, mdata in (pdata.get("models") or {}).items():
            if not isinstance(mdata, dict):
                mdata = {}
            if mdata.get("status") == "deprecated":
                continue
            lbl = f"{pname}/{mid}"
            is_free = False
            try:
                is_free = common.is_free_provider_model(
                    str(pname), str(mid), oc_provider=pdata, model_meta=mdata
                )
            except Exception:
                is_free = False
            if _is_paid_label(lbl, local_providers=local_providers) and not is_free:
                continue
            # Only managed free providers' free models are guaranteed inclusion.
            managed = set(common.get_managed_free_providers(opencode_data) or [])
            if managed and str(pname) not in managed and not is_free:
                # still allow if not paid
                if _is_paid_label(lbl, local_providers=local_providers):
                    continue
            explicit_ctx = _extract_explicit_context(mdata)
            inp_mods = (mdata.get("modalities") or {}).get("input") if isinstance(mdata.get("modalities"), dict) else None
            has_image_mod = isinstance(inp_mods, list) and "image" in inp_mods
            if lbl not in meta:
                low = mid.lower()
                ctx = _infer_model_context(str(pname), str(mid), mdata)
                meta[lbl] = {
                    "provider": pname,
                    "id": mid,
                    "ctx": ctx,
                    "vision": has_image_mod or any(t in low for t in ("-vl", "vision", "omni", "gemma-4-31b", "minicpm", "gemini-2", "gemini-3")),
                    "uncensored": _is_uncensored_label(lbl),
                    "paid": False,
                }
            else:
                if explicit_ctx > 0:
                    meta[lbl]["ctx"] = explicit_ctx
                if has_image_mod:
                    meta[lbl]["vision"] = True
                if is_free:
                    meta[lbl]["paid"] = False

    # Add only configured or qualified OpenCode Zen free models (never untested/rejected ones)
    try:
        import opencode_catalog as _oc_cat
        live_zen_meta = _oc_cat.get_zen_free_metadata()
    except Exception:
        live_zen_meta = {}

    for lbl in zen_models:
        if allowed_zen is not None and lbl not in allowed_zen:
            continue
        live_m = live_zen_meta.get(lbl) or {}
        hint = ZEN_META_HINTS.get(lbl, {})
        low = lbl.lower()
        meta[lbl] = {
            "provider": "opencode",
            "id": lbl.split("/", 1)[1],
            "ctx": int(live_m.get("ctx") or hint.get("ctx", 262144)),
            "vision": bool(
                live_m["vision"] if "vision" in live_m else hint.get("vision", any(t in low for t in ("-vl", "vision", "omni")))
            ),
            "uncensored": _is_uncensored_label(lbl),
            "paid": False,
        }

    return meta


_CAPPED_RPM_EXPLICIT = {"apinex", "routeway", "cheapllm", "gemini", "requesty", "mistral", "vercel"}
CAPPED_RPM_PROVIDERS = set(common.CAPPED_RPM_PROVIDERS) | _CAPPED_RPM_EXPLICIT
# Derive high-RPM set from all known providers excluding capped ones (backward compatible).
HIGH_RPM_PROVIDERS = set(getattr(common, "PROVIDER_POLICIES", {}).keys()) - CAPPED_RPM_PROVIDERS
HIGH_RPM_PROVIDERS |= {"opencode", "opencode-go"}
HIGH_RPM_PROVIDERS |= set(getattr(common, "LOCAL_FREE_PROVIDERS", ()))


def _rank_candidates(
    labels: list[str],
    profiles: dict[str, dict[str, Any]],
    score_fn,
    *,
    max_per_capped_in_top: int = 2,
    top_window: int = 5,
    prefer_high_rpm: bool = False,
    coding_rank: bool = False,
) -> list[str]:
    """Sort candidates by composite quality + latency while spreading 4-RPM providers in top slots."""
    def _key(lbl: str) -> tuple[int, int, int, int, float, float]:
        p = profiles.get(lbl)
        prov = lbl.split("/", 1)[0]
        clean_tier = 0 if _is_uncensored_label(lbl) else 1
        # Prefer renewing free + 0%-quota Go over finite-credit / low-RPM flaky free (tokenlab, apinex)
        bucket = common.provider_cost_bucket(lbl)
        if bucket == common.BUCKET_RENEWING_FREE:
            renewing_tier = 2
        elif bucket == common.BUCKET_SECONDARY_FREE and not common.is_credit_pool_provider(prov):
            renewing_tier = 1
        else:
            renewing_tier = 0
        if not p:
            return (0, clean_tier, renewing_tier, 0, 0.50, -30.0)
        rt_degraded = bool(p.get("runtime_degraded"))
        wasted_ratio = float(p.get("wasted_time_ratio") or 0.0)
        rt_ok = p.get("runtime_ok")
        rt_err = p.get("runtime_err")
        rt_ok_rate: float | None = None
        if isinstance(rt_ok, (int, float)) and isinstance(rt_err, (int, float)) and (rt_ok + rt_err) >= 5:
            rt_ok_rate = float(rt_ok) / float(rt_ok + rt_err)
        elif isinstance(p.get("runtime_ok_rate"), (int, float)):
            rt_ok_rate = float(p["runtime_ok_rate"])
        chronic_wasteful = (wasted_ratio >= 0.40) or (rt_ok_rate is not None and rt_ok_rate < 0.55)
        if rt_degraded or chronic_wasteful:
            healthy_tier = 0
        elif p["consecutive_failures"] == 0 and p["latest_ok"]:
            healthy_tier = 2
        elif p["consecutive_failures"] <= 1:
            healthy_tier = 1
        else:
            healthy_tier = 0
        sc = score_fn(p)
        if wasted_ratio > 0.25:
            sc -= min(0.25, (wasted_ratio - 0.25) * 0.5)
        if coding_rank:
            # DRAFT ranking: real-world coding score dominates. Sub-second latency and
            # high-RPM bonuses cannot lift a weak bug-fix model over a stronger coder.
            rpm_tier = 0
            rpm_bonus = 0.0
            lat_pen = min(float(p["avg_latency_s"]), 60.0) / 5000.0
            return (healthy_tier, clean_tier, renewing_tier, rpm_tier, round(sc - lat_pen, 5), 0.0)
        rpm_tier = 1 if (prefer_high_rpm and prov in HIGH_RPM_PROVIDERS and sc >= 0.90) else 0
        # Slight headroom bonus for >=10 RPM providers vs 4-RPM providers when scores are near-tied (~96-100%)
        rpm_bonus = 0.035 if prov in HIGH_RPM_PROVIDERS else 0.0
        # Mild latency preference without letting fast low-quality models beat high-quality ones
        lat_pen = min(float(p["avg_latency_s"]), 60.0) / 1000.0
        return (healthy_tier, clean_tier, renewing_tier, rpm_tier, round(sc + rpm_bonus - lat_pen, 5), -float(p["avg_latency_s"]))

    ordered = sorted(labels, key=_key, reverse=True)
    # Provider diversity pass for top_window: cap 4-RPM providers (apinex, routeway) so bursts fan out
    top: list[str] = []
    deferred: list[str] = []
    counts: dict[str, int] = {}
    for lbl in ordered:
        prov = lbl.split("/", 1)[0]
        if len(top) < top_window and prov in CAPPED_RPM_PROVIDERS:
            if counts.get(prov, 0) >= max_per_capped_in_top:
                deferred.append(lbl)
                continue
        if len(top) < top_window:
            top.append(lbl)
            counts[prov] = counts.get(prov, 0) + 1
        else:
            deferred.append(lbl)
    return top + deferred


def _blend_real_regression(base: float, p: dict[str, Any], weight: float = 0.20) -> float:
    rr = p.get("real_regression")
    if not isinstance(rr, (int, float)):
        return base
    return (1.0 - weight) * base + weight * float(rr)


def draft_live_score(p: dict[str, Any]) -> float:
    base = 0.60 * float(p.get("coding", 0.0)) + 0.25 * float(p.get("overall", 0.0)) + 0.15 * float(p.get("clean_rate", 0.0))
    return _blend_real_regression(base, p, weight=0.22)


def draft_rank_score(p: dict[str, Any]) -> float:
    """DRAFT rank: real-world coding public signals outweigh easy local 100% scores."""
    live = draft_live_score(p)
    pub = float(p.get("pub_coding", 0.50))
    matched = bool(p.get("pub_matched"))
    if matched and pub < 0.45:
        # Cap easy local tests so a 100% toy suite cannot mask poor bug-fix scores.
        live = min(live, 0.42 + 0.58 * pub)
    score = 0.38 * live + 0.62 * pub
    lat = float(p.get("avg_latency_s") or 0.0)
    if not (matched and pub < 0.45):
        score += 0.015 * max(0.0, 1.0 - min(lat, 8.0) / 8.0)
    return score


def draft_primary_gate(p: dict[str, Any]) -> float:
    live = draft_live_score(p)
    if not p.get("pub_matched"):
        # Unbenchmarked models have no public score yet: apply a mild conservatism
        # factor instead of a 0.50 blend that caps the max possible score at 0.75 < 0.80.
        return 0.85 * live + 0.15 * 0.50
    pub = float(p.get("pub_coding", 0.50))
    if pub < 0.40:
        return min(live, 0.50 + 0.50 * pub)
    return 0.50 * live + 0.50 * pub


def agent_live_score(p: dict[str, Any]) -> float:
    base = 0.45 * float(p.get("agent", 0.0)) + 0.40 * float(p.get("coding", 0.0)) + 0.15 * float(p.get("overall", 0.0))
    return _blend_real_regression(base, p, weight=0.22)


def agent_primary_gate(p: dict[str, Any]) -> float:
    live = agent_live_score(p)
    if not p.get("pub_matched"):
        # Unbenchmarked models have no public score yet: avoid capping max score at
        # 0.80 < 0.82 while still requiring strong live performance (live >= 0.876).
        return 0.85 * live + 0.15 * 0.50
    pub_a = float(p.get("pub_agent", 0.50))
    pub_c = float(p.get("pub_coding", 0.50))
    pub = max(pub_a, pub_c)
    if pub_a < 0.40 or pub_c < 0.40:
        return min(live, 0.50 + 0.50 * min(pub_a, pub_c))
    return 0.60 * live + 0.40 * pub


def _is_broken_primary_profile(p: dict[str, Any] | None) -> bool:
    """Return True if rolling profile proves the model is dead/broken (0-score or >=2 consec fails)."""
    if not p:
        return False
    if p.get("status") in ("unhealthy", "hard_dead"):
        return True
    if int(p.get("consecutive_failures") or 0) >= 2:
        return True
    if int(p.get("samples") or 0) >= 1 and float(p.get("overall", 0.0)) <= 0.0 and not p.get("latest_ok"):
        return True
    return False


_WEAK_PRIMARY_LABELS = frozenset({
    "tokenlab/gemma-4-31b-it",
    "opencode-go/qwen3.8-flash",
    "opencode/nemotron-3.5-super-vl-free",
})
_VISION_SPECIALIST_ONLY_RE = re.compile(r"minicpm-v", re.IGNORECASE)


def _select_primaries(
    ranked: list[str],
    profiles: dict[str, dict[str, Any]],
    live_gate_fn,
    *,
    min_score: float = 0.88,
    max_count: int = 10,
    min_count: int = 4,
    allow_uncensored: bool = False,
    skip_weak_public_coding: bool = False,
    min_samples: int = 2,
) -> list[str]:
    def _meets_min_samples(p: dict[str, Any]) -> bool:
        if "samples" in p and p["samples"] is not None:
            return int(p["samples"]) >= min_samples
        return True

    def _eligible(lbl: str, thresh: float, *, require_samples: bool = True) -> bool:
        if not allow_uncensored and _is_uncensored_label(lbl):
            return False
        low = lbl.strip().lower()
        if low in _WEAK_PRIMARY_LABELS or _VISION_SPECIALIST_ONLY_RE.search(low):
            return False
        p = profiles.get(lbl)
        if not p:
            return False
        if p.get("runtime_degraded") or _is_broken_primary_profile(p):
            return False
        if float(p.get("overall", 0.0)) <= 0.0:
            return False
        if skip_weak_public_coding and p.get("pub_matched") and float(p.get("pub_coding", 0.50)) < 0.40:
            return False
        if require_samples and not _meets_min_samples(p):
            return False
        return p["consecutive_failures"] == 0 and p["latest_ok"] and live_gate_fn(p) >= thresh

    prim = [lbl for lbl in ranked if _eligible(lbl, min_score, require_samples=True)][:max_count]
    if len(prim) < min_count:
        prim = [lbl for lbl in ranked if _eligible(lbl, 0.75, require_samples=True)][:max_count]
    if len(prim) < min_count:
        seen = set(prim)
        for lbl in ranked:
            if len(prim) >= min_count:
                break
            if lbl in seen:
                continue
            if _eligible(lbl, min_score, require_samples=False):
                prim.append(lbl)
                seen.add(lbl)
        for lbl in ranked:
            if len(prim) >= min_count:
                break
            if lbl in seen:
                continue
            if _eligible(lbl, 0.75, require_samples=False):
                prim.append(lbl)
                seen.add(lbl)
    if not prim:
        fallback = [
            lbl for lbl in ranked
            if not _is_uncensored_label(lbl)
            and not (
                skip_weak_public_coding
                and (profiles.get(lbl) or {}).get("pub_matched")
                and float((profiles.get(lbl) or {}).get("pub_coding", 0.50)) < 0.40
            )
        ]
        healthy_fallback = [
            lbl for lbl in fallback
            if not _is_broken_primary_profile(profiles.get(lbl))
            and not (profiles.get(lbl) or {}).get("runtime_degraded")
        ]
        non_broken_fallback = [
            lbl for lbl in fallback
            if not _is_broken_primary_profile(profiles.get(lbl))
        ]
        prim = (
            healthy_fallback[:min_count]
            or non_broken_fallback[:min_count]
            or fallback[:min_count]
            or [lbl for lbl in ranked if not _is_uncensored_label(lbl)][:min_count]
            or ranked[:min_count]
        )
    return prim


def _split_paid_tail(items: list[str], *, local_providers: set[str] | frozenset[str] | None = None) -> tuple[list[str], list[str]]:
    safe_items = [
        x for x in items
        if not _is_infron_paid_label(x) and (x or "").strip().lower() != "openrouter/meta/muse-glimmer-1.5"
    ]
    free_items = [x for x in safe_items if not _is_paid_label(x, local_providers=local_providers)]
    paid_items = [x for x in safe_items if _is_paid_label(x, local_providers=local_providers)]
    return free_items, paid_items


def _validate_opencode_cli() -> tuple[bool, str]:
    oc_bin = str(OPENCODE_BIN) if OPENCODE_BIN.exists() else "opencode"
    try:
        proc = subprocess.run(
            [oc_bin, "debug", "config"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "opencode debug config failed")[:200]
        return True, "ok"
    except Exception as exc:
        return False, str(exc)


def _heal_opencode_agents(
    opencode_data: dict[str, Any],
    meta: dict[str, dict[str, Any]],
    profiles: dict[str, dict[str, Any]],
    zen_models: list[str],
    dry_run: bool,
    go_models: list[str] | None = None,
    runtime_degraded: dict[str, str] | None = None,
) -> list[str]:
    """Self-heal opencode.json default model & agents.* with hysteresis (preserves live opencode-go/* & paid reviewer)."""
    changes: list[str] = []
    local_providers = _local_providers_from_opencode(opencode_data)
    agents = opencode_data.get("agents") or {}
    valid_free = {lbl for lbl, m in meta.items() if not m["paid"] and m["provider"] != "groq"}
    zen_set = set(zen_models)
    go_set = set(go_models or [])
    rt_degraded = runtime_degraded or {}

    def _is_rt_degraded(lbl: str) -> bool:
        p = profiles.get(lbl)
        return bool((p and p.get("runtime_degraded")) or (lbl in rt_degraded))

    def _is_live_go(lbl: str) -> bool:
        return lbl.startswith("opencode-go/") and (len(go_set) < 3 or lbl in go_set)

    def _is_available(lbl: str) -> bool:
        if lbl.startswith("opencode-go/"):
            return _is_live_go(lbl)
        if lbl.startswith("opencode/"):
            return (not zen_set) or (lbl in zen_set)
        return lbl in valid_free

    def _needs_heal(lbl: str) -> tuple[bool, str]:
        if not lbl or not _is_available(lbl):
            return True, "retired_or_missing"
        p = profiles.get(lbl)
        if not p:
            if lbl in rt_degraded:
                return True, f"runtime_degraded({rt_degraded[lbl]})"
            return False, "unbenchmarked_keep"
        if p["consecutive_failures"] >= 2 or p["status"] in ("unhealthy", "hard_dead"):
            return True, f"unhealthy(fail_streak={p['consecutive_failures']})"
        if _is_rt_degraded(lbl):
            return True, f"runtime_degraded(err={p.get('runtime_err_rate', 0.0)*100:.0f}%,streak={p.get('runtime_fail_streak', 0)})"
        if p["overall"] < 0.65 and not p["latest_ok"]:
            return True, f"degraded({p['overall']*100:.0f}%)"
        return False, "healthy"

    go_active = bool(go_set) or str(opencode_data.get("model") or "").startswith("opencode-go/")

    def _pick_best(pool: list[str], score_fn) -> str | None:
        if not pool:
            return None
        ranked = _rank_candidates(pool, profiles, score_fn, max_per_capped_in_top=1, top_window=4)
        if go_active:
            non_zen = [lbl for lbl in ranked if not lbl.startswith("opencode/")]
            zen = [lbl for lbl in ranked if lbl.startswith("opencode/")]
            ordered = non_zen + zen
        else:
            ordered = ranked
        for lbl in ordered:
            p = profiles.get(lbl)
            if p and p["consecutive_failures"] == 0 and p["latest_ok"] and not _is_rt_degraded(lbl):
                return lbl
        for lbl in ordered:
            if not _is_rt_degraded(lbl):
                return lbl
        return ordered[0] if ordered else None

    def _pick_best_for_degraded_go(cur: str, fallback_pool: list[str], score_fn) -> str | None:
        """Pick a healthy replacement for a severely runtime_degraded live opencode-go/* model.

        Prefers another healthy opencode-go/* model in the same off-quota/active tier first,
        then falls back to the healthy role pool. Never returns a runtime_degraded candidate.
        """
        healthy_go = [
            g for g in sorted(go_set)
            if g != cur
            and not _is_rt_degraded(g)
            and (profiles.get(g) or {}).get("consecutive_failures", 0) < 2
            and (profiles.get(g) or {}).get("status") not in ("unhealthy", "hard_dead")
        ]
        if common.is_go_off_quota(cur):
            same_tier = [g for g in healthy_go if common.is_go_off_quota(g)]
            cand = _pick_best(same_tier, score_fn)
        else:
            same_tier = [g for g in healthy_go if not common.is_go_off_quota(g)]
            cand = _pick_best(same_tier, score_fn) or _pick_best(healthy_go, score_fn)
        if not cand:
            cand = _pick_best(fallback_pool, score_fn)
        if cand and _is_rt_degraded(cand):
            return None
        return cand

    import policy as _policy

    def _is_renewing_free(lbl: str) -> bool:
        try:
            return _policy.provider_cost_bucket(lbl) == _policy.BUCKET_RENEWING_FREE
        except Exception:
            return not meta.get(lbl, {}).get("paid", True)

    # Candidate pools respecting OpenCode policies (never groq; no routeway for standard coding;
    # prefer BUCKET_RENEWING_FREE to match verify-stack opencode_model_invariant_errors)
    all_non_groq_clean = [
        lbl for lbl, m in meta.items()
        if not m["paid"] and m["provider"] not in ("groq", "routeway") and not m["uncensored"] and _is_available(lbl)
    ]
    non_groq_clean = [lbl for lbl in all_non_groq_clean if _is_renewing_free(lbl)] or all_non_groq_clean
    mega_pool = [lbl for lbl in non_groq_clean if meta[lbl]["ctx"] >= 900_000]
    vision_pool = [lbl for lbl in non_groq_clean if meta[lbl]["vision"]]
    non_zen_vision = [lbl for lbl in vision_pool if not lbl.startswith("opencode/")]
    if non_zen_vision:
        vision_pool = non_zen_vision
    fast_pool = [
        lbl for lbl in non_groq_clean
        if (profiles.get(lbl, {}).get("avg_latency_s") or 99.0) <= 15.0
    ] or non_groq_clean
    all_uncensored_pool = [
        lbl for lbl, m in meta.items()
        if not m["paid"] and m["provider"] != "groq" and m["uncensored"] and _is_available(lbl)
    ]
    uncensored_pool = [lbl for lbl in all_uncensored_pool if _is_renewing_free(lbl)] or all_uncensored_pool

    role_specs: list[tuple[str, list[str], Any]] = [
        ("boss", mega_pool or non_groq_clean, lambda p: 0.65 * (0.45 * p["agent"] + 0.35 * p["coding"] + 0.20 * p["overall"]) + 0.35 * (0.70 * p.get("pub_agent", 0.5) + 0.30 * p.get("pub_reasoning", p.get("pub_general", 0.5)))),
        ("worker", mega_pool or non_groq_clean, lambda p: 0.65 * (0.50 * p["coding"] + 0.30 * p["agent"] + 0.20 * p["overall"]) + 0.35 * (0.60 * p.get("pub_coding", 0.5) + 0.40 * p.get("pub_agent", 0.5))),
        ("general", mega_pool or non_groq_clean, lambda p: 0.65 * (0.50 * p["coding"] + 0.30 * p["agent"] + 0.20 * p["overall"]) + 0.35 * p.get("pub_coding", 0.5)),
        ("mega", mega_pool or non_groq_clean, lambda p: 0.65 * (0.55 * p["analyze"] + 0.45 * p["overall"]) + 0.35 * p.get("pub_reasoning", p.get("pub_general", 0.5))),
        ("summarizer", mega_pool or non_groq_clean, lambda p: 0.65 * (0.60 * p["analyze"] + 0.40 * p["overall"]) + 0.35 * p.get("pub_general", 0.5)),
        ("architect", non_groq_clean, lambda p: 0.65 * (0.50 * p["coding"] + 0.35 * p["reasoning"] + 0.15 * p["overall"]) + 0.35 * (0.50 * p.get("pub_coding", 0.5) + 0.50 * p.get("pub_reasoning", p.get("pub_general", 0.5)))),
        ("compaction", non_groq_clean, lambda p: 0.65 * (0.50 * p["coding"] + 0.50 * p["overall"]) + 0.35 * p.get("pub_general", 0.5)),
        ("explore", non_groq_clean, lambda p: 0.65 * (0.50 * p["coding"] + 0.50 * p["overall"]) + 0.35 * p.get("pub_coding", 0.5)),
        ("fast", fast_pool, lambda p: 0.65 * (0.50 * p["overall"] + 0.50 * p["coding"]) + 0.35 * p.get("pub_general", 0.5)),
        ("vision", vision_pool or non_groq_clean, lambda p: 0.65 * (0.55 * p["coding"] + 0.45 * p["overall"]) + 0.35 * p.get("pub_vision", p.get("pub_general", 0.5))),
        ("uncensored", uncensored_pool, lambda p: 0.65 * (0.50 * p["coding"] + 0.50 * p["overall"]) + 0.35 * p.get("pub_general", 0.5)),
    ]

    # Top-level default `model` (preserve healthy live opencode-go/* defaults; heal if runtime_degraded)
    cur_top = str(opencode_data.get("model") or "")
    _top_score_fn = lambda p: 0.50 * p["coding"] + 0.50 * p["overall"]
    if _is_live_go(cur_top):
        if _is_rt_degraded(cur_top):
            _, reason_top = _needs_heal(cur_top)
            rep = _pick_best_for_degraded_go(cur_top, non_groq_clean, _top_score_fn)
            if rep and rep != cur_top:
                changes.append(f"HEAL opencode.json model ({reason_top}): {cur_top} -> {rep}")
                if not dry_run:
                    opencode_data["model"] = rep
    elif not _is_paid_label(cur_top, local_providers=local_providers):
        need_top, reason_top = _needs_heal(cur_top)
        if need_top:
            rep = _pick_best(non_groq_clean, _top_score_fn)
            if rep and rep != cur_top:
                changes.append(f"HEAL opencode.json model ({reason_top}): {cur_top} -> {rep}")
                if not dry_run:
                    opencode_data["model"] = rep

    # Individual agents (NEVER touch paid non-Go models like `reviewer`; preserve healthy live
    # `opencode-go/*` defaults, but heal them when severely `runtime_degraded`)
    for role, pool, score_fn in role_specs:
        acfg = agents.get(role)
        if not isinstance(acfg, dict):
            continue
        cur = str(acfg.get("model") or "")
        if _is_live_go(cur):
            if _is_rt_degraded(cur):
                _, reason = _needs_heal(cur)
                best = _pick_best_for_degraded_go(cur, pool, score_fn)
                if best and best != cur:
                    changes.append(f"HEAL opencode.json agents.{role} ({reason}): {cur} -> {best}")
                    if not dry_run:
                        acfg["model"] = best
            continue
        if _is_paid_label(cur, local_providers=local_providers) and not cur.startswith("opencode-go/"):
            continue
        need, reason = _needs_heal(cur)
        if not need and role == "vision" and cur.startswith("opencode/") and non_zen_vision:
            need, reason = True, "zen_vision_avoidance"
        best = _pick_best(pool, score_fn)
        if not best or best == cur:
            continue
        # Hysteresis: heal immediately if retired/unhealthy, OR upgrade only on decisive +0.20 margin
        cur_p = profiles.get(cur)
        best_p = profiles.get(best)
        decisive_upgrade = (
            not need
            and cur_p is not None
            and best_p is not None
            and not _is_rt_degraded(best)
            and best_p["consecutive_failures"] == 0
            and best_p["latest_ok"]
            and (score_fn(best_p) - score_fn(cur_p)) >= 0.20
            and best_p["samples"] >= 2
        )
        if need or decisive_upgrade:
            # Never replace an agent with a broken or degraded candidate unless current is retired/missing.
            if best_p is not None and reason != "retired_or_missing":
                if _is_broken_primary_profile(best_p) or (
                    best_p.get("status") == "degraded_temp" and float(best_p.get("overall", 0.0)) < 0.70
                ):
                    continue
            tag = reason if need else f"upgrade({score_fn(cur_p)*100:.0f}%->{score_fn(best_p)*100:.0f}%)"
            changes.append(f"HEAL opencode.json agents.{role} ({tag}): {cur} -> {best}")
            if not dry_run:
                acfg["model"] = best

    return changes


_ANALYZE_PRIMARY_KEYS = frozenset({"DEEPSEEK_ANALYZE_PRIMARY", "DEEPSEEK_ANALYZE_MEGA_PRIMARY"})
_ANALYZE_PRIMARY_EXCLUDED_PROVIDERS = frozenset({"apinex", "tokenlab"})


def _cost_bucket_for_label(
    lbl: str,
    go_models_meta: dict | None = None,
    *,
    oc_providers: dict[str, Any] | None = None,
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> int:
    go_tier = None
    if go_models_meta and (lbl or "").startswith("opencode-go/"):
        meta = go_models_meta.get((lbl or "").split("/", 1)[1])
        if isinstance(meta, dict):
            go_tier = meta.get("tier")
    oc_provider, model_meta, _ = _resolve_oc_provider_and_meta(
        lbl,
        oc_providers=oc_providers,
        oc_provider=oc_provider,
        model_meta=model_meta,
    )
    return common.provider_cost_bucket(lbl, go_tier=go_tier, oc_provider=oc_provider, model_meta=model_meta)


def _merge_primary_go_models(
    key: str,
    base_items: list[str],
    selected_go: list[str],
    *,
    go_models_meta: dict | None = None,
) -> list[str]:
    """Integrate 0%-quota Go primaries before secondary-free tiers.

    - BUCKET_RENEWING_FREE Go models are inserted ahead of BUCKET_SECONDARY_FREE
      (apinex/tokenlab/cheapllm) instead of appended at the end.
    - For DEEPSEEK_ANALYZE_PRIMARY / DEEPSEEK_ANALYZE_MEGA_PRIMARY, exclude flaky
      apinex and finite tokenlab when renewing-free models exist (they remain in
      DEEPSEEK_ANALYZE*_MODELS fallback chains).
    """
    items = list(base_items)
    renewing_go: list[str] = []
    other_go: list[str] = []
    seen_go: set[str] = set()
    for go_lbl in selected_go:
        if not go_lbl or go_lbl in seen_go:
            continue
        seen_go.add(go_lbl)
        if _cost_bucket_for_label(go_lbl, go_models_meta) == common.BUCKET_RENEWING_FREE:
            renewing_go.append(go_lbl)
        else:
            other_go.append(go_lbl)

    if renewing_go:
        first_non_renewing = next(
            (
                i
                for i, lbl in enumerate(items)
                if _cost_bucket_for_label(lbl, go_models_meta) != common.BUCKET_RENEWING_FREE
            ),
            len(items),
        )
        leading_set = set(items[:first_non_renewing])
        to_insert = [g for g in renewing_go if g not in leading_set]
        if to_insert:
            tail = [lbl for lbl in items[first_non_renewing:] if lbl not in to_insert]
            items = items[:first_non_renewing] + to_insert + tail

    for go_lbl in other_go:
        if go_lbl not in items:
            items.append(go_lbl)

    if key in _ANALYZE_PRIMARY_KEYS:
        has_renewing_free = any(
            _cost_bucket_for_label(lbl, go_models_meta) == common.BUCKET_RENEWING_FREE
            for lbl in items
        )
        if has_renewing_free:
            filtered = [
                lbl
                for lbl in items
                if lbl.split("/", 1)[0] not in _ANALYZE_PRIMARY_EXCLUDED_PROVIDERS
            ]
            if filtered:
                items = filtered

    if key == "OPENCODE_PRIMARY_MODELS":
        strong = [lbl for lbl in items if not _is_lightweight_agent_label(lbl)]
        if strong:
            items = strong

    return items


def optimize_configs(
    *,
    dry_run: bool = False,
    zen_models: list[str] | None = None,
    refresh_public: bool = False,
) -> list[str]:
    """Dynamically re-rank free-router.env chains & self-heal opencode.json using hybrid live + public benchmarks."""
    import benchmarks as ds_benchmarks
    import qualify as ds_qualify

    if not OPENCODE_JSON.exists() or not ENV_FILE.exists():
        return []

    history = load_history()
    profiles = compute_rolling_profiles(history)
    if not profiles:
        return []

    try:
        opencode_data = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    cordis_docs = yaml.safe_load(CORDIS_YML.read_text(encoding="utf-8")) if (yaml and CORDIS_YML.exists()) else []
    live_zen = zen_models if zen_models is not None else ds_qualify.list_opencode_free_models()
    # Allow Zen models that are already configured in env/opencode.json OR passed live qualification (>=75%)
    env_text = ENV_FILE.read_text(encoding="utf-8")
    allowed_zen: set[str] = set()
    for lbl in live_zen:
        p = profiles.get(lbl)
        if _is_broken_primary_profile(p):
            continue
        if lbl in env_text or (p and p["overall"] >= 0.75 and p["latest_ok"]):
            allowed_zen.add(lbl)
    meta = _build_model_metadata(opencode_data, cordis_docs or [], live_zen, allowed_zen=allowed_zen)

    # Enrich rolling live profiles with live OpenCode catalog + runtime reliability + public benchmarks
    oc_cat: dict[str, Any] = {}
    try:
        import opencode_catalog as ds_oc_cat
        oc_cat = ds_oc_cat.refresh_opencode_catalog(force=refresh_public)
    except Exception:
        oc_cat = {}

    runtime_degraded: dict[str, str] = {}
    try:
        import router as ds_router
        import symbiosis as ds_symbiosis
        runtime_health = ds_router.get_runtime_health(window_days=3)
        runtime_degraded = ds_symbiosis.apply_runtime_reliability(profiles, runtime_health)
    except Exception:
        ds_symbiosis = None  # type: ignore[assignment]

    try:
        pub_cache = ds_benchmarks.refresh_public_benchmarks(force=refresh_public)
        all_score_labels = list(meta.keys()) + [
            f"opencode-go/{mid}" for mid in ((oc_cat.get("go_models") or {}).keys() if isinstance(oc_cat, dict) else [])
        ]
        pub_scores = ds_benchmarks.lookup_public_scores(all_score_labels, cache=pub_cache)
    except Exception:
        pub_scores = {}

    for lbl, prof in profiles.items():
        ps = pub_scores.get(lbl) or {}
        prof["pub_general"] = float(ps.get("pub_general", 0.50))
        prof["pub_coding"] = float(ps.get("pub_coding", 0.50))
        prof["pub_agent"] = float(ps.get("pub_agent", 0.50))
        prof["pub_reasoning"] = float(ps.get("pub_reasoning", prof["pub_general"]))
        prof["pub_vision"] = float(ps.get("pub_vision", prof["pub_general"]))
        prof["pub_matched"] = bool(ps.get("matched", False))

    go_models_meta = oc_cat.get("go_models") if isinstance(oc_cat, dict) else None
    supersede_meta, supersede_peers = versions.build_supersede_bundle(
        opencode_data=opencode_data,
        go_models=go_models_meta if isinstance(go_models_meta, dict) else None,
        extra_labels=list(meta.keys()),
    )
    # Ensure all non-paid, non-deprecated free models from managed providers are included.
    managed_providers = set(common.get_managed_free_providers(opencode_data) or [])
    for prov in managed_providers:
        pdata = (opencode_data.get("provider") or {}).get(prov, {})
        if not isinstance(pdata, dict):
            pdata = {}
        for mid, mdata in (pdata.get("models") or {}).items():
            if not isinstance(mdata, dict) or mdata.get("status") == "deprecated":
                continue
            try:
                if not common.is_free_provider_model(prov, str(mid), oc_provider=pdata, model_meta=mdata):
                    continue
            except Exception:
                continue
            lbl = f"{prov}/{mid}"
            explicit_ctx = _extract_explicit_context(mdata)
            inp_mods = (mdata.get("modalities") or {}).get("input") if isinstance(mdata.get("modalities"), dict) else None
            has_image_mod = isinstance(inp_mods, list) and "image" in inp_mods
            if lbl in meta:
                if explicit_ctx > 0:
                    meta[lbl]["ctx"] = explicit_ctx
                if has_image_mod:
                    meta[lbl]["vision"] = True
                meta[lbl]["paid"] = False
            else:
                low = str(mid).lower()
                ctx = _infer_model_context(str(prov), str(mid), mdata)
                meta[lbl] = {
                    "provider": prov,
                    "id": str(mid),
                    "ctx": ctx,
                    "vision": has_image_mod or any(t in low for t in ("-vl", "vision", "omni", "gemma-4-31b", "minicpm", "gemini-2", "gemini-3")),
                    "uncensored": _is_uncensored_label(lbl),
                    "paid": False,
                }

    quarantined_402_provs: set[str] = (
        ds_symbiosis._quarantined_402_providers(profiles) if ds_symbiosis is not None else set()
    )
    def _is_402_quarantined(lbl: str) -> bool:
        prov = lbl.split("/", 1)[0].strip().lower() if "/" in lbl else ""
        if prov not in quarantined_402_provs:
            return False
        p = profiles.get(lbl)
        return not (isinstance(p, dict) and p.get("latest_ok") is True and float(p.get("overall", 0.0)) > 0.0)

    http_free = versions.drop_superseded_versions(
        [
            lbl for lbl, m in meta.items()
            if not m["paid"] and m["provider"] != "opencode" and not _is_402_quarantined(lbl)
        ],
        profiles=profiles,
        metadata=supersede_meta,
        peers=supersede_peers,
    )
    mega_free = [lbl for lbl in http_free if meta[lbl]["ctx"] >= 900_000]

    def _provider_max_tpm(prov: str) -> int:
        pdata = (opencode_data.get("provider") or {}).get(prov, {})
        if not isinstance(pdata, dict):
            pdata = {}
        pol = common.get_provider_policy(prov, pdata)
        val = pol.get("max_tpm")
        if val is None:
            custom = {}
            try:
                custom = common._extract_custom_policy(pdata) if hasattr(common, "_extract_custom_policy") else {}
            except Exception:
                custom = {}
            val = custom.get("max_tpm")
        try:
            return int(val) if val is not None else 0
        except (TypeError, ValueError):
            return 0

    oc_agent_pool = versions.drop_superseded_versions(
        [
            lbl for lbl, m in meta.items()
            if not m["paid"]
            and m["provider"] not in ("groq", "routeway")
            and not _is_402_quarantined(lbl)
            and not (0 < _provider_max_tpm(m["provider"]) <= 10000)
        ],
        profiles=profiles,
        metadata=supersede_meta,
        peers=supersede_peers,
    )

    # Live quality gates (ensure ONLY proven reliable live endpoints enter *_PRIMARY)
    ask_live = lambda p: _blend_real_regression(0.45 * p["reasoning"] + 0.35 * p["overall"] + 0.20 * p["coding"], p, weight=0.15)
    draft_live = draft_live_score
    analyze_live = lambda p: _blend_real_regression(0.55 * p["analyze"] + 0.25 * p["overall"] + 0.20 * p["coding"], p, weight=0.20)
    agent_live = agent_live_score

    # Hybrid ranking scores: 65% live rolling endpoint quality + 35% public benchmark strength
    # (AA + SWE + Aider + Arena text/coding/hard/webdev/agent/vision + Terminal-Bench + Bug Hunt + AI Coding Daily)
    ask_score = lambda p: 0.65 * ask_live(p) + 0.35 * (0.65 * p.get("pub_reasoning", p.get("pub_general", 0.50)) + 0.35 * p.get("pub_general", 0.50))
    draft_score = draft_rank_score
    analyze_score = lambda p: 0.65 * analyze_live(p) + 0.35 * (0.70 * p.get("pub_reasoning", p.get("pub_general", 0.50)) + 0.30 * p.get("pub_general", 0.50))
    agent_score = lambda p: 0.65 * agent_live(p) + 0.35 * p.get("pub_agent", 0.50)
    fallback_score = lambda p: 0.65 * _blend_real_regression(p["overall"], p, weight=0.15) + 0.35 * p.get("pub_general", 0.50)

    ask_ranked = _rank_candidates(http_free, profiles, ask_score, max_per_capped_in_top=2, top_window=5)
    draft_ranked = _rank_candidates(http_free, profiles, draft_score, max_per_capped_in_top=1, top_window=5, coding_rank=True)
    analyze_ranked = _rank_candidates(http_free, profiles, analyze_score, max_per_capped_in_top=1, top_window=5)
    mega_ranked = _rank_candidates(mega_free, profiles, analyze_score, max_per_capped_in_top=2, top_window=5, prefer_high_rpm=True)
    fallback_ranked = _rank_candidates(http_free, profiles, fallback_score, max_per_capped_in_top=2, top_window=6)
    oc_ranked = _rank_candidates(oc_agent_pool, profiles, agent_score, max_per_capped_in_top=0, top_window=6, prefer_high_rpm=True)

    ask_primary = _select_primaries(ask_ranked, profiles, ask_live, max_count=10)
    draft_primary = _select_primaries(
        draft_ranked,
        profiles,
        draft_primary_gate,
        min_score=0.80,
        max_count=11,
        skip_weak_public_coding=True,
    )
    analyze_primary_pool = [
        lbl for lbl in analyze_ranked
        if lbl.split("/", 1)[0] not in _ANALYZE_PRIMARY_EXCLUDED_PROVIDERS
    ] or analyze_ranked
    mega_primary_pool = [
        lbl for lbl in mega_ranked
        if lbl.split("/", 1)[0] not in _ANALYZE_PRIMARY_EXCLUDED_PROVIDERS
    ] or mega_ranked
    analyze_primary = _select_primaries(analyze_primary_pool, profiles, analyze_live, max_count=11)
    mega_primary = _select_primaries(mega_primary_pool, profiles, analyze_live, max_count=6, min_count=3)
    oc_primary = _select_primaries(
        oc_ranked,
        profiles,
        agent_primary_gate,
        min_score=0.82,
        max_count=6,
        min_count=3,
        skip_weak_public_coding=True,
    )
    oc_fallback_free = [lbl for lbl in oc_ranked if lbl not in oc_primary]

    desired_free: dict[str, list[str]] = {
        "DEEPSEEK_ASK_PRIMARY": ask_primary,
        "DEEPSEEK_ASK_MODELS": ask_ranked,
        "DEEPSEEK_DRAFT_PRIMARY": draft_primary,
        "DEEPSEEK_DRAFT_MODELS": draft_ranked,
        "DEEPSEEK_ANALYZE_PRIMARY": analyze_primary,
        "DEEPSEEK_ANALYZE_MODELS": analyze_ranked,
        "DEEPSEEK_ANALYZE_MEGA_PRIMARY": mega_primary,
        "DEEPSEEK_ANALYZE_MEGA_MODELS": mega_ranked,
        "DEEPSEEK_FALLBACKS": fallback_ranked[:16],
        "OPENCODE_MODEL": oc_primary[:1],
        "OPENCODE_PRIMARY_MODELS": oc_primary,
        "OPENCODE_FALLBACK_MODELS": oc_fallback_free,
    }

    live_go = ds_qualify.list_opencode_go_models()
    live_go_set = set(live_go)
    if isinstance(oc_cat, dict) and oc_cat.get("go_models"):
        live_go_set |= {f"opencode-go/{mid}" for mid in oc_cat["go_models"].keys()}

    env_raw_lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    env_cfg: dict[str, str] = {}
    for raw_line in env_raw_lines:
        s = raw_line.strip()
        if s and not s.startswith("#") and "=" in s:
            ek, ev = s.split("=", 1)
            env_cfg[ek.strip()] = ev.strip()
    demoted_models = (
        ds_symbiosis.parse_demoted_models(env_cfg, catalog=oc_cat, profiles=profiles, pub_scores=pub_scores)
        if ds_symbiosis is not None
        else set()
    )
    excluded_go_primaries = set(demoted_models) | set(runtime_degraded.keys())

    changes: list[str] = []
    new_env_lines: list[str] = []
    env_changed = False

    _role_for_key = {
        "DEEPSEEK_ASK_PRIMARY": ("ask", True),
        "DEEPSEEK_DRAFT_PRIMARY": ("draft", True),
        "DEEPSEEK_ANALYZE_PRIMARY": ("analyze", True),
        "DEEPSEEK_ANALYZE_MEGA_PRIMARY": ("mega", True),
        "OPENCODE_PRIMARY_MODELS": ("agent", False),
    }

    for raw_line in env_raw_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            new_env_lines.append(raw_line)
            continue
        k, v = raw_line.split("=", 1)
        key = k.strip()
        if key not in desired_free:
            new_env_lines.append(raw_line)
            continue

        orig_items = [x.strip() for x in v.strip().split(",") if x.strip()]
        _, paid_tail = _split_paid_tail(orig_items, local_providers=_local_providers_from_opencode(opencode_data))
        # Preserve paid tails verbatim on fallback/models lists; on *_PRIMARY and
        # OPENCODE_PRIMARY_MODELS dynamically integrate live opencode-go/* primaries (never paid OpenRouter).
        keep_paid = key.endswith("_MODELS") and not key.endswith("_PRIMARY_MODELS")
        if key in ("DEEPSEEK_FALLBACKS", "OPENCODE_FALLBACK_MODELS"):
            keep_paid = True
        keep_go_primary = key.endswith("_PRIMARY") or key == "OPENCODE_PRIMARY_MODELS"
        new_items = list(desired_free[key])
        if keep_go_primary:
            orig_go = [
                lbl for lbl in orig_items
                if lbl.startswith("opencode-go/") and (len(live_go_set) < 3 or lbl in live_go_set)
            ]
            go_models_meta = oc_cat.get("go_models") if isinstance(oc_cat, dict) else None
            if ds_symbiosis is not None and isinstance(go_models_meta, dict) and go_models_meta:
                role_name, http_only = _role_for_key.get(key, ("ask", True))
                # Only 0%-quota Go models enter *_PRIMARY so metered Go quota lasts the full 30-day cycle;
                # metered Go Eco/Pro remain in fallback chains (keep_paid) as overflow safety net.
                selected_go = ds_symbiosis.select_dynamic_go_primaries(
                    oc_cat,
                    profiles,
                    orig_go,
                    role=role_name,
                    demoted=demoted_models,
                    http_only=http_only,
                    pub_scores=pub_scores,
                    include_metered=False,
                    runtime_degraded=runtime_degraded,
                )
            else:
                import quota as quota_tracker

                selected_go = [
                    g for g in orig_go
                    if g not in excluded_go_primaries and quota_tracker.is_opencode_go_off_quota(g)
                ]
            new_items = _merge_primary_go_models(
                key,
                new_items,
                selected_go,
                go_models_meta=go_models_meta if isinstance(go_models_meta, dict) else None,
            )
        if keep_paid:
            for p_lbl in paid_tail:
                if p_lbl not in new_items:
                    new_items.append(p_lbl)

        go_models_meta = oc_cat.get("go_models") if isinstance(oc_cat, dict) else None
        retired_go = set()
        if go_sync.catalog_is_trustworthy(go_models_meta if isinstance(go_models_meta, dict) else None):
            live_go_labels = go_sync.live_go_labels(go_models_meta)
            retired_go = {
                lbl for lbl in orig_items
                if lbl.startswith("opencode-go/") and lbl not in live_go_labels
            }
        new_items = go_sync.apply_go_chain_policy(
            key,
            new_items,
            go_models_meta if isinstance(go_models_meta, dict) else {},
            retired=retired_go,
            add_missing=True,
            profiles=profiles,
            excluded_primaries=excluded_go_primaries,
        )

        drop_fn = (
            versions.drop_superseded_for_add
            if go_sync.is_primary_key(key) or key == "OPENCODE_MODEL"
            else versions.drop_superseded_versions
        )
        new_items = drop_fn(
            new_items,
            profiles=profiles,
            metadata=supersede_meta,
            peers=supersede_peers,
        )
        go_active = bool(live_go_set) or bool(str(env_cfg.get("OPENCODE_GO_API_KEY") or "").strip())
        new_items = go_sync.prefer_go_head_when_go_active(key, new_items, go_active=go_active)
        if key == "OPENCODE_FALLBACK_MODELS":
            oc_prim_set = set(desired_free.get("OPENCODE_PRIMARY_MODELS") or [])
            # Also exclude off-quota Go primaries that prefer_go_head_when_go_active places in OPENCODE_PRIMARY_MODELS
            if go_active and isinstance(go_models_meta, dict):
                oc_prim_set |= {
                    f"opencode-go/{mid}"
                    for mid, gm in go_models_meta.items()
                    if isinstance(gm, dict) and gm.get("tier") == "off_quota" and f"opencode-go/{mid}" not in excluded_go_primaries
                }
            dedup_fb = [lbl for lbl in new_items if lbl not in oc_prim_set]
            if dedup_fb:
                new_items = dedup_fb
        new_items = _move_openrouter_paid_last(new_items, keep_openrouter_paid=keep_paid)
        if key in AGENTROUTER_PRIORITY_CHAINS:
            _ar_active, _ar_spent, _ar_remaining = agentrouter_credit_status()
            if _ar_active:
                new_items = pin_agentrouter_family_priority(new_items)
            else:
                new_items = [x for x in new_items if x != AGENTROUTER_LABEL]

        if new_items and new_items != orig_items:
            env_changed = True
            head_old = ",".join(orig_items[:3])
            head_new = ",".join(new_items[:3])
            if head_old != head_new:
                changes.append(f"REORDER free-router.env {key} (top3: {head_old} -> {head_new})")
            new_env_lines.append(f"{key}={','.join(new_items)}")
        else:
            new_env_lines.append(raw_line)

    oc_changes = _heal_opencode_agents(
        opencode_data,
        meta,
        profiles,
        live_zen,
        dry_run=dry_run,
        go_models=sorted(live_go_set),
        runtime_degraded=runtime_degraded,
    )
    if ds_symbiosis is not None:
        refusal_changes = ds_symbiosis.heal_refusal_fallback(opencode_data, meta, profiles, dry_run=dry_run)
        oc_changes.extend(refusal_changes)
    changes.extend(oc_changes)

    retired_for_routes = set()
    go_models_meta = oc_cat.get("go_models") if isinstance(oc_cat, dict) else None
    if go_sync.catalog_is_trustworthy(go_models_meta if isinstance(go_models_meta, dict) else None):
        live_go_labels = go_sync.live_go_labels(go_models_meta)
        retired_for_routes = {
            lbl for lbl in go_sync.collect_referenced_go_labels(opencode_data=opencode_data)
            if lbl not in live_go_labels
        }

    def _run_side_syncs(*, is_dry_run: bool) -> list[str]:
        side: list[str] = []
        if ds_symbiosis is not None:
            side.extend(ds_symbiosis.heal_cordis_defaults(CORDIS_YML, meta, profiles, dry_run=is_dry_run))
            side.extend(
                ds_symbiosis.generate_dynamic_routes(
                    opencode_data,
                    meta,
                    profiles,
                    oc_cat,
                    dry_run=is_dry_run,
                    runtime_degraded=runtime_degraded,
                    pub_scores=pub_scores,
                )
            )
            side.extend(ds_symbiosis.regenerate_budget_models_skill(oc_cat, env_cfg, dry_run=is_dry_run))
        side.extend(
            routes_sync.align_routes_with_opencode(
                opencode_data,
                routes_paths=[ROUTES_TS],
                retired=retired_for_routes,
                dry_run=is_dry_run,
            )
        )
        try:
            import client_model_sync as ds_client_sync
            side.extend(ds_client_sync.sync_clients(dry_run=is_dry_run))
        except Exception as _e:
            side.append(f"client_model_sync failed: {_e}")
        return side

    if dry_run:
        changes.extend(_run_side_syncs(is_dry_run=True))
        return changes

    if env_changed or oc_changes:
        # Persist atomically with backup + live validation + automatic rollback BEFORE
        # mutating derived files (routes.ts, dynamic-routes.json, SKILL.md, cordis.patch.yml).
        env_bak: Path | None = None
        oc_bak: Path | None = None
        try:
            if env_changed:
                _norm_lines: list[str] = []
                for _ln in new_env_lines:
                    _k, _sep, _v = _ln.partition("=")
                    if _sep and _k.startswith(("DEEPSEEK_", "OPENCODE_")) and "://" not in _v:
                        _items = [x.strip() for x in _v.split(",") if x.strip()]
                        if _items and any("/" in x for x in _items):
                            _norm_lines.append(f"{_k}=" + ",".join(_move_openrouter_paid_last(_items, keep_openrouter_paid=True)))
                            continue
                    _norm_lines.append(_ln)
                env_bak = _atomic_write_text(ENV_FILE, "\n".join(_norm_lines) + "\n", mode=0o600, backup=True)
            if oc_changes:
                oc_text = json.dumps(opencode_data, indent=2, ensure_ascii=False) + "\n"
                json.loads(oc_text)
                oc_bak = _atomic_write_text(OPENCODE_JSON, oc_text, mode=0o600, backup=True)
                ok_cli, msg = _validate_opencode_cli()
                if not ok_cli:
                    raise RuntimeError(f"opencode debug config failed: {msg}")
        except Exception as exc:
            if env_bak and env_bak.exists():
                shutil.copy2(env_bak, ENV_FILE)
                os.chmod(ENV_FILE, 0o600)
            if oc_bak and oc_bak.exists():
                shutil.copy2(oc_bak, OPENCODE_JSON)
                os.chmod(OPENCODE_JSON, 0o600)
            raise RuntimeError(f"Optimization validation failed; rolled back cleanly ({exc})") from exc

    side_backups: list[tuple[Path, Path]] = []
    dyn_routes_path = getattr(ds_symbiosis, "DYNAMIC_ROUTES_PATH", None) if ds_symbiosis is not None else None
    for derived_path in (ROUTES_TS, dyn_routes_path):
        if derived_path is not None and Path(derived_path).is_file():
            bak_path = Path(derived_path).with_name(f"{Path(derived_path).name}.bak")
            shutil.copy2(derived_path, bak_path)
            side_backups.append((Path(derived_path), bak_path))
    try:
        changes.extend(_run_side_syncs(is_dry_run=False))
    except Exception as exc:
        for orig_path, bak_path in side_backups:
            if bak_path.exists():
                shutil.copy2(bak_path, orig_path)
        raise RuntimeError(f"Side-sync failed; restored derived files ({exc})") from exc
    return changes


def _load_maint_state(path: Path | None = None) -> dict[str, Any]:
    target = path if path is not None else MAINT_STATE_PATH
    if not target.exists():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _save_maint_state(patch: dict[str, Any]) -> None:
    cur: dict[str, Any] = {}
    if MAINT_STATE_PATH.exists():
        try:
            cur = json.loads(MAINT_STATE_PATH.read_text(encoding="utf-8"))
        except Exception:
            cur = {}
    if not isinstance(cur, dict):
        cur = {}
    cur.update(patch)
    _atomic_write_text(MAINT_STATE_PATH, json.dumps(cur, indent=2) + "\n", mode=0o600, backup=False)


def _compute_onboard_fingerprint(opencode_data: dict[str, Any]) -> tuple[str, str, dict[str, str]]:
    """Compute (full_fp, provider_fp, per_provider_hashes) without storing raw API keys."""
    import hashlib

    providers = (opencode_data or {}).get("provider") if isinstance(opencode_data, dict) else {}
    if not isinstance(providers, dict):
        providers = {}

    per_provider_hashes: dict[str, str] = {}
    provider_rows: list[tuple[str, str]] = []
    full_rows: list[list[Any]] = []

    for pname, pdata in providers.items():
        if not isinstance(pdata, dict):
            pdata = {}
        prov = str(pname).strip()
        if not prov:
            continue
        opts = pdata.get("options") if isinstance(pdata.get("options"), dict) else {}
        opts = opts or {}
        base = ""
        for key in ("baseURL", "baseUrl", "apiBase"):
            val = opts.get(key)
            if isinstance(val, str) and val.strip():
                base = val.strip()
                break
        api_key = ""
        for key in ("apiKey", "api_key", "key", "token", "access", "secret"):
            val = opts.get(key)
            if isinstance(val, str) and val.strip():
                api_key = val.strip()
                break
        key_hash = hashlib.sha256(api_key.encode("utf-8", errors="replace")).hexdigest()[:12] if api_key else ""
        override = opts.get("freeRouter")
        if override is None:
            override = opts.get("free_router")
        if override is None:
            override = pdata.get("freeRouter")
        try:
            override_json = json.dumps(override, sort_keys=True, default=str) if override is not None else ""
        except Exception:
            override_json = str(override)
        prov_hash = hashlib.sha256(
            json.dumps([base, key_hash, override_json], sort_keys=True).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        per_provider_hashes[prov] = prov_hash

        model_ids = sorted(
            str(mid) for mid, md in (pdata.get("models") or {}).items()
            if isinstance(md, dict) and md.get("status") != "deprecated"
        )
        provider_rows.append((prov, prov_hash))
        full_rows.append([prov, prov_hash, model_ids])

    provider_rows.sort(key=lambda x: (x[0], x[1]))
    provider_fp = hashlib.sha256(
        json.dumps(provider_rows, sort_keys=True).encode("utf-8", errors="replace")
    ).hexdigest()

    full_rows.sort(key=lambda x: (str(x[0]), str(x[1])))
    full_fp = hashlib.sha256(
        json.dumps(full_rows, sort_keys=True).encode("utf-8", errors="replace")
    ).hexdigest()

    return full_fp, provider_fp, per_provider_hashes


def _send_desktop_notification(title: str, body: str) -> None:
    if not shutil.which("notify-send"):
        return
    env = os.environ.copy()
    if "DBUS_SESSION_BUS_ADDRESS" not in env:
        bus = f"/run/user/{os.getuid()}/bus"
        if os.path.exists(bus):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
        else:
            return
    try:
        subprocess.run(
            ["notify-send", "-a", "free-router", "-u", "low", title, body[:400]],
            env=env,
            timeout=5,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def run_maintain(
    *,
    mode: str = "sync",
    dry_run: bool = False,
    recheck_rejected: bool = False,
    max_qualify: int = 6,
    notify: bool = False,
    providers: set[str] | None = None,
    force: bool = False,
) -> int:
    """Unified safe maintenance pipeline: sync + qualify + public benchmarks + (optional full bench) + optimize."""
    import bench as ds_bench
    import benchmarks as ds_benchmarks
    import catalog as ds_catalog
    import qualify as ds_qualify
    import router as ds_router

    with maintenance_lock(timeout_s=20.0) as locked:
        if not locked:
            print("free-router maintain: another maintenance run is already in progress; skipping.")
            return 0

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        print(f"=== free-router maintain ({mode}{', dry-run' if dry_run else ''}) @ {now_iso} ===")
        all_changes: list[str] = []

        if mode == "onboard":
            # 1. Read opencode.json and maint state.
            try:
                opencode_data = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
            except Exception:
                opencode_data = {}
            if not isinstance(opencode_data, dict):
                opencode_data = {}
            maint_state = _load_maint_state()

            # 2. Compute fingerprints.
            full_fp, prov_fp, prov_hashes = _compute_onboard_fingerprint(opencode_data)

            # 3. Anti-loop check.
            if not force and not providers and full_fp == maint_state.get("last_onboard_fp"):
                print("[onboard] opencode.json unchanged since last onboard — skipping (anti-loop)")
                return 0

            # 4. Refresh public benchmarks if stale (same logic as sync mode).
            prev_pub_ts = ""
            if ds_benchmarks.CACHE_PATH.exists():
                try:
                    prev_pub_ts = str(json.loads(ds_benchmarks.CACHE_PATH.read_text(encoding="utf-8")).get("fetched_at") or "")
                except Exception:
                    pass
            pub_cache = ds_benchmarks.refresh_public_benchmarks(force=False)
            pub_refreshed = str(pub_cache.get("fetched_at") or "") != prev_pub_ts

            # 5. Refresh OpenCode Go/Zen catalog if needed (same logic as sync mode).
            try:
                import opencode_catalog as ds_oc_cat
                prev_oc_ts = float((ds_oc_cat.load_opencode_catalog().get("fetched_at") or 0.0))
                oc_cat_now = ds_oc_cat.refresh_opencode_catalog(force=False)
                oc_cat_refreshed = float(oc_cat_now.get("fetched_at") or 0.0) != prev_oc_ts
                print(
                    f"OpenCode live catalog: Go ({len(oc_cat_now.get('go_models') or {})} chat), "
                    f"Zen free ({len(oc_cat_now.get('zen_free_models') or {})})"
                    + (" [refreshed]" if oc_cat_refreshed else " [cached]")
                )
            except Exception as exc:
                print(f"OpenCode live catalog refresh skipped: {exc}")

            # 6. Run catalog check.
            prev_hashes = maint_state.get("last_onboard_provider_hashes")
            has_prev_hashes = isinstance(prev_hashes, dict) and bool(prev_hashes)
            changed_providers = {p for p, h in prov_hashes.items() if prev_hashes.get(p) != h} if has_prev_hashes else set()
            removed_only = not force and not providers and has_prev_hashes and not changed_providers and bool(set(prev_hashes) - set(prov_hashes))
            catalog_providers_filter = set(providers) if providers else None
            if not force and not catalog_providers_filter and changed_providers:
                catalog_providers_filter = set(changed_providers)

            if not removed_only:
                sync_changes = ds_catalog.run_check(
                    sync_free=True,
                    dry_run=dry_run,
                    qualify_new=True,
                    recheck_rejected=recheck_rejected,
                    max_qualify=max(max_qualify, 12),
                    return_changes=True,
                    providers_filter=catalog_providers_filter,
                )
                if isinstance(sync_changes, list):
                    all_changes.extend(sync_changes)
            else:
                print("[onboard] provider removal only — skipping catalog qualification")

            zen_live = ds_qualify.list_opencode_free_models()

            # 7. Re-read opencode.json to find managed free providers to live-benchmark.
            try:
                opencode_data2 = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
            except Exception:
                opencode_data2 = opencode_data
            if not isinstance(opencode_data2, dict):
                opencode_data2 = opencode_data
            managed = common.get_managed_free_providers(opencode_data2)
            if catalog_providers_filter:
                managed = [p for p in managed if p in catalog_providers_filter]
            try:
                history = load_history()
                profiles = compute_rolling_profiles(history)
            except Exception:
                profiles = {}
            bench_providers: set[str] = set()
            for p in managed:
                pdata = (opencode_data2.get("provider") or {}).get(p, {})
                if not isinstance(pdata, dict):
                    pdata = {}
                free_models = [
                    mid for mid, md in (pdata.get("models") or {}).items()
                    if isinstance(md, dict)
                    and md.get("status") != "deprecated"
                    and common.is_free_provider_model(p, str(mid), oc_provider=pdata, model_meta=md)
                ]
                if not free_models:
                    continue
                need = (
                    force
                    or (bool(providers) and p in providers)
                    or (has_prev_hashes and prov_hashes.get(p) != prev_hashes.get(p))
                    or any(f"{p}/{mid}" not in profiles for mid in free_models)
                )
                if need:
                    bench_providers.add(p)

            # 8. Run targeted quick live bench (write to dedicated file so bench-results.json is never clobbered).
            if not dry_run and bench_providers:
                onboard_bench_path = STATE_DIR / "bench-onboard-results.json"
                ds_bench.run_bench(
                    providers=",".join(sorted(bench_providers)),
                    timeout=55,
                    output=str(onboard_bench_path),
                    quick=True,
                    include_opencode=False,
                )
                if onboard_bench_path.exists():
                    try:
                        raw = json.loads(onboard_bench_path.read_text(encoding="utf-8"))
                        record_bench_run(raw.get("results") or [], raw.get("timestamp"))
                    except Exception:
                        pass

            # 9. Optimize configs.
            opt_changes = optimize_configs(dry_run=dry_run, zen_models=zen_live)
            if isinstance(opt_changes, list):
                all_changes.extend(opt_changes)
                print(f"\nDynamic hybrid optimizer ({'DRY-RUN' if dry_run else 'APPLIED'}):")
                if opt_changes:
                    for c in opt_changes:
                        print(f"  * {c}")
                else:
                    print("  (chains & OpenCode agents already optimal)")

            # 10. Save maint state.
            if not dry_run:
                try:
                    opencode_data_post = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
                except Exception:
                    opencode_data_post = opencode_data
                if not isinstance(opencode_data_post, dict):
                    opencode_data_post = opencode_data
                post_full_fp, post_prov_fp, post_prov_hashes = _compute_onboard_fingerprint(opencode_data_post)
                _save_maint_state({
                    "last_onboard_fp": post_full_fp,
                    "last_onboard_provider_fp": post_prov_fp,
                    "last_onboard_provider_hashes": post_prov_hashes,
                    "last_onboard_at": round(time.time(), 1),
                })

            # 11. Optional notification.
            if not dry_run and notify and all_changes:
                summary = "\n".join(all_changes[:6])
                if len(all_changes) > 6:
                    summary += f"\n... (+{len(all_changes) - 6} more)"
                _send_desktop_notification(
                    f"free-router updated ({len(all_changes)} changes)",
                    summary,
                )

            return 0

        # 0. Refresh public benchmarks cache (24h TTL on sync, forced on full)
        prev_pub_ts = ""
        if ds_benchmarks.CACHE_PATH.exists():
            try:
                prev_pub_ts = str(json.loads(ds_benchmarks.CACHE_PATH.read_text(encoding="utf-8")).get("fetched_at") or "")
            except Exception:
                pass
        pub_cache = ds_benchmarks.refresh_public_benchmarks(force=(mode == "full"))
        pub_refreshed = str(pub_cache.get("fetched_at") or "") != prev_pub_ts
        aa_meta = pub_cache.get("aa_meta") or {}
        print(
            f"Public benchmarks: AA v{aa_meta.get('version', '?')} ({aa_meta.get('scored_count', 0)} scored), "
            f"SWE-bench ({len(pub_cache.get('swebench') or {})}), Aider ({len(pub_cache.get('aider') or {})}), "
            f"Arena ({len(pub_cache.get('arena_text') or {})}/{len(pub_cache.get('arena_webdev') or {})}/{len(pub_cache.get('arena_agent') or {})}), "
            f"TB ({len(pub_cache.get('terminalbench') or {})}), BugHunt ({len(pub_cache.get('bughunt') or {})})"
            + (" [refreshed]" if pub_refreshed else " [cached]")
        )

        # 0b. Refresh live OpenCode Go & Zen catalog metadata (6h TTL on sync, forced on full)
        oc_cat_refreshed = False
        try:
            import opencode_catalog as ds_oc_cat
            prev_oc_ts = float((ds_oc_cat.load_opencode_catalog().get("fetched_at") or 0.0))
            oc_cat_now = ds_oc_cat.refresh_opencode_catalog(force=(mode == "full"))
            oc_cat_refreshed = float(oc_cat_now.get("fetched_at") or 0.0) != prev_oc_ts
            print(
                f"OpenCode live catalog: Go ({len(oc_cat_now.get('go_models') or {})} chat), "
                f"Zen free ({len(oc_cat_now.get('zen_free_models') or {})})"
                + (" [refreshed]" if oc_cat_refreshed else " [cached]")
            )
        except Exception as exc:
            print(f"OpenCode live catalog refresh skipped: {exc}")

        # 1. Live catalog discovery, retirement cleanup, hard-dead pruning & new-model qualification
        sync_changes = ds_catalog.run_check(
            sync_free=True,
            dry_run=dry_run,
            qualify_new=True,
            recheck_rejected=recheck_rejected,
            max_qualify=max_qualify,
            return_changes=True,
        )
        if isinstance(sync_changes, list):
            all_changes.extend(sync_changes)

        zen_live = ds_qualify.list_opencode_free_models()

        # 2. Optional full live benchmark (HTTP + OpenCode Zen + real-task regression evals)
        if mode == "full":
            print("\nRunning full live benchmark (HTTP + OpenCode Zen + real tasks)...", flush=True)
            ds_bench.run_bench(timeout=55, include_opencode=True, include_real_tasks=True)
            if BENCH_RESULTS_PATH.exists():
                raw = json.loads(BENCH_RESULTS_PATH.read_text(encoding="utf-8"))
                record_bench_run(raw.get("results") or [], raw.get("timestamp"))
            if not dry_run:
                ds_router.reset_cooldowns()
                _save_maint_state({"last_full_bench": now_iso})

        # 3. Dynamic hybrid optimization (on full bench, public/OpenCode refresh, runtime degradation, missing dynamic routes, OR sync changes)
        has_runtime_degraded = False
        missing_dynamic_routes = False
        try:
            import symbiosis as ds_symbiosis
            missing_dynamic_routes = not ds_symbiosis.DYNAMIC_ROUTES_PATH.exists()
            rh_check = ds_router.get_runtime_health(window_days=3)
            has_runtime_degraded = any(
                deg_flag or mult < 1.0
                for mult, deg_flag, *_ in (ds_symbiosis._evaluate_runtime_health(r) for r in rh_check.values())
            )
        except Exception:
            pass
        if mode == "full" or pub_refreshed or oc_cat_refreshed or has_runtime_degraded or missing_dynamic_routes or all_changes:
            opt_changes = optimize_configs(dry_run=dry_run, zen_models=zen_live)
            print(f"\nDynamic hybrid optimizer ({'DRY-RUN' if dry_run else 'APPLIED'}):")
            if opt_changes:
                for c in opt_changes:
                    print(f"  * {c}")
                all_changes.extend(opt_changes)
            else:
                print("  (chains & OpenCode agents already optimal)")

        if not dry_run:
            _save_maint_state({"last_sync": now_iso, "last_changes": all_changes[-20:]})
            if notify and all_changes:
                summary = "\n".join(all_changes[:6])
                if len(all_changes) > 6:
                    summary += f"\n... (+{len(all_changes) - 6} more)"
                _send_desktop_notification(
                    f"free-router updated ({len(all_changes)} changes)",
                    summary,
                )

        return 0


def _load_openrouter_api_key() -> str:
    """Resolve OpenRouter API key without ever logging or printing it."""
    env_key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if env_key and not env_key.startswith("__YOUR_"):
        return env_key
    if OPENCODE_JSON.is_file():
        try:
            data = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
            key = str(((data.get("provider") or {}).get("openrouter") or {}).get("options", {}).get("apiKey") or "").strip()
            if key and not key.startswith("__YOUR_") and key not in ("YOUR_API_KEY", "COLLE_TA_CLE_ICI"):
                return key
        except Exception:
            pass
    if ENV_FILE.is_file():
        try:
            for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if s.startswith("OPENROUTER_API_KEY="):
                    val = s.split("=", 1)[1].strip().strip('"').strip("'")
                    if val and not val.startswith("__YOUR_"):
                        return val
        except Exception:
            pass
    return ""


def _check_openrouter_budget() -> str:
    """Query OpenRouter /api/v1/auth/key for live spend and remaining cap (0 secrets printed)."""
    import urllib.error
    import urllib.request

    api_key = _load_openrouter_api_key()
    if not api_key:
        return "MISSING OpenRouter API key"
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/auth/key",
        headers={"Authorization": f"Bearer {api_key}", "User-Agent": "antigravity-free-router/1.2"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace")).get("data") or {}
        parts: list[str] = []
        if payload.get("usage") is not None:
            parts.append(f"spend_usd={float(payload['usage']):.4f}")
        if payload.get("limit_remaining") is not None:
            parts.append(f"limit_remaining={float(payload['limit_remaining']):.2f}")
        elif payload.get("limit") is not None:
            parts.append(f"limit={float(payload['limit']):.2f}")
        if payload.get("is_free_tier") is not None:
            parts.append(f"free_tier={payload['is_free_tier']}")
        rl = payload.get("rate_limit") or {}
        if rl.get("requests") is not None:
            parts.append(f"rl={rl.get('requests')}/{rl.get('interval', '?')}")
        return ", ".join(parts) or "OK"
    except urllib.error.HTTPError as exc:
        return f"HTTP {exc.code}"
    except Exception as exc:
        return f"ERR ({exc})"


def _read_json_quiet(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _print_stack_guards() -> None:
    """Print concise local Antigravity guard & toolchain summary (offline, 0 secrets)."""
    home = Path.home()
    cfg_dir = home / ".gemini" / "config"
    local_bin = str(home / ".local" / "bin")
    search_path = os.pathsep.join([local_bin, os.environ.get("PATH", "")])

    print("\n=== Antigravity stack guards ===")
    cfg = _read_json_quiet(cfg_dir / "config.json") or {}
    use_credits = (cfg.get("userSettings") or {}).get("useAiCredits")
    if use_credits is False:
        print("  useAiCredits    : False (OK, $0 overage)")
    elif use_credits is None:
        print("  useAiCredits    : unset")
    else:
        print(f"  useAiCredits    : {use_credits} (CHECK!)")

    byok_path = home / ".config" / "antigravity" / "byok-secrets.json"
    if byok_path.is_file():
        byok_size = byok_path.stat().st_size
        byok_obj = _read_json_quiet(byok_path)
        byok_empty = byok_size <= 2 or byok_obj in ({}, [], None)
        print(f"  byok-secrets    : {'EMPTY (OK)' if byok_empty else f'ACTIVE ({byok_size} B)'}")
    else:
        print("  byok-secrets    : absent (OK)")

    gemini_md = cfg_dir / "GEMINI.md"
    if gemini_md.is_file():
        gb = gemini_md.stat().st_size
        print(f"  GEMINI.md       : {gb} B (~{gb // 4} tok/turn)")
    else:
        print("  GEMINI.md       : MISSING")

    mcp = _read_json_quiet(cfg_dir / "mcp_config.json") or {}
    mcp_servers = list((mcp.get("mcpServers") or {}).keys())
    print(f"  global MCP      : {len(mcp_servers)} ({', '.join(mcp_servers) if mcp_servers else 'none'})")

    hooks = _read_json_quiet(cfg_dir / "hooks.json") or {}
    active_hooks = [k for k, v in hooks.items() if isinstance(v, dict) and v.get("enabled", True)]
    print(f"  global hooks    : {len(active_hooks)} ({', '.join(active_hooks) if active_hooks else 'none'})")

    ag_plugin = (cfg_dir / "plugins" / "antigravity-quota-guard" / "plugin.json").is_file()
    ag_cfg = _read_json_quiet(cfg_dir / "agy-guard.json")
    ag_caps = ""
    if isinstance(ag_cfg, dict):
        cap = ag_cfg.get("contextCapTokens")
        mid = ag_cfg.get("contextCapMidTurnTokens")
        if cap or mid:
            ag_caps = f", caps={cap}/{mid}"
    print(f"  agy-guard       : {'OK' if (ag_plugin and ag_cfg) else 'CHECK'} (plugin={'OK' if ag_plugin else 'MISSING'}, cfg={'OK' if ag_cfg else 'MISSING'}{ag_caps})")

    tools = ["bg-build", "bench-run", "rtk", "ast-grep", "codegraph", "sccache", "mold"]
    present = [t for t in tools if shutil.which(t, path=search_path)]
    missing = [t for t in tools if t not in present]
    tool_line = f"{len(present)}/{len(tools)} OK"
    if missing:
        tool_line += f" (missing: {', '.join(missing)})"
    print(f"  local toolchain : {tool_line}")


def run_health(check_budget: bool = False) -> int:
    """Print concise freshness, model-health, stack-guard, and optional OpenRouter budget dashboard."""
    import qualify as ds_qualify

    mstate: dict[str, Any] = {}
    if MAINT_STATE_PATH.exists():
        try:
            mstate = json.loads(MAINT_STATE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    history = load_history()
    profiles = compute_rolling_profiles(history)
    cache = ds_qualify.load_candidate_cache()
    now = time.time()

    print("=== free-router freshness & health ===")
    print(f"  Last sync       : {mstate.get('last_sync', 'never')}")
    print(f"  Last full bench : {mstate.get('last_full_bench', (history.get('runs') or [{}])[-1].get('timestamp', 'never'))}")
    print(f"  History runs    : {len(history.get('runs') or [])}/{MAX_HISTORY_RUNS}")
    try:
        import benchmarks as ds_benchmarks
        if ds_benchmarks.CACHE_PATH.exists():
            pc = json.loads(ds_benchmarks.CACHE_PATH.read_text(encoding="utf-8"))
            am = pc.get("aa_meta") or {}
            print(
                f"  Public benchs   : {pc.get('fetched_at', 'unknown')} "
                f"(AA v{am.get('version', '?')}: {am.get('scored_count', 0)}, "
                f"SWE: {len(pc.get('swebench') or {})}, Aider: {len(pc.get('aider') or {})}, "
                f"Arena: {len(pc.get('arena_text') or {})}, TB: {len(pc.get('terminalbench') or {})}, "
                f"BugHunt: {len(pc.get('bughunt') or {})})"
            )
    except Exception:
        pass

    by_status: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for lbl, p in sorted(profiles.items()):
        by_status.setdefault(p["status"], []).append((lbl, p))

    print(
        f"  Benchmarked     : {len(profiles)} models "
        f"(healthy={len(by_status.get('healthy', []))}, "
        f"ok={len(by_status.get('ok', []))}, "
        f"temp_degraded={len(by_status.get('degraded_temp', []))}, "
        f"unhealthy={len(by_status.get('unhealthy', []))}, "
        f"hard_dead={len(by_status.get('hard_dead', []))})"
    )

    for st_name, title in [
        ("degraded_temp", "Temporarily degraded (kept in fallback for auto-recovery)"),
        ("unhealthy", "Consecutively failing (auto-demoted / healed)"),
        ("hard_dead", "Hard dead (402/404 across runs — queued for pruning)"),
    ]:
        rows = by_status.get(st_name) or []
        if rows:
            print(f"\n{title} ({len(rows)}):")
            for lbl, p in rows:
                errs = ",".join(p["latest_errors"][:2]) or "low_score"
                print(
                    f"  - {lbl:<52} roll={p['overall']*100:4.0f}% "
                    f"fails={p['consecutive_failures']} [{errs[:40]}]"
                )

    if cache:
        c_counts: dict[str, int] = {}
        active_ttl = 0
        for entry in cache.values():
            v = str(entry.get("status") or "unknown")
            c_counts[v] = c_counts.get(v, 0) + 1
            if float(entry.get("retry_after") or 0) > now:
                active_ttl += 1
        summary = ", ".join(f"{k}={v}" for k, v in sorted(c_counts.items()))
        print(f"\nCandidate qualification cache: {len(cache)} tracked ({summary}; {active_ttl} within TTL)")

    _print_stack_guards()

    if check_budget:
        print("\n=== OpenRouter live budget ===")
        print(f"  {_check_openrouter_budget()}")

    # Show systemd timers if available
    if shutil.which("systemctl"):
        proc = subprocess.run(
            ["systemctl", "--user", "list-timers", "free-router-*", "ai-config-sync*", "--all", "--no-pager", "--no-legend"],
            capture_output=True,
            text=True,
            check=False,
        )
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if lines:
            print("\nSystemd timers:")
            for ln in lines:
                print(f"  {ln}")
    return 0
