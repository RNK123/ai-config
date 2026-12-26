from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    from common import (
        OPENCODE_GO_DEFAULT_ALLOWLIST,
        OPENCODE_GO_OFF_QUOTA_DEFAULT,
        atomic_write_json,
        maintenance_lock,
    )
except Exception:  # pragma: no cover
    try:
        from .common import (
            OPENCODE_GO_DEFAULT_ALLOWLIST,
            OPENCODE_GO_OFF_QUOTA_DEFAULT,
            atomic_write_json,
            maintenance_lock,
        )
    except Exception:  # pragma: no cover
        OPENCODE_GO_DEFAULT_ALLOWLIST = frozenset()
        OPENCODE_GO_OFF_QUOTA_DEFAULT = frozenset()
        maintenance_lock = None  # type: ignore[assignment]

        def atomic_write_json(path, data, *, mode=0o600, sort_keys=False, backup=False):
            import tempfile

            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            text = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=sort_keys) + "\n"
            fd, tmp_name = tempfile.mkstemp(dir=str(p.parent), prefix=f".{p.name}.", suffix=".tmp")
            tmp_path = Path(tmp_name)
            try:
                os.fchmod(fd, mode)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(text)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, p)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

OPENCODE_CATALOG_PATH = Path.home() / ".gemini/config/free-router/opencode-catalog.json"
GO_MODELS_URL = "https://opencode.ai/zen/go/v1/models"
ZEN_MODELS_URL = "https://opencode.ai/zen/v1/models"
CATALOG_TTL_S = 6 * 3600
NON_CHAT_APIS = frozenset({"embeddings", "systemone"})

_MTIME_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def _resolve_catalog_path(cache_path: Path | None = None) -> Path:
    """Resolve the catalog cache path at call time so tests can patch OPENCODE_CATALOG_PATH."""
    return OPENCODE_CATALOG_PATH if cache_path is None else cache_path


def _fetch_default(url: str, timeout: int) -> dict[str, Any]:
    import urllib.request

    req = urllib.request.Request(url, headers={"User-Agent": "free-router/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _norm_modalities(raw_mods: Any) -> list[str]:
    tags: set[str] = set()
    if isinstance(raw_mods, (list, tuple)):
        for m in raw_mods:
            s = str(m).lower()
            if s in ("application/pdf", "pdf"):
                tags.add("pdf")
            elif s.startswith("image"):
                tags.add("image")
            elif s.startswith("audio"):
                tags.add("audio")
            elif s.startswith("video"):
                tags.add("video")
            else:
                tags.add(s)
    elif isinstance(raw_mods, dict):
        for k, v in raw_mods.items():
            if v:
                tags.add(str(k).lower())
    if "application/pdf" in tags:
        tags.discard("application/pdf")
        tags.add("pdf")
    if "image/*" in tags:
        tags.discard("image/*")
        tags.add("image")
    return sorted(tags)


def _extract_limit(raw: dict[str, Any]) -> tuple[int, int]:
    lim = raw.get("limit") or {}
    if isinstance(lim, dict):
        ctx = int(lim.get("context") or 262144)
        max_out = int(lim.get("output") or 16384)
    else:
        ctx = 262144
        max_out = 16384
    return ctx, max_out


def classify_go_model(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    mid = raw.get("id")
    if not mid:
        return None
    if raw.get("status") == "deprecated":
        return None
    if raw.get("type", "chat") != "chat":
        return None
    apis = sorted((raw.get("api") or {}).keys()) if isinstance(raw.get("api"), dict) else []
    if apis and set(apis).issubset(NON_CHAT_APIS):
        return None
    cost = raw.get("cost") or {}
    text_cost = cost.get("text") if isinstance(cost, dict) and isinstance(cost.get("text"), dict) else cost
    inp = text_cost.get("input") or {} if isinstance(text_cost, dict) else {}
    out = text_cost.get("output") or {} if isinstance(text_cost, dict) else {}
    cost_in = float(inp.get("price", 0.0) or 0.0) if isinstance(inp, dict) else float(inp or 0.0)
    cost_cache_read = float((inp.get("cache") or {}).get("read", 0.0) or 0.0) if isinstance(inp, dict) and isinstance(inp.get("cache"), dict) else 0.0
    cost_out = float(out.get("price", 0.0) or 0.0) if isinstance(out, dict) else float(out or 0.0)
    go_meta = raw.get("go") if isinstance(raw.get("go"), dict) else {}
    monthly_go_usd = (go_meta.get("monthly_usage") or {}).get("go") if isinstance(go_meta.get("monthly_usage"), dict) else None
    if monthly_go_usd is not None:
        monthly_go_usd = float(monthly_go_usd)
    raw_multipliers = cost.get("multipliers") if isinstance(cost, dict) and isinstance(cost.get("multipliers"), list) else []
    has_peak_multiplier = bool(raw_multipliers)
    ctx, max_out = _extract_limit(raw)
    mod_raw = (raw.get("modalities") or {}).get("input") if isinstance(raw.get("modalities"), dict) else raw.get("modalities")
    mod_tags = set(_norm_modalities(mod_raw))
    vision = "image" in mod_tags
    multimodal = bool(mod_tags - {"text"})
    modalities = sorted(mod_tags - {"text"})
    caps = raw.get("capabilities") if isinstance(raw.get("capabilities"), dict) else {}
    r_cap = caps.get("reasoning")
    t_cap = caps.get("tools")
    reasoning = bool(r_cap.get("supported")) if isinstance(r_cap, dict) else bool(r_cap or raw.get("reasoning", False))
    tools = bool(t_cap.get("supported")) if isinstance(t_cap, dict) else bool(t_cap or raw.get("tools", False))
    zdr = bool(go_meta.get("zdr", raw.get("zdr", False)))
    featured = bool(go_meta.get("featured", raw.get("featured", False)))
    name = raw.get("name") or mid
    canonical_id = raw.get("canonical_id") or ""

    if cost_in == 0.0 and cost_out == 0.0 and monthly_go_usd is None:
        turns_5h = None
        tier = "off_quota"
    else:
        turn_cost = (50_000 * cost_cache_read + 5_000 * cost_in + 2_000 * cost_out) / 1_000_000.0
        if monthly_go_usd and turn_cost > 0:
            turns_5h = int((0.20 * float(monthly_go_usd)) / turn_cost)
            if turns_5h >= 1000:
                tier = "eco"
            elif turns_5h >= 180:
                tier = "pro"
            elif turns_5h >= 90:
                tier = "reviewer"
            else:
                tier = "heavy"
        elif cost_in == 0.0 and cost_out == 0.0:
            turns_5h = None
            tier = "off_quota"
        else:
            turns_5h = 0
            tier = "heavy"

    return {
        "id": mid,
        "label": f"opencode-go/{mid}",
        "name": name,
        "canonical_id": canonical_id,
        "tier": tier,
        "turns_5h": turns_5h,
        "monthly_go_usd": monthly_go_usd,
        "cost_in": cost_in,
        "cost_cache_read": cost_cache_read,
        "cost_out": cost_out,
        "has_peak_multiplier": has_peak_multiplier,
        "peak_multipliers": raw_multipliers,
        "ctx": ctx,
        "max_out": max_out,
        "vision": vision,
        "multimodal": multimodal,
        "modalities": modalities,
        "reasoning": reasoning,
        "tools": tools,
        "zdr": zdr,
        "featured": featured,
        "apis": apis,
    }


def classify_zen_free_model(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    mid = raw.get("id")
    if not mid:
        return None
    if raw.get("status") == "deprecated":
        return None
    if raw.get("type", "chat") != "chat":
        return None
    apis = sorted((raw.get("api") or {}).keys()) if isinstance(raw.get("api"), dict) else []
    if apis and set(apis).issubset(NON_CHAT_APIS):
        return None
    cost = raw.get("cost") or {}
    text_cost = cost.get("text") if isinstance(cost, dict) and isinstance(cost.get("text"), dict) else cost
    inp = text_cost.get("input") or {} if isinstance(text_cost, dict) else {}
    out = text_cost.get("output") or {} if isinstance(text_cost, dict) else {}
    if not text_cost or not inp or not out:
        return None
    cost_in = float(inp.get("price", 1.0) if isinstance(inp, dict) else inp)
    cost_out = float(out.get("price", 1.0) if isinstance(out, dict) else out)
    if not (cost_in == 0.0 and cost_out == 0.0):
        return None
    ctx, max_out = _extract_limit(raw)
    mod_raw = (raw.get("modalities") or {}).get("input") if isinstance(raw.get("modalities"), dict) else raw.get("modalities")
    mod_tags = set(_norm_modalities(mod_raw))
    vision = "image" in mod_tags
    multimodal = bool(mod_tags - {"text"})
    modalities = sorted(mod_tags - {"text"})
    caps = raw.get("capabilities") if isinstance(raw.get("capabilities"), dict) else {}
    r_cap = caps.get("reasoning")
    t_cap = caps.get("tools")
    reasoning = bool(r_cap.get("supported")) if isinstance(r_cap, dict) else bool(r_cap or raw.get("reasoning", False))
    tools = bool(t_cap.get("supported")) if isinstance(t_cap, dict) else bool(t_cap or raw.get("tools", False))
    return {
        "id": mid,
        "label": f"opencode/{mid}",
        "name": raw.get("name") or mid,
        "canonical_id": raw.get("canonical_id") or "",
        "ctx": ctx,
        "max_out": max_out,
        "vision": vision,
        "multimodal": multimodal,
        "modalities": modalities,
        "reasoning": reasoning,
        "tools": tools,
    }


_MTIME_CACHE_LOCK = threading.Lock()


def load_opencode_catalog(cache_path: Path | None = None) -> dict[str, Any]:
    cache_path = _resolve_catalog_path(cache_path)
    key = str(cache_path)
    try:
        mtime = cache_path.stat().st_mtime
    except OSError:
        return {}
    with _MTIME_CACHE_LOCK:
        cached = _MTIME_CACHE.get(key)
    if cached and cached[0] == mtime:
        return cached[1]
    try:
        data = json.loads(cache_path.read_text())
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    with _MTIME_CACHE_LOCK:
        _MTIME_CACHE[key] = (mtime, data)
    return data


def refresh_opencode_catalog(*, force: bool = False, timeout: int = 12, cache_path: Path | None = None, fetcher: Callable[[str, int], dict[str, Any]] | None = None) -> dict[str, Any]:
    cache_path = _resolve_catalog_path(cache_path)
    fetch = fetcher or _fetch_default
    existing = load_opencode_catalog(cache_path)
    now = time.time()
    prev_fetched_at = existing.get("fetched_at", 0.0) if isinstance(existing, dict) else 0.0
    prev_fetched_ts = float(prev_fetched_at) if isinstance(prev_fetched_at, (int, float)) else 0.0
    go_fetched_raw = existing.get("go_fetched_at", prev_fetched_ts) if isinstance(existing, dict) else 0.0
    zen_fetched_raw = existing.get("zen_fetched_at", prev_fetched_ts) if isinstance(existing, dict) else 0.0
    go_fetched_at = float(go_fetched_raw) if isinstance(go_fetched_raw, (int, float)) else 0.0
    zen_fetched_at = float(zen_fetched_raw) if isinstance(zen_fetched_raw, (int, float)) else 0.0
    go_fresh = bool(existing) and go_fetched_at > 0.0 and (now - go_fetched_at) < CATALOG_TTL_S
    zen_fresh = bool(existing) and zen_fetched_at > 0.0 and (now - zen_fetched_at) < CATALOG_TTL_S
    if not force and go_fresh and zen_fresh:
        return existing
    go_models = dict(existing.get("go_models") or {}) if isinstance(existing, dict) else {}
    zen_models = dict(existing.get("zen_free_models") or {}) if isinstance(existing, dict) else {}
    go_ok = False
    zen_ok = False
    # go
    if force or not go_fresh:
        try:
            go_raw = fetch(GO_MODELS_URL, timeout)
            go_list = go_raw.get("data") if isinstance(go_raw, dict) else go_raw
            if isinstance(go_list, list):
                new_go = {}
                for r in go_list:
                    c = classify_go_model(r)
                    if c:
                        new_go[c["id"]] = c
                if new_go:
                    go_models = new_go
                    go_fetched_at = now
                    go_ok = True
        except Exception as exc:
            print(f"[free-router] WARN: failed to fetch opencode-go catalog: {exc}", file=sys.stderr)
    # zen
    if force or not zen_fresh:
        try:
            zen_raw = fetch(ZEN_MODELS_URL, timeout)
            zen_list = zen_raw.get("data") if isinstance(zen_raw, dict) else zen_raw
            if isinstance(zen_list, list):
                new_zen = {}
                for r in zen_list:
                    c = classify_zen_free_model(r)
                    if c:
                        new_zen[c["id"]] = c
                if new_zen:
                    zen_models = new_zen
                    zen_fetched_at = now
                    zen_ok = True
        except Exception as exc:
            print(f"[free-router] WARN: failed to fetch opencode zen catalog: {exc}", file=sys.stderr)
    any_ok = go_ok or zen_ok
    if not any_ok and existing:
        return existing
    all_fresh_now = (go_ok or (not force and go_fresh)) and (zen_ok or (not force and zen_fresh))
    fetched_at = now if all_fresh_now else (prev_fetched_ts if existing else 0.0)
    payload = {
        "version": 1,
        "fetched_at": fetched_at,
        "go_fetched_at": go_fetched_at,
        "zen_fetched_at": zen_fetched_at,
        "go_models": go_models,
        "zen_free_models": zen_models,
    }
    if any_ok:
        if maintenance_lock is not None:
            with maintenance_lock(lock_path=cache_path.parent / ".opencode-catalog.lock", shared=False):
                atomic_write_json(cache_path, payload, mode=0o600)
        else:
            atomic_write_json(cache_path, payload, mode=0o600)
        _MTIME_CACHE.pop(str(cache_path), None)
    return payload


def get_go_models(cache_path: Path | None = None) -> dict[str, dict[str, Any]]:
    cat = load_opencode_catalog(cache_path)
    gm = cat.get("go_models") if isinstance(cat, dict) else None
    return gm if isinstance(gm, dict) else {}


def get_go_models_by_tier(cache_path: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    tiers = {"off_quota": [], "eco": [], "pro": [], "reviewer": [], "heavy": []}
    for m in get_go_models(cache_path).values():
        t = m.get("tier", "heavy")
        if t not in tiers:
            tiers[t] = []
        tiers[t].append(m)
    for t in tiers:
        tiers[t].sort(key=lambda m: (-(m.get("turns_5h") or 0) if m.get("turns_5h") is not None else float("inf"), m.get("id", "")))
    return tiers


def get_go_allowlist(cache_path: Path | None = None) -> frozenset[str]:
    gm = get_go_models(cache_path)
    if gm:
        ids = {mid for mid, m in gm.items() if m.get("tier") in ("off_quota", "eco", "pro")}
        return frozenset(ids)
    return OPENCODE_GO_DEFAULT_ALLOWLIST


def get_go_off_quota_ids(cache_path: Path | None = None) -> frozenset[str]:
    gm = get_go_models(cache_path)
    if gm:
        return frozenset(mid for mid, m in gm.items() if m.get("tier") == "off_quota")
    return OPENCODE_GO_OFF_QUOTA_DEFAULT


def get_zen_free_metadata(cache_path: Path | None = None) -> dict[str, dict[str, Any]]:
    cat = load_opencode_catalog(cache_path)
    zen = cat.get("zen_free_models") if isinstance(cat, dict) else None
    out = {}
    if isinstance(zen, dict):
        for mid, m in zen.items():
            out[f"opencode/{mid}"] = m
    return out


def get_canonical_id_map(cache_path: Path | None = None) -> dict[str, str]:
    out: dict[str, str] = {}
    for mid, m in get_go_models(cache_path).items():
        if m.get("canonical_id"):
            out[f"opencode-go/{mid}"] = m["canonical_id"]
    cat = load_opencode_catalog(cache_path)
    zen = cat.get("zen_free_models") if isinstance(cat, dict) else None
    if isinstance(zen, dict):
        for mid, m in zen.items():
            if isinstance(m, dict) and m.get("canonical_id"):
                out[f"opencode/{mid}"] = m["canonical_id"]
    return out


def get_go_model_info(label_or_id: str, cache_path: Path | None = None) -> dict[str, Any] | None:
    gm = get_go_models(cache_path)
    key = label_or_id
    if key.startswith("opencode-go/"):
        key = key[len("opencode-go/"):]
    m = gm.get(key)
    if m is not None:
        return m
    for mid, info in gm.items():
        if info.get("label") == label_or_id or info.get("id") == label_or_id:
            return info
    return None


DEFAULT_GO_PEAK_MULTIPLIERS: list[dict[str, Any]] = [
    {
        "when": {
            "utc_days": {"in": ["mon", "tue", "wed", "thu", "fri"]},
            "any": [
                {"all": [{"utc_hours": {"gte": "01:00"}}, {"utc_hours": {"lt": "04:00"}}]},
                {"all": [{"utc_hours": {"gte": "06:00"}}, {"utc_hours": {"lt": "10:00"}}]},
            ],
        },
        "factor": 2,
    }
]

_WEEKDAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _parse_hhmm_minutes(raw: Any) -> int | None:
    if not isinstance(raw, str) or ":" not in raw:
        return None
    parts = raw.strip().split(":", 1)
    try:
        return int(parts[0]) * 60 + int(parts[1])
    except (TypeError, ValueError):
        return None


def _eval_when_clause(clause: Any, day_name: str, utc_min: int) -> bool:
    if not isinstance(clause, dict):
        return False
    for key, val in clause.items():
        if key == "utc_days":
            if isinstance(val, dict):
                allowed = val.get("in")
                if isinstance(allowed, list) and day_name not in {str(d).strip().lower() for d in allowed}:
                    return False
            elif isinstance(val, list):
                if day_name not in {str(d).strip().lower() for d in val}:
                    return False
        elif key == "utc_hours":
            if not isinstance(val, dict):
                return False
            for op, bound in val.items():
                bmin = _parse_hhmm_minutes(bound)
                if bmin is None:
                    return False
                if op == "gte" and not (utc_min >= bmin):
                    return False
                if op == "gt" and not (utc_min > bmin):
                    return False
                if op == "lt" and not (utc_min < bmin):
                    return False
                if op == "lte" and not (utc_min <= bmin):
                    return False
        elif key == "any":
            if not isinstance(val, list) or not any(_eval_when_clause(sub, day_name, utc_min) for sub in val):
                return False
        elif key == "all":
            if not isinstance(val, list) or not all(_eval_when_clause(sub, day_name, utc_min) for sub in val):
                return False
    return True


def eval_peak_multiplier(multipliers: Any, now: float | None = None) -> float:
    """Evaluate OpenCode Go `cost.multipliers` schedule rules at UTC `now`."""
    if not isinstance(multipliers, list) or not multipliers:
        return 1.0
    import datetime as _dt

    ts = time.time() if now is None else float(now)
    dt = _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc)
    day_name = _WEEKDAY_NAMES[dt.weekday()]
    utc_min = dt.hour * 60 + dt.minute
    best = 1.0
    for rule in multipliers:
        if not isinstance(rule, dict):
            continue
        when = rule.get("when")
        try:
            factor = float(rule.get("factor", 1.0) or 1.0)
        except (TypeError, ValueError):
            factor = 1.0
        if factor <= 1.0 or not isinstance(when, dict):
            continue
        if _eval_when_clause(when, day_name, utc_min):
            best = max(best, factor)
    return best


def get_go_peak_multiplier(
    label_or_id: str,
    *,
    now: float | None = None,
    cache_path: Path | None = None,
) -> float:
    """Return active cost multiplier (>1.0 during peak hours) for an OpenCode Go model."""
    info = get_go_model_info(label_or_id, cache_path=cache_path)
    if not info:
        return 1.0
    mults = info.get("peak_multipliers")
    if isinstance(mults, list) and mults:
        return eval_peak_multiplier(mults, now=now)
    if info.get("has_peak_multiplier"):
        return eval_peak_multiplier(DEFAULT_GO_PEAK_MULTIPLIERS, now=now)
    return 1.0


def get_go_peak_multipliers_map(cache_path: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    """Return {opencode-go/<id>: [multiplier rules]} for models with peak schedules."""
    out: dict[str, list[dict[str, Any]]] = {}
    for mid, info in get_go_models(cache_path).items():
        if not isinstance(info, dict):
            continue
        mults = info.get("peak_multipliers")
        if isinstance(mults, list) and mults:
            out[f"opencode-go/{mid}"] = mults
        elif info.get("has_peak_multiplier"):
            out[f"opencode-go/{mid}"] = DEFAULT_GO_PEAK_MULTIPLIERS
    return out
