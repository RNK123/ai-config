"""Cross-component feedback loops for free-router."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

try:
    import common as common
    from common import atomic_write_json, atomic_write_text
except Exception:  # pragma: no cover
    try:
        from . import common as common
        from .common import atomic_write_json, atomic_write_text
    except Exception:  # pragma: no cover
        common = None  # type: ignore[assignment]

        def _fallback_atomic_write(path, text: str, *, mode: int = 0o600) -> None:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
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

        def atomic_write_json(path, data, *, mode=0o600, sort_keys=False, backup=False):
            text = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=sort_keys) + "\n"
            _fallback_atomic_write(path, text, mode=mode)

        def atomic_write_text(path, text, *, mode=0o644):
            _fallback_atomic_write(path, text, mode=mode)


_STATE_LOCK_TLS = __import__("threading").local()


@contextlib.contextmanager
def _state_file_lock(target: Path, *, shared: bool = False) -> Iterator[None]:
    lock_path = Path(target).parent / f".{Path(target).name}.lock"
    if common is not None and hasattr(common, "maintenance_lock"):
        with common.maintenance_lock(lock_path=lock_path, shared=shared):
            yield
        return
    key = str(lock_path.resolve())
    held: dict[str, list[Any]] = getattr(_STATE_LOCK_TLS, "held", None)
    if held is None:
        held = {}
        _STATE_LOCK_TLS.held = held
    entry = held.get(key)
    if entry is not None:
        if not shared and entry[1]:
            fcntl.flock(entry[0], fcntl.LOCK_EX)
            entry[1] = False
        entry[2] += 1
        try:
            yield
        finally:
            entry[2] -= 1
        return
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
    except BaseException:
        os.close(fd)
        raise
    entry = [fd, bool(shared), 1]
    held[key] = entry
    try:
        yield
    finally:
        entry[2] -= 1
        if entry[2] <= 0:
            held.pop(key, None)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

try:
    import versions as versions
except Exception:  # pragma: no cover
    try:
        from . import versions as versions
    except Exception:  # pragma: no cover
        versions = None  # type: ignore[assignment]

STATE_DIR = Path.home() / ".gemini/config/free-router"
DYNAMIC_ROUTES_PATH = STATE_DIR / "dynamic-routes.json"
BUDGET_MODELS_SKILL_PATH = Path.home() / ".gemini/config/skills/budget-models/SKILL.md"
DEMOTION_STATE_PATH = STATE_DIR / "model-demotions.json"
# Permanent hardcoded demotions stay empty: in-place catalog upgrades (same id,
# new display name) must not remain penalized forever. Explicit user overrides
# still come from DEEPSEEK_DEMOTED_MODELS.
DEFAULT_DEMOTED_GO_MODELS: frozenset[str] = frozenset()
DEMOTION_TTL_S = 7 * 86400
DEMOTION_SCORE_FLOOR = 0.40
WEAK_DYNAMIC_LABELS = frozenset(
    {
        "opencode/nemotron-3.5-super-vl-free",
        "tokenlab/deepseek-v4-flash",
        "tokenlab/gemma-4-31b-it",
        "opencode-go/qwen3.8-flash",
    }
)


def _catalog_go_meta(label: str, catalog: dict[str, Any] | None) -> dict[str, Any]:
    if not label or not isinstance(catalog, dict):
        return {}
    go_models = catalog.get("go_models") if isinstance(catalog.get("go_models"), dict) else catalog
    if not isinstance(go_models, dict):
        return {}
    mid = label.split("/", 1)[-1] if "/" in label else label
    raw = go_models.get(mid) or go_models.get(label) or {}
    return dict(raw) if isinstance(raw, dict) else {}


def catalog_display_name(label: str, catalog: dict[str, Any] | None = None) -> str:
    meta = _catalog_go_meta(label, catalog)
    name = str(meta.get("name") or "").strip()
    return name


def catalog_metadata_hash(label: str, catalog: dict[str, Any] | None = None) -> str:
    meta = _catalog_go_meta(label, catalog)
    if not meta:
        return ""
    payload = {
        "name": str(meta.get("name") or ""),
        "canonical_id": str(meta.get("canonical_id") or ""),
        "cost_in": meta.get("cost_in"),
        "cost_out": meta.get("cost_out"),
        "turns_5h": meta.get("turns_5h"),
        "monthly_go_usd": meta.get("monthly_go_usd"),
        "ctx": meta.get("ctx"),
        "tier": meta.get("tier"),
    }
    blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def _model_score(label: str, profiles: dict[str, Any] | None, pub_scores: dict[str, Any] | None) -> float | None:
    prof = (profiles or {}).get(label) if isinstance(profiles, dict) else None
    pub = (pub_scores or {}).get(label) if isinstance(pub_scores, dict) else None
    vals: list[float] = []
    if isinstance(prof, dict):
        for key in ("overall", "coding", "pub_coding", "pub_general", "pub_reasoning"):
            if isinstance(prof.get(key), (int, float)):
                vals.append(float(prof[key]))
    if isinstance(pub, dict):
        for key in ("pub_coding", "pub_general", "pub_agent", "pub_reasoning"):
            if isinstance(pub.get(key), (int, float)):
                vals.append(float(pub[key]))
    if not vals:
        return None
    return max(vals)


_DEMOTION_RECORD_FIELDS = frozenset({"demoted_at", "reason", "score", "name", "metadata_hash", "samples"})


def _read_demotion_payload_unlocked(target: Path) -> dict[str, Any]:
    if not target.is_file():
        return {"models": {}, "reprobe": {}}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except Exception as exc:
        if common is not None and hasattr(common, "backup_corrupt_file"):
            common.backup_corrupt_file(target, exc, label="model-demotions")
        return {"models": {}, "reprobe": {}}
    if not isinstance(raw, dict):
        if common is not None and hasattr(common, "backup_corrupt_file"):
            common.backup_corrupt_file(target, "top-level JSON is not an object", label="model-demotions")
        return {"models": {}, "reprobe": {}}

    if "models" in raw:
        if not isinstance(raw.get("models"), dict):
            if common is not None and hasattr(common, "backup_corrupt_file"):
                common.backup_corrupt_file(target, "'models' field is not an object", label="model-demotions")
            return {"models": {}, "reprobe": {}}
        models = raw["models"]
    else:
        # Legacy flat format: accept only entries that look like model labels (`provider/model`)
        # carrying at least one known demotion metadata field; reject arbitrary malformed dicts.
        models = {
            k: v
            for k, v in raw.items()
            if isinstance(v, dict)
            and "/" in str(k)
            and bool(_DEMOTION_RECORD_FIELDS.intersection(v.keys()))
        }
        if raw and not models and "reprobe" not in raw:
            if common is not None and hasattr(common, "backup_corrupt_file"):
                common.backup_corrupt_file(target, "unrecognized demotion-state schema", label="model-demotions")
            return {"models": {}, "reprobe": {}}

    reprobe = raw.get("reprobe") if isinstance(raw.get("reprobe"), dict) else {}
    out_models: dict[str, dict[str, Any]] = {}
    for label, rec in models.items():
        lbl = str(label).strip()
        if isinstance(rec, dict) and lbl and lbl not in {"version", "reprobe"}:
            out_models[lbl] = dict(rec)
    out_reprobe: dict[str, dict[str, Any]] = {}
    for label, rec in reprobe.items():
        lbl = str(label).strip()
        if isinstance(rec, dict) and lbl:
            out_reprobe[lbl] = dict(rec)
    return {"models": out_models, "reprobe": out_reprobe}


def _read_demotion_payload(path: Path | str | None = None) -> dict[str, Any]:
    target = Path(path) if path else DEMOTION_STATE_PATH
    if not target.is_file():
        return {"models": {}, "reprobe": {}}
    with _state_file_lock(target, shared=True):
        return _read_demotion_payload_unlocked(target)


def load_demotion_state(path: Path | str | None = None) -> dict[str, dict[str, Any]]:
    return dict(_read_demotion_payload(path).get("models") or {})


def _save_demotion_state_unlocked(
    state: dict[str, dict[str, Any]],
    target: Path,
    *,
    reprobe: dict[str, dict[str, Any]] | None = None,
) -> None:
    payload: dict[str, Any] = {"version": 1, "models": state}
    if reprobe is None:
        reprobe = dict(_read_demotion_payload_unlocked(target).get("reprobe") or {})
    if reprobe:
        payload["reprobe"] = reprobe
    atomic_write_json(target, payload, mode=0o600, sort_keys=True)


def save_demotion_state(
    state: dict[str, dict[str, Any]],
    path: Path | str | None = None,
    *,
    reprobe: dict[str, dict[str, Any]] | None = None,
) -> None:
    target = Path(path) if path else DEMOTION_STATE_PATH
    with _state_file_lock(target, shared=False):
        _save_demotion_state_unlocked(state, target, reprobe=reprobe)


def record_model_demotion(
    label: str,
    *,
    catalog: dict[str, Any] | None = None,
    score: float | None = None,
    reason: str = "score-below-threshold",
    now: float | None = None,
    state_path: Path | str | None = None,
    state: dict[str, dict[str, Any]] | None = None,
    samples: int | None = None,
) -> dict[str, dict[str, Any]]:
    ts = time.time() if now is None else float(now)
    record = {
        "name": catalog_display_name(label, catalog),
        "metadata_hash": catalog_metadata_hash(label, catalog),
        "demoted_at": ts,
        "score": score,
        "reason": reason,
        "samples": samples,
    }
    if state is not None:
        state[label] = record
        return state
    target = Path(state_path) if state_path else DEMOTION_STATE_PATH
    with _state_file_lock(target, shared=False):
        payload = _read_demotion_payload_unlocked(target)
        current = dict(payload.get("models") or {})
        current[label] = record
        _save_demotion_state_unlocked(current, target, reprobe=dict(payload.get("reprobe") or {}))
        return current


def invalidate_stale_demotions(
    state: dict[str, dict[str, Any]],
    *,
    catalog: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    pub_scores: dict[str, Any] | None = None,
    now: float | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    ts = time.time() if now is None else float(now)
    kept: dict[str, dict[str, Any]] = {}
    cleared: list[str] = []
    reprobe_cleared: list[str] = []
    for label, rec in (state or {}).items():
        if not isinstance(rec, dict):
            cleared.append(label)
            continue
        stored_name = str(rec.get("name") or "").strip()
        current_name = catalog_display_name(label, catalog)
        if stored_name and current_name and stored_name != current_name:
            cleared.append(label)
            reprobe_cleared.append(label)
            continue
        stored_hash = str(rec.get("metadata_hash") or "").strip()
        current_hash = catalog_metadata_hash(label, catalog)
        if stored_hash and current_hash and stored_hash != current_hash:
            cleared.append(label)
            reprobe_cleared.append(label)
            continue
        score = _model_score(label, profiles, pub_scores)
        prof = (profiles or {}).get(label) if isinstance(profiles, dict) else None
        is_runtime_demotion = str(rec.get("reason") or "") == "runtime-degraded"
        if is_runtime_demotion:
            if isinstance(prof, dict) and prof.get("runtime_degraded") is False and int(prof.get("runtime_total") or 0) >= 3:
                cleared.append(label)
                continue
        if score is not None and score >= DEMOTION_SCORE_FLOOR:
            if not (is_runtime_demotion and isinstance(prof, dict) and prof.get("runtime_degraded") is True):
                cleared.append(label)
                continue
        demoted_at = float(rec.get("demoted_at") or 0.0)
        if demoted_at > 0 and (ts - demoted_at) >= DEMOTION_TTL_S:
            cleared.append(label)
            reprobe_cleared.append(label)
            continue
        kept[label] = rec
    return kept, cleared, reprobe_cleared


def refresh_data_driven_demotions(
    *,
    catalog: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    pub_scores: dict[str, Any] | None = None,
    now: float | None = None,
    state_path: Path | str | None = None,
    persist: bool = True,
) -> set[str]:
    """Re-evaluate persisted demotions and record newly weak scored models."""
    ts = time.time() if now is None else float(now)
    payload = _read_demotion_payload(state_path)
    state = dict(payload.get("models") or {})
    reprobe = dict(payload.get("reprobe") or {})
    previous_records = {label: dict(rec) for label, rec in state.items() if isinstance(rec, dict)}
    state, _cleared, reprobe_cleared = invalidate_stale_demotions(
        state, catalog=catalog, profiles=profiles, pub_scores=pub_scores, now=ts
    )
    for label in reprobe_cleared:
        prev = previous_records.get(label) or {}
        reprobe[label] = {
            "cleared_at": ts,
            "score": prev.get("score"),
            "samples": prev.get("samples"),
        }
    for label in list(reprobe):
        if label in state:
            reprobe.pop(label, None)
            continue
        score = _model_score(label, profiles, pub_scores)
        if score is not None and score >= DEMOTION_SCORE_FLOOR:
            reprobe.pop(label, None)
    labels = set()
    if isinstance(profiles, dict):
        labels.update(str(k) for k in profiles)
    if isinstance(pub_scores, dict):
        labels.update(str(k) for k in pub_scores)
    go_models = (catalog or {}).get("go_models") if isinstance(catalog, dict) else None
    if isinstance(go_models, dict):
        labels.update(f"opencode-go/{mid}" for mid in go_models)
    for label in labels:
        if label in state:
            continue
        score = _model_score(label, profiles, pub_scores)
        pub = (pub_scores or {}).get(label) if isinstance(pub_scores, dict) else None
        matched = bool(isinstance(pub, dict) and pub.get("matched"))
        prof = (profiles or {}).get(label) if isinstance(profiles, dict) else None
        if isinstance(prof, dict) and prof.get("pub_matched"):
            matched = True
        local_weak = (
            isinstance(prof, dict)
            and int(prof.get("samples") or 0) >= 3
            and isinstance(prof.get("overall"), (int, float))
            and float(prof["overall"]) < DEMOTION_SCORE_FLOOR
        )
        runtime_catastrophic = (
            isinstance(prof, dict)
            and bool(prof.get("runtime_degraded"))
            and int(prof.get("runtime_total") or 0) >= 5
            and float(prof.get("runtime_err_rate") or 0.0) >= 0.70
        )
        if runtime_catastrophic:
            eff_score = (
                float(score)
                if score is not None
                else round(max(0.0, 1.0 - float(prof.get("runtime_err_rate") or 1.0)), 3)
            )
            eff_reason = "runtime-degraded"
        else:
            if score is None or score >= DEMOTION_SCORE_FLOOR:
                continue
            if not matched and not local_weak:
                continue
            eff_score = float(score)
            eff_reason = "score-below-threshold"
        pending = reprobe.get(label)
        if isinstance(pending, dict):
            prev_score = pending.get("score")
            prev_samples = pending.get("samples")
            samples_now = (
                int(prof.get("runtime_total") or prof.get("samples") or 0)
                if isinstance(prof, dict)
                else 0
            )
            score_changed = prev_score is not None and abs(float(prev_score) - eff_score) > 1e-9
            samples_changed = prev_samples is not None and samples_now > int(prev_samples or 0)
            if not score_changed and not samples_changed:
                continue
            reprobe.pop(label, None)
        record_model_demotion(
            label,
            catalog=catalog,
            score=eff_score,
            reason=eff_reason,
            now=ts,
            state=state,
            samples=(
                int(prof.get("runtime_total") or prof.get("samples") or 0)
                if isinstance(prof, dict)
                else None
            ),
        )
    if persist:
        try:
            previous = _read_demotion_payload(state_path)
            if previous.get("models") != state or previous.get("reprobe") != reprobe:
                save_demotion_state(state, state_path, reprobe=reprobe)
        except Exception:
            pass
    return set(state)


def parse_demoted_models(
    env_cfg: dict[str, str] | None = None,
    *,
    catalog: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    pub_scores: dict[str, Any] | None = None,
    now: float | None = None,
    state_path: Path | str | None = None,
    persist: bool = True,
) -> set[str]:
    env_cfg = env_cfg or {}
    user: set[str] = set()
    if "DEEPSEEK_DEMOTED_MODELS" in env_cfg:
        raw = env_cfg.get("DEEPSEEK_DEMOTED_MODELS", "")
        user = {x.strip() for x in str(raw).split(",") if x.strip()}
    data_driven = refresh_data_driven_demotions(
        catalog=catalog,
        profiles=profiles,
        pub_scores=pub_scores,
        now=now,
        state_path=state_path,
        persist=persist,
    )
    return set(DEFAULT_DEMOTED_GO_MODELS) | user | data_driven


def _evaluate_runtime_health(rh) -> tuple[float, bool, float, int, int, int]:
    """Return (mult, degraded_flag, err_rate, total, streak, err_n) from a runtime_health row."""
    if not isinstance(rh, dict):
        return 1.0, False, 0.0, 0, 0, 0
    total = int(rh.get("total", 0) or 0)
    err_rate = float(rh.get("err_rate", 0.0) or 0.0)
    streak = int(rh.get("fail_streak", 0) or 0)
    err_n = int(rh.get("err", 0) or 0)
    mult = 1.0
    degraded_flag = False
    if total >= 6 and err_rate >= 0.70:
        mult = 0.35
        degraded_flag = True
    elif total >= 4 and err_rate > 0.25:
        mult = max(0.55, 1.0 - (err_rate - 0.25) * 1.0)
        degraded_flag = err_rate >= 0.65
    elif total >= 3 and err_n == total:
        mult = 0.45
        degraded_flag = True
    if streak >= 3:
        mult = min(mult, 0.60)
        if streak >= 4:
            degraded_flag = True
            mult = min(mult, 0.40)
    p95_s = float(rh.get("p95_s", 0.0) or 0.0)
    wasted_time_ratio = float(rh.get("wasted_time_ratio", 0.0) or 0.0)
    lat_sample_count = int(rh.get("lat_sample_count", rh.get("ok", 0)) or 0)
    if common.is_slow_or_wasteful(
        total=total,
        err=err_n,
        p95_s=p95_s,
        lat_sample_count=lat_sample_count,
        wasted_time_ratio=wasted_time_ratio,
    ):
        mult = min(mult, common.RELIABILITY_SLOW_OR_WASTEFUL_MULT)
    mult = max(0.05, min(1.0, mult))
    return mult, degraded_flag, err_rate, total, streak, err_n


def apply_runtime_reliability(profiles, runtime_health):
    degraded: dict[str, str] = {}
    for lbl, prof in profiles.items():
        prof["runtime_reliability"] = 1.0
        prof["runtime_degraded"] = False
        prof["runtime_err_rate"] = 0.0
        prof["runtime_total"] = 0
        prof["runtime_fail_streak"] = 0
        rh = runtime_health.get(lbl) if isinstance(runtime_health, dict) else None
        if not rh:
            continue
        mult, degraded_flag, err_rate, total, streak, err_n = _evaluate_runtime_health(rh)
        prof["runtime_reliability"] = round(mult, 3)
        prof["runtime_degraded"] = degraded_flag
        prof["runtime_err_rate"] = err_rate
        prof["runtime_total"] = total
        prof["runtime_fail_streak"] = streak
        if mult < 1.0:
            if "overall_raw" not in prof:
                prof["overall_raw"] = prof.get("overall")
            for key in ("overall", "coding", "reasoning", "analyze", "agent", "real_regression"):
                if key in prof and isinstance(prof[key], (int, float)):
                    prof[key] = prof[key] * mult
        if degraded_flag:
            degraded[lbl] = f"err={err_n}/{total}({err_rate*100:.0f}%),streak={streak}"
    # Also surface unbenchmarked models that are failing heavily in live router-state.json
    # without mutating `profiles` with incomplete stub dicts.
    if isinstance(runtime_health, dict):
        for lbl, rh in runtime_health.items():
            if lbl in profiles or not rh:
                continue
            _mult, degraded_flag, err_rate, total, streak, err_n = _evaluate_runtime_health(rh)
            if degraded_flag:
                degraded[lbl] = f"err={err_n}/{total}({err_rate*100:.0f}%),streak={streak}"
    return degraded


def select_dynamic_go_primaries(
    catalog,
    profiles,
    orig_go,
    *,
    role="ask",
    demoted=None,
    max_go=8,
    http_only=True,
    pub_scores=None,
    include_metered=True,
    runtime_degraded=None,
):
    demoted = (
        parse_demoted_models(catalog=catalog, profiles=profiles, pub_scores=pub_scores, persist=False)
        if demoted is None
        else set(demoted)
    )
    degraded_set = set(runtime_degraded) if runtime_degraded else set()
    go_models = (catalog or {}).get("go_models") or {}
    off_quota = []
    eco_pro = []

    def _is_transport_ok(gm):
        if not http_only:
            return True
        apis = set(gm.get("apis") or [])
        # HTTP free-router speaks /chat/completions only. responses/messages-only
        # Go models stay on the OpenCode CLI path.
        return not apis or "chat-completions" in apis

    for lbl in orig_go or []:
        if not lbl.startswith("opencode-go/"):
            continue
        if lbl in demoted or lbl in degraded_set:
            continue
        prof = profiles.get(lbl) or {}
        if prof.get("runtime_degraded"):
            continue
        mid = lbl.split("/", 1)[-1]
        gm = go_models.get(mid)
        if not gm:
            # Offline fallback: keep existing non-demoted Go model if catalog is empty
            if not go_models:
                eco_pro.append(lbl)
            continue
        tier = gm.get("tier")
        allowed_tiers = ("off_quota", "eco", "pro") if include_metered else ("off_quota",)
        if tier not in allowed_tiers:
            continue
        if not _is_transport_ok(gm):
            continue
        if role == "mega" and (gm.get("ctx") or 0) < 900_000:
            continue
        if tier == "off_quota":
            off_quota.append(lbl)
        else:
            eco_pro.append(lbl)

    # Newly discovered or qualified live Go models (off_quota / eco / pro only)
    for mid, gm in go_models.items():
        lbl = f"opencode-go/{mid}"
        if lbl in demoted or lbl in degraded_set or lbl in off_quota or lbl in eco_pro:
            continue
        tier = gm.get("tier")
        allowed_tiers = ("off_quota", "eco", "pro") if include_metered else ("off_quota",)
        if tier not in allowed_tiers:
            continue
        if not _is_transport_ok(gm):
            continue
        prof = profiles.get(lbl)
        if prof is None:
            if not (tier == "off_quota" or gm.get("featured")):
                continue
        else:
            if prof.get("runtime_degraded") or prof.get("status") in ("hard_dead", "unhealthy"):
                continue
            if int(prof.get("consecutive_failures", 0) or 0) >= 2:
                continue
        if role == "mega" and (gm.get("ctx") or 0) < 900_000:
            continue
        if tier == "off_quota":
            off_quota.append(lbl)
        else:
            eco_pro.append(lbl)

    def _dedup(xs):
        seen = set()
        out = []
        for x in xs:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    off_quota = _dedup(off_quota)

    def _score(lbl):
        prof = profiles.get(lbl) or {}
        ps = (pub_scores or {}).get(lbl) or {}
        gm = go_models.get(lbl.split("/", 1)[-1]) or {}
        rr = float(prof.get("runtime_reliability", 1.0) or 1.0)
        if role in ("analyze", "mega"):
            live = float(prof.get("analyze", prof.get("overall", 0.72)) or 0.72)
            pub_fallback = float(prof.get("pub_general", ps.get("pub_general", 0.50)) or 0.50)
            pub = float(prof.get("pub_reasoning", ps.get("pub_reasoning", pub_fallback)) or pub_fallback)
        elif role == "draft":
            live = float(prof.get("coding", prof.get("overall", 0.72)) or 0.72)
            pub = float(prof.get("pub_coding", ps.get("pub_coding", 0.50)) or 0.50)
        else:
            live = float(prof.get("overall", 0.72) or 0.72)
            pub = float(prof.get("pub_general", ps.get("pub_general", 0.50)) or 0.50)
        if isinstance(prof.get("real_regression"), (int, float)):
            live = 0.80 * live + 0.20 * float(prof["real_regression"])
        ctx_bonus = 0.08 if (role in ("analyze", "mega") and (gm.get("ctx") or 0) >= 900_000) else 0.0
        eco_bonus = 0.04 if gm.get("tier") == "eco" else 0.0
        if "overall_raw" in prof:
            return 0.65 * live + (0.35 * pub + ctx_bonus + eco_bonus) * rr
        return (0.65 * live + 0.35 * pub + ctx_bonus + eco_bonus) * rr

    eco_pro_sorted = sorted(_dedup(eco_pro), key=lambda x: (-_score(x), x))
    result = off_quota + eco_pro_sorted
    return result[:max_go]


def _find_refusal_plugins(opencode_data):
    found = []
    for key in ("plugins", "plugin"):
        v = opencode_data.get(key)
        if isinstance(v, list):
            for item in v:
                if isinstance(item, dict) and "refusal-fallback" in str(item.get("package", "")):
                    found.append((key, item))
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    pkg = item[0]
                    opts = item[1]
                    if isinstance(pkg, str) and "refusal-fallback" in pkg and isinstance(opts, dict):
                        found.append((key, (item, opts)))
    return found


def _is_profile_broken(prof: Any) -> bool:
    """Return True if a rolling profile marks the model dead, unhealthy, or runtime-degraded."""
    if not isinstance(prof, dict):
        return False
    if prof.get("hard_dead") or prof.get("unhealthy") or prof.get("runtime_degraded"):
        return True
    status = str(prof.get("status") or "").strip().lower()
    if status in ("unhealthy", "hard_dead"):
        return True
    if int(prof.get("consecutive_failures") or 0) >= 2:
        return True
    if (
        int(prof.get("samples") or 0) >= 1
        and isinstance(prof.get("overall"), (int, float))
        and float(prof["overall"]) <= 0.0
        and prof.get("latest_ok") is False
    ):
        return True
    return False


def _quarantined_402_providers(profiles: dict[str, Any] | None) -> set[str]:
    """Return providers whose benchmarked models are paywalled/hard-dead with zero passing models."""
    if not isinstance(profiles, dict) or not profiles:
        return set()
    paywall_tokens = getattr(common, "PAYWALL_402_TOKENS", ("top up", "top-up", "subscription", "payment required", "insufficient credits"))
    prov_402_paywall: set[str] = set()
    prov_402_count: dict[str, int] = {}
    prov_hard_dead_count: dict[str, int] = {}
    prov_any_ok: set[str] = set()
    for lbl, prof in profiles.items():
        if not isinstance(prof, dict) or "/" not in str(lbl):
            continue
        prov = str(lbl).split("/", 1)[0].strip().lower()
        if not prov:
            continue
        if prof.get("latest_ok") is True and float(prof.get("overall") or 0.0) > 0.0:
            prov_any_ok.add(prov)
        errs_low = [str(e).lower() for e in (prof.get("latest_errors") or [])]
        if any("http_402" in e for e in errs_low):
            prov_402_count[prov] = prov_402_count.get(prov, 0) + 1
            if any(any(tok in e for tok in paywall_tokens) for e in errs_low):
                prov_402_paywall.add(prov)
        if str(prof.get("status") or "").strip().lower() == "hard_dead":
            prov_hard_dead_count[prov] = prov_hard_dead_count.get(prov, 0) + 1
    candidates = prov_402_paywall | {p for p, c in prov_402_count.items() if c >= 2} | {p for p, c in prov_hard_dead_count.items() if c >= 3}
    return candidates - prov_any_ok


def heal_refusal_fallback(opencode_data, meta, profiles, *, dry_run=False):
    changes = []
    # find chain
    plugin_refs = []
    for key in ("plugins", "plugin"):
        v = opencode_data.get(key)
        if not isinstance(v, list):
            continue
        for idx, item in enumerate(v):
            if isinstance(item, dict) and "refusal-fallback" in str(item.get("package", "")):
                opts = item.get("options") or {}
                chain = opts.get("chain")
                if isinstance(chain, list):
                    plugin_refs.append((key, idx, item, opts, chain, "dict"))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                pkg = item[0]
                opts = item[1]
                if isinstance(pkg, str) and "refusal-fallback" in pkg and isinstance(opts, dict):
                    chain = opts.get("chain")
                    if isinstance(chain, list):
                        plugin_refs.append((key, idx, item, opts, chain, "tuple"))
    if not plugin_refs:
        return changes
    # healthy uncensored candidates
    cands = []
    for label, m in (meta or {}).items():
        if not isinstance(m, dict):
            continue
        if m.get("paid"):
            continue
        if not m.get("uncensored"):
            continue
        if m.get("provider") == "groq":
            continue
        prof = profiles.get(label) or {}
        if _is_profile_broken(prof):
            continue
        score = prof.get("overall", 0)
        if not isinstance(score, (int, float)):
            score = 0
        cands.append((label, score))
    cands.sort(key=lambda x: (-x[1], x[0]))
    cand_labels = [c[0] for c in cands]
    for key, idx, item, opts, chain, kind in plugin_refs:
        original = list(chain)
        # prune
        new_chain = []
        for entry in chain:
            lbl = entry
            if isinstance(entry, dict):
                lbl = entry.get("model") or entry.get("label") or entry
            if lbl not in (meta or {}):
                continue
            m = (meta or {}).get(lbl, {})
            if not isinstance(m, dict):
                continue
            prof = profiles.get(lbl) or {}
            if _is_profile_broken(prof):
                continue
            # also check meta status
            if m.get("status") in ("unhealthy", "hard_dead"):
                continue
            new_chain.append(entry)
        # append healthy candidates up to 6
        existing = set()
        for entry in new_chain:
            lbl = entry
            if isinstance(entry, dict):
                lbl = entry.get("model") or entry.get("label") or entry
            existing.add(lbl)
        for cl in cand_labels:
            if len(new_chain) >= 6:
                break
            if cl in existing:
                continue
            new_chain.append(cl)
            existing.add(cl)
        if not new_chain and cand_labels:
            new_chain = list(cand_labels[:6])
        if not new_chain:
            continue
        if new_chain != original:
            changes.append(f"refusal-fallback chain updated ({len(original)}->{len(new_chain)})")
            if not dry_run:
                opts["chain"] = new_chain
    return changes


def _restore_cordis_yaml_keys(obj: Any, _in_reasoning: bool = False) -> Any:
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for key, value in obj.items():
            child_in = _in_reasoning or key == "reasoningEfforts"
            new_key = key
            if _in_reasoning and isinstance(key, bool):
                new_key = "off" if key is False else ("on" if key is True else key)
            out[new_key] = _restore_cordis_yaml_keys(value, child_in)
        return out
    if isinstance(obj, list):
        return [_restore_cordis_yaml_keys(item, _in_reasoning) for item in obj]
    return obj


def heal_cordis_defaults(cordis_path, meta, profiles, *, dry_run=False):
    changes = []
    try:
        import yaml
    except Exception:
        return changes
    path = Path(cordis_path)
    if not path.exists():
        return changes
    try:
        data = yaml.safe_load(path.read_text())
    except Exception:
        return changes
    if not isinstance(data, (dict, list)):
        return changes

    def _norm_allowed(raw_allowed):
        out = []
        for item in raw_allowed or []:
            if isinstance(item, str) and "/" in item:
                out.append(item.strip())
            elif isinstance(item, dict):
                p = str(item.get("provider") or "").strip()
                m_id = str(item.get("model") or "").strip()
                if p and m_id:
                    out.append(f"{p}/{m_id}")
        return out

    # Quality/reliability gates for promoting a model to default (blocks low-bench/high-latency/flaky models)
    MIN_PROMOTION_SCORE = 0.50
    MAX_PROMOTION_LATENCY_S = 45.0
    MIN_PROMOTION_OK_RATE = 0.50
    MAX_PROMOTION_WASTED_RATIO = 0.50

    def _profile_runtime_ok_rate(prof: dict) -> float | None:
        if "runtime_ok_rate" in prof and isinstance(prof.get("runtime_ok_rate"), (int, float)):
            return float(prof["runtime_ok_rate"])
        ok = prof.get("runtime_ok")
        err = prof.get("runtime_err")
        if isinstance(ok, (int, float)) and isinstance(err, (int, float)) and (ok + err) >= 3:
            return float(ok) / float(ok + err)
        return None

    # candidate healthy model
    def best_candidate(allowed):
        cands = []
        for lbl in allowed or []:
            m = (meta or {}).get(lbl)
            if not isinstance(m, dict):
                continue
            if m.get("paid"):
                continue
            prov = m.get("provider") or (lbl.split("/", 1)[0] if "/" in lbl else "")
            if prov == "opencode-go":
                try:
                    import quota as quota_tracker
                    is_off_quota = quota_tracker.is_opencode_go_off_quota(lbl)
                except Exception:
                    is_off_quota = bool(common and common.is_go_off_quota(lbl))
                if not is_off_quota:
                    continue
            if prov in ("groq", "routeway", "cheapllm"):
                continue
            if m.get("uncensored"):
                continue
            prof = profiles.get(lbl) or {}
            if _is_profile_broken(prof):
                continue
            if m.get("status") in ("unhealthy", "hard_dead"):
                continue
            score = prof.get("overall", 0)
            if not isinstance(score, (int, float)):
                score = 0.0
            if score < MIN_PROMOTION_SCORE:
                continue
            avg_lat = prof.get("avg_latency_s", 0.0)
            if isinstance(avg_lat, (int, float)) and avg_lat > MAX_PROMOTION_LATENCY_S:
                continue
            ok_rate = _profile_runtime_ok_rate(prof)
            if ok_rate is not None and ok_rate < MIN_PROMOTION_OK_RATE:
                continue
            wasted = prof.get("wasted_time_ratio")
            if isinstance(wasted, (int, float)) and wasted > MAX_PROMOTION_WASTED_RATIO:
                continue
            cost_bucket = common.provider_cost_bucket(lbl) if common is not None else 0
            cands.append((cost_bucket, -float(score), float(avg_lat or 0.0), lbl))
        cands.sort()
        return cands[0][3] if cands else None

    targets = []
    allowed_models = []
    if isinstance(data, list):
        for ext in data:
            if not isinstance(ext, dict):
                continue
            ext_id = ext.get("id")
            cfg_obj = ext.get("config")
            if not isinstance(cfg_obj, dict):
                continue
            if ext_id == "agent-default-model":
                prov = cfg_obj.get("provider")
                model = cfg_obj.get("model")
                if prov and model:
                    targets.append(("agent-default-model", cfg_obj, f"{prov}/{model}"))
            elif ext_id == "subagent-model-selection-settings":
                dm = cfg_obj.get("defaultModel")
                if isinstance(dm, dict):
                    prov = dm.get("provider")
                    model = dm.get("model")
                    if prov and model:
                        targets.append(("subagent-model-selection-settings.defaultModel", dm, f"{prov}/{model}"))
                allowed_models.extend(_norm_allowed(cfg_obj.get("allowedModels")))
    else:
        adm = data.get("agent-default-model")
        if isinstance(adm, dict):
            prov = adm.get("provider")
            model = adm.get("model")
            if prov and model:
                targets.append(("agent-default-model", adm, f"{prov}/{model}"))
        sms = data.get("subagent-model-selection-settings")
        if isinstance(sms, dict):
            dm = sms.get("defaultModel")
            if isinstance(dm, dict):
                prov = dm.get("provider")
                model = dm.get("model")
                if prov and model:
                    targets.append(("subagent-model-selection-settings.defaultModel", dm, f"{prov}/{model}"))
            allowed_models.extend(_norm_allowed(sms.get("allowedModels")))
        allowed_models.extend(_norm_allowed(data.get("allowedModels")))

    # Deduplicate allowed models preserving order
    allowed_models = list(dict.fromkeys(allowed_models))

    changed = False
    for name, obj, current in targets:
        m = (meta or {}).get(current)
        degraded = False
        if current not in allowed_models:
            degraded = True
        if m is None or not isinstance(m, dict):
            degraded = True
        else:
            if m.get("consecutive_failures", 0) >= 2:
                degraded = True
            if m.get("status") in ("unhealthy", "hard_dead"):
                degraded = True
        prof = profiles.get(current) or {}
        if _is_profile_broken(prof):
            degraded = True
        if "overall" in prof and isinstance(prof.get("overall"), (int, float)) and prof["overall"] < MIN_PROMOTION_SCORE:
            degraded = True
        if isinstance(prof.get("avg_latency_s"), (int, float)) and prof["avg_latency_s"] > MAX_PROMOTION_LATENCY_S:
            degraded = True
        cur_ok_rate = _profile_runtime_ok_rate(prof)
        if cur_ok_rate is not None and cur_ok_rate < MIN_PROMOTION_OK_RATE:
            degraded = True
        if not degraded:
            continue
        cand = best_candidate(allowed_models)
        if cand is None:
            continue
        # update
        prov, model = cand.split("/", 1)
        obj["provider"] = prov
        obj["model"] = model
        changed = True
        changes.append(f"{name}: {current} -> {cand}")
    if changed and not dry_run:
        try:
            import common as _c
            data = _restore_cordis_yaml_keys(data)
            _c.atomic_write_text(path, yaml.safe_dump(data, sort_keys=False))
        except Exception:
            data = _restore_cordis_yaml_keys(data)
            atomic_write_text(path, yaml.safe_dump(data, sort_keys=False))
    return changes


def _has_live_dynamic_routes(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    return any(
        isinstance(payload.get(k), list) and len(payload[k]) > 0
        for k in ("free_routes", "go_off_quota", "go_eco", "go_pro")
    )


def _load_blocked_402_state(
    router_state: dict[str, Any] | None = None,
    now: float | None = None,
) -> tuple[set[str], set[str]]:
    """Return (blocked_providers, blocked_models) from active 402/auth/quota cooldowns."""
    ts = time.time() if now is None else float(now)
    data = router_state
    if data is None:
        try:
            import router as _rt

            st_path = Path(getattr(_rt, "STATE_PATH", Path.home() / ".gemini" / "config" / "free-router" / "router-state.json"))
        except Exception:
            st_path = Path.home() / ".gemini" / "config" / "free-router" / "router-state.json"
        try:
            if st_path.exists():
                data = json.loads(st_path.read_text(encoding="utf-8"))
        except Exception:
            data = None
    if not isinstance(data, dict):
        return set(), set()

    blocked_providers: set[str] = set()
    blocked_models: set[str] = set()
    pcd = data.get("provider_cooldowns")
    if isinstance(pcd, dict):
        for prov, rec in pcd.items():
            if not isinstance(rec, dict):
                continue
            until = float(rec.get("until") or 0.0)
            reason = str(rec.get("reason") or "").strip().lower()
            if until > ts and (
                reason.startswith("http_402") or reason in ("auth", "quota", "payment_required", "http_401")
            ):
                blocked_providers.add(str(prov).strip().lower())

    p402 = data.get("provider_402_models")
    if isinstance(p402, dict):
        for prov, entries in p402.items():
            if not isinstance(entries, dict):
                continue
            for lbl, raw_ts in entries.items():
                if not raw_ts:
                    continue
                if isinstance(raw_ts, (int, float)) and raw_ts > 0 and (ts - float(raw_ts)) > 7 * 86400:
                    continue
                blocked_models.add(str(lbl).strip())

    return blocked_providers, blocked_models


def generate_dynamic_routes(
    opencode_data,
    meta,
    profiles,
    catalog,
    *,
    output_path=DYNAMIC_ROUTES_PATH,
    dry_run=False,
    runtime_degraded=None,
    pub_scores=None,
    router_state=None,
):
    changes = []
    degraded_set = set(runtime_degraded) if runtime_degraded else set()
    blocked_402_providers, blocked_402_models = _load_blocked_402_state(router_state)
    blocked_402_providers |= _quarantined_402_providers(profiles)
    go_models = (catalog or {}).get("go_models") or {}
    # fallback to common defaults if empty
    if not go_models:
        try:
            import common as _c
            # nothing
        except Exception:
            pass
    def go_labels_by_tier(tier):
        out = []
        for mid, gm in go_models.items():
            if gm.get("tier") == tier:
                out.append(f"opencode-go/{mid}")
        return sorted(out)
    try:
        import versions as _versions
        go_meta = _versions.metadata_from_go_catalog(go_models)
    except Exception:
        _versions = None  # type: ignore[assignment]
        go_meta = {}
    demoted = parse_demoted_models(catalog=catalog, profiles=profiles, persist=False)
    go_off_quota = [lbl for lbl in go_labels_by_tier("off_quota") if lbl not in demoted]
    go_eco = [lbl for lbl in go_labels_by_tier("eco") if lbl not in demoted]
    go_pro = [lbl for lbl in go_labels_by_tier("pro") if lbl not in demoted]
    go_reviewer = [lbl for lbl in go_labels_by_tier("reviewer") if lbl not in demoted]
    go_heavy = [lbl for lbl in go_labels_by_tier("heavy") if lbl not in demoted]
    if _versions is not None:
        all_go_peers = go_off_quota + go_eco + go_pro + go_reviewer + go_heavy
        go_eco = _versions.drop_superseded_versions(go_eco, metadata=go_meta, profiles=profiles, peers=all_go_peers)
        go_pro = _versions.drop_superseded_versions(go_pro, metadata=go_meta, profiles=profiles, peers=all_go_peers)
        go_reviewer = _versions.drop_superseded_versions(go_reviewer, metadata=go_meta, profiles=profiles, peers=all_go_peers)
        go_heavy = _versions.drop_superseded_versions(go_heavy, metadata=go_meta, profiles=profiles, peers=all_go_peers)
    # free routes
    free_routes = []
    for lbl, m in (meta or {}).items():
        if not isinstance(m, dict):
            continue
        prov = str(m.get("provider") or (lbl.split("/", 1)[0] if "/" in lbl else "")).strip().lower()
        mid = str(m.get("id") or (lbl.split("/", 1)[-1] if "/" in lbl else lbl)).strip()
        if m.get("deprecated"):
            continue
        # Universal free-provider inclusion: trust common helpers rather than a
        # stale/missing `paid` flag so nvidia/gemini/requesty/mistral/vercel/
        # ollama-cloud/custom free providers are never dropped.
        try:
            is_free = bool(common.is_free_provider_model(prov, mid, model_meta=m))
        except Exception:
            is_free = False
        try:
            bucket = common.provider_cost_bucket(lbl, model_meta=m)
        except Exception:
            bucket = getattr(common, "BUCKET_PAID", 4)
        if m.get("paid") is True:
            continue
        if m.get("paid") is not False:
            if not is_free and bucket == getattr(common, "BUCKET_PAID", 4):
                continue
        # If meta explicitly says free, keep it even when helpers lack context.
        if prov in blocked_402_providers or lbl in blocked_402_models:
            continue
        if prov == "cheapllm":
            prof_c = profiles.get(lbl) or {}
            if str(prof_c.get("status") or "").strip().lower() in ("degraded_temp", "unhealthy", "hard_dead"):
                continue
        prof = profiles.get(lbl) or {}
        if lbl in degraded_set or _is_profile_broken(prof):
            continue
        if m.get("status") in ("unhealthy", "hard_dead"):
            continue
        free_routes.append(lbl)
    free_routes = sorted(set(free_routes))
    if _versions is not None:
        free_routes = _versions.drop_superseded_versions(
            free_routes, metadata=go_meta, profiles=profiles, peers=free_routes
        )
    free_routes = [
        lbl for lbl in free_routes
        if lbl.lower() not in WEAK_DYNAMIC_LABELS and "deepseek-v4-flash" not in lbl.lower().replace("v4.1", "")
    ]
    go_peak_multipliers = {}
    for mid, gm in go_models.items():
        if not isinstance(gm, dict):
            continue
        mults = gm.get("peak_multipliers")
        if isinstance(mults, list) and mults:
            go_peak_multipliers[f"opencode-go/{mid}"] = mults
        elif gm.get("has_peak_multiplier"):
            try:
                import opencode_catalog as _oc_cat
                go_peak_multipliers[f"opencode-go/{mid}"] = _oc_cat.DEFAULT_GO_PEAK_MULTIPLIERS
            except Exception:
                pass

    def _caps_for(lbl):
        if lbl.startswith("opencode-go/"):
            gm = go_models.get(lbl.split("/", 1)[1]) or {}
            return {
                "vision": bool(gm.get("vision")),
                "ctx": int(gm.get("ctx") or 0),
                "reasoning": bool(gm.get("reasoning")),
                "tier": gm.get("tier") or "",
                "uncensored": False,
                "turns_5h": gm.get("turns_5h"),
            }
        m = (meta or {}).get(lbl) or {}
        return {
            "vision": bool(m.get("vision")),
            "ctx": int(m.get("ctx") or 0),
            "reasoning": bool(m.get("reasoning")),
            "tier": "free",
            "uncensored": bool(m.get("uncensored")),
            "turns_5h": None,
        }

    pub_map = pub_scores if isinstance(pub_scores, dict) else {}

    def _public_role_score(lbl, role, prof):
        ps = pub_map.get(lbl)
        if not isinstance(ps, dict):
            ps = None
        matched = bool(ps.get("matched")) if ps is not None else bool(prof.get("pub_matched"))
        if not matched:
            return None
        src = ps if ps is not None else prof
        if role in ("boss", "architect", "reviewer"):
            raw = src.get("pub_reasoning")
            if raw is None:
                raw = src.get("pub_coding", src.get("pub_general"))
        elif role in ("worker", "general"):
            raw = src.get("pub_coding")
            if raw is None:
                raw = src.get("pub_agent", src.get("pub_general"))
        elif role == "vision":
            raw = src.get("pub_vision", src.get("pub_general"))
        elif role == "mega":
            raw = src.get("pub_reasoning", src.get("pub_general"))
        else:
            raw = src.get("pub_general")
        try:
            return float(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    def _quality_score(lbl, role):
        prof = profiles.get(lbl) or {}
        if role in ("boss", "architect", "reviewer"):
            local_raw = prof.get("reasoning", prof.get("overall"))
        elif role in ("worker", "general"):
            local_raw = prof.get("coding", prof.get("overall"))
        elif role in ("mega",):
            local_raw = prof.get("analyze", prof.get("overall"))
        else:
            local_raw = prof.get("overall")
        # Distinguish "benchmarked and scored 0.0 / failed" from "unbenchmarked".
        has_local = isinstance(local_raw, (int, float))
        overall_raw = prof.get("overall")
        has_overall = isinstance(overall_raw, (int, float))
        local_val = float(local_raw) if has_local else None
        if has_overall and float(overall_raw) <= 0.0:
            return 0.0, 99.0
        if has_local and local_val is not None and local_val <= 0.0:
            return 0.0, 99.0
        pub_val = _public_role_score(lbl, role, prof)
        if local_val is not None and pub_val is not None:
            base = round(0.60 * local_val + 0.40 * pub_val, 4)
        elif local_val is not None:
            base = local_val
        elif pub_val is not None:
            base = pub_val
        else:
            base = 0.72
        if int(prof.get("consecutive_failures") or 0) >= 1 or prof.get("latest_ok") is False:
            base = round(base * 0.5, 4)
            lat = 99.0
        else:
            lat = float(prof.get("avg_latency_s", 12.0) or 12.0)
        return base, lat

    def _is_healthy_pool_lbl(lbl):
        if lbl in degraded_set:
            return False
        prof = profiles.get(lbl) or {}
        if _is_profile_broken(prof):
            return False
        if (
            isinstance(prof.get("overall"), (int, float))
            and float(prof["overall"]) < 0.50
            and (int(prof.get("consecutive_failures") or 0) >= 1 or prof.get("latest_ok") is False)
        ):
            return False
        prov = lbl.split("/", 1)[0] if "/" in lbl else ""
        if prov in ("groq", "cheapllm") or prov in blocked_402_providers or lbl in blocked_402_models:
            return False
        if lbl.lower() in WEAK_DYNAMIC_LABELS:
            return False
        if "deepseek-v4-flash" in lbl.lower() and "v4.1" not in lbl.lower():
            return False
        if lbl in demoted:
            return False
        return True

    def _go_tier_sort_key(lbl: str, role: str) -> tuple[int, int, float, str]:
        prof = profiles.get(lbl) or {}
        degraded_pen = 2 if (lbl in degraded_set or _is_profile_broken(prof)) else (1 if lbl.lower() in WEAK_DYNAMIC_LABELS else 0)
        q, _ = _quality_score(lbl, role)
        gm = go_models.get(lbl.split("/", 1)[-1]) or {}
        feat_pen = 0 if gm.get("featured") else 1
        return (degraded_pen, feat_pen, -q, lbl)

    go_eco.sort(key=lambda lbl: _go_tier_sort_key(lbl, "worker"))
    go_pro.sort(key=lambda lbl: _go_tier_sort_key(lbl, "architect"))
    go_reviewer.sort(key=lambda lbl: _go_tier_sort_key(lbl, "reviewer"))
    go_heavy.sort(key=lambda lbl: _go_tier_sort_key(lbl, "architect"))

    def _diversify(cands, limit=8, max_per_prov=3):
        out = []
        counts = {}
        overflow = []
        for lbl in cands:
            if lbl in out:
                continue
            prov = lbl.split("/", 1)[0] if "/" in lbl else lbl
            if prov == "opencode-go" and lbl in go_off_quota:
                bucket = "opencode-go-free"
            else:
                bucket = prov
            if counts.get(bucket, 0) < max_per_prov:
                out.append(lbl)
                counts[bucket] = counts.get(bucket, 0) + 1
                if len(out) >= limit:
                    return out
            else:
                overflow.append(lbl)
        for lbl in overflow:
            if lbl not in out:
                out.append(lbl)
                if len(out) >= limit:
                    break
        return out

    all_go_allowed = [lbl for lbl in (go_off_quota + go_eco + go_pro) if _is_healthy_pool_lbl(lbl)]
    all_free_allowed = [lbl for lbl in free_routes if _is_healthy_pool_lbl(lbl)]
    all_candidates = list(dict.fromkeys(all_go_allowed + all_free_allowed))
    go_active = bool(go_off_quota or go_eco or go_pro)

    def _is_lightweight_high_stakes(lbl: str) -> bool:
        low = lbl.lower()
        return any(tok in low for tok in ("flash-lite", "-nano", "/nano", "minicpm-v"))

    def _is_vision_only_specialist(lbl: str) -> bool:
        return "minicpm-v" in lbl.lower()

    def _pool_rank(lbl: str) -> int:
        rank = _pool_cost_rank(
            lbl,
            go_eco=go_eco,
            go_off_quota=go_off_quota,
            go_pro=go_pro,
        )
        # While Go is active, Zen opencode/*-free hits FreeLimitGoActiveError 429;
        # rank Zen behind healthy non-Zen free and Go Eco/off-quota routes.
        if go_active and lbl.lower().startswith("opencode/"):
            return max(rank, 5)
        return rank

    # Role-specific suggestion pools with capability filtering and free/off-quota-first priority
    agents = ["boss", "worker", "architect", "vision", "mega", "fast", "uncensored", "summarizer", "reviewer", "compaction", "general", "explore"]
    suggestion_pools = {}
    for ag in agents:
        if ag == "vision":
            filtered = [lbl for lbl in all_candidates if _caps_for(lbl)["vision"] and not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (1 if (go_active and lbl.lower().startswith("opencode/")) else 0, _pool_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=3)
        elif ag == "mega":
            filtered = [lbl for lbl in all_candidates if _caps_for(lbl)["ctx"] >= 500_000 and not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (0 if _caps_for(lbl)["ctx"] >= 900_000 else 1, _pool_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=3)
        elif ag == "uncensored":
            unc = [lbl for lbl in all_free_allowed if _caps_for(lbl)["uncensored"]]
            unc.sort(key=lambda lbl: (-_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(unc + [lbl for lbl in all_candidates if lbl not in unc], limit=8, max_per_prov=3)
        elif ag in ("fast", "explore", "summarizer", "compaction"):
            filtered = [
                lbl for lbl in all_candidates
                if not _caps_for(lbl)["uncensored"]
                and not _is_vision_only_specialist(lbl)
                and _caps_for(lbl)["tier"] != "pro"
                and _quality_score(lbl, ag)[0] >= 0.55
            ]
            if not filtered:
                filtered = [lbl for lbl in all_candidates if not _caps_for(lbl)["uncensored"] and _caps_for(lbl)["tier"] != "pro"]
            filtered.sort(key=lambda lbl: (_pool_rank(lbl), _quality_score(lbl, ag)[1], -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=2)
        elif ag in ("boss", "architect", "reviewer"):
            filtered = [
                lbl for lbl in all_candidates
                if not _caps_for(lbl)["uncensored"]
                and not _is_vision_only_specialist(lbl)
                and _quality_score(lbl, ag)[0] >= 0.65
            ]
            strong = [
                lbl for lbl in filtered
                if not _is_lightweight_high_stakes(lbl)
                and not (go_active and lbl.lower().startswith("opencode/"))
            ]
            if len(strong) >= 3:
                filtered = strong
            elif not filtered:
                filtered = [lbl for lbl in all_candidates if not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (-_quality_score(lbl, ag)[0], _pool_rank(lbl), lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=3)
        else:
            filtered = [
                lbl for lbl in all_candidates
                if not _caps_for(lbl)["uncensored"]
                and not _is_vision_only_specialist(lbl)
                and _quality_score(lbl, ag)[0] >= 0.55
            ]
            if not filtered:
                filtered = [lbl for lbl in all_candidates if not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (_pool_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=2)
        if not pool:
            pool = _diversify(all_candidates, limit=8, max_per_prov=3)
        suggestion_pools[ag] = pool[:8]
    # builtin agent defaults (never emit null / empty strings)
    builtin: dict[str, str] = {}
    default_model = opencode_data.get("model")
    if isinstance(default_model, str) and default_model.strip():
        builtin["default"] = default_model.strip()
    agents_map = opencode_data.get("agents") or opencode_data.get("agent") or {}
    if isinstance(agents_map, dict):
        for k, v in agents_map.items():
            if isinstance(v, dict):
                m = v.get("model")
                if isinstance(m, str) and m.strip():
                    builtin[k] = m.strip()
    payload = {
        "version": 1,
        "generated_at": round(time.time(), 1),
        "go_off_quota": go_off_quota,
        "go_eco": go_eco,
        "go_pro": go_pro,
        "go_reviewer": go_reviewer,
        "go_heavy": go_heavy,
        "go_peak_multipliers": go_peak_multipliers,
        "free_routes": free_routes,
        "suggestion_pools": suggestion_pools,
        "builtin_agent_defaults": builtin,
    }
    # compare ignoring generated_at
    existing = None
    try:
        existing = json.loads(Path(output_path).read_text())
    except Exception:
        existing = None
    def strip(d):
        if isinstance(d, dict):
            return {k: strip(v) for k, v in d.items() if k != "generated_at"}
        if isinstance(d, list):
            return [strip(x) for x in d]
        return d
    if existing is not None and _has_live_dynamic_routes(existing) and not _has_live_dynamic_routes(payload):
        import sys as _sys
        _sys.stderr.write(
            f"[free-router] WARN: refusing to overwrite populated {output_path} with empty route pools\n"
        )
        return changes
    if existing is not None and strip(existing) == strip(payload):
        return changes
    changes.append("dynamic routes regenerated")
    if not dry_run:
        with _state_file_lock(Path(output_path), shared=False):
            atomic_write_json(output_path, payload, mode=0o600)
    return changes


def regenerate_budget_models_skill(catalog, env_cfg=None, *, skill_path=BUDGET_MODELS_SKILL_PATH, dry_run=False):
    go_models = (catalog or {}).get("go_models") or {}
    if not go_models:
        return []
    demoted = parse_demoted_models(env_cfg, catalog=catalog)
    env_cfg = env_cfg or {}
    go_labels = [f"opencode-go/{mid}" for mid in go_models]
    if versions is not None:
        supersede_meta, supersede_peers = versions.build_supersede_bundle(
            go_models=go_models,
            extra_labels=go_labels,
        )
        kept_go = set(
            versions.drop_superseded_versions(
                go_labels,
                metadata=supersede_meta,
                peers=supersede_peers,
            )
        )
    else:
        kept_go = set(go_labels)
    lines = []
    lines.append("---")
    lines.append("name: budget-models")
    lines.append("description: >-")
    lines.append("  Model catalog, per-model allowances, peak windows, and RPD/token caps for OpenCode Go,")
    lines.append("  Inferaft, Infron AI, and OpenRouter.")
    lines.append("---")
    lines.append("")
    lines.append("# OpenCode Go")
    tiers = {"off_quota": [], "eco": [], "pro": [], "reviewer": [], "heavy": []}
    for mid, gm in go_models.items():
        t = gm.get("tier", "heavy")
        if t not in tiers:
            tiers[t] = []
        tiers[t].append((mid, gm))
    for t in ("off_quota", "eco", "pro", "reviewer", "heavy"):
        lines.append(f"## {t}")
        for mid, gm in sorted(tiers[t]):
            label = f"opencode-go/{mid}"
            if label not in kept_go:
                continue
            note = " [demoted in free-router]" if label in demoted else ""
            usd = gm.get("monthly_go_usd")
            turns = gm.get("turns_5h")
            ctx = gm.get("ctx") or "unknown"
            cost_str = "$0 (off-quota)" if usd is None else f"${usd}/mo"
            turns_str = "unlimited" if turns is None else f"~{turns} turns/5h"
            lines.append(f"- {mid}: {cost_str}, {turns_str}, ctx {ctx}, peak *2={bool(gm.get('has_peak_multiplier'))}, ZDR={bool(gm.get('zdr'))}{note}")
    lines.append("")
    lines.append("## Dynamic quota pacing")
    lines.append("OpenCode Go Eco pacing uses sustainable remaining daily rate (>= 2.2%/d, widened 8% monthly / 10% weekly margins, and early-cycle spike guard) so Go Eco stays active smoothly until monthly reset.")
    lines.append(f"DEEPSEEK_OPENCODE_GO_RPM={env_cfg.get('DEEPSEEK_OPENCODE_GO_RPM','')}")
    lines.append(f"DEEPSEEK_OPENCODE_GO_PRIMARY_RPD={env_cfg.get('DEEPSEEK_OPENCODE_GO_PRIMARY_RPD','')}")
    lines.append(f"DEEPSEEK_INFRON_PRIMARY_RPD={env_cfg.get('DEEPSEEK_INFRON_PRIMARY_RPD','')}")
    lines.append(f"DEEPSEEK_OPENROUTER_PAID_RPD={env_cfg.get('DEEPSEEK_OPENROUTER_PAID_RPD','')}")
    lines.append(f"DEEPSEEK_INFERAFT_5H_TOKENS={env_cfg.get('DEEPSEEK_INFERAFT_5H_TOKENS', '2000000')}")
    lines.append(f"DEEPSEEK_INFERAFT_DAILY_TOKENS={env_cfg.get('DEEPSEEK_INFERAFT_DAILY_TOKENS', '5000000')}")
    lines.append("")
    lines.append("## Inferaft")
    lines.append("Free `deepseek-v4.1-flash` only (1M ctx, vision, tools): 5M tokens/day (UTC), 2M tokens per 5h rolling window.")
    lines.append("")
    lines.append("## Infron AI")
    lines.append("Free :free models only ($0 guaranteed, 1000 RPD shared); paid/credit Infron models are strictly excluded across all routing and fallback chains.")
    lines.append("")
    lines.append("## OpenRouter")
    lines.append("Free tier 1000 RPD; paid cap $5 (strictly last-resort fallback only on non-paid exhaustion, $0.25 floor, 25 RPD hard cap; meta/muse-glimmer-1.5 reserved for explicit on-demand 1M multimodal use).")
    text = "\n".join(lines) + "\n"
    # trim to <45 lines? just write
    try:
        existing = Path(skill_path).read_text()
    except Exception:
        existing = None
    if existing == text:
        return []
    changes = ["budget skill regenerated"]
    if not dry_run:
        atomic_write_text(skill_path, text, mode=0o644)
    return changes


def _pool_cost_rank(
    lbl: str,
    *,
    go_eco: Any = None,
    go_off_quota: Any = None,
    go_pro: Any = None,
) -> int:
    """Return routing cost rank for a dynamic-route label (lower = preferred)."""
    go_eco_set = set(go_eco or [])
    go_off_quota_set = set(go_off_quota or [])
    go_pro_set = set(go_pro or [])
    low = str(lbl or "").strip().lower()
    if low.startswith("inferaft/"):
        return 0
    if low.startswith("opencode/") and low.endswith("-free"):
        return 1
    if lbl in go_eco_set:
        preferred = (
            "opencode-go/hy4-flash",
            "opencode-go/deepseek-v4.1-flash",
            "opencode-go/muse-ember-1.1",
            "opencode-go/subq-savant-1.5",
        )
        return 2 if lbl in preferred else 3
    if lbl in go_off_quota_set:
        return 4
    if low == "tokenlab/deepseek-v4.1-flash":
        return 5
    if lbl in go_pro_set:
        return 6
    if common is not None and getattr(common, "provider_cost_bucket", None) is not None:
        try:
            if common.provider_cost_bucket(lbl) == common.BUCKET_RENEWING_FREE:
                return 1
        except Exception:
            pass
        try:
            prov = low.split("/", 1)[0] if "/" in low else low
            if common.is_credit_pool_provider(prov):
                return 5
        except Exception:
            pass
    return 5
