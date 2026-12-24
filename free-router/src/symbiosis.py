"""Cross-component feedback loops for free-router."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

try:
    import common as common
    from common import atomic_write_json, atomic_write_text
except Exception:  # pragma: no cover
    try:
        from . import common as common
        from .common import atomic_write_json, atomic_write_text
    except Exception:  # pragma: no cover
        common = None  # type: ignore[assignment]
        def atomic_write_json(path, data, *, mode=0o600, sort_keys=False, backup=False):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=2) + "\n")

        def atomic_write_text(path, text, *, mode=0o644):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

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
DEFAULT_DEMOTED_GO_MODELS = frozenset({"opencode-go/hy4-flash"})


def parse_demoted_models(env_cfg: dict[str, str] | None = None) -> set[str]:
    env_cfg = env_cfg or {}
    if "DEEPSEEK_DEMOTED_MODELS" in env_cfg:
        raw = env_cfg.get("DEEPSEEK_DEMOTED_MODELS", "")
        out = {x.strip() for x in str(raw).split(",") if x.strip()}
        return out
    return set(DEFAULT_DEMOTED_GO_MODELS)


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
        total = int(rh.get("total", 0))
        err_rate = float(rh.get("err_rate", 0.0))
        streak = int(rh.get("fail_streak", 0))
        mult = 1.0
        degraded_flag = False
        if total >= 6 and err_rate >= 0.70:
            mult = 0.35
            degraded_flag = True
        elif total >= 4 and err_rate > 0.25:
            mult = max(0.55, 1.0 - (err_rate - 0.25) * 1.0)
            degraded_flag = err_rate >= 0.65
        else:
            degraded_flag = False
        if streak >= 3:
            mult = min(mult, 0.60)
            if streak >= 4:
                degraded_flag = True
                mult = min(mult, 0.40)
        mult = max(0.05, min(1.0, mult))
        prof["runtime_reliability"] = round(mult, 3)
        prof["runtime_degraded"] = degraded_flag
        prof["runtime_err_rate"] = err_rate
        prof["runtime_total"] = total
        prof["runtime_fail_streak"] = streak
        if mult < 1.0:
            if "overall_raw" not in prof:
                prof["overall_raw"] = prof.get("overall")
            for key in ("overall", "coding", "reasoning", "analyze", "agent"):
                if key in prof and isinstance(prof[key], (int, float)):
                    prof[key] = prof[key] * mult
        if degraded_flag:
            err_n = int(rh.get("err", 0))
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
):
    demoted = DEFAULT_DEMOTED_GO_MODELS if demoted is None else set(demoted)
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
        if lbl in demoted:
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
        if lbl in demoted or lbl in off_quota or lbl in eco_pro:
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
            pub = float(prof.get("pub_general", ps.get("pub_general", 0.50)) or 0.50)
        elif role == "draft":
            live = float(prof.get("coding", prof.get("overall", 0.72)) or 0.72)
            pub = float(prof.get("pub_coding", ps.get("pub_coding", 0.50)) or 0.50)
        else:
            live = float(prof.get("overall", 0.72) or 0.72)
            pub = float(prof.get("pub_general", ps.get("pub_general", 0.50)) or 0.50)
        ctx_bonus = 0.08 if (role in ("analyze", "mega") and (gm.get("ctx") or 0) >= 900_000) else 0.0
        eco_bonus = 0.04 if gm.get("tier") == "eco" else 0.0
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
        if prof.get("hard_dead") or prof.get("unhealthy") or prof.get("runtime_degraded"):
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
            if prof.get("hard_dead") or prof.get("unhealthy") or prof.get("runtime_degraded"):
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
            if prov == "opencode-go" and not (common and common.is_go_off_quota(lbl)):
                continue
            if prov in ("groq", "routeway", "cheapllm"):
                continue
            if m.get("uncensored"):
                continue
            prof = profiles.get(lbl) or {}
            if prof.get("hard_dead") or prof.get("unhealthy") or prof.get("runtime_degraded"):
                continue
            if prof.get("status") in ("unhealthy", "hard_dead"):
                continue
            if prof.get("consecutive_failures", 0) >= 2:
                continue
            if m.get("status") in ("unhealthy", "hard_dead"):
                continue
            score = prof.get("overall", 0)
            if not isinstance(score, (int, float)):
                score = 0
            cost_bucket = common.provider_cost_bucket(lbl) if common is not None else 0
            cands.append((cost_bucket, -score, lbl))
        cands.sort()
        return cands[0][2] if cands else None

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
        if prof.get("runtime_degraded"):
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
            _c.atomic_write_text(path, yaml.safe_dump(data, sort_keys=False))
        except Exception:
            atomic_write_text(path, yaml.safe_dump(data, sort_keys=False))
    return changes


def generate_dynamic_routes(opencode_data, meta, profiles, catalog, *, output_path=DYNAMIC_ROUTES_PATH, dry_run=False):
    changes = []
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
    go_off_quota = go_labels_by_tier("off_quota")
    go_eco = go_labels_by_tier("eco")
    go_pro = go_labels_by_tier("pro")
    go_reviewer = go_labels_by_tier("reviewer")
    go_heavy = go_labels_by_tier("heavy")
    # free routes
    free_routes = []
    for lbl, m in (meta or {}).items():
        if not isinstance(m, dict):
            continue
        if m.get("paid"):
            continue
        if m.get("deprecated"):
            continue
        prof = profiles.get(lbl) or {}
        if prof.get("hard_dead") or prof.get("runtime_degraded"):
            continue
        if m.get("status") in ("unhealthy", "hard_dead"):
            continue
        free_routes.append(lbl)
    free_routes = sorted(set(free_routes))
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

    def _quality_score(lbl, role):
        prof = profiles.get(lbl) or {}
        if role in ("boss", "architect", "reviewer"):
            base = float(prof.get("reasoning", prof.get("overall", 0.72)) or 0.72)
        elif role in ("worker", "general"):
            base = float(prof.get("coding", prof.get("overall", 0.72)) or 0.72)
        elif role in ("mega",):
            base = float(prof.get("analyze", prof.get("overall", 0.72)) or 0.72)
        else:
            base = float(prof.get("overall", 0.72) or 0.72)
        lat = float(prof.get("avg_latency_s", 12.0) or 12.0)
        return base, lat

    def _is_healthy_pool_lbl(lbl):
        prof = profiles.get(lbl) or {}
        if prof.get("hard_dead") or prof.get("runtime_degraded"):
            return False
        if prof.get("status") in ("unhealthy", "hard_dead"):
            return False
        prov = lbl.split("/", 1)[0] if "/" in lbl else ""
        if prov in ("groq", "cheapllm"):
            return False
        return True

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

    def _pool_cost_rank(lbl: str) -> int:
        if lbl in go_off_quota:
            return 0
        if lbl in go_eco:
            return 2
        if lbl in go_pro:
            return 3
        if lbl.startswith("opencode/") and go_off_quota:
            return 1
        if common is not None and common.provider_cost_bucket(lbl) == common.BUCKET_RENEWING_FREE:
            return 0
        return 1

    # Role-specific suggestion pools with capability filtering and free/off-quota-first priority
    agents = ["boss", "worker", "architect", "vision", "mega", "fast", "uncensored", "summarizer", "reviewer", "compaction", "general", "explore"]
    suggestion_pools = {}
    for ag in agents:
        if ag == "vision":
            filtered = [lbl for lbl in all_candidates if _caps_for(lbl)["vision"] and not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (_pool_cost_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=3)
        elif ag == "mega":
            filtered = [lbl for lbl in all_candidates if _caps_for(lbl)["ctx"] >= 500_000 and not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (0 if _caps_for(lbl)["ctx"] >= 900_000 else 1, _pool_cost_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=3)
        elif ag == "uncensored":
            unc = [lbl for lbl in all_free_allowed if _caps_for(lbl)["uncensored"]]
            unc.sort(key=lambda lbl: (-_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(unc + [lbl for lbl in all_candidates if lbl not in unc], limit=8, max_per_prov=3)
        elif ag in ("fast", "explore", "summarizer", "compaction"):
            filtered = [lbl for lbl in all_candidates if not _caps_for(lbl)["uncensored"] and _caps_for(lbl)["tier"] != "pro"]
            filtered.sort(key=lambda lbl: (_pool_cost_rank(lbl), _quality_score(lbl, ag)[1], -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=2)
        elif ag in ("boss", "architect", "reviewer"):
            filtered = [lbl for lbl in all_candidates if not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (_pool_cost_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=3)
        else:
            filtered = [lbl for lbl in all_candidates if not _caps_for(lbl)["uncensored"]]
            filtered.sort(key=lambda lbl: (_pool_cost_rank(lbl), -_quality_score(lbl, ag)[0], lbl))
            pool = _diversify(filtered, limit=8, max_per_prov=2)
        if not pool:
            pool = _diversify(all_candidates, limit=8, max_per_prov=3)
        suggestion_pools[ag] = pool[:8]
    # builtin agent defaults
    builtin = {}
    builtin["default"] = opencode_data.get("model")
    agents_map = opencode_data.get("agents") or opencode_data.get("agent") or {}
    if isinstance(agents_map, dict):
        for k, v in agents_map.items():
            if isinstance(v, dict):
                builtin[k] = v.get("model")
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
    if existing is not None and strip(existing) == strip(payload):
        return changes
    changes.append("dynamic routes regenerated")
    if not dry_run:
        atomic_write_json(output_path, payload, mode=0o600)
    return changes


def regenerate_budget_models_skill(catalog, env_cfg=None, *, skill_path=BUDGET_MODELS_SKILL_PATH, dry_run=False):
    go_models = (catalog or {}).get("go_models") or {}
    if not go_models:
        return []
    demoted = parse_demoted_models(env_cfg)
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
    lines.append("Free :free models, 1000 RPD shared.")
    lines.append("")
    lines.append("## OpenRouter")
    lines.append("Free tier 1000 RPD; paid cap $5.")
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
