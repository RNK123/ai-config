"""Cross-component feedback loops for free-router."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

try:
    from common import atomic_write_json, atomic_write_text
except Exception:  # pragma: no cover
    try:
        from .common import atomic_write_json, atomic_write_text
    except Exception:  # pragma: no cover
        def atomic_write_json(path, data, *, mode=0o600, sort_keys=False, backup=False):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=2) + "\n")

        def atomic_write_text(path, text, *, mode=0o644):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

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
):
    demoted = DEFAULT_DEMOTED_GO_MODELS if demoted is None else set(demoted)
    go_models = (catalog or {}).get("go_models") or {}
    off_quota = []
    eco_pro = []

    def _is_transport_ok(gm):
        if not http_only:
            return True
        apis = set(gm.get("apis") or [])
        return not apis or bool(apis & {"chat-completions", "responses"})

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
        if tier not in ("off_quota", "eco", "pro"):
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
        if tier not in ("off_quota", "eco", "pro"):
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
        gm = go_models.get(lbl.split("/", 1)[-1]) or {}
        rr = float(prof.get("runtime_reliability", 1.0) or 1.0)
        if role in ("analyze", "mega"):
            live = float(prof.get("analyze", prof.get("overall", 0.72)) or 0.72)
            pub = float(prof.get("pub_general", 0.55) or 0.55)
        elif role == "draft":
            live = float(prof.get("coding", prof.get("overall", 0.72)) or 0.72)
            pub = float(prof.get("pub_coding", 0.55) or 0.55)
        else:
            live = float(prof.get("overall", 0.72) or 0.72)
            pub = float(prof.get("pub_general", 0.55) or 0.55)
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
    if not isinstance(data, dict):
        return changes
    # candidate healthy model
    def best_candidate(allowed):
        cands = []
        for lbl in allowed or []:
            m = (meta or {}).get(lbl)
            if not isinstance(m, dict):
                continue
            if m.get("paid"):
                continue
            if m.get("provider") in ("groq", "routeway"):
                continue
            # non-uncensored? spec says non-groq non-routeway non-uncensored
            if m.get("uncensored"):
                continue
            prof = profiles.get(lbl) or {}
            if prof.get("hard_dead") or prof.get("unhealthy") or prof.get("runtime_degraded"):
                continue
            if prof.get("consecutive_failures", 0) >= 2:
                continue
            if m.get("status") in ("unhealthy", "hard_dead"):
                continue
            score = prof.get("overall", 0)
            if not isinstance(score, (int, float)):
                score = 0
            cands.append((lbl, score))
        cands.sort(key=lambda x: (-x[1], x[0]))
        return cands[0][0] if cands else None

    targets = []
    # agent-default-model
    adm = data.get("agent-default-model")
    if isinstance(adm, dict):
        prov = adm.get("provider")
        model = adm.get("model")
        if prov and model:
            targets.append(("agent-default-model", adm, f"{prov}/{model}"))
    # subagent-model-selection-settings.defaultModel
    sms = data.get("subagent-model-selection-settings")
    if isinstance(sms, dict):
        dm = sms.get("defaultModel")
        if isinstance(dm, dict):
            prov = dm.get("provider")
            model = dm.get("model")
            if prov and model:
                targets.append(("subagent-model-selection-settings.defaultModel", dm, f"{prov}/{model}"))
        elif isinstance(dm, str):
            pass

    allowed_models = data.get("allowedModels") or []
    if not isinstance(allowed_models, list):
        allowed_models = []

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
    # suggestion pools
    agents = ["boss", "worker", "architect", "vision", "mega", "fast", "uncensored", "summarizer", "reviewer", "compaction", "general", "explore"]
    suggestion_pools = {}
    for ag in agents:
        pool = []
        # go off_quota first
        for lbl in go_off_quota:
            if len(pool) >= 8:
                break
            pool.append(lbl)
        # eco/pro
        for lbl in go_eco + go_pro:
            if len(pool) >= 8:
                break
            if lbl not in pool:
                pool.append(lbl)
        # free routes
        for lbl in free_routes:
            if len(pool) >= 8:
                break
            if lbl not in pool:
                pool.append(lbl)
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
    lines = []
    lines.append("---")
    lines.append("name: budget-models")
    lines.append("description: >-")
    lines.append("  Model catalog, per-model allowances, peak windows, and RPD caps for OpenCode Go,")
    lines.append("  Infron AI, and OpenRouter.")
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
            note = " [demoted in free-router]" if label in demoted else ""
            lines.append(f"- {mid}: ${gm.get('monthly_go_usd')}/mo, ~{gm.get('turns_5h')} turns/5h, ctx {gm.get('ctx')}, peak *2={gm.get('has_peak_multiplier')}, ZDR={gm.get('zdr')}{note}")
    lines.append("")
    lines.append("## Dynamic quota pacing")
    lines.append(f"DEEPSEEK_OPENCODE_GO_RPM={env_cfg.get('DEEPSEEK_OPENCODE_GO_RPM','')}")
    lines.append(f"DEEPSEEK_OPENCODE_GO_PRIMARY_RPD={env_cfg.get('DEEPSEEK_OPENCODE_GO_PRIMARY_RPD','')}")
    lines.append(f"DEEPSEEK_INFRON_PRIMARY_RPD={env_cfg.get('DEEPSEEK_INFRON_PRIMARY_RPD','')}")
    lines.append(f"DEEPSEEK_OPENROUTER_PAID_RPD={env_cfg.get('DEEPSEEK_OPENROUTER_PAID_RPD','')}")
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
