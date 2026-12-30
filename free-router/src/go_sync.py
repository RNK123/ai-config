"""Hands-free OpenCode Go catalog sync for free-router chains.

Uses live ``opencode-catalog.json`` ``go_models`` to retire missing
``opencode-go/*`` ids, add newly discovered eligible Go models, keep
``responses``-only models out of HTTP ``DEEPSEEK_*`` chains, and drop
superseded same-family siblings.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

import common
import versions

PREFERRED_GO_OPENCODE_HEAD = "opencode-go/beam-contributor"

MIN_LIVE_GO = 3
ELIGIBLE_TIERS = frozenset({"off_quota", "eco"})
HTTP_CHAIN_PREFIXES = ("DEEPSEEK_",)
OPENCODE_CHAIN_KEYS = frozenset(
    {"OPENCODE_MODEL", "OPENCODE_PRIMARY_MODELS", "OPENCODE_FALLBACK_MODELS"}
)
PRIMARY_KEYS_SUFFIX = "_PRIMARY"


def load_go_models(*, refresh: bool = False) -> dict[str, dict[str, Any]]:
    try:
        import opencode_catalog as oc_cat
    except Exception:
        return {}
    try:
        if refresh:
            cat = oc_cat.refresh_opencode_catalog(force=False)
        else:
            cat = oc_cat.load_opencode_catalog()
    except Exception:
        cat = {}
    gm = cat.get("go_models") if isinstance(cat, dict) else None
    return gm if isinstance(gm, dict) else {}


def go_label(mid: str) -> str:
    mid = str(mid or "").strip()
    if mid.startswith("opencode-go/"):
        return mid
    return f"opencode-go/{mid}"


def go_mid(label: str) -> str:
    raw = str(label or "").strip()
    if raw.startswith("opencode-go/"):
        return raw.split("/", 1)[1]
    return raw


def go_supports_http_chat(meta: Mapping[str, Any] | None) -> bool:
    """HTTP free-router uses /chat/completions. Empty apis stay allowed."""
    if not isinstance(meta, Mapping):
        return True
    apis = [str(a).strip().lower() for a in (meta.get("apis") or []) if str(a).strip()]
    if not apis:
        return True
    return "chat-completions" in apis


def go_is_off_quota(meta: Mapping[str, Any] | None) -> bool:
    return isinstance(meta, Mapping) and str(meta.get("tier") or "") == "off_quota"


def go_is_sync_eligible(mid: str, meta: Mapping[str, Any] | None) -> bool:
    """Eligible for automatic fallback/route sync: off_quota/eco, or featured vision/coding."""
    if not isinstance(meta, Mapping):
        return False
    tier = str(meta.get("tier") or "")
    if tier in ELIGIBLE_TIERS:
        return True
    if not meta.get("featured"):
        return False
    if meta.get("vision") or meta.get("tools"):
        return True
    low = str(mid or "").lower()
    return any(tok in low for tok in ("coder", "code", "savant", "flash", "deepseek"))


def live_go_labels(go_models: Mapping[str, Mapping[str, Any]] | None) -> set[str]:
    if not isinstance(go_models, Mapping):
        return set()
    return {go_label(mid) for mid in go_models}


def catalog_is_trustworthy(go_models: Mapping[str, Any] | None) -> bool:
    return isinstance(go_models, Mapping) and len(go_models) >= MIN_LIVE_GO


def collect_referenced_go_labels(
    *,
    env_models: Mapping[str, Iterable[str]] | None = None,
    opencode_data: Mapping[str, Any] | None = None,
    extra: Iterable[str] | None = None,
) -> set[str]:
    found: set[str] = set()
    for items in (env_models or {}).values():
        for lbl in items:
            if str(lbl).startswith("opencode-go/"):
                found.add(str(lbl))
    data = opencode_data or {}
    top = str(data.get("model") or "")
    if top.startswith("opencode-go/"):
        found.add(top)
    agents = data.get("agents") or data.get("agent") or {}
    if isinstance(agents, Mapping):
        for cfg in agents.values():
            if isinstance(cfg, Mapping) and str(cfg.get("model") or "").startswith("opencode-go/"):
                found.add(str(cfg["model"]))
    for lbl in extra or []:
        if str(lbl).startswith("opencode-go/"):
            found.add(str(lbl))
    return found


def retired_go_labels(
    referenced: Iterable[str],
    go_models: Mapping[str, Mapping[str, Any]] | None,
) -> set[str]:
    if not catalog_is_trustworthy(go_models):
        return set()
    live = live_go_labels(go_models)
    return {lbl for lbl in referenced if lbl.startswith("opencode-go/") and lbl not in live}


def eligible_live_go(
    go_models: Mapping[str, Mapping[str, Any]] | None,
    *,
    http_only: bool = False,
    off_quota_only: bool = False,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[str]:
    if not isinstance(go_models, Mapping):
        return []
    out: list[str] = []
    for mid, meta in sorted(go_models.items()):
        if not isinstance(meta, Mapping):
            continue
        if not go_is_sync_eligible(str(mid), meta):
            continue
        if off_quota_only and not go_is_off_quota(meta):
            continue
        if http_only and not go_supports_http_chat(meta):
            continue
        out.append(go_label(str(mid)))
    meta = versions.metadata_from_go_catalog(go_models)
    return versions.drop_superseded_versions(
        out,
        metadata=meta,
        peers=live_go_labels(go_models),
        profiles=profiles,
    )


def is_http_chain_key(key: str) -> bool:
    return str(key).startswith("DEEPSEEK_")


def is_primary_key(key: str) -> bool:
    return str(key).endswith(PRIMARY_KEYS_SUFFIX) or key == "OPENCODE_PRIMARY_MODELS"


def _is_primary_excluded(
    lbl: str,
    profiles: Mapping[str, Mapping[str, Any]] | None,
    excluded_primaries: set[str],
) -> bool:
    if lbl in excluded_primaries:
        return True
    if isinstance(profiles, Mapping):
        prof = profiles.get(lbl)
        if isinstance(prof, Mapping) and prof.get("runtime_degraded"):
            return True
    return False


def filter_chain_go_models(
    items: Iterable[str],
    go_models: Mapping[str, Mapping[str, Any]] | None,
    *,
    key: str,
    retired: Iterable[str] | None = None,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    excluded_primaries: Iterable[str] | None = None,
) -> list[str]:
    retired_set = {str(x) for x in (retired or [])}
    excluded_set = {str(x) for x in (excluded_primaries or [])}
    live = live_go_labels(go_models) if catalog_is_trustworthy(go_models) else set()
    http_key = is_http_chain_key(key)
    primary = is_primary_key(key)
    kept: list[str] = []
    for lbl in items:
        if lbl in retired_set:
            continue
        if lbl.startswith("opencode-go/"):
            if live and lbl not in live:
                continue
            meta = (go_models or {}).get(go_mid(lbl)) if isinstance(go_models, Mapping) else None
            if http_key and isinstance(meta, Mapping) and not go_supports_http_chat(meta):
                continue
            if primary and isinstance(meta, Mapping) and not go_is_off_quota(meta):
                # Keep an already-present off-quota miss only when catalog is empty.
                # Metered Go never belongs in *_PRIMARY.
                if catalog_is_trustworthy(go_models):
                    continue
        kept.append(lbl)
    if primary and (excluded_set or profiles):
        healthy_kept = [
            lbl for lbl in kept
            if not (lbl.startswith("opencode-go/") and _is_primary_excluded(lbl, profiles, excluded_set))
        ]
        if healthy_kept:
            kept = healthy_kept
    meta = versions.metadata_from_go_catalog(go_models if isinstance(go_models, Mapping) else None)
    peers = list(live) if live else None
    return versions.drop_superseded_versions(
        kept,
        metadata=meta,
        peers=peers,
        profiles=profiles,
    )


def additions_for_key(
    key: str,
    current: Iterable[str],
    go_models: Mapping[str, Mapping[str, Any]] | None,
    *,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    excluded_primaries: Iterable[str] | None = None,
) -> list[str]:
    """Newly discovered eligible Go models to append for this env key."""
    if not catalog_is_trustworthy(go_models):
        return []
    present = set(current)
    excluded_set = {str(x) for x in (excluded_primaries or [])}
    http_key = is_http_chain_key(key)
    primary = is_primary_key(key)
    if primary:
        candidates = [
            lbl
            for lbl in eligible_live_go(
                go_models, http_only=http_key, off_quota_only=True, profiles=profiles
            )
            if not _is_primary_excluded(lbl, profiles, excluded_set)
        ]
    elif key in OPENCODE_CHAIN_KEYS or key == "OPENCODE_FALLBACK_MODELS":
        candidates = eligible_live_go(go_models, http_only=False, off_quota_only=False, profiles=profiles)
    elif http_key:
        candidates = eligible_live_go(go_models, http_only=True, off_quota_only=False, profiles=profiles)
    else:
        return []
    # PRIMARY: never insert metered Go; off_quota may append after existing free models.
    # MODELS/FALLBACK: add eligible Go (HTTP-filtered for DEEPSEEK_*).
    if key == "OPENCODE_MODEL":
        return []
    return [lbl for lbl in candidates if lbl not in present]


def is_zen_free_label(label: str) -> bool:
    low = (label or "").strip().lower()
    if not low.startswith("opencode/"):
        return False
    mid = low.split("/", 1)[1]
    return mid.endswith("-free") or mid == "big-pickle"


def prefer_go_head_when_go_active(
    key: str,
    items: list[str],
    *,
    go_active: bool,
) -> list[str]:
    """Keep Zen free models out of OpenCode primary slots while Go is active.

    Zen ``opencode/*-free`` and ``opencode/big-pickle`` ids may remain in
    ``OPENCODE_FALLBACK_MODELS`` as last-resort fallbacks, ordered behind
    healthy non-Zen / Go models so fallbacks do not hit ``provider.go-active``
    429s first. They are excluded from ``OPENCODE_PRIMARY_MODELS`` /
    ``OPENCODE_MODEL`` whenever at least one non-Zen model is available.
    """
    if not go_active:
        return list(items)
    cleaned = [lbl for lbl in items if lbl]
    if key == "OPENCODE_FALLBACK_MODELS":
        non_zen_fb: list[str] = []
        zen_fb: list[str] = []
        or_paid_fb: list[str] = []
        for lbl in cleaned:
            low = lbl.strip().lower()
            if "/" in low:
                prov, mid_inf = low.split("/", 1)
            else:
                prov, mid_inf = low, ""
            is_infron_paid = False
            if prov == "infron_paid":
                is_infron_paid = True
            elif prov in ("infron", "infron.ai") or prov.endswith(".infron.ai"):
                is_infron_paid = (
                    not mid_inf.endswith(":free")
                    or mid_inf in ("free", "infron/free", "infron.ai/free", ":free")
                    or mid_inf.startswith((":free", "~"))
                    or mid_inf.rsplit("/", 1)[-1] in ("free", ":free")
                )
            if is_infron_paid:
                continue
            if prov == "openrouter":
                mid_or = mid_inf
                if not (mid_or in ("free", "openrouter/free") or mid_or.endswith(":free")):
                    if lbl not in or_paid_fb:
                        or_paid_fb.append(lbl)
                    continue
            bucket = zen_fb if is_zen_free_label(lbl) else non_zen_fb
            if lbl not in bucket:
                bucket.append(lbl)
        return [*non_zen_fb, *zen_fb, *or_paid_fb]
    if key not in ("OPENCODE_MODEL", "OPENCODE_PRIMARY_MODELS"):
        return list(items)
    import quota as quota_tracker

    go_off = [lbl for lbl in cleaned if lbl.startswith("opencode-go/") and quota_tracker.is_opencode_go_off_quota(lbl)]
    zen = [lbl for lbl in cleaned if is_zen_free_label(lbl)]
    others = [lbl for lbl in cleaned if lbl not in go_off and lbl not in zen]
    if PREFERRED_GO_OPENCODE_HEAD not in go_off:
        go_off = [PREFERRED_GO_OPENCODE_HEAD, *go_off]
    non_zen: list[str] = []
    for lbl in [*go_off, *others]:
        if lbl not in non_zen:
            non_zen.append(lbl)
    if non_zen:
        ordered = non_zen
    else:
        ordered = []
        for lbl in zen:
            if lbl not in ordered:
                ordered.append(lbl)
    if key == "OPENCODE_MODEL":
        return ordered[:1] or [PREFERRED_GO_OPENCODE_HEAD]
    return ordered or [PREFERRED_GO_OPENCODE_HEAD]


def apply_go_chain_policy(
    key: str,
    items: list[str],
    go_models: Mapping[str, Mapping[str, Any]] | None,
    *,
    retired: Iterable[str] | None = None,
    add_missing: bool = True,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    excluded_primaries: Iterable[str] | None = None,
) -> list[str]:
    filtered = filter_chain_go_models(
        items,
        go_models,
        key=key,
        retired=retired,
        profiles=profiles,
        excluded_primaries=excluded_primaries,
    )
    if add_missing:
        additions = additions_for_key(
            key,
            filtered,
            go_models,
            profiles=profiles,
            excluded_primaries=excluded_primaries,
        )
        insert_idx = len(filtered)
        for i, existing in enumerate(filtered):
            low = existing.strip().lower()
            if low.startswith("openrouter/"):
                mid_or = low.split("/", 1)[1]
                if not (mid_or in ("free", "openrouter/free") or mid_or.endswith(":free")):
                    insert_idx = i
                    break
        for lbl in additions:
            if lbl not in filtered:
                filtered.insert(insert_idx, lbl)
                insert_idx += 1
        filtered = filter_chain_go_models(
            filtered,
            go_models,
            key=key,
            retired=retired,
            profiles=profiles,
            excluded_primaries=excluded_primaries,
        )
    return filtered


def prune_dynamic_routes_payload(
    payload: dict[str, Any],
    *,
    retired: Iterable[str],
    opencode_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    retired_set = {str(x) for x in retired if x}
    out = dict(payload)
    for key, value in list(out.items()):
        if isinstance(value, list):
            out[key] = [item for item in value if str(item) not in retired_set]
        elif isinstance(value, dict) and key == "suggestion_pools":
            pools = {}
            for role, rows in value.items():
                if isinstance(rows, list):
                    pools[role] = [item for item in rows if str(item) not in retired_set]
                else:
                    pools[role] = rows
            out[key] = pools
        elif isinstance(value, dict) and key == "builtin_agent_defaults":
            defaults = dict(value)
            data = opencode_data or {}
            if str(data.get("model") or ""):
                defaults["default"] = data.get("model")
            agents = data.get("agents") or {}
            if isinstance(agents, Mapping):
                for role, cfg in agents.items():
                    if isinstance(cfg, Mapping) and cfg.get("model"):
                        defaults[role] = cfg.get("model")
            for role, model in list(defaults.items()):
                if str(model) in retired_set:
                    defaults.pop(role, None)
            out[key] = defaults
    return out
