"""Same-provider model-family version supersede helpers.

When two models on the same provider share an exact family and variant and
differ only by version, the older id is dropped if the newer one is healthy
and sits in an equal-or-better price/quota/tier bucket. Date-version suffixes
(`-1017` vs `-1214`, or `YYYYMMDD`) count as versions of the same family; an
undated rolling alias supersedes older dated snapshots. Sizes (`20b` vs
`120b`), role suffixes (`flash` vs `pro`), and named variants (`uncensored`,
`fast`, `tee`, ...) stay distinct. An unhealthy newer version never evicts
the older fallback.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from policy import provider_cost_bucket

_UNHEALTHY_STATUSES = frozenset(
    {"degraded", "degraded_temp", "unhealthy", "hard_dead", "failing", "dead", "rejected"}
)
_DURABLE_DOWN_STATUSES = frozenset({"hard_dead", "unhealthy", "failing", "dead", "rejected"})
_ROUTING_SUFFIXES = (":free", ":batch", ":tee", ":exacto", ":extended", ":thinking", ":nitro", ":floor")
_SIZE_RE = re.compile(r"^(?:\d+(?:\.\d+)?[bmk]|a\d+b)$", re.IGNORECASE)
_DATE_RE = re.compile(r"^(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$")
_YYYYMMDD_RE = re.compile(r"^20\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$")
_DOTTED_VER_RE = re.compile(r"^\d+(?:\.\d+)+$")
_V_VER_RE = re.compile(r"^v\d+(?:\.\d+)*$", re.IGNORECASE)
_ATTACHED_VER_RE = re.compile(r"^([a-z][a-z0-9]*?)(\d+(?:\.\d+)*)$", re.IGNORECASE)
_INT_RE = re.compile(r"^\d+$")
_SPLIT_RE = re.compile(r"[-_/:]+")
# Rolling undated aliases rank above any dated snapshot of the same family.
_UNDATED_SNAPSHOT = 10**9


@dataclass(frozen=True)
class ModelFamily:
    provider: str
    family_key: str
    version: tuple[int, ...] | None
    model_id: str
    snapshot: int | None = None


def split_label(label: str) -> tuple[str, str]:
    raw = (label or "").strip()
    provider, sep, model_id = raw.partition("/")
    if not sep:
        return "", raw
    return provider.strip().lower(), model_id.strip()


def _strip_routing_suffix(model_id: str) -> tuple[str, tuple[str, ...]]:
    mid = model_id
    tags: list[str] = []
    changed = True
    while changed:
        changed = False
        low = mid.lower()
        for suffix in _ROUTING_SUFFIXES:
            if low.endswith(suffix):
                tags.append(suffix[1:])
                mid = mid[: -len(suffix)]
                changed = True
                break
    return mid, tuple(tags)


def _parse_version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split(".") if part != "")


def parse_model_family(label: str) -> ModelFamily:
    """Parse a provider/model label into provider, family key, and version."""
    provider, model_id = split_label(label)
    core, routing_tags = _strip_routing_suffix(model_id)
    if core.lower().startswith("free/"):
        core = core[5:]
        routing_tags = ("free",) + routing_tags

    tokens = [tok for tok in _SPLIT_RE.split(core) if tok]
    family_parts: list[str] = []
    version_parts: list[int] = []
    pending_ints: list[int] = []
    snapshot: int | None = None

    def _flush_ints() -> None:
        nonlocal pending_ints
        if pending_ints:
            version_parts.extend(pending_ints)
            pending_ints = []

    for tok in tokens:
        low = tok.lower()
        if _SIZE_RE.match(low):
            _flush_ints()
            family_parts.append(low)
            continue
        if _YYYYMMDD_RE.match(low):
            _flush_ints()
            snapshot = int(low)
            continue
        if _DATE_RE.match(low):
            _flush_ints()
            snapshot = int(low)
            continue
        if _DOTTED_VER_RE.match(low):
            _flush_ints()
            version_parts.extend(_parse_version_tuple(low))
            continue
        if _V_VER_RE.match(low):
            _flush_ints()
            version_parts.extend(_parse_version_tuple(low[1:]))
            continue
        attached = _ATTACHED_VER_RE.match(low)
        if attached and not _SIZE_RE.match(low):
            _flush_ints()
            stem, ver = attached.group(1), attached.group(2)
            # Keep the alphabetic stem (`qwen`, `hy`, `minimax` is separate).
            # Single-letter stems such as `m3` / `k3` are version tokens only.
            if len(stem) > 1:
                family_parts.append(stem)
            version_parts.extend(_parse_version_tuple(ver))
            continue
        if _INT_RE.match(low):
            pending_ints.append(int(low))
            continue
        _flush_ints()
        family_parts.append(low)

    _flush_ints()
    family_parts.extend(routing_tags)
    family_key = "-".join(family_parts) if family_parts else core.lower()
    version = tuple(version_parts) if version_parts else None
    return ModelFamily(
        provider=provider,
        family_key=family_key,
        version=version,
        model_id=model_id,
        snapshot=snapshot,
    )


def version_greater(left: tuple[int, ...], right: tuple[int, ...]) -> bool:
    width = max(len(left), len(right))
    lp = left + (0,) * (width - len(left))
    rp = right + (0,) * (width - len(right))
    return lp > rp


def _normalize_version_tuple(version: tuple[int, ...] | None) -> tuple[int, ...]:
    if not version:
        return ()
    end = len(version)
    while end > 0 and version[end - 1] == 0:
        end -= 1
    return version[:end]


def family_rank(info: ModelFamily) -> tuple[tuple[int, ...], int]:
    """Sort key: model version first (trailing-zero normalized), then snapshot (undated rolling alias wins)."""
    version = _normalize_version_tuple(info.version)
    snapshot = _UNDATED_SNAPSHOT if info.snapshot is None else int(info.snapshot)
    return (version, snapshot)


def family_newer(left: ModelFamily, right: ModelFamily) -> bool:
    """True when left is a newer same-family version or dated snapshot than right."""
    left_ver = left.version or ()
    right_ver = right.version or ()
    if version_greater(left_ver, right_ver):
        return True
    if version_greater(right_ver, left_ver):
        return False
    left_snap = _UNDATED_SNAPSHOT if left.snapshot is None else int(left.snapshot)
    right_snap = _UNDATED_SNAPSHOT if right.snapshot is None else int(right.snapshot)
    return left_snap > right_snap


def is_model_healthy(
    label: str,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    health: Mapping[str, bool] | None = None,
) -> bool:
    """Unknown / unbenchmarked models count as healthy; degraded or failing do not."""
    if health is not None and label in health:
        return bool(health[label])
    if not profiles:
        return True
    prof = profiles.get(label)
    if not prof:
        return True
    if prof.get("runtime_degraded"):
        return False
    status = str(prof.get("status") or "").strip().lower()
    if status in _UNHEALTHY_STATUSES:
        return False
    if int(prof.get("consecutive_failures") or 0) >= 2:
        return False
    if prof.get("latest_ok") is False and status not in ("", "ok", "healthy"):
        return False
    return True


def is_durably_down(
    label: str,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    health: Mapping[str, bool] | None = None,
) -> bool:
    """True only for hard_dead / unhealthy across 2+ consecutive failures.

    Transient ``degraded_temp`` (a single blip) is not durable downtime, so it
    must not re-open qualification or primary promotion of an older sibling.
    """
    del health  # boolean health maps cannot distinguish transient vs durable
    if not profiles:
        return False
    prof = profiles.get(label)
    if not isinstance(prof, Mapping):
        return False
    status = str(prof.get("status") or "").strip().lower()
    consec = int(prof.get("consecutive_failures") or 0)
    hard = int(prof.get("consecutive_hard_dead") or 0)
    if status == "hard_dead" or hard >= 2:
        return True
    if consec >= 2 and (status in _DURABLE_DOWN_STATUSES or status in ("", "unhealthy")):
        return True
    return False


def _meta_for(label: str, metadata: Mapping[str, Mapping[str, Any]] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    if label in metadata:
        return dict(metadata[label] or {})
    provider, model_id = split_label(label)
    if model_id in metadata:
        return dict(metadata[model_id] or {})
    bare = model_id.split("/")[-1]
    if bare in metadata:
        return dict(metadata[bare] or {})
    lowered = {str(k).lower(): v for k, v in metadata.items()}
    for key in (label.lower(), model_id.lower(), bare.lower(), f"{provider}/{model_id}".lower()):
        if key in lowered:
            return dict(lowered[key] or {})
    return {}


def _cost_bucket(label: str, meta: Mapping[str, Any]) -> int:
    if meta.get("cost_bucket") is not None:
        return int(meta["cost_bucket"])
    go_tier = meta.get("tier")
    return provider_cost_bucket(label, go_tier=str(go_tier) if go_tier else None)


def _numeric_cost(meta: Mapping[str, Any]) -> float | None:
    for key in ("cost", "price"):
        if meta.get(key) is not None:
            try:
                return float(meta[key])
            except (TypeError, ValueError):
                continue
    token_bits = []
    for key in ("cost_in", "cost_out", "cost_cache_read"):
        if meta.get(key) is not None:
            try:
                token_bits.append(float(meta[key]))
            except (TypeError, ValueError):
                continue
    if token_bits:
        return sum(token_bits)
    return None


_QUOTA_KEYS = ("quota", "turns_5h", "allowance", "monthly_go_usd")


def _numeric_quota_by_unit(meta: Mapping[str, Any]) -> dict[str, float]:
    """Extract numeric quota metrics keyed by unit so disparate units are never compared."""
    out: dict[str, float] = {}
    for key in _QUOTA_KEYS:
        if meta.get(key) is not None:
            try:
                out[key] = float(meta[key])
            except (TypeError, ValueError):
                continue
    return out


def _numeric_quota(meta: Mapping[str, Any]) -> float | None:
    """Higher values mean a looser quota / larger allowance."""
    by_unit = _numeric_quota_by_unit(meta)
    for key in _QUOTA_KEYS:
        if key in by_unit:
            return by_unit[key]
    return None


def _has_explicit_tier(meta: Mapping[str, Any]) -> bool:
    return meta.get("cost_bucket") is not None or bool(str(meta.get("tier") or "").strip())


def newer_equal_or_better(
    newer_label: str,
    older_label: str,
    metadata: Mapping[str, Mapping[str, Any]] | None = None,
) -> bool:
    """True when the newer model is in the same or cheaper bucket and not costlier or tighter-quota."""
    newer_meta = _meta_for(newer_label, metadata)
    older_meta = _meta_for(older_label, metadata)
    newer_prov, _ = split_label(newer_label)
    older_prov, _ = split_label(older_label)
    # Go eco vs pro cannot be inferred from the label alone; require catalog tiers.
    if newer_prov == "opencode-go" or older_prov == "opencode-go":
        if not (_has_explicit_tier(newer_meta) and _has_explicit_tier(older_meta)):
            return False
    if _cost_bucket(newer_label, newer_meta) > _cost_bucket(older_label, older_meta):
        return False
    newer_cost = _numeric_cost(newer_meta)
    older_cost = _numeric_cost(older_meta)
    if newer_cost is not None and older_cost is not None and newer_cost > older_cost + 1e-9:
        return False
    newer_quotas = _numeric_quota_by_unit(newer_meta)
    older_quotas = _numeric_quota_by_unit(older_meta)
    for qkey in _QUOTA_KEYS:
        if qkey in newer_quotas and qkey in older_quotas and newer_quotas[qkey] + 1e-9 < older_quotas[qkey]:
            return False
    newer_tier = str(newer_meta.get("tier") or "").strip().lower()
    older_tier = str(older_meta.get("tier") or "").strip().lower()
    if newer_tier and older_tier and newer_tier != older_tier:
        # Same numeric bucket can still hide a stricter named tier.
        rank = {"off_quota": 0, "eco": 1, "pro": 2, "reviewer": 3, "heavy": 4, "paid": 5}
        if rank.get(newer_tier, 9) > rank.get(older_tier, 9):
            return False
    return True


def drop_superseded_versions(
    labels: Iterable[str],
    *,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    metadata: Mapping[str, Mapping[str, Any]] | None = None,
    health: Mapping[str, bool] | None = None,
    peers: Iterable[str] | None = None,
) -> list[str]:
    """Drop older same-provider family versions superseded by a healthy newer peer."""
    items = [lbl for lbl in labels if lbl]
    universe = list(dict.fromkeys([*(peers or []), *items]))
    parsed = {lbl: parse_model_family(lbl) for lbl in universe}

    groups: dict[tuple[str, str], list[str]] = {}
    for lbl, info in parsed.items():
        if (info.version is None and info.snapshot is None) or not info.provider or not info.family_key:
            continue
        groups.setdefault((info.provider, info.family_key), []).append(lbl)

    drop: set[str] = set()
    item_set = set(items)
    for members in groups.values():
        ranked = sorted(
            members,
            key=lambda lbl: family_rank(parsed[lbl]),
            reverse=True,
        )
        for idx, older in enumerate(ranked):
            if older not in item_set:
                continue
            for newer in ranked[:idx]:
                if not family_newer(parsed[newer], parsed[older]):
                    continue
                if not is_model_healthy(newer, profiles, health):
                    continue
                if not newer_equal_or_better(newer, older, metadata):
                    continue
                drop.add(older)
                break
    return [lbl for lbl in items if lbl not in drop]


def is_superseded_version(
    label: str,
    peers: Iterable[str],
    *,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    metadata: Mapping[str, Mapping[str, Any]] | None = None,
    health: Mapping[str, bool] | None = None,
) -> bool:
    kept = drop_superseded_versions(
        [label],
        profiles=profiles,
        metadata=metadata,
        health=health,
        peers=peers,
    )
    return label not in kept


def drop_superseded_for_add(
    labels: Iterable[str],
    *,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    metadata: Mapping[str, Mapping[str, Any]] | None = None,
    health: Mapping[str, bool] | None = None,
    peers: Iterable[str] | None = None,
) -> list[str]:
    """Drop older versions unless the newer peer is missing or durably down.

    Unlike ``drop_superseded_versions`` (used for already-configured fallback
    chains), a transient ``degraded_temp`` newer sibling still blocks adding,
    re-qualifying, or promoting the older version.
    """
    items = [lbl for lbl in labels if lbl]
    universe = list(dict.fromkeys([*(peers or []), *items]))
    parsed = {lbl: parse_model_family(lbl) for lbl in universe}

    groups: dict[tuple[str, str], list[str]] = {}
    for lbl, info in parsed.items():
        if (info.version is None and info.snapshot is None) or not info.provider or not info.family_key:
            continue
        groups.setdefault((info.provider, info.family_key), []).append(lbl)

    drop: set[str] = set()
    item_set = set(items)
    peer_set = set(universe)
    for members in groups.values():
        ranked = sorted(
            members,
            key=lambda lbl: family_rank(parsed[lbl]),
            reverse=True,
        )
        for idx, older in enumerate(ranked):
            if older not in item_set:
                continue
            for newer in ranked[:idx]:
                if newer not in peer_set:
                    continue
                if not family_newer(parsed[newer], parsed[older]):
                    continue
                if is_durably_down(newer, profiles, health):
                    continue
                if not newer_equal_or_better(newer, older, metadata):
                    continue
                drop.add(older)
                break
    return [lbl for lbl in items if lbl not in drop]


def is_superseded_for_add(
    label: str,
    peers: Iterable[str],
    *,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
    metadata: Mapping[str, Mapping[str, Any]] | None = None,
    health: Mapping[str, bool] | None = None,
) -> bool:
    kept = drop_superseded_for_add(
        [label],
        profiles=profiles,
        metadata=metadata,
        health=health,
        peers=peers,
    )
    return label not in kept


def load_go_supersede_metadata(
    go_models: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build Go cost/tier metadata from an explicit catalog map or the live cache."""
    if go_models is None:
        try:
            import opencode_catalog as _oc_cat

            go_models = _oc_cat.get_go_models()
        except Exception:
            go_models = {}
    return metadata_from_go_catalog(go_models)


def labels_from_opencode_data(opencode_data: Mapping[str, Any] | None) -> list[str]:
    """Collect provider/model labels from an opencode.json payload."""
    out: list[str] = []
    if not isinstance(opencode_data, Mapping):
        return out
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        if not isinstance(pdata, Mapping):
            continue
        for mid, mdata in (pdata.get("models") or {}).items():
            if isinstance(mdata, Mapping) and mdata.get("status") == "deprecated":
                continue
            mid_s = str(mid or "").strip()
            if mid_s:
                out.append(f"{pname}/{mid_s}")
    return out


def metadata_from_opencode_providers(
    opencode_data: Mapping[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    """Minimal cost-bucket metadata for configured opencode.json provider models."""
    out: dict[str, dict[str, Any]] = {}
    for lbl in labels_from_opencode_data(opencode_data):
        out[lbl] = {"cost_bucket": provider_cost_bucket(lbl)}
    return out


def collect_supersede_peers(
    *,
    opencode_data: Mapping[str, Any] | None = None,
    go_models: Mapping[str, Mapping[str, Any]] | None = None,
    extra: Iterable[str] | None = None,
) -> list[str]:
    """Union of catalog/provider labels used as supersede comparison peers (not rewritten)."""
    peers: list[str] = []
    peers.extend(labels_from_opencode_data(opencode_data))
    if isinstance(go_models, Mapping):
        for mid in go_models:
            mid_s = str(mid or "").strip()
            if mid_s:
                peers.append(f"opencode-go/{mid_s}")
    for lbl in extra or []:
        raw = str(lbl or "").strip()
        if raw:
            peers.append(raw)
    return list(dict.fromkeys(peers))


def build_supersede_bundle(
    *,
    opencode_data: Mapping[str, Any] | None = None,
    go_models: Mapping[str, Mapping[str, Any]] | None = None,
    candidates: Iterable[Any] | None = None,
    extra_labels: Iterable[str] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Merged supersede metadata plus peer universe for drop_superseded_versions."""
    metadata: dict[str, dict[str, Any]] = {}
    metadata.update(metadata_from_go_catalog(go_models if isinstance(go_models, Mapping) else None))
    metadata.update(metadata_from_opencode_providers(opencode_data))
    if candidates is not None:
        metadata.update(metadata_from_candidates(candidates))
    peers = collect_supersede_peers(
        opencode_data=opencode_data,
        go_models=go_models if isinstance(go_models, Mapping) else None,
        extra=extra_labels,
    )
    for key in metadata:
        if key not in peers:
            peers.append(key)
    return metadata, list(dict.fromkeys(peers))


def metadata_from_go_catalog(go_models: Mapping[str, Mapping[str, Any]] | None) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(go_models, Mapping):
        return out
    for mid, raw in go_models.items():
        if not isinstance(raw, Mapping):
            continue
        lbl = f"opencode-go/{mid}"
        monthly = raw.get("monthly_go_usd")
        cost = monthly
        if cost is None:
            try:
                cost = float(raw.get("cost_in") or 0.0) + float(raw.get("cost_out") or 0.0)
            except (TypeError, ValueError):
                cost = None
        out[lbl] = {
            "tier": raw.get("tier"),
            "cost": cost,
            "quota": raw.get("turns_5h") if raw.get("turns_5h") is not None else monthly,
            "monthly_go_usd": monthly,
            "turns_5h": raw.get("turns_5h"),
            "cost_in": raw.get("cost_in"),
            "cost_out": raw.get("cost_out"),
            "cost_bucket": provider_cost_bucket(lbl, go_tier=str(raw.get("tier") or "") or None),
        }
    return out


def metadata_from_candidates(candidates: Iterable[Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for cand in candidates:
        label = getattr(cand, "label", None) or ""
        if not label:
            continue
        cost_tier = getattr(cand, "cost_tier", None)
        paid = bool(getattr(cand, "paid", False))
        out[label] = {
            "cost_bucket": provider_cost_bucket(label),
            "cost": float(cost_tier) if cost_tier is not None else (5.0 if paid else 0.0),
            "tier": str(cost_tier) if cost_tier is not None else None,
        }
    return out
