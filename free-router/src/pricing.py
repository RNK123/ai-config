"""Price & Discount Tracker and Quality-per-Dollar Value Selection Engine for free-router."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

import common

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
PRICE_HISTORY_PATH = STATE_DIR / "price-history.json"
PRICE_DROP_THRESHOLD = 0.20
PRICE_HIKE_THRESHOLD = 0.50
ACTIVE_DISCOUNT_WINDOW_S = 14 * 86400.0
EVENT_DEDUP_WINDOW_S = 86400.0
MAX_PRICE_EVENTS = 60
MAX_MODEL_STALE_S = 90 * 86400.0
DEFAULT_TURN_INPUT_TOKENS = 8000
DEFAULT_TURN_OUTPUT_TOKENS = 1500

_PRICING_CACHE: dict[str, tuple[int, int, dict[str, tuple[float, float]]]] = {}
_PRICING_CACHE_LOCK = threading.Lock()


def load_price_history(path: Path = PRICE_HISTORY_PATH) -> dict[str, Any]:
    """Load price history JSON or return empty structure on missing/corrupt."""
    default_state: dict[str, Any] = {
        "version": 1,
        "updated_at": 0.0,
        "models": {},
        "events": [],
    }
    if not path.is_file():
        return default_state
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("Root JSON is not an object")
        models = data.get("models") if isinstance(data.get("models"), dict) else {}
        events = data.get("events") if isinstance(data.get("events"), list) else []
        return {
            "version": int(data.get("version", 1)),
            "updated_at": float(data.get("updated_at", 0.0)),
            "models": {str(k): v for k, v in models.items() if isinstance(v, dict)},
            "events": [e for e in events if isinstance(e, dict)],
        }
    except Exception as exc:
        common.backup_corrupt_file(path, exc, label="price history")
        return default_state


def save_price_history(data: dict[str, Any], path: Path = PRICE_HISTORY_PATH) -> None:
    """Save price history atomically."""
    common.atomic_write_json(path, data, mode=0o600)


def extract_raw_pricing_per_mtok(raw: dict[str, Any] | None) -> tuple[float, float] | None:
    """Extract input and output prices per 1M tokens from raw catalog entry."""
    if hasattr(common, "extract_raw_pricing_per_mtok"):
        fn = getattr(common, "extract_raw_pricing_per_mtok")
        res = fn(raw)
        if res is not None:
            return res

    if not isinstance(raw, dict):
        return None

    pin_raw: Any = None
    pout_raw: Any = None

    if "input_price" in raw and "output_price" in raw:
        pin_raw, pout_raw = raw.get("input_price"), raw.get("output_price")
    elif isinstance(raw.get("pricing"), dict):
        pricing = raw["pricing"]
        if "prompt" in pricing or "completion" in pricing:
            pin_raw, pout_raw = pricing.get("prompt"), pricing.get("completion")
        elif "input" in pricing or "output" in pricing:
            pin_raw, pout_raw = pricing.get("input"), pricing.get("output")
    elif isinstance(raw.get("pricing"), list) and raw["pricing"]:
        first = raw["pricing"][0]
        if isinstance(first, dict):
            if "input_price" in first and "output_price" in first:
                pin_raw, pout_raw = first.get("input_price"), first.get("output_price")
            elif "prompt" in first or "completion" in first:
                pin_raw, pout_raw = first.get("prompt"), first.get("completion")

    if pin_raw is None or pout_raw is None:
        return None

    try:
        pin, pout = float(pin_raw), float(pout_raw)
    except (TypeError, ValueError):
        return None

    if pin < 0.0 or pout < 0.0:
        return None

    if 0.0 < pin < 0.005:
        pin *= 1e6
    if 0.0 < pout < 0.005:
        pout *= 1e6

    return (round(pin, 6), round(pout, 6))


def estimate_turn_cost_usd(
    pin_per_mtok: float,
    pout_per_mtok: float,
    *,
    input_tokens: int = DEFAULT_TURN_INPUT_TOKENS,
    output_tokens: int = DEFAULT_TURN_OUTPUT_TOKENS,
) -> float:
    """Estimate turn cost in USD for given token counts."""
    pin_cost = (input_tokens / 1_000_000.0) * max(0.0, float(pin_per_mtok))
    pout_cost = (output_tokens / 1_000_000.0) * max(0.0, float(pout_per_mtok))
    return round(pin_cost + pout_cost, 6)


def record_catalog_prices(
    live_catalogs: dict[str, dict[str, dict[str, Any]]],
    *,
    now: float | None = None,
    history_path: Path = PRICE_HISTORY_PATH,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Track live catalog pricing, detecting price drops, hikes, and zero promos."""
    ts = time.time() if now is None else float(now)
    history = load_price_history(history_path)
    models = history.get("models", {})
    events = history.get("events", [])

    new_drops: list[dict[str, Any]] = []
    new_hikes: list[dict[str, Any]] = []
    active_discounts: list[dict[str, Any]] = []
    invalidate_cache_labels: set[str] = set()
    demote_labels: set[str] = set()

    for prov, catalog in live_catalogs.items():
        if not isinstance(catalog, dict):
            continue
        provider = str(prov).strip().lower()
        for mid, raw in catalog.items():
            if not isinstance(raw, dict):
                continue
            if raw.get("deprecation") or raw.get("deprecated_at"):
                continue
            mtype = str(raw.get("type") or "").strip().lower()
            if mtype and mtype not in ("", "language", "chat", "text", "model"):
                continue

            prices = extract_raw_pricing_per_mtok(raw)
            if prices is None:
                continue

            pin, pout = prices
            model_id = common.normalize_catalog_model_id(provider, mid)
            lbl = f"{provider}/{model_id}"
            turn_cost = estimate_turn_cost_usd(pin, pout)

            record = models.get(lbl, {})
            prev_tc = float(record.get("turn_cost_usd", turn_cost))
            base_tc = float(record.get("baseline_turn_cost_usd", turn_cost or 0.001))
            disc_pct = float(record.get("discount_pct", 0.0))
            is_zero_promo = bool(record.get("is_zero_promo", False))
            last_change = float(record.get("last_change_at", ts))

            event_kind: str | None = None
            change_pct = 0.0

            if prev_tc > 0.0 and turn_cost == 0.0:
                change_pct = -100.0
                disc_pct = 100.0
                is_zero_promo = True
                event_kind = "zero_promo"
                last_change = ts
                invalidate_cache_labels.add(lbl)
            elif prev_tc > 0.0 and turn_cost > 0.0 and (turn_cost - prev_tc) / prev_tc <= -PRICE_DROP_THRESHOLD:
                change_pct = round(((turn_cost - prev_tc) / prev_tc) * 100.0, 1)
                disc_pct = round(max(0.0, (1.0 - turn_cost / max(base_tc, prev_tc)) * 100.0), 1)
                is_zero_promo = False
                event_kind = "price_drop"
                last_change = ts
                invalidate_cache_labels.add(lbl)
            elif (prev_tc > 0.0 and (turn_cost - prev_tc) / prev_tc >= PRICE_HIKE_THRESHOLD) or (
                prev_tc == 0.0 and turn_cost > 0.0
            ):
                change_pct = 100.0 if prev_tc == 0.0 else round(((turn_cost - prev_tc) / prev_tc) * 100.0, 1)
                disc_pct = 0.0
                is_zero_promo = False
                base_tc = turn_cost
                event_kind = "price_hike"
                last_change = ts
                demote_labels.add(lbl)
            else:
                if (ts - last_change) > ACTIVE_DISCOUNT_WINDOW_S:
                    disc_pct = 0.0
                    is_zero_promo = False
                    base_tc = round(0.85 * base_tc + 0.15 * turn_cost, 6)
                elif disc_pct > 0.0:
                    disc_pct = round(max(0.0, (1.0 - turn_cost / max(base_tc, 0.000001)) * 100.0), 1)

            models[lbl] = {
                "provider": provider,
                "model_id": model_id,
                "input_per_mtok": pin,
                "output_per_mtok": pout,
                "turn_cost_usd": turn_cost,
                "baseline_turn_cost_usd": base_tc,
                "discount_pct": disc_pct,
                "is_zero_promo": is_zero_promo,
                "last_change_at": last_change,
                "updated_at": ts,
            }

            if event_kind:
                evt = {
                    "timestamp": ts,
                    "label": lbl,
                    "provider": provider,
                    "model_id": model_id,
                    "kind": event_kind,
                    "old_turn_cost_usd": prev_tc,
                    "new_turn_cost_usd": turn_cost,
                    "change_pct": change_pct,
                    "discount_pct": disc_pct,
                }
                recent = False
                for existing in reversed(events):
                    if (ts - float(existing.get("timestamp", 0.0))) > EVENT_DEDUP_WINDOW_S:
                        continue
                    if (
                        existing.get("label") == lbl
                        and existing.get("kind") == event_kind
                        and float(existing.get("new_turn_cost_usd", -1)) == turn_cost
                    ):
                        recent = True
                        break
                if not recent:
                    events.append(evt)
                    if event_kind in ("price_drop", "zero_promo"):
                        new_drops.append(evt)
                    else:
                        new_hikes.append(evt)

            if disc_pct >= 20.0 or is_zero_promo:
                active_discounts.append(
                    {
                        "label": lbl,
                        "discount_pct": disc_pct,
                        "is_zero_promo": is_zero_promo,
                        "turn_cost_usd": turn_cost,
                    }
                )

    events.sort(key=lambda e: float(e.get("timestamp", 0.0)))
    events = events[-MAX_PRICE_EVENTS:]

    stale_cutoff = ts - MAX_MODEL_STALE_S
    for lbl in list(models.keys()):
        rec = models[lbl]
        raw_updated = rec.get("updated_at") if isinstance(rec, dict) else None
        try:
            updated_at = float(raw_updated) if raw_updated is not None else 0.0
        except (TypeError, ValueError):
            updated_at = 0.0
        if updated_at < stale_cutoff:
            models.pop(lbl, None)

    updated_history = {
        "version": 1,
        "updated_at": ts,
        "models": models,
        "events": events,
    }

    if not dry_run:
        save_price_history(updated_history, history_path)

    return {
        "drops": new_drops,
        "hikes": new_hikes,
        "active_discounts": active_discounts,
        "invalidate_cache_labels": sorted(invalidate_cache_labels),
        "demote_labels": sorted(demote_labels),
        "tracked_count": len(models),
    }


def get_recent_price_events(
    *,
    provider: str | None = None,
    max_age_s: float = ACTIVE_DISCOUNT_WINDOW_S,
    now: float | None = None,
    history_path: Path = PRICE_HISTORY_PATH,
) -> dict[str, list[dict[str, Any]]]:
    """Return recent price events grouped by drops and hikes."""
    ts = time.time() if now is None else float(now)
    history = load_price_history(history_path)
    prov_filter = provider.strip().lower() if provider else None

    drops: list[dict[str, Any]] = []
    hikes: list[dict[str, Any]] = []

    for evt in history.get("events", []):
        age = ts - float(evt.get("timestamp", 0.0))
        if age < 0.0 or age > max_age_s:
            continue
        if prov_filter and str(evt.get("provider", "")).lower() != prov_filter:
            continue

        kind = str(evt.get("kind", ""))
        if kind in ("price_drop", "zero_promo"):
            drops.append(evt)
        elif kind == "price_hike":
            hikes.append(evt)

    return {"drops": drops, "hikes": hikes}


def get_cached_model_pricing(
    provider: str,
    model_id: str,
    *,
    history_path: Path = PRICE_HISTORY_PATH,
) -> tuple[float, float] | None:
    """Lookup cached model input/output pricing per 1M tokens."""
    resolved_path = str(history_path.expanduser().resolve())
    try:
        st = os.stat(resolved_path)
        mtime, size = int(st.st_mtime_ns), st.st_size
    except OSError:
        return None

    with _PRICING_CACHE_LOCK:
        cached = _PRICING_CACHE.get(resolved_path)
        if cached is None or cached[0] != mtime or cached[1] != size:
            data = load_price_history(history_path)
            lookup: dict[str, tuple[float, float]] = {}
            for lbl, mrec in data.get("models", {}).items():
                if isinstance(mrec, dict) and "input_per_mtok" in mrec and "output_per_mtok" in mrec:
                    try:
                        lookup[str(lbl).strip().lower()] = (float(mrec["input_per_mtok"]), float(mrec["output_per_mtok"]))
                    except (TypeError, ValueError):
                        pass
                    # also store normalized label variants
            _PRICING_CACHE[resolved_path] = (mtime, size, lookup)
            cached = _PRICING_CACHE[resolved_path]

    prov = provider.strip().lower()
    mid = common.normalize_catalog_model_id(prov, model_id).lower()
    lookup_map = cached[2]
    for key in (f"{prov}/{mid}", f"{prov}/{model_id.strip().lower()}", f"{prov}/{mid}".lower()):
        if key in lookup_map:
            return lookup_map[key]
    # fallback: search by suffix
    suffix = f"/{mid}"
    for k, v in lookup_map.items():
        if k.endswith(suffix):
            return v
    return None


def compute_value_score(
    quality: float,
    turn_cost_usd: float,
    *,
    ctx: int = 0,
    discount_pct: float = 0.0,
    is_zero_promo: bool = False,
) -> float:
    """Compute quality-per-dollar value score for candidate selection."""
    if turn_cost_usd <= 0.0:
        base = quality + 18.0 + (4.0 if is_zero_promo else 0.0)
    else:
        cost_mills = turn_cost_usd * 1000.0
        base = quality / ((1.0 + cost_mills / 4.0) ** 0.30)

    ctx_bonus = 2.0 if ctx >= 500_000 else (1.0 if ctx >= 200_000 else 0.0)
    disc_bonus = min(8.0, max(0.0, discount_pct) * 0.12) if discount_pct >= 20.0 else 0.0

    return round(base + ctx_bonus + disc_bonus, 3)


def select_credit_pool_candidates(
    provider: str,
    raw_catalog: dict[str, dict[str, Any]],
    *,
    oc_provider: dict[str, Any] | None = None,
    rolling_profiles: dict[str, dict[str, Any]] | None = None,
    public_cache: dict[str, Any] | None = None,
    price_history: dict[str, Any] | None = None,
    max_candidates: int = 16,
    max_zero: int = 2,
    max_conserve: int = 2,
    max_normal: int = 10,
    max_burn: int = 2,
) -> list[dict[str, Any]]:
    """Select and balance candidates from provider raw catalog by tier and value score."""
    prov = provider.strip().lower()
    pol = common.get_provider_policy(prov, oc_provider)

    max_conserve_turn_usd = float(pol.get("max_conserve_turn_usd", 0.002))
    max_normal_turn_usd = float(pol.get("max_normal_turn_usd", 0.015))
    max_burn_turn_usd = float(pol.get("max_burn_turn_usd", 0.045))
    require_priced_catalog = bool(pol.get("require_priced_catalog", False))

    history_models = price_history.get("models", {}) if isinstance(price_history, dict) else {}

    benchmarks_module: Any = None
    try:
        import benchmarks

        benchmarks_module = benchmarks
    except Exception:
        pass

    # First pass: filter and collect basic candidate info
    filtered: list[dict[str, Any]] = []

    for mid, raw in raw_catalog.items():
        if not isinstance(raw, dict):
            continue
        tags = [str(t).lower() for t in raw.get("tags", [])] if isinstance(raw.get("tags"), list) else []
        supp_params = (
            [str(p).lower() for p in raw.get("supported_parameters", [])]
            if isinstance(raw.get("supported_parameters"), list)
            else []
        )

        # deprecation markers
        if raw.get("deprecated") is True:
            continue
        if "deprecated" in tags:
            continue
        if raw.get("deprecation") is not None:
            continue
        if raw.get("deprecated_at") is not None:
            continue
        # legacy
        if raw.get("deprecation") or raw.get("deprecated_at"):
            continue

        mtype = str(raw.get("type") or "").strip().lower()
        if mtype and mtype not in ("", "language", "chat", "text", "model"):
            continue

        if require_priced_catalog and (tags or supp_params):
            if not (("tool-use" in tags) or ("tools" in supp_params)):
                continue

        model_id = common.normalize_catalog_model_id(prov, mid)
        mid_lower = model_id.lower()
        if mid_lower.endswith("-batch") or "-batch-" in mid_lower or "batch" in tags:
            continue
        lbl = f"{prov}/{model_id}"

        prices = extract_raw_pricing_per_mtok(raw)

        if require_priced_catalog and prices is None:
            continue

        pin, pout = prices if prices is not None else (0.0, 0.0)
        turn_cost = estimate_turn_cost_usd(pin, pout) if prices is not None else 0.0

        if prices is not None and turn_cost > max_burn_turn_usd:
            continue

        history_rec = history_models.get(lbl, {})
        disc_pct = float(history_rec.get("discount_pct", 0.0))
        is_zero_promo = bool(history_rec.get("is_zero_promo", False))

        ctx = int(raw.get("context_length") or raw.get("context_window") or 0)
        reasoning = "reasoning" in tags or "thinking" in tags or "reasoning" in model_id.lower()

        # rolling profile hard_dead skip
        prof = None
        if isinstance(rolling_profiles, dict):
            prof = rolling_profiles.get(lbl)
        if isinstance(prof, dict) and str(prof.get("status")) == "hard_dead":
            continue

        filtered.append(
            {
                "mid": mid,
                "raw": raw,
                "tags": tags,
                "supp_params": supp_params,
                "model_id": model_id,
                "lbl": lbl,
                "prices": prices,
                "pin": pin,
                "pout": pout,
                "turn_cost": turn_cost,
                "disc_pct": disc_pct,
                "is_zero_promo": is_zero_promo,
                "ctx": ctx,
                "reasoning": reasoning,
                "prof": prof,
            }
        )

    # Batch public benchmark lookup (once)
    labels_for_pub = [f["lbl"] for f in filtered]
    public_scores_map: dict[str, Any] = {}
    if benchmarks_module is not None and labels_for_pub:
        try:
            if public_cache is not None:
                public_scores_map = benchmarks_module.lookup_public_scores(labels_for_pub, cache=public_cache)
            else:
                pc = benchmarks_module.refresh_public_benchmarks(force=False)
                public_scores_map = benchmarks_module.lookup_public_scores(labels_for_pub, cache=pc)
        except Exception:
            public_scores_map = {}
    if not isinstance(public_scores_map, dict):
        public_scores_map = {}

    candidates: list[dict[str, Any]] = []

    for f in filtered:
        lbl = f["lbl"]
        tags = f["tags"]
        ctx = f["ctx"]
        reasoning = f["reasoning"]
        prof = f["prof"]
        turn_cost = f["turn_cost"]
        prices = f["prices"]
        pin = f["pin"]
        pout = f["pout"]
        model_id = f["model_id"]
        raw = f["raw"]
        disc_pct = f["disc_pct"]
        is_zero_promo = f["is_zero_promo"]

        # Quality determination
        live_q: float | None = None
        if isinstance(prof, dict):
            status = prof.get("status")
            samples = prof.get("samples", 0)
            try:
                samples_i = int(samples)
            except (TypeError, ValueError):
                samples_i = 0
            overall = prof.get("overall")
            coding = prof.get("coding")
            try:
                o = float(overall) if overall is not None else None
            except (TypeError, ValueError):
                o = None
            try:
                c = float(coding) if coding is not None else None
            except (TypeError, ValueError):
                c = None
            if samples_i > 0 and status not in ("hard_dead", "unhealthy") and o is not None and c is not None:
                factor = 100.0 if max(o, c) <= 1.0 else 1.0
                live_q = (0.5 * o + 0.5 * c) * factor

        pub_q: float | None = None
        ps = public_scores_map.get(lbl)
        if isinstance(ps, dict) and ps.get("matched") is True:
            pub_q = (
                0.35 * float(ps.get("pub_general") or 0.0)
                + 0.35 * float(ps.get("pub_coding") or 0.0)
                + 0.30 * float(ps.get("pub_agent") or 0.0)
            ) * 100.0

        if live_q is not None and pub_q is not None:
            quality = 0.60 * live_q + 0.40 * pub_q
        elif live_q is not None:
            quality = live_q
        elif pub_q is not None:
            quality = pub_q
        else:
            quality = 48.0 + (2.0 if reasoning else 0.0) + (1.0 if ctx >= 200_000 else 0.0)

        has_tools = ("tool-use" in tags) or ("tools" in (f["supp_params"] or []))

        vscore = compute_value_score(
            quality,
            turn_cost,
            ctx=ctx,
            discount_pct=disc_pct,
            is_zero_promo=is_zero_promo,
        )

        if turn_cost <= 0.0:
            tier = "zero"
        elif turn_cost <= max_conserve_turn_usd:
            tier = "ultra_cheap"
        elif turn_cost <= max_normal_turn_usd:
            tier = "normal"
        else:
            tier = "burn"

        candidates.append(
            {
                "model_id": model_id,
                "label": lbl,
                "raw": raw,
                "pin": pin,
                "pout": pout,
                "turn_cost_usd": turn_cost,
                "quality": round(quality, 1),
                "value_score": vscore,
                "tier": tier,
                "discount_pct": disc_pct,
                "is_zero_promo": is_zero_promo,
                "ctx": ctx,
                "tools": has_tools,
                "reasoning": reasoning,
            }
        )

    # Bucket allocation
    zero_bucket = [c for c in candidates if c["tier"] == "zero"]
    conserve_bucket = [c for c in candidates if c["tier"] == "ultra_cheap"]
    normal_bucket = [c for c in candidates if c["tier"] in ("ultra_cheap", "normal")]
    burn_bucket = [c for c in candidates if c["tier"] == "burn"]

    zero_bucket.sort(key=lambda c: (c["value_score"], c["quality"]), reverse=True)
    conserve_bucket.sort(key=lambda c: (c["value_score"], c["quality"]), reverse=True)
    normal_bucket.sort(key=lambda c: (c["value_score"], c["quality"]), reverse=True)
    burn_bucket.sort(key=lambda c: (c["quality"], c["value_score"]), reverse=True)

    portfolio: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add_candidates(pool: list[dict[str, Any]], limit: int) -> None:
        count = 0
        for item in pool:
            if count >= limit:
                break
            if item["label"] not in seen:
                portfolio.append(item)
                seen.add(item["label"])
                count += 1

    _add_candidates(zero_bucket, max_zero)
    _add_candidates(conserve_bucket, max_conserve)
    reserved_burn = min(max_burn, len([b for b in burn_bucket if b["label"] not in seen]))
    remaining_normal = max(0, min(max_normal, max_candidates - len(portfolio) - reserved_burn))
    _add_candidates(normal_bucket, remaining_normal)
    _add_candidates(burn_bucket, reserved_burn)

    return portfolio[:max_candidates]
