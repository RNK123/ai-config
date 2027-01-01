"""Live provider catalog checker & safe :free rotation synchronizer for free-router.

Queries /models across all configured HTTP providers ($0 metadata GET) + `opencode models`
(OpenCode Zen $0 pool) to detect:
- Retired / removed models across ALL 8 free pools in opencode.json, cordis.patch.yml, free-router.env
- Permanently dead models (HTTP 402/404 across consecutive benchmark runs)
- New free models across all 8 pools (Infron, OpenRouter :free, Routeway :free, APInex free/,
  TokenLab, Groq, CheapLLM, OpenCode Zen *-free)
- Fresh high-value paid OpenRouter models for manual review

With --sync-free (and optional --qualify-new), safely removes retired/dead free models,
live-qualifies newly discovered candidates via unit-tested coding/tool checks (>= 75% bar)
with a persistent TTL cache, adds qualified winners across all configs with full parity and
0600 permissions, and auto-heals any broken default/agent model — never touching paid/budget guardrails.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import autoconfig
import common
import go_sync
import routes_sync
import versions
try:
    import pricing as ds_pricing
except Exception:  # pragma: no cover
    ds_pricing = None

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

OPENCODE_JSON = Path.home() / ".config" / "opencode" / "opencode.json"
CORDIS_YML = Path.home() / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
ENV_FILE = Path.home() / ".gemini" / "config" / "free-router.env"
ROUTES_TS = Path.home() / ".config" / "opencode" / "plugins" / "subagent-model-guard" / "routes.ts"
DYNAMIC_ROUTES_JSON = Path.home() / ".gemini" / "config" / "free-router" / "dynamic-routes.json"


def _load_go_models_for_sync() -> dict[str, dict[str, Any]]:
    """Load live Go catalog metadata. Tests patch this to avoid host state."""
    return go_sync.load_go_models(refresh=False)

FREE_TAG_PROVIDERS = common.FREE_TAG_PROVIDERS
ALL_FREE_PROVIDERS = common.ALL_FREE_PROVIDERS
FREE_ALLOWLIST_PROVIDERS = common.FREE_ALLOWLIST_PROVIDERS
# Paid multimodal escalation intentionally present only in opencode.json (never auto chains)
INTENTIONAL_OC_ONLY = {("openrouter", "meta/muse-glimmer-1.5")}

ENV_MODEL_KEYS = (
    "DEEPSEEK_ASK_PRIMARY",
    "DEEPSEEK_ASK_MODELS",
    "DEEPSEEK_DRAFT_PRIMARY",
    "DEEPSEEK_DRAFT_MODELS",
    "DEEPSEEK_ANALYZE_PRIMARY",
    "DEEPSEEK_ANALYZE_MODELS",
    "DEEPSEEK_ANALYZE_MEGA_PRIMARY",
    "DEEPSEEK_ANALYZE_MEGA_MODELS",
    "DEEPSEEK_FALLBACKS",
    "OPENCODE_MODEL",
    "OPENCODE_PRIMARY_MODELS",
    "OPENCODE_FALLBACK_MODELS",
)
ENV_HTTP_ADD_KEYS = (
    "DEEPSEEK_ASK_MODELS",
    "DEEPSEEK_DRAFT_MODELS",
    "DEEPSEEK_ANALYZE_MODELS",
    "DEEPSEEK_FALLBACKS",
)
NOISE_SUBSTRINGS = (
    "whisper",
    "guard",
    "tts",
    "audio-transcri",
    "embed",
    "moderation",
    "safeguard",
    "orpheus",
    "playai",
    "prompt-guard",
)
PAID_SKIP_SUFFIXES = (":free", ":batch", ":tee", ":exacto", ":extended", ":thinking", ":nitro", ":floor")
USER_AGENT = "free-router-check/2.0"


def _http_get_json(
    url: str,
    api_key: str = "",
    timeout: float = 10.0,
    *,
    anthropic_auth: bool = False,
) -> Any:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key and not autoconfig.is_placeholder_key(api_key):
        if anthropic_auth:
            headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def fetch_provider_models(
    provider_name: str,
    base_url: str,
    api_key: str,
    timeout: float = 10.0,
    *,
    protocol: str = "openai",
) -> tuple[dict[str, dict[str, Any]], str | None]:
    if not base_url:
        return {}, "missing baseURL"
    url = base_url.rstrip("/") + "/models"
    anthropic_auth = (
        protocol == "anthropic"
        or provider_name.lower() == "anthropic"
        or "api.anthropic.com" in base_url.lower()
    )
    try:
        payload = _http_get_json(url, api_key=api_key, timeout=timeout, anthropic_auth=anthropic_auth)
    except urllib.error.HTTPError as exc:
        try:
            import quota as quota_tracker
            quota_tracker.record_response_headers(provider_name, exc.headers, status_code=exc.code)
        except Exception:
            pass
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = str(exc)
        return {}, f"http_{exc.code}: {body[:120]}"
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {str(exc)[:100]}"
    items = (
        payload.get("data", payload.get("models", payload))
        if isinstance(payload, dict)
        else payload
    )
    if not isinstance(items, list):
        return {}, f"unexpected /models response type: {type(items).__name__}"
    by_id: dict[str, dict[str, Any]] = {}
    for item in items:
        if isinstance(item, dict) and item.get("id"):
            raw_id = str(item["id"])
            norm_id = common.normalize_catalog_model_id(provider_name, raw_id)
            try:
                item["id"] = norm_id
            except Exception:
                pass
            by_id[norm_id] = item
    # Mistral: deduplicate alias duplicates from /v1/models.
    if provider_name.lower() == "mistral":
        ids = list(by_id)
        parent = {i: i for i in ids}

        def _find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def _union(a: str, b: str) -> None:
            ra, rb = _find(a), _find(b)
            if ra != rb:
                parent[ra] = rb

        for mid in ids:
            raw = by_id.get(mid) or {}
            for alias in (raw.get("aliases") or []):
                alias_norm = common.normalize_catalog_model_id(provider_name, str(alias))
                if alias_norm in by_id:
                    _union(mid, alias_norm)
        for a in ids:
            if a.endswith("-latest"):
                base = a[: -len("-latest")]
                for b in ids:
                    if b == a:
                        continue
                    if b.startswith(base + "-"):
                        suffix = b[len(base) + 1:]
                        if suffix.isdigit() and len(suffix) == 4:
                            _union(a, b)
        groups: dict[str, list[str]] = {}
        for mid in ids:
            groups.setdefault(_find(mid), []).append(mid)
        new_by_id: dict[str, dict[str, Any]] = {}
        for group in groups.values():
            non_latest = [m for m in group if not m.endswith("-latest")]
            if non_latest:
                canonical = max(
                    non_latest,
                    key=lambda m: (
                        int(m.rsplit("-", 1)[-1]) if (m.rsplit("-", 1)[-1].isdigit() and len(m.rsplit("-", 1)[-1]) == 4) else -1,
                        m,
                    ),
                )
            else:
                canonical = max(group)
            new_by_id[canonical] = by_id[canonical]
        by_id = new_by_id
    return by_id, None


def fetch_openrouter_key_info(api_key: str, timeout: float = 8.0) -> dict[str, Any] | None:
    if not api_key:
        return None
    try:
        payload = _http_get_json("https://openrouter.ai/api/v1/key", api_key=api_key, timeout=timeout)
        if isinstance(payload, dict):
            return payload.get("data") if isinstance(payload.get("data"), dict) else payload
    except Exception:
        return None
    return None


def fetch_all_catalogs(
    opencode_data: dict[str, Any],
    timeout: float = 10.0,
) -> tuple[dict[str, dict[str, dict[str, Any]]], dict[str, str], dict[str, Any] | None]:
    providers = opencode_data.get("provider") or {}
    catalogs: dict[str, dict[str, dict[str, Any]]] = {}
    errors: dict[str, str] = {}
    or_key_info: dict[str, Any] | None = None

    with ThreadPoolExecutor(max_workers=9) as pool:
        futs = {}
        for pname, pdata in providers.items():
            if not isinstance(pdata, dict):
                continue
            opts = pdata.get("options") or {}
            base_url = str(opts.get("baseURL") or opts.get("baseUrl") or "")
            api_key = str(opts.get("apiKey") or "")
            is_local = autoconfig._is_local_url(base_url)
            explicit_placeholder = bool(api_key.strip()) and autoconfig.is_placeholder_key(api_key)
            if not base_url or explicit_placeholder or (not is_local and autoconfig.is_placeholder_key(api_key)):
                continue
            npm = str(pdata.get("npm") or "")
            protocol = (
                "anthropic"
                if (
                    "anthropic" in npm.lower()
                    or pname.lower() == "anthropic"
                    or "api.anthropic.com" in base_url.lower()
                )
                else "openai"
            )
            futs[
                pool.submit(
                    fetch_provider_models,
                    pname,
                    base_url,
                    api_key,
                    timeout,
                    protocol=protocol,
                )
            ] = ("prov", pname)
            if pname == "openrouter" and not autoconfig.is_placeholder_key(api_key):
                futs[pool.submit(fetch_openrouter_key_info, api_key, 8.0)] = ("or_key", pname)

        for fut in as_completed(futs):
            kind, pname = futs[fut]
            if kind == "or_key":
                or_key_info = fut.result()
            else:
                by_id, err = fut.result()
                if err:
                    errors[pname] = err
                else:
                    catalogs[pname] = by_id
    return catalogs, errors, or_key_info


def _extract_model_meta(raw: dict[str, Any], provider: str) -> dict[str, Any]:
    mid = str(raw.get("id") or "")
    raw_limit = raw.get("limit") if isinstance(raw.get("limit"), dict) else {}
    raw_ctx = (
        raw.get("context_length")
        or raw.get("context_window")
        or raw.get("max_context_length")
        or raw_limit.get("context")
        or raw_limit.get("context_length")
    )

    ctx_explicit = False
    ctx = 0
    if raw_ctx is not None:
        try:
            parsed_ctx = int(raw_ctx)
            if parsed_ctx > 0:
                ctx = parsed_ctx
                ctx_explicit = True
        except (TypeError, ValueError):
            pass
    if not ctx_explicit:
        ctx = 62000 if provider == "routeway" else 262144 if provider == "apinex" else 131072
    tp = raw.get("top_provider") or {}
    max_out_raw = tp.get("max_completion_tokens") or raw.get("max_output_tokens") or (32768 if provider == "apinex" else 65536)
    try:
        max_out = min(65536, max(4096, int(max_out_raw)))
    except Exception:
        max_out = 32768 if provider == "apinex" else 65536

    sp = raw.get("supported_parameters")
    tools = True if sp is None else ("tools" in sp)
    reasoning = False if sp is None else ("reasoning" in sp or "include_reasoning" in sp)

    arch = raw.get("architecture") or {}
    in_mods = [str(x).lower() for x in (arch.get("input_modalities") or [])]
    vision = "image" in in_mods or any(tok in mid.lower() for tok in ("-vl", "vision", "omni"))

    pricing = raw.get("pricing") or {}
    ip_raw = None
    op_raw = None
    if isinstance(raw, dict):
        if "input_price" in raw:
            ip_raw = raw.get("input_price")
        if "output_price" in raw:
            op_raw = raw.get("output_price")
    if isinstance(pricing, list) and pricing:
        p0 = pricing[0] if isinstance(pricing[0], dict) else {}
        if ip_raw is None:
            ip_raw = p0.get("input_price", p0.get("prompt", p0.get("input")))
        if op_raw is None:
            op_raw = p0.get("output_price", p0.get("completion", p0.get("output")))
    if isinstance(pricing, dict):
        if ip_raw is None and "prompt" in pricing:
            ip_raw = pricing.get("prompt")
        if op_raw is None and "completion" in pricing:
            op_raw = pricing.get("completion")
        if ip_raw is None and "input" in pricing:
            ip_raw = pricing.get("input")
        if op_raw is None and "output" in pricing:
            op_raw = pricing.get("output")
    try:
        pin = float(ip_raw if ip_raw is not None else 0) * 1e6
        pout = float(op_raw if op_raw is not None else 0) * 1e6
    except Exception:
        pin, pout = 0.0, 0.0

    try:
        created = int(raw.get("created") or 0)
    except Exception:
        created = 0

    pretty = str(raw.get("name") or "").strip()
    if not pretty:
        base = mid.split("/")[-1].removesuffix(":free")
        pretty = base.replace("-", " ").title()
    if (mid.endswith(":free") or mid.startswith("free/")) and "free" not in pretty.lower():
        vis_tag = " Vision" if vision else ""
        if ctx_explicit:
            ctx_label = f"{ctx // 1000000}M" if ctx >= 1_000_000 else f"{ctx // 1000}K"
            pretty = f"{pretty} (Free {ctx_label}{vis_tag})"
        else:
            pretty = f"{pretty} (Free{vis_tag})"

    return {
        "id": mid,
        "provider": provider,
        "name": pretty,
        "ctx": ctx,
        "ctx_explicit": ctx_explicit,
        "max_out": max_out,
        "tools": tools,
        "vision": vision,
        "reasoning": reasoning,
        "pin": pin,
        "pout": pout,
        "created": created,
    }


def _parse_env_models(env_path: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if not env_path.exists():
        return out
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k in ENV_MODEL_KEYS:
            items = [x.strip() for x in v.strip().split(",") if x.strip()]
            out[k] = items
    return out


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600, backup: bool = True) -> None:
    common.atomic_write_text(path, text, mode=mode, backup=backup)


def _load_cordis_with_header(path: Path) -> tuple[str, list[dict[str, Any]]]:
    raw_text = path.read_text(encoding="utf-8")
    header_lines: list[str] = []
    for line in raw_text.splitlines(keepends=True):
        if line.startswith("#") or not line.strip():
            header_lines.append(line)
        else:
            break
    if yaml is None:
        raise RuntimeError("PyYAML is required to inspect/sync cordis.patch.yml")
    try:
        docs = yaml.safe_load(raw_text) or []
    except Exception as exc:
        common.backup_corrupt_file(path, exc, label="cordis.patch.yml")
        return "".join(header_lines), []
    if not isinstance(docs, list):
        common.backup_corrupt_file(path, "top-level YAML is not a list", label="cordis.patch.yml")
        return "".join(header_lines), []
    return "".join(header_lines), docs


def _cordis_sections(docs: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    providers_cfg: dict[str, Any] = {}
    default_entry: dict[str, Any] | None = None
    subagent_entry: dict[str, Any] | None = None
    for entry in docs:
        if not isinstance(entry, dict):
            continue
        eid = entry.get("id")
        if eid == "llm-pi-ai":
            providers_cfg = (entry.get("config") or {}).get("providers") or {}
        elif eid == "agent-default-model":
            default_entry = entry
        elif eid == "subagent-model-selection-settings":
            subagent_entry = entry
    return providers_cfg, default_entry, subagent_entry


def _pick_replacement_default(infron_live_free: list[str], zen_live: list[str] | None = None) -> tuple[str, str]:
    clean = [
        mid for mid in infron_live_free
        if not any(tok in mid.lower() for tok in ("uncensored", "abliterated", "darksoul", "chimerax"))
    ]
    for pref in ("deepseek", "qwen", "glm", "nemotron"):
        for mid in clean:
            if pref in mid.lower():
                return "infron", mid
    if clean:
        return "infron", clean[0]
    if zen_live:
        for pref in ("muse-ember", "deepseek", "hy4"):
            for lbl in zen_live:
                if pref in lbl.lower():
                    p, m = lbl.split("/", 1)
                    return p, m
    return "tokenlab", "DeepSeek-V4.1-Flash"


def _is_allowed_subagent_pair(
    pname: str,
    mid: str,
    *,
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> bool:
    """Return True for models eligible for dsh subagent allowedModels (free, non-Groq)."""
    if pname == "groq":
        return False
    return common.is_free_provider_model(pname, mid, oc_provider=oc_provider, model_meta=model_meta)


def _is_free_entry(pname: str, mid: str, raw: dict[str, Any], oc_provider: Any = None, include_burn: bool = False) -> bool:
    return common.is_catalog_entry_free(pname, mid, raw, oc_provider=oc_provider, include_burn=include_burn)


def _qualify_new_candidates(
    *,
    opencode_data: dict[str, Any],
    catalogs: dict[str, dict[str, dict[str, Any]]],
    errors: dict[str, str],
    zen_live: list[str],
    env_models: dict[str, list[str]],
    bench_profiles: dict[str, dict[str, Any]] | None = None,
    recheck_rejected: bool = False,
    max_qualify: int = 6,
    dry_run: bool = False,
    providers_filter: set[str] | None = None,
) -> tuple[list[tuple[str, str, dict[str, Any], dict[str, Any]]], list[tuple[str, dict[str, Any]]], list[str]]:
    """Live-qualify newly discovered (or cache-TTL-expired) free candidates across all 8 pools."""
    import bench as ds_bench
    import qualify as ds_qualify

    cache = ds_qualify.load_candidate_cache()
    now = time.time()
    oc_providers = opencode_data.get("provider") or {}

    # Gather configured Zen models from env + opencode.json
    configured_zen: set[str] = set()
    for items in env_models.values():
        for lbl in items:
            if lbl.startswith("opencode/"):
                configured_zen.add(lbl)
    if str(opencode_data.get("model") or "").startswith("opencode/"):
        configured_zen.add(str(opencode_data["model"]))
    for acfg in (opencode_data.get("agents") or {}).values():
        if isinstance(acfg, dict) and str(acfg.get("model") or "").startswith("opencode/"):
            configured_zen.add(str(acfg["model"]))

    if bench_profiles is None:
        try:
            import optimize as _ds_opt
            bench_profiles = _ds_opt.compute_rolling_profiles(_ds_opt.load_history())
        except Exception:
            bench_profiles = {}
    known_bench = set((bench_profiles or {}).keys())

    http_unbenched: list[tuple[str, str, dict[str, Any]]] = []
    http_new: list[tuple[str, str, dict[str, Any]]] = []
    zen_unbenched: list[str] = []
    zen_new: list[str] = []

    managed_providers = common.get_managed_free_providers(opencode_data)
    pf_lower = {x.lower() for x in providers_filter} if providers_filter else None
    if pf_lower is not None:
        managed_providers = [p for p in managed_providers if p.lower() in pf_lower]
    blocked_providers: set[str] = set()
    for pname in managed_providers:
        if pname in errors or pname not in catalogs:
            continue
        if pname in blocked_providers:
            continue
        pdata = oc_providers.get(pname) or {}
        configured = set((pdata.get("models") or {}).keys())
        active_configured = {
            mid for mid, md in (pdata.get("models") or {}).items()
            if not (isinstance(md, dict) and md.get("status") == "deprecated")
        }
        pol = common.get_provider_policy(pname, pdata)
        require_priced = bool(pol.get("require_priced_catalog")) and common.is_credit_pool_provider(pname, pdata)
        if require_priced and ds_pricing is not None:
            # Credit-pool providers with a priced catalog (e.g. Vercel) previously
            # limited discovery to the top portfolio (~16 candidates), which hid
            # eligible-but-lower-ranked models. Enumerate ALL catalog entries and
            # rely on _is_free_entry(include_burn=require_priced) + should_skip_candidate
            # + cache filters to gate qualification. Portfolio (best value) is still
            # ordered first to prioritize the strongest candidates this cycle.
            try:
                selected = ds_pricing.select_credit_pool_candidates(
                    pname,
                    catalogs[pname],
                    oc_provider=pdata,
                    rolling_profiles=bench_profiles,
                    price_history=ds_pricing.load_price_history(),
                    max_candidates=max(16, max_qualify * 2),
                )
            except Exception:
                selected = []
            selected_mids: list[str] = []
            for c in (selected or []):
                if not isinstance(c, dict):
                    continue
                mid = c.get("model_id")
                if mid is None or mid in selected_mids:
                    continue
                selected_mids.append(mid)
            items_iter: list[tuple[Any, Any]] = []
            seen_mids: set[str] = set()
            for mid in selected_mids:
                raw = catalogs[pname].get(mid)
                if raw is None:
                    for k, v in catalogs[pname].items():
                        if common.normalize_catalog_model_id(pname, k) == mid:
                            mid, raw = k, v
                            break
                if raw is None or mid in seen_mids:
                    continue
                seen_mids.add(mid)
                items_iter.append((mid, raw))
            for mid, raw in sorted(catalogs[pname].items()):
                if mid in seen_mids:
                    continue
                seen_mids.add(mid)
                items_iter.append((mid, raw))
            if not items_iter:
                items_iter = sorted(catalogs[pname].items())
        else:
            items_iter = sorted(catalogs[pname].items())
        for mid, raw in items_iter:
            if pname in blocked_providers:
                break
            if mid is None or raw is None:
                continue
            if not _is_free_entry(pname, mid, raw, oc_provider=pdata, include_burn=require_priced):
                continue
            lbl = f"{pname}/{mid}"
            if mid in configured:
                if mid not in active_configured:
                    continue
                if lbl in known_bench:
                    continue
            else:
                if ds_qualify.should_skip_candidate(
                    pname, mid, active_configured, profiles=bench_profiles, oc_provider=pdata
                ):
                    continue
            if not recheck_rejected and ds_qualify.is_cache_fresh(cache.get(lbl), now):
                continue
            if lbl in known_bench and (cache.get(lbl) or {}).get("status") == "qualified":
                continue
            if mid in active_configured:
                http_unbenched.append((pname, mid, raw))
            else:
                http_new.append((pname, mid, raw))

    http_queue = http_unbenched + http_new

    for lbl in (zen_live if (pf_lower is None or "opencode" in pf_lower) else ()):
        if lbl in configured_zen and lbl in known_bench:
            continue
        if lbl not in configured_zen and ds_qualify.should_skip_candidate(
            "opencode", lbl.split("/", 1)[1], profiles=bench_profiles
        ):
            continue
        if not recheck_rejected and ds_qualify.is_cache_fresh(cache.get(lbl), now):
            continue
        if lbl in known_bench and (cache.get(lbl) or {}).get("status") == "qualified":
            continue
        if lbl in configured_zen:
            zen_unbenched.append(lbl)
        else:
            zen_new.append(lbl)

    # Also auto-qualify newly discovered OR configured-but-unbenchmarked OpenCode Go off_quota/eco/pro models
    # (never reviewer/heavy; skip eco/pro when quota pacing is in conserve mode).
    try:
        if pf_lower is not None and "opencode-go" not in pf_lower:
            raise StopIteration
        import opencode_catalog as _oc_cat
        import quota as _quota_mod
        import symbiosis as _symbiosis

        oc_cat = _oc_cat.load_opencode_catalog()
        go_models_map = oc_cat.get("go_models") if isinstance(oc_cat, dict) else {}
        if isinstance(go_models_map, dict) and go_models_map:
            q_snap = _quota_mod.get_quota_snapshot()
            go_mode = str((q_snap.get("opencode_go") or {}).get("mode", "normal"))
            demoted_set = _symbiosis.parse_demoted_models(catalog=oc_cat, persist=False)
            configured_go: set[str] = set()
            for items in env_models.values():
                for lbl in items:
                    if lbl.startswith("opencode-go/"):
                        configured_go.add(lbl)
            if str(opencode_data.get("model") or "").startswith("opencode-go/"):
                configured_go.add(str(opencode_data["model"]))
            for acfg in (opencode_data.get("agents") or {}).values():
                if isinstance(acfg, dict) and str(acfg.get("model") or "").startswith("opencode-go/"):
                    configured_go.add(str(acfg["model"]))

            go_unbenched_core: list[str] = []
            go_unbenched_offq: list[str] = []
            go_new: list[str] = []
            for mid, gm in sorted(go_models_map.items()):
                tier = str(gm.get("tier") or "")
                # Background maintenance MUST NEVER spend metered Go (eco/pro/reviewer/heavy) quota;
                # only 0%-quota Go models are auto-qualified here.
                if tier != "off_quota":
                    continue
                lbl = f"opencode-go/{mid}"
                if lbl in demoted_set:
                    continue
                if lbl in known_bench and (lbl in configured_go or (cache.get(lbl) or {}).get("status") == "qualified"):
                    continue
                if not recheck_rejected and ds_qualify.is_cache_fresh(cache.get(lbl), now):
                    continue
                if lbl in configured_go:
                    if tier in ("eco", "pro"):
                        go_unbenched_core.append(lbl)
                    else:
                        go_unbenched_offq.append(lbl)
                else:
                    go_new.append(lbl)
            zen_unbenched.extend(go_unbenched_core)
            zen_new.extend(go_new)
            zen_new.extend(go_unbenched_offq)
    except Exception:
        pass

    zen_queue = zen_unbenched + zen_new

    live_http_labels = [
        f"{pname}/{mid}"
        for pname, models in catalogs.items()
        for mid in models
    ]
    go_models_live: dict[str, dict[str, Any]] = {}
    try:
        import opencode_catalog as _oc_cat_live
        go_models_live = _oc_cat_live.get_go_models()
    except Exception:
        go_models_live = {}
    env_flat = [lbl for chains in env_models.values() for lbl in chains]
    supersede_meta, supersede_peers = versions.build_supersede_bundle(
        opencode_data=opencode_data,
        go_models=go_models_live,
        extra_labels=live_http_labels + list(zen_live) + env_flat,
    )
    http_queue = [
        item for item in http_queue
        if not versions.is_superseded_for_add(
            f"{item[0]}/{item[1]}",
            supersede_peers,
            profiles=bench_profiles,
            metadata=supersede_meta,
        )
    ]
    zen_queue = [
        lbl for lbl in zen_queue
        if not versions.is_superseded_for_add(
            lbl,
            supersede_peers,
            profiles=bench_profiles,
            metadata=supersede_meta,
        )
    ]

    total_due = len(http_queue) + len(zen_queue)
    if total_due == 0:
        return [], [], []

    notes: list[str] = []
    if dry_run:
        planned = [f"{p}/{m}" for p, m, _ in http_queue[:max_qualify]]
        rem = max(0, max_qualify - len(planned))
        planned.extend(zen_queue[:rem])
        for lbl in planned:
            notes.append(f"WOULD QUALIFY candidate {lbl}")
        if total_due > len(planned):
            notes.append(f"({total_due - len(planned)} additional candidates queued for next sync cycle)")
        return [], [], notes

    qualified_http: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
    qualified_zen: list[tuple[str, dict[str, Any]]] = []
    clients: dict[str, ds_bench.ProviderClient] = {}
    tested = 0
    deferred_providers: set[str] = set()

    print(f"\nLive-qualifying up to {min(max_qualify, total_due)}/{total_due} new free candidates...", flush=True)

    # Interleave Zen & HTTP round-robin so neither queue starves the other
    for zen_item, http_item in itertools.zip_longest(zen_queue, http_queue):
        if zen_item is not None:
            lbl = zen_item
            zen_prov = zen_item.split("/", 1)[0] if "/" in zen_item else "opencode"
            if zen_prov not in deferred_providers and tested < max_qualify:
                verdict, reason, res = ds_qualify.qualify_opencode_candidate(lbl, timeout=55)
                if verdict == "deferred":
                    if reason != "model_cooldown":
                        deferred_providers.add(zen_prov)
                    print(
                        f"  defer {lbl:<52} -> deferred ({reason}); skipping remaining {zen_prov} candidates",
                        flush=True,
                    )
                    notes.append(f"DEFERRED new candidate {lbl} ({reason}) — interactive-quota reserve")
                else:
                    tested += 1
                    ttl = ds_qualify.cache_ttl_for_verdict(verdict, reason)
                    cache[lbl] = {
                        "status": verdict,
                        "reason": reason,
                        "last_checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "retry_after": round(now + ttl, 1) if verdict != "qualified" else 0.0,
                        "overall": res["overall"] if res else 0.0,
                    }
                    print(f"  qualify {lbl:<52} -> {verdict} ({reason})", flush=True)
                    if verdict == "qualified" and res is not None:
                        qualified_zen.append((lbl, res))
                        notes.append(f"QUALIFIED new Zen model {lbl} ({reason})")

        if http_item is not None:
            pname, mid, raw = http_item
            if pname in blocked_providers or pname in deferred_providers:
                continue
            if tested >= max_qualify:
                break
            opts = (oc_providers.get(pname) or {}).get("options") or {}
            base_url = str(opts.get("baseURL") or "")
            api_key = str(opts.get("apiKey") or "")
            if not base_url or not api_key:
                continue
            if pname not in clients:
                clients[pname] = ds_bench.ProviderClient(pname, base_url, api_key, timeout=45)
            lbl = f"{pname}/{mid}"
            verdict, reason, res = ds_qualify.qualify_http_candidate(clients[pname], mid)
            if verdict == "deferred":
                if reason != "model_cooldown":
                    deferred_providers.add(pname)
                print(
                    f"  defer {lbl:<52} -> deferred ({reason}); skipping remaining {pname} candidates",
                    flush=True,
                )
                notes.append(f"DEFERRED new candidate {lbl} ({reason}) — interactive-quota reserve")
                continue
            tested += 1
            ttl = ds_qualify.cache_ttl_for_verdict(verdict, reason)
            cache[lbl] = {
                "status": verdict,
                "reason": reason,
                "last_checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "retry_after": round(now + ttl, 1) if verdict != "qualified" else 0.0,
                "overall": res["overall"] if res else 0.0,
            }
            print(f"  qualify {lbl:<52} -> {verdict} ({reason})", flush=True)
            if verdict == "qualified" and res is not None:
                qualified_http.append((pname, mid, raw, res))
                notes.append(f"QUALIFIED new HTTP model {lbl} ({reason})")
            reason_low = reason.lower()
            is_model_only_403 = reason_low.startswith("http_403") and common.is_model_only_403_reason(reason_low)
            if (
                reason_low.startswith(("http_401", "http_402"))
                or (reason_low.startswith("http_403") and not is_model_only_403)
                or verdict == "rejected_provider_blocked"
            ):
                blocked_providers.add(pname)
                notes.append(f"provider {pname} returned {reason} — short-circuiting remaining candidates")
                # skip remaining candidates for pname
                # remove subsequent http_queue items for pname? handled by blocked check


    ds_qualify.save_candidate_cache(cache)
    return qualified_http, qualified_zen, notes


def _insert_before_paid_tail(items: list[str], lbl: str) -> None:
    if lbl in items:
        return
    insert_at = len(items)
    for idx, existing in enumerate(items):
        if existing.startswith("openrouter/") and not existing.endswith(":free"):
            insert_at = idx
            break
    items.insert(insert_at, lbl)


def _move_openrouter_paid_last(items: list[str], keep_openrouter_paid: bool = True) -> list[str]:
    """Remove paid Infron/reserved multimodal entries and put all allowed OpenRouter paid entries last."""
    filtered: list[str] = []
    paid: list[str] = []
    for label in items:
        normalized = (label or "").strip().lower()
        if "/" in normalized:
            prov, mid = normalized.split("/", 1)
        else:
            prov, mid = normalized, ""
        is_infron_paid = False
        if prov == "infron_paid":
            is_infron_paid = True
        elif prov in ("infron", "infron.ai") or prov.endswith(".infron.ai"):
            is_infron_paid = (
                not mid.endswith(":free")
                or mid in ("free", "infron/free", "infron.ai/free", ":free")
                or mid.startswith((":free", "~"))
                or mid.rsplit("/", 1)[-1] in ("free", ":free")
            )
        if is_infron_paid or normalized == "openrouter/meta/muse-glimmer-1.5":
            continue
        if prov == "openrouter":
            is_free = mid in ("free", "openrouter/free") or mid.endswith(":free")
            if not is_free:
                if keep_openrouter_paid:
                    paid.append(label)
                continue
        filtered.append(label)
    return filtered + paid


def _sync_free_configs(
    *,
    opencode_data: dict[str, Any],
    cordis_header: str,
    cordis_docs: list[dict[str, Any]],
    catalogs: dict[str, dict[str, dict[str, Any]]],
    errors: dict[str, str],
    zen_live: list[str],
    env_models: dict[str, list[str]],
    dry_run: bool = False,
    qualify_new: bool = False,
    recheck_rejected: bool = False,
    max_qualify: int = 6,
    providers_filter: set[str] | None = None,
) -> list[str]:
    """Safely synchronize retired, hard-dead, and newly qualified free models across ALL 8 pools."""
    import optimize as ds_opt
    import qualify as ds_qualify

    changes: list[str] = []
    oc_providers = opencode_data.get("provider") or {}
    c_providers, default_entry, subagent_entry = _cordis_sections(cordis_docs)

    # Price & Discount Tracker: record live catalog pricing and react to drops/hikes.
    if catalogs and ds_pricing is not None:
        try:
            price_report = ds_pricing.record_catalog_prices(catalogs, dry_run=dry_run)
        except Exception:
            price_report = {}
        if isinstance(price_report, dict):
            for evt in (price_report.get("drops") or []):
                if not isinstance(evt, dict):
                    continue
                lbl = evt.get("label")
                kind = str(evt.get("kind") or "")
                change_pct = evt.get("change_pct")
                if kind == "zero_promo":
                    changes.append(f"ZERO PROMO {lbl}")
                else:
                    changes.append(f"PRICE DROP {lbl} ({change_pct}%)")
            invalidate = price_report.get("invalidate_cache_labels") or []
            if invalidate and not dry_run:
                cache = ds_qualify.load_candidate_cache()
                for lbl in invalidate:
                    entry = cache.get(lbl)
                    is_qualified = entry == "qualified" or (
                        isinstance(entry, dict) and entry.get("status") == "qualified"
                    )
                    if not is_qualified:
                        try:
                            del cache[lbl]
                        except Exception:
                            pass
                ds_qualify.save_candidate_cache(cache)
            hike_turn_costs = {
                str(h.get("label")): h.get("new_turn_cost_usd")
                for h in (price_report.get("hikes") or [])
                if isinstance(h, dict) and h.get("label")
            }
            for lbl in (price_report.get("demote_labels") or []):
                if not isinstance(lbl, str) or "/" not in lbl:
                    continue
                pname, mid = lbl.split("/", 1)
                oc_models = (oc_providers.get(pname) or {}).get("models") or {}
                if mid not in oc_models:
                    continue
                md = oc_models.get(mid)
                if isinstance(md, dict) and md.get("status") == "deprecated":
                    continue
                oc_pdata = oc_providers.get(pname) or {}
                is_zero = pname in common.ZERO_PRICE_FREE_PROVIDERS or str(
                    common.get_provider_policy(pname, oc_pdata).get("free_mode") or ""
                ).strip().lower() == "zero_price"
                is_cp = common.is_credit_pool_provider(pname, oc_pdata)
                remove = False
                if is_zero:
                    remove = True
                elif is_cp:
                    pol = common.get_provider_policy(pname, oc_pdata)
                    max_burn = float(pol.get("max_burn_turn_usd", 0.045))
                    raw = (catalogs.get(pname) or {}).get(mid)
                    pr = common.extract_raw_pricing_per_mtok(raw) if isinstance(raw, dict) else None
                    tc = None
                    if pr is not None:
                        try:
                            tc = ds_pricing.estimate_turn_cost_usd(pr[0], pr[1])
                        except Exception:
                            tc = None
                    if tc is None:
                        tc = hike_turn_costs.get(lbl)
                    try:
                        if tc is not None and float(tc) > max_burn:
                            remove = True
                    except (TypeError, ValueError):
                        pass
                if remove:
                    oc_models.pop(mid, None)
                    for k in list(env_models.keys()):
                        if isinstance(env_models.get(k), list):
                            env_models[k] = [x for x in env_models[k] if x != lbl]
                    changes.append(f"PRICE HIKE DROP {lbl}")

    # Sync real pricing into opencode.json for already-configured active models
    # on priced providers (vercel, requesty, credit_pool, zero_price).
    if catalogs:
        for pname, pdata in list(oc_providers.items()):
            if not isinstance(pdata, dict):
                continue
            oc_pdata = pdata
            is_priced = (
                pname in ("vercel", "requesty")
                or common.is_credit_pool_provider(pname, oc_pdata)
                or pname in common.ZERO_PRICE_FREE_PROVIDERS
                or str(common.get_provider_policy(pname, oc_pdata).get("free_mode") or "").strip().lower() == "zero_price"
            )
            if not is_priced:
                continue
            oc_models = (oc_pdata.get("models") or {})
            live = catalogs.get(pname) or {}
            for mid, entry in list(oc_models.items()):
                if not isinstance(entry, dict) or entry.get("status") == "deprecated":
                    continue
                raw = live.get(mid)
                if not isinstance(raw, dict):
                    continue
                pr = common.extract_raw_pricing_per_mtok(raw)
                if pr is None:
                    continue
                new_cost = {"input": round(pr[0], 4), "output": round(pr[1], 4)}
                if entry.get("cost") != new_cost:
                    if not dry_run:
                        entry["cost"] = new_cost
    allowed_models: list[dict[str, str]] = (
        (subagent_entry.get("config") or {}).get("allowedModels") if subagent_entry else []
    ) or []

    retired_labels: set[str] = set()
    hard_dead_labels: set[str] = set()

    # Check rolling history for models that failed hard (402/404/400/banner) across >=2 consecutive full runs
    profiles = ds_opt.compute_rolling_profiles(ds_opt.load_history())
    for lbl, prof in profiles.items():
        if prof.get("status") == "hard_dead" and not (lbl.startswith("openrouter/") and not lbl.endswith(":free")):
            hard_dead_labels.add(lbl)

    managed_sync_providers = common.get_managed_free_providers(opencode_data)
    if providers_filter:
        managed_sync_providers = [p for p in managed_sync_providers if p in providers_filter or p.lower() in {x.lower() for x in providers_filter}]
    # 1) Detect & remove retired models across ALL free HTTP providers (never touches paid models)
    for pname in managed_sync_providers:
        if pname in errors or pname not in catalogs:
            continue
        live_all = catalogs[pname]
        if pname in FREE_TAG_PROVIDERS:
            live_pool = {mid: raw for mid, raw in live_all.items() if mid.endswith(":free") and mid != "openrouter/free"}
        elif pname == "apinex":
            live_pool = {mid: raw for mid, raw in live_all.items() if mid.startswith("free/")}
        elif pname in FREE_ALLOWLIST_PROVIDERS:
            live_pool = {mid: raw for mid, raw in live_all.items() if mid.lower() in FREE_ALLOWLIST_PROVIDERS[pname]}
        else:
            live_pool = live_all

        if not live_pool:
            # Safety guardrail: never wipe a provider if API returned 0 live entries
            continue

        oc_prov_entry = oc_providers.get(pname) if isinstance(oc_providers.get(pname), dict) else None
        oc_models = (oc_prov_entry or {}).get("models") or {}
        for mid, mdata in list(oc_models.items()):
            if isinstance(mdata, dict) and mdata.get("status") == "deprecated":
                continue
            if not common.is_free_provider_model(
                pname,
                mid,
                oc_provider=oc_prov_entry,
                model_meta=mdata if isinstance(mdata, dict) else None,
            ):
                continue
            lbl = f"{pname}/{mid}"
            if mid not in live_pool:
                retired_labels.add(lbl)
                changes.append(f"REMOVE retired {lbl} from opencode.json")
                if not dry_run:
                    oc_models.pop(mid, None)
            elif lbl in hard_dead_labels:
                retired_labels.add(lbl)
                changes.append(f"DEPRECATE hard-dead (402/404x2) {lbl} in opencode.json")
                if not dry_run:
                    if pname in ALL_FREE_PROVIDERS:
                        oc_models[mid] = {"status": "deprecated"}
                    else:
                        oc_models.pop(mid, None)

        cp_models = (c_providers.get(pname) or {}).get("models") or []
        kept_cp = []
        for item in cp_models:
            mid = str(item.get("id") or "")
            lbl = f"{pname}/{mid}"
            mmeta = oc_models.get(mid) if isinstance(oc_models.get(mid), dict) else None
            is_free_target = common.is_free_provider_model(
                pname, mid, oc_provider=oc_prov_entry, model_meta=mmeta
            )
            if is_free_target and (mid not in live_pool or lbl in hard_dead_labels):
                retired_labels.add(lbl)
                changes.append(f"REMOVE {'hard-dead' if lbl in hard_dead_labels else 'retired'} {lbl} from cordis.patch.yml")
            else:
                kept_cp.append(item)
        if not dry_run and pname in c_providers:
            c_providers[pname]["models"] = kept_cp

        # Also catch retired free models lingering only in free-router.env
        for items in env_models.values():
            for lbl in items:
                if not lbl.startswith(f"{pname}/"):
                    continue
                mid = lbl.split("/", 1)[1]
                mmeta = oc_models.get(mid) if isinstance(oc_models.get(mid), dict) else None
                is_free_target = common.is_free_provider_model(
                    pname, mid, oc_provider=oc_prov_entry, model_meta=mmeta
                )
                if is_free_target and (mid not in live_pool or lbl in hard_dead_labels):
                    retired_labels.add(lbl)

    # Record newly hard-dead models in candidate-cache with 14d TTL so they auto-recover if provider unlocks them
    if hard_dead_labels and not dry_run:
        cache = ds_qualify.load_candidate_cache()
        now = time.time()
        for lbl in hard_dead_labels & retired_labels:
            cache[lbl] = {
                "status": "rejected_http",
                "reason": "hard_dead_consecutive_bench",
                "last_checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "retry_after": round(now + ds_qualify.TTL_REJECTED_HTTP_S, 1),
                "overall": 0.0,
            }
        ds_qualify.save_candidate_cache(cache)

    # 2) Detect retired OpenCode Zen `opencode/*-free` models (guardrail: require >=3 live models)
    if len(zen_live) >= 3:
        zen_set = set(zen_live)
        referenced_zen: set[str] = set()
        for items in env_models.values():
            for lbl in items:
                if lbl.startswith("opencode/") and lbl.endswith("-free"):
                    referenced_zen.add(lbl)
        if str(opencode_data.get("model") or "").startswith("opencode/"):
            referenced_zen.add(str(opencode_data["model"]))
        for acfg in (opencode_data.get("agents") or {}).values():
            if isinstance(acfg, dict) and str(acfg.get("model") or "").startswith("opencode/"):
                referenced_zen.add(str(acfg["model"]))
        for lbl in sorted(referenced_zen):
            if lbl.endswith("-free") and lbl not in zen_set:
                retired_labels.add(lbl)
                changes.append(f"REMOVE retired OpenCode Zen model {lbl}")

    # 2b) OpenCode Go add/retire from live opencode-catalog.json go_models
    go_models = _load_go_models_for_sync()
    env_peer_labels = [lbl for chains in env_models.values() for lbl in chains]
    supersede_meta, supersede_peers = versions.build_supersede_bundle(
        opencode_data=opencode_data,
        go_models=go_models,
        extra_labels=env_peer_labels,
    )
    added_go_oc_labels: list[str] = []
    if go_sync.catalog_is_trustworthy(go_models):
        referenced_go = go_sync.collect_referenced_go_labels(
            env_models=env_models,
            opencode_data=opencode_data,
        )
        retired_go = go_sync.retired_go_labels(referenced_go, go_models)
        for lbl in sorted(retired_go):
            retired_labels.add(lbl)
            changes.append(f"REMOVE retired OpenCode Go model {lbl}")
        configured_go = go_sync.collect_referenced_go_labels(
            env_models=env_models,
            opencode_data=opencode_data,
        )
        for lbl in go_sync.eligible_live_go(go_models, http_only=False):
            if lbl in retired_labels or lbl in configured_go:
                continue
            added_go_oc_labels.append(lbl)
            changes.append(f"ADD eligible OpenCode Go model {lbl}")

    # 3) Live-qualify new free candidates across ALL 8 pools (when enabled)
    added_http: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
    added_zen: list[tuple[str, dict[str, Any]]] = []
    if qualify_new:
        added_http, added_zen, qual_notes = _qualify_new_candidates(
            opencode_data=opencode_data,
            catalogs=catalogs,
            errors=errors,
            zen_live=zen_live,
            env_models=env_models,
            bench_profiles=profiles,
            recheck_rejected=recheck_rejected,
            max_qualify=max_qualify,
            dry_run=dry_run,
            providers_filter=providers_filter,
        )
        changes.extend(qual_notes)

    added_http_labels: list[str] = []
    added_zen_labels: list[str] = []

    for pname, mid, raw, bench_res in added_http:
        meta = _extract_model_meta(raw, pname)
        lbl = f"{pname}/{mid}"
        if versions.is_superseded_for_add(
            lbl,
            supersede_peers,
            profiles=profiles,
            metadata=supersede_meta,
        ):
            changes.append(f"SKIP superseded older version {lbl}")
            continue
        oc_prov_entry = oc_providers.get(pname)
        if not isinstance(oc_prov_entry, dict):
            oc_prov_entry = {}
            if not dry_run:
                oc_providers[pname] = oc_prov_entry
        oc_models = oc_prov_entry.get("models")
        if not isinstance(oc_models, dict):
            oc_models = {}
            if not dry_run:
                oc_prov_entry["models"] = oc_models
        if mid not in oc_models or (isinstance(oc_models.get(mid), dict) and oc_models[mid].get("status") == "deprecated"):
            changes.append(f"ADD qualified {lbl} -> opencode.json")
            if not dry_run:
                entry = {"name": meta["name"]}
                oc_pdata = oc_prov_entry
                if common.is_raw_entry_zero_price(raw) or pname in common.ZERO_PRICE_FREE_PROVIDERS:
                    entry["cost"] = {"input": 0, "output": 0}
                elif common.is_credit_pool_provider(pname, oc_pdata):
                    pr = common.extract_raw_pricing_per_mtok(raw)
                    if pr is not None:
                        entry["cost"] = {"input": round(pr[0], 4), "output": round(pr[1], 4)}
                elif common.is_custom_free_provider(pname, oc_pdata):
                    pr = common.extract_raw_pricing_per_mtok(raw)
                    if common.is_raw_entry_zero_price(raw) or pr is None:
                        entry["cost"] = {"input": 0, "output": 0}
                    else:
                        entry["cost"] = {"input": round(pr[0], 4), "output": round(pr[1], 4)}
                if meta.get("ctx_explicit") and meta.get("ctx", 0) > 0:
                    entry["limit"] = {"context": meta["ctx"], "output": meta["max_out"]}
                oc_models[mid] = entry
        existing_cp = {str(x.get("id") or "") for x in (c_providers.get(pname, {}).get("models") or [])}
        if mid not in existing_cp and pname in c_providers:
            changes.append(f"ADD qualified {lbl} -> cordis.patch.yml")
            if not dry_run:
                c_providers[pname].setdefault("models", []).append(
                    {
                        "id": mid,
                        "name": meta["name"],
                        "contextWindow": meta["ctx"],
                        "maxTokens": meta["max_out"],
                        "input": ["text", "image"] if meta["vision"] else ["text"],
                    }
                )
        added_http_labels.append(lbl)
        if not dry_run:
            ds_opt.upsert_single_result(bench_res)

    for lbl, bench_res in added_zen:
        if versions.is_superseded_for_add(
            lbl,
            supersede_peers,
            profiles=profiles,
            metadata=supersede_meta,
        ):
            changes.append(f"SKIP superseded older version {lbl}")
            continue
        added_zen_labels.append(lbl)
        if not dry_run:
            ds_opt.upsert_single_result(bench_res)

    # 3b) Purge superseded older versions from provider catalogs when the newer
    # sibling is healthy (env chains already drop them; catalogs must match).
    supersede_meta, supersede_peers = versions.build_supersede_bundle(
        opencode_data=opencode_data,
        go_models=go_models,
        extra_labels=env_peer_labels + added_http_labels + added_zen_labels,
    )
    configured_oc = versions.labels_from_opencode_data(opencode_data)
    cordis_labels: list[str] = []
    for pname, pdata in (c_providers or {}).items():
        for item in (pdata.get("models") or []):
            mid = str((item or {}).get("id") or "").strip()
            if mid:
                cordis_labels.append(f"{pname}/{mid}")
    catalog_universe = list(dict.fromkeys([*configured_oc, *cordis_labels, *supersede_peers]))
    kept_catalog = set(
        versions.drop_superseded_versions(
            catalog_universe,
            profiles=profiles,
            metadata=supersede_meta,
            peers=catalog_universe,
        )
    )
    superseded_catalog = [
        lbl for lbl in dict.fromkeys([*configured_oc, *cordis_labels])
        if lbl not in kept_catalog
    ]
    for lbl in superseded_catalog:
        pname, mid = lbl.split("/", 1) if "/" in lbl else ("", lbl)
        oc_models = (oc_providers.get(pname) or {}).get("models") or {}
        if mid in oc_models:
            changes.append(f"PURGE superseded {lbl} from opencode.json")
            if not dry_run:
                oc_models.pop(mid, None)
        cp_models = (c_providers.get(pname) or {}).get("models") or []
        if any(str(item.get("id") or "") == mid for item in cp_models):
            changes.append(f"PURGE superseded {lbl} from cordis.patch.yml")
            if not dry_run and pname in c_providers:
                c_providers[pname]["models"] = [
                    item for item in cp_models if str(item.get("id") or "") != mid
                ]
        retired_labels.add(lbl)
    if subagent_entry is not None and superseded_catalog:
        allowed_now = (subagent_entry.get("config") or {}).get("allowedModels") or []
        purged_allowed = [
            row for row in allowed_now
            if f"{row.get('provider')}/{row.get('model')}" not in retired_labels
        ]
        if purged_allowed != list(allowed_now):
            changes.append("PURGE superseded models from cordis.patch.yml allowedModels")
            if not dry_run:
                subagent_entry["config"]["allowedModels"] = purged_allowed
            allowed_models = purged_allowed

    # 4) Keep cordis.patch.yml allowedModels in 100% parity (only providers present in llm-pi-ai)
    if subagent_entry is not None and (retired_labels or added_http_labels or c_providers):
        new_allowed = [
            row for row in allowed_models
            if f"{row.get('provider')}/{row.get('model')}" not in retired_labels
            and (not c_providers or str(row.get("provider") or "") in c_providers)
        ]
        existing_pairs = {(row.get("provider"), row.get("model")) for row in new_allowed}
        for lbl in added_http_labels:
            p, m = lbl.split("/", 1)
            if c_providers and p not in c_providers:
                continue
            oc_p = oc_providers.get(p) if isinstance(oc_providers.get(p), dict) else None
            oc_m = (oc_p.get("models") or {}).get(m) if isinstance(oc_p, dict) else None
            if _is_allowed_subagent_pair(
                p,
                m,
                oc_provider=oc_p,
                model_meta=oc_m if isinstance(oc_m, dict) else None,
            ) and (p, m) not in existing_pairs:
                new_allowed.append({"provider": p, "model": m})
                existing_pairs.add((p, m))
        if new_allowed != list(allowed_models):
            if not any("cordis.patch.yml" in c for c in changes):
                changes.append("SYNC cordis.patch.yml allowedModels parity with llm-pi-ai providers")
            if not dry_run:
                subagent_entry["config"]["allowedModels"] = new_allowed

    # 5) Auto-heal retired dsh default, opencode.json model, and opencode.json agents.*
    infron_live_free_ids = sorted(
        mid for mid in (catalogs.get("infron") or {}) if mid.endswith(":free")
    )
    rep_p, rep_m = _pick_replacement_default(infron_live_free_ids, zen_live)
    rep_lbl = f"{rep_p}/{rep_m}"

    if default_entry is not None:
        dcfg = default_entry.get("config") or {}
        cur_def = f"{dcfg.get('provider')}/{dcfg.get('model')}"
        if cur_def in retired_labels:
            changes.append(f"SWITCH dsh agent-default-model {cur_def} -> {rep_lbl}")
            if not dry_run:
                dcfg["provider"] = rep_p
                dcfg["model"] = rep_m

    if str(opencode_data.get("model") or "") in retired_labels:
        changes.append(f"SWITCH opencode.json model {opencode_data['model']} -> {rep_lbl}")
        if not dry_run:
            opencode_data["model"] = rep_lbl
    for role, acfg in (opencode_data.get("agents") or {}).items():
        if isinstance(acfg, dict) and str(acfg.get("model") or "") in retired_labels:
            old_m = str(acfg["model"])
            changes.append(f"SWITCH opencode.json agents.{role} {old_m} -> {rep_lbl}")
            if not dry_run:
                acfg["model"] = rep_lbl

    # 6) Update free-router.env in-place (preserving comments, paid tails, and guardrails)
    env_changed = False
    new_env_lines: list[str] = []
    if ENV_FILE.exists():
        for raw_line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                new_env_lines.append(raw_line)
                continue
            k, v = raw_line.split("=", 1)
            key = k.strip()
            if key not in ENV_MODEL_KEYS:
                new_env_lines.append(raw_line)
                continue
            items = [x.strip() for x in v.strip().split(",") if x.strip()]
            orig = list(items)
            items = [x for x in items if x not in retired_labels]
            before_supersede = list(items)
            drop_fn = (
                versions.drop_superseded_for_add
                if go_sync.is_primary_key(key) or key == "OPENCODE_MODEL"
                else versions.drop_superseded_versions
            )
            items = drop_fn(
                items,
                profiles=profiles,
                metadata=supersede_meta,
                peers=supersede_peers,
            )
            dropped_superseded = [lbl for lbl in before_supersede if lbl not in items]
            if key == "OPENCODE_MODEL" and not items:
                items = [rep_lbl]
                changes.append(f"SWITCH free-router.env OPENCODE_MODEL -> {rep_lbl}")
            if key in ENV_HTTP_ADD_KEYS:
                for lbl in added_http_labels:
                    _insert_before_paid_tail(items, lbl)
            if key == "OPENCODE_FALLBACK_MODELS":
                for lbl in added_http_labels:
                    if not lbl.startswith(("groq/", "routeway/")):
                        _insert_before_paid_tail(items, lbl)
                for lbl in added_zen_labels:
                    _insert_before_paid_tail(items, lbl)
            items = go_sync.apply_go_chain_policy(
                key,
                items,
                go_models,
                retired=retired_labels,
                add_missing=True,
                profiles=profiles,
            )
            before_supersede = list(items)
            items = drop_fn(
                items,
                profiles=profiles,
                metadata=supersede_meta,
                peers=supersede_peers,
            )
            go_active = bool(go_models) or any(
                lbl.startswith("opencode-go/") for chains in env_models.values() for lbl in chains
            )
            items = go_sync.prefer_go_head_when_go_active(key, items, go_active=go_active)
            keep_openrouter_paid = (
                (key.endswith("_MODELS") and not key.endswith("_PRIMARY_MODELS"))
                or key in ("DEEPSEEK_FALLBACKS", "OPENCODE_FALLBACK_MODELS")
            )
            items = _move_openrouter_paid_last(items, keep_openrouter_paid=keep_openrouter_paid)
            for lbl in before_supersede:
                if lbl not in items and lbl not in dropped_superseded:
                    dropped_superseded.append(lbl)
            if items != orig:
                env_changed = True
                for lbl in dropped_superseded:
                    changes.append(f"DROP superseded {lbl} from free-router.env {key}")
                changes.append(f"UPDATE free-router.env {key}")
                new_env_lines.append(f"{key}={','.join(items)}")
            else:
                new_env_lines.append(raw_line)

    route_changes = routes_sync.align_routes_with_opencode(
        opencode_data,
        routes_paths=[ROUTES_TS],
        retired=retired_labels,
        dry_run=True,
    )
    changes.extend(route_changes)

    dyn_changed = False
    dyn_payload: dict[str, Any] | None = None
    if DYNAMIC_ROUTES_JSON.is_file() and (retired_labels or added_go_oc_labels):
        try:
            raw_dyn = json.loads(DYNAMIC_ROUTES_JSON.read_text(encoding="utf-8"))
        except Exception:
            raw_dyn = None
        if isinstance(raw_dyn, dict):
            dyn_payload = go_sync.prune_dynamic_routes_payload(
                raw_dyn,
                retired=retired_labels,
                opencode_data=opencode_data,
            )
            if dyn_payload != raw_dyn:
                dyn_changed = True
                changes.append("UPDATE dynamic-routes.json Go catalog sync")

    if not changes or dry_run:
        return changes

    # Validate & atomically persist only modified files
    oc_text = json.dumps(opencode_data, indent=2, ensure_ascii=False) + "\n"
    json.loads(oc_text)
    orig_oc_text = OPENCODE_JSON.read_text(encoding="utf-8") if OPENCODE_JSON.exists() else None
    if oc_text != orig_oc_text:
        _atomic_write_text(OPENCODE_JSON, oc_text, mode=0o600)

    yml_body = yaml.safe_dump(cordis_docs, sort_keys=False, allow_unicode=True, width=140)
    # Preserve YAML 1.1 unquoted `off: none` key under reasoningEfforts
    yml_body = re.sub(r"^(\s+)false:\s+none$", r"\1off: none", yml_body, flags=re.MULTILINE)
    yml_text = cordis_header + yml_body
    yaml.safe_load(yml_text)
    orig_yml_text = CORDIS_YML.read_text(encoding="utf-8") if CORDIS_YML.exists() else None
    if yml_text != orig_yml_text:
        _atomic_write_text(CORDIS_YML, yml_text, mode=0o600)

    if env_changed:
        _atomic_write_text(ENV_FILE, "\n".join(new_env_lines) + "\n", mode=0o600)

    if route_changes:
        routes_sync.align_routes_with_opencode(
            opencode_data,
            routes_paths=[ROUTES_TS],
            retired=retired_labels,
            dry_run=False,
        )
    if dyn_changed and dyn_payload is not None:
        _atomic_write_text(
            DYNAMIC_ROUTES_JSON,
            json.dumps(dyn_payload, indent=2, ensure_ascii=False) + "\n",
            mode=0o600,
        )

    return changes


def _snapshot_opencode_json() -> tuple[bytes, int] | None:
    try:
        if not OPENCODE_JSON.is_file():
            return None
        st = OPENCODE_JSON.stat()
        return OPENCODE_JSON.read_bytes(), int(st.st_mode)
    except OSError:
        return None


def _restore_opencode_json(snapshot: tuple[bytes, int] | None) -> None:
    if snapshot is None:
        return
    data, mode = snapshot
    try:
        current = OPENCODE_JSON.read_bytes() if OPENCODE_JSON.is_file() else None
        if current == data:
            return
        OPENCODE_JSON.write_bytes(data)
        try:
            OPENCODE_JSON.chmod(mode)
        except OSError:
            pass
    except OSError:
        pass


def run_check(
    *,
    days: int = 14,
    max_in: float = 2.0,
    max_out: float = 10.0,
    sync_free: bool = False,
    dry_run: bool = False,
    qualify_new: bool = False,
    recheck_rejected: bool = False,
    max_qualify: int = 6,
    return_changes: bool = False,
    providers_filter: set[str] | None = None,
) -> int | list[str]:
    snapshot = _snapshot_opencode_json() if dry_run else None
    lock_cm = common.maintenance_lock(shared=False) if (sync_free and not dry_run) else contextlib.nullcontext()
    try:
        with lock_cm:
            return _run_check_impl(
                days=days,
                max_in=max_in,
                max_out=max_out,
                sync_free=sync_free,
                dry_run=dry_run,
                qualify_new=qualify_new,
                recheck_rejected=recheck_rejected,
                max_qualify=max_qualify,
                return_changes=return_changes,
                providers_filter=providers_filter,
            )
    finally:
        if dry_run:
            _restore_opencode_json(snapshot)


def _run_check_impl(
    *,
    days: int = 14,
    max_in: float = 2.0,
    max_out: float = 10.0,
    sync_free: bool = False,
    dry_run: bool = False,
    qualify_new: bool = False,
    recheck_rejected: bool = False,
    max_qualify: int = 6,
    return_changes: bool = False,
    providers_filter: set[str] | None = None,
) -> int | list[str]:
    import qualify as ds_qualify

    if not OPENCODE_JSON.exists():
        print(f"ERROR: missing {OPENCODE_JSON}")
        return [] if return_changes else 1

    try:
        opencode_data = json.loads(OPENCODE_JSON.read_text(encoding="utf-8"))
        if not isinstance(opencode_data, dict):
            raise ValueError("top-level JSON is not an object")
    except Exception as exc:
        common.backup_corrupt_file(OPENCODE_JSON, exc, label="opencode.json")
        print(f"ERROR: corrupt {OPENCODE_JSON}: {exc}")
        return [] if return_changes else 1
    cordis_header, cordis_docs = _load_cordis_with_header(CORDIS_YML) if CORDIS_YML.exists() else ("", [])
    env_models = _parse_env_models(ENV_FILE)

    catalogs, errors, or_key_info = fetch_all_catalogs(opencode_data)
    zen_live, go_live = ds_qualify.list_opencode_models()

    # 1. Reachability + OpenRouter key summary
    print("Providers (/models live check, $0):")
    for pname in opencode_data.get("provider", {}):
        if pname in errors:
            print(f"  - {pname:<12} ERROR ({errors[pname]})")
            continue
        live = catalogs.get(pname, {})
        free_cnt = sum(1 for mid in live if mid.endswith(":free"))
        extra = f" ({free_cnt} :free)" if pname in FREE_TAG_PROVIDERS else ""
        print(f"  - {pname:<12} OK  {len(live):4d} models{extra}")
    print(f"  - {'opencode':<12} {'OK' if zen_live else 'WARN':<3} {len(zen_live):4d} Zen *-free models")
    if go_live:
        print(f"  - {'opencode-go':<12} OK  {len(go_live):4d} Go subscription models")

    if or_key_info:
        rem = or_key_info.get("limit_remaining")
        lim = or_key_info.get("limit")
        usage = or_key_info.get("usage")
        parts = []
        if rem is not None and lim is not None:
            parts.append(f"budget remaining=${float(rem):.2f}/${float(lim):.2f}")
        if usage is not None:
            parts.append(f"used=${float(usage):.4f}")
        if parts:
            print(f"OpenRouter key: {', '.join(parts)}")

    # 2. Retired / Missing models check
    retired: list[tuple[str, str]] = []
    oc_pairs: set[tuple[str, str]] = set()
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        for mid, mdata in (pdata.get("models") or {}).items():
            if isinstance(mdata, dict) and mdata.get("status") == "deprecated":
                continue
            oc_pairs.add((pname, mid))
            if pname in catalogs and mid not in catalogs[pname] and mid != "openrouter/free":
                retired.append(("opencode.json", f"{pname}/{mid}"))

    c_providers, default_entry, subagent_entry = _cordis_sections(cordis_docs)
    cp_pairs: set[tuple[str, str]] = set()
    for pname, pdata in c_providers.items():
        for item in pdata.get("models") or []:
            if isinstance(item, dict) and item.get("status") == "deprecated":
                continue
            mid = str(item.get("id") or "")
            cp_pairs.add((pname, mid))
            if pname in catalogs and mid not in catalogs[pname] and mid != "openrouter/free":
                retired.append(("cordis.patch.yml", f"{pname}/{mid}"))

    allowed_pairs: set[tuple[str, str]] = set()
    if subagent_entry is not None:
        for row in (subagent_entry.get("config") or {}).get("allowedModels") or []:
            allowed_pairs.add((str(row.get("provider") or ""), str(row.get("model") or "")))

    zen_set = set(zen_live)
    go_set = set(go_live)
    env_retired: set[str] = set()
    for key, items in env_models.items():
        for lbl in items:
            if "/" not in lbl:
                continue
            pname, mid = lbl.split("/", 1)
            if pname == "opencode" and len(zen_live) >= 3 and lbl.endswith("-free") and lbl not in zen_set:
                env_retired.add(f"{lbl} ({key})")
            elif pname == "opencode-go" and len(go_live) >= 3 and lbl not in go_set:
                env_retired.add(f"{lbl} ({key})")
            elif pname in catalogs and mid not in catalogs[pname] and mid != "openrouter/free":
                env_retired.add(f"{lbl} ({key})")
    for item in sorted(env_retired):
        retired.append(("free-router.env", item))

    print("\nHealth & Parity:")
    if retired:
        print(f"  [!] RETIRED / MISSING MODELS ({len(retired)}):")
        for src, lbl in retired:
            print(f"      - {src:<17} {lbl}")
    else:
        print("  [OK] 0 retired/missing models across opencode.json, cordis.patch.yml, free-router.env")

    parity_issues = []
    oc_parity_pairs = oc_pairs - INTENTIONAL_OC_ONLY
    if oc_parity_pairs != cp_pairs:
        only_oc = sorted(f"{p}/{m}" for p, m in oc_parity_pairs - cp_pairs)
        only_cp = sorted(f"{p}/{m}" for p, m in cp_pairs - oc_parity_pairs)
        if only_oc:
            parity_issues.append(f"only in opencode.json: {', '.join(only_oc)}")
        if only_cp:
            parity_issues.append(f"only in cordis.patch.yml: {', '.join(only_cp)}")
    oc_provs_map = opencode_data.get("provider") or {}
    cp_allowed_expected = {
        (p, m)
        for p, m in cp_pairs
        if _is_allowed_subagent_pair(
            p,
            m,
            oc_provider=oc_provs_map.get(p) if isinstance(oc_provs_map.get(p), dict) else None,
            model_meta=((oc_provs_map.get(p) or {}).get("models") or {}).get(m)
            if isinstance(oc_provs_map.get(p), dict)
            and isinstance(((oc_provs_map.get(p) or {}).get("models") or {}).get(m), dict)
            else None,
        )
    }
    if cp_allowed_expected != allowed_pairs:
        diff = sorted(f"{p}/{m}" for p, m in (cp_allowed_expected ^ allowed_pairs))
        parity_issues.append(f"cordis providers vs allowedModels mismatch: {', '.join(diff)}")
    if parity_issues:
        for issue in parity_issues:
            print(f"  [!] PARITY: {issue}")
    else:
        print(f"  [OK] Full parity: {len(cp_pairs)} models synced across opencode.json & dsh (+{len(oc_pairs & INTENTIONAL_OC_ONLY)} explicit escalation)")

    # 3. New :free models on FREE_TAG_PROVIDERS + Zen
    new_free_rows: list[str] = []
    _managed_rc = common.get_managed_free_providers(opencode_data)
    if providers_filter:
        _managed_rc = [p for p in _managed_rc if p in providers_filter or p.lower() in {x.lower() for x in providers_filter}]
    for pname in [p for p in _managed_rc if p in common.FREE_TAG_PROVIDERS]:
        live = catalogs.get(pname) or {}
        configured = set(((opencode_data.get("provider") or {}).get(pname) or {}).get("models") or {})
        for mid, raw in sorted(live.items()):
            if not mid.endswith(":free") or mid == "openrouter/free" or mid.startswith("~") or mid in configured:
                continue
            meta = _extract_model_meta(raw, pname)
            flags = [f for f, ok in (("tools", meta["tools"]), ("vision", meta["vision"]), ("reas", meta["reasoning"])) if ok]
            ctx_k = f"{meta['ctx'] // 1000}K"
            new_free_rows.append(f"  - {pname}/{mid:<46} ctx={ctx_k:<5} {' '.join(flags)}")

    configured_zen = {lbl for items in env_models.values() for lbl in items if lbl.startswith("opencode/")}
    if str(opencode_data.get("model") or "").startswith("opencode/"):
        configured_zen.add(str(opencode_data["model"]))
    for acfg in (opencode_data.get("agents") or {}).values():
        if isinstance(acfg, dict) and str(acfg.get("model") or "").startswith("opencode/"):
            configured_zen.add(str(acfg["model"]))
    for lbl in zen_live:
        if lbl not in configured_zen:
            new_free_rows.append(f"  - {lbl:<54} Zen free pool")

    if new_free_rows:
        print(f"\nNew unconfigured :free / Zen models ({len(new_free_rows)}):")
        for row in new_free_rows:
            print(row)
    else:
        print("\nNew unconfigured :free / Zen models: none")

    # 4. New models on ALL_FREE_PROVIDERS + FREE_ALLOWLIST_PROVIDERS
    new_other_rows: list[str] = []
    for pname in [p for p in _managed_rc if p not in common.FREE_TAG_PROVIDERS]:
        live = catalogs.get(pname) or {}
        oc_prov_rc = ((opencode_data.get("provider") or {}).get(pname) or {})
        configured = set((oc_prov_rc.get("models") or {}) if isinstance(oc_prov_rc, dict) else {})
        is_cp_rc = common.is_credit_pool_provider(pname, oc_prov_rc if isinstance(oc_prov_rc, dict) else None)
        for mid in sorted(live):
            if mid in configured:
                continue
            raw_rc = live.get(mid)
            if not _is_free_entry(
                pname,
                mid,
                raw_rc if isinstance(raw_rc, dict) else {},
                oc_provider=oc_prov_rc if isinstance(oc_prov_rc, dict) else None,
                include_burn=is_cp_rc,
            ):
                continue
            low = mid.lower()
            if any(tok in low for tok in NOISE_SUBSTRINGS):
                continue
            if pname == "apinex" and not mid.startswith("free/"):
                continue
            new_other_rows.append(f"  - {pname}/{mid}")
    if new_other_rows:
        print(f"\nNew unconfigured models on free providers ({len(new_other_rows)}):")
        for row in new_other_rows:
            print(row)

    # 5. Fresh high-value paid OpenRouter models (manual watch list)
    or_live = catalogs.get("openrouter") or {}
    or_cfg = set(((opencode_data.get("provider") or {}).get("openrouter") or {}).get("models") or {})
    cutoff = int(time.time()) - days * 86400
    fresh_paid: list[dict[str, Any]] = []
    for mid, raw in or_live.items():
        if mid in or_cfg or mid.startswith("~") or any(s in mid for s in PAID_SKIP_SUFFIXES):
            continue
        meta = _extract_model_meta(raw, "openrouter")
        if not meta["tools"] or meta["created"] < cutoff:
            continue
        if not (0 < meta["pin"] <= max_in and meta["pout"] <= max_out):
            continue
        fresh_paid.append(meta)
    fresh_paid.sort(key=lambda m: (m["created"], -m["pin"]), reverse=True)

    print(f"\nFresh OpenRouter paid candidates (last {days}d, <= ${max_in:.2f}/${max_out:.2f}, tools=1):")
    if fresh_paid:
        for m in fresh_paid[:12]:
            tags = [t for t, ok in (("vision", m["vision"]), ("reas", m["reasoning"])) if ok]
            print(f"  - {m['id']:<42} ${m['pin']:4.2f}/${m['pout']:5.2f}  ctx={m['ctx'] // 1000:4d}K  {' '.join(tags)}")
    else:
        print("  (none)")

    # 6. Optional safe :free sync (+ live qualification)
    if sync_free:
        mode_lbl = "DRY-RUN" if dry_run else "APPLIED"
        changes = _sync_free_configs(
            opencode_data=opencode_data,
            cordis_header=cordis_header,
            cordis_docs=cordis_docs,
            catalogs=catalogs,
            errors=errors,
            zen_live=zen_live,
            env_models=env_models,
            dry_run=dry_run,
            qualify_new=qualify_new,
            recheck_rejected=recheck_rejected,
            max_qualify=max_qualify,
            providers_filter=providers_filter,
        )
        print(f"\nSync :free ({mode_lbl}):")
        if changes:
            for c in changes:
                print(f"  * {c}")
        else:
            print("  (already up to date — no changes needed)")
        return changes if return_changes else 0

    return [] if return_changes else (2 if retired else 0)
