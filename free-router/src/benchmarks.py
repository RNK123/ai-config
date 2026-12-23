"""Public benchmark aggregator & matcher for free-router hybrid ranking ($0).

Fetches and caches (24h TTL) independent real-world benchmarks from:
1. Artificial Analysis API v2 (`/api/v2/language/models/free`, all pages)
   -> Intelligence Index, Engineering Index, Coding Index, Agentic Index
2. SWE-bench Official Leaderboards (`Verified` + `Multilingual` JSON)
   -> Real-world software engineering issue resolution (%)
3. Aider Polyglot Leaderboard (`polyglot_leaderboard.yml`)
   -> Multi-language real-world code editing pass rate (%)

Matches configured/newly-discovered model labels across all 8 providers to
normalized `[0.0, 1.0]` public capability scores (relative to the current
frontier ceiling so scores never go stale across benchmark versions).
Unmatched/brand-new models receive a neutral prior (median of matched free
models) so they are never unfairly penalized before public indexing.
"""

from __future__ import annotations

import json
import os
import re
import statistics
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import common

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
CACHE_PATH = STATE_DIR / "public-benchmarks.json"
ENV_FILE = Path.home() / ".gemini" / "config" / "free-router.env"

CACHE_TTL_S = 24 * 3600
USER_AGENT = "free-router-benchmarks/1.0"

AA_FREE_URL = "https://artificialanalysis.ai/api/v2/language/models/free"
SWEBENCH_URL = "https://raw.githubusercontent.com/swe-bench/swe-bench.github.io/master/data/leaderboards.json"
AIDER_URL = "https://raw.githubusercontent.com/Aider-AI/aider/main/aider/website/_data/polyglot_leaderboard.yml"

VENDOR_PREFIXES = (
    "deepseek",
    "qwen",
    "z-ai",
    "zai",
    "zhipuai",
    "openai",
    "google",
    "nvidia",
    "meta",
    "anthropic",
    "mistralai",
    "moonshotai",
    "minimax",
    "prime-intellect",
    "recursive",
    "tencent",
    "alibaba",
    "liquid",
    "scaledown",
    "reflection",
    "xiaomi",
    "stepfun",
    "xai",
    "meituan",
    "subquadratic",
)

# Explicit canonical aliases where provider model IDs differ from AA/SWE slugs
CANONICAL_ALIASES: dict[str, list[str]] = {
    "hy4-flash": ["tencent-hy4-flash", "hy4-flash"],
    "hy4": ["tencent-hy4", "hy4"],
    "beam-contributor": ["reflection-beam"],
    "beam-1-0-501b-a23b": ["reflection-beam"],
    "glm-5-3-flashx": ["glm-5-3-flash", "glm-5-3"],
    "glm-5-3-flash-abliterated": ["glm-5-3-flash", "glm-5-3"],
    "qwen4-35b-a3b-uncensored": ["qwen4-35b-a3b"],
    "gemma-4-26b-a4b-it-chimerax": ["gemma-4-26b-a4b"],
    "gemma-4-26b-a4b-it-darksoul": ["gemma-4-26b-a4b"],
    "gemma-4-31b-it": ["gemma-4-31b"],
    "qwen-3-8-max": ["qwen3-8-max"],
    "qwen-3-8-27b": ["qwen3-8-27b"],
    "deepseek-v4-pro-0813": ["deepseek-v4-pro", "deepseek-v4-pro-high"],
    "deepseek-v4-flash": ["deepseek-v4-flash", "deepseek-v4-flash-0420"],
    "deepseek-v4-1-flash-1214": ["deepseek-v4-1-flash-1214-high", "deepseek-v4-1-flash"],
    "nemotron-3-ultra-550b-a55b": ["nvidia-nemotron-3-ultra-550b-a55b"],
    "nemotron-3-nano-omni-30b-a3b-reasoning": ["nemotron-3-nano-omni-30b-a3b", "nvidia-nemotron-3-nano-30b-a3b-reasoning"],
}


_atomic_write_json = common.atomic_write_json


def _load_aa_api_key() -> str:
    env_k = os.environ.get("ARTIFICIAL_ANALYSIS_API_KEY", "").strip()
    if env_k:
        return env_k
    if ENV_FILE.exists():
        for raw in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "ARTIFICIAL_ANALYSIS_API_KEY":
                return v.strip().strip('"').strip("'")
    return ""


def _http_get(url: str, headers: dict[str, str] | None = None, timeout: float = 18.0) -> str:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def canonicalize_slug(text: str) -> str:
    """Normalize any model label/name into a comparable lowercase hyphen slug."""
    s = (text or "").strip().lower()
    # Strip known provider/wrapper prefixes if slash-delimited
    parts = [p for p in s.split("/") if p]
    if parts and parts[0] in ("apinex", "groq", "cheapllm", "tokenlab", "routeway", "openrouter", "infron", "inferaft", "opencode", "opencode-go"):
        parts = parts[1:]
    if parts and parts[0] == "free":
        parts = parts[1:]
    if parts and parts[0] in VENDOR_PREFIXES and len(parts) > 1:
        parts = parts[1:]
    s = "-".join(parts) if parts else s
    s = re.sub(r":free$", "", s)
    s = re.sub(r"-free$", "", s)
    # Normalize version punctuation (v4.1 -> v4-1, qwen3.8 -> qwen3-8, qwen-3.8 -> qwen3-8)
    s = s.replace(".", "-").replace("_", "-").replace(" ", "-")
    s = re.sub(r"[^a-z0-9-]+", "-", s)
    s = re.sub(r"-{2,}", "-", s).strip("-")
    s = re.sub(r"^qwen-(\d)", r"qwen\1", s)
    return s


def _fetch_artificial_analysis(api_key: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any], str | None]:
    if not api_key:
        return {}, {}, "missing ARTIFICIAL_ANALYSIS_API_KEY"
    hdrs = {"x-api-key": api_key}
    rows: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}
    try:
        for page in range(1, 15):
            url = AA_FREE_URL if page == 1 else f"{AA_FREE_URL}?page={page}"
            payload = json.loads(_http_get(url, headers=hdrs, timeout=20.0))
            if page == 1:
                meta["version"] = payload.get("intelligence_index_version")
                meta["tier"] = payload.get("tier")
            batch = payload.get("data") or []
            if not isinstance(batch, list):
                break
            rows.extend(batch)
            pag = payload.get("pagination") or {}
            if not pag.get("has_more"):
                break
    except Exception as exc:
        return {}, meta, f"{type(exc).__name__}: {str(exc)[:100]}"

    by_slug: dict[str, dict[str, Any]] = {}
    max_intel = 1.0
    max_eng = 1.0
    max_code = 1.0
    max_agent = 1.0

    for item in rows:
        slug = canonicalize_slug(str(item.get("slug") or item.get("name") or ""))
        if not slug:
            continue
        ev = item.get("evaluations") or {}
        ii = ev.get("artificial_analysis_intelligence_index")
        eng = ev.get("artificial_analysis_engineering_index")
        ci = ev.get("artificial_analysis_coding_index")
        ag = ev.get("artificial_analysis_agentic_index")
        if all(x is None for x in (ii, eng, ci, ag)):
            continue
        if ii is not None:
            max_intel = max(max_intel, float(ii))
        if eng is not None:
            max_eng = max(max_eng, float(eng))
        if ci is not None:
            max_code = max(max_code, float(ci))
        if ag is not None:
            max_agent = max(max_agent, float(ag))
        perf3 = item.get("performance_v3") or {}
        by_slug[slug] = {
            "raw_slug": item.get("slug"),
            "name": item.get("name"),
            "release_date": item.get("release_date"),
            "intel": float(ii) if ii is not None else None,
            "eng": float(eng) if eng is not None else None,
            "code": float(ci) if ci is not None else None,
            "agent": float(ag) if ag is not None else None,
            "tps": float(perf3["mean_output_tokens_per_second"]) if perf3.get("mean_output_tokens_per_second") is not None else None,
        }

    meta["scored_count"] = len(by_slug)
    meta["total_models"] = len(rows)
    meta["ceilings"] = {
        "intel": max_intel,
        "eng": max_eng,
        "code": max_code,
        "agent": max_agent,
    }
    return by_slug, meta, None


def _extract_model_slug_from_swe_name(name: str) -> str:
    s = (name or "").strip()
    # Strip agent wrappers like "OpenHands + Qwen3-Coder..." or "Lingxi v1.5 x Kimi K2"
    if "+" in s:
        s = s.split("+")[-1]
    elif " x " in s.lower():
        s = re.split(r"\s+x\s+", s, flags=re.IGNORECASE)[-1]
    s = re.sub(r"\((?:high|medium|low|xhigh|reasoning|thinking|non-reasoning|chat|preview)\)", "", s, flags=re.IGNORECASE)
    return canonicalize_slug(s)


def _fetch_swebench() -> tuple[dict[str, float], str | None]:
    try:
        payload = json.loads(_http_get(SWEBENCH_URL, timeout=22.0))
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {str(exc)[:100]}"

    scores: dict[str, float] = {}
    for lb in payload.get("leaderboards") or []:
        if lb.get("name") not in ("Verified", "Multilingual"):
            continue
        for row in lb.get("results") or []:
            resolved = row.get("resolved")
            if resolved is None:
                continue
            try:
                val = float(resolved)
            except Exception:
                continue
            slug = _extract_model_slug_from_swe_name(str(row.get("name") or ""))
            if not slug or len(slug) < 3:
                continue
            if val > scores.get(slug, -1.0):
                scores[slug] = round(val, 2)
    return scores, None


def _fetch_aider() -> tuple[dict[str, float], str | None]:
    if yaml is None:
        return {}, "PyYAML unavailable"
    try:
        rows = yaml.safe_load(_http_get(AIDER_URL, timeout=18.0)) or []
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {str(exc)[:100]}"

    scores: dict[str, float] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        pr = row.get("pass_rate_2")
        if pr is None:
            continue
        try:
            val = float(pr)
        except Exception:
            continue
        raw_name = str(row.get("model") or "")
        raw_name = re.sub(r"\(.*?\)", "", raw_name)
        raw_name = re.sub(r"\b(?:diff|whole|no think|api)\b", "", raw_name, flags=re.IGNORECASE)
        slug = canonicalize_slug(raw_name)
        if not slug or len(slug) < 3:
            continue
        if val > scores.get(slug, -1.0):
            scores[slug] = round(val, 2)
    return scores, None


def refresh_public_benchmarks(*, force: bool = False, path: Path = CACHE_PATH) -> dict[str, Any]:
    """Load cached public benchmarks, refreshing from live sources if expired or forced."""
    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    now = time.time()
    fetched_ts = float(existing.get("fetched_epoch") or 0.0)
    if not force and existing and (now - fetched_ts) < CACHE_TTL_S and existing.get("aa_models"):
        return existing

    aa_key = _load_aa_api_key()
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_aa = pool.submit(_fetch_artificial_analysis, aa_key)
        f_swe = pool.submit(_fetch_swebench)
        f_aid = pool.submit(_fetch_aider)
        aa_models, aa_meta, aa_err = f_aa.result()
        swe_scores, swe_err = f_swe.result()
        aider_scores, aider_err = f_aid.result()

    # Keep previous data per source if a transient network glitch happened
    merged = {
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "fetched_epoch": round(now, 1),
        "aa_meta": aa_meta if aa_models else existing.get("aa_meta", aa_meta),
        "aa_models": aa_models if aa_models else existing.get("aa_models", {}),
        "swebench": swe_scores if swe_scores else existing.get("swebench", {}),
        "aider": aider_scores if aider_scores else existing.get("aider", {}),
        "errors": {
            k: v
            for k, v in (("artificial_analysis", aa_err), ("swebench", swe_err), ("aider", aider_err))
            if v
        },
    }
    _atomic_write_json(path, merged, mode=0o600)
    return merged


def _candidate_slugs_for_label(
    label: str,
    canonical_map: dict[str, str] | None = None,
) -> list[str]:
    cands: list[str] = []

    def _add_variants(seed: str) -> None:
        if not seed:
            return
        if seed not in cands:
            cands.append(seed)
        for alias in CANONICAL_ALIASES.get(seed, []):
            if alias not in cands:
                cands.append(alias)
        no_date = re.sub(r"-\d{4}$", "", seed)
        if no_date and no_date != seed:
            if no_date not in cands:
                cands.append(no_date)
            for alias in CANONICAL_ALIASES.get(no_date, []):
                if alias not in cands:
                    cands.append(alias)
        stripped = re.sub(
            r"-(?:it|instruct|reasoning|uncensored|abliterated|preview|chat|fast)$",
            "",
            no_date,
        )
        if stripped:
            if stripped not in cands:
                cands.append(stripped)
            for alias in CANONICAL_ALIASES.get(stripped, []):
                if alias not in cands:
                    cands.append(alias)
        if stripped.endswith("flashx"):
            alt = stripped[:-1]
            if alt not in cands:
                cands.append(alt)
        for pref in ("nvidia-", "tencent-"):
            if not seed.startswith(pref):
                v1 = f"{pref}{seed}"
                if v1 not in cands:
                    cands.append(v1)
                if stripped != seed:
                    v2 = f"{pref}{stripped}"
                    if v2 not in cands:
                        cands.append(v2)

    if canonical_map:
        canon = canonical_map.get(label)
        if canon:
            _add_variants(canonicalize_slug(canon))
    _add_variants(canonicalize_slug(label))
    return cands


def _lookup_dict(cands: list[str], mapping: dict[str, Any]) -> tuple[str | None, Any]:
    for c in cands:
        if c in mapping:
            return c, mapping[c]
    return None, None


def lookup_public_scores(
    labels: list[str],
    cache: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute normalized `[0.0, 1.0]` public benchmark profiles for all given labels."""
    data = cache if cache is not None else refresh_public_benchmarks(force=False)
    aa_models: dict[str, dict[str, Any]] = data.get("aa_models") or {}
    aa_ceil = (data.get("aa_meta") or {}).get("ceilings") or {}
    max_intel = max(40.0, float(aa_ceil.get("intel") or 60.0))
    max_eng = max(40.0, float(aa_ceil.get("eng") or 60.0))
    max_code = max(40.0, float(aa_ceil.get("code") or 60.0))
    max_agent = max(40.0, float(aa_ceil.get("agent") or 60.0))

    swe_map: dict[str, float] = data.get("swebench") or {}
    max_swe = max([75.0, *[float(v) for v in swe_map.values()]]) if swe_map else 80.0
    aider_map: dict[str, float] = data.get("aider") or {}
    max_aider = max([75.0, *[float(v) for v in aider_map.values()]]) if aider_map else 85.0

    try:
        import opencode_catalog as _oc_cat
        canonical_map = _oc_cat.get_canonical_id_map()
    except Exception:
        canonical_map = {}

    raw_matched: dict[str, dict[str, Any]] = {}
    matched_gen_vals: list[float] = []
    matched_code_vals: list[float] = []

    for lbl in labels:
        cands = _candidate_slugs_for_label(lbl, canonical_map=canonical_map)
        aa_slug, aa_row = _lookup_dict(cands, aa_models)
        swe_slug, swe_val = _lookup_dict(cands, swe_map)
        aid_slug, aid_val = _lookup_dict(cands, aider_map)

        sources: list[str] = []
        gen_parts: list[tuple[float, float]] = []
        code_parts: list[tuple[float, float]] = []
        agent_parts: list[tuple[float, float]] = []

        if isinstance(aa_row, dict):
            sources.append(f"AA:{aa_slug}")
            if aa_row.get("intel") is not None:
                v = min(1.0, float(aa_row["intel"]) / max_intel)
                gen_parts.append((0.75, v))
                code_parts.append((0.35, v))
                agent_parts.append((0.40, v))
            if aa_row.get("eng") is not None:
                v = min(1.0, float(aa_row["eng"]) / max_eng)
                gen_parts.append((0.25, v))
                code_parts.append((0.65, v))
                agent_parts.append((0.60, v))
            if aa_row.get("code") is not None:
                v = min(1.0, float(aa_row["code"]) / max_code)
                code_parts.append((0.70, v))
            if aa_row.get("agent") is not None:
                v = min(1.0, float(aa_row["agent"]) / max_agent)
                agent_parts.append((0.75, v))

        if swe_val is not None:
            sources.append(f"SWE:{swe_slug}")
            v = min(1.0, float(swe_val) / max_swe)
            code_parts.append((0.45, v))
            agent_parts.append((0.55, v))
            gen_parts.append((0.20, v))

        if aid_val is not None:
            sources.append(f"Aider:{aid_slug}")
            v = min(1.0, float(aid_val) / max_aider)
            code_parts.append((0.40, v))
            gen_parts.append((0.15, v))

        def _blend(parts: list[tuple[float, float]]) -> float | None:
            if not parts:
                return None
            tw = sum(w for w, _ in parts)
            return round(sum(w * v for w, v in parts) / tw, 4)

        p_gen = _blend(gen_parts)
        p_code = _blend(code_parts)
        if p_code is None:
            p_code = p_gen
        p_agent = _blend(agent_parts)
        if p_agent is None:
            p_agent = p_code

        if p_gen is not None:
            matched_gen_vals.append(p_gen)
        if p_code is not None:
            matched_code_vals.append(p_code)

        raw_matched[lbl] = {
            "matched": bool(sources),
            "sources": sources,
            "pub_general": p_gen,
            "pub_coding": p_code,
            "pub_agent": p_agent,
            "aa_intel": aa_row.get("intel") if isinstance(aa_row, dict) else None,
            "aa_eng": aa_row.get("eng") if isinstance(aa_row, dict) else None,
            "aa_code": aa_row.get("code") if isinstance(aa_row, dict) else None,
            "aa_agent": aa_row.get("agent") if isinstance(aa_row, dict) else None,
            "swe_pct": swe_val,
            "aider_pct": aid_val,
        }

    # Conservative neutral prior = median of matched models capped at 0.50
    # so unmatched models never artificially outrank proven strong models.
    neutral_gen = min(0.50, round(statistics.median(matched_gen_vals), 4)) if matched_gen_vals else 0.50
    neutral_code = min(0.50, round(statistics.median(matched_code_vals), 4)) if matched_code_vals else neutral_gen

    for lbl, row in raw_matched.items():
        if row["pub_general"] is None:
            row["pub_general"] = neutral_gen
        if row["pub_coding"] is None:
            row["pub_coding"] = neutral_code
        if row["pub_agent"] is None:
            row["pub_agent"] = neutral_code
    return raw_matched


def _is_active_free_model(pname: str, mid: str) -> bool:
    return common.is_free_provider_model(pname, mid)


def _collect_active_free_labels(opencode_data: dict[str, Any]) -> list[str]:
    labels: list[str] = []
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        for mid, mdata in (pdata.get("models") or {}).items():
            if isinstance(mdata, dict) and mdata.get("status") == "deprecated":
                continue
            if not _is_active_free_model(pname, mid):
                continue
            labels.append(f"{pname}/{mid}")
    return labels


def run_benchmarks_report(*, force: bool = False) -> int:
    """Refresh/print public benchmark matches for all configured active free models."""
    import optimize as ds_opt
    import qualify as ds_qualify

    cache = refresh_public_benchmarks(force=force)
    aa_meta = cache.get("aa_meta") or {}
    print(f"=== Public Benchmarks Cache ({cache.get('fetched_at', 'unknown')}) ===")
    print(
        f"  Artificial Analysis v{aa_meta.get('version', '?')}: "
        f"{aa_meta.get('scored_count', 0)} scored / {aa_meta.get('total_models', 0)} models "
        f"(ceilings: intel={aa_meta.get('ceilings', {}).get('intel')}, eng={aa_meta.get('ceilings', {}).get('eng')})"
    )
    print(f"  SWE-bench Verified+Multi : {len(cache.get('swebench') or {})} model families")
    print(f"  Aider Polyglot           : {len(cache.get('aider') or {})} model entries")
    if cache.get("errors"):
        print(f"  Source warnings          : {cache['errors']}")

    opencode_data = json.loads(ds_opt.OPENCODE_JSON.read_text(encoding="utf-8")) if ds_opt.OPENCODE_JSON.exists() else {}
    labels = _collect_active_free_labels(opencode_data)
    for lbl in ds_qualify.list_opencode_free_models():
        if lbl not in labels:
            labels.append(lbl)

    pub = lookup_public_scores(sorted(set(labels)), cache=cache)
    matched = [(lbl, row) for lbl, row in pub.items() if row["matched"]]
    matched.sort(key=lambda x: (x[1]["pub_coding"], x[1]["pub_general"]), reverse=True)
    print(f"\nMatched active free models ({len(matched)}/{len(pub)}):")
    print(f"  {'Model':<52} {'AA-II':>5} {'AA-Eng':>6} {'SWE':>5} {'Aider':>5} {'PubCode':>7} {'Sources'}")
    for lbl, r in matched:
        ii = f"{r['aa_intel']:.0f}" if r["aa_intel"] is not None else "-"
        eg = f"{r['aa_eng']:.0f}" if r["aa_eng"] is not None else "-"
        sw = f"{r['swe_pct']:.0f}%" if r["swe_pct"] is not None else "-"
        ai = f"{r['aider_pct']:.0f}%" if r["aider_pct"] is not None else "-"
        print(f"  {lbl:<52} {ii:>5} {eg:>6} {sw:>5} {ai:>5} {r['pub_coding']*100:6.1f}% {', '.join(r['sources'])}")
    return 0
