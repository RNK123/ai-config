"""Public benchmark aggregator & matcher for free-router hybrid ranking ($0).

Fetches and caches (24h TTL) independent public benchmarks from:
1. Artificial Analysis API v2 (`/api/v2/language/models/free`, all pages)
   -> Intelligence Index, Engineering Index, Coding Index, Agentic Index
2. SWE-bench Official Leaderboards (`Verified` + `Multilingual` JSON)
   -> Real-world software engineering issue resolution (%)
3. Aider Polyglot Leaderboard (`polyglot_leaderboard.yml`)
   -> Multi-language real-world code editing pass rate (%)
4. LMArena / Arena AI (`lmarena-ai/leaderboard-dataset` on Hugging Face)
   -> Blind human preference: text_style_control (overall, coding, hard_prompts),
      Code/WebDev Arena (webdev), Agent Arena (agent), Vision Arena (vision_style_control)
5. Terminal-Bench 4.1 official Harbor leaderboard
   -> Real Linux terminal / sysadmin / agent task accuracy (%)
6. Bug Hunt Bench (`bughunt.productcompass.pm/data/benchmark.json`)
   -> 105 real planted bugs graded blind (fixed / 105)
7. AI Coding Daily Leaderboard (`aicodingdaily.com/mcp/leaderboard` MCP JSON-RPC)
   -> 9 real existing repos (Python, React-TS, Laravel, Go, Rust unsafe, Bug Fixing,
      90-min Improve-Speed optimization) with multi-run consistency penalties,
      tested directly in OpenCode / Antigravity / Claude Code / Codex CLI harnesses

The Artificial Analysis free-tier payload exposes headline indices only.
Per-eval Terminal-Bench fields (`terminalbench_v4_1`, `terminalbench_hard`, ...)
are Pro-only; when present they fill gaps left by the official Terminal-Bench
board. Each source is fetched independently: a timeout or parse error is
recorded in `errors` and the remaining sources still produce normalized
`[0.0, 1.0]` scores.

Matches configured/newly-discovered model labels across free/Go providers to
normalized public capability scores (relative to the current frontier ceiling
so scores never go stale across benchmark versions). Unmatched/brand-new
models receive a neutral prior (median of matched free models) so they are
never unfairly penalized before public indexing.
"""

from __future__ import annotations

import json
import math
import os
import re
import statistics
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import quote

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
ARENA_DATASET = "lmarena-ai/leaderboard-dataset"
ARENA_FILTER_URL = (
    "https://datasets-server.huggingface.co/filter"
    f"?dataset={quote(ARENA_DATASET, safe='')}"
    "&config={config}&split=latest"
    "&where=%22category%22%3D%27{category}%27"
    "&offset={offset}&length=100"
)
ARENA_ROWS_URL = (
    "https://datasets-server.huggingface.co/rows"
    f"?dataset={quote(ARENA_DATASET, safe='')}"
    "&config={config}&split=latest&offset={offset}&length=100"
)
TERMINALBENCH_URL = "https://api.harborframework.com/functions/v1/leaderboard-read"
TERMINALBENCH_PACKAGE = "terminal-bench/terminal-bench"
TERMINALBENCH_BOARD = "4-1-0"
BUGHHUNT_URLS = (
    "https://bughunt.productcompass.pm/data/benchmark.json",
    "https://raw.githubusercontent.com/phuryn/bug-hunt-bench/main/data/benchmark.json",
)
AICODINGDAILY_MCP_URL = "https://aicodingdaily.com/mcp/leaderboard"
AA_TERMINALBENCH_KEYS = (
    "terminalbench_v4_1",
    "terminalbench_v4_0",
    "terminalbench_v2_1",
    "terminalbench_hard",
    "terminal_bench",
)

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
    "hy4-flash": ["tencent-hy4-flash", "hy4-flash", "tencent-hy4-1-flash", "hy4-1-flash", "hy4.1-flash"],
    "hy4-1-flash": ["tencent-hy4-1-flash", "hy4-flash", "hy4.1-flash"],
    "hy4": ["tencent-hy4", "hy4"],
    "beam-contributor": ["reflection-beam", "beam-1-0-501b-a23b", "beam-1-0"],
    "beam-1-0-501b-a23b": ["reflection-beam", "beam-contributor", "beam-1-0"],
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
    "deepseek-v4-1-flash-1214": [
        "deepseek-v4-1-flash-1214-high",
        "deepseek-v4-1-flash",
        "deepseek-v4-1-flash-20261214",
    ],
    "deepseek-v4-1-flash-1017": [
        "deepseek-v4-1-flash",
        "deepseek-v4-1-flash-20261017",
    ],
    "nemotron-3-ultra-550b-a55b": ["nvidia-nemotron-3-ultra-550b-a55b"],
    "nemotron-3-nano-omni-30b-a3b-reasoning": ["nemotron-3-nano-omni-30b-a3b", "nvidia-nemotron-3-nano-30b-a3b-reasoning"],
    "nemotron-3-5-super-vl": [
        "nvidia-nemotron-3-5-super-vl",
        "nemotron-3-5-super-vl-120b-a12b",
        "nvidia-nemotron-3-5-super-vl-120b-a12b",
    ],
    "nemotron-3-5-lightning": [
        "nvidia-nemotron-3-5-lightning",
        "nemotron-3-5-lightning-30b-a3b",
        "nvidia-nemotron-3-5-lightning-30b-a3b",
    ],
}

_PAREN_RE = re.compile(r"\([^)]*\)")
_QUANT_RE = re.compile(r"\b(?:nvfp4|bf16|fp8|fp16|4-bit|8-bit|int4|int8)\b", re.IGNORECASE)
_PARAM_SUFFIX_RE = re.compile(r"-\d+b-a\d+b$")
_YYYYMMDD_RE = re.compile(r"-20(\d{2})(\d{2})(\d{2})$")


_atomic_write_json = common.atomic_write_json


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        if val is None:
            return default
        out = float(val)
        return out if math.isfinite(out) else default
    except (TypeError, ValueError):
        return default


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


def _http_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 18.0,
    data: bytes | None = None,
    method: str | None = None,
    retries: int = 2,
) -> str:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(headers)
    last_exc: Exception | None = None
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(url, headers=hdrs, data=data, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 >= retries:
                raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 >= retries:
                raise
        if attempt + 1 < max(1, retries):
            time.sleep(0.35 * (attempt + 1))
    raise last_exc or RuntimeError("http request failed")


def _http_get(url: str, headers: dict[str, str] | None = None, timeout: float = 18.0) -> str:
    return _http_request(url, headers=headers, timeout=timeout)


def _http_post_json(url: str, payload: dict[str, Any], timeout: float = 20.0) -> str:
    body = json.dumps(payload).encode("utf-8")
    return _http_request(
        url,
        headers={"Content-Type": "application/json"},
        timeout=timeout,
        data=body,
        method="POST",
    )


def _http_post_json_response(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 24.0,
    retries: int = 2,
) -> tuple[str, dict[str, str]]:
    hdrs = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if headers:
        hdrs.update(headers)
    body = json.dumps(payload).encode("utf-8")
    last_exc: Exception | None = None
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(url, headers=hdrs, data=body, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                return resp.read().decode("utf-8", errors="replace"), resp_headers
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 >= retries:
                raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 >= retries:
                raise
        if attempt + 1 < max(1, retries):
            time.sleep(0.35 * (attempt + 1))
    raise last_exc or RuntimeError("http post failed")


def _parse_mcp_body(raw: str) -> dict[str, Any]:
    """Parse either plain JSON or Streamable HTTP SSE (`data: {...}`) MCP payload."""
    text = (raw or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            candidate = line[5:].strip()
            if candidate.startswith("{"):
                return json.loads(candidate)
    return {}


def canonicalize_slug(text: str) -> str:
    """Normalize any model label/name into a comparable lowercase hyphen slug."""
    s = (text or "").strip().lower()
    # Strip known provider/wrapper prefixes if slash-delimited
    parts = [p for p in s.split("/") if p]
    _provider_prefixes = set(common.PROVIDER_POLICIES.keys()) | {"google", "opencode-go", "openrouter_paid", "opencode"}
    if parts and parts[0] in _provider_prefixes:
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


def extract_public_model_slug(name: str) -> str:
    """Turn a public leaderboard display name into a canonical slug."""
    s = (name or "").strip()
    # Strip agent wrappers like "OpenHands + Qwen3-Coder..." or "Lingxi v1.5 x Kimi K2"
    if "+" in s:
        s = s.split("+")[-1]
    elif " x " in s.lower():
        s = re.split(r"\s+x\s+", s, flags=re.IGNORECASE)[-1]
    s = _PAREN_RE.sub(" ", s)
    s = _QUANT_RE.sub(" ", s)
    return canonicalize_slug(s)


def _index_keys_for_slug(slug: str) -> list[str]:
    """Expand a public slug with date, vendor, and family aliases used at lookup."""
    keys: list[str] = []

    def _add(val: str) -> None:
        if val and val not in keys:
            keys.append(val)

    _add(slug)
    dated = _YYYYMMDD_RE.search(slug)
    if dated:
        base = slug[: dated.start()]
        mmdd = dated.group(2) + dated.group(3)
        _add(base)
        _add(f"{base}-{mmdd}")
    no_mmdd = re.sub(r"-\d{4}$", "", slug)
    if no_mmdd != slug:
        _add(no_mmdd)
    if slug.startswith("nvidia-"):
        _add(slug[len("nvidia-") :])
    if slug.startswith("tencent-"):
        _add(slug[len("tencent-") :])
    stripped_params = _PARAM_SUFFIX_RE.sub("", slug)
    if stripped_params != slug:
        _add(stripped_params)
        if stripped_params.startswith("nvidia-"):
            _add(stripped_params[len("nvidia-") :])
    if "beam-1-0" in slug or slug in ("beam-contributor", "reflection-beam"):
        _add("beam-1-0-501b-a23b")
        _add("beam-contributor")
        _add("reflection-beam")
        _add("beam-1-0")
    for alias in CANONICAL_ALIASES.get(slug, []):
        _add(alias)
    return keys


def _record_max(mapping: dict[str, float], slug: str, val: float) -> None:
    if not slug or len(slug) < 3:
        return
    for key in _index_keys_for_slug(slug):
        if val > mapping.get(key, float("-inf")):
            mapping[key] = round(val, 4)


def _as_percent(val: float) -> float:
    """Accept either a 0-1 fraction or an already-percent score."""
    return val * 100.0 if 0.0 <= val <= 1.0 else val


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
    max_tb = 1.0

    for item in rows:
        slug = canonicalize_slug(str(item.get("slug") or item.get("name") or ""))
        if not slug:
            continue
        ev = item.get("evaluations") or {}
        ii = ev.get("artificial_analysis_intelligence_index")
        eng = ev.get("artificial_analysis_engineering_index")
        ci = ev.get("artificial_analysis_coding_index")
        ag = ev.get("artificial_analysis_agentic_index")
        tb_raw = None
        for key in AA_TERMINALBENCH_KEYS:
            if ev.get(key) is not None:
                tb_raw = ev.get(key)
                break
        if all(x is None for x in (ii, eng, ci, ag, tb_raw)):
            continue
        if ii is not None:
            max_intel = max(max_intel, float(ii))
        if eng is not None:
            max_eng = max(max_eng, float(eng))
        if ci is not None:
            max_code = max(max_code, float(ci))
        if ag is not None:
            max_agent = max(max_agent, float(ag))
        tb_pct = None
        if tb_raw is not None:
            try:
                tb_pct = round(_as_percent(float(tb_raw)), 2)
                max_tb = max(max_tb, tb_pct)
            except Exception:
                tb_pct = None
        perf3 = item.get("performance_v3") or {}
        row = {
            "raw_slug": item.get("slug"),
            "name": item.get("name"),
            "release_date": item.get("release_date"),
            "intel": float(ii) if ii is not None else None,
            "eng": float(eng) if eng is not None else None,
            "code": float(ci) if ci is not None else None,
            "agent": float(ag) if ag is not None else None,
            "tb": tb_pct,
            "tps": float(perf3["mean_output_tokens_per_second"]) if perf3.get("mean_output_tokens_per_second") is not None else None,
        }
        for key in _index_keys_for_slug(slug):
            prev = by_slug.get(key)
            if prev is None:
                by_slug[key] = row
            else:
                # Keep the stronger indexed row when aliases collide.
                prev_score = float(prev.get("intel") or prev.get("code") or prev.get("tb") or 0.0)
                new_score = float(row.get("intel") or row.get("code") or row.get("tb") or 0.0)
                if new_score >= prev_score:
                    by_slug[key] = row

    meta["scored_count"] = len({str(v.get("raw_slug") or v.get("name") or "") for v in by_slug.values()})
    meta["total_models"] = len(rows)
    meta["ceilings"] = {
        "intel": max_intel,
        "eng": max_eng,
        "code": max_code,
        "agent": max_agent,
        "tb": max_tb,
    }
    return by_slug, meta, None


def _extract_model_slug_from_swe_name(name: str) -> str:
    return extract_public_model_slug(name)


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
            _record_max(scores, slug, val)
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
        _record_max(scores, slug, val)
    return scores, None


def _hf_page_rows(config: str, offset: int, category: str = "overall") -> tuple[list[dict[str, Any]], int]:
    """Fetch one Arena leaderboard page, preferring the category filter."""
    try:
        payload = json.loads(
            _http_get(
                ARENA_FILTER_URL.format(config=config, category=quote(category, safe=""), offset=offset),
                timeout=24.0,
            )
        )
        rows = [r.get("row") or {} for r in (payload.get("rows") or []) if isinstance(r, dict)]
        return rows, int(payload.get("num_rows_total") or 0)
    except Exception:
        payload = json.loads(_http_get(ARENA_ROWS_URL.format(config=config, offset=offset), timeout=24.0))
        rows = []
        for item in payload.get("rows") or []:
            row = item.get("row") if isinstance(item, dict) else None
            if isinstance(row, dict) and str(row.get("category") or "overall") == category:
                rows.append(row)
        return rows, int(payload.get("num_rows_total") or 0)


def _fetch_arena_board(
    config: str,
    field: str,
    category: str = "overall",
) -> tuple[dict[str, float], str | None]:
    scores: dict[str, float] = {}
    try:
        offset = 0
        total = None
        pages = 0
        while pages < 12:
            rows, total_n = _hf_page_rows(config, offset, category)
            if total is None:
                total = total_n
            if not rows:
                break
            for row in rows:
                if str(row.get("category") or "overall") != category:
                    continue
                raw = row.get(field)
                if raw is None:
                    continue
                try:
                    val = float(raw)
                except Exception:
                    continue
                slug = extract_public_model_slug(str(row.get("model_name") or ""))
                _record_max(scores, slug, val)
            offset += 100
            pages += 1
            if total and offset >= total:
                break
            if len(rows) < 100 and not total:
                break
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {str(exc)[:100]}"
    if not scores:
        return {}, f"empty {config}[{category}] leaderboard"
    return scores, None


def _display_label(raw: Any) -> str:
    if isinstance(raw, dict):
        return str(raw.get("label") or raw.get("name") or "")
    return str(raw or "")


def _fetch_terminalbench() -> tuple[dict[str, float], str | None]:
    scores: dict[str, float] = {}
    try:
        page = 1
        total_pages = 1
        while page <= total_pages and page <= 8:
            payload = json.loads(
                _http_post_json(
                    TERMINALBENCH_URL,
                    {
                        "package": TERMINALBENCH_PACKAGE,
                        "name": TERMINALBENCH_BOARD,
                        "page": page,
                        "page_size": 100,
                    },
                    timeout=22.0,
                )
            )
            pag = payload.get("pagination") or {}
            total_pages = int(pag.get("total_pages") or 1)
            for row in payload.get("rows") or []:
                if not isinstance(row, dict):
                    continue
                meta = row.get("metadata") or {}
                if meta.get("is_router"):
                    continue
                metrics = row.get("metrics") or {}
                acc = metrics.get("accuracy")
                if acc is None:
                    continue
                try:
                    val = float(acc)
                except Exception:
                    continue
                slug = extract_public_model_slug(_display_label(meta.get("model_display")))
                _record_max(scores, slug, val)
            page += 1
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {str(exc)[:100]}"
    if not scores:
        return {}, "empty terminal-bench leaderboard"
    return scores, None


def _fetch_bughunt() -> tuple[dict[str, float], str | None]:
    last_err = "unreachable"
    payload: dict[str, Any] | None = None
    for url in BUGHHUNT_URLS:
        try:
            payload = json.loads(_http_get(url, timeout=24.0))
            last_err = ""
            break
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {str(exc)[:100]}"
    if not isinstance(payload, dict):
        return {}, last_err or "invalid benchmark.json"

    scores: dict[str, float] = {}
    for row in payload.get("runs") or []:
        if not isinstance(row, dict) or row.get("superseded"):
            continue
        fixed = row.get("fixed")
        if fixed is None:
            continue
        try:
            val = float(fixed)
        except Exception:
            continue
        names = [str(row.get("model") or ""), str(row.get("model_id") or "")]
        for raw in names:
            if not raw:
                continue
            slug = extract_public_model_slug(raw)
            _record_max(scores, slug, val)
    if not scores:
        return {}, "empty bug-hunt leaderboard"
    return scores, None


def _score_aicodingdaily_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize one AI Coding Daily leaderboard row with missing-project and bias guards."""
    raw_total = row.get("total_score")
    if raw_total is None:
        return None
    try:
        total_raw = float(raw_total)
    except Exception:
        return None
    if total_raw <= 0.0:
        return None

    penalty = max(0.0, float(row.get("consistency_penalty") or 0.0))
    ps = row.get("project_scores") if isinstance(row.get("project_scores"), dict) else {}

    def _pfloat(key: str) -> float | None:
        v = ps.get(key)
        if v is None:
            return None
        try:
            return float(v)
        except Exception:
            return None

    laravel = _pfloat("12-Laravel Code Quality")      # max 10
    react_ts = _pfloat("13-React-TS Code Quality")    # max 10
    python_q = _pfloat("19-Python Code Quality")      # max 20
    speed_opt = _pfloat("23-Improve-Speed")           # max 20 (open-ended, observed max ~16)
    bug_fix = _pfloat("27-Bug Fixing Test")           # max 20
    edge_raw = row.get("edge_case_score")
    try:
        edge_score = float(edge_raw) if edge_raw is not None else None
    except Exception:
        edge_score = None

    # Guard against older models missing a newly-added 20-pt project recorded as 0.0
    # (e.g. GPT-6.2-Astra / DeepSeek-V4.1-Flash-1017 with 27-Bug Fixing Test = 0.0).
    if total_raw >= 45.0:
        if bug_fix is not None and bug_fix <= 0.0:
            bug_fix = None
        if python_q is not None and python_q <= 0.0:
            python_q = None
        if speed_opt is not None and speed_opt <= 0.0:
            speed_opt = None

    components = [
        (laravel, 10.0),
        (react_ts, 10.0),
        (python_q, 20.0),
        (speed_opt, 20.0),
        (bug_fix, 20.0),
        (edge_score, 20.0),
    ]
    tested_sum = sum(v for v, _ in components if v is not None)
    tested_max = sum(mx for v, mx in components if v is not None)
    complete_count = sum(1 for v, _ in components if v is not None)
    if tested_max >= 50.0:
        total_pct = max(0.0, min(100.0, ((tested_sum - penalty) / tested_max) * 100.0))
    else:
        total_pct = max(0.0, min(100.0, total_raw))

    # Reliability multiplier: penalize high cross-run variance smoothly (max -12%)
    rel_mult = 1.0 - min(0.12, penalty / 40.0)

    def _wavg(items: list[tuple[float, float | None, float]]) -> float | None:
        parts = [(w, min(100.0, max(0.0, (val / mx) * 100.0))) for w, val, mx in items if val is not None]
        if not parts:
            return None
        tw = sum(w for w, _ in parts)
        return sum(w * v for w, v in parts) / tw

    # De-biased coding score: emphasizes BugFix + Python + Edge-cases + React-TS over PHP/Laravel
    coding_raw = _wavg([
        (2.5, bug_fix, 20.0),
        (2.0, python_q, 20.0),
        (2.0, edge_score, 20.0),
        (1.5, react_ts, 10.0),
        (1.0, laravel, 10.0),
    ])
    # Agent score: emphasizes 90-min Improve-Speed + Edge-cases + BugFix, scaled by reliability
    agent_raw = _wavg([
        (3.0, speed_opt, 16.0),
        (2.5, edge_score, 20.0),
        (2.0, bug_fix, 20.0),
    ])
    edge_pct = min(100.0, max(0.0, (edge_score / 20.0) * 100.0)) if edge_score is not None else None
    coding_pct = round(max(0.0, min(100.0, (coding_raw if coding_raw is not None else total_pct) * rel_mult)), 2)
    agent_pct = round(max(0.0, min(100.0, (agent_raw if agent_raw is not None else total_pct) * rel_mult)), 2)
    edge_adj = round(max(0.0, min(100.0, edge_pct * rel_mult)), 2) if edge_pct is not None else None

    return {
        "total": round(total_pct, 2),
        "coding": coding_pct,
        "agent": agent_pct,
        "edge": edge_adj,
        "bugfix": round((bug_fix / 20.0) * 100.0, 2) if bug_fix is not None else None,
        "speed_opt": round((speed_opt / 20.0) * 100.0, 2) if speed_opt is not None else None,
        "penalty": round(penalty, 2),
        "complete": complete_count,
        "harness": str(row.get("harness") or "").strip(),
        "effort": str(row.get("effort_level") or "").strip(),
    }


def _fetch_aicodingdaily() -> tuple[dict[str, dict[str, Any]], str | None]:
    """Fetch AI Coding Daily leaderboard via its public HTTP MCP JSON-RPC endpoint."""
    try:
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "free-router-benchmarks", "version": "1.0"},
            },
        }
        _, init_hdrs = _http_post_json_response(AICODINGDAILY_MCP_URL, init_payload, timeout=20.0)
        session_id = init_hdrs.get("mcp-session-id")
        call_hdrs = {"Mcp-Session-Id": session_id} if session_id else None
        call_payload = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "query-leaderboard",
                "arguments": {
                    "limit": 200,
                    "include_project_scores": True,
                    "include_older_models": True,
                },
            },
        }
        raw_resp, _ = _http_post_json_response(
            AICODINGDAILY_MCP_URL,
            call_payload,
            headers=call_hdrs,
            timeout=24.0,
        )
        rpc = _parse_mcp_body(raw_resp)
        result = rpc.get("result") if isinstance(rpc, dict) else None
        if not isinstance(result, dict):
            return {}, "malformed aicodingdaily MCP response"
        board = result.get("structuredContent") if isinstance(result.get("structuredContent"), dict) else None
        if board is None:
            for item in result.get("content") or []:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    board = json.loads(item["text"])
                    break
        rows = (board or {}).get("rows") if isinstance(board, dict) else None
        if not isinstance(rows, list):
            return {}, "empty aicodingdaily rows"
    except Exception as exc:
        return {}, f"{type(exc).__name__}: {str(exc)[:100]}"

    def _rank_key(entry: dict[str, Any]) -> tuple[int, int, float]:
        is_oc = 1 if entry.get("harness", "").lower() == "opencode" else 0
        return (is_oc, int(entry.get("complete") or 0), float(entry.get("total") or 0.0))

    scores: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("model_name") or row.get("model") or "").strip()
        slug = extract_public_model_slug(name)
        if not slug or len(slug) < 3:
            continue
        entry = _score_aicodingdaily_row(row)
        if entry is None:
            continue
        keys = _index_keys_for_slug(slug)
        if slug.startswith(("opus-", "sonnet-", "haiku-", "fable-")):
            alias = f"claude-{slug}"
            if alias not in keys:
                keys.append(alias)
        for key in keys:
            prev = scores.get(key)
            if prev is None or _rank_key(entry) > _rank_key(prev):
                scores[key] = entry
    if not scores:
        return {}, "empty aicodingdaily leaderboard"
    return scores, None


def _cache_has_sources(existing: dict[str, Any]) -> bool:
    return bool(
        existing.get("aa_models")
        or existing.get("swebench")
        or existing.get("aider")
        or existing.get("arena_text")
        or existing.get("arena_coding")
        or existing.get("arena_hard")
        or existing.get("arena_webdev")
        or existing.get("arena_agent")
        or existing.get("arena_vision")
        or existing.get("terminalbench")
        or existing.get("bughunt")
        or existing.get("aicodingdaily")
    )


def refresh_public_benchmarks(*, force: bool = False, path: Path = CACHE_PATH) -> dict[str, Any]:
    """Load cached public benchmarks, refreshing from live sources if expired or forced."""
    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    now = time.time()
    fetched_ts = _safe_float(existing.get('fetched_epoch'), 0.0)
    if not force and existing and (now - fetched_ts) < CACHE_TTL_S and _cache_has_sources(existing):
        return existing

    aa_key = _load_aa_api_key()
    with ThreadPoolExecutor(max_workers=6) as pool:
        f_aa = pool.submit(_fetch_artificial_analysis, aa_key)
        f_swe = pool.submit(_fetch_swebench)
        f_aid = pool.submit(_fetch_aider)
        f_txt = pool.submit(_fetch_arena_board, "text_style_control", "rating", "overall")
        f_cod = pool.submit(_fetch_arena_board, "text_style_control", "rating", "coding")
        f_hrd = pool.submit(_fetch_arena_board, "text_style_control", "rating", "hard_prompts")
        f_web = pool.submit(_fetch_arena_board, "webdev", "rating", "overall")
        f_agt = pool.submit(_fetch_arena_board, "agent", "score", "overall")
        f_vis = pool.submit(_fetch_arena_board, "vision_style_control", "rating", "overall")
        f_tb = pool.submit(_fetch_terminalbench)
        f_bh = pool.submit(_fetch_bughunt)
        f_acd = pool.submit(_fetch_aicodingdaily)
        aa_models, aa_meta, aa_err = f_aa.result()
        swe_scores, swe_err = f_swe.result()
        aider_scores, aider_err = f_aid.result()
        arena_text, arena_text_err = f_txt.result()
        arena_coding, arena_coding_err = f_cod.result()
        arena_hard, arena_hard_err = f_hrd.result()
        arena_webdev, arena_webdev_err = f_web.result()
        arena_agent, arena_agent_err = f_agt.result()
        arena_vision, arena_vision_err = f_vis.result()
        tb_scores, tb_err = f_tb.result()
        bh_scores, bh_err = f_bh.result()
        acd_scores, acd_err = f_acd.result()

    # Keep previous data per source if a transient network glitch happened
    merged = {
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "fetched_epoch": round(now, 1),
        "aa_meta": aa_meta if aa_models else existing.get("aa_meta", aa_meta),
        "aa_models": aa_models if aa_models else existing.get("aa_models", {}),
        "swebench": swe_scores if swe_scores else existing.get("swebench", {}),
        "aider": aider_scores if aider_scores else existing.get("aider", {}),
        "arena_text": arena_text if arena_text else existing.get("arena_text", {}),
        "arena_coding": arena_coding if arena_coding else existing.get("arena_coding", {}),
        "arena_hard": arena_hard if arena_hard else existing.get("arena_hard", {}),
        "arena_webdev": arena_webdev if arena_webdev else existing.get("arena_webdev", {}),
        "arena_agent": arena_agent if arena_agent else existing.get("arena_agent", {}),
        "arena_vision": arena_vision if arena_vision else existing.get("arena_vision", {}),
        "terminalbench": tb_scores if tb_scores else existing.get("terminalbench", {}),
        "bughunt": bh_scores if bh_scores else existing.get("bughunt", {}),
        "aicodingdaily": acd_scores if acd_scores else existing.get("aicodingdaily", {}),
        "errors": {
            k: v
            for k, v in (
                ("artificial_analysis", aa_err),
                ("swebench", swe_err),
                ("aider", aider_err),
                ("arena_text", arena_text_err),
                ("arena_coding", arena_coding_err),
                ("arena_hard", arena_hard_err),
                ("arena_webdev", arena_webdev_err),
                ("arena_agent", arena_agent_err),
                ("arena_vision", arena_vision_err),
                ("terminalbench", tb_err),
                ("bughunt", bh_err),
                ("aicodingdaily", acd_err),
            )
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
        for key in _index_keys_for_slug(seed):
            if key not in cands:
                cands.append(key)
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


def _norm_ratio(val: float, ceiling: float, floor: float = 0.0) -> float:
    span = max(float(ceiling) - float(floor), 1e-6)
    return min(1.0, max(0.0, (float(val) - float(floor)) / span))


def _map_bounds(mapping: dict[str, float], *, default_min: float, default_max: float) -> tuple[float, float]:
    if not mapping:
        return default_min, default_max
    vals = [float(v) for v in mapping.values()]
    return min(vals), max(max(vals), default_max)


def lookup_public_scores(
    labels: list[str],
    cache: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute normalized `[0.0, 1.0]` public benchmark profiles for all given labels."""
    data = cache if cache is not None else refresh_public_benchmarks(force=False)
    aa_models: dict[str, dict[str, Any]] = data.get("aa_models") or {}
    aa_ceil = (data.get("aa_meta") or {}).get("ceilings") or {}
    max_intel = max(40.0, _safe_float(aa_ceil.get("intel"), 60.0))
    max_eng = max(40.0, _safe_float(aa_ceil.get("eng"), 60.0))
    max_code = max(40.0, _safe_float(aa_ceil.get("code"), 60.0))
    max_agent = max(40.0, _safe_float(aa_ceil.get("agent"), 60.0))

    swe_map: dict[str, float] = data.get("swebench") or {}
    max_swe = max([75.0, *[float(v) for v in swe_map.values()]]) if swe_map else 80.0
    aider_map: dict[str, float] = data.get("aider") or {}
    max_aider = max([75.0, *[float(v) for v in aider_map.values()]]) if aider_map else 85.0

    arena_text: dict[str, float] = data.get("arena_text") or {}
    arena_coding: dict[str, float] = data.get("arena_coding") or {}
    arena_hard: dict[str, float] = data.get("arena_hard") or {}
    arena_web: dict[str, float] = data.get("arena_webdev") or {}
    arena_agent: dict[str, float] = data.get("arena_agent") or {}
    arena_vision: dict[str, float] = data.get("arena_vision") or {}
    text_min, text_max = _map_bounds(arena_text, default_min=1000.0, default_max=1500.0)
    coding_min, coding_max = _map_bounds(arena_coding, default_min=1000.0, default_max=1550.0)
    hard_min, hard_max = _map_bounds(arena_hard, default_min=1000.0, default_max=1550.0)
    web_min, web_max = _map_bounds(arena_web, default_min=1000.0, default_max=1800.0)
    agent_min, agent_max = _map_bounds(arena_agent, default_min=-0.30, default_max=0.35)
    vis_min, vis_max = _map_bounds(arena_vision, default_min=1000.0, default_max=1500.0)

    tb_map: dict[str, float] = data.get("terminalbench") or {}
    max_tb = max([40.0, *[float(v) for v in tb_map.values()]]) if tb_map else 70.0
    bh_map: dict[str, float] = data.get("bughunt") or {}
    max_bh = max([40.0, *[float(v) for v in bh_map.values()]]) if bh_map else 65.0
    acd_map: dict[str, dict[str, Any]] = data.get("aicodingdaily") or {}
    max_acd_total = max([85.0, *[float(r.get("total") or 0.0) for r in acd_map.values() if isinstance(r, dict)]]) if acd_map else 95.0
    max_acd_code = max([85.0, *[float(r.get("coding") or 0.0) for r in acd_map.values() if isinstance(r, dict)]]) if acd_map else 95.0
    max_acd_agent = max([80.0, *[float(r.get("agent") or 0.0) for r in acd_map.values() if isinstance(r, dict)]]) if acd_map else 95.0
    max_acd_edge = max([85.0, *[float(r.get("edge") or 0.0) for r in acd_map.values() if isinstance(r, dict) and r.get("edge") is not None]]) if acd_map else 100.0

    try:
        import opencode_catalog as _oc_cat
        canonical_map = _oc_cat.get_canonical_id_map()
    except Exception:
        canonical_map = {}

    raw_matched: dict[str, dict[str, Any]] = {}
    matched_gen_vals: list[float] = []
    matched_code_vals: list[float] = []
    matched_reason_vals: list[float] = []
    matched_vis_vals: list[float] = []

    for lbl in labels:
        cands = _candidate_slugs_for_label(lbl, canonical_map=canonical_map)
        aa_slug, aa_row = _lookup_dict(cands, aa_models)
        swe_slug, swe_val = _lookup_dict(cands, swe_map)
        aid_slug, aid_val = _lookup_dict(cands, aider_map)
        txt_slug, txt_val = _lookup_dict(cands, arena_text)
        acode_slug, acode_val = _lookup_dict(cands, arena_coding)
        ahard_slug, ahard_val = _lookup_dict(cands, arena_hard)
        web_slug, web_val = _lookup_dict(cands, arena_web)
        agt_slug, agt_val = _lookup_dict(cands, arena_agent)
        vis_slug, vis_val = _lookup_dict(cands, arena_vision)
        tb_slug, tb_val = _lookup_dict(cands, tb_map)
        bh_slug, bh_val = _lookup_dict(cands, bh_map)
        acd_slug, acd_row = _lookup_dict(cands, acd_map)

        sources: list[str] = []
        gen_parts: list[tuple[float, float]] = []
        code_parts: list[tuple[float, float]] = []
        agent_parts: list[tuple[float, float]] = []
        reason_parts: list[tuple[float, float]] = []

        if isinstance(aa_row, dict):
            sources.append(f"AA:{aa_slug}")
            if aa_row.get("intel") is not None:
                v = min(1.0, float(aa_row["intel"]) / max_intel)
                gen_parts.append((0.45, v))
                code_parts.append((0.12, v))
                agent_parts.append((0.10, v))
                reason_parts.append((0.48, v))
            if aa_row.get("eng") is not None:
                v = min(1.0, float(aa_row["eng"]) / max_eng)
                gen_parts.append((0.12, v))
                code_parts.append((0.18, v))
                agent_parts.append((0.16, v))
                reason_parts.append((0.22, v))
            if aa_row.get("code") is not None:
                v = min(1.0, float(aa_row["code"]) / max_code)
                code_parts.append((0.20, v))
            if aa_row.get("agent") is not None:
                v = min(1.0, float(aa_row["agent"]) / max_agent)
                agent_parts.append((0.38, v))
            if tb_val is None and aa_row.get("tb") is not None:
                tb_val = float(aa_row["tb"])
                tb_slug = aa_slug
                sources.append(f"AA-TB:{aa_slug}")

        if swe_val is not None:
            sources.append(f"SWE:{swe_slug}")
            v = min(1.0, float(swe_val) / max_swe)
            code_parts.append((0.40, v))
            agent_parts.append((0.26, v))
            gen_parts.append((0.10, v))

        if aid_val is not None:
            sources.append(f"Aider:{aid_slug}")
            v = min(1.0, float(aid_val) / max_aider)
            code_parts.append((0.28, v))
            gen_parts.append((0.08, v))

        if txt_val is not None:
            sources.append(f"Arena:{txt_slug}")
            v = _norm_ratio(float(txt_val), text_max, text_min)
            gen_parts.append((0.40, v))
            reason_parts.append((0.18, v))

        if acode_val is not None:
            sources.append(f"ArenaCode:{acode_slug}")
            v = _norm_ratio(float(acode_val), coding_max, coding_min)
            code_parts.append((0.38, v))
            reason_parts.append((0.15, v))

        if ahard_val is not None:
            sources.append(f"ArenaHard:{ahard_slug}")
            v = _norm_ratio(float(ahard_val), hard_max, hard_min)
            gen_parts.append((0.25, v))
            reason_parts.append((0.45, v))

        if web_val is not None:
            sources.append(f"CodeArena:{web_slug}")
            v = _norm_ratio(float(web_val), web_max, web_min)
            code_parts.append((0.28, v))

        if agt_val is not None:
            sources.append(f"AgentArena:{agt_slug}")
            v = _norm_ratio(float(agt_val), agent_max, agent_min)
            agent_parts.append((0.38, v))

        if vis_val is not None:
            sources.append(f"VisionArena:{vis_slug}")

        if tb_val is not None:
            if not any(s.startswith("AA-TB:") for s in sources):
                sources.append(f"TB:{tb_slug}")
            v = min(1.0, float(tb_val) / max_tb)
            agent_parts.append((0.42, v))
            code_parts.append((0.20, v))

        if bh_val is not None:
            sources.append(f"BugHunt:{bh_slug}")
            v = min(1.0, float(bh_val) / max_bh)
            code_parts.append((0.50, v))
            agent_parts.append((0.22, v))
            gen_parts.append((0.10, v))
            reason_parts.append((0.15, v))

        if isinstance(acd_row, dict):
            sources.append(f"ACD:{acd_slug}")
            if acd_row.get("total") is not None:
                gen_parts.append((0.10, min(1.0, float(acd_row["total"]) / max_acd_total)))
            if acd_row.get("coding") is not None:
                code_parts.append((0.28, min(1.0, float(acd_row["coding"]) / max_acd_code)))
            if acd_row.get("agent") is not None:
                agent_parts.append((0.30, min(1.0, float(acd_row["agent"]) / max_acd_agent)))
            if acd_row.get("edge") is not None:
                reason_parts.append((0.20, min(1.0, float(acd_row["edge"]) / max_acd_edge)))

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
        p_reason = _blend(reason_parts)
        if p_reason is None:
            p_reason = p_gen
        if vis_val is not None:
            v_vis = _norm_ratio(float(vis_val), vis_max, vis_min)
            p_vis = round(0.80 * v_vis + 0.20 * (p_gen if p_gen is not None else v_vis), 4)
        else:
            p_vis = p_gen

        if p_gen is not None:
            matched_gen_vals.append(p_gen)
        if p_code is not None:
            matched_code_vals.append(p_code)
        if p_reason is not None:
            matched_reason_vals.append(p_reason)
        if vis_val is not None and p_vis is not None:
            matched_vis_vals.append(p_vis)

        raw_matched[lbl] = {
            "matched": bool(sources),
            "sources": sources,
            "pub_general": p_gen,
            "pub_coding": p_code,
            "pub_agent": p_agent,
            "pub_reasoning": p_reason,
            "pub_vision": p_vis,
            "aa_intel": aa_row.get("intel") if isinstance(aa_row, dict) else None,
            "aa_eng": aa_row.get("eng") if isinstance(aa_row, dict) else None,
            "aa_code": aa_row.get("code") if isinstance(aa_row, dict) else None,
            "aa_agent": aa_row.get("agent") if isinstance(aa_row, dict) else None,
            "swe_pct": swe_val,
            "aider_pct": aid_val,
            "arena_text": txt_val,
            "arena_coding": acode_val,
            "arena_hard": ahard_val,
            "arena_webdev": web_val,
            "arena_agent": agt_val,
            "arena_vision": vis_val,
            "tb_pct": tb_val,
            "bughunt_fixed": bh_val,
            "acd_total": acd_row.get("total") if isinstance(acd_row, dict) else None,
            "acd_coding": acd_row.get("coding") if isinstance(acd_row, dict) else None,
            "acd_agent": acd_row.get("agent") if isinstance(acd_row, dict) else None,
            "acd_edge": acd_row.get("edge") if isinstance(acd_row, dict) else None,
            "acd_penalty": acd_row.get("penalty") if isinstance(acd_row, dict) else None,
            "acd_harness": acd_row.get("harness") if isinstance(acd_row, dict) else None,
        }

    # Conservative neutral prior = median of matched models capped at 0.50
    # so unmatched models never artificially outrank proven strong models.
    neutral_gen = min(0.50, round(statistics.median(matched_gen_vals), 4)) if matched_gen_vals else 0.50
    neutral_code = min(0.50, round(statistics.median(matched_code_vals), 4)) if matched_code_vals else neutral_gen
    neutral_reason = min(0.50, round(statistics.median(matched_reason_vals), 4)) if matched_reason_vals else neutral_gen
    neutral_vis = min(0.50, round(statistics.median(matched_vis_vals), 4)) if matched_vis_vals else neutral_gen

    for lbl, row in raw_matched.items():
        if row["pub_general"] is None:
            row["pub_general"] = neutral_gen
        if row["pub_coding"] is None:
            row["pub_coding"] = neutral_code
        if row["pub_agent"] is None:
            row["pub_agent"] = neutral_code
        if row["pub_reasoning"] is None:
            row["pub_reasoning"] = neutral_reason
        if row["pub_vision"] is None:
            row["pub_vision"] = neutral_vis
        for key in ("pub_general", "pub_coding", "pub_agent", "pub_reasoning", "pub_vision"):
            row[key] = min(1.0, max(0.0, float(row[key])))
    return raw_matched


def _is_active_free_model(
    pname: str,
    mid: str,
    *,
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> bool:
    return common.is_free_provider_model(
        pname, mid, oc_provider=oc_provider, model_meta=model_meta
    )


def _collect_active_free_labels(opencode_data: dict[str, Any]) -> list[str]:
    labels: list[str] = []
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        if not isinstance(pdata, dict):
            continue
        for mid, mdata in (pdata.get("models") or {}).items():
            if isinstance(mdata, dict) and mdata.get("status") == "deprecated":
                continue
            if not _is_active_free_model(
                pname,
                mid,
                oc_provider=pdata,
                model_meta=mdata if isinstance(mdata, dict) else None,
            ):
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
    print(
        f"  Arena txt/cod/hrd/w/a/v  : "
        f"{len(cache.get('arena_text') or {})}/{len(cache.get('arena_coding') or {})}/"
        f"{len(cache.get('arena_hard') or {})}/{len(cache.get('arena_webdev') or {})}/"
        f"{len(cache.get('arena_agent') or {})}/{len(cache.get('arena_vision') or {})}"
    )
    print(f"  Terminal-Bench 4.1       : {len(cache.get('terminalbench') or {})} model entries")
    print(f"  Bug Hunt Bench           : {len(cache.get('bughunt') or {})} model entries")
    print(f"  AI Coding Daily          : {len(cache.get('aicodingdaily') or {})} model entries")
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
    print(
        f"  {'Model':<46} {'AA-II':>5} {'SWE':>5} {'Aider':>5} {'Arena':>6} "
        f"{'TB':>5} {'Bugs':>5} {'ACD':>5} {'PubCode':>7} {'Sources'}"
    )
    for lbl, r in matched:
        ii = f"{r['aa_intel']:.0f}" if r["aa_intel"] is not None else "-"
        sw = f"{r['swe_pct']:.0f}%" if r["swe_pct"] is not None else "-"
        ai = f"{r['aider_pct']:.0f}%" if r["aider_pct"] is not None else "-"
        ar = f"{r['arena_text']:.0f}" if r.get("arena_text") is not None else "-"
        tb = f"{r['tb_pct']:.0f}%" if r.get("tb_pct") is not None else "-"
        bh = f"{r['bughunt_fixed']:.0f}" if r.get("bughunt_fixed") is not None else "-"
        acd = f"{r['acd_total']:.0f}" if r.get("acd_total") is not None else "-"
        print(
            f"  {lbl:<46} {ii:>5} {sw:>5} {ai:>5} {ar:>6} {tb:>5} {bh:>5} {acd:>5} "
            f"{r['pub_coding']*100:6.1f}% {', '.join(r['sources'])}"
        )
    return 0
