#!/usr/bin/env python3
"""Zero-dependency stdio MCP server for the local multi-provider free-model router.
Supports:
  - DEEPSEEK_BACKEND=openai: smart-routes across configured free OpenAI-compatible
    providers/models (DeepSeek, Muse, Savant, Qwen, GLM, Nemotron, etc.) with
    RPM/RPD caps and automatic cooldowns.
  - DEEPSEEK_BACKEND=opencode: runs autonomous tasks via local `opencode run`.
"""

from __future__ import annotations

import atexit
import errno
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
import http.client
import ssl
import urllib.error
import urllib.parse
import urllib.request
import urllib
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import common  # noqa: E402
import quota as quota_tracker  # noqa: E402
import router as smart_router  # noqa: E402
import ledger as task_ledger  # noqa: E402

_ORIG_URLOPEN = urllib.request.urlopen

_DS_AUTOCONFIG_CACHE = None


def _ds_autoconfig():
    """Lazily import and cache the autoconfig module (keeps MCP startup light)."""
    global _DS_AUTOCONFIG_CACHE
    if _DS_AUTOCONFIG_CACHE is None:
        import autoconfig as _mod

        _DS_AUTOCONFIG_CACHE = _mod
    return _DS_AUTOCONFIG_CACHE


def __getattr__(name):
    if name == "ds_autoconfig":
        return _ds_autoconfig()
    if name in ("subprocess", "shutil", "urllib"):
        import importlib

        mod = importlib.import_module(name)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class _HTTPConnectionPool:
    def __init__(self, max_per_host: int = 8, idle_ttl_s: float = 60.0) -> None:
        self.max_per_host = max_per_host
        self.idle_ttl_s = idle_ttl_s
        self._lock = threading.Lock()
        self._idle: dict[tuple, list[tuple]] = {}

    def acquire(self, scheme: str, host: str, port: int, timeout: float):
        key = (scheme, host, port)
        now = time.monotonic()
        with self._lock:
            lst = self._idle.get(key, [])
            fresh: list[tuple] = []
            for conn, ts in lst:
                if now - ts <= self.idle_ttl_s:
                    fresh.append((conn, ts))
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass
            self._idle[key] = fresh
            if fresh:
                conn, _ = fresh.pop()
                self._idle[key] = fresh
                try:
                    conn.timeout = timeout
                except Exception:
                    pass
                return conn, True
        if scheme == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        return conn, False

    def release(self, key: tuple, conn, *, close: bool = False) -> None:
        if close:
            try:
                conn.close()
            except Exception:
                pass
            return
        with self._lock:
            lst = self._idle.setdefault(key, [])
            if len(lst) < self.max_per_host:
                lst.append((conn, time.monotonic()))
            else:
                try:
                    conn.close()
                except Exception:
                    pass


class _PooledHTTPResponse:
    def __init__(self, pool: _HTTPConnectionPool, key: tuple, conn, response, reused: bool) -> None:
        self._pool = pool
        self._key = key
        self._conn = conn
        self._response = response
        self._reused = reused

    @property
    def status(self):
        return self._response.status

    @property
    def headers(self):
        return self._response.headers

    @property
    def fp(self):
        return self._response.fp

    def read(self, amt: int = -1):
        return self._response.read(amt)

    def readline(self, limit: int = -1):
        return self._response.readline(limit)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        close = exc_type is not None
        try:
            if not close:
                try:
                    leftover = self._response.read()
                except Exception:
                    leftover = b"\x01"
                conn_close = False
                try:
                    if str(self._response.headers.get("Connection", "")).lower() == "close":
                        conn_close = True
                except Exception:
                    pass
                if conn_close or leftover != b"":
                    close = True
        except Exception:
            close = True
        self._pool.release(self._key, self._conn, close=close)
        try:
            if close:
                try:
                    self._response.close()
                except Exception:
                    pass
        except Exception:
            pass
        return False


_HTTP_POOL = _HTTPConnectionPool(max_per_host=8, idle_ttl_s=60.0)


def _pooled_urlopen(req, timeout=...):
    # test monkeypatch delegation
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    original_req = req
    if not isinstance(req, urllib.request.Request):
        req = urllib.request.Request(req)
    parsed = urllib.parse.urlsplit(req.full_url)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    # proxy handling
    try:
        proxies = urllib.request.getproxies()
    except Exception:
        proxies = {}
    try:
        bypass = urllib.request.proxy_bypass(host) if host else True
    except Exception:
        bypass = True
    if proxies and not bypass:
        return _ORIG_URLOPEN(original_req, timeout=timeout)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    headers = {}
    for k, v in (getattr(req, "headers", {}) or {}).items():
        headers[k] = v
    lower_keys = {k.lower() for k in headers}
    if "host" not in lower_keys and host:
        headers["Host"] = host if port in (80, 443) else f"{host}:{port}"
    method = req.get_method() if hasattr(req, "get_method") else "GET"
    body = getattr(req, "data", None)
    key = (scheme, host, port)
    for attempt in range(2):
        conn, reused = _HTTP_POOL.acquire(scheme, host, port, timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError):
            try:
                conn.close()
            except Exception:
                pass
            if reused and attempt == 0:
                continue
            raise
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise
        if resp.status >= 400:
            try:
                conn.close()
            except Exception:
                pass
            raise urllib.error.HTTPError(req.full_url, resp.status, resp.reason, resp.headers, resp)
        return _PooledHTTPResponse(_HTTP_POOL, key, conn, resp, reused)
    raise RuntimeError("pooled urlopen failed")

class LLMCallError(RuntimeError):
    def __init__(self, message: str, *, status_code: int | None = None, kind: str | None = None, retry_after_s: float | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.kind = kind
        self.retry_after_s = retry_after_s


ENV_PATH = Path.home() / ".gemini" / "config" / "free-router.env"
_ENV_FILE_KEY_RE = re.compile(r"^(?:DEEPSEEK|OPENCODE)_[A-Z0-9_]+$")
_OS_ENV_DYNAMIC_RE = re.compile(
    r"^DEEPSEEK_(?:[A-Z0-9_]+_(?:RPM|PRIMARY_RPD|HARD_RPD|MAX_TPM|CONCURRENCY)|(?:[A-Z0-9_]+_)?(?:REASONING_EFFORT|MAX_TIMEOUT|MAX_FALLBACK_ATTEMPTS))$"
)
_EXTERNAL_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)
_CRITIC_VERDICT_RE = re.compile(r"\[VERDICT:\s*(PASS|CHANGES_REQUESTED)\s*\]", re.IGNORECASE)


def _redact_secrets_for_external(
    messages: list[dict],
    cfg: dict | None = None,
) -> tuple[list[dict], int]:
    """Return a copy of *messages* with high-confidence live secrets redacted for cloud providers."""
    live_keys: list[str] = []
    if isinstance(cfg, dict):
        for k, v in cfg.items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            if not k.endswith("_API_KEY"):
                continue
            val = v.strip()
            if len(val) < 16 or val.startswith("__YOUR_") or val.upper().startswith("REPLACE_"):
                continue
            live_keys.append(val)
    live_keys.sort(key=len, reverse=True)

    redactions = 0

    def _scrub_str(text: str) -> str:
        nonlocal redactions
        out = text
        for pat in _EXTERNAL_SECRET_PATTERNS:
            out, n = pat.subn("[REDACTED_SECRET]", out)
            redactions += n
        for key in live_keys:
            if key in out:
                cnt = out.count(key)
                out = out.replace(key, "[REDACTED_SECRET]")
                redactions += cnt
        return out

    cleaned: list[dict] = []
    for msg in messages:
        if not isinstance(msg, dict):
            cleaned.append(msg)
            continue
        item = dict(msg)
        content = item.get("content")
        if isinstance(content, str):
            item["content"] = _scrub_str(content)
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    p2 = dict(part)
                    p2["text"] = _scrub_str(p2["text"])
                    new_parts.append(p2)
                else:
                    new_parts.append(part)
            item["content"] = new_parts
        cleaned.append(item)
    return cleaned, redactions


def _redact_text_for_external(text: str, cfg: dict | None = None) -> tuple[str, int]:
    cleaned, n = _redact_secrets_for_external([{"role": "user", "content": text}], cfg=cfg)
    out = ""
    if cleaned and isinstance(cleaned[0], dict):
        content = cleaned[0].get("content")
        if isinstance(content, str):
            out = content
        else:
            out = text
    return out, n


def _is_local_opencode_target(model_label: str) -> bool:
    try:
        prov = smart_router.provider_from_label(model_label)
    except Exception:
        prov = (str(model_label).split("/", 1)[0].strip().lower() if "/" in str(model_label) else str(model_label).strip().lower())
    try:
        providers = smart_router._load_opencode_providers()
    except Exception:
        providers = {}
    try:
        entry = providers.get(prov) if isinstance(providers, dict) else None
        base_url = ((entry or {}).get("options") or {}).get("baseURL") if isinstance(entry, dict) else None
        base_url = base_url or ""
    except Exception:
        base_url = ""
    if str(base_url).strip():
        return bool(common.is_local_url(str(base_url)))
    return prov in common.LOCAL_FREE_PROVIDERS


_RESPONSE_CACHE_LOCK = threading.Lock()
# key -> (created_at_monotonic, text, model_label)
_RESPONSE_CACHE: dict[str, tuple[float, str, str]] = {}
# key -> (done_event, result_box {"text": str, "model": str})
_INFLIGHT_REQUESTS: dict[str, tuple[threading.Event, dict[str, Any]]] = {}
_RESPONSE_CACHE_MAX = 64


def clear_response_cache() -> None:
    """Drop all cached LLM responses (used by tests and `/reset`-style flows)."""
    with _RESPONSE_CACHE_LOCK:
        _RESPONSE_CACHE.clear()


def _record_ledger_safe(task_id: str, role: str, attempts: list[dict], outcome: str, **kwargs) -> None:
    """Best-effort task ledger write; never let ledger failures break a tool call."""
    try:
        lp, lkp = task_ledger.resolve_paths(smart_router.STATE_PATH)
        task_ledger.record_task(
            task_id,
            role,
            attempts,
            outcome,
            ledger_path=lp,
            lock_path=lkp,
            **kwargs,
        )
    except Exception:
        pass


def _parse_critic_verdict(reply: str) -> str | None:
    """Extract PASS or CHANGES_REQUESTED from a critic review reply, or None."""
    if not isinstance(reply, str) or not reply:
        return None
    matches = _CRITIC_VERDICT_RE.findall(reply)
    if not matches:
        return None
    return matches[-1].upper()
OPENCODE_JSON_PATH = Path.home() / ".config" / "opencode" / "opencode.json"
MAX_CONTEXT_BYTES_HTTP = 250_000
MAX_CONTEXT_BYTES_MEGA = 1_600_000
MAX_CONTEXT_BYTES_CLI = 250_000


def _is_placeholder_key(val: str) -> bool:
    return _ds_autoconfig().is_placeholder_key(val)


def _match_provider_alias(hint: str) -> str | None:
    return _ds_autoconfig().match_provider_alias(hint)


def discover_local_provider_keys() -> dict[str, str]:
    """Auto-discover local API keys across env, opencode.json, auth.json, free-router.env, dsh, BYOK, and codex."""
    return _ds_autoconfig().discover_local_api_keys(include_meta=True, probe_local=False)


_DEFAULT_DISCOVER_LOCAL_PROVIDER_KEYS = discover_local_provider_keys
_DISCOVERED_KEYS_CACHE: tuple[tuple, dict[str, str]] | None = None
_LOAD_CONFIG_CACHE: tuple[tuple, dict] | None = None


def _discovery_cache_key() -> tuple:
    """Cheap mtime/size/env fingerprint for config and key-discovery caches."""
    stat_parts = []
    for p in (
        ENV_PATH,
        OPENCODE_JSON_PATH,
        Path.home() / ".config" / "opencode" / "auth.json",
        Path.home() / ".codex" / "auth.json",
        Path.home() / ".dsh" / ".credentials.yaml",
    ):
        try:
            st = p.stat()
            stat_parts.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            stat_parts.append((str(p), None, None))
    env_parts = tuple(
        sorted(
            (k, v)
            for k, v in os.environ.items()
            if any(tok in k.upper() for tok in ("KEY", "TOKEN", "DEEPSEEK", "OPENCODE", "FREE_ROUTER", "ANTHROPIC", "INFERAFT"))
        )
    )
    return (tuple(stat_parts), env_parts)


def _cached_discover_local_provider_keys() -> dict[str, str]:
    """Reuse discovered keys within a request unless relevant files/env changed (or function was patched)."""
    global _DISCOVERED_KEYS_CACHE
    if discover_local_provider_keys is not _DEFAULT_DISCOVER_LOCAL_PROVIDER_KEYS:
        return dict(discover_local_provider_keys())
    key = _discovery_cache_key()
    if _DISCOVERED_KEYS_CACHE is not None and _DISCOVERED_KEYS_CACHE[0] == key:
        return dict(_DISCOVERED_KEYS_CACHE[1])
    result = dict(discover_local_provider_keys())
    _DISCOVERED_KEYS_CACHE = (key, result)
    return dict(result)


def resolve_dsh_credential(ref_name: str) -> str:
    cred_path = Path.home() / ".dsh" / ".credentials.yaml"
    if not cred_path.is_file():
        return ""
    pattern = re.compile(rf"^\s*{re.escape(ref_name)}:\s*(\S+)\s*$", re.MULTILINE)
    match = pattern.search(cred_path.read_text(encoding="utf-8", errors="replace"))
    return match.group(1).strip().strip('"').strip("'") if match else ""


_OPENCODE_PROVIDERS_CACHE: tuple[tuple[str, int, int] | None, dict] | None = None


def load_opencode_providers() -> dict:
    global _OPENCODE_PROVIDERS_CACHE
    try:
        st = OPENCODE_JSON_PATH.stat()
        cache_key: tuple[str, int, int] | None = (str(OPENCODE_JSON_PATH), st.st_mtime_ns, st.st_size)
    except OSError:
        cache_key = None
    if _OPENCODE_PROVIDERS_CACHE is not None and _OPENCODE_PROVIDERS_CACHE[0] == cache_key:
        cached = _OPENCODE_PROVIDERS_CACHE[1]
        return {k: (dict(v) if isinstance(v, dict) else v) for k, v in cached.items()}
    providers: dict = {}
    if cache_key is not None:
        try:
            data = json.loads(OPENCODE_JSON_PATH.read_text(encoding="utf-8", errors="replace"))
            providers = data.get("provider") or {}
        except Exception:
            providers = {}
    _OPENCODE_PROVIDERS_CACHE = (cache_key, providers)
    return {k: (dict(v) if isinstance(v, dict) else v) for k, v in providers.items()}


ZERO_COST_FREE_ONLY_PROVIDERS = common.ZERO_COST_FREE_ONLY_PROVIDERS
ZERO_COST_FREE_ONLY_HOSTS = common.ZERO_COST_FREE_ONLY_HOSTS
OPENROUTER_DEFAULT_PAID_ALLOWLIST = common.OPENROUTER_DEFAULT_PAID_ALLOWLIST
OPENCODE_GO_DEFAULT_ALLOWLIST = common.OPENCODE_GO_DEFAULT_ALLOWLIST


_SRC_DIR = Path(__file__).resolve().parent
_STARTUP_SRC_MTIMES: dict[str, float] = {}
for _py_file in _SRC_DIR.glob("*.py"):
    try:
        _STARTUP_SRC_MTIMES[_py_file.name] = _py_file.stat().st_mtime
    except OSError:
        pass
_WARNED_SRC_DRIFT: dict[str, float] = {}

_ACTIVE_CHILD_PROCS: set[subprocess.Popen] = set()
_ACTIVE_CHILD_LOCK = threading.Lock()

_HEADLESS_SAFE_ENV_KEYS = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TERM",
    "TMPDIR", "TMP", "TEMP", "TZ", "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    "COLORTERM", "NO_COLOR", "FORCE_COLOR", "EDITOR", "VISUAL", "CI",
    "OPENROUTER_API_KEY", "INFRON_API_KEY", "INFERAFT_API_KEY", "GROQ_API_KEY",
    "APINEX_API_KEY", "TOKENLAB_API_KEY", "ROUTEWAY_API_KEY", "CHEAPLLM_API_KEY",
})
_HEADLESS_SAFE_ENV_PREFIXES = ("LC_", "SSL_", "OPENCODE_", "DEEPSEEK_", "FREE_ROUTER_", "RTK_")


def _check_source_drift() -> None:
    """Warn once per updated source file when on-disk code is newer than MCP process startup."""
    for name, start_mtime in list(_STARTUP_SRC_MTIMES.items()):
        try:
            cur_mtime = (_SRC_DIR / name).stat().st_mtime
        except OSError:
            continue
        if cur_mtime > start_mtime + 0.01 and _WARNED_SRC_DRIFT.get(name) != cur_mtime:
            _WARNED_SRC_DRIFT[name] = cur_mtime
            sys.stderr.write(
                f"[free-router] WARN: {_SRC_DIR / name} changed on disk since MCP server startup; "
                "restart free-router MCP to load updated code.\n"
            )
            sys.stderr.flush()


def _build_headless_opencode_env(cfg: dict | None, iso_data: str, iso_state: str, iso_config: str | None = None) -> dict[str, str]:
    """Build a minimal allowlisted environment for headless OpenCode workers (no unrelated host secrets)."""
    child_env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in _HEADLESS_SAFE_ENV_KEYS or k.startswith(_HEADLESS_SAFE_ENV_PREFIXES):
            child_env[k] = v
    child_env["OPENCODE_HEADLESS_WORKER"] = "1"
    child_env["XDG_DATA_HOME"] = iso_data
    child_env["XDG_STATE_HOME"] = iso_state
    go_key = str((cfg or {}).get("OPENCODE_GO_API_KEY") or "").strip()
    if go_key and not _is_placeholder_key(go_key) and not child_env.get("OPENCODE_API_KEY"):
        child_env["OPENCODE_API_KEY"] = go_key
    if iso_config is not None:
        try:
            os.makedirs(iso_config, mode=0o700, exist_ok=True)
        except Exception:
            os.makedirs(iso_config, exist_ok=True)
        src = Path.home() / ".config" / "opencode" / "opencode.json"
        dst = os.path.join(iso_config, "opencode.json")
        if src.is_file():
            try:
                data = json.loads(src.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    data["mcp"] = {}
                else:
                    data = {"mcp": {}}
                Path(dst).write_text(json.dumps(data), encoding="utf-8")
            except Exception:
                try:
                    Path(dst).write_text(json.dumps({"mcp": {}}), encoding="utf-8")
                except Exception:
                    pass
        child_env["OPENCODE_CONFIG_DIR"] = iso_config
    return child_env


def _terminate_all_active_children() -> None:
    with _ACTIVE_CHILD_LOCK:
        procs = list(_ACTIVE_CHILD_PROCS)
    for proc in procs:
        try:
            if proc.poll() is None:
                _terminate_process_group(proc)
        except Exception:
            pass


atexit.register(_terminate_all_active_children)


def load_config() -> dict:
    global _LOAD_CONFIG_CACHE
    cache_key = _discovery_cache_key()
    if _LOAD_CONFIG_CACHE is not None and _LOAD_CONFIG_CACHE[0] == cache_key:
        cached_cfg = dict(_LOAD_CONFIG_CACHE[1])
        return cached_cfg
    _check_source_drift()
    cfg = {
        "DEEPSEEK_BACKEND": os.environ.get("DEEPSEEK_BACKEND", "openai"),
        "OPENCODE_BIN": os.environ.get("OPENCODE_BIN", str(Path.home() / ".local" / "bin" / "opencode")),
        "OPENCODE_MODEL": os.environ.get("OPENCODE_MODEL", "tokenlab/DeepSeek-V4.1-Flash"),
        "OPENCODE_PRIMARY_MODELS": os.environ.get("OPENCODE_PRIMARY_MODELS", ""),
        "OPENCODE_FALLBACK_MODELS": os.environ.get("OPENCODE_FALLBACK_MODELS", ""),
        "OPENCODE_GO_API_BASE": os.environ.get("OPENCODE_GO_API_BASE", "https://opencode.ai/zen/go/v1"),
        "OPENCODE_GO_API_KEY": os.environ.get("OPENCODE_GO_API_KEY", ""),
        "DEEPSEEK_API_BASE": os.environ.get("DEEPSEEK_API_BASE", "https://api.tokenlab.amd.com/v1"),
        "DEEPSEEK_API_KEY": os.environ.get("DEEPSEEK_API_KEY", ""),
        "DEEPSEEK_MODEL": os.environ.get("DEEPSEEK_MODEL", "DeepSeek-V4.1-Flash"),
        "DEEPSEEK_FALLBACKS": os.environ.get("DEEPSEEK_FALLBACKS", ""),
        "DEEPSEEK_ASK_PRIMARY": os.environ.get("DEEPSEEK_ASK_PRIMARY", ""),
        "DEEPSEEK_ASK_MODELS": os.environ.get("DEEPSEEK_ASK_MODELS", ""),
        "DEEPSEEK_ANALYZE_PRIMARY": os.environ.get("DEEPSEEK_ANALYZE_PRIMARY", ""),
        "DEEPSEEK_ANALYZE_MODELS": os.environ.get("DEEPSEEK_ANALYZE_MODELS", ""),
        "DEEPSEEK_ANALYZE_MEGA_PRIMARY": os.environ.get("DEEPSEEK_ANALYZE_MEGA_PRIMARY", ""),
        "DEEPSEEK_ANALYZE_MEGA_MODELS": os.environ.get("DEEPSEEK_ANALYZE_MEGA_MODELS", ""),
        "DEEPSEEK_DRAFT_PRIMARY": os.environ.get("DEEPSEEK_DRAFT_PRIMARY", ""),
        "DEEPSEEK_DRAFT_MODELS": os.environ.get("DEEPSEEK_DRAFT_MODELS", ""),
        "DEEPSEEK_SMART_ROUTING": os.environ.get("DEEPSEEK_SMART_ROUTING", "1"),
        "DEEPSEEK_APINEX_RPM": os.environ.get("DEEPSEEK_APINEX_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["apinex"])),
        "DEEPSEEK_GROQ_RPM": os.environ.get("DEEPSEEK_GROQ_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["groq"])),
        "DEEPSEEK_GROQ_PRIMARY_RPD": os.environ.get("DEEPSEEK_GROQ_PRIMARY_RPD", str(common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS["groq"])),
        "DEEPSEEK_GROQ_MAX_TPM": os.environ.get("DEEPSEEK_GROQ_MAX_TPM", "7500"),
        "INFERAFT_API_KEY": os.environ.get("INFERAFT_API_KEY", ""),
        "DEEPSEEK_INFERAFT_RPM": os.environ.get("DEEPSEEK_INFERAFT_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["inferaft"])),
        "DEEPSEEK_INFERAFT_5H_TOKENS": os.environ.get(
            "DEEPSEEK_INFERAFT_5H_TOKENS",
            str(common.DEFAULT_PROVIDER_TOKEN_WINDOWS["inferaft"]["rolling_5h_tokens"]),
        ),
        "DEEPSEEK_INFERAFT_DAILY_TOKENS": os.environ.get(
            "DEEPSEEK_INFERAFT_DAILY_TOKENS",
            str(common.DEFAULT_PROVIDER_TOKEN_WINDOWS["inferaft"]["daily_tokens"]),
        ),
        "DEEPSEEK_INFERAFT_FREE_MODELS": os.environ.get(
            "DEEPSEEK_INFERAFT_FREE_MODELS",
            ",".join(sorted(common.INFERAFT_DEFAULT_FREE_MODELS)),
        ),
        "DEEPSEEK_INFRON_RPM": os.environ.get("DEEPSEEK_INFRON_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["infron"])),
        "DEEPSEEK_INFRON_PRIMARY_RPD": os.environ.get("DEEPSEEK_INFRON_PRIMARY_RPD", str(common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS["infron"])),
        "DEEPSEEK_OPENCODE_RPM": os.environ.get("DEEPSEEK_OPENCODE_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["opencode"])),
        "DEEPSEEK_OPENCODE_GO_RPM": os.environ.get("DEEPSEEK_OPENCODE_GO_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["opencode-go"])),
        "DEEPSEEK_OPENCODE_GO_PRIMARY_RPD": os.environ.get(
            "DEEPSEEK_OPENCODE_GO_PRIMARY_RPD",
            str(common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS["opencode-go"]),
        ),
        "DEEPSEEK_OPENCODE_GO_RPD": os.environ.get("DEEPSEEK_OPENCODE_GO_RPD", str(common.DEFAULT_PROVIDER_HARD_RPD_CAPS.get("opencode-go", 0))),
        # Leave unset (None) so `_opencode_go_allowlist` can consult the live catalog.
        # An explicit env/file value remains a hard override.
        "DEEPSEEK_OPENCODE_GO_ALLOWLIST": os.environ.get("DEEPSEEK_OPENCODE_GO_ALLOWLIST"),
        "DEEPSEEK_OPENROUTER_RPM": os.environ.get("DEEPSEEK_OPENROUTER_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["openrouter"])),
        "DEEPSEEK_OPENROUTER_PRIMARY_RPD": os.environ.get("DEEPSEEK_OPENROUTER_PRIMARY_RPD", str(common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS["openrouter"])),
        "DEEPSEEK_OPENROUTER_PAID_RPM": os.environ.get("DEEPSEEK_OPENROUTER_PAID_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["openrouter_paid"])),
        "DEEPSEEK_OPENROUTER_PAID_RPD": os.environ.get("DEEPSEEK_OPENROUTER_PAID_RPD", str(common.DEFAULT_PROVIDER_HARD_RPD_CAPS["openrouter_paid"])),
        "DEEPSEEK_OPENROUTER_PAID_ALLOWLIST": os.environ.get(
            "DEEPSEEK_OPENROUTER_PAID_ALLOWLIST",
            "deepseek/deepseek-v4.1-flash-1214,anthropic/claude-haiku-5.5,openai/gpt-6-luna,mistralai/mistral-5-flash",
        ),
        "DEEPSEEK_ROUTEWAY_RPM": os.environ.get("DEEPSEEK_ROUTEWAY_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["routeway"])),
        "DEEPSEEK_ROUTEWAY_PRIMARY_RPD": os.environ.get(
            "DEEPSEEK_ROUTEWAY_PRIMARY_RPD",
            str(common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS["routeway"]),
        ),
        "DEEPSEEK_TOKENLAB_RPM": os.environ.get("DEEPSEEK_TOKENLAB_RPM", str(common.DEFAULT_PROVIDER_RPM_CAPS["tokenlab"])),
        "DEEPSEEK_TIMEOUT": os.environ.get("DEEPSEEK_TIMEOUT", "45"),
        "DEEPSEEK_TOTAL_TIMEOUT": os.environ.get("DEEPSEEK_TOTAL_TIMEOUT", "180"),
        "DEEPSEEK_TTFT_TIMEOUT": os.environ.get("DEEPSEEK_TTFT_TIMEOUT", ""),
        "DEEPSEEK_CONTENT_TTFT_TIMEOUT": os.environ.get("DEEPSEEK_CONTENT_TTFT_TIMEOUT", ""),
        "DEEPSEEK_ALLOW_PAID_ANALYZE": os.environ.get("DEEPSEEK_ALLOW_PAID_ANALYZE", "0"),
        "DEEPSEEK_MIN_REMAINING_TIMEOUT": os.environ.get("DEEPSEEK_MIN_REMAINING_TIMEOUT", "18"),
        "DEEPSEEK_STREAM": os.environ.get("DEEPSEEK_STREAM", "1"),
    }
    for env_k, env_v in os.environ.items():
        if env_k not in cfg and _OS_ENV_DYNAMIC_RE.match(env_k) and env_v:
            cfg[env_k] = env_v
    if ENV_PATH.is_file():
        for raw_line in ENV_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if (key in cfg or _ENV_FILE_KEY_RE.match(key)) and val:
                cfg[key] = val
    api_key = cfg["DEEPSEEK_API_KEY"]
    discovered = _cached_discover_local_provider_keys()
    ds_base = cfg["DEEPSEEK_API_BASE"].lower()
    if api_key.startswith("dsh:"):
        cfg["DEEPSEEK_API_KEY"] = resolve_dsh_credential(api_key[4:].strip())
    elif _is_placeholder_key(api_key):
        if "tokenlab.amd.com" in ds_base:
            cfg["DEEPSEEK_API_KEY"] = discovered.get("tokenlab", "") or resolve_dsh_credential("TOKENLAB_API_KEY")
        else:
            canonical = _match_provider_alias(ds_base)
            if canonical and discovered.get(canonical):
                cfg["DEEPSEEK_API_KEY"] = discovered[canonical]
    go_key = cfg.get("OPENCODE_GO_API_KEY", "")
    if go_key.startswith("dsh:"):
        cfg["OPENCODE_GO_API_KEY"] = resolve_dsh_credential(go_key[4:].strip())
    elif _is_placeholder_key(go_key):
        cfg["OPENCODE_GO_API_KEY"] = discovered.get("opencode-go", "")
    inf_key = cfg.get("INFERAFT_API_KEY", "")
    if inf_key.startswith("dsh:"):
        cfg["INFERAFT_API_KEY"] = resolve_dsh_credential(inf_key[4:].strip())
    elif _is_placeholder_key(inf_key):
        cfg["INFERAFT_API_KEY"] = discovered.get("inferaft", "") or resolve_dsh_credential("INFERAFT_API_KEY")
    cfg["_discovered_keys"] = dict(discovered)
    _LOAD_CONFIG_CACHE = (cache_key, dict(cfg))
    return cfg


def _inferaft_free_models(cfg: dict | None = None) -> set[str]:
    raw = (cfg or {}).get("DEEPSEEK_INFERAFT_FREE_MODELS")
    if raw is None:
        return set(common.INFERAFT_DEFAULT_FREE_MODELS)
    parsed = {m.strip().lower() for m in str(raw).split(",") if m.strip()}
    return parsed or set(common.INFERAFT_DEFAULT_FREE_MODELS)


def _openrouter_paid_allowlist(cfg: dict | None = None) -> set[str]:
    raw = (cfg or {}).get("DEEPSEEK_OPENROUTER_PAID_ALLOWLIST")
    if raw is None:
        return set(OPENROUTER_DEFAULT_PAID_ALLOWLIST)
    return {m.strip().lower() for m in str(raw).split(",") if m.strip()}


def _opencode_go_allowlist(cfg: dict | None = None) -> set[str]:
    raw = (cfg or {}).get("DEEPSEEK_OPENCODE_GO_ALLOWLIST")
    if raw is None:
        try:
            import opencode_catalog as _oc_cat
            return set(_oc_cat.get_go_allowlist())
        except Exception:
            return set(OPENCODE_GO_DEFAULT_ALLOWLIST)
    return {m.strip().lower() for m in str(raw).split(",") if m.strip()}


def _is_credit_pool_model_allowed(
    prov: str,
    model_id: str,
    cfg: dict | None = None,
    *,
    quota_snapshot: dict | None = None,
    allow_burn_for_pool_load: bool = False,
) -> tuple[bool, str]:
    """Check whether a credit-pool model is allowed under live budget pacing + turn-cost caps."""
    prov = (prov or "").strip().lower()
    oc = load_opencode_providers()
    oc_prov = oc.get(prov) if isinstance(oc, dict) else None
    if not isinstance(oc_prov, dict):
        oc_prov = None
    pool_cfg = common.get_credit_pool_config(prov, oc_prov)

    mid_norm = common.normalize_catalog_model_id(prov, model_id)
    mid = mid_norm.strip().lower()
    models = (oc_prov or {}).get("models")
    mdata = None
    if isinstance(models, dict):
        mdata = models.get(mid_norm) or models.get(model_id)
        if mdata is None:
            for mname, mmeta in models.items():
                if str(mname).strip().lower() == mid:
                    mdata = mmeta
                    break
    if not isinstance(mdata, dict):
        mdata = None

    if (
        mid.endswith(":free")
        or common.is_model_marked_free(mdata)
        or mid in common.ZERO_PRICE_DEFAULT_FREE_MODELS.get(prov, frozenset())
    ):
        return True, "zero_cost"

    q_snap = quota_snapshot if quota_snapshot is not None else quota_tracker.read_quota_snapshot(cfg)
    pacing = quota_tracker.get_provider_pacing(q_snap, prov, f"{prov}/{model_id}", cfg=cfg)
    mode = str(pacing.get("mode") or "normal")
    if not allow_burn_for_pool_load and pacing.get("hard_block"):
        return False, "credit_pool_hard_block"

    pricing = common.extract_model_cost_per_mtok(mdata)
    if pricing is None:
        try:
            import pricing as ds_pricing
            pricing = ds_pricing.get_cached_model_pricing(prov, model_id)
        except Exception:
            pricing = None
    if pricing is None:
        if pool_cfg.get("require_priced_catalog"):
            return False, "unpriced_credit_pool_model"
        return True, "credit_pool_unpriced_ok"

    turn_cost = common.estimate_turn_cost_usd(pricing[0], pricing[1])
    if turn_cost <= 0.0:
        return True, "zero_cost"

    max_conserve = float(pool_cfg["max_conserve_turn_usd"])
    max_normal = float(pool_cfg["max_normal_turn_usd"])
    max_burn = float(pool_cfg["max_burn_turn_usd"])
    if allow_burn_for_pool_load:
        cap = max_burn
    elif mode == "burn_heavy":
        cap = max_burn * 1.25
    elif mode == "burn":
        cap = max_burn
    elif mode == "conserve":
        if pacing.get("affordable_turn_usd") is not None:
            cap = float(pacing["affordable_turn_usd"])
        else:
            cap = max_conserve
    elif mode == "hard_block":
        cap = 0.0
    else:
        cap = max_normal

    if turn_cost <= cap:
        return True, f"credit_pool_{mode}"
    return False, f"turn_cost_{turn_cost:.5f}_gt_{mode}_cap_{cap:.5f}"


def _is_zero_cost_allowed(
    prov_or_base: str,
    model_id: str,
    cfg: dict | None = None,
    *,
    quota_snapshot: dict | None = None,
    allow_burn_for_pool_load: bool = False,
) -> bool:
    """Hard guardrail:
    - Infron AI: strictly $0 (:free only, never paid).
    - OpenRouter: :free always allowed; paid models allowed ONLY if in the ultra-cheap allowlist
      (<= $0.10/$0.75 per M tokens) so expensive flagships ($2-$40/M) can never burn the $5 key budget
      in automatic routing (they remain available on-demand in opencode / dsh).
    - OpenCode Go: Eco/Pro allowlist only so heavy $2-$4/M flagships never drain the 20%/5 h Go window.
    - Zero-price providers (requesty, vercel, ...): strict $0 guard.
    """
    target = (prov_or_base or "").strip().lower()
    mid = (model_id or "").strip().lower()

    # Zero-price providers / hosts (requesty, vercel, ...): strict $0 guard.
    zero_prov = None
    if target in common.ZERO_PRICE_FREE_PROVIDERS:
        zero_prov = target
    else:
        for zp, hosts in common.ZERO_PRICE_FREE_HOSTS.items():
            if isinstance(hosts, str):
                hosts = (hosts,)
            if any(isinstance(h, str) and h in target for h in (hosts or ())):
                zero_prov = zp
                break
    if zero_prov is not None:
        if mid.endswith(":free"):
            return True
        env_key = f"DEEPSEEK_{str(zero_prov).strip().upper().replace('-', '_')}_FREE_MODELS"
        raw = (cfg or {}).get(env_key)
        if raw is not None:
            allowed = {m.strip().lower() for m in str(raw).split(",") if m.strip()}
            if mid in allowed:
                return True
        if mid in common.ZERO_PRICE_DEFAULT_FREE_MODELS.get(zero_prov, frozenset()):
            return True
        oc = load_opencode_providers()
        zp_data = oc.get(zero_prov) if isinstance(oc, dict) else None
        if isinstance(zp_data, dict):
            models = zp_data.get("models")
            if isinstance(models, dict):
                for mname, mmeta in models.items():
                    if str(mname).strip().lower() == mid and common.is_model_marked_free(mmeta):
                        return True
        return False

    cp_prov = common.resolve_credit_pool_provider(target, load_opencode_providers())
    if cp_prov is not None:
        return _is_credit_pool_model_allowed(
            cp_prov,
            model_id,
            cfg=cfg,
            quota_snapshot=quota_snapshot,
            allow_burn_for_pool_load=allow_burn_for_pool_load,
        )[0]

    if target in ZERO_COST_FREE_ONLY_PROVIDERS or any(h in target for h in ZERO_COST_FREE_ONLY_HOSTS):
        if not mid.endswith(":free"):
            return False
        if (
            mid in ("free", "infron/free", "infron.ai/free", ":free")
            or mid.startswith((":free", "~"))
            or mid.rsplit("/", 1)[-1] in ("free", ":free")
        ):
            return False
        oc = load_opencode_providers()
        inf_data = oc.get("infron") if isinstance(oc, dict) else None
        model_meta = None
        if isinstance(inf_data, dict):
            models = inf_data.get("models")
            if isinstance(models, dict):
                for mname, mmeta in models.items():
                    if str(mname).strip().lower() == mid:
                        model_meta = mmeta
                        break
        model_cost = common.extract_model_cost_per_mtok(
            model_meta if isinstance(model_meta, dict) else None
        )
        if model_cost is not None and (
            float(model_cost[0]) > 0.0 or float(model_cost[1]) > 0.0
        ):
            return False
        try:
            import pricing as ds_pricing
            cached_cost = ds_pricing.get_cached_model_pricing("infron", model_id)
        except Exception:
            cached_cost = None
        if cached_cost is not None:
            try:
                if float(cached_cost[0]) > 0.0 or float(cached_cost[1]) > 0.0:
                    return False
            except (TypeError, ValueError, IndexError):
                pass
        return True
    if target == "inferaft" or any(h in target for h in common.INFERAFT_HOSTS):
        return mid in _inferaft_free_models(cfg)
    if target == "openrouter" or "openrouter.ai" in target:
        if mid.endswith(":free") or mid in ("free", "openrouter/free"):
            return True
        return mid in _openrouter_paid_allowlist(cfg)
    if target == "opencode-go" or "opencode.ai/" in target:
        return mid in _opencode_go_allowlist(cfg)
    return True


def _is_infron_paid_target(label: str, base: str = "", model: str = "") -> bool:
    low_label = (label or "").strip().lower()
    base_low = (base or "").strip().lower()
    prov = smart_router.provider_from_label(label or "")
    if prov == "infron_paid" or low_label.startswith("infron_paid/"):
        return True
    if low_label.startswith(("infron/", "infron.ai/")) or "infron.ai" in base_low:
        mid = (model or "").strip().lower()
        if not mid:
            mid = low_label.split("/", 1)[1] if "/" in low_label else low_label
        return not (
            mid.endswith(":free")
            and mid not in ("free", "infron/free", "infron.ai/free", ":free")
            and not mid.startswith((":free", "~"))
            and mid.rsplit("/", 1)[-1] not in ("free", ":free")
        )
    return False


def _is_openrouter_paid_target(label: str, base: str = "", model: str = "") -> bool:
    if smart_router.provider_from_label(label or "") == "openrouter_paid":
        return True
    base_low = (base or "").strip().lower()
    if "openrouter.ai" in base_low:
        mid = (model or "").strip().lower()
        if not mid:
            low_label = (label or "").strip().lower()
            mid = low_label.split("/", 1)[1] if low_label.startswith("openrouter/") else low_label
        return not (mid.endswith(":free") or mid in ("free", "openrouter/free"))
    return False


def _is_opencode_model_allowed(model_spec: str, cfg: dict | None = None) -> bool:
    spec = (model_spec or "").strip()
    if "/" not in spec:
        return False
    prov, model_id = spec.split("/", 1)
    if not prov.strip() or not model_id.strip():
        return False
    if _is_infron_paid_target(spec, model=model_id):
        return False
    return _is_zero_cost_allowed(prov, model_id, cfg=cfg)


def _terminate_process_group(proc: subprocess.Popen, grace_s: float = 2.0) -> None:
    """Terminate an entire child process group (POSIX) so standalone OpenCode never outlives a run."""
    import subprocess

    if proc.poll() is not None:
        return
    killpg = getattr(os, "killpg", None)
    if killpg is not None:
        try:
            killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_s)
        return
    except subprocess.TimeoutExpired:
        pass
    if killpg is not None:
        try:
            killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _run_opencode_once(
    opencode_bin: str,
    model: str,
    prompt: str,
    cwd: str,
    auto_approve: bool,
    timeout: int,
    cfg: dict | None = None,
) -> str:
    import subprocess

    if _is_infron_paid_target(model):
        raise RuntimeError(f"Sécurité budget: modèle bloqué en routage auto ({model}).")
    if not _is_opencode_model_allowed(model, cfg=cfg):
        raise RuntimeError(f"Sécurité budget: modèle bloqué en routage auto ({model}).")
    cmd = [
        opencode_bin,
        "run",
        "--standalone",
        "--archived",
        "--format",
        "json",
        "-m",
        model,
    ]
    if auto_approve:
        cmd.append("--auto")
    with tempfile.TemporaryDirectory(prefix="free-router-opencode-") as iso_root:
        iso_data = os.path.join(iso_root, "data")
        iso_state = os.path.join(iso_root, "state")
        iso_config = os.path.join(iso_root, "config")
        os.makedirs(iso_data, mode=0o700, exist_ok=True)
        os.makedirs(iso_state, mode=0o700, exist_ok=True)
        os.makedirs(iso_config, mode=0o700, exist_ok=True)
        child_env = _build_headless_opencode_env(cfg, iso_data, iso_state, iso_config=iso_config)
        proc: subprocess.Popen | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=cwd,
                env=child_env,
                start_new_session=True,
            )
            with _ACTIVE_CHILD_LOCK:
                _ACTIVE_CHILD_PROCS.add(proc)
            stdout, stderr = proc.communicate(input=prompt, timeout=timeout)
            returncode = proc.returncode
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                _terminate_process_group(proc)
                try:
                    proc.communicate(timeout=1.0)
                except Exception:
                    pass
            raise RuntimeError(f"Timeout OpenCode ({timeout}s) sur {model}.") from exc
        except BaseException as exc:
            if proc is not None:
                _terminate_process_group(proc)
                try:
                    proc.communicate(timeout=1.0)
                except Exception:
                    pass
            if isinstance(exc, Exception):
                raise RuntimeError(f"Erreur lancement opencode: {exc}") from exc
            raise
        finally:
            if proc is not None:
                if proc.poll() is None:
                    _terminate_process_group(proc)
                with _ACTIVE_CHILD_LOCK:
                    _ACTIVE_CHILD_PROCS.discard(proc)

    texts = []
    errors = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev_type = ev.get("type")
        if ev_type == "text":
            t = (ev.get("part") or {}).get("text")
            if t:
                texts.append(t)
        elif ev_type == "error":
            errors.append(json.dumps(ev, ensure_ascii=False)[:300])

    if texts:
        joined = sanitize_model_output("".join(texts))
        if not joined or _is_corrupted_tool_xml_output(joined):
            raise LLMCallError(
                f"Sortie corrompue ou vide après nettoyage sur {model}",
                kind="degenerate",
            )
        banner = _is_upstream_error_banner(joined)
        if banner:
            raise LLMCallError(
                f"Erreur upstream en HTTP 200 ({banner}) sur {model}: {joined[:160]}",
                kind="upstream_error",
            )
        return joined
    if errors:
        raise RuntimeError(f"Erreur OpenCode ({model}): {'; '.join(errors)}")
    detail = (stderr or stdout or "").strip()[:400]
    raise RuntimeError(f"OpenCode ({model}) a terminé sans réponse (code {returncode}): {detail}")


MCP_AGENT_DEFAULT_TIMEOUT_S = 160
MCP_AGENT_MAX_TIMEOUT_S = 165
CLI_AGENT_DEFAULT_TIMEOUT_S = 300
CLI_AGENT_MAX_TIMEOUT_S = 600
AGENT_JOB_ID_RE = re.compile(r"^[a-f0-9]{32}$")
AGENT_JOB_LOG_TAIL_LINES = 40
AGENT_JOB_STALE_GRACE_S = 15


def _truthy_flag(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return False


def agent_jobs_dir() -> Path:
    override = str(os.environ.get("FREE_ROUTER_AGENT_JOBS_DIR") or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".gemini" / "config" / "free-router" / "agent-jobs"


def _agent_job_paths(job_id: str) -> tuple[Path, Path]:
    jobs = agent_jobs_dir()
    return jobs / f"{job_id}.json", jobs / f"{job_id}.log"


def _read_agent_job(job_id: str) -> dict | None:
    if not AGENT_JOB_ID_RE.fullmatch(job_id):
        return None
    path, _log = _agent_job_paths(job_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _write_agent_job(job: dict) -> None:
    job_id = str(job.get("job_id") or "")
    if not AGENT_JOB_ID_RE.fullmatch(job_id):
        raise RuntimeError("invalid agent job id")
    path, _log = _agent_job_paths(job_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write_text(path, json.dumps(job, ensure_ascii=False, indent=2) + "\n", mode=0o600, backup=False)


def _pid_alive(pid: object) -> bool:
    try:
        n = int(pid)
    except (TypeError, ValueError):
        return False
    if n <= 0:
        return False
    try:
        os.kill(n, 0)
        return True
    except OSError:
        return False


def _tail_text_file(path: Path, max_lines: int = AGENT_JOB_LOG_TAIL_LINES, *, max_bytes: int = 65536) -> str:
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            read_size = min(size, max(1024, int(max_bytes)))
            fh.seek(size - read_size, os.SEEK_SET)
            chunk = fh.read(read_size)
            truncated = size > read_size
    except OSError:
        return ""
    raw = chunk.decode("utf-8", errors="replace")
    lines = raw.splitlines()
    if truncated and len(lines) > 1:
        lines = lines[1:]
    if len(lines) <= max_lines:
        return "\n".join(lines)
    return "\n".join(lines[-max_lines:])


def _proc_starttime(pid: int | None) -> str | None:
    if not pid or int(pid) <= 0:
        return None
    try:
        raw = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) > 19:
        return fields[19]
    return None


def _proc_matches_agent_job(pid: int | None, job_id: str, expected_starttime: str | None = None) -> bool:
    if not _pid_alive(pid):
        return False
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    proc_dir = Path(f"/proc/{pid_int}")
    if not proc_dir.is_dir():
        return True
    if expected_starttime:
        actual_start = _proc_starttime(pid_int)
        if actual_start is not None and actual_start != str(expected_starttime):
            return False
    if job_id:
        try:
            raw_cmd = (proc_dir / "cmdline").read_bytes()
        except OSError:
            raw_cmd = b""
        if raw_cmd:
            tokens = [t.decode("utf-8", errors="replace") for t in raw_cmd.split(b"\x00") if t]
            if "--agent-job" not in tokens or job_id not in tokens:
                return False
    return True


def _refresh_agent_job_liveness(job: dict) -> dict:
    status = str(job.get("status") or "")
    if status not in ("queued", "running"):
        return job
    started = float(job.get("started_at") or job.get("created_at") or 0)
    if started and (time.time() - started) < AGENT_JOB_STALE_GRACE_S:
        return job
    if _proc_matches_agent_job(job.get("pid"), str(job.get("job_id") or ""), job.get("pid_starttime")):
        return job
    job["status"] = "failed"
    job["finished_at"] = time.time()
    job["error"] = job.get("error") or "background agent worker exited before writing a result"
    try:
        _write_agent_job(job)
    except Exception as exc:
        print(f"[free-router] WARN: failed to persist agent job {job.get('job_id')}: {exc}", file=sys.stderr)
    return job


def _agent_job_lock(job_id: str):
    import contextlib
    import fcntl

    @contextlib.contextmanager
    def _lock():
        status_path, _log = _agent_job_paths(job_id)
        status_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = status_path.with_suffix(".lock")
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    return _lock()


def format_agent_job_status(job: dict) -> str:
    job_id = str(job.get("job_id") or "")
    status = str(job.get("status") or "unknown")
    log_path = str(job.get("log_path") or "")
    created = float(job.get("created_at") or 0)
    finished = float(job.get("finished_at") or 0)
    now = time.time()
    elapsed = (finished or now) - created if created else 0
    lines = [
        f"job_id={job_id}",
        f"status={status}",
        f"elapsed_s={int(max(0, elapsed))}",
        f"workspace_dir={job.get('workspace_dir') or ''}",
        f"log_path={log_path}",
    ]
    if status in ("queued", "running"):
        tail = _tail_text_file(Path(log_path)) if log_path else ""
        lines.append("Poll free_agent_status with this job_id; do not relaunch the same task.")
        if tail.strip():
            lines.append("progress:")
            lines.append(tail)
        return "\n".join(lines)
    if status == "succeeded":
        result = str(job.get("result") or "").strip()
        if result:
            lines.append(result)
        return "\n".join(lines)
    default_err = "agent job cancelled" if status == "cancelled" else "agent job failed"
    err = str(job.get("error") or default_err).strip()
    lines.append(err)
    tail = _tail_text_file(Path(log_path)) if log_path else ""
    if tail.strip():
        lines.append("log_tail:")
        lines.append(tail)
    return "\n".join(lines)


def start_background_agent_job(args: dict) -> dict:
    import subprocess

    ws = Path(str(args.get("workspace_dir") or "")).expanduser().resolve()
    if not ws.is_dir():
        raise RuntimeError(f"Répertoire introuvable: {ws}")
    task = str(args.get("task") or "").strip()
    if not task:
        raise RuntimeError("free_agent_task background requires a non-empty task")
    timeout_s = max(
        30,
        min(int(args.get("timeout_seconds") or CLI_AGENT_DEFAULT_TIMEOUT_S), CLI_AGENT_MAX_TIMEOUT_S),
    )
    job_id = secrets.token_hex(16)
    status_path, log_path = _agent_job_paths(job_id)
    status_path.parent.mkdir(parents=True, exist_ok=True)
    job = {
        "job_id": job_id,
        "status": "queued",
        "workspace_dir": str(ws),
        "task": task,
        "timeout_seconds": timeout_s,
        "created_at": time.time(),
        "started_at": None,
        "finished_at": None,
        "pid": None,
        "log_path": str(log_path),
        "status_path": str(status_path),
        "result": "",
        "error": "",
        "model": "",
    }
    if "allow_paid" in args and args.get("allow_paid") is not None:
        job["allow_paid"] = bool(args.get("allow_paid"))
    _write_agent_job(job)
    log_path.touch(exist_ok=True)
    os.chmod(log_path, 0o600)
    worker_env = os.environ.copy()
    worker_env["FREE_ROUTER_AGENT_JOBS_DIR"] = str(agent_jobs_dir())
    log_fh = open(log_path, "a", encoding="utf-8")
    try:
        proc = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--agent-job", job_id],
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            env=worker_env,
            cwd=str(ws),
        )
    finally:
        log_fh.close()
    with _agent_job_lock(job_id):
        current = _read_agent_job(job_id) or job
        if str(current.get("status") or "") == "queued":
            current["pid"] = proc.pid
            pid_start = _proc_starttime(proc.pid)
            if pid_start is not None:
                current["pid_starttime"] = pid_start
            current["status"] = "running"
            current["started_at"] = time.time()
            _write_agent_job(current)
            job = current
        else:
            job = current
    text = (
        f"Started background free_agent_task job_id={job_id}\n"
        f"status={job.get('status') or 'running'}\n"
        f"timeout_seconds={timeout_s}\n"
        f"log_path={log_path}\n"
        f"status_path={status_path}\n"
        "This job is not bound by Antigravity's ~3 minute MCP timeout. "
        "Poll free_agent_status with this job_id (or read log_path) until status is succeeded or failed, "
        "then review `git diff` and run tests yourself. "
        "Alternatively launch CLI `~/.local/bin/free-router agent` in a terminal command."
    )
    return {"content": [{"type": "text", "text": text}], "isError": False}


def run_agent_job(job_id: str) -> int:
    with _agent_job_lock(job_id):
        job = _read_agent_job(job_id)
        if not job:
            sys.stderr.write(f"free-router: unknown agent job {job_id}\n")
            return 2
        if str(job.get("status") or "") == "cancelled":
            return 0
        job["status"] = "running"
        job["pid"] = os.getpid()
        pid_start = _proc_starttime(os.getpid())
        if pid_start is not None:
            job["pid_starttime"] = pid_start
        job["started_at"] = job.get("started_at") or time.time()
        _write_agent_job(job)
    try:
        forwarded_args = {
            "workspace_dir": job.get("workspace_dir"),
            "task": job.get("task"),
            "timeout_seconds": job.get("timeout_seconds") or CLI_AGENT_DEFAULT_TIMEOUT_S,
            "background": False,
        }
        if "allow_paid" in job and job.get("allow_paid") is not None:
            forwarded_args["allow_paid"] = bool(job["allow_paid"])
        result = handle_tool_call(
            "free_agent_task",
            forwarded_args,
            mcp_transport=False,
        )
        text = "\n".join(
            item.get("text", "")
            for item in result.get("content", [])
            if isinstance(item, dict) and item.get("type") == "text"
        )
        with _agent_job_lock(job_id):
            latest = _read_agent_job(job_id) or job
            if str(latest.get("status") or "") == "cancelled":
                return 0
            if result.get("isError"):
                latest["status"] = "failed"
                latest["error"] = text or "agent job failed"
                latest["result"] = ""
            else:
                latest["status"] = "succeeded"
                latest["result"] = text
                latest["error"] = ""
                model_match = re.search(r"\[free-router:\s*([^\]]+)\]", text)
                if model_match:
                    latest["model"] = model_match.group(1).strip()
            latest["finished_at"] = time.time()
            _write_agent_job(latest)
        if text:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return 1 if result.get("isError") else 0
    except Exception as exc:
        try:
            with _agent_job_lock(job_id):
                latest = _read_agent_job(job_id) or job
                if str(latest.get("status") or "") != "cancelled":
                    latest["status"] = "failed"
                    latest["error"] = str(exc)
                    latest["finished_at"] = time.time()
                    _write_agent_job(latest)
        except Exception:
            pass
        sys.stderr.write(f"{exc}\n")
        return 1


def _terminate_agent_process_group(pid: object) -> None:
    import signal

    try:
        n = int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return
    if n <= 1:
        return
    try:
        pgid = os.getpgid(n)
    except (ProcessLookupError, PermissionError, OSError):
        return
    if pgid <= 1 or pgid == os.getpgrp():
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline and _pid_alive(n):
        time.sleep(0.05)
    if _pid_alive(n):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def cancel_agent_job(job_id: str) -> dict:
    with _agent_job_lock(job_id):
        job = _read_agent_job(job_id)
        if not job:
            raise RuntimeError(f"unknown free_agent_task job_id: {job_id}")
        status = str(job.get("status") or "")
        if status in ("succeeded", "failed", "cancelled"):
            text = format_agent_job_status(job)
            return {"content": [{"type": "text", "text": text}], "isError": status == "failed"}
        if _proc_matches_agent_job(job.get("pid"), job_id, job.get("pid_starttime")):
            _terminate_agent_process_group(job.get("pid"))
        job["status"] = "cancelled"
        job["finished_at"] = time.time()
        job["error"] = job.get("error") or "cancelled by user"
        _write_agent_job(job)
    text = format_agent_job_status(job)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def get_agent_job_status(args: dict) -> dict:
    job_id = str(args.get("job_id") or "").strip().lower()
    if not AGENT_JOB_ID_RE.fullmatch(job_id):
        raise RuntimeError("free_agent_status requires a 32-char hex job_id returned by background free_agent_task")
    action = str(args.get("action") or "status").strip().lower()
    if action not in ("status", "cancel"):
        raise RuntimeError(f"free_agent_status invalid action: {action!r} (expected 'status' or 'cancel')")
    if action == "cancel":
        return cancel_agent_job(job_id)
    with _agent_job_lock(job_id):
        job = _read_agent_job(job_id)
        if not job:
            raise RuntimeError(f"unknown free_agent_task job_id: {job_id}")
        job = _refresh_agent_job_liveness(job)
    text = format_agent_job_status(job)
    return {"content": [{"type": "text", "text": text}], "isError": str(job.get("status") or "") == "failed"}


def call_opencode(
    messages: list,
    cfg: dict,
    cwd: str = "/tmp",
    auto_approve: bool = False,
    timeout_override: int | None = None,
    exclude_models: set[str] | None = None,
    task_id: str | None = None,
    attempts_out: list[dict] | None = None,
    redactions_out: list[int] | None = None,
    allow_paid: bool = False,
    last_resort_paid_only: bool = False,
) -> tuple[str, str]:
    import shutil

    opencode_bin = cfg["OPENCODE_BIN"]
    if not Path(opencode_bin).is_file():
        found = shutil.which("opencode")
        if not found:
            raise RuntimeError(f"Binaire opencode introuvable ({opencode_bin}).")
        opencode_bin = found

    parts = []
    for m in messages:
        role = m.get("role", "user")
        content = str(m.get("content", "")).strip()
        if not content:
            continue
        if role == "system":
            parts.append(f"[Instructions]\n{content}")
        else:
            parts.append(content)
    prompt = "\n\n".join(parts)

    primary_models = [
        m.strip() for m in (cfg.get("OPENCODE_PRIMARY_MODELS") or "").split(",")
        if m.strip()
        and not _is_infron_paid_target(m.strip())
        and _is_opencode_model_allowed(m.strip(), cfg=cfg)
    ]
    if (
        not primary_models
        and cfg.get("OPENCODE_MODEL")
        and not _is_infron_paid_target(cfg["OPENCODE_MODEL"])
        and _is_opencode_model_allowed(cfg["OPENCODE_MODEL"], cfg=cfg)
    ):
        primary_models = [cfg["OPENCODE_MODEL"]]
    fallback_models = [
        m.strip() for m in (cfg.get("OPENCODE_FALLBACK_MODELS") or "").split(",")
        if m.strip()
        and not _is_infron_paid_target(m.strip())
        and _is_opencode_model_allowed(m.strip(), cfg=cfg)
    ]
    if exclude_models:
        excl = {str(x).strip() for x in exclude_models if str(x).strip()}
        fp = [m for m in primary_models if m not in excl]
        ff = [m for m in fallback_models if m not in excl]
        if fp or ff:
            primary_models, fallback_models = fp, ff

    if last_resort_paid_only:
        primary_models = [
            m for m in primary_models
            if smart_router.provider_from_label(m) == "openrouter_paid"
        ]
        fallback_models = [
            m for m in fallback_models
            if smart_router.provider_from_label(m) == "openrouter_paid"
        ]
    elif not allow_paid:
        primary_models = [
            m for m in primary_models
            if smart_router.provider_from_label(m) != "openrouter_paid"
        ]
        fallback_models = [
            m for m in fallback_models
            if smart_router.provider_from_label(m) != "openrouter_paid"
        ]

    smart = str(cfg.get("DEEPSEEK_SMART_ROUTING", "1")).strip().lower() not in ("0", "false", "no", "off")
    if last_resort_paid_only or (smart and primary_models):
        plan, _claimed = smart_router.plan_and_claim_first(primary_models, fallback_models, cfg)
    else:
        seen: set[str] = set()
        plan = []
        for m in primary_models + fallback_models:
            if m and m not in seen:
                seen.add(m)
                plan.append((m, False, True))

    if last_resort_paid_only:
        plan = plan[:1]

    cfg_min_remaining = max(8, int(cfg.get("DEEPSEEK_MIN_REMAINING_TIMEOUT", "18") or "18"))
    if timeout_override is not None:
        total_timeout = max(10, int(timeout_override))
        min_remaining = min(cfg_min_remaining, max(8, total_timeout // 3))
        if len(plan) >= 2:
            # Reserve headroom (~40% and >= min_remaining) so one hung candidate cannot
            # consume 100% of total_timeout and starve fallback candidates.
            per_attempt_timeout = max(
                min_remaining,
                min(int(total_timeout * 0.60), total_timeout - min_remaining - 2),
            )
            per_attempt_timeout = max(10, min(per_attempt_timeout, total_timeout))
        else:
            per_attempt_timeout = total_timeout
    else:
        per_attempt_timeout = max(10, int(cfg.get("DEEPSEEK_TIMEOUT", "120") or "120"))
        total_timeout = max(per_attempt_timeout, int(cfg.get("DEEPSEEK_TOTAL_TIMEOUT", "145") or "145"))
        min_remaining = min(per_attempt_timeout, cfg_min_remaining)
        if len(plan) >= 2 and total_timeout > min_remaining + 10:
            per_attempt_timeout = min(
                per_attempt_timeout,
                max(min_remaining, min(int(total_timeout * 0.60), total_timeout - min_remaining - 2)),
            )
    deadline = time.monotonic() + total_timeout

    errors = []
    busy_providers: set[str] = set()
    redacted_prompt: str | None = None
    redacted_prompt_logged = False
    for idx, (model, is_primary_slot, is_deferred_slot) in enumerate(plan):
        remaining = deadline - time.monotonic()
        min_needed = 8 if idx == 0 else min_remaining
        if remaining < min_needed:
            if smart and idx == 0:
                smart_router.refund_claim(model)
            errors.append(
                f"Budget global ({total_timeout}s) atteint avant {model} ({int(max(0, remaining))}s restantes < {min_needed}s)"
            )
            break
        oc_prov_slot = smart_router.provider_from_label(model)
        if oc_prov_slot in busy_providers:
            if smart and idx == 0:
                smart_router.refund_claim(model)
            continue
        if smart and idx > 0:
            if not smart_router.try_claim_candidate(
                model, is_primary_slot, cfg, allow_deferred=is_deferred_slot
            ):
                continue
        is_last = idx == len(plan) - 1
        attempt_timeout = max(8, int(remaining)) if is_last else min(per_attempt_timeout, max(8, int(remaining)))
        t0 = time.monotonic()
        if _is_local_opencode_target(model):
            send_prompt = prompt
        else:
            if redacted_prompt is None:
                redacted_prompt, n_red_oc = _redact_text_for_external(prompt, cfg=cfg)
                if n_red_oc > 0 and not redacted_prompt_logged:
                    redacted_prompt_logged = True
                    if redactions_out is not None:
                        redactions_out.append(n_red_oc)
            send_prompt = redacted_prompt
        try:
            with smart_router.acquire_provider_slot(oc_prov_slot, wait_s=0.25) as got_slot:
                if not got_slot:
                    busy_providers.add(oc_prov_slot)
                    if smart:
                        smart_router.refund_claim(model)
                    errors.append(f"Concurrency cap reached ({oc_prov_slot}) for {model}")
                    continue
                text = _run_opencode_once(opencode_bin, model, send_prompt, cwd, auto_approve, attempt_timeout, cfg=cfg)
            dt_oc = max(0.0, time.monotonic() - t0)
            est_in_oc = (len(send_prompt) // 3) + 200
            est_out_oc = max(1, len(text) // 4)
            if smart:
                smart_router.record_success(
                    model,
                    dt_oc,
                    input_tokens=est_in_oc,
                    output_tokens=est_out_oc,
                )
            if attempts_out is not None:
                attempts_out.append(
                    task_ledger.make_attempt(
                        len(attempts_out) + 1,
                        model,
                        "ok",
                        duration_s=dt_oc,
                        input_tokens=est_in_oc,
                        output_tokens=est_out_oc,
                    )
                )
            oc_prov = smart_router.provider_from_label(model)
            if oc_prov in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
                try:
                    quota_tracker.record_token_usage(
                        oc_prov,
                        est_in_oc + est_out_oc,
                        prompt_tokens=est_in_oc,
                        completion_tokens=est_out_oc,
                        cfg=cfg,
                    )
                except Exception as exc:
                    print(f"[free-router] WARN: failed to record token usage for {oc_prov}: {exc}", file=sys.stderr)
            return text, model
        except LLMCallError as exc:
            dt_err = max(0.0, time.monotonic() - t0)
            est_in_err = (len(send_prompt) // 3) + 200
            if smart:
                smart_router.record_failure(
                    model,
                    str(exc),
                    status_code=exc.status_code,
                    kind=exc.kind,
                    latency_s=dt_err,
                    input_tokens=est_in_err,
                    retry_after_s=exc.retry_after_s,
                )
            if attempts_out is not None:
                st = (
                    "rate_limited"
                    if (exc.status_code == 429 or exc.kind == "rate_limit")
                    else "timeout"
                    if (exc.kind and "timeout" in str(exc.kind)) or "timeout" in str(exc).lower()
                    else "error"
                )
                attempts_out.append(
                    task_ledger.make_attempt(
                        len(attempts_out) + 1,
                        model,
                        st,
                        duration_s=dt_err,
                        input_tokens=est_in_err,
                        error=str(exc),
                    )
                )
            oc_prov = smart_router.provider_from_label(model)
            if oc_prov in common.DEFAULT_PROVIDER_TOKEN_WINDOWS and (exc.status_code == 429 or exc.kind == "rate_limit"):
                try:
                    _record_token_window_429_for_error(oc_prov, exc, cfg=cfg)
                except Exception as exc:
                    print(f"[free-router] WARN: failed to record 429 window for {oc_prov}: {exc}", file=sys.stderr)
            errors.append(str(exc))
        except RuntimeError as exc:
            dt_err = max(0.0, time.monotonic() - t0)
            est_in_err = (len(send_prompt) // 3) + 200
            if smart:
                smart_router.record_failure(
                    model,
                    str(exc),
                    latency_s=dt_err,
                    input_tokens=est_in_err,
                )
            if attempts_out is not None:
                st = "timeout" if "timeout" in str(exc).lower() else "error"
                attempts_out.append(
                    task_ledger.make_attempt(
                        len(attempts_out) + 1,
                        model,
                        st,
                        duration_s=dt_err,
                        input_tokens=est_in_err,
                        error=str(exc),
                    )
                )
            errors.append(str(exc))
    raise RuntimeError("Tous les modèles OpenCode ont échoué: " + " | ".join(errors))


def _resolve_spec_list(raw_specs: str, cfg: dict, providers: dict) -> list[tuple[str, str, str, str]]:
    resolved: list[tuple[str, str, str, str]] = []
    for entry in raw_specs.split(","):
        spec = entry.strip()
        if not spec:
            continue
        if "/" in spec:
            prov_name, model_id = spec.split("/", 1)
            prov = providers.get(prov_name)
            if not prov:
                if prov_name not in ("opencode", "opencode-go"):
                    sys.stderr.write(f"free-router: skipping unknown provider spec '{spec}'\n")
                continue
            opts = prov.get("options") or {}
            base = str(opts.get("baseURL") or "").rstrip("/")
            key = str(opts.get("apiKey") or "")
            if _is_placeholder_key(key):
                key = str(opts.get("_auto_apiKey") or "")
            if not (
                _is_zero_cost_allowed(prov_name, model_id, cfg=cfg, allow_burn_for_pool_load=True)
                and _is_zero_cost_allowed(base, model_id, cfg=cfg, allow_burn_for_pool_load=True)
            ):
                continue
            is_local = _ds_autoconfig()._is_local_url(base)
            if not base or (not is_local and _is_placeholder_key(key)):
                sys.stderr.write(f"free-router: skipping unconfigured provider '{prov_name}' for spec '{spec}'\n")
                continue
            resolved.append((base, key, model_id, f"{prov_name}/{model_id}"))
            continue
        # Otherwise treat as another model on the primary base URL
        primary_base = cfg["DEEPSEEK_API_BASE"].rstrip("/")
        if not _is_zero_cost_allowed(primary_base, spec, cfg=cfg, allow_burn_for_pool_load=True):
            continue
        if not _ds_autoconfig()._is_local_url(primary_base) and _is_placeholder_key(cfg.get("DEEPSEEK_API_KEY", "")):
            continue
        resolved.append((primary_base, cfg["DEEPSEEK_API_KEY"], spec, spec))
    return resolved


def _opencode_session_id() -> str:
    """Stable per-session identifier required by OpenCode Go HTTP gateway for routing & prompt caching."""
    explicit = os.environ.get("OPENCODE_SESSION_ID", "").strip()
    if explicit:
        return explicit
    day = time.strftime("%Y%m%d", time.gmtime())
    cwd = os.getcwd()
    digest = hashlib.sha256(f"{cwd}:{day}".encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"agy-fr-{digest}"


def _resolve_http_pools(
    cfg: dict,
    chain_key: str | None = None,
    primary_key: str | None = None,
) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str]]]:
    providers = {
        k: (dict(v) if isinstance(v, dict) else v)
        for k, v in load_opencode_providers().items()
    }
    discovered = cfg.get("_discovered_keys") if isinstance(cfg.get("_discovered_keys"), dict) else None
    if discovered is None:
        discovered = _cached_discover_local_provider_keys()
    for pname, pcfg in providers.items():
        if not isinstance(pcfg, dict):
            continue
        opts = dict(pcfg.get("options") or {})
        if _is_placeholder_key(str(opts.get("apiKey") or "")):
            canonical = _match_provider_alias(f"{pname} {opts.get('baseURL', '')}")
            if canonical and discovered.get(canonical):
                opts["_auto_apiKey"] = discovered[canonical]
        pcfg["options"] = opts
    if "opencode-go" not in providers:
        go_key = (cfg.get("OPENCODE_GO_API_KEY") or "").strip()
        if _is_placeholder_key(go_key):
            go_key = discovered.get("opencode-go", "")
        go_base = (cfg.get("OPENCODE_GO_API_BASE") or "https://opencode.ai/zen/go/v1").strip().rstrip("/")
        if go_base and not _is_placeholder_key(go_key):
            providers["opencode-go"] = {"options": {"baseURL": go_base, "apiKey": go_key}}
    if "inferaft" not in providers:
        inf_key = (cfg.get("INFERAFT_API_KEY") or "").strip()
        if _is_placeholder_key(inf_key):
            inf_key = discovered.get("inferaft", "")
        if not _is_placeholder_key(inf_key):
            providers["inferaft"] = {"options": {"baseURL": "https://inferaft.com/v1", "apiKey": inf_key}}
    primaries: list[tuple[str, str, str, str]] = []
    fallbacks: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _normalize_pool_item(item: tuple[str, str, str, str]) -> tuple[str, str, str, str]:
        base, key, model_id, label = item
        base_low = (base or "").strip().lower()
        lbl_low = (label or "").strip().lower()
        if "openrouter.ai" in base_low and not lbl_low.startswith("openrouter/"):
            label = f"openrouter/{label}"
        elif any(h in base_low for h in ZERO_COST_FREE_ONLY_HOSTS) and not lbl_low.startswith(("infron/", "infron.ai/")):
            label = f"infron/{label}"
        return (base, key, model_id, label)

    def _add(dest: list[tuple[str, str, str, str]], item: tuple[str, str, str, str]) -> None:
        item = _normalize_pool_item(item)
        dedup_key = (item[0], item[2])
        if dedup_key not in seen:
            seen.add(dedup_key)
            dest.append(item)

    def _finalize_pools(
        p_list: list[tuple[str, str, str, str]],
        f_list: list[tuple[str, str, str, str]],
    ) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str]]]:
        p_clean = [i for i in p_list if not _is_infron_paid_target(i[3], i[0], i[2])]
        f_clean = [i for i in f_list if not _is_infron_paid_target(i[3], i[0], i[2])]
        paid_or = [i for i in p_clean if _is_openrouter_paid_target(i[3], i[0], i[2])]
        if paid_or:
            p_clean = [i for i in p_clean if i not in paid_or]
            existing_fb = {(i[0], i[2]) for i in f_clean}
            for item in paid_or:
                if (item[0], item[2]) not in existing_fb:
                    f_clean.append(item)
                    existing_fb.add((item[0], item[2]))
        return p_clean, f_clean

    raw_primary = (cfg.get(primary_key) or "").strip() if primary_key else ""
    if raw_primary:
        for item in _resolve_spec_list(raw_primary, cfg, providers):
            _add(primaries, item)

    raw_chain = (cfg.get(chain_key) or "").strip() if chain_key else ""
    if raw_chain:
        dest = fallbacks if primaries else primaries
        for item in _resolve_spec_list(raw_chain, cfg, providers):
            _add(dest, item)
        if primaries or fallbacks:
            return _finalize_pools(primaries, fallbacks)

    # Default primary + DEEPSEEK_FALLBACKS when no task-specific chain is set
    primary_base = cfg["DEEPSEEK_API_BASE"].rstrip("/")
    primary_key_val = cfg["DEEPSEEK_API_KEY"]
    if primary_base and (_ds_autoconfig()._is_local_url(primary_base) or not _is_placeholder_key(primary_key_val)):
        _add(
            primaries,
            (
                primary_base,
                primary_key_val,
                cfg["DEEPSEEK_MODEL"],
                cfg["DEEPSEEK_MODEL"],
            ),
        )
    raw_fb = (cfg.get("DEEPSEEK_FALLBACKS") or "").strip()
    if raw_fb:
        for item in _resolve_spec_list(raw_fb, cfg, providers):
            _add(fallbacks, item)

    if not primaries and not fallbacks:
        for b, k, m, lbl in _ds_autoconfig().synthesize_runtime_fallback_pool(providers, probe_local=True):
            pname = lbl.split("/", 1)[0] if "/" in lbl else ""
            if not _is_zero_cost_allowed(b, m, cfg=cfg):
                continue
            if pname and not _is_zero_cost_allowed(pname, m, cfg=cfg):
                continue
            if not _ds_autoconfig()._is_local_url(b) and _is_placeholder_key(k):
                continue
            _add(primaries, (b, k, m, lbl))
    return _finalize_pools(primaries, fallbacks)


_DEGEN_NUM_RE = re.compile(r"\d+")
_DEGEN_LEADING_COUNTER_RE = re.compile(
    r"^(?:[-*+]\s+|#{1,6}\s+)?"
    r"[*`_\[]*"
    r"(?:(?:step|item|pass|try|attempt|iteration|check|loop|round|turn|line|entry|record|row)\s+)?"
    r"#?\d+[*`_\]]*\s*[.):\-–—]\s*[*`_]*",
    re.IGNORECASE,
)


def _is_substantive_line(line: str, *, min_len: int = 20, min_alnum: int = 2) -> bool:
    return len(line) >= min_len and sum(ch.isalnum() for ch in line) >= min_alnum


def _is_degenerate_repetition(text: str) -> bool:
    """Detect blatant infinite repetition loops from flaky free endpoints.

    Catches:
    1. Single-line exact loops (>= 12 consecutive identical substantive lines).
    2. Multi-line exact block loops (period 2..20, >= 6 consecutive repeats of a
       block containing a substantive line).
    3. Incrementing-counter periodic block loops (period 1..20, >= 10 consecutive
       repeats covering >= 45% of non-empty lines with a verbatim substantive line
       >= 24 chars, avoiding false positives on normal tables/code).
    """
    if not text:
        return False

    # 1. Single-line exact repetition (blank lines ignored).
    lines: list[str] = []
    prev = None
    run = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        lines.append(line)
        if not _is_substantive_line(line, min_len=20, min_alnum=2):
            prev = None
            run = 0
            continue
        if line == prev:
            run += 1
            if run >= 12:
                return True
        else:
            prev = line
            run = 1

    n = len(lines)

    # 2. Multi-line exact block loops (>= 6 consecutive repeats, period 2..20).
    if n >= 12:
        max_exact_p = min(20, n // 6)
        for p in range(2, max_exact_p + 1):
            match_run = 0
            for i in range(p, n):
                if lines[i] == lines[i - p]:
                    match_run += 1
                    if match_run >= 5 * p:
                        block_start = i - p + 1
                        block = lines[block_start : block_start + p]
                        if any(_is_substantive_line(bl, min_len=20, min_alnum=4) for bl in block):
                            return True
                else:
                    match_run = 0

    # 3. Incrementing-counter periodic block loops (>= 10 consecutive repeats,
    #    verbatim substantive line >= 24 chars, >= 45% non-empty line coverage).
    if n < 10:
        return False
    norm_lines = [_DEGEN_NUM_RE.sub("#", l) for l in lines]
    max_counter_p = min(20, n // 10)

    def _check_counter_run(p: int, run_start: int, total_matched: int) -> bool:
        k = total_matched // p
        if k < 10 or (k * p) / n < 0.45:
            return False
        if p == 1:
            prev_body = None
            body_run = 0
            for r in range(k):
                raw_line = lines[run_start + r]
                m = _DEGEN_LEADING_COUNTER_RE.match(raw_line)
                if not m:
                    prev_body = None
                    body_run = 0
                    continue
                body = raw_line[m.end() :].strip()
                if not _is_substantive_line(body, min_len=24, min_alnum=6):
                    prev_body = None
                    body_run = 0
                    continue
                if body == prev_body:
                    body_run += 1
                    if body_run >= 10 and body_run / n >= 0.45:
                        return True
                else:
                    prev_body = body
                    body_run = 1
            return False

        for t in range(p):
            prev_slot = None
            slot_run = 0
            for r in range(k):
                cand = lines[run_start + r * p + t]
                if not _is_substantive_line(cand, min_len=24, min_alnum=6):
                    prev_slot = None
                    slot_run = 0
                    continue
                if cand == prev_slot:
                    slot_run += 1
                    if slot_run >= 10 and (slot_run * p) / n >= 0.45:
                        return True
                else:
                    prev_slot = cand
                    slot_run = 1
        return False

    for p in range(1, max_counter_p + 1):
        match_run = 0
        for i in range(p, n):
            if norm_lines[i] == norm_lines[i - p]:
                match_run += 1
            else:
                if match_run >= 9 * p:
                    run_start = i - match_run - p
                    if _check_counter_run(p, run_start, match_run + p):
                        return True
                match_run = 0
        if match_run >= 9 * p:
            run_start = n - match_run - p
            if _check_counter_run(p, run_start, match_run + p):
                return True

    return False


_LEADING_THINK_BLOCK_RE = re.compile(
    r"^\s*<(?:think|thinking|thought)>[\s\S]*?</(?:think|thinking|thought)>\s*",
    re.IGNORECASE,
)
_UNCLOSED_LEADING_THINK_RE = re.compile(
    r"^\s*<(?:think|thinking|thought)>[\s\S]*$",
    re.IGNORECASE,
)
_TRAILING_LEAKED_TAG_RE = re.compile(
    r"(?:\s*(?:</?(?:rfl:parameter|rfl:invoke|antml:parameter|antml:invoke|antml:function_calls)(?:\s+[^>]*)?>|"
    r"</(?:parameter|invoke|tool_call|function_calls)>|"
    r"<\|(?:im_end|endoftext|eot_id|return|call)\|>|<｜end▁of▁sentence｜>))+\s*$",
    re.IGNORECASE,
)
_LEADING_LEAKED_TOOL_XML_RE = re.compile(
    r"^\s*<(?:rfl:invoke|antml:invoke|antml:function_calls|function_calls|tool_call)(?:\s|>)",
    re.IGNORECASE,
)


def sanitize_model_output(text: str, *, strip_think: bool = True) -> str:
    """Strip leaked LLM reasoning wrappers and trailing tool-call XML/stop tokens."""
    out = (text or "").strip()
    if not out:
        return ""
    if strip_think:
        while True:
            nxt = _LEADING_THINK_BLOCK_RE.sub("", out, count=1).strip()
            if nxt == out:
                break
            out = nxt
        if _UNCLOSED_LEADING_THINK_RE.match(out):
            return ""
    out = _TRAILING_LEAKED_TAG_RE.sub("", out).strip()
    return out


def _is_corrupted_tool_xml_output(text: str) -> bool:
    """Detect raw tool-call XML invocations leaked in a plain text/code response."""
    stripped = (text or "").strip()
    if not stripped:
        return True
    if _LEADING_LEAKED_TOOL_XML_RE.match(stripped):
        return True
    return False


def _is_upstream_error_banner(text: str) -> str | None:
    """Detect upstream billing/key error banners returned inside HTTP 200 content.

    Only inspects compact, non-code-fenced responses (<= 800 chars) so real
    code/document analysis that mentions these phrases is never rejected.
    """
    stripped = (text or "").strip()
    if not stripped or len(stripped) > 800 or "```" in stripped:
        return None
    for tag, pat in common.UPSTREAM_BANNER_PATTERNS:
        if pat.search(stripped):
            return tag
    return None


def _estimate_messages_tokens(messages: list) -> int:
    """Conservative input token estimate (~3 chars/token for code + framing overhead)."""
    chars = sum(len(str(m.get("content", ""))) for m in messages)
    return (chars // 3) + 200


def _is_anthropic_target(base: str, provider_name: str | None = None, providers: dict | None = None) -> bool:
    pname = (provider_name or "").strip().lower()
    if pname in ("anthropic", "agentrouter") or "api.anthropic.com" in (base or "").lower() or "agentrouter.org" in (base or "").lower():
        return True
    if providers and provider_name and isinstance(providers.get(provider_name), dict):
        npm = str(providers[provider_name].get("npm") or "").lower()
        if "anthropic" in npm:
            return True
    return False


def _infer_effective_provider(base: str, model: str, provider_name: str | None = None) -> str:
    if provider_name:
        return smart_router.provider_from_label(f"{provider_name}/{model}")
    low = (base or "").lower()
    if "openrouter.ai" in low:
        return "openrouter" if model.lower().endswith(":free") else "openrouter_paid"
    return _match_provider_alias(low) or ""


def _set_resp_socket_timeout(resp, seconds: float) -> None:
    try:
        raw_sock = getattr(resp.fp, "raw", None)
        if raw_sock is not None and hasattr(raw_sock, "_sock") and raw_sock._sock is not None:
            raw_sock._sock.settimeout(max(0.5, float(seconds)))
    except Exception:
        pass


def _read_http_json_with_deadline(
    resp,
    req_deadline: float,
    timeout: int,
    *,
    max_bytes: int = 16 * 1024 * 1024,
) -> dict:
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        rem = req_deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"Wall-clock timeout ({timeout}s)")
        _set_resp_socket_timeout(resp, max(1.0, rem))
        chunk = resp.read(65536)
        if not chunk:
            break
        total_bytes += len(chunk)
        if max_bytes > 0 and total_bytes > max_bytes:
            raise LLMCallError(
                f"HTTP JSON response exceeded {max_bytes} byte cap",
                kind="response_too_large",
            )
        chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8", errors="replace"))


def _read_openai_sse_with_deadline(
    resp,
    req_deadline: float,
    timeout: int,
    ttft_timeout: float,
    model: str,
    idle_timeout: float = 20.0,
    require_content: bool = False,
    content_ttft_timeout: float | None = None,
) -> dict:
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "text/event-stream" not in ctype:
        return _read_http_json_with_deadline(resp, req_deadline, timeout)

    t_start = time.monotonic()
    eff_ttft_s = max(5.0, float(ttft_timeout))
    eff_content_ttft_s = (
        max(eff_ttft_s, float(content_ttft_timeout))
        if content_ttft_timeout is not None
        else max(5.0, eff_ttft_s + 20.0)
    )
    first_token_deadline = min(req_deadline, t_start + eff_ttft_s)
    first_content_deadline = (
        min(req_deadline, t_start + eff_content_ttft_s)
        if require_content
        else req_deadline
    )
    idle_s = max(5.0, min(float(idle_timeout), eff_ttft_s))
    got_token = False
    got_content = False
    content_parts: list[str] = []
    reasoning_parts: list[str] = []
    usage_obj: dict | None = None
    saw_data = False

    while True:
        now = time.monotonic()
        rem_total = req_deadline - now
        if rem_total <= 0:
            raise TimeoutError(f"Wall-clock timeout ({timeout}s)")
        if not got_token:
            rem_step = first_token_deadline - now
            if rem_step <= 0:
                raise TimeoutError(f"TTFT timeout ({int(ttft_timeout)}s without first token)")
        elif require_content and not got_content:
            rem_content = first_content_deadline - now
            if rem_content <= 0:
                raise TimeoutError(f"Content TTFT timeout ({int(eff_content_ttft_s)}s thinking without visible content)")
            rem_step = min(rem_total, idle_s, rem_content)
        else:
            rem_step = min(rem_total, idle_s)
        _set_resp_socket_timeout(resp, min(rem_total, rem_step))
        raw_line = resp.readline()
        if not raw_line:
            break
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line or line.startswith(":"):
            continue
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if not payload_str:
            continue
        if payload_str == "[DONE]":
            break
        saw_data = True
        try:
            obj = json.loads(payload_str)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        err_obj = obj.get("error")
        if err_obj:
            err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
            err_code = err_obj.get("code") if isinstance(err_obj, dict) else None
            code_int = err_code if isinstance(err_code, int) else None
            if code_int == 429 or "rate limit" in str(err_msg).lower():
                raise LLMCallError(f"SSE rate limit sur {model}: {str(err_msg)[:220]}", status_code=429, kind="rate_limit")
            if code_int is not None and code_int >= 500:
                raise LLMCallError(f"SSE HTTP {code_int} sur {model}: {str(err_msg)[:220]}", status_code=code_int, kind="server_error")
            raise LLMCallError(f"SSE erreur upstream sur {model}: {str(err_msg)[:220]}", status_code=code_int, kind="upstream_error")
        if isinstance(obj.get("usage"), dict):
            usage_obj = obj["usage"]
        choices = obj.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            continue
        delta = choices[0].get("delta") or choices[0].get("message") or {}
        if not isinstance(delta, dict):
            continue
        c = delta.get("content")
        if isinstance(c, str) and c:
            content_parts.append(c)
            got_token = True
            got_content = True
        r = delta.get("reasoning_content") or delta.get("reasoning")
        if isinstance(r, str) and r:
            reasoning_parts.append(r)
            got_token = True

    if not saw_data and not content_parts and not reasoning_parts:
        return {"choices": []}
    msg_out: dict[str, str] = {"content": "".join(content_parts)}
    if reasoning_parts:
        msg_out["reasoning_content"] = "".join(reasoning_parts)
    result: dict = {"choices": [{"message": msg_out}]}
    if usage_obj is not None:
        result["usage"] = usage_obj
    return result


def _raise_for_http_error(exc: urllib.error.HTTPError, eff_prov: str, model: str) -> None:
    import urllib.error

    body = exc.read().decode("utf-8", errors="replace")[:400]
    if eff_prov:
        try:
            quota_tracker.record_response_headers(
                eff_prov, exc.headers, status_code=exc.code, error_body=body
            )
        except Exception:
            pass
    if exc.code == 413:
        raise LLMCallError(
            f"Payload/TPM dépassé (HTTP 413) sur {model}: {body}",
            status_code=413,
            kind="payload_too_large",
        ) from exc
    if exc.code == 429:
        retry_after_s = None
        try:
            raw_ra = exc.headers.get("Retry-After") if exc.headers else None
            if raw_ra:
                retry_after_s = quota_tracker.parse_reset_duration_s(raw_ra, time.time())
        except Exception:
            retry_after_s = None
        raise LLMCallError(
            f"Rate limit atteint (HTTP 429) sur {model}: {body}",
            status_code=429,
            kind="rate_limit",
            retry_after_s=retry_after_s,
        ) from exc
    if exc.code == 402:
        raise LLMCallError(
            f"Crédit épuisé (HTTP 402) sur {model}: {body}",
            status_code=402,
            kind="payment_required",
        ) from exc
    if exc.code in (401, 403, 404):
        raise LLMCallError(
            f"Erreur API HTTP {exc.code} ({model}): {body}",
            status_code=exc.code,
            kind="forbidden",
        ) from exc
    kind = "server_error" if exc.code >= 500 else "error"
    raise LLMCallError(
        f"Erreur API HTTP {exc.code} ({model}): {body}",
        status_code=exc.code,
        kind=kind,
    ) from exc


def _record_token_window_429_for_error(prov: str, exc: LLMCallError, cfg: dict | None = None) -> None:
    low_err = str(exc).lower()
    err_txt = str(exc)[:120]
    ra = exc.retry_after_s if (exc.retry_after_s is not None and exc.retry_after_s > 0) else None
    if common.is_concurrency_429(low_err):
        quota_tracker.record_token_window_429(
            prov,
            err_txt,
            retry_after_s=min(15.0, max(1.0, float(ra))) if ra is not None else 5.0,
            cfg=cfg,
        )
    elif common.is_transient_capacity_429(low_err):
        quota_tracker.record_token_window_429(
            prov,
            err_txt,
            retry_after_s=min(60.0, max(5.0, float(ra))) if ra is not None else 15.0,
            is_capacity=True,
            cfg=cfg,
        )
    else:
        quota_tracker.record_token_window_429(
            prov,
            err_txt,
            retry_after_s=ra,
            is_daily=common.is_daily_quota_429(low_err),
            is_rolling_5h=common.is_rolling_5h_429(low_err),
            cfg=cfg,
        )


def _extract_usage_tokens(data: dict) -> tuple[int, int]:
    """Extract (input_tokens, output_tokens) from OpenAI or Anthropic response payloads."""
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return 0, 0
    in_raw = usage.get("prompt_tokens")
    if in_raw is None:
        in_raw = usage.get("input_tokens")
    out_raw = usage.get("completion_tokens")
    if out_raw is None:
        out_raw = usage.get("output_tokens")
    try:
        in_tok = max(0, int(in_raw or 0))
    except (TypeError, ValueError):
        in_tok = 0
    try:
        out_tok = max(0, int(out_raw or 0))
    except (TypeError, ValueError):
        out_tok = 0
    return in_tok, out_tok


_LEAKED_XML_STOP_SEQUENCES: tuple[str, ...] = (
    "</rfl:parameter>",
    "</rfl:function_calls>",
    "<|im_end|>",
    "<|eot_id|>",
)


def _supports_openai_stop_param(model: str) -> bool:
    """Return False for OpenAI reasoning families that reject the `stop` parameter."""
    base = (model or "").strip().lower().rsplit("/", 1)[-1]
    return not base.startswith(("o1", "o3", "o4", "gpt-5"))


def _call_anthropic_once(
    base: str,
    api_key: str,
    model: str,
    messages: list,
    max_tokens: int,
    timeout: int,
    allow_reasoning_fallback: bool = True,
    cfg: dict | None = None,
    provider_name: str | None = None,
    usage_out: dict | None = None,
    ttft_timeout: int | None = None,
    reasoning_effort: str | None = None,
    content_ttft_timeout: int | None = None,
) -> str:
    import urllib.error
    import urllib.request

    if not _ds_autoconfig()._is_local_url(base) and _is_placeholder_key(api_key):
        raise RuntimeError(
            f"Clé API Anthropic non configurée. Configure ANTHROPIC_API_KEY ou {ENV_PATH}."
        )
    if (provider_name and not _is_zero_cost_allowed(provider_name, model, cfg=cfg)) or not _is_zero_cost_allowed(base, model, cfg=cfg):
        raise LLMCallError(
            f"Sécurité budget: modèle bloqué en routage auto ({model} sur {provider_name or base})",
            status_code=403,
            kind="forbidden",
        )

    system_parts: list[str] = []
    anth_messages: list[dict[str, str]] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").lower()
        content = msg.get("content")
        if isinstance(content, list):
            text = "\n".join(
                str(b.get("text") or "")
                for b in content
                if isinstance(b, dict) and b.get("type") == "text"
            ).strip()
        else:
            text = str(content or "").strip()
        if not text:
            continue
        if role == "system":
            system_parts.append(text)
            continue
        norm_role = "assistant" if role == "assistant" else "user"
        if anth_messages and anth_messages[-1]["role"] == norm_role:
            anth_messages[-1]["content"] += "\n\n" + text
        else:
            anth_messages.append({"role": norm_role, "content": text})
    if not anth_messages:
        anth_messages.append({"role": "user", "content": "Hello."})
    elif anth_messages[0]["role"] != "user":
        anth_messages.insert(0, {"role": "user", "content": "Continue."})

    payload: dict = {
        "model": model,
        "max_tokens": max(256, min(int(max_tokens), 8192)),
        "messages": anth_messages,
        "stop_sequences": list(_LEAKED_XML_STOP_SEQUENCES),
    }
    if system_parts:
        payload["system"] = "\n\n".join(system_parts)

    _agentrouter_route = (
        (provider_name or "").strip().lower() == "agentrouter"
        or "agentrouter.org" in (base or "").lower()
    )
    headers = {
        "Content-Type": "application/json",
        "anthropic-version": "2023-06-01",
        "User-Agent": "claude-cli/2.0.14 (external, cli)" if _agentrouter_route else "antigravity-free-router/1.2",
    }
    if _agentrouter_route:
        headers["x-app"] = "cli"
        headers["anthropic-beta"] = "claude-code-20250219"
    if api_key and not _is_placeholder_key(api_key):
        headers["x-api-key"] = api_key
        if _agentrouter_route:
            headers["Authorization"] = f"Bearer {api_key}"

    url = f"{base.rstrip('/')}/messages"
    eff_prov = _infer_effective_provider(base, model, provider_name) or "anthropic"
    req_deadline = time.monotonic() + max(5, int(timeout))
    data = None
    for _attempt in range(2):
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with _pooled_urlopen(req, timeout=timeout) as resp:
                try:
                    quota_tracker.record_response_headers(eff_prov, resp.headers, status_code=getattr(resp, "status", 200))
                except Exception:
                    pass
                data = _read_http_json_with_deadline(resp, req_deadline, timeout)
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 400 and "stop_sequences" in payload:
                body = exc.read().decode("utf-8", errors="replace")[:500]
                if "stop_sequences" in body.lower() or "stop" in body.lower():
                    payload.pop("stop_sequences", None)
                    continue
                raise LLMCallError(f"HTTP 400 sur {model}: {body}", status_code=400, kind="error") from exc
            _raise_for_http_error(exc, eff_prov, model)
        except TimeoutError as exc:
            raise LLMCallError(f"Timeout réseau vers {url} ({model}): {exc}", kind="timeout") from exc
        except Exception as exc:
            kind = "timeout" if "timed out" in str(exc).lower() else "network"
            raise LLMCallError(f"Erreur réseau vers {url} ({model}): {exc}", kind=kind) from exc

    if usage_out is not None:
        in_tok, out_tok = _extract_usage_tokens(data)
        usage_out["in"] = in_tok
        usage_out["out"] = out_tok

    blocks = data.get("content") or []
    texts = [
        str(b.get("text") or "")
        for b in blocks
        if isinstance(b, dict) and b.get("type") == "text" and b.get("text")
    ]
    raw_content = "\n".join(texts).strip()
    content = sanitize_model_output(raw_content)
    if raw_content:
        if not content or _is_corrupted_tool_xml_output(content):
            raise LLMCallError(
                f"Sortie corrompue (balises tool-call / raisonnement tronqué) sur {model}",
                kind="degenerate",
            )
        banner = _is_upstream_error_banner(content)
        if banner:
            raise LLMCallError(
                f"Erreur upstream en HTTP 200 ({banner}) sur {model}: {content[:160]}",
                kind="upstream_error",
            )
        if _is_degenerate_repetition(content):
            raise LLMCallError(f"Sortie dégénérée (boucle de répétition) sur {model}", kind="degenerate")
        return content
    if allow_reasoning_fallback:
        thinking = "\n".join(
            str(b.get("thinking") or "")
            for b in blocks
            if isinstance(b, dict) and b.get("type") == "thinking" and b.get("thinking")
        ).strip()
        if thinking:
            banner = _is_upstream_error_banner(thinking)
            if banner:
                raise LLMCallError(
                    f"Erreur upstream en HTTP 200 ({banner}) sur {model}: {thinking[:160]}",
                    kind="upstream_error",
                )
            return thinking
    raise LLMCallError(f"Réponse Anthropic vide ({model}): {json.dumps(data)[:300]}", kind="empty")


# Models that routinely exhaust max_tokens inside reasoning_content under
# reasoning_effort="low" (producing empty visible content or TTFT timeouts),
# while accepting reasoning_effort="none" cleanly and fast.
_RUNAWAY_LOW_REASONING_MODELS = frozenset({
    "hy4-flash",
    "mimo-v2.6-flash",
})


def _normalize_reasoning_effort(model: str, reasoning_effort: str | None) -> str:
    effort = (reasoning_effort or "").strip().lower()
    if not effort or effort == "off":
        return ""
    model_tail = (model or "").strip().lower().rsplit("/", 1)[-1]
    if effort == "low" and (
        model_tail in _RUNAWAY_LOW_REASONING_MODELS
        or model_tail.removesuffix("-free") in _RUNAWAY_LOW_REASONING_MODELS
    ):
        return "none"
    return effort


def _call_openai_once(
    base: str,
    api_key: str,
    model: str,
    messages: list,
    max_tokens: int,
    timeout: int,
    allow_reasoning_fallback: bool = True,
    cfg: dict | None = None,
    provider_name: str | None = None,
    usage_out: dict | None = None,
    ttft_timeout: int | None = None,
    reasoning_effort: str | None = None,
    content_ttft_timeout: int | None = None,
) -> str:
    import urllib.error
    import urllib.request

    is_local = _ds_autoconfig()._is_local_url(base)
    if not is_local and _is_placeholder_key(api_key):
        raise RuntimeError(
            f"Clé API non configurée. Ouvre {ENV_PATH} et remplace COLLE_TA_CLE_ICI par ta clé API."
        )
    if (provider_name and not _is_zero_cost_allowed(provider_name, model, cfg=cfg)) or not _is_zero_cost_allowed(base, model, cfg=cfg):
        raise LLMCallError(
            f"Sécurité budget: modèle bloqué en routage auto ({model} sur {provider_name or base})",
            status_code=403,
            kind="forbidden",
        )

    url = f"{base}/chat/completions"
    if "api.groq.com" in base:
        min_tokens = 512
    else:
        min_tokens = 2048
    use_stream = str((cfg or {}).get("DEEPSEEK_STREAM", "1")).strip().lower() not in ("0", "false", "no", "off")
    payload: dict = {
        "model": model,
        "messages": messages,
        "max_tokens": max(min_tokens, min(int(max_tokens), 32768)),
    }
    if use_stream:
        payload["stream"] = True
        payload["stream_options"] = {"include_usage": True}
    effort = _normalize_reasoning_effort(model, reasoning_effort)
    if effort:
        payload["reasoning_effort"] = effort
    if _supports_openai_stop_param(model):
        payload["stop"] = list(_LEAKED_XML_STOP_SEQUENCES)

    _agentrouter_route = (
        (provider_name or "").strip().lower() == "agentrouter"
        or "agentrouter.org" in (base or "").lower()
    )
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "claude-cli/2.0.14 (external, cli)" if _agentrouter_route else "antigravity-free-router/1.2",
    }
    if _agentrouter_route:
        headers["x-app"] = "cli"
    if api_key and not _is_placeholder_key(api_key):
        headers["Authorization"] = f"Bearer {api_key}"
    if "openrouter.ai" in base:
        headers["HTTP-Referer"] = "https://antigravity.google"
        headers["X-Title"] = "Antigravity DeepSeek MCP"
    if provider_name == "opencode-go" or "opencode.ai/" in base:
        headers["x-opencode-session"] = _opencode_session_id()

    eff_prov = _infer_effective_provider(base, model, provider_name)
    req_deadline = time.monotonic() + max(5, int(timeout))
    eff_ttft = max(5, min(int(timeout), int(ttft_timeout or timeout)))
    eff_content_ttft = (
        max(eff_ttft, min(int(timeout), int(content_ttft_timeout)))
        if content_ttft_timeout is not None
        else None
    )

    tried_efforts: set[str] = set()
    if effort:
        tried_efforts.add(effort)
    retried_empty_reasoning = False
    pending_empty_err: LLMCallError | None = None

    for _retry in range(5):
        rem = req_deadline - time.monotonic()
        if rem <= 1.0:
            raise LLMCallError(f"Timeout réseau vers {url} ({model}): Wall-clock timeout ({timeout}s)", kind="timeout")
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        open_timeout = min(rem, float(eff_ttft)) if payload.get("stream") else min(rem, float(timeout))
        data: dict | None = None
        try:
            with _pooled_urlopen(req, timeout=max(2.0, open_timeout)) as resp:
                if eff_prov:
                    try:
                        quota_tracker.record_response_headers(eff_prov, resp.headers, status_code=getattr(resp, "status", 200))
                    except Exception:
                        pass
                if payload.get("stream"):
                    rem_after_open = max(5.0, req_deadline - time.monotonic())
                    data = _read_openai_sse_with_deadline(
                        resp,
                        req_deadline,
                        timeout,
                        ttft_timeout=min(float(eff_ttft), rem_after_open),
                        model=model,
                        require_content=not allow_reasoning_fallback,
                        content_ttft_timeout=(
                            min(float(eff_content_ttft), rem_after_open)
                            if eff_content_ttft is not None
                            else None
                        ),
                    )
                else:
                    data = _read_http_json_with_deadline(resp, req_deadline, timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 400 and (
                "reasoning_effort" in payload
                or payload.get("stream")
                or "stream_options" in payload
                or "stop" in payload
            ):
                if eff_prov:
                    try:
                        quota_tracker.record_response_headers(eff_prov, exc.headers, status_code=exc.code)
                    except Exception:
                        pass
                body = exc.read().decode("utf-8", errors="replace")[:500]
                body_l = body.lower()
                if "stop" in payload and "stop" in body_l:
                    payload.pop("stop", None)
                    continue
                if "stream_options" in payload and ("stream_options" in body_l or "include_usage" in body_l):
                    payload.pop("stream_options", None)
                    continue
                if "reasoning_effort" in payload and any(
                    tok in body_l
                    for tok in (
                        "reasoning_effort",
                        "reasoning",
                        "unknown",
                        "extra",
                        "unrecognized",
                        "unsupported",
                        "not supported",
                        "must be one of",
                    )
                ):
                    cur_effort = str(payload.get("reasoning_effort") or "").lower()
                    tried_efforts.add(cur_effort)
                    if cur_effort == "none" and "minimal" in body_l and "minimal" not in tried_efforts:
                        payload["reasoning_effort"] = "minimal"
                        tried_efforts.add("minimal")
                        continue
                    if (
                        cur_effort in ("none", "minimal")
                        and not retried_empty_reasoning
                        and "low" in body_l
                        and "low" not in tried_efforts
                    ):
                        payload["reasoning_effort"] = "low"
                        tried_efforts.add("low")
                        continue
                    if retried_empty_reasoning and pending_empty_err is not None:
                        raise pending_empty_err from exc
                    payload.pop("reasoning_effort", None)
                    continue
                if payload.get("stream") and "stream" in body_l and "stream_options" not in body_l and "include_usage" not in body_l:
                    payload.pop("stream", None)
                    payload.pop("stream_options", None)
                    continue
                if "stream_options" in payload and any(
                    tok in body_l
                    for tok in ("unknown", "extra", "unrecognized", "unsupported", "not supported")
                ):
                    payload.pop("stream_options", None)
                    continue
                if "stop" in payload and any(
                    tok in body_l
                    for tok in ("unknown", "extra", "unrecognized", "unsupported", "not supported")
                ):
                    payload.pop("stop", None)
                    continue
                raise LLMCallError(f"HTTP 400 sur {model}: {body}", status_code=400, kind="error") from exc
            _raise_for_http_error(exc, eff_prov, model)
        except LLMCallError:
            raise
        except TimeoutError as exc:
            raise LLMCallError(f"Timeout réseau vers {url} ({model}): {exc}", kind="timeout") from exc
        except Exception as exc:
            kind = "timeout" if "timed out" in str(exc).lower() else "network"
            raise LLMCallError(f"Erreur réseau vers {url} ({model}): {exc}", kind=kind) from exc

        if data is None:
            raise LLMCallError(f"Réponse API vide ({model})", kind="empty")

        if usage_out is not None:
            in_tok, out_tok = _extract_usage_tokens(data)
            usage_out["in"] = int(usage_out.get("in", 0)) + in_tok
            usage_out["out"] = int(usage_out.get("out", 0)) + out_tok

        choices = data.get("choices") or []
        if not choices:
            raise LLMCallError(f"Réponse API vide ({model}): {json.dumps(data)[:300]}", kind="empty")
        msg = choices[0].get("message") or {}
        raw_content = (msg.get("content") or "").strip()
        content = sanitize_model_output(raw_content)
        if raw_content:
            if not content or _is_corrupted_tool_xml_output(content):
                raise LLMCallError(
                    f"Sortie corrompue (balises tool-call / raisonnement tronqué) sur {model}",
                    kind="degenerate",
                )
            banner = _is_upstream_error_banner(content)
            if banner:
                raise LLMCallError(
                    f"Erreur upstream en HTTP 200 ({banner}) sur {model}: {content[:160]}",
                    kind="upstream_error",
                )
            if _is_degenerate_repetition(content):
                raise LLMCallError(f"Sortie dégénérée (boucle de répétition) sur {model}", kind="degenerate")
            return content
        reasoning = (msg.get("reasoning_content") or msg.get("reasoning") or "").strip()
        if allow_reasoning_fallback and reasoning:
            banner = _is_upstream_error_banner(reasoning)
            if banner:
                raise LLMCallError(
                    f"Erreur upstream en HTTP 200 ({banner}) sur {model}: {reasoning[:160]}",
                    kind="upstream_error",
                )
            return reasoning
        if reasoning and not allow_reasoning_fallback and not retried_empty_reasoning:
            cur_effort = str(payload.get("reasoning_effort") or "").lower()
            rem_after = req_deadline - time.monotonic()
            if cur_effort != "none" and "none" not in tried_efforts and rem_after >= 12.0:
                tried_efforts.add(cur_effort)
                tried_efforts.add("none")
                retried_empty_reasoning = True
                pending_empty_err = LLMCallError(f"Réponse texte vide ({model}): {json.dumps(msg)[:300]}", kind="empty")
                payload["reasoning_effort"] = "none"
                max_cap = 4096 if "api.groq.com" in base else 16384
                payload["max_tokens"] = min(max_cap, max(int(payload.get("max_tokens", 4096)), 4096) * 2)
                continue
        raise LLMCallError(f"Réponse texte vide ({model}): {json.dumps(msg)[:300]}", kind="empty")

    if pending_empty_err is not None:
        raise pending_empty_err
    raise LLMCallError(f"Réponse API vide ({model})", kind="empty")


def call_openai_http(
    messages: list,
    max_tokens: int,
    cfg: dict,
    chain_key: str | None = None,
    primary_key: str | None = None,
    allow_reasoning_fallback: bool = True,
    per_attempt_timeout_override: int | None = None,
    reasoning_effort: str | None = None,
    allow_paid: bool = True,
    last_resort_paid_only: bool = False,
    exclude_models: set[str] | None = None,
    task_id: str | None = None,
    attempts_out: list[dict] | None = None,
    redactions_out: list[int] | None = None,
    cacheable: bool = False,
) -> tuple[str, str]:
    per_attempt_timeout = max(10, int(per_attempt_timeout_override or cfg.get("DEEPSEEK_TIMEOUT", "45") or "45"))
    total_timeout = max(per_attempt_timeout, int(cfg.get("DEEPSEEK_TOTAL_TIMEOUT", "180") or "180"))
    default_ttft = 45 if per_attempt_timeout >= 90 else 35
    ttft_timeout = max(
        8,
        min(
            per_attempt_timeout,
            int(cfg.get("DEEPSEEK_TTFT_TIMEOUT", str(default_ttft)) or str(default_ttft)),
        ),
    )
    default_content_ttft = min(
        per_attempt_timeout,
        30 if per_attempt_timeout >= 90 else 25,
    )
    explicit_content_ttft = cfg.get("DEEPSEEK_CONTENT_TTFT_TIMEOUT")
    content_ttft_timeout = max(
        8,
        min(
            per_attempt_timeout,
            int(explicit_content_ttft or str(default_content_ttft)),
        ),
    )
    min_remaining = min(
        per_attempt_timeout,
        max(8, int(cfg.get("DEEPSEEK_MIN_REMAINING_TIMEOUT", "18") or "18")),
    )
    deadline = time.monotonic() + total_timeout
    primaries, fallbacks = _resolve_http_pools(cfg, chain_key=chain_key, primary_key=primary_key)
    primaries = [item for item in primaries if not _is_infron_paid_target(item[3], item[0], item[2])]
    fallbacks = [item for item in fallbacks if not _is_infron_paid_target(item[3], item[0], item[2])]
    if last_resort_paid_only:
        primaries = [
            item for item in primaries
            if _is_openrouter_paid_target(item[3], item[0], item[2])
        ]
        fallbacks = [
            item for item in fallbacks
            if _is_openrouter_paid_target(item[3], item[0], item[2])
        ]
    elif not allow_paid:
        primaries = [item for item in primaries if not _is_openrouter_paid_target(item[3], item[0], item[2])]
        fallbacks = [item for item in fallbacks if not _is_openrouter_paid_target(item[3], item[0], item[2])]
    if exclude_models:
        excl = {str(x).strip() for x in exclude_models if str(x).strip()}
        fp = [item for item in primaries if item[3] not in excl]
        ff = [item for item in fallbacks if item[3] not in excl]
        if fp or ff:
            primaries, fallbacks = fp, ff
    est_input_tokens = _estimate_messages_tokens(messages)
    min_out = 2048 if chain_key == "DEEPSEEK_DRAFT_MODELS" else 1024

    # Generalized max_tpm caps across all providers.
    max_tpm_caps = dict(common.get_effective_provider_caps(cfg).get("max_tpm") or {})
    learned_caps = quota_tracker.get_learned_provider_caps()
    for prov, learned_val in (learned_caps.get("max_tpm") or {}).items():
        try:
            learned_val = int(learned_val)
        except (TypeError, ValueError):
            continue
        if learned_val <= 0:
            continue
        norm = str(prov or "").strip().upper().replace("-", "_")
        key = f"DEEPSEEK_{norm}_MAX_TPM"
        explicit = False
        if isinstance(cfg, dict):
            raw = cfg.get(key)
            if raw is not None and str(raw).strip().isdigit():
                explicit = True
        if explicit:
            continue
        if max_tpm_caps.get(prov, 0) > 0:
            max_tpm_caps[prov] = min(max_tpm_caps.get(prov, 0), learned_val)
        else:
            max_tpm_caps[prov] = learned_val

    def _prov_max_tpm(prov: str) -> int:
        return int(max_tpm_caps.get(prov, 0) or 0)

    # Pre-filter: drop candidates whose provider max_tpm is exceeded (if any remain).
    filtered_p = [
        item for item in primaries
        if not (_prov_max_tpm(smart_router.provider_from_label(item[3])) > 0
                and (est_input_tokens + min_out) > _prov_max_tpm(smart_router.provider_from_label(item[3])))
    ]
    filtered_f = [
        item for item in fallbacks
        if not (_prov_max_tpm(smart_router.provider_from_label(item[3])) > 0
                and (est_input_tokens + min_out) > _prov_max_tpm(smart_router.provider_from_label(item[3])))
    ]
    if filtered_p or filtered_f:
        primaries, fallbacks = filtered_p, filtered_f
    by_label = {item[3]: item for item in primaries + fallbacks}

    cache_enabled = (
        bool(cacheable)
        and str(cfg.get("DEEPSEEK_RESPONSE_CACHE", "1")).strip().lower() not in ("0", "false", "no", "off")
    )
    cache_key: str | None = None
    inflight_ev: threading.Event | None = None
    inflight_box: dict | None = None
    if cache_enabled:
        try:
            cache_ttl = max(1.0, float(cfg.get("DEEPSEEK_RESPONSE_CACHE_TTL_S", "300") or "300"))
        except (TypeError, ValueError):
            cache_ttl = 300.0
        key_payload = {
            "messages": messages,
            "max_tokens": int(max_tokens),
            "chain_key": chain_key,
            "primary_key": primary_key,
            "reasoning_effort": reasoning_effort,
            "allow_paid": bool(allow_paid),
            "last_resort_paid_only": bool(last_resort_paid_only),
            "exclude": sorted(exclude_models or ()),
            "targets": [(item[3], item[0], item[2]) for item in primaries + fallbacks],
        }
        cache_key = hashlib.sha256(
            json.dumps(key_payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
        ).hexdigest()
        wait_pair: tuple[threading.Event, dict] | None = None
        with _RESPONSE_CACHE_LOCK:
            now_m = time.monotonic()
            cached = _RESPONSE_CACHE.get(cache_key)
            if cached is not None:
                c_ts, c_text, c_model = cached
                if (now_m - c_ts) <= cache_ttl:
                    if attempts_out is not None:
                        attempts_out.append(
                            task_ledger.make_attempt(len(attempts_out) + 1, c_model, "ok", cache_hit=True)
                        )
                    return c_text, c_model
                _RESPONSE_CACHE.pop(cache_key, None)
            existing_inflight = _INFLIGHT_REQUESTS.get(cache_key)
            if existing_inflight is not None:
                wait_pair = existing_inflight
            else:
                inflight_ev = threading.Event()
                inflight_box = {}
                _INFLIGHT_REQUESTS[cache_key] = (inflight_ev, inflight_box)
        if wait_pair is not None:
            w_ev, w_box = wait_pair
            w_ev.wait(timeout=max(1.0, float(total_timeout)))
            if w_box.get("ok"):
                c_text = str(w_box["text"])
                c_model = str(w_box["model"])
                if attempts_out is not None:
                    attempts_out.append(
                        task_ledger.make_attempt(len(attempts_out) + 1, c_model, "ok", cache_hit=True)
                    )
                return c_text, c_model
            cache_key = None

    def _finish_inflight(ok_text: str | None = None, ok_label: str | None = None) -> None:
        if cache_key is None:
            return
        with _RESPONSE_CACHE_LOCK:
            if ok_text is not None and ok_label is not None:
                if len(_RESPONSE_CACHE) >= _RESPONSE_CACHE_MAX:
                    oldest_k = min(_RESPONSE_CACHE.items(), key=lambda kv: kv[1][0])[0]
                    _RESPONSE_CACHE.pop(oldest_k, None)
                _RESPONSE_CACHE[cache_key] = (time.monotonic(), ok_text, ok_label)
                if inflight_box is not None:
                    inflight_box["ok"] = True
                    inflight_box["text"] = ok_text
                    inflight_box["model"] = ok_label
            if inflight_ev is not None:
                cur = _INFLIGHT_REQUESTS.get(cache_key)
                if cur is not None and cur[0] is inflight_ev:
                    _INFLIGHT_REQUESTS.pop(cache_key, None)
        if inflight_ev is not None:
            inflight_ev.set()

    smart = str(cfg.get("DEEPSEEK_SMART_ROUTING", "1")).strip().lower() not in ("0", "false", "no", "off")
    use_smart = last_resort_paid_only or (smart and bool(primary_key) and bool(cfg.get(primary_key)))
    if use_smart:
        plan, claimed_first = smart_router.plan_and_claim_first(
            [item[3] for item in primaries],
            [item[3] for item in fallbacks],
            cfg,
        )
    else:
        plan = [(item[3], False, True) for item in primaries + fallbacks]
        claimed_first = None

    if last_resort_paid_only:
        plan = plan[:1]

    if len(plan) >= 2 and total_timeout > min_remaining + 10:
        per_attempt_timeout = min(
            per_attempt_timeout,
            max(min_remaining, total_timeout - min_remaining - 2),
        )

    oc_providers = load_opencode_providers()
    try:
        q_snap = quota_tracker.read_quota_snapshot(cfg)
    except Exception:
        q_snap = {}
    errors = []
    busy_providers: set[str] = set()
    provider_timeout_spend: dict[str, float] = {}
    family_timeout_spend: dict[str, float] = {}
    max_provider_timeout_s = max(45.0, min(90.0, float(total_timeout) * 0.45))
    max_family_timeout_s = max(35.0, min(65.0, float(total_timeout) * 0.35))
    is_mega_payload = (est_input_tokens * 4) > MAX_CONTEXT_BYTES_HTTP
    raw_max_att = cfg.get("DEEPSEEK_MAX_FALLBACK_ATTEMPTS") if isinstance(cfg, dict) else None
    try:
        max_attempts = int(raw_max_att) if raw_max_att is not None and str(raw_max_att).strip() else (4 if is_mega_payload else 8)
    except (TypeError, ValueError):
        max_attempts = 4 if is_mega_payload else 8
    max_attempts = max(1, max_attempts)
    network_attempts = 0
    redacted_messages: list[dict] | None = None
    redacted_http_logged = False

    def _model_family_key(lbl: str) -> str:
        prov = smart_router.provider_from_label(lbl)
        rest = lbl.split("/", 1)[1] if "/" in lbl else lbl
        slug = rest.rsplit("/", 1)[-1].split(":", 1)[0].lower()
        head = slug.split("-", 1)[0] if "-" in slug else slug
        return f"{prov}/{head}"

    for idx, (label, is_primary_slot, is_deferred_slot) in enumerate(plan):
        pre_claimed = bool(use_smart and idx == 0 and claimed_first == label)
        if network_attempts >= max_attempts:
            if pre_claimed:
                smart_router.refund_claim(label)
            errors.append(f"Max fallback attempts ({max_attempts}) reached before {label}")
            break
        target = by_label.get(label)
        if not target:
            if pre_claimed:
                smart_router.refund_claim(label)
            continue
        remaining = deadline - time.monotonic()
        min_needed = 8 if idx == 0 else min_remaining
        if remaining < min_needed:
            if pre_claimed:
                smart_router.refund_claim(label)
            errors.append(
                f"Budget global ({total_timeout}s) atteint avant {label} ({int(max(0, remaining))}s restantes < {min_needed}s)"
            )
            break
        base, api_key, model, _lbl = target
        attempt_timeout = min(per_attempt_timeout, max(8, int(remaining)))
        attempt_ttft = min(ttft_timeout, attempt_timeout)
        attempt_content_ttft = min(content_ttft_timeout, attempt_timeout)
        attempt_max_tokens = int(max_tokens)
        _eff_prov_for_clamp = smart_router.provider_from_label(label)
        _prov_cap = _prov_max_tpm(_eff_prov_for_clamp)
        if _prov_cap > 0:
            avail = max(min_out, _prov_cap - est_input_tokens)
            attempt_max_tokens = min(attempt_max_tokens, avail)
        prov_name = label.split("/", 1)[0] if "/" in label else None
        eff_prov_name = smart_router.provider_from_label(label)
        fam_key = _model_family_key(label)
        if eff_prov_name in busy_providers:
            if pre_claimed:
                smart_router.refund_claim(label)
            continue
        rem_plan = plan[idx + 1:]
        if (
            provider_timeout_spend.get(eff_prov_name, 0.0) >= max_provider_timeout_s
            and any(smart_router.provider_from_label(nxt[0]) != eff_prov_name for nxt in rem_plan)
        ):
            if pre_claimed:
                smart_router.refund_claim(label)
            errors.append(
                f"Timeout budget cap ({eff_prov_name}, {provider_timeout_spend[eff_prov_name]:.0f}s) skipped {label}"
            )
            continue
        if (
            family_timeout_spend.get(fam_key, 0.0) >= max_family_timeout_s
            and any(_model_family_key(nxt[0]) != fam_key for nxt in rem_plan)
        ):
            if pre_claimed:
                smart_router.refund_claim(label)
            errors.append(
                f"Timeout budget cap ({fam_key}, {family_timeout_spend[fam_key]:.0f}s) skipped {label}"
            )
            continue
        cp_prov = (
            common.resolve_credit_pool_provider(prov_name or eff_prov_name, oc_providers)
            or common.resolve_credit_pool_provider(base, oc_providers)
        )
        if cp_prov is not None:
            cp_ok, cp_reason = _is_credit_pool_model_allowed(
                cp_prov, model, cfg=cfg, quota_snapshot=q_snap
            )
            if not cp_ok:
                if pre_claimed:
                    smart_router.refund_claim(label)
                errors.append(f"Credit-pool pacing ({label}): {cp_reason}")
                continue
        if eff_prov_name in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
            fits, tw_reason = quota_tracker.can_fit_token_window(eff_prov_name, est_input_tokens, cfg=cfg)
            if not fits:
                if pre_claimed:
                    smart_router.refund_claim(label)
                errors.append(f"Token-window cap ({label}): {tw_reason}")
                continue
        caller = _call_anthropic_once if _is_anthropic_target(base, prov_name, oc_providers) else _call_openai_once
        t0 = time.monotonic()
        usage_out: dict[str, int] = {}
        try:
            with smart_router.acquire_provider_slot(eff_prov_name, wait_s=0.25, cfg=cfg) as got_slot:
                if not got_slot:
                    busy_providers.add(eff_prov_name)
                    if pre_claimed:
                        smart_router.refund_claim(label)
                    errors.append(f"Concurrency cap reached ({eff_prov_name}) for {label}")
                    continue
                if use_smart and not pre_claimed:
                    if not smart_router.try_claim_candidate(
                        label, is_primary_slot, cfg, allow_deferred=is_deferred_slot
                    ):
                        continue
                network_attempts += 1
                is_local_target = (
                    common.is_local_url(base)
                    or (eff_prov_name in common.LOCAL_FREE_PROVIDERS and not str(base or "").strip())
                )
                if is_local_target:
                    send_messages = messages
                else:
                    if redacted_messages is None:
                        redacted_messages, n_red_http = _redact_secrets_for_external(messages, cfg=cfg)
                        if n_red_http > 0 and not redacted_http_logged:
                            redacted_http_logged = True
                            if redactions_out is not None:
                                redactions_out.append(n_red_http)
                    send_messages = redacted_messages
                text = caller(
                    base,
                    api_key,
                    model,
                    send_messages,
                    attempt_max_tokens,
                    attempt_timeout,
                    allow_reasoning_fallback=allow_reasoning_fallback,
                    cfg=cfg,
                    provider_name=prov_name,
                    usage_out=usage_out,
                    ttft_timeout=attempt_ttft,
                    reasoning_effort=reasoning_effort,
                    content_ttft_timeout=attempt_content_ttft,
                )
            dt_ok = max(0.0, time.monotonic() - t0)
            in_tok = int(usage_out.get("in", 0) or 0)
            out_tok = int(usage_out.get("out", 0) or 0)
            rec_in = in_tok if (in_tok + out_tok) > 0 else est_input_tokens
            rec_out = out_tok if (in_tok + out_tok) > 0 else max(1, len(text) // 4)
            if eff_prov_name in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
                try:
                    quota_tracker.record_token_usage(
                        eff_prov_name,
                        rec_in + rec_out,
                        prompt_tokens=rec_in,
                        completion_tokens=rec_out,
                        cfg=cfg,
                    )
                except Exception:
                    pass
            if use_smart:
                smart_router.record_success(
                    label,
                    dt_ok,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                )
            if attempts_out is not None:
                attempts_out.append(
                    task_ledger.make_attempt(
                        len(attempts_out) + 1,
                        label,
                        "ok",
                        duration_s=dt_ok,
                        input_tokens=rec_in,
                        output_tokens=rec_out,
                    )
                )
            _finish_inflight(text, label)
            return text, label
        except LLMCallError as exc:
            elapsed_err = max(0.0, time.monotonic() - t0)
            if exc.kind in ("timeout", "ttft_timeout", "content_ttft_timeout") or "timeout" in str(exc).lower():
                provider_timeout_spend[eff_prov_name] = provider_timeout_spend.get(eff_prov_name, 0.0) + elapsed_err
                family_timeout_spend[fam_key] = family_timeout_spend.get(fam_key, 0.0) + elapsed_err
            err_in_tok = int(usage_out.get("in", 0) or 0) or est_input_tokens
            err_out_tok = int(usage_out.get("out", 0) or 0)
            if use_smart:
                smart_router.record_failure(
                    label,
                    str(exc),
                    status_code=exc.status_code,
                    kind=exc.kind,
                    latency_s=elapsed_err,
                    input_tokens=err_in_tok,
                    output_tokens=err_out_tok,
                    retry_after_s=exc.retry_after_s,
                )
            if attempts_out is not None:
                st = (
                    "rate_limited"
                    if (exc.status_code == 429 or exc.kind == "rate_limit")
                    else "timeout"
                    if (exc.kind and "timeout" in str(exc.kind)) or "timeout" in str(exc).lower()
                    else "error"
                )
                attempts_out.append(
                    task_ledger.make_attempt(
                        len(attempts_out) + 1,
                        label,
                        st,
                        duration_s=elapsed_err,
                        input_tokens=err_in_tok,
                        output_tokens=err_out_tok,
                        error=str(exc),
                    )
                )
            if eff_prov_name in common.DEFAULT_PROVIDER_TOKEN_WINDOWS and (exc.status_code == 429 or exc.kind == "rate_limit"):
                try:
                    _record_token_window_429_for_error(eff_prov_name, exc, cfg=cfg)
                except Exception as exc:
                    print(f"[free-router] WARN: failed to record 429 window for {eff_prov_name}: {exc}", file=sys.stderr)
            errors.append(str(exc))
        except RuntimeError as exc:
            elapsed_err = max(0.0, time.monotonic() - t0)
            if "timeout" in str(exc).lower():
                provider_timeout_spend[eff_prov_name] = provider_timeout_spend.get(eff_prov_name, 0.0) + elapsed_err
                family_timeout_spend[fam_key] = family_timeout_spend.get(fam_key, 0.0) + elapsed_err
            err_in_tok = int(usage_out.get("in", 0) or 0) or est_input_tokens
            err_out_tok = int(usage_out.get("out", 0) or 0)
            if use_smart:
                smart_router.record_failure(
                    label,
                    str(exc),
                    latency_s=elapsed_err,
                    input_tokens=err_in_tok,
                    output_tokens=err_out_tok,
                )
            if attempts_out is not None:
                st = "timeout" if "timeout" in str(exc).lower() else "error"
                attempts_out.append(
                    task_ledger.make_attempt(
                        len(attempts_out) + 1,
                        label,
                        st,
                        duration_s=elapsed_err,
                        input_tokens=err_in_tok,
                        output_tokens=err_out_tok,
                        error=str(exc),
                    )
                )
            errors.append(str(exc))
    _finish_inflight()
    raise RuntimeError("Tous les modèles configurés ont échoué: " + " | ".join(errors))


def _call_opencode_compat(messages: list, cfg: dict, **oc_kwargs) -> tuple[str, str]:
    kwargs = dict(oc_kwargs)
    for _ in range(6):
        try:
            return call_opencode(messages, cfg, **kwargs)
        except TypeError as exc:
            msg = str(exc)
            drop = [
                k for k in (
                    "task_id",
                    "attempts_out",
                    "redactions_out",
                    "last_resort_paid_only",
                    "allow_paid",
                    "exclude_models",
                )
                if k in kwargs and k in msg
            ]
            if not drop:
                m = re.search(r"unexpected keyword argument ['\"]([^'\"]+)['\"]", msg)
                if m and m.group(1) in kwargs:
                    drop = [m.group(1)]
            if not drop:
                raise
            for k in drop:
                kwargs.pop(k, None)
    return call_opencode(messages, cfg, **kwargs)


def call_llm(
    messages: list,
    max_tokens: int = 4096,
    chain_key: str | None = None,
    primary_key: str | None = None,
    allow_reasoning_fallback: bool = True,
    per_attempt_timeout_override: int | None = None,
    reasoning_effort: str | None = None,
    allow_paid: bool = True,
    last_resort_paid_only: bool = False,
    exclude_models: set[str] | None = None,
    cfg: dict | None = None,
    task_id: str | None = None,
    attempts_out: list[dict] | None = None,
    redactions_out: list[int] | None = None,
    cacheable: bool = False,
) -> tuple[str, str]:
    if cfg is None:
        cfg = load_config()
    if cfg["DEEPSEEK_BACKEND"].lower() == "opencode":
        oc_kwargs: dict = {"allow_paid": allow_paid}
        if last_resort_paid_only:
            oc_kwargs["last_resort_paid_only"] = True
        if exclude_models:
            oc_kwargs["exclude_models"] = exclude_models
        if task_id is not None:
            oc_kwargs["task_id"] = task_id
        if attempts_out is not None:
            oc_kwargs["attempts_out"] = attempts_out
        if redactions_out is not None:
            oc_kwargs["redactions_out"] = redactions_out
        return _call_opencode_compat(messages, cfg, **oc_kwargs)
    http_kwargs: dict = {
        "chain_key": chain_key,
        "primary_key": primary_key,
        "allow_reasoning_fallback": allow_reasoning_fallback,
        "per_attempt_timeout_override": per_attempt_timeout_override,
        "reasoning_effort": reasoning_effort,
        "allow_paid": allow_paid,
        "exclude_models": exclude_models,
    }
    if last_resort_paid_only:
        http_kwargs["last_resort_paid_only"] = True
    if task_id is not None:
        http_kwargs["task_id"] = task_id
    if attempts_out is not None:
        http_kwargs["attempts_out"] = attempts_out
    if redactions_out is not None:
        http_kwargs["redactions_out"] = redactions_out
    if cacheable:
        http_kwargs["cacheable"] = True
    return call_openai_http(messages, max_tokens, cfg, **http_kwargs)


PROTECTED_SECRET_REL_PATHS = (
    ".gemini/config/free-router.env",
    ".gemini/.env",
    ".config/opencode/service.json",
    ".dsh/.credentials.yaml",
    ".config/antigravity/byok-secrets.json",
    ".netrc",
    ".aws/credentials",
    ".kube/config",
    ".gnupg/secring.gpg",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
)


_ENV_ALLOWED_NAMES = frozenset({".env.example", ".env.template", ".env.sample"})
_SSH_PROTECTED_NAMES = frozenset({
    "config",
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "known_hosts.old",
})
_SYSTEM_SECRET_PATHS = frozenset({"/etc/shadow", "/etc/gshadow"})


def _is_protected_secret_path(path: Path) -> bool:
    """Return True if path (literal or resolved symlink target) is a protected secret file."""
    home = Path.home()
    raw = path.expanduser()
    try:
        resolved = raw.resolve(strict=False)
    except OSError:
        resolved = raw
    ssh_dirs = {home / ".ssh", (home / ".ssh").resolve(strict=False)}
    gnupg_priv_dirs = {
        home / ".gnupg" / "private-keys-v1.d",
        (home / ".gnupg" / "private-keys-v1.d").resolve(strict=False),
    }
    protected_targets = set()
    for rel in PROTECTED_SECRET_REL_PATHS:
        protected_targets.add(home / rel)
        protected_targets.add((home / rel).resolve(strict=False))
    for cand in (raw, resolved):
        if cand in protected_targets:
            return True
        if str(cand) in _SYSTEM_SECRET_PATHS:
            return True
        if cand in gnupg_priv_dirs or cand.parent in gnupg_priv_dirs:
            return True
        name_lower = cand.name.lower()
        if (name_lower == ".env" or name_lower.startswith(".env.")) and name_lower not in _ENV_ALLOWED_NAMES:
            return True
        if cand.parent in ssh_dirs and not cand.name.endswith(".pub"):
            if (
                cand.name in _SSH_PROTECTED_NAMES
                or cand.name.startswith("id_")
                or cand.name.endswith((".pem", ".key"))
            ):
                return True
    return False


def total_files_bytes(paths: list) -> int:
    total = 0
    for p in paths:
        try:
            path = Path(p).expanduser()
            if _is_protected_secret_path(path):
                continue
            if path.is_file():
                total += path.stat().st_size
        except OSError:
            continue
    return total


def read_files_bundle(paths: list, max_bytes: int, line_numbers: bool = False) -> str:
    chunks = []
    total = 0
    for p in paths:
        path = Path(p).expanduser()
        remaining = max_bytes - total
        if remaining <= 0:
            chunks.append(f"=== {p} (SKIPPED: context cap reached) ===\n")
            continue
        if _is_protected_secret_path(path):
            raise RuntimeError(
                f"Sécurité: lecture refusée pour le fichier de secrets protégé ({p})."
            )
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise RuntimeError(
                    f"Sécurité: lecture refusée sur un lien symbolique ({p})."
                ) from exc
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                chunks.append(f"=== {p} (NOT FOUND) ===\n")
                continue
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                chunks.append(f"=== {p} (NOT FOUND) ===\n")
                continue
            if _is_protected_secret_path(path.resolve()):
                raise RuntimeError(
                    f"Sécurité: lecture refusée pour le fichier de secrets protégé ({p})."
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(remaining + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        truncated = len(raw) > remaining
        chunk = raw[:remaining]
        total += len(chunk)
        text = chunk.decode("utf-8", errors="replace")
        if line_numbers:
            numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(text.splitlines(), 1))
            text = numbered
        suffix = "\n...[TRUNCATED]..." if truncated else ""
        chunks.append(f"=== {path} ===\n{text}{suffix}\n")
    return "\n".join(chunks)


def strip_outer_code_fence(text: str) -> str:
    m = re.match(r"^```[a-zA-Z0-9_+-]*\n(.*)\n```$", text.strip(), re.DOTALL)
    return m.group(1) if m else text


CRITIC_SYSTEM_PROMPT = (
    "You are an independent adversarial code reviewer and critic. "
    "Hunt aggressively for real bugs, security flaws, auth/path bypasses, concurrency races, "
    "resource leaks, regressions, and unhandled edge cases. "
    "Skip praise and style nits unless they hide a bug. "
    "Respond concisely using exact tags: [BLOCKER], [HIGH], [NIT] (each citing file/line or symbol + concrete fix), "
    "and end with exactly one line: [VERDICT: PASS] or [VERDICT: CHANGES_REQUESTED]."
)


def build_critic_prompt(prompt: str, context_label: str = "diff") -> str:
    """Wrap raw review content in an adversarial critic prompt."""
    label = (context_label or "diff").strip() or "diff"
    body = (prompt or "").strip()
    return (
        f"Perform an independent adversarial review of the following {label}.\n"
        "Verify invariants, failure paths, error handling, boundary conditions, and security boundaries.\n"
        "If no real defect exists, explain briefly what you checked and output [VERDICT: PASS].\n"
        "Otherwise list every defect tagged [BLOCKER], [HIGH], or [NIT] and output [VERDICT: CHANGES_REQUESTED].\n\n"
        f"{body}"
    )


TOOLS = [
    {
        "name": "free_ask",
        "description": (
            "Query the local multi-provider free-model router ($0 Antigravity quota) for Q&A, "
            "drafting text/code, explanations, or a second opinion."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "The prompt or task for the free-model router."},
                "system": {"type": "string", "description": "Optional system instruction."},
                "max_tokens": {"type": "integer", "description": "Max output tokens (default 4096)."},
                "allow_paid": {"type": "boolean", "description": "Allow fallback to paid OpenRouter models (default false)."},
                "mode": {
                    "type": "string",
                    "enum": ["default", "critic"],
                    "description": "Optional mode: 'critic' runs an independent adversarial review.",
                },
                "exclude_model": {
                    "type": "string",
                    "description": "Optional model label to exclude from candidates (e.g. for independent critic review).",
                },
            },
            "required": ["prompt"],
        },
    },
    {
        "name": "free_analyze_files",
        "description": (
            "Read one or more local files directly on disk and have the free-model router ($0 AGY quota) "
            "analyze, summarize, or extract facts from them, returning a concise response to save Antigravity context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Absolute paths of files to read and analyze.",
                },
                "instruction": {
                    "type": "string",
                    "description": "What to analyze, summarize, or extract from the files.",
                },
                "max_tokens": {"type": "integer", "description": "Max output tokens (default 6144; min 4096 for reasoning headroom)."},
                "allow_paid": {"type": "boolean", "description": "Allow fallback to paid OpenRouter models (default false)."},
            },
            "required": ["paths", "instruction"],
        },
    },
    {
        "name": "free_write_draft",
        "description": (
            "Have the free-model router ($0 AGY quota) generate a complete file (boilerplate, unit tests, docs, scripts) "
            "optionally using local context files, and write it directly to output_path."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_path": {"type": "string", "description": "Absolute path of the file to write."},
                "instruction": {"type": "string", "description": "Exact specification of the file to generate."},
                "context_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional absolute paths of reference files.",
                },
                "max_tokens": {"type": "integer", "description": "Max output tokens (default 4096)."},
                "allow_paid": {"type": "boolean", "description": "Allow fallback to paid OpenRouter models (default false)."},
            },
            "required": ["output_path", "instruction"],
        },
    },
    {
        "name": "free_agent_task",
        "description": (
            "Delegate a full autonomous multi-step coding task (read/edit files, lint cleanup, unit tests, "
            "well-specified features/refactors) to the free-model router via OpenCode inside workspace_dir "
            "($0 Antigravity quota). Sync MCP calls are capped ~160s; for jobs expected to take >2 minutes "
            "pass background:true and poll free_agent_status, or use CLI `free-router agent`. "
            "Returns a concise summary of changes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_dir": {
                    "type": "string",
                    "description": "Absolute path of the project or git worktree directory to operate in.",
                },
                "task": {
                    "type": "string",
                    "description": "Clear, self-contained specification (target files, interfaces, acceptance checks).",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": (
                        "Max total runtime in seconds. Sync MCP default 160, capped at 165 to stay below "
                        "Antigravity's 180s MCP timeout. background:true and CLI `free-router agent` "
                        "default to 300, max 600."
                    ),
                },
                "background": {
                    "type": "boolean",
                    "description": (
                        "If true, start the agent job asynchronously and return immediately with job_id + "
                        "log_path. Poll free_agent_status until succeeded/failed. Use for multi-file edits, "
                        "test suites, or refactors expected to take >2 minutes."
                    ),
                },
                "allow_paid": {"type": "boolean", "description": "Allow fallback to paid OpenRouter models (default false)."},
            },
            "required": ["workspace_dir", "task"],
        },
    },
    {
        "name": "free_agent_status",
        "description": (
            "Poll or cancel a background free_agent_task job. Returns status (queued/running/succeeded/failed/cancelled), "
            "log_path, recent progress, and the final summary when complete."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {
                    "type": "string",
                    "description": "32-char hex job_id returned by free_agent_task with background:true.",
                },
                "action": {
                    "type": "string",
                    "enum": ["status", "cancel"],
                    "description": "Action to perform: 'status' (default) to poll, or 'cancel' to terminate a queued/running job.",
                },
            },
            "required": ["job_id"],
        },
    },
]


_TOOL_REQUIRED_ARGS: dict[str, tuple[str, ...]] = {
    "free_ask": ("prompt",),
    "deepseek_ask": ("prompt",),
    "free_analyze_files": ("paths", "instruction"),
    "deepseek_analyze_files": ("paths", "instruction"),
    "free_write_draft": ("output_path", "instruction"),
    "deepseek_write_draft": ("output_path", "instruction"),
    "free_agent_status": ("job_id",),
    "deepseek_agent_status": ("job_id",),
    "free_agent_task": ("workspace_dir", "task"),
    "deepseek_agent_task": ("workspace_dir", "task"),
}


def _validate_draft_output_path(out_path: Path) -> None:
    """Guard the draft output target against secrets, symlink swaps, and non-regular targets."""
    if _is_protected_secret_path(out_path):
        raise RuntimeError(
            f"Sécurité: écriture refusée sur le fichier de secrets protégé ({out_path})."
        )
    if _is_protected_secret_path(out_path.parent.resolve() / out_path.name):
        raise RuntimeError(
            f"Sécurité: écriture refusée sur le fichier de secrets protégé ({out_path})."
        )
    try:
        st = os.lstat(out_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(
            f"Sécurité: écriture refusée sur un lien symbolique existant ({out_path})."
        )
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(
            f"Sécurité: écriture refusée sur une cible non-régulière ({out_path})."
        )


def _exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        chain.append(cur)
        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
    return chain


def _last_resort_paid_within_budget(cfg: dict) -> bool:
    min_floor = float(getattr(quota_tracker, "OPENROUTER_PAID_MIN_REMAINING_USD", 0.25))
    try:
        q_snap = quota_tracker.read_quota_snapshot(cfg)
        if isinstance(q_snap, dict):
            orr = q_snap.get("openrouter")
            if isinstance(orr, dict):
                if bool(orr.get("paid_blocked")):
                    return False
                rem = orr.get("limit_remaining")
                if rem is not None:
                    try:
                        if float(rem) <= min_floor:
                            return False
                    except (TypeError, ValueError):
                        pass
            cps = q_snap.get("credit_pools")
            if isinstance(cps, dict):
                for key in ("openrouter_paid", "openrouter"):
                    cp = cps.get(key)
                    if isinstance(cp, dict) and cp.get("balance_usd") is not None:
                        try:
                            if float(cp["balance_usd"]) <= min_floor:
                                return False
                        except (TypeError, ValueError):
                            pass
        pacing = quota_tracker.get_provider_pacing(
            q_snap, "openrouter_paid", "openrouter_paid", cfg=cfg
        )
        if pacing.get("hard_block"):
            return False
    except Exception:
        pass
    try:
        state_path = smart_router.STATE_PATH
        if state_path.is_file():
            now = time.time()
            lock_path = smart_router.LOCK_PATH
            with smart_router._read_state_locked(
                state_path=state_path, lock_path=lock_path, now=now
            ) as (state, ts):
                caps = smart_router._hard_rpd_caps(
                    cfg, quota_path=smart_router._quota_path_for(state_path)
                )
                cap = caps.get("openrouter_paid")
                if cap is None:
                    cap = common.DEFAULT_PROVIDER_HARD_RPD_CAPS.get("openrouter_paid", 25)
                if cap > 0 and smart_router._provider_daily_count(
                    state, "openrouter_paid", smart_router._today_str(ts)
                ) >= cap:
                    return False
    except Exception:
        pass
    return True


def _exception_is_upstream_provider_failure(exc: BaseException, attempts_out: list[dict]) -> bool:
    for err in _exception_chain(exc):
        if isinstance(err, (ValueError, FileNotFoundError, IsADirectoryError, NotADirectoryError, PermissionError)):
            return False
        if getattr(err, "status_code", None) == 400:
            return False
    text = str(exc)
    if re.search(r"\bHTTP\s*400\b", text, re.IGNORECASE):
        return False
    if "Critic requested changes" in text:
        return False
    for attempt in attempts_out or []:
        if not isinstance(attempt, dict):
            continue
        status = str(attempt.get("status") or "").strip().lower()
        if status in ("ok", "accepted", "changes_requested", "cache_hit"):
            return False
        if attempt.get("verdict") == "CHANGES_REQUESTED":
            return False
        err_text = str(attempt.get("error") or "")
        if re.search(r"\bHTTP\s*400\b", err_text, re.IGNORECASE):
            return False
    return True


def _resolve_allow_paid(args: dict, cfg: dict, env_key: str) -> tuple[bool, bool]:
    if "allow_paid" in args and args.get("allow_paid") is not None:
        if not bool(args.get("allow_paid")):
            return False, True
        return True, False
    return _truthy_flag(cfg.get(env_key, cfg.get("DEEPSEEK_ALLOW_PAID", "0"))), False


def _should_attempt_last_resort_paid(
    args: dict,
    cfg: dict,
    initial_allow_paid: bool,
    exc: BaseException,
    attempts_out: list[dict],
) -> bool:
    try:
        if "allow_paid" in args and args.get("allow_paid") is not None and not bool(args.get("allow_paid")):
            return False
        if initial_allow_paid:
            return False
        raw_allow = cfg.get("DEEPSEEK_ALLOW_PAID")
        if raw_allow is None:
            raw_allow = os.environ.get("DEEPSEEK_ALLOW_PAID", "1")
        if str(raw_allow).strip().lower() == "0":
            return False
        raw_last_resort = cfg.get("DEEPSEEK_OPENROUTER_LAST_RESORT")
        if raw_last_resort is None:
            raw_last_resort = os.environ.get("DEEPSEEK_OPENROUTER_LAST_RESORT", "1")
        if str(raw_last_resort).strip().lower() in ("0", "false", "no", "off", ""):
            return False
        if not _last_resort_paid_within_budget(cfg):
            return False
        if not _exception_is_upstream_provider_failure(exc, attempts_out):
            return False
        return True
    except Exception:
        return False


def _mark_last_resort_paid_success(attempts_out: list[dict], model_used: str) -> None:
    if (
        not attempts_out
        or str(attempts_out[-1].get("status") or "").strip().lower() not in ("ok", "accepted")
    ):
        attempts_out.append(
            task_ledger.make_attempt(len(attempts_out) + 1, model_used, "ok")
        )
    attempts_out[-1]["last_resort_paid"] = True


def _attempt_last_resort_paid(
    args: dict,
    cfg: dict,
    initial_allow_paid: bool,
    exc: BaseException,
    attempts_out: list[dict],
    invoke,
) -> tuple[str, str] | None:
    if not _should_attempt_last_resort_paid(
        args, cfg, initial_allow_paid, exc, attempts_out
    ):
        return None
    try:
        res = invoke()
    except Exception:
        return None
    if isinstance(res, tuple):
        reply = res[0] if len(res) > 0 else ""
        model_used = res[1] if len(res) > 1 else ""
    else:
        reply, model_used = res, ""
    _mark_last_resort_paid_success(attempts_out, str(model_used or ""))
    return reply, model_used


def handle_tool_call(name: str, args: dict, *, mcp_transport: bool = False) -> dict:
    try:
        if not isinstance(args, dict):
            return {
                "content": [{"type": "text", "text": f"{name}: arguments must be a JSON object"}],
                "isError": True,
            }
        required = _TOOL_REQUIRED_ARGS.get(name)
        if required:
            missing = [
                k for k in required
                if k not in args or args.get(k) is None or (isinstance(args.get(k), str) and not args.get(k).strip())
            ]
            if missing:
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": f"{name}: missing required argument(s): {', '.join(missing)}",
                        }
                    ],
                    "isError": True,
                }
        cfg = load_config()
        max_bytes = MAX_CONTEXT_BYTES_CLI if cfg["DEEPSEEK_BACKEND"].lower() == "opencode" else MAX_CONTEXT_BYTES_HTTP
        task_id = str(args.get("task_id") or "").strip() or task_ledger.new_task_id()
        attempts_out: list[dict] = []
        redactions_out: list[int] = []

        if name in ("free_ask", "deepseek_ask"):
            mode = str(args.get("mode") or "default").strip().lower()
            messages = []
            if mode == "critic":
                sys_parts = [CRITIC_SYSTEM_PROMPT]
                if args.get("system"):
                    sys_parts.append(str(args["system"]))
                messages.append({"role": "system", "content": "\n\n".join(sys_parts)})
                messages.append({"role": "user", "content": build_critic_prompt(str(args["prompt"]))})
            else:
                if args.get("system"):
                    messages.append({"role": "system", "content": str(args["system"])})
                messages.append({"role": "user", "content": str(args["prompt"])})
            if mode == "critic":
                effort_raw = (cfg.get("DEEPSEEK_CRITIC_REASONING_EFFORT", "medium") or "medium").strip().lower()
                if cfg.get("DEEPSEEK_CRITIC_PRIMARY") or cfg.get("DEEPSEEK_CRITIC_MODELS"):
                    ask_primary_key = "DEEPSEEK_CRITIC_PRIMARY"
                    ask_chain_key = "DEEPSEEK_CRITIC_MODELS"
                elif cfg.get("DEEPSEEK_DRAFT_PRIMARY") or cfg.get("DEEPSEEK_DRAFT_MODELS"):
                    ask_primary_key = "DEEPSEEK_DRAFT_PRIMARY"
                    ask_chain_key = "DEEPSEEK_DRAFT_MODELS"
                else:
                    ask_primary_key = "DEEPSEEK_ASK_PRIMARY"
                    ask_chain_key = "DEEPSEEK_ASK_MODELS"
                ask_max_tokens = max(4096, int(args.get("max_tokens") or 4096))
            else:
                effort_raw = (cfg.get("DEEPSEEK_ASK_REASONING_EFFORT", "low") or "low").strip().lower()
                ask_primary_key = "DEEPSEEK_ASK_PRIMARY"
                ask_chain_key = "DEEPSEEK_ASK_MODELS"
                ask_max_tokens = max(2048, int(args.get("max_tokens") or 4096))
            ask_effort = None if effort_raw in ("", "off") else effort_raw
            allow_paid_ask, _explicit_no_paid_ask = _resolve_allow_paid(args, cfg, "DEEPSEEK_ALLOW_PAID_ASK")
            call_kwargs: dict = {
                "max_tokens": ask_max_tokens,
                "chain_key": ask_chain_key,
                "primary_key": ask_primary_key,
                "allow_reasoning_fallback": False,
                "reasoning_effort": ask_effort,
                "allow_paid": allow_paid_ask,
                "task_id": task_id,
                "attempts_out": attempts_out,
                "redactions_out": redactions_out,
                "cacheable": (mode != "critic" and not _truthy_flag(args.get("no_cache"))),
            }
            exclude_raw = str(args.get("exclude_model") or "").strip()
            if exclude_raw:
                call_kwargs["exclude_models"] = {exclude_raw}
            last_resort_used = False
            try:
                reply, model_used = call_llm(messages, cfg=cfg, **call_kwargs)
            except Exception as exc:
                esc = _attempt_last_resort_paid(
                    args,
                    cfg,
                    allow_paid_ask,
                    exc,
                    attempts_out,
                    lambda: call_llm(
                        messages,
                        cfg=cfg,
                        **{
                            **call_kwargs,
                            "allow_paid": True,
                            "last_resort_paid_only": True,
                            "cacheable": False,
                        },
                    ),
                )
                if esc is None:
                    _record_ledger_safe(
                        task_id,
                        "critic" if mode == "critic" else "ask",
                        attempts_out,
                        "failed",
                        redactions=sum(redactions_out),
                        note=str(exc)[:200],
                    )
                    raise
                reply, model_used = esc
                last_resort_used = True
            if mode == "critic":
                verdict = _parse_critic_verdict(reply)
                if verdict is None:
                    retry_excl = set(call_kwargs.get("exclude_models") or set())
                    if model_used:
                        retry_excl.add(model_used)
                    retry_kwargs = dict(call_kwargs)
                    retry_kwargs["exclude_models"] = retry_excl
                    retry_kwargs["cacheable"] = False
                    try:
                        reply2, model_used2 = call_llm(messages, cfg=cfg, **retry_kwargs)
                        verdict2 = _parse_critic_verdict(reply2)
                        if verdict2 is not None:
                            reply, model_used, verdict = reply2, model_used2, verdict2
                    except Exception:
                        pass
                reviewed_model = str(args.get("reviewed_model") or "").strip() or None
                reviewed_task_id = str(args.get("reviewed_task_id") or "").strip() or None
                try:
                    if reviewed_model is not None:
                        smart_router.record_critic_verdict(model_used, verdict, reviewed_model=reviewed_model)
                    else:
                        smart_router.record_critic_verdict(model_used, verdict)
                except Exception:
                    pass
                decision = task_ledger.decide_critic_action(
                    verdict,
                    attempt_count=int(args.get("attempt_count") or 1),
                    max_retries=int(args.get("max_retries") or 1),
                    reviewed_model=reviewed_model,
                )
                if not attempts_out:
                    attempts_out.append(task_ledger.make_attempt(1, model_used, "ok", verdict=verdict))
                else:
                    attempts_out[-1]["verdict"] = verdict
                    if verdict == "CHANGES_REQUESTED":
                        attempts_out[-1]["status"] = "changes_requested"
                critic_ledger_kwargs: dict = {
                    "final_model": model_used,
                    "verdict": verdict,
                    "reviewed_task_id": reviewed_task_id,
                    "redactions": sum(redactions_out),
                }
                if last_resort_used:
                    critic_ledger_kwargs["note"] = "last_resort_paid=True"
                _record_ledger_safe(
                    task_id,
                    "critic",
                    attempts_out,
                    decision["outcome"],
                    **critic_ledger_kwargs,
                )
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"{reply}\n\n"
                                f"[verdict: {decision['verdict']} | action: {decision['action']}]\n"
                                f"[free-router: {model_used}]"
                            ),
                        }
                    ],
                    "isError": False,
                }
            if not attempts_out:
                attempts_out.append(task_ledger.make_attempt(1, model_used, "ok"))
            ask_ledger_kwargs: dict = {
                "final_model": model_used,
                "redactions": sum(redactions_out),
            }
            if last_resort_used:
                ask_ledger_kwargs["note"] = "last_resort_paid=True"
            _record_ledger_safe(
                task_id,
                "ask",
                attempts_out,
                "accepted",
                **ask_ledger_kwargs,
            )
            return {"content": [{"type": "text", "text": f"{reply}\n\n[free-router: {model_used}]"}], "isError": False}

        if name in ("free_analyze_files", "deepseek_analyze_files"):
            paths = args.get("paths") or []
            use_mega = (
                cfg["DEEPSEEK_BACKEND"].lower() != "opencode"
                and total_files_bytes(paths) > max_bytes
                and bool(cfg.get("DEEPSEEK_ANALYZE_MEGA_PRIMARY") or cfg.get("DEEPSEEK_ANALYZE_MEGA_MODELS"))
            )
            bundle_cap = MAX_CONTEXT_BYTES_MEGA if use_mega else max_bytes
            bundle = read_files_bundle(paths, max_bytes=bundle_cap, line_numbers=True)
            messages = [
                {
                    "role": "system",
                    "content": (
                        "You are a concise, precise code & document analyst. "
                        "Lines are prefixed with 1-based line numbers (`N: ...`); cite those exact line numbers. "
                        "Strictly ground every symbol, path, constant, and line number in the provided files—never invent unseen names. "
                        "Keep output concise and structured. "
                        "Do NOT run tools or modify files; answer directly from the provided content. "
                        "Never emit <think> blocks, XML tool tags (</rfl:...>), or end-of-turn markers."
                    ),
                },
                {
                    "role": "user",
                    "content": f"{args['instruction']}\n\nFiles:\n{bundle}",
                },
            ]
            analyze_max_tokens = max(4096, int(args.get("max_tokens") or 6144))
            analyze_effort_raw = (cfg.get("DEEPSEEK_ANALYZE_REASONING_EFFORT", "low") or "low").strip().lower()
            analyze_effort = None if analyze_effort_raw in ("", "off") else analyze_effort_raw
            allow_paid_analyze, _explicit_no_paid_analyze = _resolve_allow_paid(args, cfg, "DEEPSEEK_ALLOW_PAID_ANALYZE")
            analyze_role = "analyze_mega" if use_mega else "analyze"
            analyze_call_kwargs: dict = {
                "max_tokens": analyze_max_tokens,
                "chain_key": "DEEPSEEK_ANALYZE_MEGA_MODELS" if use_mega else "DEEPSEEK_ANALYZE_MODELS",
                "primary_key": "DEEPSEEK_ANALYZE_MEGA_PRIMARY" if use_mega else "DEEPSEEK_ANALYZE_PRIMARY",
                "allow_reasoning_fallback": False,
                "per_attempt_timeout_override": 90 if use_mega else None,
                "reasoning_effort": analyze_effort,
                "allow_paid": allow_paid_analyze,
                "cfg": cfg,
                "task_id": task_id,
                "attempts_out": attempts_out,
                "redactions_out": redactions_out,
                "cacheable": not _truthy_flag(args.get("no_cache")),
            }
            last_resort_used = False
            try:
                reply, model_used = call_llm(messages, **analyze_call_kwargs)
            except Exception as exc:
                esc = _attempt_last_resort_paid(
                    args,
                    cfg,
                    allow_paid_analyze,
                    exc,
                    attempts_out,
                    lambda: call_llm(
                        messages,
                        **{
                            **analyze_call_kwargs,
                            "allow_paid": True,
                            "last_resort_paid_only": True,
                            "cacheable": False,
                        },
                    ),
                )
                if esc is None:
                    _record_ledger_safe(
                        task_id,
                        analyze_role,
                        attempts_out,
                        "failed",
                        redactions=sum(redactions_out),
                        note=str(exc)[:200],
                    )
                    raise
                reply, model_used = esc
                last_resort_used = True
            if not attempts_out:
                attempts_out.append(task_ledger.make_attempt(1, model_used, "ok"))
            analyze_ledger_kwargs: dict = {
                "final_model": model_used,
                "redactions": sum(redactions_out),
            }
            if last_resort_used:
                analyze_ledger_kwargs["note"] = "last_resort_paid=True"
            _record_ledger_safe(
                task_id,
                analyze_role,
                attempts_out,
                "accepted",
                **analyze_ledger_kwargs,
            )
            return {"content": [{"type": "text", "text": f"{reply}\n\n[free-router: {model_used}]"}], "isError": False}

        if name in ("free_write_draft", "deepseek_write_draft"):
            out_path = Path(args["output_path"]).expanduser()
            _validate_draft_output_path(out_path)
            context_paths = args.get("context_paths") or []
            use_mega_draft = (
                bool(context_paths)
                and cfg["DEEPSEEK_BACKEND"].lower() != "opencode"
                and total_files_bytes(context_paths) > max_bytes
                and bool(cfg.get("DEEPSEEK_ANALYZE_MEGA_PRIMARY") or cfg.get("DEEPSEEK_ANALYZE_MEGA_MODELS"))
            )
            draft_bundle_cap = MAX_CONTEXT_BYTES_MEGA if use_mega_draft else max_bytes
            bundle = read_files_bundle(context_paths, max_bytes=draft_bundle_cap) if context_paths else ""
            user_msg = args["instruction"]
            if bundle:
                user_msg += f"\n\nReference files:\n{bundle}"
            messages = [
                {
                    "role": "system",
                    "content": (
                        "Do NOT use any tools or write files yourself. "
                        "Output ONLY the raw file content ready to be saved directly to disk. "
                        "Do not add explanations or surrounding markdown code fences. "
                        "Never emit <think> blocks, XML tool tags (</rfl:...>), or end-of-turn markers."
                    ),
                },
                {"role": "user", "content": user_msg},
            ]
            draft_max_tokens = max(4096, int(args.get("max_tokens") or 8192))
            draft_effort_raw = (cfg.get("DEEPSEEK_DRAFT_REASONING_EFFORT", "low") or "low").strip().lower()
            draft_effort = None if draft_effort_raw in ("", "off") else draft_effort_raw
            allow_paid_draft, _explicit_no_paid_draft = _resolve_allow_paid(args, cfg, "DEEPSEEK_ALLOW_PAID_DRAFT")
            draft_call_kwargs = {
                "max_tokens": draft_max_tokens,
                "chain_key": "DEEPSEEK_ANALYZE_MEGA_MODELS" if use_mega_draft else "DEEPSEEK_DRAFT_MODELS",
                "primary_key": "DEEPSEEK_ANALYZE_MEGA_PRIMARY" if use_mega_draft else "DEEPSEEK_DRAFT_PRIMARY",
                "allow_reasoning_fallback": False,
                "reasoning_effort": draft_effort,
                "allow_paid": allow_paid_draft,
                "cfg": cfg,
                "task_id": task_id,
                "attempts_out": attempts_out,
                "redactions_out": redactions_out,
            }
            if use_mega_draft:
                draft_call_kwargs["per_attempt_timeout_override"] = 90
            last_resort_used = False
            try:
                try:
                    raw_content, model_used = call_llm(messages, **draft_call_kwargs)
                except Exception as exc:
                    esc = _attempt_last_resort_paid(
                        args,
                        cfg,
                        allow_paid_draft,
                        exc,
                        attempts_out,
                        lambda: call_llm(
                            messages,
                            **{**draft_call_kwargs, "allow_paid": True, "last_resort_paid_only": True},
                        ),
                    )
                    if esc is None:
                        raise
                    raw_content, model_used = esc
                    last_resort_used = True
                clean_content = sanitize_model_output(strip_outer_code_fence(sanitize_model_output(raw_content)))
                if not clean_content or _is_corrupted_tool_xml_output(clean_content):
                    raise RuntimeError(
                        f"Draft généré vide ou corrompu par {model_used} (aucun fichier écrit)."
                    )
                draft_verdict: str | None = None
                run_critic = _truthy_flag(args.get("critic_review")) or (
                    str(cfg.get("DEEPSEEK_DRAFT_CRITIC", "0")).strip().lower() in ("1", "true", "yes", "on")
                )
                if run_critic:
                    critic_pk = (
                        "DEEPSEEK_CRITIC_PRIMARY"
                        if (cfg.get("DEEPSEEK_CRITIC_PRIMARY") or cfg.get("DEEPSEEK_CRITIC_MODELS"))
                        else "DEEPSEEK_DRAFT_PRIMARY"
                    )
                    critic_ck = (
                        "DEEPSEEK_CRITIC_MODELS"
                        if (cfg.get("DEEPSEEK_CRITIC_PRIMARY") or cfg.get("DEEPSEEK_CRITIC_MODELS"))
                        else "DEEPSEEK_DRAFT_MODELS"
                    )

                    def _review_draft(draft_txt: str, producer_model: str) -> tuple[str | None, str, str]:
                        c_msgs = [
                            {"role": "system", "content": CRITIC_SYSTEM_PROMPT},
                            {
                                "role": "user",
                                "content": build_critic_prompt(
                                    f"Target file: {out_path}\nInstruction: {args['instruction']}\n\nDraft:\n{draft_txt}"
                                ),
                            },
                        ]
                        c_reply, c_model = call_llm(
                            c_msgs,
                            max_tokens=4096,
                            chain_key=critic_ck,
                            primary_key=critic_pk,
                            allow_reasoning_fallback=False,
                            allow_paid=allow_paid_draft,
                            exclude_models={producer_model} if producer_model else None,
                            cfg=cfg,
                            task_id=task_id,
                            attempts_out=attempts_out,
                            redactions_out=redactions_out,
                        )
                        c_verdict = _parse_critic_verdict(c_reply)
                        try:
                            smart_router.record_critic_verdict(c_model, c_verdict, reviewed_model=producer_model)
                        except Exception:
                            pass
                        return c_verdict, c_reply, c_model

                    draft_verdict, c_reply, _c_model = _review_draft(clean_content, model_used)
                    if draft_verdict == "CHANGES_REQUESTED":
                        retry_msgs = list(messages)
                        retry_msgs.append(
                            {
                                "role": "user",
                                "content": (
                                    f"The previous draft had defects identified by review. Fix ALL defects and output ONLY the corrected raw file content:\n\n{c_reply[:2000]}"
                                ),
                            }
                        )
                        retry_kwargs = dict(draft_call_kwargs)
                        retry_kwargs["exclude_models"] = {model_used} if model_used else None
                        raw_content2, model_used2 = call_llm(retry_msgs, **retry_kwargs)
                        clean_content2 = sanitize_model_output(strip_outer_code_fence(sanitize_model_output(raw_content2)))
                        if clean_content2 and not _is_corrupted_tool_xml_output(clean_content2):
                            clean_content, model_used = clean_content2, model_used2
                        draft_verdict, c_reply, _c_model = _review_draft(clean_content, model_used)
                        if draft_verdict == "CHANGES_REQUESTED":
                            _record_ledger_safe(
                                task_id,
                                "draft",
                                attempts_out,
                                "escalated",
                                final_model=model_used,
                                verdict="CHANGES_REQUESTED",
                                redactions=sum(redactions_out),
                                note=c_reply[:200],
                            )
                            raise RuntimeError(
                                f"Critic requested changes after retry ({model_used}): {c_reply[:300]}"
                            )
                _validate_draft_output_path(out_path)
                common.atomic_write_text(
                    out_path,
                    clean_content + ("\n" if not clean_content.endswith("\n") else ""),
                    mode=0o644,
                    backup=False,
                )
            except Exception as exc:
                if "Critic requested changes after retry" not in str(exc):
                    _record_ledger_safe(
                        task_id,
                        "draft",
                        attempts_out,
                        "failed",
                        redactions=sum(redactions_out),
                        note=str(exc)[:200],
                    )
                raise
            if not attempts_out:
                attempts_out.append(task_ledger.make_attempt(1, model_used, "ok", verdict=draft_verdict))
            draft_ledger_kwargs: dict = {
                "final_model": model_used,
                "verdict": draft_verdict,
                "redactions": sum(redactions_out),
            }
            if last_resort_used:
                draft_ledger_kwargs["note"] = "last_resort_paid=True"
            _record_ledger_safe(
                task_id,
                "draft",
                attempts_out,
                "accepted",
                **draft_ledger_kwargs,
            )
            line_count = clean_content.count("\n") + 1
            return {
                "content": [
                    {
                        "type": "text",
                        "text": f"Wrote {line_count} lines ({len(clean_content)} chars) to {out_path} via {model_used}.",
                    }
                ],
                "isError": False,
            }

        if name in ("free_agent_status", "deepseek_agent_status"):
            return get_agent_job_status(args)

        if name in ("free_agent_task", "deepseek_agent_task"):
            ws = Path(args["workspace_dir"]).expanduser().resolve()
            if not ws.is_dir():
                raise RuntimeError(f"Répertoire introuvable: {ws}")
            if _truthy_flag(args.get("background")):
                return start_background_agent_job(args)
            if mcp_transport:
                default_timeout = MCP_AGENT_DEFAULT_TIMEOUT_S
                max_timeout = max(
                    30,
                    min(
                        int(
                            cfg.get("DEEPSEEK_MCP_AGENT_MAX_TIMEOUT", str(MCP_AGENT_MAX_TIMEOUT_S))
                            or MCP_AGENT_MAX_TIMEOUT_S
                        ),
                        MCP_AGENT_MAX_TIMEOUT_S,
                    ),
                )
            else:
                default_timeout = CLI_AGENT_DEFAULT_TIMEOUT_S
                max_timeout = CLI_AGENT_MAX_TIMEOUT_S
            timeout_s = max(30, min(int(args.get("timeout_seconds") or default_timeout), max_timeout))
            guardrails = (
                "Mandatory constraints:\n"
                "- Stay strictly inside the current workspace directory.\n"
                "- For any heavy build/compile/test (Gradle, Cargo, CMake/Make, heavy Node/Python/Go suites), "
                "wrap with `~/.local/bin/bg-build` and cap parallelism at 4 (`-j4` / `--max-workers=4`).\n"
                "- Do NOT run `git commit` or `git push` (the parent agent reviews diffs and commits).\n"
                "- End with a concise summary: modified files, commands/tests run, and any blockers."
            )
            messages = [
                {"role": "system", "content": guardrails},
                {"role": "user", "content": str(args["task"])},
            ]
            allow_paid_agent, _explicit_no_paid_agent = _resolve_allow_paid(args, cfg, "DEEPSEEK_ALLOW_PAID_AGENT")
            last_resort_used = False
            try:
                reply, model_used = _call_opencode_compat(
                    messages,
                    cfg,
                    cwd=str(ws),
                    auto_approve=True,
                    timeout_override=timeout_s,
                    task_id=task_id,
                    attempts_out=attempts_out,
                    redactions_out=redactions_out,
                    allow_paid=allow_paid_agent,
                )
            except Exception as exc:
                esc = _attempt_last_resort_paid(
                    args,
                    cfg,
                    allow_paid_agent,
                    exc,
                    attempts_out,
                    lambda: _call_opencode_compat(
                        messages,
                        cfg,
                        cwd=str(ws),
                        auto_approve=True,
                        timeout_override=timeout_s,
                        task_id=task_id,
                        attempts_out=attempts_out,
                        redactions_out=redactions_out,
                        allow_paid=True,
                        last_resort_paid_only=True,
                    ),
                )
                if esc is None:
                    _record_ledger_safe(
                        task_id,
                        "agent",
                        attempts_out,
                        "failed",
                        redactions=sum(redactions_out),
                        note=str(exc)[:200],
                    )
                    raise
                reply, model_used = esc
                last_resort_used = True
            if not attempts_out:
                attempts_out.append(task_ledger.make_attempt(1, model_used, "ok"))
            agent_ledger_kwargs: dict = {
                "final_model": model_used,
                "redactions": sum(redactions_out),
            }
            if last_resort_used:
                agent_ledger_kwargs["note"] = "last_resort_paid=True"
            _record_ledger_safe(
                task_id,
                "agent",
                attempts_out,
                "accepted",
                **agent_ledger_kwargs,
            )
            return {"content": [{"type": "text", "text": f"{reply}\n\n[free-router: {model_used}]"}], "isError": False}

        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    except Exception as exc:
        exc_type = type(exc).__name__
        return {"content": [{"type": "text", "text": f"{exc_type}: {exc}"}], "isError": True}


def send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_shutdown_signal(signum: int, _frame: object) -> None:
    _terminate_all_active_children()
    raise SystemExit(128 + signum)


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_shutdown_signal)
    signal.signal(signal.SIGINT, _handle_shutdown_signal)
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue

            req_id = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}

            if req_id is None:
                continue

            if method == "initialize":
                proto = params.get("protocolVersion") or "2024-11-05"
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": proto,
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "free-router", "version": "1.2.0"},
                        },
                    }
                )
            elif method == "ping":
                send({"jsonrpc": "2.0", "id": req_id, "result": {}})
            elif method == "tools/list":
                send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
            elif method == "tools/call":
                result = handle_tool_call(params.get("name", ""), params.get("arguments") or {}, mcp_transport=True)
                send({"jsonrpc": "2.0", "id": req_id, "result": result})
            else:
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Method not found: {method}"},
                    }
                )
    finally:
        _terminate_all_active_children()


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--agent-job":
        raise SystemExit(run_agent_job(sys.argv[2]))
    main()
