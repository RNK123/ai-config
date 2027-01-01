#!/usr/bin/env python3
"""Sanitize, export, secret-scan, and sync local AI config to the ai-config Git repo.

Zero-leak design:
  1. Loads every real secret value from local config files in memory only.
  2. Strips/templates all API keys, tokens, passwords, and personal $HOME paths.
  3. Scans every exported payload in memory BEFORE writing a single byte to REPO_DIR.
  4. Writes atomically (sibling temp file + os.replace) only after pre-write scan passes.
  5. Scans the full repository tree against BOTH the live local secret blocklist
     AND high-confidence secret regexes before staging/committing/pushing.
  6. Aborts with exit code 2 (without writing/committing/pushing) on any suspected leak.
"""
from __future__ import annotations

import argparse
import codecs
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HOME = Path.home()
HOME_STR = str(HOME)
REPO_DIR = Path(__file__).resolve().parent.parent
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
import claude_codex_support  # noqa: E402

# Explicit non-secret env keys that might match broad patterns (e.g. RPM limits)
ENV_NON_SECRET_KEYS = {
    "DEEPSEEK_TOKENLAB_RPM",
}
# Known camelCase schema keys that are NOT secret values
NON_SECRET_KEYS_LOWER = {
    "apikeyenv",
    "maxtokens",
    "maxtokensfield",
}

# Unified secret-key matcher (applied after camelCase -> snake_case boundary split).
# Matches KEY, KEYS, APIKEY, API_KEY, API_KEYS, x-api-key, AUTHORIZATION, COOKIE,
# CREDENTIAL(S), PASSWD, PASS, PASSWORD, SECRET, TOKEN, AUTH, and *_key / *_api_key /
# *_token / *_secret / *_password / *_auth suffixes.
ENV_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:(?:API[_-]?)?KEYS?|TOKEN|SECRET|PASSWORD|PASSWD|PASS|AUTH|AUTHORIZATION|COOKIE|CREDENTIALS?)$"
    r"|^(?:X[-_]?API[-_]?KEY)$",
    re.IGNORECASE,
)

_SECRET_QUERY_PARAM_RE = re.compile(r"([?&](?:key|api_key|apikey|token|access_token|auth|secret|password|passwd|sig|signature)=)([^&#\s]+)", re.IGNORECASE)

# High-confidence secret patterns that must NEVER appear in the public repo
HARD_SECRET_REGEXES: list[tuple[str, re.Pattern[str]]] = [
    ("OpenRouter key", re.compile(r"sk-or-v1-[A-Za-z0-9]{20,}")),
    ("OpenCode API key", re.compile(r"oc_sk_[A-Za-z0-9_-]{20,}")),
    ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI key", re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}")),
    ("Groq key", re.compile(r"gsk_[A-Za-z0-9]{20,}")),
    ("rl_ API key", re.compile(r"\brl_[A-Za-z0-9_-]{24,}")),
    ("xAI key", re.compile(r"xai-[A-Za-z0-9_-]{20,}")),
    ("Perplexity key", re.compile(r"pplx-[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("npm token", re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("PyPI token", re.compile(r"pypi-[A-Za-z0-9_-]{20,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("Google OAuth token", re.compile(r"ya29\.[0-9A-Za-z._-]{20,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{16,}")),
    ("Slack xoxe token", re.compile(r"xoxe-[0-9A-Za-z-]{16,}")),
    ("NVIDIA NIM key", re.compile(r"nvapi-[A-Za-z0-9_-]{20,}")),
    ("Vercel AI key", re.compile(r"\bvck_[A-Za-z0-9_-]{20,}")),
    ("Google AQ key", re.compile(r"\bAQ\.[A-Za-z0-9_-]{20,}")),
    ("Requesty key", re.compile(r"\brqsty-sk-[A-Za-z0-9_-]{16,}")),
    ("Mistral key", re.compile(r"\bmstrl_[A-Za-z0-9_-]{16,}")),
    ("Ollama Cloud key", re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9_-]{16,}\b")),
    ("HuggingFace token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("Cerebras key", re.compile(r"csk-[A-Za-z0-9]{20,}")),
    ("JWT token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Unredacted DSH Go account ID", re.compile(r"DSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----")),
    ("Bearer literal", re.compile(r"Bearer\s+[A-Za-z0-9._-]{24,}")),
    ("Stripe key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("SendGrid key", re.compile(r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("Discord webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("Basic-auth URL", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@")),
]

_HARD_SECRET_COMBINED_RE = re.compile("|".join(f"(?:{rx.pattern})" for _, rx in HARD_SECRET_REGEXES))

# Exact literal-substring prefilters for HARD_SECRET_REGEXES.
# Every tuple is an ANY-of necessary condition derived directly from the regex;
# any regex label missing from this table is always executed unconditionally.
_HARD_SECRET_PREFILTERS: dict[str, tuple[str, ...]] = {
    "OpenRouter key": ("sk-or-v1-",),
    "OpenCode API key": ("oc_sk_",),
    "Anthropic key": ("sk-ant-",),
    "OpenAI key": ("sk-",),
    "Groq key": ("gsk_",),
    "rl_ API key": ("rl_",),
    "xAI key": ("xai-",),
    "Perplexity key": ("pplx-",),
    "GitHub token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "GitLab token": ("glpat-",),
    "npm token": ("npm_",),
    "PyPI token": ("pypi-",),
    "Google API key": ("AIza",),
    "Google OAuth token": ("ya29.",),
    "AWS access key": ("AKIA",),
    "Slack token": ("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"),
    "Slack xoxe token": ("xoxe-",),
    "NVIDIA NIM key": ("nvapi-",),
    "Vercel AI key": ("vck_",),
    "Google AQ key": ("AQ.",),
    "Requesty key": ("rqsty-sk-",),
    "Mistral key": ("mstrl_",),
    "Ollama Cloud key": (".",),
    "HuggingFace token": ("hf_",),
    "Cerebras key": ("csk-",),
    "JWT token": ("eyJ",),
    "Unredacted DSH Go account ID": ("DSH_OPENCODE_GO_ACCOUNT_",),
    "Private key block": ("PRIVATE KEY-----",),
    "Bearer literal": ("Bearer",),
    "Stripe key": ("_live_",),
    "SendGrid key": ("SG.",),
    "Slack webhook": ("hooks.slack.com/services/",),
    "Discord webhook": ("/api/webhooks/",),
    "Telegram bot token": (":",),
    "Basic-auth URL": ("://",),
}
_HARD_SECRET_FAST_GUARDS: dict[str, re.Pattern[str]] = {
    "Ollama Cloud key": re.compile(r"[0-9a-f]{32}\."),
    "Telegram bot token": re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}"),
}
_HARD_SECRET_SPECS = tuple(
    (label, regex, _HARD_SECRET_PREFILTERS.get(label), _HARD_SECRET_FAST_GUARDS.get(label))
    for label, regex in HARD_SECRET_REGEXES
)


def _get_home_path_res() -> tuple[re.Pattern[str], re.Pattern[str] | None, re.Pattern[str] | None]:
    """Return compiled regexes for HOME_STR, escaped_home, and /home/{HOME.name}."""
    home_boundary = r"(?=[/\\\s\"'`,;:\)]|$)"
    home_re = re.compile(rf"{re.escape(HOME_STR)}{home_boundary}")
    escaped_home = HOME_STR.replace("/", r"\/")
    esc_re = re.compile(rf"{re.escape(escaped_home)}{home_boundary}") if escaped_home != HOME_STR else None
    home_name_re: re.Pattern[str] | None = None
    if HOME_STR.startswith("/home/") and HOME.name:
        home_name_re = re.compile(rf"/home/{re.escape(HOME.name)}{home_boundary}")
    return home_re, esc_re, home_name_re


_HOME_PATH_RES_CACHE: dict[tuple[str, str], tuple[re.Pattern[str], re.Pattern[str] | None, re.Pattern[str] | None]] = {}


def _get_cached_home_path_res() -> tuple[re.Pattern[str], re.Pattern[str] | None, re.Pattern[str] | None]:
    key = (HOME_STR, HOME.name)
    res = _HOME_PATH_RES_CACHE.get(key)
    if res is None:
        res = _get_home_path_res()
        _HOME_PATH_RES_CACHE[key] = res
    return res


def _compile_live_secrets_re(live_secrets: set[str]) -> re.Pattern[str] | None:
    ordered = sorted((s for s in live_secrets if s), key=len, reverse=True)
    if not ordered:
        return None
    return re.compile("|".join(re.escape(s) for s in ordered))


DSH_ACCOUNT_RE = re.compile(r"DSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}")
YAML_KV_RE = re.compile(r'^(\s*(?:-\s*)?)(["\']?)([A-Za-z0-9_.-]+)\2(\s*:\s*)(.+)$')

# Files/dirs inside repo to skip when scanning
SCAN_SKIP_DIRS = {".git", ".codegraph", "__pycache__", "node_modules"}
# Files whose HARD_SECRET_REGEXES definition block lines are exempt from regex self-matching.
# HOME_STR and live-secret checks are NEVER exempted anywhere.
SCAN_SELF_ALLOW_FILES = {"scripts/export-sync.py"}
_REGEX_DEF_LINE_RE = re.compile(r'^\s*\("[^"]+",\s*re\.compile\(r".*"\)\),?\s*$')
_REGEX_BLOCK_START_RE = re.compile(r"^HARD_SECRET_REGEXES\b.*=\s*\[")
# Mirrored directory trees where stale files are pruned during export
MIRRORED_DIRS = (
    ("free-router/src", ".gemini/config/free-router", {".py"}),
    ("opencode/plugins", ".config/opencode/plugins", {".ts", ".js", ".mjs", ".json", ".md"}),
    ("antigravity/skills", ".gemini/config/skills", {".md", ".json", ".sh", ".py", ".mjs", ".js"}),
    (
        "antigravity/plugins/free-router-dashboard",
        ".gemini/config/plugins/free-router-dashboard",
        {"", ".json", ".svg", ".html", ".js", ".css", ".py", ".md"},
    ),
    ("shared/hooks-lib", ".local/share/ai-config/hooks-lib", {".mjs", ".js"}),
    ("claude-code/hooks", ".claude/hooks", {".mjs", ".js"}),
    ("claude-code/skills", ".claude/skills", {".md", ".json", ".sh", ".py", ".mjs", ".js"}),
    ("codex/hooks", ".codex/hooks", {".mjs", ".js"}),
    ("codex/rules", ".codex/rules", {".rules"}),
    ("codex/skills", ".codex/skills", {".md", ".json", ".sh", ".py", ".mjs", ".js"}),
    ("t3-code/themes", ".t3/userdata/themes", {".json"}),
)


# Git subprocess timeouts (seconds), aligned with verify-stack.py and ai-config-sync.service.
GIT_LOCAL_TIMEOUT_S = 60
GIT_PULL_TIMEOUT_S = 120
GIT_PUSH_TIMEOUT_S = 240


def lock_file_path() -> Path:
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if runtime_dir:
        return Path(runtime_dir) / "ai-config-sync.lock"
    return Path(f"/tmp/ai-config-sync-{os.getuid()}.lock")


def is_secret_key(key: str) -> bool:
    """Return True if a config/env/YAML key name likely holds a secret value."""
    k = key.strip()
    if not k or k.upper() in ENV_NON_SECRET_KEYS or k.lower() in NON_SECRET_KEYS_LOWER:
        return False
    # Split camelCase boundaries (apiKey -> api_Key, accessToken -> access_Token)
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k)
    return bool(ENV_SECRET_KEY_RE.search(normalized))


def normalize_home(text: str) -> str:
    """Replace absolute user home path with portable $HOME."""
    home_now = str(HOME)
    out = text.replace(home_now, "$HOME")
    if HOME_STR != home_now:
        out = out.replace(HOME_STR, "$HOME")
    return out


def strip_url_credentials(url: str) -> str:
    """Strip embedded user[:pass]@ credentials from scheme:// URLs."""
    stripped = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s]+@)", r"\1", url)
    return _SECRET_QUERY_PARAM_RE.sub(r"\1REDACTED", stripped)


def _is_yaml_literal_secret(raw_val: str) -> bool:
    val = raw_val.strip()
    if not val or val.startswith(("__YOUR_", "[", "{", "!!js", "#", "$")):
        return False
    # Ignore trailing inline comments when checking bare scalars
    if val[0] not in ('"', "'"):
        val_bare = val.split(" #", 1)[0].strip()
    else:
        val_bare = val
    unquoted = val_bare.strip('"').strip("'").strip()
    if not unquoted or unquoted.startswith(("__YOUR_", "$")):
        return False
    if unquoted.lower() in ("true", "false", "null", "~"):
        return False
    return True


def collect_live_secrets() -> set[str]:
    """Harvest actual secret values currently present in local config files (in-memory only)."""
    secrets: set[str] = set()

    def add_secret(val: Any) -> None:
        if not isinstance(val, str):
            return
        v = val.strip().strip('"').strip("'")
        # Ignore placeholders and short strings (e.g. env var names or booleans)
        if len(v) >= 12 and not v.startswith("__YOUR_") and not v.startswith("$"):
            secrets.add(v)
        if v.lower().startswith("bearer "):
            tok = v[7:].strip()
            if len(tok) >= 12 and not tok.startswith("__YOUR_") and not tok.startswith("$"):
                secrets.add(tok)

    def walk_json(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if is_secret_key(k) and isinstance(v, str):
                    add_secret(v)
                else:
                    walk_json(v)
        elif isinstance(obj, list):
            for item in obj:
                walk_json(item)

    # 1) free-router.env
    env_path = HOME / ".gemini/config/free-router.env"
    if env_path.is_file():
        for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if is_secret_key(k):
                add_secret(v)

    def harvest_raw_json_secrets(raw_text: str) -> None:
        for m in re.finditer(r'"([^"\\]{2,64})"\s*:\s*"([^"\\]{8,})"', raw_text):
            if is_secret_key(m.group(1)):
                add_secret(m.group(2))

    # 2) opencode.json
    oc_path = HOME / ".config/opencode/opencode.json"
    if oc_path.is_file():
        raw_oc = oc_path.read_text(encoding="utf-8", errors="ignore")
        try:
            walk_json(json.loads(raw_oc))
        except Exception as exc:
            print(f"[WARN] Failed to parse {oc_path} while harvesting live secrets ({exc}); falling back to regex harvest.", file=sys.stderr)
            harvest_raw_json_secrets(raw_oc)

    # 3) opencode/service.json (never exported, but verify its password never leaks anywhere)
    svc_path = HOME / ".config/opencode/service.json"
    if svc_path.is_file():
        raw_svc = svc_path.read_text(encoding="utf-8", errors="ignore")
        try:
            svc = json.loads(raw_svc)
            if isinstance(svc, dict):
                add_secret(svc.get("password"))
                walk_json(svc)
        except Exception as exc:
            print(f"[WARN] Failed to parse {svc_path} while harvesting live secrets ({exc}); falling back to regex harvest.", file=sys.stderr)
            harvest_raw_json_secrets(raw_svc)

    # 4) mcp_config.json (harvest any secret env/header values across all configured MCP servers)
    mcp_path = HOME / ".gemini/config/mcp_config.json"
    if mcp_path.is_file():
        raw_mcp = mcp_path.read_text(encoding="utf-8", errors="ignore")
        try:
            walk_json(json.loads(raw_mcp))
        except Exception as exc:
            print(f"[WARN] Failed to parse {mcp_path} while harvesting live secrets ({exc}); falling back to regex harvest.", file=sys.stderr)
            harvest_raw_json_secrets(raw_mcp)

    # 4b) Grok Build Cursor MCP (harvest any secret env/header values)
    cursor_mcp_path = HOME / ".cursor/mcp.json"
    if cursor_mcp_path.is_file():
        raw_cursor_mcp = cursor_mcp_path.read_text(encoding="utf-8", errors="ignore")
        try:
            walk_json(json.loads(raw_cursor_mcp))
        except Exception as exc:
            print(f"[WARN] Failed to parse {cursor_mcp_path} while harvesting live secrets ({exc}); falling back to regex harvest.", file=sys.stderr)
            harvest_raw_json_secrets(raw_cursor_mcp)

    # 5) dsh cordis.patch.yml (harvest DSH Go account IDs + any literal YAML secrets)
    cordis_path = HOME / ".dsh/profiles/desktop/cordis.patch.yml"
    if cordis_path.is_file():
        for raw in cordis_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            for match in DSH_ACCOUNT_RE.findall(raw):
                add_secret(match)
            stripped = raw.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            m = YAML_KV_RE.match(raw)
            if m and is_secret_key(m.group(3)) and _is_yaml_literal_secret(m.group(5)):
                val = m.group(5).strip()
                if val[0] not in ('"', "'"):
                    val = val.split(" #", 1)[0].strip()
                add_secret(val)

    # 6) Claude Code (CLI+GUI), Codex (CLI+GUI), and OpenCode auth secrets (in-memory only, NEVER exported)
    claude_codex_support.collect_claude_codex_secrets(
        HOME,
        add_secret=add_secret,
        walk_json=walk_json,
        harvest_raw_json_secrets=harvest_raw_json_secrets,
    )

    return secrets


def sanitize_free_router_env(src: Path) -> str:
    out_lines: list[str] = [
        "# Template generated automatically from live free-router.env.",
        "# All API keys have been redacted. Use scripts/apply-config.py to merge",
        "# updated model chains into your local ~/.gemini/config/free-router.env",
        "# without overwriting your own API keys.",
        "",
    ]
    for raw in src.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and "=" in raw:
            k, v = raw.split("=", 1)
            key_clean = k.strip()
            if is_secret_key(key_clean):
                out_lines.append(f"{key_clean}=__YOUR_{key_clean}__")
                continue
            out_lines.append(f"{key_clean}={normalize_home(v)}")
        else:
            out_lines.append(normalize_home(raw))
    sanitized = _drop_superseded_env_chains("\n".join(out_lines) + "\n")
    return _guard_opencode_head_while_go_active(sanitized, src)


def _free_router_versions():
    fr_src = str(REPO_DIR / "free-router" / "src")
    if fr_src not in sys.path:
        sys.path.insert(0, fr_src)
    import versions  # noqa: E402

    return versions


def _drop_superseded_env_chains(text: str) -> str:
    """Drop older same-family versions so auto-sync cannot re-export them."""
    try:
        versions = _free_router_versions()
        import go_sync  # noqa: E402
    except Exception:
        return text
    env_keys = {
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
    }
    parsed: dict[str, list[str]] = {}
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and "=" in raw:
            key, val = raw.split("=", 1)
            key = key.strip()
            if key in env_keys:
                parsed[key] = [x.strip() for x in val.split(",") if x.strip()]
    peers = [lbl for items in parsed.values() for lbl in items]
    metadata, bundle_peers = versions.build_supersede_bundle(extra_labels=peers)
    universe = list(dict.fromkeys([*bundle_peers, *peers]))
    out: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and "=" in raw:
            key, val = raw.split("=", 1)
            key_clean = key.strip()
            if key_clean in env_keys:
                items = [x.strip() for x in val.split(",") if x.strip()]
                drop_fn = (
                    versions.drop_superseded_for_add
                    if go_sync.is_primary_key(key_clean) or key_clean == "OPENCODE_MODEL"
                    else versions.drop_superseded_versions
                )
                kept = drop_fn(items, metadata=metadata, peers=universe)
                out.append(f"{key_clean}={','.join(kept)}")
                continue
        out.append(raw)
    return "\n".join(out) + "\n"


def _env_has_go_subscription(src: Path, sanitized_text: str) -> bool:
    raw = ""
    try:
        raw = src.read_text(encoding="utf-8", errors="replace")
    except Exception:
        raw = sanitized_text
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("OPENCODE_GO_API_KEY="):
            val = s.split("=", 1)[1].strip().strip('"').strip("'")
            if val and not val.startswith("__YOUR_") and val not in ("YOUR_API_KEY", "COLLE_TA_CLE_ICI"):
                return True
    return "opencode-go/" in sanitized_text


def _guard_opencode_head_while_go_active(text: str, src: Path) -> str:
    """Never export a Zen free model at the OpenCode agent head while Go is configured."""
    if not _env_has_go_subscription(src, text):
        return text
    try:
        fr_src = str(REPO_DIR / "free-router" / "src")
        if fr_src not in sys.path:
            sys.path.insert(0, fr_src)
        import go_sync  # noqa: E402
    except Exception:
        return text
    preferred = "opencode-go/beam-contributor"
    out: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("OPENCODE_MODEL="):
            val = stripped.split("=", 1)[1].strip()
            if go_sync.is_zen_free_label(val):
                out.append(f"OPENCODE_MODEL={preferred}")
                continue
        if stripped.startswith("OPENCODE_PRIMARY_MODELS="):
            items = [x.strip() for x in stripped.split("=", 1)[1].split(",") if x.strip()]
            zen = [x for x in items if go_sync.is_zen_free_label(x)]
            rest = [x for x in items if x not in zen]
            if preferred not in rest:
                rest = [preferred, *rest]
            else:
                rest = [preferred, *[x for x in rest if x != preferred]]
            # Keep Zen *-free off primary slots while Go is active; they may
            # remain in OPENCODE_FALLBACK_MODELS.
            primary = rest if rest else zen
            out.append("OPENCODE_PRIMARY_MODELS=" + ",".join(primary))
            continue
        out.append(raw)
    return "\n".join(out) + "\n"


def _scrub_json(obj: Any, parent_key: str = "", *, preserve_env_refs: bool = False) -> Any:
    if isinstance(obj, dict):
        res: dict[str, Any] = {}
        for k, v in obj.items():
            kl = k.lower()
            if is_secret_key(k) and isinstance(v, str):
                vs = v.strip()
                if vs.startswith("__YOUR_") or (preserve_env_refs and vs.startswith("$")):
                    res[k] = normalize_home(v)
                else:
                    tag_src = k if preserve_env_refs else (parent_key or k)
                    tag = re.sub(r"[^A-Za-z0-9]+", "_", tag_src).upper().strip("_")
                    if preserve_env_refs:
                        res[k] = f"__YOUR_{tag}__"
                    else:
                        res[k] = f"__YOUR_{tag}_API_KEY__" if "key" in kl else f"__YOUR_{tag}__"
            else:
                next_parent = k if parent_key in ("provider", "mcpServers", "env", "headers") else (parent_key or k)
                res[k] = _scrub_json(v, next_parent, preserve_env_refs=preserve_env_refs)
        return res
    if isinstance(obj, list):
        return [_scrub_json(x, parent_key, preserve_env_refs=preserve_env_refs) for x in obj]
    if isinstance(obj, str):
        return normalize_home(obj)
    return obj


def _purge_superseded_opencode_models(data: Any) -> Any:
    """Remove older same-family provider models when a newer sibling is configured."""
    if not isinstance(data, dict):
        return data
    try:
        versions = _free_router_versions()
    except Exception:
        return data
    labels = versions.labels_from_opencode_data(data)
    metadata, peers = versions.build_supersede_bundle(opencode_data=data, extra_labels=labels)
    kept = set(versions.drop_superseded_versions(labels, metadata=metadata, peers=peers))
    providers = data.get("provider") or {}
    if not isinstance(providers, dict):
        return data
    for pname, pdata in providers.items():
        if not isinstance(pdata, dict):
            continue
        models = pdata.get("models")
        if not isinstance(models, dict):
            continue
        for mid in list(models):
            lbl = f"{pname}/{mid}"
            if lbl in labels and lbl not in kept:
                models.pop(mid, None)
    return data


def sanitize_opencode_json(src: Path) -> str:
    data = json.loads(src.read_text(encoding="utf-8"))
    cleaned = _scrub_json(data, preserve_env_refs=False)
    cleaned = _purge_superseded_opencode_models(cleaned)
    return json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n"


def _extract_cordis_defaults(text: str) -> list[str]:
    labels: list[str] = []
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
    except Exception:
        data = None
    if isinstance(data, dict):
        adm = data.get("agent-default-model")
        if isinstance(adm, dict):
            prov, model = adm.get("provider"), adm.get("model")
            if isinstance(prov, str) and isinstance(model, str) and prov and model:
                labels.append(f"{prov}/{model}")
        sms = data.get("subagent-model-selection-settings")
        if isinstance(sms, dict):
            dm = sms.get("defaultModel")
            if isinstance(dm, dict):
                prov, model = dm.get("provider"), dm.get("model")
                if isinstance(prov, str) and isinstance(model, str) and prov and model:
                    labels.append(f"{prov}/{model}")
    elif isinstance(data, list):
        for ext in data:
            if not isinstance(ext, dict):
                continue
            cfg_obj = ext.get("config")
            if not isinstance(cfg_obj, dict):
                continue
            ext_id = ext.get("id")
            if ext_id == "agent-default-model":
                prov, model = cfg_obj.get("provider"), cfg_obj.get("model")
                if isinstance(prov, str) and isinstance(model, str) and prov and model:
                    labels.append(f"{prov}/{model}")
            elif ext_id == "subagent-model-selection-settings":
                dm = cfg_obj.get("defaultModel")
                if isinstance(dm, dict):
                    prov, model = dm.get("provider"), dm.get("model")
                    if isinstance(prov, str) and isinstance(model, str) and prov and model:
                        labels.append(f"{prov}/{model}")
    if labels:
        return labels
    # Regex fallback
    section = ""
    prov: str | None = None
    model: str | None = None

    def flush() -> None:
        nonlocal prov, model
        if prov and model:
            labels.append(f"{prov}/{model}")
        prov = model = None

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "agent-default-model" in stripped:
            flush()
            section = "agent-default-model"
            continue
        if "subagent-model-selection-settings" in stripped:
            flush()
            section = "subagent"
            continue
        if "defaultModel" in stripped and section == "subagent":
            flush()
            section = "defaultModel"
            continue
        m = re.match(r"(provider|model)\s*:\s*(.+)$", stripped)
        if m and section in ("agent-default-model", "defaultModel"):
            val = m.group(2).split(" #", 1)[0].strip().strip("\"'")
            if m.group(1) == "provider":
                prov = val
            else:
                model = val
                if prov and model:
                    labels.append(f"{prov}/{model}")
                    prov = model = None
    flush()
    return labels


def sanitize_cordis_patch_yml(src: Path) -> str:
    lines: list[str] = []
    in_reasoning = False
    base_indent = -1
    for raw in src.read_text(encoding="utf-8").splitlines():
        line = normalize_home(raw)
        # Sanitize machine/account-specific Go env suffix
        line = DSH_ACCOUNT_RE.sub("DSH_OPENCODE_GO_ACCOUNT_<YOUR_ACCOUNT_ID>", line)
        # Fix corrupted false: none under reasoningEfforts back to off: none.
        stripped_check = line.lstrip()
        indent_check = len(line) - len(stripped_check)
        if re.match(r"reasoningEfforts\s*:", stripped_check):
            in_reasoning = True
            base_indent = indent_check
        elif in_reasoning:
            if stripped_check and indent_check <= base_indent:
                in_reasoning = False
            elif in_reasoning and re.match(r"false:\s*none\s*$", stripped_check):
                line = re.sub(r"^(\s*)false(\s*:\s*none.*)$", r"\1off\2", line)
        # Defensively scrub any literal secret YAML value (not apiKeyEnv, maxTokens*, etc.)
        stripped = line.lstrip()
        if stripped and not stripped.startswith("#"):
            m = YAML_KV_RE.match(line)
            if m and is_secret_key(m.group(3)) and _is_yaml_literal_secret(m.group(5)):
                tag = re.sub(r"[^A-Za-z0-9]+", "_", m.group(3)).upper().strip("_")
                quote = m.group(2)
                line = f"{m.group(1)}{quote}{m.group(3)}{quote}{m.group(4)}__YOUR_{tag}__"
        lines.append(line)
    return "\n".join(lines) + "\n"


def sanitize_mcp_config(src: Path) -> str:
    data = json.loads(src.read_text(encoding="utf-8"))
    servers = data.get("mcpServers") if isinstance(data, dict) else {}
    if not isinstance(servers, dict):
        servers = {}
    out: dict[str, Any] = {"mcpServers": {}}
    for key in ("free-router", "codegraph"):
        entry = servers.get(key)
        if isinstance(entry, dict):
            out["mcpServers"][key] = _scrub_json(entry, key, preserve_env_refs=True)
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


def sanitize_text_file(src: Path, special_ts: bool = False) -> str:
    txt = src.read_text(encoding="utf-8")
    if special_ts:
        # Make hardcoded HOME path dynamic in TypeScript plugins
        txt = txt.replace(
            f'"{HOME_STR}/.config/opencode/opencode.json"',
            '`${process.env.HOME ?? ""}/.config/opencode/opencode.json`',
        )
    return normalize_home(txt)


def write_if_changed(dst: Path, content: str, executable: bool = False) -> bool:
    """Atomically write content to dst if changed; enforce mode 0755 when executable."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    changed = True
    if dst.is_file() and not dst.is_symlink():
        try:
            if dst.read_text(encoding="utf-8") == content:
                changed = False
        except OSError:
            pass
    if changed:
        tmp_path: Path | None = None
        fd = -1
        try:
            fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=f".{dst.name}.tmp.")
            tmp_path = Path(tmp_name)
            data = content.encode("utf-8")
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fchmod(fd, 0o755 if executable else 0o644)
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_path, dst)
            tmp_path = None
            try:
                dir_fd = os.open(str(dst.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        finally:
            if fd >= 0:
                os.close(fd)
            if tmp_path is not None:
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
    elif executable:
        dst.chmod(0o755)
    return changed


def collect_directory_plan(
    src_dir: Path,
    dst_rel_dir: str,
    *,
    allowed_exts: set[str] | None = None,
    skip_names: set[str] | None = None,
) -> dict[str, tuple[str, bool]]:
    """Read and sanitize files from src_dir into a relative-path plan, skipping symlinks."""
    plan: dict[str, tuple[str, bool]] = {}
    skip_names = skip_names or set()
    if not src_dir.is_dir():
        return plan
    for src in sorted(src_dir.rglob("*")):
        if src.is_symlink() or not src.is_file():
            continue
        if any(part in ("__pycache__", "node_modules", ".git") for part in src.parts):
            continue
        if src.name in skip_names:
            continue
        if allowed_exts is not None and src.suffix not in allowed_exts:
            continue
        rel = (Path(dst_rel_dir) / src.relative_to(src_dir)).as_posix()
        is_exec = os.access(src, os.X_OK)
        content = sanitize_text_file(src, special_ts=(src.suffix in (".ts", ".mjs", ".js")))
        plan[rel] = (content, is_exec)
    return plan


def build_export_plan(allow_dsh_drift: bool = False) -> dict[str, tuple[str, bool]]:
    """Build complete sanitized export plan in memory before touching REPO_DIR."""
    plan: dict[str, tuple[str, bool]] = {}

    def add_file(rel: str, content: str, executable: bool = False) -> None:
        plan[rel] = (content, executable)

    # 1) Antigravity
    gemini_md = HOME / ".gemini/config/GEMINI.md"
    if gemini_md.is_file() and not gemini_md.is_symlink():
        add_file("antigravity/GEMINI.md", sanitize_text_file(gemini_md))

    agy_guard = HOME / ".gemini/config/agy-guard.json"
    if agy_guard.is_file() and not agy_guard.is_symlink():
        add_file("antigravity/agy-guard.json", sanitize_text_file(agy_guard))

    agy_hooks_json = HOME / ".gemini/config/hooks.json"
    if agy_hooks_json.is_file() and not agy_hooks_json.is_symlink():
        add_file("antigravity/hooks.json", sanitize_text_file(agy_hooks_json))

    agy_hooks_dir = HOME / ".gemini/config/hooks"
    if agy_hooks_dir.is_dir():
        for hook_src in sorted(agy_hooks_dir.iterdir()):
            if hook_src.is_symlink() or not hook_src.is_file():
                continue
            if hook_src.suffix not in (".mjs", ".js", ".sh", ".py"):
                continue
            add_file(
                f"antigravity/hooks/{hook_src.name}",
                sanitize_text_file(hook_src, special_ts=(hook_src.suffix in (".mjs", ".js"))),
                executable=os.access(hook_src, os.X_OK),
            )

    agy_skills_dst, agy_skills_home, agy_skills_exts = MIRRORED_DIRS[2]
    plan.update(collect_directory_plan(HOME / agy_skills_home, agy_skills_dst, allowed_exts=agy_skills_exts))

    agy_dash_dst, agy_dash_home, agy_dash_exts = MIRRORED_DIRS[3]
    plan.update(collect_directory_plan(HOME / agy_dash_home, agy_dash_dst, allowed_exts=agy_dash_exts))

    mcp_cfg = HOME / ".gemini/config/mcp_config.json"
    if mcp_cfg.is_file() and not mcp_cfg.is_symlink():
        add_file("antigravity/mcp_config.free-router.json", sanitize_mcp_config(mcp_cfg))

    # Reference plugin manifest (public git remotes only, stripped of any credentials)
    plugins_ref: dict[str, Any] = {"recommended_plugins": []}
    aqg_dir = HOME / ".gemini/config/plugins/antigravity-quota-guard"
    if aqg_dir.is_dir():
        try:
            remote = subprocess.check_output(
                ["git", "-C", str(aqg_dir), "remote", "get-url", "origin"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            remote = "https://github.com/Yaraill/antigravity-quota-guard.git"
        remote = strip_url_credentials(remote)
        plugins_ref["recommended_plugins"].append(
            {
                "name": "antigravity-quota-guard",
                "repo": remote,
                "install_path": "$HOME/.gemini/config/plugins/antigravity-quota-guard",
                "config_file": "$HOME/.gemini/config/agy-guard.json",
            }
        )
    add_file(
        "antigravity/plugins.json",
        json.dumps(plugins_ref, indent=2, ensure_ascii=False) + "\n",
    )

    # 2) free-router (code + CLI + env template + systemd units)
    fr_src_rel, fr_home_rel, fr_exts = MIRRORED_DIRS[0]
    plan.update(collect_directory_plan(HOME / fr_home_rel, fr_src_rel, allowed_exts=fr_exts))

    fr_bin = HOME / ".local/bin/free-router"
    if fr_bin.is_file() and not fr_bin.is_symlink():
        add_file("free-router/bin/free-router", sanitize_text_file(fr_bin), executable=True)

    fr_env = HOME / ".gemini/config/free-router.env"
    if fr_env.is_file() and not fr_env.is_symlink():
        add_file("free-router/free-router.env.template", sanitize_free_router_env(fr_env))

    systemd_dir = HOME / ".config/systemd/user"
    for unit_name in (
        "free-router-sync.service",
        "free-router-sync.timer",
        "free-router-bench.service",
        "free-router-bench.timer",
        "free-router-onboard.service",
        "free-router-onboard.path",
    ):
        unit_src = systemd_dir / unit_name
        if unit_src.is_file() and not unit_src.is_symlink():
            add_file(f"free-router/systemd/{unit_name}", sanitize_text_file(unit_src))

    # 3) OpenCode (config template + AGENTS.md + plugins)
    oc_json = HOME / ".config/opencode/opencode.json"
    if oc_json.is_file() and not oc_json.is_symlink():
        add_file("opencode/opencode.json.template", sanitize_opencode_json(oc_json))

    oc_agents = HOME / ".config/opencode/AGENTS.md"
    if oc_agents.is_file() and not oc_agents.is_symlink():
        add_file("opencode/AGENTS.md", sanitize_text_file(oc_agents))

    oc_dst_rel, oc_home_rel, oc_exts = MIRRORED_DIRS[1]
    plan.update(collect_directory_plan(HOME / oc_home_rel, oc_dst_rel, allowed_exts=oc_exts))

    # 4) dsh / DeepSeek Harness
    cordis = HOME / ".dsh/profiles/desktop/cordis.patch.yml"
    if cordis.is_file() and not cordis.is_symlink():
        sanitized_live = sanitize_cordis_patch_yml(cordis)
        tmpl_path = REPO_DIR / "dsh/cordis.patch.yml.template"
        if tmpl_path.is_file():
            try:
                tmpl_text = tmpl_path.read_text(encoding="utf-8")
            except OSError:
                tmpl_text = ""
            tmpl_defs = _extract_cordis_defaults(tmpl_text) if tmpl_text else []
            live_defs = _extract_cordis_defaults(sanitized_live)
            if tmpl_defs and live_defs and tmpl_defs != live_defs and not allow_dsh_drift:
                raise RuntimeError(
                    f"Refusing to overwrite dsh/cordis.patch.yml.template with drifted live defaults: "
                    f"template={tmpl_defs} vs live={live_defs}. Align live cordis.patch.yml or re-run with --allow-dsh-drift."
                )
        add_file("dsh/cordis.patch.yml.template", sanitized_live)

    # 5) Resource/benchmark wrappers & sync/verify wrappers
    for tool in (
        "bg-build",
        "bench-run",
        "blood-browser",
        "ai-config-sync",
        "ai-config-verify",
        "ai-config-update-devtools",
        "agy-disk-cleanup",
    ):
        src = HOME / ".local/bin" / tool
        if src.is_file() and not src.is_symlink():
            add_file(f"bin/{tool}", sanitize_text_file(src), executable=True)

    # 6) ai-config systemd units (if installed)
    for unit_name in (
        "ai-config-sync.service",
        "ai-config-sync.timer",
        "ai-config-devtools-update.service",
        "ai-config-devtools-update.timer",
        "ai-config-notify-failure@.service",
        "agy-disk-cleanup.service",
        "agy-disk-cleanup.timer",
    ):
        unit_src = systemd_dir / unit_name
        if unit_src.is_file() and not unit_src.is_symlink():
            add_file(f"systemd/{unit_name}", sanitize_text_file(unit_src))

    # 7) RTK configuration
    rtk_cfg = HOME / ".config/rtk/config.toml"
    if rtk_cfg.is_file() and not rtk_cfg.is_symlink():
        add_file("rtk/config.toml", sanitize_text_file(rtk_cfg))

    # 8) Managed global CodeGraph Git hooks
    git_hooks_dir = HOME / ".local/share/git-hooks"
    for hook_name in ("codegraph-auto-sync.sh", "post-commit", "post-merge", "post-checkout", "pre-push"):
        hook_src = git_hooks_dir / hook_name
        if hook_src.is_file() and not hook_src.is_symlink():
            add_file(f"git-hooks/{hook_name}", sanitize_text_file(hook_src), executable=True)

    tmpl = plan.get("opencode/opencode.json.template")
    routes = plan.get("opencode/plugins/subagent-model-guard/routes.ts")
    if tmpl and routes:
        try:
            fr_src = str(REPO_DIR / "free-router" / "src")
            if fr_src not in sys.path:
                sys.path.insert(0, fr_src)
            import routes_sync  # noqa: E402

            updated, notes = routes_sync.align_routes_plan_with_template(tmpl[0], routes[0])
            if notes and updated != routes[0]:
                plan["opencode/plugins/subagent-model-guard/routes.ts"] = (updated, routes[1])
        except Exception as exc:
            print(f"[WARN] routes_sync alignment skipped during export plan: {exc}", file=sys.stderr)

    # 8) Shared hooks-lib, Claude Code (CLI+GUI) & Codex (CLI+GUI) — sanitized managed fragments only
    plan.update(
        collect_directory_plan(
            HOME / ".local/share/ai-config/hooks-lib",
            "shared/hooks-lib",
            allowed_exts={".mjs", ".js"},
        )
    )
    cc_md = HOME / ".claude/CLAUDE.md"
    if cc_md.is_file() and not cc_md.is_symlink():
        add_file("claude-code/CLAUDE.md", sanitize_text_file(cc_md))
    plan.update(
        collect_directory_plan(HOME / ".claude/hooks", "claude-code/hooks", allowed_exts={".mjs", ".js"})
    )
    plan.update(
        collect_directory_plan(
            HOME / ".claude/skills",
            "claude-code/skills",
            allowed_exts={".md", ".json", ".sh", ".py", ".mjs", ".js"},
        )
    )
    cc_settings = HOME / ".claude/settings.json"
    if cc_settings.is_file() and not cc_settings.is_symlink():
        sanitized_cc_settings = claude_codex_support.sanitize_claude_settings(
            cc_settings, normalize_home=normalize_home
        )
        if sanitized_cc_settings is not None:
            add_file("claude-code/settings.managed.json", sanitized_cc_settings)
    cc_json = HOME / ".claude.json"
    if cc_json.is_file() and not cc_json.is_symlink():
        sanitized_cc_mcp = claude_codex_support.sanitize_claude_mcp_servers(
            cc_json,
            scrub_json=_scrub_json,
            repo_fallback=REPO_DIR / "claude-code/mcp_servers.managed.json",
        )
        if sanitized_cc_mcp is not None:
            add_file("claude-code/mcp_servers.managed.json", sanitized_cc_mcp)

    codex_md = HOME / ".codex/AGENTS.md"
    if codex_md.is_file() and not codex_md.is_symlink():
        add_file("codex/AGENTS.md", sanitize_text_file(codex_md))
    plan.update(
        collect_directory_plan(HOME / ".codex/hooks", "codex/hooks", allowed_exts={".mjs", ".js"})
    )
    plan.update(
        collect_directory_plan(HOME / ".codex/rules", "codex/rules", allowed_exts={".rules"})
    )
    plan.update(
        collect_directory_plan(
            HOME / ".codex/skills",
            "codex/skills",
            allowed_exts={".md", ".json", ".sh", ".py", ".mjs", ".js"},
        )
    )
    codex_hooks = HOME / ".codex/hooks.json"
    if codex_hooks.is_file() and not codex_hooks.is_symlink():
        sanitized_codex_hooks = claude_codex_support.sanitize_codex_hooks(
            codex_hooks, normalize_home=normalize_home
        )
        if sanitized_codex_hooks is not None:
            add_file("codex/hooks.json", sanitized_codex_hooks)
    codex_toml = HOME / ".codex/config.toml"
    if codex_toml.is_file() and not codex_toml.is_symlink():
        sanitized_codex_toml = claude_codex_support.sanitize_codex_config_toml(
            codex_toml,
            scrub_json=_scrub_json,
            repo_fallback=REPO_DIR / "codex/config.managed.toml",
        )
        if sanitized_codex_toml is not None:
            add_file("codex/config.managed.toml", sanitized_codex_toml)

    # 9) T3 Code — sanitized managed settings fragment only (never secrets, tokens, or sqlite)
    t3_settings = HOME / ".t3/userdata/settings.json"
    if t3_settings.is_file() and not t3_settings.is_symlink():
        try:
            t3_raw = json.loads(t3_settings.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[WARN] failed to parse {t3_settings}: {exc}", file=sys.stderr)
            t3_raw = None
        if isinstance(t3_raw, dict):
            managed_t3: dict[str, object] = {}
            for key in (
                "deleteOldToolCalls",
                "idleCompaction",
                "defaultTheme",
                "disabledSkills",
                "fallbackModelSelection",
            ):
                if key in t3_raw:
                    managed_t3[key] = t3_raw[key]
            if isinstance(t3_raw.get("providerInstances"), dict):
                providers_out: dict[str, object] = {}
                for pname, pval in t3_raw["providerInstances"].items():
                    if isinstance(pval, dict):
                        providers_out[pname] = {
                            k: v
                            for k, v in pval.items()
                            if k in ("driver", "displayName", "accentColor", "enabled", "usageAccess")
                        }
                if providers_out:
                    managed_t3["providerInstances"] = providers_out
            if isinstance(t3_raw.get("mcpServers"), dict):
                managed_mcp: dict[str, object] = {}
                for sname in ("free-router", "codegraph"):
                    sval = t3_raw["mcpServers"].get(sname)
                    if isinstance(sval, dict):
                        managed_mcp[sname] = sval
                if managed_mcp:
                    managed_t3["mcpServers"] = managed_mcp
            scrubbed_t3 = _scrub_json(managed_t3)
            add_file(
                "t3-code/settings.managed.json",
                normalize_home(json.dumps(scrubbed_t3, indent=2) + "\n"),
            )

    t3_themes_dir = HOME / ".t3/userdata/themes"
    if t3_themes_dir.is_dir() and not t3_themes_dir.is_symlink():
        for theme_file in sorted(t3_themes_dir.glob("*.json")):
            if not theme_file.is_file() or theme_file.is_symlink():
                continue
            try:
                theme_raw = json.loads(theme_file.read_text(encoding="utf-8"))
            except Exception as exc:
                print(f"[WARN] failed to parse {theme_file}: {exc}", file=sys.stderr)
                continue
            scrubbed_theme = _scrub_json(theme_raw)
            add_file(
                f"t3-code/themes/{theme_file.name}",
                normalize_home(json.dumps(scrubbed_theme, indent=2) + "\n"),
            )


    # 10) Grok Build (Cursor) — managed files only (AGENTS.md, rules, sanitized MCP config)
    cursor_agents = HOME / ".cursor/AGENTS.md"
    if cursor_agents.is_file() and not cursor_agents.is_symlink():
        add_file("grok-build/AGENTS.md", sanitize_text_file(cursor_agents))

    cursor_rules_dir = HOME / ".cursor/rules"
    if cursor_rules_dir.is_dir() and not cursor_rules_dir.is_symlink():
        for rule_src in sorted(cursor_rules_dir.iterdir()):
            if rule_src.is_symlink() or not rule_src.is_file():
                continue
            add_file(f"grok-build/rules/{rule_src.name}", sanitize_text_file(rule_src))

    cursor_mcp = HOME / ".cursor/mcp.json"
    if cursor_mcp.is_file() and not cursor_mcp.is_symlink():
        add_file("grok-build/mcp_config.free-router.json", sanitize_mcp_config(cursor_mcp))

    return plan


def _is_skipped_mirror_path(path: Path, base_dir: Path) -> bool:
    """Return True if a path inside a mirrored dir is a skipped cache dir or *.pyc file."""
    rel_parts = path.relative_to(base_dir).parts
    return any(part in SCAN_SKIP_DIRS for part in rel_parts) or path.name.endswith(".pyc")


def apply_export_plan(plan: dict[str, tuple[str, bool]]) -> None:
    """Atomically write all planned files and prune stale files in mirrored directories."""
    for rel, (content, is_exec) in sorted(plan.items()):
        write_if_changed(REPO_DIR / rel, content, executable=is_exec)

    for dst_rel_dir, home_rel_dir, _ in MIRRORED_DIRS:
        if not (HOME / home_rel_dir).is_dir():
            continue
        dst_dir = REPO_DIR / dst_rel_dir
        if not dst_dir.is_dir():
            continue
        for existing in sorted(dst_dir.rglob("*")):
            if existing.is_symlink() or not existing.is_file():
                continue
            if _is_skipped_mirror_path(existing, REPO_DIR):
                continue
            rel = existing.relative_to(REPO_DIR).as_posix()
            if rel not in plan:
                existing.unlink()
        for existing_dir in sorted(dst_dir.rglob("*"), reverse=True):
            if _is_skipped_mirror_path(existing_dir, REPO_DIR):
                continue
            if existing_dir.is_dir() and not existing_dir.is_symlink() and not any(existing_dir.iterdir()):
                existing_dir.rmdir()


def compute_dry_run_changes(plan: dict[str, tuple[str, bool]]) -> list[str]:
    """Compute planned creates/updates/mode-changes/deletes in memory without writing."""
    changes: list[str] = []
    for rel, (content, is_exec) in sorted(plan.items()):
        dst = REPO_DIR / rel
        if dst.is_symlink() or not dst.is_file():
            changes.append(f"A  {rel}")
            continue
        try:
            current = dst.read_text(encoding="utf-8")
        except OSError:
            changes.append(f"M  {rel}")
            continue
        expected_mode = 0o755 if is_exec else 0o644
        if current != content or (dst.stat().st_mode & 0o777) != expected_mode:
            changes.append(f"M  {rel}")

    for dst_rel_dir, home_rel_dir, _ in MIRRORED_DIRS:
        if not (HOME / home_rel_dir).is_dir():
            continue
        dst_dir = REPO_DIR / dst_rel_dir
        if not dst_dir.is_dir():
            continue
        for existing in sorted(dst_dir.rglob("*")):
            if existing.is_symlink() or not existing.is_file():
                continue
            if _is_skipped_mirror_path(existing, REPO_DIR):
                continue
            rel = existing.relative_to(REPO_DIR).as_posix()
            if rel not in plan:
                changes.append(f"D  {rel}")

    return changes


def _mask_self_regex_defs(rel: str, text: str) -> str:
    """For SCAN_SELF_ALLOW_FILES, blank only regex literal definition lines in HARD_SECRET_REGEXES."""
    if rel not in SCAN_SELF_ALLOW_FILES:
        return text
    in_block = False
    out_lines: list[str] = []
    for line in text.splitlines():
        if not in_block and _REGEX_BLOCK_START_RE.match(line):
            in_block = True
            out_lines.append(line)
            continue
        if in_block:
            if line.strip() == "]":
                in_block = False
                out_lines.append(line)
                continue
            if _REGEX_DEF_LINE_RE.match(line):
                out_lines.append("")
                continue
        out_lines.append(line)
    return "\n".join(out_lines)


def scan_text(rel: str, text: str, live_secrets: set[str], *, _live_re: re.Pattern[str] | None = None) -> list[str]:
    """Scan a single relative path + text content for secrets or personal home paths."""
    findings: list[str] = []

    # 1) Exact match against ANY live secret harvested from local machine
    # Direct C substring checks beat alternation regex backtracking for typical secret sets.
    if live_secrets:
        for secret in live_secrets:
            if secret in text:
                findings.append(f"{rel}: LIVE LOCAL SECRET MATCHED (len={len(secret)})")

    # 2) Personal home path check (NEVER exempted, including export-sync.py)
    home_re, esc_re, home_name_re = _get_cached_home_path_res()
    if HOME_STR in text and home_re.search(text):
        findings.append(f"{rel}: contains hardcoded personal path '{HOME_STR}'")
    elif esc_re and HOME_STR.replace("/", r"\/") in text and esc_re.search(text):
        findings.append(f"{rel}: contains hardcoded personal path '{HOME_STR}'")
    elif home_name_re and f"/home/{HOME.name}" in text and home_name_re.search(text):
        findings.append(f"{rel}: contains hardcoded personal path '/home/{HOME.name}'")

    # 3) High-confidence secret regexes (only regex-pattern literal lines in allowlisted file skipped)
    # Exact C-level literal prefilters eliminate Python NFA \b backtracking on clean files.
    regex_text = _mask_self_regex_defs(rel, text)
    for label, regex, lits, fast_guard in _HARD_SECRET_SPECS:
        if lits is not None:
            if len(lits) == 1:
                if lits[0] not in regex_text:
                    continue
            else:
                matched_lit = False
                for lit in lits:
                    if lit in regex_text:
                        matched_lit = True
                        break
                if not matched_lit:
                    continue
        if fast_guard is not None and not fast_guard.search(regex_text):
            continue
        if label == "Basic-auth URL" and "@" not in regex_text:
            continue
        if regex.search(regex_text):
            findings.append(f"{rel}: matched {label} regex")

    return findings


def _is_git_ignored(rel: str) -> bool:
    """Return True if git explicitly ignores rel; fail closed (False) outside git repos or on error."""
    try:
        res = subprocess.run(
            ["git", "-C", str(REPO_DIR), "check-ignore", "-q", "--", rel],
            capture_output=True,
            check=False,
        )
        return res.returncode == 0
    except OSError:
        return False


def scan_plan_for_leaks(plan: dict[str, tuple[str, bool]], live_secrets: set[str]) -> list[str]:
    """Scan every in-memory export payload BEFORE writing anything to REPO_DIR."""
    findings: list[str] = []
    live_re = _compile_live_secrets_re(live_secrets)
    for rel, (content, _) in sorted(plan.items()):
        findings.extend(scan_text(rel, content, live_secrets, _live_re=live_re))
    return findings


def _git_ignored_set(rels: list[str]) -> set[str]:
    """Run one subprocess to check ignore status."""
    if not rels:
        return set()
    try:
        proc = subprocess.run(
            ["git", "-C", str(REPO_DIR), "check-ignore", "--stdin", "-z"],
            input=("\0".join(rels) + "\0").encode("utf-8"),
            capture_output=True,
            text=False,
            check=False,
        )
        if proc.returncode == 0:
            return {x for x in proc.stdout.decode("utf-8", errors="replace").split("\0") if x}
    except OSError:
        pass
    return set()


def scan_repo_for_leaks(live_secrets: set[str]) -> list[str]:
    """Scan every non-gitignored file in REPO_DIR for leaked secrets or personal home paths."""
    findings: list[str] = []
    live_re = _compile_live_secrets_re(live_secrets)
    queued_symlinks: list[str] = []
    queued_unreadable: list[tuple[str, Exception]] = []
    candidate_files: list[tuple[str, str]] = []

    for root, dirnames, filenames in os.walk(REPO_DIR, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SCAN_SKIP_DIRS)
        filenames.sort()

        for d in list(dirnames):
            full_d = os.path.join(root, d)
            if os.path.islink(full_d):
                queued_symlinks.append(os.path.relpath(full_d, REPO_DIR).replace(os.sep, "/"))
                dirnames.remove(d)

        for f in filenames:
            if f in SCAN_SKIP_DIRS:
                continue
            full_f = os.path.join(root, f)
            rel = os.path.relpath(full_f, REPO_DIR).replace(os.sep, "/")
            if os.path.islink(full_f):
                queued_symlinks.append(rel)
                continue
            candidate_files.append((rel, full_f))

    all_check_paths = [rel for rel, _ in candidate_files] + list(queued_symlinks)
    ignored = _git_ignored_set(all_check_paths)
    for rel, full_f in candidate_files:
        if rel in ignored:
            continue
        try:
            text = Path(full_f).read_text(encoding="utf-8")
            findings.extend(scan_text(rel, text, live_secrets, _live_re=live_re))
        except (OSError, UnicodeDecodeError) as exc:
            queued_unreadable.append((rel, exc))

    queued = [(rel, "unexpected symlink in repository (cannot leak-scan target)") for rel in queued_symlinks]
    queued.extend((rel, f"unreadable/non-UTF-8/binary file ({exc})") for rel, exc in queued_unreadable)
    queued.sort(key=lambda item: item[0])

    for rel, msg in queued:
        if rel not in ignored:
            findings.append(f"{rel}: {msg}")

    return findings


def _default_git_timeout(args: tuple[str, ...]) -> float:
    subcmd = args[0] if args else ""
    if subcmd == "push":
        return GIT_PUSH_TIMEOUT_S
    if subcmd in ("pull", "fetch"):
        return GIT_PULL_TIMEOUT_S
    return GIT_LOCAL_TIMEOUT_S


def _coerce_text(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def git(*args: str, check: bool = True, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    cmd = ["git", "-C", str(REPO_DIR), *args]
    effective_timeout = _default_git_timeout(args) if timeout is None else timeout
    env = {**os.environ, "LC_ALL": "C"}
    try:
        return subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            check=check,
            timeout=effective_timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        if check:
            raise
        out = _coerce_text(exc.stdout)
        err_prefix = _coerce_text(exc.stderr).strip()
        label = " ".join(args[:2]) if args else "command"
        timeout_msg = f"git {label} timed out after {effective_timeout:g}s"
        err = f"{err_prefix}\n{timeout_msg}".strip() if err_prefix else timeout_msg
        return subprocess.CompletedProcess(cmd, returncode=124, stdout=out, stderr=err)


def _is_expected_no_upstream_error(err: str) -> bool:
    """Return True when git stderr indicates a normal missing-upstream / untracked-branch state."""
    low = err.lower()
    return any(
        msg in low
        for msg in (
            "no upstream configured",
            "does not point to a branch",
            "needed a single revision",
            "ambiguous argument '@{u}'",
        )
    )


def _unpushed_commit_count() -> int:
    """Return count of local commits ahead of upstream (or origin/<branch>), warning on unexpected git errors."""
    if not (REPO_DIR / ".git").exists():
        return 0
    upstream = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", check=False)
    if upstream.returncode == 0 and upstream.stdout.strip():
        ref = upstream.stdout.strip()
    else:
        up_err = (upstream.stderr or upstream.stdout or "").strip()
        if upstream.returncode != 0 and up_err and not _is_expected_no_upstream_error(up_err):
            print(f"[WARN] _unpushed_commit_count: git rev-parse @{{u}} failed: {up_err}", file=sys.stderr)
        branch_res = git("rev-parse", "--abbrev-ref", "HEAD", check=False)
        if branch_res.returncode != 0:
            br_err = (branch_res.stderr or branch_res.stdout or "").strip()
            if br_err:
                print(f"[WARN] _unpushed_commit_count: git rev-parse HEAD failed: {br_err}", file=sys.stderr)
            return 0
        branch = branch_res.stdout.strip()
        if not branch or branch == "HEAD":
            return 0
        ref = f"origin/{branch}"
        verify = git("rev-parse", "--verify", "--quiet", ref, check=False)
        if verify.returncode != 0:
            ver_err = (verify.stderr or "").strip()
            if ver_err and not _is_expected_no_upstream_error(ver_err):
                print(f"[WARN] _unpushed_commit_count: git rev-parse --verify {ref} failed: {ver_err}", file=sys.stderr)
            return 0
    cnt_res = git("rev-list", "--count", f"{ref}..HEAD", check=False)
    if cnt_res.returncode != 0:
        cnt_err = (cnt_res.stderr or cnt_res.stdout or "").strip()
        if cnt_err:
            print(f"[WARN] _unpushed_commit_count: git rev-list --count {ref}..HEAD failed: {cnt_err}", file=sys.stderr)
        return 0
    try:
        return max(0, int(cnt_res.stdout.strip() or "0"))
    except ValueError:
        return 0


def _is_non_rebaseable_push_failure(res: subprocess.CompletedProcess[str]) -> bool:
    """Return True if retrying via pull --rebase cannot fix the push failure (timeout, hook, offline/network, TLS, or auth)."""
    if res.returncode == 124:
        return True
    combined = f"{res.stderr or ''}\n{res.stdout or ''}".lower()
    if any(
        marker in combined
        for marker in (
            "pre-push hook declined",
            "abort: potential secret/pii leak",
            "ai-config-verify failed",
            "could not resolve host",
            "unable to access",
            "failed to connect",
            "connection refused",
            "connection reset",
            "network is unreachable",
            "temporary failure in name resolution",
            "name or service not known",
            "ssl certificate problem",
            "tls handshake timeout",
            "server certificate verification failed",
            "authentication failed",
            "permission denied (publickey)",
            "repository not found",
            "could not read username",
            "could not read password",
            "invalid username or token",
            "http 401",
            "http 403",
            "returned error: 401",
            "returned error: 403",
        )
    ):
        return True
    is_remote_reject = any(
        marker in combined
        for marker in (
            "non-fast-forward",
            "fetch first",
            "[rejected]",
            "updates were rejected",
        )
    )
    if "[pre-push]" in combined and not is_remote_reject:
        return True
    if is_remote_reject:
        return False
    return False


def _unpushed_non_sync_commit_count() -> int:
    """Return count of unpushed local commits whose subject does not start with 'sync:'."""
    if not (REPO_DIR / ".git").exists():
        return 0
    upstream = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", check=False)
    if upstream.returncode == 0 and upstream.stdout.strip():
        ref = upstream.stdout.strip()
    else:
        branch_res = git("rev-parse", "--abbrev-ref", "HEAD", check=False)
        branch = branch_res.stdout.strip() if branch_res.returncode == 0 else ""
        if not branch or branch == "HEAD":
            return 0
        ref = f"origin/{branch}"
        if git("rev-parse", "--verify", "--quiet", ref, check=False).returncode != 0:
            return 0
    log_res = git("log", "--format=%s", f"{ref}..HEAD", check=False)
    if log_res.returncode != 0:
        return 0
    return sum(
        1
        for line in log_res.stdout.splitlines()
        if line.strip() and not line.strip().startswith("sync:")
    )


def reconcile_diverged_sync_branch() -> bool:
    """Reconcile a diverged branch with origin/main before export/preflight.

    When the local branch is both behind AND ahead of origin/main, the working
    tree is clean, and EVERY commit that is ahead of origin/main is an
    auto-generated ``sync:`` commit (regenerable from the live config just
    after), reset hard to origin/main so the subsequent export re-creates those
    commits on top of the remote tip instead of producing a rebase conflict.

    Returns True when a reset was performed. Never resets when there are
    non-sync local commits or uncommitted changes, and never raises on missing
    remote / fetch failure.
    """
    if not (REPO_DIR / ".git").exists():
        return False
    fetch_res = git("fetch", "origin", "main", check=False)
    if fetch_res.returncode != 0:
        return False
    lr_res = git("rev-list", "--left-right", "--count", "origin/main...HEAD", check=False)
    if lr_res.returncode != 0:
        return False
    parts = (lr_res.stdout or "").split()
    if len(parts) < 2:
        return False
    try:
        behind = int(parts[0])
        ahead = int(parts[1])
    except (TypeError, ValueError):
        return False
    if not (behind > 0 and ahead > 0):
        return False
    status_res = git("status", "--porcelain", check=False)
    if status_res.returncode != 0 or (status_res.stdout or "").strip():
        return False
    log_res = git("log", "--format=%s", "origin/main..HEAD", check=False)
    if log_res.returncode != 0:
        return False
    subjects = [line.strip() for line in (log_res.stdout or "").splitlines() if line.strip()]
    if not subjects or not all(subject.startswith("sync:") for subject in subjects):
        return False
    reset_res = git("reset", "--hard", "origin/main", check=False)
    return reset_res.returncode == 0


# Backwards/alternative spellings kept as aliases so callers/tests using any
# reasonable name resolve to the same implementation.
reconcile_diverged_sync_only_branch = reconcile_diverged_sync_branch
reconcile_sync_only_divergence = reconcile_diverged_sync_branch
reconcile_sync_divergence = reconcile_diverged_sync_branch
reconcile_with_origin_main = reconcile_diverged_sync_branch
reconcile_branch_with_origin_main = reconcile_diverged_sync_branch
early_reconcile_with_origin = reconcile_diverged_sync_branch
reconcile_pre_export = reconcile_diverged_sync_branch
reconcile = reconcile_diverged_sync_branch


def _format_git_output(res: subprocess.CompletedProcess) -> str:
    parts = [p.strip() for p in (res.stdout, res.stderr) if p and p.strip()]
    return "\n".join(parts)


def _push_origin_head(live_secrets: set[str]) -> int:
    """Push HEAD to origin (never force-push); rebase once only on remote rejection."""
    push_res = git("push", "origin", "HEAD", check=False)
    if push_res.returncode == 0:
        return 0
    if _is_non_rebaseable_push_failure(push_res):
        print(
            f"[ERROR] git push failed (not rebasing; commit preserved locally for next sync):\n"
            f"{_format_git_output(push_res)}",
            file=sys.stderr,
        )
        return push_res.returncode

    branch = git("rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip()
    if not branch or branch == "HEAD":
        print(
            f"[ERROR] git push failed on detached HEAD; refusing automatic rebase:\n"
            f"{_format_git_output(push_res)}",
            file=sys.stderr,
        )
        return push_res.returncode

    was_rebasing = _rebase_in_progress()
    pull_res = git("pull", "--rebase", "origin", branch, check=False)
    if pull_res.returncode != 0:
        aborted_note = ""
        if not was_rebasing and _rebase_in_progress():
            git("rebase", "--abort", check=False)
            aborted_note = " (aborted rebase)"
        print(
            f"[ERROR] git pull --rebase origin {branch} failed{aborted_note}:\n"
            f"{_format_git_output(pull_res)}",
            file=sys.stderr,
        )
        return pull_res.returncode

    rebase_findings = scan_repo_for_leaks(live_secrets)
    if rebase_findings:
        _print_leak_abort(rebase_findings, stage="post-rebase repository scan; push aborted")
        return 2

    push_res = git("push", "origin", "HEAD", check=False)
    if push_res.returncode != 0:
        print(
            f"[ERROR] git push failed after rebase:\n{_format_git_output(push_res)}",
            file=sys.stderr,
        )
        return push_res.returncode
    return 0


def _unquote_git_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        try:
            decoded, _ = codecs.escape_decode(inner.encode("ascii"))
            return decoded.decode("utf-8", errors="replace")
        except Exception:
            return inner
    return s


def summarize_changes(status_lines: list[str]) -> str:
    areas: list[str] = []
    seen: set[str] = set()
    for line in status_lines:
        raw_path = line[3:].strip()
        if " -> " in raw_path:
            raw_path = raw_path.split(" -> ")[-1]
        path = _unquote_git_path(raw_path)
        top = path.split("/", 1)[0]
        if top not in seen:
            seen.add(top)
            areas.append(top)
    if not areas:
        return "sync: update AI config"
    return f"sync: update {', '.join(areas[:5])}"


def _print_leak_abort(findings: list[str], *, stage: str) -> None:
    print(
        f"ABORT: Potential secret/PII leak detected ({stage}) — refusing to commit or push!",
        file=sys.stderr,
    )
    for item in findings:
        print(f"  - {item}", file=sys.stderr)


def _git_path_exists(name: str) -> bool:
    res = git("rev-parse", "--git-path", name, check=False)
    if res.returncode != 0:
        return False
    raw = res.stdout.strip()
    if not raw:
        return False
    p = Path(raw)
    if not p.is_absolute():
        p = REPO_DIR / p
    return p.exists()


def _rebase_in_progress() -> bool:
    """Return True if a git rebase is currently in progress (works in worktrees too)."""
    return _git_path_exists("rebase-merge") or _git_path_exists("rebase-apply")


def _git_preflight_status(*, allow_dirty: bool = False, allow_ahead: bool = True) -> tuple[str | None, bool]:
    """Return (reason, is_error) if the repo is unsafe for automated export-sync.

    ``is_error=True`` marks hard git failures (e.g. broken worktree / ``git status`` error)
    that must NEVER be silently swallowed by ``--skip-if-dirty``.
    """
    if not (REPO_DIR / ".git").exists():
        return (None, False)
    if _git_path_exists("index.lock"):
        return (".git/index.lock is present (another git operation is active)", False)
    if _rebase_in_progress():
        return ("git rebase is currently in progress", False)
    for op_file, label in (
        ("MERGE_HEAD", "git merge"),
        ("CHERRY_PICK_HEAD", "git cherry-pick"),
        ("REVERT_HEAD", "git revert"),
    ):
        if _git_path_exists(op_file):
            return (f"{label} is currently in progress", False)
    head_res = git("rev-parse", "--abbrev-ref", "HEAD", check=False)
    if head_res.returncode == 0 and head_res.stdout.strip() in ("", "HEAD"):
        return ("repository is on a detached HEAD", False)
    if not allow_dirty:
        status_res = git("status", "--porcelain", check=False)
        if status_res.returncode != 0:
            return (f"git status failed ({status_res.stderr.strip() or status_res.returncode})", True)
        if status_res.stdout.strip():
            return ("uncommitted changes present in repository (pass --allow-dirty to override)", False)
    if not allow_ahead:
        non_sync_ahead = _unpushed_non_sync_commit_count()
        if non_sync_ahead > 0:
            return (
                f"{non_sync_ahead} unpushed non-sync local commit(s) ahead of upstream "
                "(deploy via apply-config.py and push first, or pass --allow-dirty to override)",
                False,
            )
    return (None, False)


def _git_preflight_block_reason(*, allow_dirty: bool = False) -> str | None:
    """Return a human-readable block reason if the repo is unsafe for automated export-sync."""
    reason, _is_error = _git_preflight_status(allow_dirty=allow_dirty)
    return reason


def _acquire_shared_maintenance_lock():
    """Acquire shared flock on free-router's maintenance lock so export never sees torn configs."""
    mlock = HOME / ".gemini/config/free-router/.maintenance.lock"
    mlock.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(mlock), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fh = os.fdopen(fd, "r+")
    fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
    return fh


def main() -> int:
    parser = argparse.ArgumentParser(description="Sanitize & sync local AI config to GitHub")
    parser.add_argument("--dry-run", action="store_true", help="Plan and scan in memory only; do not write, commit, or push")
    parser.add_argument("--no-push", action="store_true", help="Commit locally if changed, but skip git push")
    parser.add_argument("--scan-only", action="store_true", help="Only run the secret leak scanner on the repo")
    parser.add_argument("--quiet", action="store_true", help="Suppress output when nothing changed")
    parser.add_argument("--allow-dirty", action="store_true", help="Allow exporting on top of uncommitted repo changes")
    parser.add_argument(
        "--skip-if-dirty",
        action="store_true",
        help="Exit 0 cleanly instead of failing when repo is dirty/locked/rebasing (intended for systemd timer)",
    )
    parser.add_argument("-m", "--message", help="Custom git commit message")
    parser.add_argument("--allow-dsh-drift", action="store_true", help="Allow overwriting dsh/cordis.patch.yml.template with drifted live defaults")
    args = parser.parse_args()

    # --scan-only is strictly read-only and may be invoked from git-hooks/pre-push
    # while a parent sync/updater process already holds ai-config-sync.lock (LOCK_EX).
    if args.scan_only:
        live_secrets = collect_live_secrets()
        findings = scan_repo_for_leaks(live_secrets)
        if findings:
            _print_leak_abort(findings, stage="full repository scan")
            return 2
        if not args.quiet:
            print(f"[OK] Secret scan passed ({len(live_secrets)} local secrets checked, 0 leaks).")
        return 0

    if args.dry_run:
        reconcile_diverged_sync_branch()
        with _acquire_shared_maintenance_lock() as _mlf:
            live_secrets = collect_live_secrets()
            plan = build_export_plan(allow_dsh_drift=args.allow_dsh_drift)
        pre_findings = scan_plan_for_leaks(plan, live_secrets)
        if pre_findings:
            _print_leak_abort(pre_findings, stage="pre-write in-memory scan; repo untouched")
            return 2
        repo_findings = scan_repo_for_leaks(live_secrets)
        if repo_findings:
            _print_leak_abort(repo_findings, stage="pre-write repository scan; repo untouched")
            return 2
        changes = compute_dry_run_changes(plan)
        unpushed = _unpushed_commit_count()
        print(f"[DRY-RUN] Secret scan passed ({len(live_secrets)} local secrets checked, 0 leaks).")
        if not changes:
            print("[DRY-RUN] 0 live-vs-repo changes (clean parity).")
        else:
            print(f"[DRY-RUN] {len(changes)} planned file change(s):")
            for line in changes:
                print(f"  {line}")
        if unpushed > 0:
            print(f"[DRY-RUN] {unpushed} unpushed local commit(s) pending push to origin.")
        return 0

    lock_path = lock_file_path()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        reconcile_diverged_sync_branch()

        if args.skip_if_dirty:
            early_reason, early_is_error = _git_preflight_status(
                allow_dirty=args.allow_dirty,
                allow_ahead=args.allow_dirty,
            )
            if early_reason:
                if early_is_error:
                    print(
                        f"[ERROR] ai-config-sync preflight failed: {early_reason}.",
                        file=sys.stderr,
                    )
                    return 4
                print(
                    f"[SKIP] ai-config-sync refused to modify repo: {early_reason}.",
                    file=sys.stderr,
                )
                return 0

        with _acquire_shared_maintenance_lock() as _mlf:
            live_secrets = collect_live_secrets()
            plan = build_export_plan(allow_dsh_drift=args.allow_dsh_drift)
        pre_findings = scan_plan_for_leaks(plan, live_secrets)
        if pre_findings:
            _print_leak_abort(pre_findings, stage="pre-write in-memory scan; repo untouched")
            return 2
        repo_findings = scan_repo_for_leaks(live_secrets)
        if repo_findings:
            _print_leak_abort(repo_findings, stage="pre-write repository scan; repo untouched")
            return 2
        block_reason, is_error = _git_preflight_status(allow_dirty=args.allow_dirty)
        if block_reason:
            if is_error:
                print(
                    f"[ERROR] ai-config-sync preflight failed: {block_reason}.",
                    file=sys.stderr,
                )
                return 4
            level = "SKIP" if args.skip_if_dirty else "ABORT"
            print(
                f"[{level}] ai-config-sync refused to modify repo: {block_reason}.",
                file=sys.stderr,
            )
            return 0 if args.skip_if_dirty else 3
        apply_export_plan(plan)
        post_findings = scan_repo_for_leaks(live_secrets)
        if post_findings:
            _print_leak_abort(post_findings, stage="post-write repository scan; nothing staged or committed")
            return 2

        git("add", "-A")
        staged = git("diff", "--cached", "--name-only").stdout.splitlines()
        if not staged:
            remotes = git("remote").stdout.splitlines() if (REPO_DIR / ".git").exists() else []
            unpushed = _unpushed_commit_count() if "origin" in remotes else 0
            if unpushed > 0 and not args.no_push:
                rc = _push_origin_head(live_secrets)
                if rc != 0:
                    return rc
                if not args.quiet:
                    print(f"[OK] Pushed {unpushed} pending local commit(s) to origin (0 new file changes).")
                return 0
            if not args.quiet:
                if unpushed > 0 and args.no_push:
                    print(
                        f"[OK] ai-config already up to date (0 changes; "
                        f"{unpushed} unpushed local commit(s) skipped due to --no-push)."
                    )
                else:
                    print("[OK] ai-config already up to date (0 changes).")
            return 0

        msg = args.message or summarize_changes([f"M  {p}" for p in staged])
        commit_res = git("commit", "-m", msg, check=False)
        if commit_res.returncode != 0:
            print(commit_res.stderr or commit_res.stdout, file=sys.stderr)
            return commit_res.returncode

        if args.no_push:
            if not args.quiet:
                print(f"[OK] Committed locally: {msg} (--no-push)")
            return 0

        remotes = git("remote").stdout.splitlines()
        if "origin" not in remotes:
            print(f"[WARN] Committed locally ({msg}), but no 'origin' remote configured yet.")
            return 0

        rc = _push_origin_head(live_secrets)
        if rc != 0:
            return rc

        if not args.quiet:
            print(f"[OK] Synced & pushed to origin: {msg} ({len(staged)} file(s))")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
