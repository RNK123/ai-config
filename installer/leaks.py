"""Keep secrets and personal paths out of the repository."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

PATTERNS = {
    label: re.compile(pattern)
    for label, pattern in {
        "OpenRouter key": r"sk-or-v1-[A-Za-z0-9]{20,}",
        "OpenCode key": r"oc_sk_[A-Za-z0-9_-]{20,}",
        "Anthropic key": r"sk-ant-[A-Za-z0-9_-]{20,}",
        "OpenAI key": r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}",
        "Groq key": r"gsk_[A-Za-z0-9]{20,}",
        "rl_ key": r"\brl_[A-Za-z0-9_-]{24,}",
        "xAI key": r"\bxai-[A-Za-z0-9_-]{20,}",
        "Perplexity key": r"pplx-[A-Za-z0-9_-]{20,}",
        "GitHub token": r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}",
        "GitLab token": r"glpat-[A-Za-z0-9_-]{20,}",
        "npm token": r"npm_[A-Za-z0-9]{20,}",
        "PyPI token": r"pypi-[A-Za-z0-9_-]{20,}",
        "Google key": r"AIza[0-9A-Za-z_-]{30,}|ya29\.[0-9A-Za-z._-]{20,}|\bAQ\.[A-Za-z0-9_-]{20,}",
        "AWS key": r"AKIA[0-9A-Z]{16}",
        "Slack token": r"xox[baprse]-[0-9A-Za-z-]{16,}",
        "NVIDIA key": r"nvapi-[A-Za-z0-9_-]{20,}",
        "Vercel key": r"\bvck_[A-Za-z0-9_-]{20,}",
        "Requesty key": r"\brqsty-sk-[A-Za-z0-9_-]{16,}",
        "Mistral key": r"\bmstrl_[A-Za-z0-9_-]{16,}",
        "Ollama key": r"\b[0-9a-f]{32}\.[A-Za-z0-9_-]{16,}\b",
        "HuggingFace token": r"\bhf_[A-Za-z0-9]{20,}",
        "Cerebras key": r"csk-[A-Za-z0-9]{20,}",
        "JWT": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "OpenCode Go account": r"DSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}",
        "private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
        "Bearer token": r"Bearer\s+[A-Za-z0-9._~+/=-]{24,}",
        "Stripe key": r"\b[sr]k_live_[0-9A-Za-z]{20,}",
        "SendGrid key": r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}",
        "Slack webhook": r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        "Discord webhook": r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
        "Telegram token": r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
        "password in a URL": r"https?://[^/\s:@]+:[^/\s@]+@",
    }.items()
}

# Read in memory only, to recognise this machine's own secrets if one ever reaches the repository.
LIVE_FILES = (
    ".gemini/config/free-router.env",
    ".gemini/config/mcp_config.json",
    ".config/opencode/opencode.json",
    ".config/opencode/service.json",
    ".local/share/opencode/auth.json",
    ".cursor/mcp.json",
    ".dsh/.credentials.yaml",
    ".dsh/profiles/desktop/cordis.patch.yml",
    ".claude/.credentials.json",
    ".claude/settings.json",
    ".claude.json",
    ".codex/auth.json",
    ".codex/config.toml",
    ".t3/userdata/settings.json",
)
NOT_SECRET = {"apikeyenv", "maxtokens", "maxtokensfield"}
_SECRET_NAME = re.compile(
    r"(?:^|[_-])(?:(?:api[_-]?)?keys?|token|secret|password|passwd|pass|auth|authorization|cookie|credentials?)$", re.I
)
_NAMED_VALUE = re.compile(
    r"[\"']?([A-Za-z0-9_.-]{2,64})[\"']?\s*[:=]\s*[\"']?(?:Bearer\s+)?([A-Za-z0-9._~+/=:-]{12,})"
)
_HARMLESS = re.compile(r"/|https?:|__YOUR_|^[A-Z]+(?:_[A-Z0-9]+)+$")
_HOME_PATH = re.compile(r"/home/(?!(?:<[^>]+>|user|example|youruser|alice)\b)[a-z_][a-z0-9_-]*/")


def is_secret_name(name: str) -> bool:
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name.strip())
    return name.lower() not in NOT_SECRET and bool(_SECRET_NAME.search(words))


def live_secrets(home: Path) -> set[str]:
    found = set()
    for name in LIVE_FILES:
        try:
            content = (home / name).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for key, value in _NAMED_VALUE.findall(content):
            if is_secret_name(key) and not _HARMLESS.match(value):
                found.add(value)
    return found


def to_portable(content: str, home: Path) -> str:
    return re.sub(rf"{re.escape(str(home))}(?![\w-])", "$HOME", content)


def scan_text(name: str, content: str, secrets: set[str], home: Path) -> list[str]:
    """Problems found, described without ever quoting the secret."""
    problems = [f"{name}: {label}" for label, pattern in PATTERNS.items() if pattern.search(content)]
    if any(secret in content for secret in secrets):
        problems.append(f"{name}: a secret of this machine")
    if to_portable(content, home) != content or _HOME_PATH.search(content):
        problems.append(f"{name}: a personal path (write $HOME instead)")
    return problems


def scan_repo(repo: Path, home: Path) -> list[str]:
    """Every file git would publish."""
    listing = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    secrets, problems = live_secrets(home), []
    for name in sorted(set(filter(None, listing.split(chr(0))))):
        path = repo / name
        if path.is_symlink():
            problems.append(f"{name}: a link, its content cannot be checked")
        elif path.is_file():
            try:
                problems += scan_text(name, path.read_text(encoding="utf-8"), secrets, home)
            except UnicodeDecodeError:
                problems.append(f"{name}: not a text file, it cannot be checked")
    return problems
