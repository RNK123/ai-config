from __future__ import annotations

import errno, os, re, stat
from pathlib import Path
from typing import Iterable, Pattern


class Refused(RuntimeError):
    """Raised when a protected path or unsafe IO target is requested."""


PROTECTED_SECRET_REL_PATHS: tuple[str, ...] = (
    ".gemini/config/free-router.env", ".gemini/.env", ".config/opencode/service.json", ".dsh/.credentials.yaml",
    ".config/antigravity/byok-secrets.json", ".netrc", ".aws/credentials", ".kube/config",
    ".gnupg/secring.gpg", ".docker/config.json", ".npmrc", ".pypirc",
)
_ENV_ALLOWED_NAMES: frozenset[str] = frozenset({".env.example", ".env.template", ".env.sample"})
_SYSTEM_SECRET_PATHS: frozenset[str] = frozenset({"/etc/shadow", "/etc/gshadow"})


def _resolve(p: Path) -> Path:
    try:
        return p.resolve(strict=False)
    except OSError:
        return p


def is_secret_path(path: Path) -> bool:
    """Return True if the literal or resolved path matches a protected secret."""
    home = Path.home()
    raw = path.expanduser()
    literal = raw if raw.is_absolute() else raw.absolute()
    protected = {home / rel for rel in PROTECTED_SECRET_REL_PATHS} | {_resolve(home / rel) for rel in PROTECTED_SECRET_REL_PATHS}
    ssh_dirs = {home / ".ssh", _resolve(home / ".ssh")}
    gnupg_dirs = {home / ".gnupg" / "private-keys-v1.d", _resolve(home / ".gnupg" / "private-keys-v1.d")}
    for cand in (literal, _resolve(raw)):
        if cand in protected or str(cand) in _SYSTEM_SECRET_PATHS:
            return True
        name = cand.name.lower()
        if name in ("auth.json", "service.json", ".credentials.json"):
            return True
        if name == ".env" or (name.startswith(".env.") and name not in _ENV_ALLOWED_NAMES):
            return True
        if name.startswith("free-router.env") and name != "free-router.env.template":
            return True
        if any(cand.is_relative_to(d) for d in gnupg_dirs):
            return True
        if not name.endswith(".pub") and any(cand.is_relative_to(d) for d in ssh_dirs):
            return True
    return False


def read_files(paths: list[str], max_bytes: int, numbered: bool = False) -> str:
    """Read files safely: refuse secrets/symlinks and cap total bytes read."""
    chunks: list[str] = []
    total = 0
    for p in paths:
        remaining = max_bytes - total
        if remaining <= 0:
            chunks.append(f"=== {p} (SKIPPED: context cap reached) ===\n")
            continue
        path = Path(p).expanduser()
        if is_secret_path(path):
            raise Refused(f"Refused to read a protected secret file: {p}")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise Refused(f"Refused to read a symlink: {p}") from exc
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                chunks.append(f"=== {p} (NOT FOUND) ===\n")
                continue
            raise
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                chunks.append(f"=== {p} (NOT A FILE) ===\n")
                continue
            if is_secret_path(path.resolve(strict=False)):
                raise Refused(f"Refused to read a protected secret file: {p}")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(remaining + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        truncated = len(raw) > remaining
        raw = raw[:remaining]
        total += len(raw)
        text = raw.decode("utf-8", errors="replace")
        if numbered:
            text = "\n".join(f"{i}: {line}" for i, line in enumerate(text.splitlines(), 1))
        chunks.append(f"=== {p} ===\n{text}{'...[TRUNCATED]...' if truncated else ''}\n")
    return "\n".join(chunks)


_EXTERNAL_SECRET_PATTERNS: tuple[Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\boc_sk_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\brl_[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bpplx-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bnvapi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bvck_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\brqsty-sk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bmstrl_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bcsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bDSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}\b"),
)
_LEAKED_XML_START_RE = re.compile(r"^\s*<(?:[a-z]+:)?(?:invoke|function_calls|tool_call)[\s>]", re.I)
_LEAKED_XML_STOP_TAIL_RE = re.compile(r"(?:\s*(?:</?(?:rfl:parameter|rfl:invoke|antml:parameter|antml:invoke|antml:function_calls)(?:\s+[^>]*)?>|</(?:parameter|invoke|tool_call|function_calls)>|<\|(?:im_end|endoftext|eot_id|return|call)\|>|<｜end▁of▁sentence｜>))+\s*$", re.I)
_LEADING_THINK_BLOCK_RE = re.compile(r"^\s*<(?:think|thinking|thought)>[\s\S]*?</(?:think|thinking|thought)>\s*", re.I)
_UNCLOSED_LEADING_THINK_RE = re.compile(r"^\s*<(?:think|thinking|thought)>[\s\S]*$", re.I)
_CRITIC_VERDICT_RE = re.compile(r"\[VERDICT:\s*(PASS|CHANGES_REQUESTED)\s*\]", re.I)
_PROVIDER_BILLING_BANNER_RE = re.compile(r"(subscription has expired|available only with a subscription|api key status (expired|invalid|revoked|disabled)|api key (expired|invalid|revoked|disabled)|access token (expired|invalid|revoked|disabled)|account has expired|account (been suspended|is invalid|is disabled)|insufficient credits|top up your account)", re.I)


def redact(text: str, keys: Iterable[str] = ()) -> str:
    """Redact secret patterns and literal string keys (len>=16), longest first."""
    out = text or ""
    for pat in _EXTERNAL_SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    key_list = [k for k in keys if isinstance(k, str) and len(k) >= 16]
    key_list.sort(key=len, reverse=True)
    for k in key_list:
        out = out.replace(k, "[REDACTED_SECRET]")
    return out


def clean(text: str) -> str:
    """Strip leaked <think> blocks and trailing tool-call tags from model output."""
    out = (text or "").strip()
    if not out:
        return ""
    while True:
        nxt = _LEADING_THINK_BLOCK_RE.sub("", out, count=1).strip()
        if nxt == out:
            break
        out = nxt
    if _UNCLOSED_LEADING_THINK_RE.match(out):
        return ""
    return _LEAKED_XML_STOP_TAIL_RE.sub("", out).strip()


def problem(text: str) -> str | None:
    """Return why an answer is unusable; else None."""
    text = clean(text)
    if not text.strip():
        return "empty"
    if _LEAKED_XML_START_RE.match(text.lstrip()):
        return "tool_call"
    if "```" not in text and len(text) <= 800 and _PROVIDER_BILLING_BANNER_RE.search(text):
        return "provider_error"
    if len(text) >= 1200 and text.endswith(text[-200:] * 6):
        return "repetition"
    nonblank = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(nonblank) >= 40:
        counts: dict[str, int] = {}
        for ln in nonblank:
            counts[ln] = counts.get(ln, 0) + 1
        best_line, best_cnt = max(counts.items(), key=lambda kv: kv[1])
        if len(best_line) >= 12 and (best_cnt / len(nonblank)) > 0.6:
            return "repetition"
    return None


def strip_fence(text: str) -> str:
    """Strip an outer ``` fenced code block if present."""
    t = (text or "").strip()
    m = re.match(r"^```[a-zA-Z0-9_+-]*\n(.*)\n```$", t, re.DOTALL)
    return m.group(1) if m else text


def check_draft_target(path: Path) -> None:
    """Validate a draft output target against secret paths, symlinks, and non-regular files."""
    if is_secret_path(path) or is_secret_path(path.parent.resolve(strict=False) / path.name):
        raise Refused(f"Refused to write on a protected secret file: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise Refused(f"Refused to write to an existing symlink target: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise Refused(f"Refused to write to a non-regular file: {path}")


def verdict(text: str) -> str | None:
    """Extract PASS or CHANGES_REQUESTED from a critic verdict reply."""
    if not isinstance(text, str) or not text:
        return None
    matches = _CRITIC_VERDICT_RE.findall(text)
    return matches[-1].upper() if matches else None
