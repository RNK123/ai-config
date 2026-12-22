#!/usr/bin/env python3
"""Install or update local AI configuration from the ai-config repository.

Secret-preserving: existing local API keys, tokens, and account IDs are NEVER
overwritten. Placeholder values (``__YOUR_...__``) in templates are filled in
only from the local file when a real value is present; otherwise they are
recorded so the user knows what still needs to be populated.

Stdlib only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

HOME = Path.home()
HOME_STR = str(HOME)
REPO_DIR = Path(__file__).resolve().parent.parent

PLACEHOLDER_RE = re.compile(r"^__YOUR_")
DSH_ACCOUNT_RE = re.compile(r"DSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}")
DSH_PLACEHOLDER = "DSH_OPENCODE_GO_ACCOUNT_<YOUR_ACCOUNT_ID>"
YAML_KV_RE = re.compile(r'^(\s*)(?:-\s*)?(["\']?)([A-Za-z0-9_.-]+)\2(\s*:\s*)(.*)$')

ALL_COMPONENTS = (
    "codegraph",
    "devtools",
    "git-hooks",
    "antigravity",
    "free-router",
    "opencode",
    "dsh",
    "bin",
    "systemd",
)
CODEGRAPH_INSTALL_URL = "https://raw.githubusercontent.com/colbymchenry/codegraph/main/install.sh"
DEVTOOL_RELEASES: dict[str, tuple[str, str]] = {
    "rtk": (
        "https://github.com/rtk-ai/rtk/releases/download/v1.4.0/rtk-x86_64-unknown-linux-musl.tar.gz",
        "tar.gz",
    ),
    "ast-grep": (
        "https://github.com/ast-grep/ast-grep/releases/download/0.51.4/app-x86_64-unknown-linux-gnu.zip",
        "zip",
    ),
    "sccache": (
        "https://github.com/mozilla/sccache/releases/download/v0.22.0/sccache-v0.22.0-x86_64-unknown-linux-musl.tar.gz",
        "tar.gz",
    ),
    "mold": (
        "https://github.com/rui314/mold/releases/download/v3.0.0/mold-3.0.0-x86_64-linux.tar.gz",
        "mold",
    ),
}
MANAGED_GIT_HOOKS = ("codegraph-auto-sync.sh", "post-commit", "post-merge", "post-checkout")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def expand_home(text: str) -> str:
    return text.replace("$HOME", HOME_STR)


def is_placeholder(value: str) -> bool:
    s = value.strip().strip('"').strip("'")
    return bool(PLACEHOLDER_RE.match(s)) or s in ("COLLE_TA_CLE_ICI", "YOUR_API_KEY")


def _is_usable_secret(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip().strip('"').strip("'")
    return bool(s) and not is_placeholder(s) and not s.startswith("dsh:")


_PROVIDER_ALIASES: dict[str, tuple[str, ...]] = {
    "opencode-go": ("opencode-go", "opencode_go", "opencode.ai/zen/go", "opencode.ai/inference/go"),
    "openrouter": ("openrouter", "openrouter.ai"),
    "infron": ("infron", "infron.ai"),
    "groq": ("groq", "api.groq.com"),
    "tokenlab": ("tokenlab", "tokenlab.amd.com"),
    "apinex": ("apinex",),
    "routeway": ("routeway",),
    "cheapllm": ("cheapllm",),
    "artificial-analysis": ("artificial-analysis", "artificial_analysis", "artificialanalysis"),
}

_PROVIDER_ENV_VARS: dict[str, tuple[str, ...]] = {
    "opencode-go": ("OPENCODE_GO_API_KEY", "OPENCODE_API_KEY"),
    "openrouter": ("OPENROUTER_API_KEY",),
    "infron": ("INFRON_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "tokenlab": ("TOKENLAB_API_KEY",),
    "apinex": ("APINEX_API_KEY",),
    "routeway": ("ROUTEWAY_API_KEY",),
    "cheapllm": ("CHEAPLLM_API_KEY",),
    "artificial-analysis": ("ARTIFICIAL_ANALYSIS_API_KEY",),
}

_ENV_KEY_TO_PROVIDER: dict[str, str] = {
    "OPENCODE_GO_API_KEY": "opencode-go",
    "DEEPSEEK_API_KEY": "tokenlab",
    "ARTIFICIAL_ANALYSIS_API_KEY": "artificial-analysis",
}

_KEY_FIELD_NAMES = ("apiKey", "api_key", "key", "token", "access", "secret")


def _match_provider_hint(hint: str) -> str | None:
    low = hint.strip().lower()
    if not low:
        return None
    for canonical, aliases in _PROVIDER_ALIASES.items():
        if low == canonical or low in aliases:
            return canonical
    for canonical, aliases in _PROVIDER_ALIASES.items():
        for alias in aliases:
            if alias in low:
                return canonical
    return None


def _extract_byok_keys(obj: Any, found: dict[str, str], hint: str = "") -> None:
    """Recursively scan arbitrary BYOK JSON structures without ever logging secret values."""
    if isinstance(obj, dict):
        # Identify provider from explicit id/name/provider/baseUrl fields on this object
        obj_hint_parts = [
            str(obj.get(k) or "")
            for k in ("provider", "providerId", "provider_id", "id", "name", "baseUrl", "baseURL", "base_url", "url", "endpoint")
            if isinstance(obj.get(k), str)
        ]
        matched = _match_provider_hint(" ".join(obj_hint_parts)) or _match_provider_hint(hint)
        if matched and matched not in found:
            for kf in _KEY_FIELD_NAMES:
                val = obj.get(kf)
                if _is_usable_secret(val):
                    found[matched] = val.strip()
                    break
        for k, v in obj.items():
            if isinstance(v, str):
                prov = _match_provider_hint(str(k))
                if prov and prov not in found and _is_usable_secret(v):
                    # Avoid mistaking URLs or short labels for API keys
                    vs = v.strip()
                    if not vs.startswith(("http://", "https://")) and len(vs) >= 12:
                        found[prov] = vs
            elif isinstance(v, (dict, list)):
                _extract_byok_keys(v, found, hint=f"{hint} {k}".strip())
    elif isinstance(obj, list):
        for item in obj:
            _extract_byok_keys(item, found, hint=hint)


def discover_local_api_keys() -> dict[str, str]:
    """Auto-discover existing user API keys across local tools (never prints or logs values).

    Returns a mapping of canonical provider name -> API key.
    """
    found: dict[str, str] = {}

    def _put(provider: str, value: Any) -> None:
        if provider in found or not _is_usable_secret(value):
            return
        found[provider] = value.strip().strip('"').strip("'")

    # 1) Process environment variables
    for prov, env_names in _PROVIDER_ENV_VARS.items():
        for ename in env_names:
            _put(prov, os.environ.get(ename, ""))
    if "tokenlab.amd.com" in os.environ.get("DEEPSEEK_API_BASE", "").lower():
        _put("tokenlab", os.environ.get("DEEPSEEK_API_KEY", ""))

    # 2) Existing ~/.config/opencode/opencode.json
    oc_path = HOME / ".config/opencode/opencode.json"
    if oc_path.is_file():
        raw = read_text_safe(oc_path)
        if raw:
            try:
                data = json.loads(raw)
                providers = data.get("provider") if isinstance(data, dict) else None
                if isinstance(providers, dict):
                    for pname, pcfg in providers.items():
                        if not isinstance(pcfg, dict):
                            continue
                        opts = pcfg.get("options") if isinstance(pcfg.get("options"), dict) else {}
                        canonical = _match_provider_hint(f"{pname} {opts.get('baseURL', '')}")
                        if canonical:
                            _put(canonical, opts.get("apiKey", ""))
            except json.JSONDecodeError:
                pass

    # 3) OpenCode CLI auth store (~/.local/share/opencode/auth.json)
    auth_path = HOME / ".local/share/opencode/auth.json"
    if auth_path.is_file():
        raw = read_text_safe(auth_path)
        if raw:
            try:
                auth = json.loads(raw)
                if isinstance(auth, dict):
                    def _put_auth_entry(canonical: str, entry: Any) -> None:
                        if isinstance(entry, dict):
                            for kf in _KEY_FIELD_NAMES:
                                _put(canonical, entry.get(kf, ""))
                        elif isinstance(entry, str):
                            _put(canonical, entry)

                    for pname, entry in auth.items():
                        canonical = _match_provider_hint(str(pname))
                        if canonical:
                            _put_auth_entry(canonical, entry)
                    # Fallback: OpenCode CLI stores shared Zen/Go key under exact "opencode"
                    if "opencode-go" not in found and "opencode" in auth:
                        _put_auth_entry("opencode-go", auth["opencode"])
            except json.JSONDecodeError:
                pass

    # 4) Existing ~/.gemini/config/free-router.env
    env_path = HOME / ".gemini/config/free-router.env"
    if env_path.is_file():
        raw = read_text_safe(env_path)
        if raw:
            env_map: dict[str, str] = {}
            for line in raw.splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                k = k.strip()
                env_map[k] = v.strip()
                for prov, env_names in _PROVIDER_ENV_VARS.items():
                    if k in env_names:
                        _put(prov, v)
            if "tokenlab.amd.com" in env_map.get("DEEPSEEK_API_BASE", "").lower():
                _put("tokenlab", env_map.get("DEEPSEEK_API_KEY", ""))

    # 5) ~/.dsh/.credentials.yaml
    cred_path = HOME / ".dsh/.credentials.yaml"
    if cred_path.is_file():
        raw = read_text_safe(cred_path)
        if raw:
            for line in raw.splitlines():
                s = line.strip()
                if not s or s.startswith("#") or ":" not in s:
                    continue
                k, v = s.split(":", 1)
                k = k.strip()
                for prov, env_names in _PROVIDER_ENV_VARS.items():
                    if k in env_names:
                        _put(prov, v)

    # 6) Antigravity BYOK secrets (~/.config/antigravity/byok-secrets.json)
    byok_path = HOME / ".config/antigravity/byok-secrets.json"
    if byok_path.is_file():
        raw = read_text_safe(byok_path)
        if raw:
            try:
                _extract_byok_keys(json.loads(raw), found)
            except json.JSONDecodeError:
                pass

    return found


def read_text_safe(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def write_file(path: Path, content: str, *, executable: bool = False, mode: int | None = None) -> None:
    """Atomically write UTF-8 text via a sibling temp file with exact permissions from creation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    target_mode = mode if mode is not None else (0o755 if executable else 0o644)
    data = content.encode("utf-8")
    tmp_path: Path | None = None
    fd = -1
    try:
        for _ in range(16):
            candidate = path.parent / f".{path.name}.tmp.{os.getpid()}.{os.urandom(6).hex()}"
            try:
                fd = os.open(str(candidate), os.O_CREAT | os.O_WRONLY | os.O_EXCL, target_mode)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_path is None:
            raise RuntimeError(f"failed to create unique temp file for {path}")
        # Ensure exact mode regardless of process umask (no 0644 window for secrets)
        os.fchmod(fd, target_mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def backup_once(path: Path, *, enabled: bool) -> None:
    """Create ``<path>.bak`` once before modifying an existing file."""
    if not enabled or not path.is_file():
        return
    bak = path.with_name(path.name + ".bak")
    if not bak.exists():
        shutil.copy2(path, bak)


def copy_file_preserve(src: Path, dst: Path, *, executable: bool = False) -> None:
    """Copy a file, preserving the executable bit (or forcing it)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if executable:
        dst.chmod(0o755)
    else:
        st = src.stat()
        if st.st_mode & stat.S_IXUSR:
            dst.chmod(dst.stat().st_mode | stat.S_IXUSR)


def files_identical(a: Path, b: Path) -> bool:
    if not a.is_file() or not b.is_file():
        return False
    try:
        return a.read_bytes() == b.read_bytes()
    except OSError:
        return False


def _yaml_value_paths(text: str) -> tuple[dict[str, str], list[str]]:
    """Build lightweight indentation-based YAML key->raw_value map and DSH account list."""
    values: dict[str, str] = {}
    accounts: list[str] = []
    seen_accounts: set[str] = set()
    stack: list[tuple[int, str]] = []

    for raw in text.splitlines():
        for acct in DSH_ACCOUNT_RE.findall(raw):
            if acct not in seen_accounts:
                seen_accounts.add(acct)
                accounts.append(acct)
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(stripped)
        m = YAML_KV_RE.match(raw)
        if not m:
            continue
        key = m.group(3)
        val = m.group(5).strip()
        is_list_item = stripped.startswith("- ")
        effective_indent = indent + (2 if is_list_item else 0)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if key == "id" and is_list_item:
            clean_id = val.strip('"').strip("'").split(" #", 1)[0].strip()
            stack.append((indent, clean_id))
            continue
        path_parts = [seg for _, seg in stack] + [key.lower()]
        values[".".join(path_parts)] = val
        # Also track nested mapping keys for child lines
        if not val or val.startswith("#"):
            stack.append((effective_indent, key.lower()))

    return values, accounts


# ---------------------------------------------------------------------------
# Action tracker
# ---------------------------------------------------------------------------


class Tracker:
    def __init__(self, dry_run: bool, no_backup: bool, *, codegraph_planned: bool = False) -> None:
        self.dry_run = dry_run
        self.no_backup = no_backup
        self.codegraph_planned = codegraph_planned
        self.created = 0
        self.updated = 0
        self.unchanged = 0
        self.missing_placeholders: list[str] = []

    @property
    def prefix(self) -> str:
        return "[DRY-RUN] " if self.dry_run else ""

    def _record(self, action: str, path: Path) -> None:
        label = action.upper()
        print(f"{self.prefix}[{label}] {path}")
        if action == "create":
            self.created += 1
        elif action == "update":
            self.updated += 1
        else:
            self.unchanged += 1

    def write(self, path: Path, content: str, *, executable: bool = False, mode: int | None = None) -> None:
        """Write a text file atomically with backup + dry-run + mode-drift reporting."""
        exists = path.is_file()
        target_mode = mode if mode is not None else (0o755 if executable else None)
        if exists:
            current = read_text_safe(path)
            if current is not None and current == content:
                if target_mode is not None:
                    try:
                        actual_mode = stat.S_IMODE(path.stat().st_mode)
                    except OSError:
                        actual_mode = target_mode
                    if actual_mode != target_mode:
                        print(f"{self.prefix}[CHMOD] {path} ({oct(actual_mode)} -> {oct(target_mode)})")
                        self.updated += 1
                        if not self.dry_run:
                            path.chmod(target_mode)
                        return
                self._record("unchanged", path)
                return
            self._record("update", path)
        else:
            self._record("create", path)

        if self.dry_run:
            return
        backup_once(path, enabled=not self.no_backup)
        write_file(path, content, executable=executable, mode=mode)

    def copy(self, src: Path, dst: Path, *, executable: bool = False) -> None:
        """Copy a binary/text file with backup + dry-run support."""
        if not src.is_file():
            print(f"{self.prefix}[WARN] source not found: {src}", file=sys.stderr)
            return
        if dst.is_file() and files_identical(src, dst):
            self._record("unchanged", dst)
            return
        action = "update" if dst.is_file() else "create"
        self._record(action, dst)
        if self.dry_run:
            return
        backup_once(dst, enabled=not self.no_backup)
        copy_file_preserve(src, dst, executable=executable)

    def note_missing(self, key: str) -> None:
        if key not in self.missing_placeholders:
            self.missing_placeholders.append(key)

    def summary(self) -> None:
        total = self.created + self.updated + self.unchanged
        print()
        print(f"Summary: {self.created} created, {self.updated} updated, {self.unchanged} unchanged ({total} total).")
        if self.missing_placeholders:
            print()
            print("The following placeholders still need your own values:")
            for key in self.missing_placeholders:
                print(f"  - {key}")


# ---------------------------------------------------------------------------
# Component: codegraph
# ---------------------------------------------------------------------------


def find_codegraph_bin() -> str | None:
    local_bin = HOME / ".local/bin/codegraph"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which("codegraph")


def ensure_global_gitignore(tr: Tracker) -> None:
    """Ensure `.codegraph/` is globally ignored by Git so no repo ever shows dirty status."""
    ignore_path = HOME / ".config/git/ignore"
    try:
        out = subprocess.check_output(
            ["git", "config", "--global", "--path", "core.excludesfile"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if out:
            ignore_path = Path(out).expanduser()
    except Exception:
        pass

    current = read_text_safe(ignore_path) or ""
    lines = [l.strip() for l in current.splitlines()]
    if ".codegraph/" in lines or ".codegraph" in lines:
        tr._record("unchanged", ignore_path)
        return

    sep = "\n" if current and not current.endswith("\n") else ""
    spacer = "\n" if current.strip() else ""
    updated = f"{current}{sep}{spacer}# CodeGraph local SQLite index (never commit)\n.codegraph/\n"
    tr.write(ignore_path, updated)


def apply_codegraph(tr: Tracker) -> None:
    """Install local CodeGraph CLI (free, local SQLite), disable telemetry, and set global gitignore."""
    ensure_global_gitignore(tr)

    existing = find_codegraph_bin()
    if existing:
        print(f"{tr.prefix}[UNCHANGED] codegraph CLI ({existing})")
        tr.unchanged += 1
        return

    if tr.dry_run:
        print(f"{tr.prefix}[INSTALL] codegraph CLI -> {HOME / '.local/bin/codegraph'} (+ disable telemetry)")
        tr.created += 1
        return

    print(f"[INSTALL] Installing CodeGraph CLI from {CODEGRAPH_INSTALL_URL} ...")
    try:
        res = subprocess.run(
            ["sh", "-c", f"curl -fsSL {CODEGRAPH_INSTALL_URL} | sh"],
            check=False,
            timeout=120,
        )
    except Exception as exc:
        print(f"[WARN] CodeGraph install failed ({exc}); skipping MCP wiring.", file=sys.stderr)
        return

    cg_bin = find_codegraph_bin()
    if res.returncode != 0 or not cg_bin:
        print(
            "[WARN] CodeGraph install did not complete; skipping MCP wiring. "
            f"Retry manually: curl -fsSL {CODEGRAPH_INSTALL_URL} | sh && codegraph telemetry off",
            file=sys.stderr,
        )
        return

    tr.created += 1
    try:
        subprocess.run([cg_bin, "telemetry", "off"], check=False, timeout=15)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Component: devtools (rtk, ast-grep, sccache, mold + rtk config)
# ---------------------------------------------------------------------------


def _find_tool(name: str) -> str | None:
    local_bin = HOME / ".local/bin" / name
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which(name)


def _install_release_tool(name: str, url: str, kind: str, tr: Tracker) -> None:
    existing = _find_tool(name)
    if existing:
        print(f"{tr.prefix}[UNCHANGED] {name} ({existing})")
        tr.unchanged += 1
        return
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        print(f"{tr.prefix}[SKIP] {name}: auto-install only supports linux/x86_64", file=sys.stderr)
        return
    if tr.dry_run:
        print(f"{tr.prefix}[INSTALL] {name} -> {HOME / '.local/bin' / name}")
        tr.created += 1
        return

    import tarfile
    import tempfile
    import urllib.request
    import zipfile

    bin_dir = HOME / ".local/bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    print(f"[INSTALL] Downloading {name} from {url} ...")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "pkg"
            with urllib.request.urlopen(url, timeout=90) as resp, archive.open("wb") as out:
                shutil.copyfileobj(resp, out)
            extract_dir = tmp_path / "ext"
            extract_dir.mkdir()
            if kind == "zip":
                with zipfile.ZipFile(archive) as zf:
                    zf.extractall(extract_dir)
            else:
                with tarfile.open(archive, "r:gz") as tf:
                    if sys.version_info >= (3, 12):
                        tf.extractall(extract_dir, filter="tar")
                    else:
                        tf.extractall(extract_dir)

            if kind == "mold":
                roots = [p for p in extract_dir.iterdir() if p.is_dir()]
                if not roots:
                    raise RuntimeError("unexpected mold archive layout")
                opt_mold = HOME / ".local/opt/mold"
                opt_mold.parent.mkdir(parents=True, exist_ok=True)
                if opt_mold.exists():
                    shutil.rmtree(opt_mold)
                shutil.move(str(roots[0]), str(opt_mold))
                for link_name in ("mold", "ld.mold"):
                    link = bin_dir / link_name
                    if link.is_symlink() or link.exists():
                        link.unlink()
                    link.symlink_to(opt_mold / "bin" / link_name)
            else:
                matches = [p for p in extract_dir.rglob(name) if p.is_file()]
                if not matches:
                    raise RuntimeError(f"binary '{name}' not found in archive")
                copy_file_preserve(matches[0], bin_dir / name, executable=True)
        tr.created += 1
    except Exception as exc:
        print(f"[WARN] {name} install failed ({exc}); skipping.", file=sys.stderr)


def apply_devtools(tr: Tracker) -> None:
    """Install lean RTK config and user-space CLI optimizers (rtk, ast-grep, sccache, mold)."""
    rtk_cfg_src = REPO_DIR / "rtk" / "config.toml"
    if rtk_cfg_src.is_file():
        content = expand_home(read_text_safe(rtk_cfg_src) or "")
        tr.write(HOME / ".config/rtk/config.toml", content)

    for name, (url, kind) in DEVTOOL_RELEASES.items():
        _install_release_tool(name, url, kind, tr)


# ---------------------------------------------------------------------------
# Component: git-hooks (non-blocking CodeGraph auto-sync)
# ---------------------------------------------------------------------------


def apply_git_hooks(tr: Tracker) -> None:
    """Install global CodeGraph auto-sync Git hooks without overwriting unrelated hooks."""
    src_dir = REPO_DIR / "git-hooks"
    dst_dir = HOME / ".local/share/git-hooks"
    if not src_dir.is_dir():
        return

    for name in MANAGED_GIT_HOOKS:
        src = src_dir / name
        if src.is_file():
            content = expand_home(read_text_safe(src) or "")
            tr.write(dst_dir / name, content, executable=True)

    # Set core.hooksPath only if currently unset (never clobber a custom path).
    try:
        current = subprocess.check_output(
            ["git", "config", "--global", "core.hooksPath"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        current = ""
    if not current:
        if tr.dry_run:
            print(f"{tr.prefix}[GIT] would set global core.hooksPath = {dst_dir}")
        else:
            subprocess.run(["git", "config", "--global", "core.hooksPath", str(dst_dir)], check=False)


# ---------------------------------------------------------------------------
# Component: antigravity
# ---------------------------------------------------------------------------


def apply_antigravity(tr: Tracker) -> None:
    src_dir = REPO_DIR / "antigravity"
    dst_dir = HOME / ".gemini/config"

    # GEMINI.md
    src = src_dir / "GEMINI.md"
    if src.is_file():
        content = expand_home(read_text_safe(src) or "")
        tr.write(dst_dir / "GEMINI.md", content)

    # agy-guard.json
    src = src_dir / "agy-guard.json"
    if src.is_file():
        content = expand_home(read_text_safe(src) or "")
        tr.write(dst_dir / "agy-guard.json", content)

    # Global lifecycle hooks (RTK PreToolUse + fast PostToolUse syntax check)
    hooks_json_src = src_dir / "hooks.json"
    if hooks_json_src.is_file():
        content = expand_home(read_text_safe(hooks_json_src) or "")
        tr.write(dst_dir / "hooks.json", content)

    hooks_dir_src = src_dir / "hooks"
    if hooks_dir_src.is_dir():
        for hook_file in sorted(hooks_dir_src.iterdir()):
            if hook_file.is_symlink() or not hook_file.is_file():
                continue
            content = expand_home(read_text_safe(hook_file) or "")
            tr.write(dst_dir / "hooks" / hook_file.name, content, executable=True)

    # Global on-demand skills (progressive disclosure -> saves cold-start tokens)
    skills_src = src_dir / "skills"
    skills_dst = dst_dir / "skills"
    if skills_src.is_dir():
        for skill_file in sorted(skills_src.rglob("*")):
            if skill_file.is_symlink() or not skill_file.is_file():
                continue
            if any(part in ("__pycache__", "node_modules", ".git") for part in skill_file.parts):
                continue
            rel = skill_file.relative_to(skills_src)
            content = expand_home(read_text_safe(skill_file) or "")
            tr.write(skills_dst / rel, content, executable=os.access(skill_file, os.X_OK))

    # mcp_config.free-router.json -> merge into mcp_config.json
    src = src_dir / "mcp_config.free-router.json"
    dst = dst_dir / "mcp_config.json"
    if src.is_file():
        try:
            template = json.loads(read_text_safe(src) or "{}")
        except json.JSONDecodeError:
            print(f"{tr.prefix}[WARN] failed to parse {src}", file=sys.stderr)
            return

        template = _expand_json(template)
        template_servers = template.get("mcpServers", {})
        if not isinstance(template_servers, dict):
            template_servers = {}

        # Load existing local mcp_config.json — NEVER wipe secrets on malformed JSON
        existing: dict[str, Any] = {}
        if dst.is_file():
            raw_existing = read_text_safe(dst)
            if raw_existing is None:
                print(f"{tr.prefix}[ERROR] failed to read {dst}; refusing to overwrite.", file=sys.stderr)
                return
            try:
                parsed = json.loads(raw_existing)
            except json.JSONDecodeError as exc:
                print(
                    f"{tr.prefix}[ERROR] malformed JSON in {dst} ({exc}); refusing to overwrite.",
                    file=sys.stderr,
                )
                return
            if not isinstance(parsed, dict):
                print(
                    f"{tr.prefix}[ERROR] expected JSON object in {dst}; refusing to overwrite.",
                    file=sys.stderr,
                )
                return
            existing = parsed

        raw_servers = existing.get("mcpServers")
        if raw_servers is None:
            existing_servers: dict[str, Any] = {}
        elif isinstance(raw_servers, dict):
            existing_servers = raw_servers
        else:
            print(
                f"{tr.prefix}[ERROR] expected 'mcpServers' object in {dst}; refusing to overwrite.",
                file=sys.stderr,
            )
            return

        cg_bin = find_codegraph_bin()
        # Preserve all other entries, only set/update managed servers
        for key, val in template_servers.items():
            if key == "codegraph":
                if cg_bin:
                    val = dict(val)
                    val["command"] = cg_bin
                elif tr.dry_run and tr.codegraph_planned:
                    pass
                else:
                    print(
                        f"{tr.prefix}[WARN] codegraph binary not found; skipping Antigravity MCP entry.",
                        file=sys.stderr,
                    )
                    continue
            if isinstance(val, dict) and isinstance(existing_servers.get(key), dict):
                val = _merge_dict(
                    val,
                    existing_servers[key],
                    tr,
                    prefix=f"mcp_config.json:{key}",
                    preserve_extra_local=True,
                    preserve_all_extra=True,
                )
            existing_servers[key] = val
        existing["mcpServers"] = existing_servers

        content = json.dumps(existing, indent=2, ensure_ascii=False) + "\n"
        tr.write(dst, content)


# ---------------------------------------------------------------------------
# Component: free-router
# ---------------------------------------------------------------------------


def apply_free_router(tr: Tracker) -> None:
    src_dir = REPO_DIR / "free-router"
    dst_dir = HOME / ".gemini/config/free-router"

    # Copy src/**/*.py (preserving nested layout)
    src_py = src_dir / "src"
    if src_py.is_dir():
        for py_file in sorted(src_py.rglob("*.py")):
            if py_file.is_symlink() or not py_file.is_file():
                continue
            if any(part in ("__pycache__", "node_modules", ".git") for part in py_file.parts):
                continue
            tr.copy(py_file, dst_dir / py_file.relative_to(src_py))

    # Copy bin/free-router
    fr_bin = src_dir / "bin" / "free-router"
    if fr_bin.is_file():
        tr.copy(fr_bin, HOME / ".local/bin/free-router", executable=True)

    # Merge env template (with automatic local key discovery across OpenCode / dsh / BYOK / env)
    discovered_keys = discover_local_api_keys()
    template_path = src_dir / "free-router.env.template"
    env_dst = HOME / ".gemini/config/free-router.env"
    if template_path.is_file():
        template_text = read_text_safe(template_path) or ""
        local_text = read_text_safe(env_dst) if env_dst.is_file() else None

        # Parse local KEY=VALUE
        local_values: dict[str, str] = {}
        if local_text:
            for raw in local_text.splitlines():
                stripped = raw.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                local_values[k.strip()] = v.strip()

        # Strip auto-generated template header comment block cleanly (no hardcoded line count)
        raw_lines = template_text.splitlines()
        if raw_lines and raw_lines[0].startswith("# Template generated automatically from"):
            idx = 0
            while idx < len(raw_lines) and raw_lines[idx].startswith("#"):
                idx += 1
            while idx < len(raw_lines) and not raw_lines[idx].strip():
                idx += 1
            raw_lines = raw_lines[idx:]

        out_lines: list[str] = []
        template_keys: set[str] = set()
        for raw in raw_lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or "=" not in raw:
                out_lines.append(expand_home(raw))
                continue
            k, v = raw.split("=", 1)
            key = k.strip()
            val = v.strip()
            template_keys.add(key)

            if is_placeholder(val):
                local_val = local_values.get(key, "")
                prov = _ENV_KEY_TO_PROVIDER.get(key)
                auto_val = discovered_keys.get(prov, "") if prov else ""
                if local_val and not is_placeholder(local_val):
                    out_lines.append(f"{key}={local_val}")
                elif auto_val and not is_placeholder(auto_val):
                    out_lines.append(f"{key}={auto_val}")
                else:
                    out_lines.append(f"{key}={val}")
                    tr.note_missing(f"free-router.env:{key}")
            else:
                out_lines.append(f"{key}={expand_home(val)}")

        # Append local-only keys
        local_only = {k: v for k, v in local_values.items() if k not in template_keys}
        if local_only:
            out_lines.append("")
            out_lines.append("# Local keys preserved")
            for k, v in local_only.items():
                out_lines.append(f"{k}={v}")

        content = "\n".join(out_lines) + "\n"
        tr.write(env_dst, content, mode=0o600)


# ---------------------------------------------------------------------------
# Component: opencode
# ---------------------------------------------------------------------------


def _expand_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _expand_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand_json(v) for v in obj]
    if isinstance(obj, str):
        return expand_home(obj)
    return obj


def _merge_dict(
    template: dict[str, Any],
    local: dict[str, Any],
    tr: Tracker,
    *,
    prefix: str = "opencode.json",
    preserve_extra_local: bool = False,
    preserve_all_extra: bool = False,
    discovered_keys: dict[str, str] | None = None,
    _parts: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Recursively merge template dict into local, preserving secrets and tracking placeholders."""
    result: dict[str, Any] = {}
    for key, tval in template.items():
        path = f"{prefix}:{key}" if not _parts else f"{prefix}.{key}"
        lval = local.get(key)
        child_parts = _parts + (key,)
        if isinstance(tval, dict):
            child_preserve = (
                preserve_all_extra
                or (len(_parts) == 0 and key in ("provider", "mcp"))
                or (len(_parts) == 2 and _parts[0] == "provider" and key in ("options", "models"))
                or (len(_parts) == 3 and _parts[0] == "provider" and _parts[2] == "options" and key == "headers")
            )
            result[key] = _merge_dict(
                tval,
                lval if isinstance(lval, dict) else {},
                tr,
                prefix=path,
                preserve_extra_local=child_preserve,
                preserve_all_extra=preserve_all_extra,
                discovered_keys=discovered_keys,
                _parts=child_parts,
            )
        elif isinstance(tval, list):
            result[key] = tval
        elif isinstance(tval, str) and is_placeholder(tval):
            auto_val = ""
            if discovered_keys and len(_parts) >= 2 and _parts[0] == "provider" and key == "apiKey":
                canonical = _match_provider_hint(_parts[1])
                if canonical:
                    auto_val = discovered_keys.get(canonical, "")
            if isinstance(lval, str) and lval and not is_placeholder(lval):
                result[key] = lval
            elif auto_val and not is_placeholder(auto_val):
                result[key] = auto_val
            else:
                result[key] = tval
                tr.note_missing(path)
        else:
            result[key] = tval
    if preserve_extra_local:
        for key, lval in local.items():
            if key not in result:
                result[key] = lval
    return result


def apply_opencode(tr: Tracker) -> None:
    src_dir = REPO_DIR / "opencode"
    dst_dir = HOME / ".config/opencode"

    # Merge opencode.json.template
    template_path = src_dir / "opencode.json.template"
    dst_json = dst_dir / "opencode.json"
    if template_path.is_file():
        template: dict[str, Any] | None = None
        try:
            parsed_t = json.loads(read_text_safe(template_path) or "{}")
            if isinstance(parsed_t, dict):
                template = _expand_json(parsed_t)
            else:
                print(f"{tr.prefix}[WARN] expected JSON object in {template_path}", file=sys.stderr)
        except json.JSONDecodeError:
            print(f"{tr.prefix}[WARN] failed to parse {template_path}", file=sys.stderr)

        if template is not None:
            # Resolve or skip codegraph MCP entry depending on binary availability
            mcp_block = template.get("mcp")
            if isinstance(mcp_block, dict) and isinstance(mcp_block.get("codegraph"), dict):
                cg_bin = find_codegraph_bin()
                if cg_bin:
                    cmd = mcp_block["codegraph"].get("command")
                    if isinstance(cmd, list) and cmd:
                        cmd[0] = cg_bin
                elif not (tr.dry_run and tr.codegraph_planned):
                    print(
                        f"{tr.prefix}[WARN] codegraph binary not found; skipping OpenCode MCP entry.",
                        file=sys.stderr,
                    )
                    mcp_block.pop("codegraph", None)
                    if not mcp_block:
                        template.pop("mcp", None)

            local: dict[str, Any] | None = {}
            if dst_json.is_file():
                raw_local = read_text_safe(dst_json)
                if raw_local is None:
                    print(f"{tr.prefix}[ERROR] failed to read {dst_json}; refusing to overwrite.", file=sys.stderr)
                    local = None
                else:
                    try:
                        parsed = json.loads(raw_local)
                    except json.JSONDecodeError as exc:
                        print(
                            f"{tr.prefix}[ERROR] malformed JSON in {dst_json} ({exc}); refusing to overwrite.",
                            file=sys.stderr,
                        )
                        local = None
                    else:
                        if isinstance(parsed, dict):
                            local = parsed
                        else:
                            print(
                                f"{tr.prefix}[ERROR] expected JSON object in {dst_json}; refusing to overwrite.",
                                file=sys.stderr,
                            )
                            local = None

            if local is not None:
                merged = _merge_dict(template, local, tr, discovered_keys=discover_local_api_keys())
                content = json.dumps(merged, indent=2, ensure_ascii=False) + "\n"
                tr.write(dst_json, content, mode=0o600)

    # Copy AGENTS.md
    agents_src = src_dir / "AGENTS.md"
    if agents_src.is_file():
        content = expand_home(read_text_safe(agents_src) or "")
        tr.write(dst_dir / "AGENTS.md", content)

    # Copy plugins (preserve subdirs, skip symlinks, do not delete unrelated local plugins)
    plugins_src = src_dir / "plugins"
    plugins_dst = dst_dir / "plugins"
    if plugins_src.is_dir():
        for src_file in sorted(plugins_src.rglob("*")):
            if src_file.is_symlink() or not src_file.is_file():
                continue
            if any(part in ("__pycache__", "node_modules", ".git") for part in src_file.parts):
                continue
            rel = src_file.relative_to(plugins_src)
            tr.copy(src_file, plugins_dst / rel)


# ---------------------------------------------------------------------------
# Component: dsh
# ---------------------------------------------------------------------------


def apply_dsh(tr: Tracker) -> None:
    src = REPO_DIR / "dsh" / "cordis.patch.yml.template"
    dst = HOME / ".dsh/profiles/desktop/cordis.patch.yml"
    if not src.is_file():
        return

    template_text = read_text_safe(src) or ""
    local_text = read_text_safe(dst) if dst.is_file() else None

    local_values, local_accounts = _yaml_value_paths(local_text) if local_text else ({}, [])
    account_idx = 0
    stack: list[tuple[int, str]] = []

    out_lines: list[str] = []
    for raw in template_text.splitlines():
        line = expand_home(raw)
        stripped = line.lstrip()
        path_key: str | None = None
        m = YAML_KV_RE.match(line) if stripped and not stripped.startswith("#") else None
        if m:
            indent = len(line) - len(stripped)
            key = m.group(3)
            val = m.group(5).strip()
            is_list_item = stripped.startswith("- ")
            effective_indent = indent + (2 if is_list_item else 0)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            if key == "id" and is_list_item:
                clean_id = val.strip('"').strip("'").split(" #", 1)[0].strip()
                stack.append((indent, clean_id))
            else:
                path_key = ".".join([seg for _, seg in stack] + [key.lower()])
                if not val or val.startswith("#"):
                    stack.append((effective_indent, key.lower()))

        # Restore all DSH_OPENCODE_GO_ACCOUNT_* IDs (per-path first, then sequential fallback)
        if DSH_PLACEHOLDER in line:
            local_val = local_values.get(path_key, "") if path_key else ""
            acct_match = DSH_ACCOUNT_RE.search(local_val) if local_val else None
            while DSH_PLACEHOLDER in line:
                replacement: str | None = None
                if acct_match:
                    replacement = acct_match.group(0)
                    acct_match = None
                elif account_idx < len(local_accounts):
                    replacement = local_accounts[account_idx]
                    account_idx += 1
                elif len(local_accounts) == 1:
                    replacement = local_accounts[0]
                if replacement:
                    line = line.replace(DSH_PLACEHOLDER, replacement, 1)
                else:
                    tr.note_missing("dsh/cordis.patch.yml:DSH_OPENCODE_GO_ACCOUNT")
                    break

        # Restore any redacted __YOUR_*__ YAML secret value at the matching path
        if m and is_placeholder(m.group(5)):
            local_val = local_values.get(path_key, "") if path_key else ""
            if local_val and not is_placeholder(local_val):
                prefix_end = m.start(5)
                line = f"{line[:prefix_end]}{local_val}"
            else:
                tr.note_missing(f"dsh/cordis.patch.yml:{m.group(3)}")

        out_lines.append(line)

    content = "\n".join(out_lines) + "\n"
    tr.write(dst, content, mode=0o600)


# ---------------------------------------------------------------------------
# Component: bin
# ---------------------------------------------------------------------------


def apply_bin(tr: Tracker) -> None:
    src_dir = REPO_DIR / "bin"
    dst_dir = HOME / ".local/bin"
    for name in ("bg-build", "bench-run", "ai-config-sync"):
        src = src_dir / name
        if src.is_file():
            tr.copy(src, dst_dir / name, executable=True)


# ---------------------------------------------------------------------------
# Component: systemd
# ---------------------------------------------------------------------------


def apply_systemd(tr: Tracker, *, enable: bool = False) -> None:
    dst_dir = HOME / ".config/systemd/user"
    installed_timers: list[str] = []
    sources = (
        (REPO_DIR / "free-router" / "systemd", "free-router-*"),
        (REPO_DIR / "systemd", "ai-config-sync.*"),
    )
    for src_dir, pattern in sources:
        if not src_dir.is_dir():
            continue
        for unit in sorted(src_dir.glob(pattern)):
            if unit.suffix in (".service", ".timer") and unit.is_file():
                # Preserve %h systemd specifier; expand $HOME if present
                content = expand_home(read_text_safe(unit) or "")
                tr.write(dst_dir / unit.name, content)
                if unit.suffix == ".timer":
                    installed_timers.append(unit.name)

    if enable and installed_timers:
        if tr.dry_run:
            print(f"{tr.prefix}[SYSTEMD] would run daemon-reload and enable --now: {', '.join(installed_timers)}")
            return
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
        for timer in installed_timers:
            subprocess.run(["systemctl", "--user", "enable", "--now", timer], check=True)
            print(f"[SYSTEMD] enabled & started {timer}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_components(raw: str | None) -> list[str]:
    if not raw:
        return list(ALL_COMPONENTS)
    requested = [part.strip() for part in raw.split(",") if part.strip()]
    invalid = [c for c in requested if c not in ALL_COMPONENTS]
    if invalid:
        raise SystemExit(
            f"Unknown component(s): {', '.join(invalid)}. Valid: {', '.join(ALL_COMPONENTS)}"
        )
    return requested


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Install or update local AI config from ai-config without overwriting local secrets."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show planned actions without modifying any files or running systemctl.",
    )
    parser.add_argument(
        "--only",
        help=f"Comma-separated subset of components ({','.join(ALL_COMPONENTS)}).",
    )
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="Do not create .bak backups before modifying existing files.",
    )
    parser.add_argument(
        "--enable-systemd",
        action="store_true",
        help="Reload systemd --user and enable/start free-router and ai-config-sync timers after installing units.",
    )
    args = parser.parse_args()

    components = parse_components(args.only)
    tr = Tracker(
        dry_run=args.dry_run,
        no_backup=args.no_backup,
        codegraph_planned=("codegraph" in components),
    )

    for comp in components:
        if comp == "codegraph":
            apply_codegraph(tr)
        elif comp == "devtools":
            apply_devtools(tr)
        elif comp == "git-hooks":
            apply_git_hooks(tr)
        elif comp == "antigravity":
            apply_antigravity(tr)
        elif comp == "free-router":
            apply_free_router(tr)
        elif comp == "opencode":
            apply_opencode(tr)
        elif comp == "dsh":
            apply_dsh(tr)
        elif comp == "bin":
            apply_bin(tr)
        elif comp == "systemd":
            apply_systemd(tr, enable=args.enable_systemd)

    tr.summary()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
