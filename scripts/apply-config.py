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
import copy
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tomllib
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
    "rtk",
    "devtools",
    "git-hooks",
    "antigravity",
    "claude-code",
    "codex",
    "t3-code",
    "grok-build",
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
        "https://github.com/mozilla/sccache/releases/download/v0.23.0/sccache-v0.23.0-x86_64-unknown-linux-musl.tar.gz",
        "tar.gz",
    ),
    "mold": (
        "https://github.com/rui314/mold/releases/download/v3.1.0/mold-3.1.0-x86_64-linux.tar.gz",
        "mold",
    ),
    "blood-browser": (
        "https://github.com/context-dot-dev/blood-browser/releases/download/v0.1.14/blood-browser-linux-x64.gz",
        "gzip-libexec",
    ),
    "uq": (
        "https://github.com/kaumnen/uq/releases/download/v0.5.0/uq_linux_amd64.tar.gz",
        "tar.gz",
    ),
    "bgrep": (
        "https://anoma.ly/release/bgrep/files/329abdc0d96467cb97d56cbfdc4f8c64dff051c97ae284deccbf1e81ac6d37fb/bgrep-0.1.9-linux-x64.tar.gz",
        "tar.gz",
    ),
    "bfd": (
        "https://anoma.ly/release/bfd/files/24678737810d733349fb859d10bc9365d0c903a0b89f4a674df3fc1b7a86306d/bfd-0.1.5-linux-x64.tar.gz",
        "tar.gz",
    ),
    "bjq": (
        "https://anoma.ly/release/bjq/files/8757312032b4f1be78102a0773683cab7369937d70bacd451622c1c1d7fa939e/bjq-0.1.2-linux-x64.tar.gz",
        "tar.gz",
    ),
    "bdu": (
        "https://anoma.ly/release/bdu/files/f71f66a55a413dc58d6f110ac93d5b9003d0582fa21769a921f28d7a392589b9/bdu-0.1.3-linux-x64.tar.gz",
        "tar.gz",
    ),
}
MANAGED_GIT_HOOKS = ("codegraph-auto-sync.sh", "post-commit", "post-merge", "post-checkout", "pre-push")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def expand_home(text: str) -> str:
    return text.replace("$HOME", str(HOME))


def is_placeholder(value: str) -> bool:
    s = value.strip().strip('"').strip("'")
    return bool(PLACEHOLDER_RE.match(s)) or s in ("COLLE_TA_CLE_ICI", "YOUR_API_KEY")


def _is_usable_secret(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip().strip('"').strip("'")
    return bool(s) and not is_placeholder(s) and not s.startswith("dsh:")


_ENV_KEY_TO_PROVIDER: dict[str, str] = {
    "OPENCODE_GO_API_KEY": "opencode-go",
    "DEEPSEEK_API_KEY": "tokenlab",
    "ARTIFICIAL_ANALYSIS_API_KEY": "artificial-analysis",
}


def _load_autoconfig() -> Any:
    """Lazy-import free-router/src/autoconfig.py so --help and --only bin work without it."""
    fr_src = str(REPO_DIR / "free-router" / "src")
    if fr_src not in sys.path:
        sys.path.insert(0, fr_src)
    import autoconfig as ds_autoconfig  # noqa: E402

    return ds_autoconfig


def _load_client_model_sync() -> Any:
    """Lazy-import free-router/src/client_model_sync.py; returns None if absent."""
    fr_src = str(REPO_DIR / "free-router" / "src")
    if not (REPO_DIR / "free-router" / "src" / "client_model_sync.py").is_file():
        return None
    if fr_src not in sys.path:
        sys.path.insert(0, fr_src)
    try:
        import client_model_sync as cms  # noqa: E402

        return cms
    except Exception:
        return None


def _match_provider_hint(hint: str) -> str | None:
    return _load_autoconfig().match_provider_alias(hint)


def discover_local_api_keys() -> dict[str, str]:
    """Auto-discover existing user API keys across local tools (never prints or logs values).

    Delegates to free-router/src/autoconfig.py so provider aliases and DEEPSEEK_API_KEY
    vs tokenlab disambiguation share one source of truth.
    """
    return _load_autoconfig().discover_local_api_keys(home=HOME, include_meta=True, probe_local=False)


def read_text_safe(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _fsync_dir(directory: Path) -> None:
    """Best-effort fsync of a parent directory after os.replace for rename durability."""
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def write_file(path: Path, content: str, *, executable: bool = False, mode: int | None = None) -> None:
    """Atomically write UTF-8 text via a sibling temp file with exact permissions from creation."""
    # Collect missing ancestor directories walking up from path.parent until cur.exists() or cur == cur.parent.
    missing_dirs: list[Path] = []
    existing_parent = path.parent
    if not path.parent.exists():
        cur = path.parent
        while not cur.exists() and cur != cur.parent:
            missing_dirs.append(cur)
            cur = cur.parent
        existing_parent = cur
        missing_dirs.reverse()
    path.parent.mkdir(parents=True, exist_ok=True)
    # After mkdir, fsync each newly created directory and the pre-existing parent.
    if missing_dirs:
        for d in missing_dirs:
            _fsync_dir(d)
        _fsync_dir(existing_parent)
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
        _fsync_dir(path.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def backup_once(path: Path, *, enabled: bool) -> None:
    """Create ``<path>.bak`` once before modifying an existing regular non-symlink file."""
    if not enabled:
        return
    try:
        st = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode):
        return
    bak = path.with_name(path.name + ".bak")
    src_fd = -1
    dst_fd = -1
    try:
        src_fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        dst_fd = os.open(
            str(bak),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
            stat.S_IMODE(st.st_mode),
        )
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(dst_fd, view)
                view = view[written:]
        os.fsync(dst_fd)
    except FileExistsError:
        return
    except OSError:
        return
    finally:
        if src_fd >= 0:
            os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
    _fsync_dir(bak.parent)


def copy_file_preserve(src: Path, dst: Path, *, executable: bool = False) -> None:
    """Atomically copy a regular file via sibling temp file, preserving/forcing exec bit."""
    st = os.lstat(src)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"refusing to copy non-regular file or symlink: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    target_mode = 0o755 if executable else stat.S_IMODE(st.st_mode)
    if not executable and (st.st_mode & stat.S_IXUSR):
        target_mode |= stat.S_IXUSR
    src_fd = -1
    tmp_fd = -1
    tmp_path: Path | None = None
    try:
        src_fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        for _ in range(16):
            candidate = dst.parent / f".{dst.name}.tmp.{os.getpid()}.{os.urandom(6).hex()}"
            try:
                tmp_fd = os.open(
                    str(candidate),
                    os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    target_mode,
                )
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd < 0 or tmp_path is None:
            raise RuntimeError(f"failed to create unique temp file for {dst}")
        os.fchmod(tmp_fd, target_mode)
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(tmp_fd, view)
                view = view[written:]
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_path, dst)
        tmp_path = None
        _fsync_dir(dst.parent)
    finally:
        if src_fd >= 0:
            os.close(src_fd)
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _is_regular_non_symlink(path: Path) -> bool:
    """Return True only for an existing regular file that is not a symlink."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _chmod_nofollow(path: Path, mode: int) -> None:
    """Change file mode without following symlinks."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def files_identical(a: Path, b: Path) -> bool:
    try:
        st_a = os.lstat(a)
        st_b = os.lstat(b)
    except OSError:
        return False
    if not (stat.S_ISREG(st_a.st_mode) and stat.S_ISREG(st_b.st_mode)):
        return False
    if st_a.st_size != st_b.st_size:
        return False
    try:
        with open(a, "rb") as fa, open(b, "rb") as fb:
            while True:
                ca = fa.read(65536)
                cb = fb.read(65536)
                if ca != cb:
                    return False
                if not ca:
                    return True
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
    def __init__(
        self,
        dry_run: bool,
        no_backup: bool,
        *,
        codegraph_planned: bool = False,
        allow_unverified: bool = False,
    ) -> None:
        self.dry_run = dry_run
        self.no_backup = no_backup
        self.codegraph_planned = codegraph_planned
        self.allow_unverified = allow_unverified
        self.created = 0
        self.updated = 0
        self.unchanged = 0
        self.missing_placeholders: list[str] = []
        self.errors: list[str] = []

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

    def record_error(self, msg: str) -> None:
        print(f"{self.prefix}[ERROR] {msg}", file=sys.stderr)
        self.errors.append(msg)

    def write(self, path: Path, content: str, *, executable: bool = False, mode: int | None = None) -> None:
        """Write a text file atomically with backup + dry-run + mode-drift reporting."""
        if path.is_symlink():
            self.record_error(f"refusing to write through symlink: {path}")
            return
        exists = _is_regular_non_symlink(path)
        target_mode = mode if mode is not None else (0o755 if executable else 0o644)
        if exists:
            current = read_text_safe(path)
            if current is None:
                self.record_error(f"failed to read {path}; refusing to overwrite.")
                return
            if current == content:
                try:
                    actual_mode = stat.S_IMODE(path.stat().st_mode)
                except OSError:
                    actual_mode = target_mode
                if actual_mode != target_mode:
                    print(f"{self.prefix}[CHMOD] {path} ({oct(actual_mode)} -> {oct(target_mode)})")
                    self.updated += 1
                    if not self.dry_run:
                        _chmod_nofollow(path, target_mode)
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
        """Copy a binary/text file with backup + dry-run + mode-drift support."""
        if not src.is_file():
            print(f"{self.prefix}[WARN] source not found: {src}", file=sys.stderr)
            return
        if _is_regular_non_symlink(dst) and files_identical(src, dst):
            try:
                expected_mode = 0o755 if executable else stat.S_IMODE(src.stat().st_mode)
                actual_mode = stat.S_IMODE(dst.stat().st_mode)
            except OSError:
                expected_mode = actual_mode = 0
            if actual_mode != expected_mode:
                print(f"{self.prefix}[CHMOD] {dst} ({oct(actual_mode)} -> {oct(expected_mode)})")
                self.updated += 1
                if not self.dry_run:
                    _chmod_nofollow(dst, expected_mode)
                return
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
        if self.errors:
            print()
            print(f"Errors ({len(self.errors)}):", file=sys.stderr)
            for err in self.errors:
                print(f"  - {err}", file=sys.stderr)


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

    if not tr.allow_unverified:
        tr.record_error(
            "Refusing unverified remote CodeGraph installer script (no pinned SHA-256). "
            "Re-run with --allow-unverified to download and run it, or install manually from "
            f"{CODEGRAPH_INSTALL_URL} and run `codegraph telemetry off`."
        )
        return

    import tempfile
    import urllib.request

    print(f"[INSTALL] Installing CodeGraph CLI from {CODEGRAPH_INSTALL_URL} (--allow-unverified) ...")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            installer = Path(tmp) / "install.sh"
            with urllib.request.urlopen(CODEGRAPH_INSTALL_URL, timeout=60) as resp, installer.open("wb") as out:
                shutil.copyfileobj(resp, out)
            res = subprocess.run(
                ["sh", str(installer)],
                check=False,
                timeout=120,
            )
    except Exception as exc:
        tr.record_error(f"CodeGraph install failed ({exc}); skipping MCP wiring.")
        return

    cg_bin = find_codegraph_bin()
    if res.returncode != 0 or not cg_bin:
        tr.record_error(
            "CodeGraph install did not complete; skipping MCP wiring. "
            f"Retry manually by downloading {CODEGRAPH_INSTALL_URL} and running `sh install.sh && codegraph telemetry off`."
        )
        return

    tr.created += 1
    try:
        tel_res = subprocess.run([cg_bin, "telemetry", "off"], check=False, timeout=15)
        if tel_res.returncode != 0:
            print(
                f"[WARN] 'codegraph telemetry off' exited with code {tel_res.returncode}; "
                "run it manually to disable telemetry.",
                file=sys.stderr,
            )
    except Exception as exc:
        print(f"[WARN] 'codegraph telemetry off' failed ({exc}); run it manually.", file=sys.stderr)


# ---------------------------------------------------------------------------
# Component: devtools (rtk, ast-grep, sccache, mold + rtk config)
# ---------------------------------------------------------------------------


def _find_tool(name: str) -> str | None:
    local_bin = HOME / ".local/bin" / name
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which(name)


DEVTOOL_SHA256: dict[str, str] = {
    "blood-browser": "415e7da0b603b87ada0b6d73ee000b3125f3924b2be27360ba12cc6a5bdd13cd",
    "uq": "be92afad714cf14e04093ae4fa6f6727ee0cc7e6d55546be99ac19ba17e65df4",
    "bgrep": "329abdc0d96467cb97d56cbfdc4f8c64dff051c97ae284deccbf1e81ac6d37fb",
    "bfd": "24678737810d733349fb859d10bc9365d0c903a0b89f4a674df3fc1b7a86306d",
    "bjq": "8757312032b4f1be78102a0773683cab7369937d70bacd451622c1c1d7fa939e",
    "bdu": "f71f66a55a413dc58d6f110ac93d5b9003d0582fa21769a921f28d7a392589b9",
    "rtk": "de84bd34266d0bcf78b7a33c94e603611ad29df3eacf8cc24cec411466d141c9",
    "ast-grep": "d45e3e09868fe7feda84a8d3ea507529c651b5a251e4a39b628a4030180b02e1",
    "sccache": "14a7dbbc66390341a5107c442d01e2c79b384d9730eaa5e480c7fbb75133fecb",
    "mold": "9254744b9abdc64614d3a1fdd9b651344f5e41d2519e1a17dc41ff65a37bd76d",
}
_GH_RELEASE_RE = re.compile(
    r"^https://github\.com/([^/]+)/([^/]+)/releases/download/([^/]+)/([^/]+)$"
)
_CHECKSUM_ASSET_NAMES = ("SHA256SUMS", "SHA256SUMS.txt", "checksums.txt", "CHECKSUMS.txt")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _safe_extract_zip(zf: Any, dest: Path) -> None:
    """Safely extract a ZipFile, rejecting absolute paths, traversal, and symlinks."""
    dest_resolved = dest.resolve()
    for info in zf.infolist():
        name = info.filename
        if not name or name.startswith(("/", "\\")) or ".." in Path(name).parts:
            raise ValueError(f"unsafe zip member path: {name!r}")
        if ":" in Path(name).parts[0]:
            raise ValueError(f"unsafe zip member drive path: {name!r}")
        file_type = stat.S_IFMT(info.external_attr >> 16)
        if file_type == stat.S_IFLNK:
            raise ValueError(f"unsafe symlink entry in zip archive: {name!r}")
        target = (dest_resolved / name).resolve()
        if target != dest_resolved and dest_resolved not in target.parents:
            raise ValueError(f"zip member escapes destination: {name!r}")
    zf.extractall(dest_resolved)


def _safe_extract_tar(tf: Any, dest: Path) -> None:
    """Safely extract a TarFile, rejecting traversal, special files, and escaping links."""
    dest_resolved = dest.resolve()
    members = tf.getmembers()
    for member in members:
        name = member.name
        if not name or name.startswith(("/", "\\")) or ".." in Path(name).parts:
            raise ValueError(f"unsafe tar member path: {name!r}")
        if member.isdev() or member.isfifo():
            raise ValueError(f"unsafe special file in tar archive: {name!r}")
        target = (dest_resolved / name).resolve()
        if target != dest_resolved and dest_resolved not in target.parents:
            raise ValueError(f"tar member escapes destination: {name!r}")
        if member.issym():
            link_raw = member.linkname
            if link_raw.startswith(("/", "\\")):
                raise ValueError(f"unsafe absolute symlink in tar archive: {name!r} -> {link_raw!r}")
            link_target = (target.parent / link_raw).resolve()
            if link_target != dest_resolved and dest_resolved not in link_target.parents:
                raise ValueError(f"tar symlink escapes destination: {name!r} -> {link_raw!r}")
        elif member.islnk():
            link_raw = member.linkname
            if link_raw.startswith(("/", "\\")) or ".." in Path(link_raw).parts:
                raise ValueError(f"unsafe hardlink in tar archive: {name!r} -> {link_raw!r}")
            link_target = (dest_resolved / link_raw).resolve()
            if link_target != dest_resolved and dest_resolved not in link_target.parents:
                raise ValueError(f"tar hardlink escapes destination: {name!r} -> {link_raw!r}")
    if sys.version_info >= (3, 12):
        tf.extractall(dest_resolved, members=members, filter="data")
    else:
        tf.extractall(dest_resolved, members=members)


def _parse_checksum_text(text: str, asset_name: str) -> str | None:
    """Extract a SHA-256 hex digest for asset_name from a checksum file."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if len(lines) == 1:
        tok = lines[0].split()[0]
        if _SHA256_HEX_RE.match(tok):
            return tok.lower()
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) == 2 and _SHA256_HEX_RE.match(parts[0]):
            fname = parts[1].lstrip("*").strip()
            if Path(fname).name == asset_name:
                return parts[0].lower()
    return None


def _fetch_release_sha256(name: str, url: str) -> str | None:
    """Return pinned SHA-256 digest or fetch one from GitHub release asset metadata/checksums."""
    pinned = DEVTOOL_SHA256.get(name)
    if pinned:
        return pinned.lower()
    match = _GH_RELEASE_RE.match(url)
    if not match:
        return None
    owner, repo, tag, asset_name = match.groups()
    import urllib.request

    api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}"
    req = urllib.request.Request(
        api_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "ai-config-apply"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    assets = meta.get("assets") or []
    for asset in assets:
        if asset.get("name") == asset_name:
            digest = str(asset.get("digest") or "")
            if digest.startswith("sha256:") and _SHA256_HEX_RE.match(digest[7:]):
                return digest[7:].lower()
    checksum_candidates = {
        f"{asset_name}.sha256",
        f"{asset_name}.sha256sum",
        *_CHECKSUM_ASSET_NAMES,
    }
    for asset in assets:
        aname = str(asset.get("name") or "")
        dl_url = str(asset.get("browser_download_url") or "")
        if aname in checksum_candidates and dl_url:
            try:
                with urllib.request.urlopen(dl_url, timeout=20) as resp:
                    text = resp.read().decode("utf-8", errors="replace")
                parsed = _parse_checksum_text(text, asset_name)
                if parsed:
                    return parsed
            except Exception:
                continue
    return None


def _verify_sha256(archive: Path, expected: str) -> str:
    """Compute SHA-256 of archive and raise RuntimeError if it does not match expected."""
    import hashlib

    h = hashlib.sha256()
    with archive.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected.lower():
        raise RuntimeError(f"SHA-256 mismatch: expected {expected.lower()}, got {actual}")
    return actual


def _atomic_replace_dir(src_dir: Path, dst_dir: Path, *, keep_prev: bool = False) -> None:
    """Atomically install src_dir at dst_dir via sibling staging + os.replace with rollback."""
    import uuid

    dst_dir.parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex[:8]
    staging = dst_dir.parent / f".{dst_dir.name}.staging.{os.getpid()}.{token}"
    backup = dst_dir.parent / f".{dst_dir.name}.old.{os.getpid()}.{token}"
    try:
        shutil.copytree(src_dir, staging, symlinks=True)
        moved_old = False
        if dst_dir.exists() or dst_dir.is_symlink():
            os.replace(dst_dir, backup)
            moved_old = True
        try:
            os.replace(staging, dst_dir)
        except Exception:
            if moved_old and (backup.exists() or backup.is_symlink()):
                os.replace(backup, dst_dir)
            raise
        if moved_old:
            if keep_prev:
                prev = dst_dir.with_name(f"{dst_dir.name}.prev")
                old_prev: Path | None = None
                if prev.exists() or prev.is_symlink():
                    old_prev = dst_dir.parent / f".{dst_dir.name}.prev_old.{os.getpid()}.{token}"
                    os.replace(prev, old_prev)
                os.replace(backup, prev)
                if old_prev is not None:
                    if old_prev.is_dir() and not old_prev.is_symlink():
                        shutil.rmtree(old_prev, ignore_errors=True)
                    else:
                        old_prev.unlink(missing_ok=True)
            elif backup.is_dir() and not backup.is_symlink():
                shutil.rmtree(backup, ignore_errors=True)
            else:
                backup.unlink(missing_ok=True)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if dst_dir.exists() and (backup.exists() or backup.is_symlink()):
            if backup.is_dir() and not backup.is_symlink():
                shutil.rmtree(backup, ignore_errors=True)
            else:
                backup.unlink(missing_ok=True)


def _atomic_symlink(target: Path, link: Path) -> None:
    """Atomically create or replace a symlink via temp sibling + os.replace."""
    import uuid

    tmp_link = link.parent / f".{link.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        tmp_link.symlink_to(target)
        os.replace(tmp_link, link)
    finally:
        if tmp_link.is_symlink() or tmp_link.exists():
            try:
                tmp_link.unlink()
            except OSError:
                pass


def _install_release_tool(name: str, url: str, kind: str, tr: Tracker, *, upgrade: bool = False) -> None:
    libexec_target = HOME / ".local/libexec" / name / name
    if kind == "gzip-libexec":
        existing = str(libexec_target) if (libexec_target.is_file() and os.access(libexec_target, os.X_OK)) else None
    else:
        existing = _find_tool(name)
    if existing and not upgrade:
        print(f"{tr.prefix}[UNCHANGED] {name} ({existing})")
        tr.unchanged += 1
        return
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        print(f"{tr.prefix}[SKIP] {name}: auto-install only supports linux/x86_64", file=sys.stderr)
        return
    if tr.dry_run:
        dst_preview = libexec_target if kind == "gzip-libexec" else (HOME / ".local/bin" / name)
        action = "UPGRADE" if (existing and upgrade) else "INSTALL"
        print(f"{tr.prefix}[{action}] {name} -> {dst_preview}")
        if existing and upgrade:
            tr.updated += 1
        else:
            tr.created += 1
        return

    import gzip
    import tarfile
    import tempfile
    import urllib.request
    import zipfile

    bin_dir = HOME / ".local/bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    action = "UPGRADE" if (existing and upgrade) else "INSTALL"
    print(f"[{action}] Downloading {name} from {url} ...")
    try:
        expected_sha = _fetch_release_sha256(name, url)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "pkg"
            with urllib.request.urlopen(url, timeout=90) as resp, archive.open("wb") as out:
                shutil.copyfileobj(resp, out)
            if expected_sha:
                actual = _verify_sha256(archive, expected_sha)
                print(f"[VERIFY] {name} SHA-256 verified ({actual[:12]}...)")
            elif tr.allow_unverified:
                print(
                    f"[WARN] No published SHA-256 checksum available for {name}; "
                    "proceeding without digest verification (--allow-unverified).",
                    file=sys.stderr,
                )
            else:
                tr.record_error(
                    f"Refusing to extract {name}: no published SHA-256 checksum available. "
                    "Re-run with --allow-unverified to override."
                )
                return
            extract_dir = tmp_path / "ext"
            extract_dir.mkdir()
            if kind == "gzip-libexec":
                raw_bin = extract_dir / name
                with gzip.open(archive, "rb") as gz, raw_bin.open("wb") as out:
                    shutil.copyfileobj(gz, out)
                if upgrade and libexec_target.is_file() and not libexec_target.is_symlink():
                    copy_file_preserve(libexec_target, libexec_target.with_name(f"{libexec_target.name}.prev"), executable=True)
                copy_file_preserve(raw_bin, libexec_target, executable=True)
            elif kind == "zip":
                with zipfile.ZipFile(archive) as zf:
                    _safe_extract_zip(zf, extract_dir)
            else:
                with tarfile.open(archive, "r:gz") as tf:
                    _safe_extract_tar(tf, extract_dir)

            if kind == "gzip-libexec":
                pass
            elif kind == "mold":
                roots = [p for p in extract_dir.iterdir() if p.is_dir()]
                if not roots:
                    raise RuntimeError("unexpected mold archive layout")
                opt_mold = HOME / ".local/opt/mold"
                _atomic_replace_dir(roots[0], opt_mold, keep_prev=upgrade)
                for link_name in ("mold", "ld.mold"):
                    _atomic_symlink(opt_mold / "bin" / link_name, bin_dir / link_name)
            else:
                matches = [p for p in extract_dir.rglob(name) if p.is_file()]
                if not matches:
                    raise RuntimeError(f"binary '{name}' not found in archive")
                dst_bin = bin_dir / name
                if upgrade and dst_bin.is_file() and not dst_bin.is_symlink():
                    copy_file_preserve(dst_bin, bin_dir / f"{name}.prev", executable=True)
                copy_file_preserve(matches[0], dst_bin, executable=True)
        if existing and upgrade:
            tr.updated += 1
        else:
            tr.created += 1
    except Exception as exc:
        tr.record_error(f"{name} install failed: {exc}")


def apply_rtk(tr: Tracker, *, upgrade: bool = False) -> None:
    """Install lean RTK config and rtk binary."""
    rtk_cfg_src = REPO_DIR / "rtk" / "config.toml"
    if rtk_cfg_src.is_file():
        content = expand_home(read_text_safe(rtk_cfg_src) or "")
        tr.write(HOME / ".config/rtk/config.toml", content)

    rtk_entry = DEVTOOL_RELEASES.get("rtk")
    if rtk_entry:
        _install_release_tool("rtk", rtk_entry[0], rtk_entry[1], tr, upgrade=upgrade)


def apply_devtools(tr: Tracker, *, include_rtk: bool = True, upgrade: bool = False) -> None:
    """Install lean RTK config and user-space CLI optimizers (rtk, ast-grep, sccache, mold, blood-browser, uq, bgrep, bfd, bjq, bdu)."""
    if include_rtk:
        apply_rtk(tr, upgrade=upgrade)

    for name, (url, kind) in DEVTOOL_RELEASES.items():
        if name == "rtk":
            continue
        _install_release_tool(name, url, kind, tr, upgrade=upgrade)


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
    cfg_res = subprocess.run(
        ["git", "config", "--global", "core.hooksPath"],
        text=True,
        capture_output=True,
        check=False,
    )
    if cfg_res.returncode == 0:
        current = cfg_res.stdout.strip()
        if current:
            try:
                cur_resolved = Path(current).expanduser().resolve()
                dst_resolved = dst_dir.resolve()
            except OSError:
                cur_resolved = Path(current)
                dst_resolved = dst_dir
            if cur_resolved != dst_resolved:
                print(
                    f"{tr.prefix}[WARN] global core.hooksPath is set to '{current}', "
                    f"which overrides installed hooks in '{dst_dir}'.",
                    file=sys.stderr,
                )
    elif cfg_res.returncode == 1:
        # Key is unset (normal git exit code 1)
        if tr.dry_run:
            print(f"{tr.prefix}[GIT] would set global core.hooksPath = {dst_dir}")
        else:
            set_res = subprocess.run(
                ["git", "config", "--global", "core.hooksPath", str(dst_dir)],
                text=True,
                capture_output=True,
                check=False,
            )
            if set_res.returncode != 0:
                tr.record_error(
                    f"failed to set global core.hooksPath ({set_res.stderr.strip() or set_res.returncode})"
                )
    else:
        tr.record_error(
            f"failed to read global core.hooksPath ({cfg_res.stderr.strip() or cfg_res.returncode})"
        )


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

    # Managed Antigravity plugins (e.g., free-router-dashboard)
    plugins_src = src_dir / "plugins"
    plugins_dst = dst_dir / "plugins"
    if plugins_src.is_dir():
        for plugin_file in sorted(plugins_src.rglob("*")):
            if plugin_file.is_symlink() or not plugin_file.is_file():
                continue
            if any(part in ("__pycache__", "node_modules", ".git") for part in plugin_file.parts):
                continue
            if plugin_file.suffix == ".pyc":
                continue
            rel = plugin_file.relative_to(plugins_src)
            content = expand_home(read_text_safe(plugin_file) or "")
            tr.write(plugins_dst / rel, content, executable=os.access(plugin_file, os.X_OK))

    # mcp_config.free-router.json -> merge into mcp_config.json
    src = src_dir / "mcp_config.free-router.json"
    dst = dst_dir / "mcp_config.json"
    if _is_regular_non_symlink(src):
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
        if _is_regular_non_symlink(dst):
            raw_existing = read_text_safe(dst)
            if raw_existing is None:
                tr.record_error(f"failed to read {dst}; refusing to overwrite.")
                return
            try:
                parsed = json.loads(raw_existing)
            except json.JSONDecodeError as exc:
                tr.record_error(f"malformed JSON in {dst} ({exc}); refusing to overwrite.")
                return
            if not isinstance(parsed, dict):
                tr.record_error(f"expected JSON object in {dst}; refusing to overwrite.")
                return
            existing = parsed

        raw_servers = existing.get("mcpServers")
        if raw_servers is None:
            existing_servers: dict[str, Any] = {}
        elif isinstance(raw_servers, dict):
            existing_servers = raw_servers
        else:
            tr.record_error(f"expected 'mcpServers' object in {dst}; refusing to overwrite.")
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
        tr.write(dst, content, mode=0o600)


# ---------------------------------------------------------------------------
# Component: claude-code (CLI + Desktop GUI)
# ---------------------------------------------------------------------------


def _claude_desktop_config_path() -> Path:
    if sys.platform == "darwin":
        return HOME / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    return HOME / ".config" / "Claude" / "claude_desktop_config.json"


def _ensure_shared_hooks_lib(tr: Tracker) -> None:
    if getattr(tr, "_shared_hooks_lib_done", False):
        return
    tr._shared_hooks_lib_done = True
    src_dir = REPO_DIR / "shared" / "hooks-lib"
    dst_dir = HOME / ".local" / "share" / "ai-config" / "hooks-lib"
    if not src_dir.is_dir():
        return
    for src in sorted(src_dir.rglob("*")):
        if src.is_symlink() or not src.is_file():
            continue
        if src.suffix not in (".mjs", ".js"):
            continue
        rel = src.relative_to(src_dir)
        tr.copy(src, dst_dir / rel, executable=os.access(src, os.X_OK))


def _filter_managed_mcp_servers(
    template_servers: dict[str, Any],
    tr: Tracker,
    *,
    planned_components: set[str],
    target_label: str,
) -> dict[str, Any]:
    filtered: dict[str, Any] = {}
    for key, val in template_servers.items():
        if key == "free-router":
            if (HOME / ".gemini" / "config" / "free-router" / "server.py").is_file() or "free-router" in planned_components:
                filtered[key] = copy.deepcopy(val)
            else:
                print(
                    f"{tr.prefix}[WARN] free-router server.py not found; skipping {target_label} MCP entry.",
                    file=sys.stderr,
                )
            continue
        if key == "codegraph":
            cg_bin = find_codegraph_bin()
            if cg_bin:
                v = copy.deepcopy(val)
                if isinstance(v, dict):
                    v["command"] = cg_bin
                filtered[key] = v
            elif tr.dry_run and (tr.codegraph_planned or "codegraph" in planned_components):
                filtered[key] = copy.deepcopy(val)
            else:
                print(
                    f"{tr.prefix}[WARN] codegraph binary not found; skipping {target_label} MCP entry.",
                    file=sys.stderr,
                )
            continue
        filtered[key] = copy.deepcopy(val)
    return filtered


def _is_managed_hook_group(group: Any, marker: str) -> bool:
    if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
        return False
    return any(
        isinstance(h, dict) and marker in str(h.get("command", ""))
        for h in group["hooks"]
    )


def _merge_managed_hooks_dict(
    existing_hooks: Any,
    managed_hooks: dict[str, Any],
    *,
    marker: str,
    tr: Tracker,
    dst: Path,
) -> dict[str, Any] | None:
    if existing_hooks is None:
        result: dict[str, Any] = {}
    elif not isinstance(existing_hooks, dict):
        tr.record_error(f"expected 'hooks' object in {dst}; refusing to overwrite.")
        return None
    else:
        result = copy.deepcopy(existing_hooks)

    for event_name, managed_groups in managed_hooks.items():
        if not isinstance(managed_groups, list):
            managed_groups = [managed_groups]
        ev_list = result.get(event_name)
        if ev_list is None:
            ev_list = []
        elif not isinstance(ev_list, list):
            tr.record_error(f"expected 'hooks.{event_name}' list in {dst}; refusing to overwrite.")
            return None

        new_list: list[Any] = []
        replaced = False
        for group in ev_list:
            if _is_managed_hook_group(group, marker):
                if not replaced:
                    new_list.extend(copy.deepcopy(managed_groups))
                    replaced = True
                # Drop any extra duplicate managed groups.
                continue
            new_list.append(group)
        if not replaced:
            new_list.extend(copy.deepcopy(managed_groups))
        result[event_name] = new_list
    return result


def _merge_claude_settings(
    existing: dict[str, Any],
    managed: dict[str, Any],
    tr: Tracker,
    dst: Path,
) -> dict[str, Any] | None:
    result: dict[str, Any] = copy.deepcopy(existing)
    if "$schema" not in result and "$schema" in managed:
        result["$schema"] = managed["$schema"]
    for default_key in ("model", "effortLevel"):
        if default_key not in result and default_key in managed:
            result[default_key] = managed[default_key]

    managed_env = managed.get("env")
    if isinstance(managed_env, dict) and managed_env:
        cur_env = result.get("env")
        if cur_env is None:
            cur_env = {}
            result["env"] = cur_env
        elif not isinstance(cur_env, dict):
            tr.record_error(f"expected 'env' object in {dst}; refusing to overwrite.")
            return None
        for env_key, env_val in managed_env.items():
            cur_env.setdefault(env_key, env_val)

    managed_perms = managed.get("permissions")
    if not isinstance(managed_perms, dict):
        managed_perms = {}
    if "permissions" in result:
        if not isinstance(result["permissions"], dict):
            tr.record_error(f"expected 'permissions' object in {dst}; refusing to overwrite.")
            return None
        perms = result["permissions"]
    else:
        perms = {}
        if managed_perms:
            result["permissions"] = perms

    cur_deny = perms.get("deny")
    if cur_deny is None:
        deny: list[Any] = []
    elif not isinstance(cur_deny, list):
        tr.record_error(f"expected 'permissions.deny' list in {dst}; refusing to overwrite.")
        return None
    else:
        deny = cur_deny

    for entry in managed_perms.get("deny", []) or []:
        if entry not in deny:
            deny.append(entry)
    if deny or "deny" in perms:
        perms["deny"] = deny

    managed_hooks = managed.get("hooks")
    if isinstance(managed_hooks, dict) and managed_hooks:
        merged_hooks = _merge_managed_hooks_dict(
            result.get("hooks"),
            managed_hooks,
            marker="claude-guard.mjs",
            tr=tr,
            dst=dst,
        )
        if merged_hooks is None:
            return None
        result["hooks"] = merged_hooks

    return result


def _merge_claude_mcp_json(
    dst: Path,
    managed_servers: dict[str, Any],
    tr: Tracker,
    *,
    label: str,
) -> None:
    if dst.is_symlink():
        tr.record_error(f"refusing symlink {dst}")
        return
    existing: dict[str, Any] = {}
    if _is_regular_non_symlink(dst):
        raw = read_text_safe(dst)
        if raw is None:
            tr.record_error(f"failed to read {dst}; refusing to overwrite.")
            return
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            tr.record_error(f"malformed JSON in {dst} ({exc}); refusing to overwrite.")
            return
        if not isinstance(parsed, dict):
            tr.record_error(f"expected JSON object in {dst}; refusing to overwrite.")
            return
        existing = parsed

    raw_servers = existing.get("mcpServers")
    if raw_servers is None:
        existing_servers: dict[str, Any] = {}
    elif isinstance(raw_servers, dict):
        existing_servers = raw_servers
    else:
        tr.record_error(f"expected 'mcpServers' object in {dst}; refusing to overwrite.")
        return

    for key, val in managed_servers.items():
        if isinstance(val, dict) and isinstance(existing_servers.get(key), dict):
            existing_servers[key] = _merge_dict(
                val,
                existing_servers[key],
                tr,
                prefix=f"{label}:{key}",
                preserve_extra_local=True,
                preserve_all_extra=True,
            )
        else:
            existing_servers[key] = copy.deepcopy(val)

    if managed_servers or "mcpServers" in existing:
        existing["mcpServers"] = existing_servers

    content = json.dumps(existing, indent=2, ensure_ascii=False) + "\n"
    tr.write(dst, content, mode=0o600)


def apply_claude_code(tr: Tracker, *, planned_components: set[str] | None = None) -> None:
    planned = set(planned_components or ())
    _ensure_shared_hooks_lib(tr)

    src_dir = REPO_DIR / "claude-code"
    dst_dir = HOME / ".claude"

    claude_md = src_dir / "CLAUDE.md"
    if claude_md.is_file() and not claude_md.is_symlink():
        tr.copy(claude_md, dst_dir / "CLAUDE.md")

    hooks_src = src_dir / "hooks"
    if hooks_src.is_dir():
        for src in sorted(hooks_src.rglob("*")):
            if src.is_symlink() or not src.is_file():
                continue
            rel = src.relative_to(hooks_src)
            tr.copy(
                src,
                dst_dir / "hooks" / rel,
                executable=(src.suffix == ".mjs" or os.access(src, os.X_OK)),
            )

    skills_src = src_dir / "skills"
    if skills_src.is_dir():
        for src in sorted(skills_src.rglob("*")):
            if src.is_symlink() or not src.is_file():
                continue
            rel = src.relative_to(skills_src)
            tr.copy(src, dst_dir / "skills" / rel, executable=os.access(src, os.X_OK))

    # Merge managed settings into ~/.claude/settings.json (preserve user prefs).
    settings_src = src_dir / "settings.managed.json"
    settings_dst = dst_dir / "settings.json"
    if _is_regular_non_symlink(settings_src):
        try:
            parsed_managed = json.loads(read_text_safe(settings_src) or "{}")
        except json.JSONDecodeError:
            parsed_managed = None
        if isinstance(parsed_managed, dict):
            managed = _expand_json(parsed_managed)
            existing_settings: dict[str, Any] | None = {}
            if settings_dst.is_symlink():
                tr.record_error(f"refusing symlink {settings_dst}")
                existing_settings = None
            elif _is_regular_non_symlink(settings_dst):
                raw_existing = read_text_safe(settings_dst)
                if raw_existing is None:
                    tr.record_error(f"failed to read {settings_dst}; refusing to overwrite.")
                    existing_settings = None
                else:
                    try:
                        parsed_existing = json.loads(raw_existing)
                    except json.JSONDecodeError as exc:
                        tr.record_error(f"malformed JSON in {settings_dst} ({exc}); refusing to overwrite.")
                        existing_settings = None
                    else:
                        if isinstance(parsed_existing, dict):
                            existing_settings = parsed_existing
                        else:
                            tr.record_error(f"expected JSON object in {settings_dst}; refusing to overwrite.")
                            existing_settings = None
            if existing_settings is not None:
                merged_settings = _merge_claude_settings(existing_settings, managed, tr, settings_dst)
                if merged_settings is not None:
                    content = json.dumps(merged_settings, indent=2, ensure_ascii=False) + "\n"
                    tr.write(settings_dst, content, mode=0o600)

    mcp_src = src_dir / "mcp_servers.managed.json"
    if _is_regular_non_symlink(mcp_src):
        try:
            parsed_mcp = json.loads(read_text_safe(mcp_src) or "{}")
        except json.JSONDecodeError:
            parsed_mcp = None
        if isinstance(parsed_mcp, dict):
            expanded_mcp = _expand_json(parsed_mcp)
            raw_servers = expanded_mcp.get("mcpServers", {})
            template_servers = raw_servers if isinstance(raw_servers, dict) else {}
            managed_servers = _filter_managed_mcp_servers(
                template_servers,
                tr,
                planned_components=planned,
                target_label="Claude",
            )
            _merge_claude_mcp_json(
                HOME / ".claude.json",
                managed_servers,
                tr,
                label=".claude.json",
            )
            desktop_cfg = _claude_desktop_config_path()
            if desktop_cfg.parent.is_dir():
                _merge_claude_mcp_json(
                    desktop_cfg,
                    managed_servers,
                    tr,
                    label="claude_desktop_config.json",
                )


# ---------------------------------------------------------------------------
# Component: codex (CLI + Desktop GUI)
# ---------------------------------------------------------------------------


_TOML_ASSIGN_RE = re.compile(
    r'^(\s*)("(?:[^"\\]|\\.)*"|\'[^\']*\'|[A-Za-z0-9_-]+)\s*=(.*)$'
)


def _format_toml_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ", ".join(_format_toml_value(v) for v in val) + "]"
    if isinstance(val, dict):
        return "{" + ", ".join(
            f"{_format_toml_key(k)} = {_format_toml_value(v)}" for k, v in val.items()
        ) + "}"
    raise TypeError(f"unsupported TOML value type: {type(val).__name__}")


def _format_toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return json.dumps(key, ensure_ascii=False)


def _format_toml_header(path: tuple[str, ...]) -> str:
    parts = []
    for seg in path:
        if re.fullmatch(r"[A-Za-z0-9_-]+", seg):
            parts.append(seg)
        else:
            parts.append(json.dumps(seg, ensure_ascii=False))
    return f"[{'.'.join(parts)}]"


def _toml_probe_path(parsed: Any, prefix: tuple[str, ...] = ()) -> tuple[str, ...] | None:
    if isinstance(parsed, dict):
        if "__ai_cfg_probe__" in parsed:
            return prefix
        for k, v in parsed.items():
            found = _toml_probe_path(v, prefix + (str(k),))
            if found is not None:
                return found
    return None


def _parse_toml_table_header(line: str) -> tuple[str, ...] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if not stripped.startswith("[") or stripped.startswith("[["):
        return None
    try:
        parsed = tomllib.loads(f"{stripped}\n__ai_cfg_probe__ = 1")
    except tomllib.TOMLDecodeError:
        return None
    return _toml_probe_path(parsed)


def _is_toml_array_table_header(line: str) -> bool:
    stripped = line.strip()
    if not stripped.startswith("[[") or stripped.startswith("#"):
        return False
    try:
        tomllib.loads(f"{stripped}\n__ai_cfg_probe__ = 1")
        return True
    except tomllib.TOMLDecodeError:
        return False


def _toml_update_scan_state(
    line: str, in_triple: str | None, depth: int
) -> tuple[str | None, int]:
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if in_triple is not None:
            if in_triple == '"""' and c == "\\":
                i += 2
                continue
            if line.startswith(in_triple, i):
                i += 3
                in_triple = None
                continue
            i += 1
            continue
        if c == "#":
            break
        if c in ('"', "'"):
            triple = c * 3
            if line.startswith(triple, i):
                in_triple = triple
                i += 3
                continue
            q = c
            i += 1
            while i < n:
                if q == '"' and line[i] == "\\":
                    i += 2
                    continue
                if line[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if c in "[{":
            depth += 1
        elif c in "]}":
            depth = max(0, depth - 1)
        i += 1
    return in_triple, depth


def _unquote_toml_key(token: str) -> str:
    if token.startswith('"') and token.endswith('"'):
        try:
            return str(json.loads(token))
        except json.JSONDecodeError:
            return token[1:-1]
    if token.startswith("'") and token.endswith("'"):
        return token[1:-1]
    return token


def _merge_toml_managed(
    existing_text: str,
    managed_tables: dict[tuple[str, ...], dict[str, Any]],
    *,
    initial_defaults: list[str] | None = None,
    default_top: dict[str, Any] | None = None,
    default_tables: dict[tuple[str, ...], dict[str, Any]] | None = None,
) -> str:
    if not existing_text.strip() and initial_defaults:
        existing_text = "\n".join(initial_defaults) + "\n"
    existing_parsed = tomllib.loads(existing_text)
    default_top_missing = [
        f"{_format_toml_key(k)} = {_format_toml_value(v)}"
        for k, v in (default_top or {}).items()
        if k not in existing_parsed
    ]
    default_tables = default_tables or {}

    lines = existing_text.splitlines()
    segments: list[tuple[tuple[str, ...] | None, str | None, list[str]]] = []
    cur_sec: tuple[str, ...] | None = None
    cur_header: str | None = None
    cur_body: list[str] = []
    in_triple: str | None = None
    depth = 0
    seen_sections: set[tuple[str, ...]] = set()

    for line in lines:
        stripped = line.strip()
        if in_triple is None and depth == 0 and stripped.startswith("["):
            header_path = _parse_toml_table_header(line)
            if header_path is not None:
                segments.append((cur_sec, cur_header, cur_body))
                cur_sec, cur_header, cur_body = header_path, line, []
                seen_sections.add(header_path)
                continue
            if _is_toml_array_table_header(line):
                segments.append((cur_sec, cur_header, cur_body))
                cur_sec = ("\x00array", str(len(segments)), line)
                cur_header = line
                cur_body = []
                continue
        cur_body.append(line)
        in_triple, depth = _toml_update_scan_state(line, in_triple, depth)
    segments.append((cur_sec, cur_header, cur_body))

    out_lines: list[str] = []

    for sec_path, header, body in segments:
        if header is None:
            if default_top_missing:
                last_nonblank = max((idx for idx, ln in enumerate(body) if ln.strip()), default=-1)
                insert_at = last_nonblank + 1
                body = body[:insert_at] + default_top_missing + body[insert_at:]
                default_top_missing = []
            out_lines.extend(body)
            continue
        out_lines.append(header)
        if sec_path is not None and sec_path in managed_tables:
            kv_map, fill_only = managed_tables[sec_path], False
        elif sec_path is not None and sec_path in default_tables:
            kv_map, fill_only = default_tables[sec_path], True
        else:
            out_lines.extend(body)
            continue

        placed: set[str] = set()
        processed: list[str] = []
        i = 0
        while i < len(body):
            line = body[i]
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                processed.append(line)
                i += 1
                continue
            m = _TOML_ASSIGN_RE.match(line)
            if not m:
                processed.append(line)
                i += 1
                continue
            indent = m.group(1)
            key_token = m.group(2)
            key_name = _unquote_toml_key(key_token)
            end = i
            s_triple, s_depth = _toml_update_scan_state(line, None, 0)
            while (s_triple is not None or s_depth > 0) and end + 1 < len(body):
                end += 1
                s_triple, s_depth = _toml_update_scan_state(body[end], s_triple, s_depth)
            if key_name in kv_map and not fill_only:
                processed.append(
                    f"{indent}{key_token} = {_format_toml_value(kv_map[key_name])}"
                )
                placed.add(key_name)
            else:
                if key_name in kv_map:
                    placed.add(key_name)
                processed.extend(body[i:end + 1])
            i = end + 1

        missing = [k for k in kv_map if k not in placed]
        if missing:
            last_nonblank = -1
            for idx, ln in enumerate(processed):
                if ln.strip():
                    last_nonblank = idx
            insert_at = last_nonblank + 1 if last_nonblank >= 0 else 0
            new_lines = [
                f"{_format_toml_key(k)} = {_format_toml_value(kv_map[k])}"
                for k in missing
            ]
            processed[insert_at:insert_at] = new_lines
        out_lines.extend(processed)

    for sec_path, kv in {**default_tables, **managed_tables}.items():
        if sec_path in seen_sections:
            continue
        if out_lines and out_lines[-1].strip() != "":
            out_lines.append("")
        out_lines.append(_format_toml_header(sec_path))
        for k, v in kv.items():
            out_lines.append(f"{_format_toml_key(k)} = {_format_toml_value(v)}")

    if not out_lines:
        result = ""
    else:
        result = "\n".join(out_lines)
        result = result.rstrip("\n") + "\n"

    parsed = tomllib.loads(result)
    for sec_path, kv in managed_tables.items():
        cur: Any = parsed
        for seg in sec_path:
            if not isinstance(cur, dict) or seg not in cur:
                raise ValueError(f"managed TOML table {sec_path!r} missing after merge")
            cur = cur[seg]
        if not isinstance(cur, dict):
            raise ValueError(f"managed TOML path {sec_path!r} is not a table")
        for k, v in kv.items():
            if k not in cur or cur[k] != v:
                raise ValueError(f"managed TOML key {sec_path!r}.{k} failed validation")
    for sec_path, kv in default_tables.items():
        if sec_path in managed_tables:
            continue
        cur = parsed
        for seg in sec_path:
            cur = cur.get(seg) if isinstance(cur, dict) else None
        if not isinstance(cur, dict) or any(k not in cur for k in kv):
            raise ValueError(f"default TOML table {sec_path!r} failed validation")
    for k in default_top or {}:
        if k not in parsed:
            raise ValueError(f"default TOML key {k!r} failed validation")
    return result


def _merge_codex_hooks_json(
    existing: dict[str, Any],
    managed: dict[str, Any],
    tr: Tracker,
    dst: Path,
) -> dict[str, Any] | None:
    result: dict[str, Any] = copy.deepcopy(existing)
    managed_hooks = managed.get("hooks")
    if isinstance(managed_hooks, dict) and managed_hooks:
        merged_hooks = _merge_managed_hooks_dict(
            result.get("hooks"),
            managed_hooks,
            marker="codex-guard.mjs",
            tr=tr,
            dst=dst,
        )
        if merged_hooks is None:
            return None
        result["hooks"] = merged_hooks
    return result


def apply_codex(tr: Tracker, *, planned_components: set[str] | None = None) -> None:
    planned = set(planned_components or ())
    _ensure_shared_hooks_lib(tr)

    src_dir = REPO_DIR / "codex"
    dst_dir = HOME / ".codex"

    agents_md = src_dir / "AGENTS.md"
    if agents_md.is_file() and not agents_md.is_symlink():
        tr.copy(agents_md, dst_dir / "AGENTS.md")

    hooks_src = src_dir / "hooks"
    if hooks_src.is_dir():
        for src in sorted(hooks_src.rglob("*")):
            if src.is_symlink() or not src.is_file():
                continue
            rel = src.relative_to(hooks_src)
            tr.copy(
                src,
                dst_dir / "hooks" / rel,
                executable=(src.suffix == ".mjs" or os.access(src, os.X_OK)),
            )

    rules_src = src_dir / "rules" / "ai-config.rules"
    if rules_src.is_file() and not rules_src.is_symlink():
        tr.copy(rules_src, dst_dir / "rules" / "ai-config.rules")

    skills_src = src_dir / "skills"
    if skills_src.is_dir():
        for src in sorted(skills_src.rglob("*")):
            if src.is_symlink() or not src.is_file():
                continue
            rel = src.relative_to(skills_src)
            tr.copy(src, dst_dir / "skills" / rel, executable=os.access(src, os.X_OK))

    # Merge hooks.json (preserve third-party hooks and extra top-level keys).
    hooks_json_src = src_dir / "hooks.json"
    hooks_json_dst = dst_dir / "hooks.json"
    if _is_regular_non_symlink(hooks_json_src):
        try:
            parsed_hooks_managed = json.loads(read_text_safe(hooks_json_src) or "{}")
        except json.JSONDecodeError:
            parsed_hooks_managed = None
        if isinstance(parsed_hooks_managed, dict):
            managed_hooks = _expand_json(parsed_hooks_managed)
            existing_hooks_json: dict[str, Any] | None = {}
            if hooks_json_dst.is_symlink():
                tr.record_error(f"refusing symlink {hooks_json_dst}")
                existing_hooks_json = None
            elif _is_regular_non_symlink(hooks_json_dst):
                raw_existing = read_text_safe(hooks_json_dst)
                if raw_existing is None:
                    tr.record_error(f"failed to read {hooks_json_dst}; refusing to overwrite.")
                    existing_hooks_json = None
                else:
                    try:
                        parsed_existing = json.loads(raw_existing)
                    except json.JSONDecodeError as exc:
                        tr.record_error(f"malformed JSON in {hooks_json_dst} ({exc}); refusing to overwrite.")
                        existing_hooks_json = None
                    else:
                        if isinstance(parsed_existing, dict):
                            existing_hooks_json = parsed_existing
                        else:
                            tr.record_error(f"expected JSON object in {hooks_json_dst}; refusing to overwrite.")
                            existing_hooks_json = None
            if existing_hooks_json is not None:
                merged_hooks_json = _merge_codex_hooks_json(
                    existing_hooks_json, managed_hooks, tr, hooks_json_dst
                )
                if merged_hooks_json is not None:
                    content = json.dumps(merged_hooks_json, indent=2, ensure_ascii=False) + "\n"
                    tr.write(hooks_json_dst, content)

    # Merge managed tables into ~/.codex/config.toml (preserve user config/comments).
    config_src = src_dir / "config.managed.toml"
    if _is_regular_non_symlink(config_src):
        template_raw = expand_home(read_text_safe(config_src) or "")
        try:
            template_toml = tomllib.loads(template_raw)
        except tomllib.TOMLDecodeError:
            template_toml = None
        if isinstance(template_toml, dict):
            managed_tables: dict[tuple[str, ...], dict[str, Any]] = {}
            features = template_toml.get("features")
            if isinstance(features, dict) and features:
                managed_tables[("features",)] = features
            raw_mcp = template_toml.get("mcp_servers")
            template_servers = raw_mcp if isinstance(raw_mcp, dict) else {}
            filtered_servers = _filter_managed_mcp_servers(
                template_servers,
                tr,
                planned_components=planned,
                target_label="Codex",
            )
            for srv_name, srv_val in filtered_servers.items():
                if isinstance(srv_val, dict):
                    managed_tables[("mcp_servers", srv_name)] = srv_val
            default_top = {}
            if "model_reasoning_effort" in template_toml:
                default_top["model_reasoning_effort"] = template_toml["model_reasoning_effort"]
            default_tables: dict[tuple[str, ...], dict[str, Any]] = {}
            for sec_path in (("profiles", "routine"), ("profiles", "subagent"), ("profiles", "deep"), ("agents",)):
                cur: Any = template_toml
                for seg in sec_path:
                    cur = cur.get(seg) if isinstance(cur, dict) else None
                if isinstance(cur, dict) and cur:
                    default_tables[sec_path] = cur

            cfg_dst = dst_dir / "config.toml"
            if cfg_dst.is_symlink():
                tr.record_error(f"refusing symlink {cfg_dst}")
                return
            if _is_regular_non_symlink(cfg_dst):
                existing_text = read_text_safe(cfg_dst)
                if existing_text is None:
                    tr.record_error(f"failed to read {cfg_dst}; refusing to overwrite.")
                    return
                initial_defaults = None
            else:
                existing_text = ""
                initial_defaults = [
                    'model = "gpt-5.4-mini"',
                    'approval_policy = "on-request"',
                    'sandbox_mode = "workspace-write"',
                ]
            try:
                merged_toml = _merge_toml_managed(
                    existing_text,
                    managed_tables,
                    initial_defaults=initial_defaults,
                    default_top=default_top,
                    default_tables=default_tables,
                )
            except (tomllib.TOMLDecodeError, ValueError) as exc:
                tr.record_error(f"malformed TOML in {cfg_dst} ({exc}); refusing to overwrite.")
                return
            tr.write(cfg_dst, merged_toml, mode=0o600)


# ---------------------------------------------------------------------------
# Component: t3-code
# ---------------------------------------------------------------------------


def apply_t3_code(tr: Tracker) -> None:
    """Surgically merge managed providerInstances and mcpServers into ~/.t3/userdata/settings.json."""
    managed_src = REPO_DIR / "t3-code/settings.managed.json"
    if managed_src.is_file():
        t3_userdata = HOME / ".t3/userdata"
        settings_dst = t3_userdata / "settings.json"
        if settings_dst.is_symlink():
            tr.record_error(f"refusing symlink {settings_dst}")
        elif t3_userdata.is_dir() or settings_dst.exists():
            try:
                managed = json.loads(expand_home(managed_src.read_text(encoding="utf-8")))
            except Exception as exc:
                tr.record_error(f"malformed managed template {managed_src} ({exc})")
                managed = None
            if isinstance(managed, dict):
                existing: dict[str, object] = {}
                parse_ok = True
                if settings_dst.is_file():
                    raw = read_text_safe(settings_dst)
                    if raw is None:
                        tr.record_error(f"failed to read {settings_dst}; refusing to overwrite.")
                        parse_ok = False
                    else:
                        try:
                            parsed = json.loads(raw)
                            if not isinstance(parsed, dict):
                                raise ValueError("root is not an object")
                            existing = parsed
                        except Exception as exc:
                            tr.record_error(f"malformed JSON in {settings_dst} ({exc}); refusing to overwrite.")
                            parse_ok = False
                if parse_ok:
                    for key in (
                        "deleteOldToolCalls",
                        "idleCompaction",
                        "defaultTheme",
                        "fallbackModelSelection",
                    ):
                        if key in managed:
                            existing[key] = managed[key]
                    if isinstance(managed.get("providerInstances"), dict):
                        cur_pi = existing.get("providerInstances")
                        if not isinstance(cur_pi, dict):
                            cur_pi = {}
                        for pname, pval in managed["providerInstances"].items():
                            if isinstance(pval, dict):
                                cur_entry = cur_pi.get(pname)
                                if not isinstance(cur_entry, dict):
                                    cur_entry = {}
                                cur_entry.update(pval)
                                cur_pi[pname] = cur_entry
                        existing["providerInstances"] = cur_pi
                    if isinstance(managed.get("mcpServers"), dict):
                        cur_mcp = existing.get("mcpServers")
                        if not isinstance(cur_mcp, dict):
                            cur_mcp = {}
                        for sname, sval in managed["mcpServers"].items():
                            if isinstance(sval, dict):
                                cur_mcp[sname] = sval
                        existing["mcpServers"] = cur_mcp
                    tr.write(settings_dst, json.dumps(existing, indent=2) + "\n", mode=0o600)

    # Install managed T3 Code custom themes (e.g., FreeRouter icon & ordering)
    themes_src = REPO_DIR / "t3-code/themes"
    t3_userdata = HOME / ".t3/userdata"
    if themes_src.is_dir() and t3_userdata.is_dir():
        themes_dst = t3_userdata / "themes"
        for theme_file in sorted(themes_src.glob("*.json")):
            if theme_file.is_file():
                tr.write(
                    themes_dst / theme_file.name,
                    expand_home(theme_file.read_text(encoding="utf-8")),
                    mode=0o644,
                )

    # Mirror universal cross-agent skills to ~/.agents/skills/ for T3 Code / Codex / OpenCode / Claude Code
    skills_src = REPO_DIR / "antigravity/skills"
    agents_skills_dst = HOME / ".agents/skills"
    for skill_name in ("blood-browser", "budget-models"):
        sdir = skills_src / skill_name
        if sdir.is_dir():
            for f in sorted(sdir.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(sdir)
                    dst = agents_skills_dst / skill_name / rel
                    tr.write(dst, expand_home(f.read_text(encoding="utf-8")), mode=0o644)

    # Sync T3 client model selections (FreeRouter/OpenCode Go) — never breaks apply.
    try:
        cms = _load_client_model_sync()
        if cms is not None and hasattr(cms, "sync_clients"):
            cms.sync_clients(dry_run=getattr(tr, "dry_run", False))
    except Exception as exc:
        try:
            tr.record_error(f"t3 client model sync failed: {exc}")
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Component: free-router
# ---------------------------------------------------------------------------


_DYNAMIC_ENV_CHAIN_KEYS: frozenset[str] = frozenset({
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
})


def apply_grok_build(tr: Tracker, *, planned_components: set[str] | None = None) -> None:
    planned = set(planned_components or ())
    src_dir = REPO_DIR / "grok-build"
    dst_dir = HOME / ".cursor"

    src = src_dir / "AGENTS.md"
    if src.is_file() and not src.is_symlink():
        content = expand_home(read_text_safe(src) or "")
        tr.write(dst_dir / "AGENTS.md", content)

    rules_src = src_dir / "rules"
    if rules_src.is_dir():
        for rule_file in sorted(rules_src.rglob("*")):
            if rule_file.is_symlink() or not rule_file.is_file():
                continue
            rel = rule_file.relative_to(rules_src)
            content = expand_home(read_text_safe(rule_file) or "")
            tr.write(dst_dir / "rules" / rel, content)

    mcp_src = src_dir / "mcp_config.free-router.json"
    mcp_dst = dst_dir / "mcp.json"
    if _is_regular_non_symlink(mcp_src):
        try:
            template = json.loads(read_text_safe(mcp_src) or "{}")
        except json.JSONDecodeError:
            print(f"{tr.prefix}[WARN] failed to parse {mcp_src}", file=sys.stderr)
            template = None
        if isinstance(template, dict):
            template = _expand_json(template)
            template_servers = template.get("mcpServers", {})
            if not isinstance(template_servers, dict):
                template_servers = {}
            managed_servers = _filter_managed_mcp_servers(
                template_servers,
                tr,
                planned_components=planned,
                target_label="Grok Build",
            )

            existing: dict[str, Any] = {}
            if mcp_dst.is_symlink():
                tr.record_error(f"refusing symlink {mcp_dst}")
                return
            if _is_regular_non_symlink(mcp_dst):
                raw_existing = read_text_safe(mcp_dst)
                if raw_existing is None:
                    tr.record_error(f"failed to read {mcp_dst}; refusing to overwrite.")
                    return
                try:
                    parsed_existing = json.loads(raw_existing)
                except json.JSONDecodeError as exc:
                    tr.record_error(f"malformed JSON in {mcp_dst} ({exc}); refusing to overwrite.")
                    return
                if not isinstance(parsed_existing, dict):
                    tr.record_error(f"expected JSON object in {mcp_dst}; refusing to overwrite.")
                    return
                existing = parsed_existing

            raw_servers = existing.get("mcpServers")
            if raw_servers is None:
                existing_servers: dict[str, Any] = {}
            elif isinstance(raw_servers, dict):
                existing_servers = raw_servers
            else:
                tr.record_error(f"expected 'mcpServers' object in {mcp_dst}; refusing to overwrite.")
                return

            for key, val in managed_servers.items():
                if isinstance(val, dict) and isinstance(existing_servers.get(key), dict):
                    val = _merge_dict(
                        val,
                        existing_servers[key],
                        tr,
                        prefix=f"mcp.json:{key}",
                        preserve_extra_local=True,
                        preserve_all_extra=True,
                    )
                existing_servers[key] = val
            existing["mcpServers"] = existing_servers
            content = json.dumps(existing, indent=2, ensure_ascii=False) + "\n"
            tr.write(mcp_dst, content, mode=0o600)


def apply_free_router(tr: Tracker, *, force_templates: bool = False, discovered_keys: dict[str, str] | None = None) -> None:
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
    if discovered_keys is None:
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
                local_ds_key = local_values.get("DEEPSEEK_API_KEY", "")
                if (
                    key in ("DEEPSEEK_API_BASE", "DEEPSEEK_MODEL")
                    and local_ds_key
                    and not is_placeholder(local_ds_key)
                    and local_values.get(key)
                ):
                    out_lines.append(f"{key}={local_values[key]}")
                elif (
                    not force_templates
                    and key in _DYNAMIC_ENV_CHAIN_KEYS
                    and local_values.get(key)
                    and env_dst.is_file()
                ):
                    out_lines.append(f"{key}={local_values[key]}")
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


def _plugin_identity(entry: Any) -> str | None:
    raw = entry if isinstance(entry, str) else entry.get("package") if isinstance(entry, dict) else None
    if not isinstance(raw, str):
        return None
    norm = raw.strip().replace("\\", "/")
    if not norm:
        return None
    if "/plugins/" in norm:
        return "local-plugin:" + norm.rsplit("/plugins/", 1)[1].strip("/").lower()
    return norm.lower()


def _merge_opencode_plugins(
    template_plugins: list[Any],
    local_plugins: list[Any],
    *,
    local_newer: bool,
    force_templates: bool,
) -> list[Any]:
    if force_templates or not isinstance(local_plugins, list):
        return copy.deepcopy(template_plugins)
    local_by_id: dict[str, Any] = {}
    for lp in local_plugins:
        pid = _plugin_identity(lp)
        if pid and pid not in local_by_id:
            local_by_id[pid] = lp
    merged: list[Any] = []
    seen_ids: set[str] = set()
    for tp in template_plugins:
        pid = _plugin_identity(tp)
        if pid:
            seen_ids.add(pid)
        lp = local_by_id.get(pid) if pid else None
        if isinstance(tp, dict):
            item = copy.deepcopy(tp)
            if isinstance(lp, dict) and isinstance(lp.get("options"), dict):
                t_opts = item.get("options") if isinstance(item.get("options"), dict) else {}
                merged_opts = copy.deepcopy(t_opts)
                is_rf = "refusal-fallback" in str(item.get("package") or "")
                for ok, ov in lp["options"].items():
                    if ok not in merged_opts:
                        merged_opts[ok] = copy.deepcopy(ov)
                    elif local_newer:
                        if is_rf and ok == "chain":
                            if isinstance(ov, list) and ov:
                                merged_opts[ok] = copy.deepcopy(ov)
                        else:
                            merged_opts[ok] = copy.deepcopy(ov)
                item["options"] = merged_opts
            merged.append(item)
        elif isinstance(tp, str) and isinstance(lp, dict) and isinstance(lp.get("options"), dict):
            merged.append({"package": tp, "options": copy.deepcopy(lp["options"])})
        else:
            merged.append(copy.deepcopy(tp))
    for lp in local_plugins:
        pid = _plugin_identity(lp)
        if pid:
            if pid not in seen_ids:
                seen_ids.add(pid)
                merged.append(copy.deepcopy(lp))
        else:
            merged.append(copy.deepcopy(lp))
    return merged


def apply_opencode(tr: Tracker, *, force_templates: bool = False, discovered_keys: dict[str, str] | None = None) -> None:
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
            if _is_regular_non_symlink(dst_json):
                raw_local = read_text_safe(dst_json)
                if raw_local is None:
                    tr.record_error(f"failed to read {dst_json}; refusing to overwrite.")
                    local = None
                else:
                    try:
                        parsed = json.loads(raw_local)
                    except json.JSONDecodeError as exc:
                        tr.record_error(f"malformed JSON in {dst_json} ({exc}); refusing to overwrite.")
                        local = None
                    else:
                        if isinstance(parsed, dict):
                            local = parsed
                        else:
                            tr.record_error(f"expected JSON object in {dst_json}; refusing to overwrite.")
                            local = None

            if local is not None:
                keys = discovered_keys if discovered_keys is not None else discover_local_api_keys()
                merged = _merge_dict(template, local, tr, discovered_keys=keys)
                local_newer = (
                    dst_json.is_file()
                    and dst_json.stat().st_mtime > template_path.stat().st_mtime
                )
                # Protect live dynamically-healed model/agents from being rolled back by
                # an older template snapshot, and preserve user-added plugin options/entries
                # across template updates (override all with --force-templates).
                if not force_templates:
                    if local_newer:
                        if isinstance(local.get("model"), str) and local["model"]:
                            merged["model"] = local["model"]
                        if isinstance(local.get("agents"), dict) and isinstance(merged.get("agents"), dict):
                            for role, lacfg in local["agents"].items():
                                if isinstance(lacfg, dict) and isinstance(lacfg.get("model"), str) and lacfg["model"]:
                                    if isinstance(merged["agents"].get(role), dict):
                                        merged["agents"][role]["model"] = lacfg["model"]
                    if isinstance(local.get("plugins"), list) and isinstance(merged.get("plugins"), list):
                        merged["plugins"] = _merge_opencode_plugins(
                            merged["plugins"],
                            local["plugins"],
                            local_newer=local_newer,
                            force_templates=force_templates,
                        )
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

    # Keep live routes.ts aligned with the merged opencode.json agent defaults.
    dst_json = dst_dir / "opencode.json"
    routes_dst = plugins_dst / "subagent-model-guard" / "routes.ts"
    if dst_json.is_file() and routes_dst.is_file():
        try:
            fr_src = str(REPO_DIR / "free-router" / "src")
            if fr_src not in sys.path:
                sys.path.insert(0, fr_src)
            import routes_sync  # noqa: E402

            parsed = json.loads(read_text_safe(dst_json) or "{}")
            original = read_text_safe(routes_dst) or ""
            if isinstance(parsed, dict) and original:
                updated, notes = routes_sync.align_routes_text(
                    original,
                    routes_sync.agent_defaults_from_opencode(parsed),
                    local_providers=routes_sync._local_providers_from_opencode(parsed),
                )
                if notes and updated != original:
                    tr.write(routes_dst, updated)
        except Exception as exc:
            print(f"{tr.prefix}[WARN] routes.ts default alignment skipped: {exc}", file=sys.stderr)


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
    for name in (
        "bg-build",
        "bench-run",
        "blood-browser",
        "ai-config-sync",
        "ai-config-verify",
        "ai-config-update-devtools",
        "agy-disk-cleanup",
        "t3-quota",
    ):
        src = src_dir / name
        if src.is_file() and not src.is_symlink():
            tr.copy(src, dst_dir / name, executable=True)


# ---------------------------------------------------------------------------
# Component: systemd
# ---------------------------------------------------------------------------


def apply_systemd(tr: Tracker, *, enable: bool = False) -> None:
    dst_dir = HOME / ".config/systemd/user"
    installed_activators: list[str] = []
    installed_any = False
    sources = (
        (REPO_DIR / "free-router" / "systemd", "free-router-*"),
        (REPO_DIR / "systemd", "ai-config-*"),
        (REPO_DIR / "systemd", "agy-disk-cleanup.*"),
    )
    for src_dir, pattern in sources:
        if not src_dir.is_dir():
            continue
        for unit in sorted(src_dir.glob(pattern)):
            if unit.suffix in (".service", ".timer", ".path") and _is_regular_non_symlink(unit):
                # Preserve %h systemd specifier; expand $HOME if present
                raw = read_text_safe(unit)
                if raw is None:
                    tr.record_error(f"failed to read systemd unit {unit}; refusing to overwrite.")
                    continue
                content = expand_home(raw)
                tr.write(dst_dir / unit.name, content)
                installed_any = True
                # Never enable template units (e.g. ai-config-notify-failure@.service).
                if unit.suffix in (".timer", ".path") and "@." not in unit.name:
                    installed_activators.append(unit.name)

    if enable and (installed_any or installed_activators):
        if tr.dry_run:
            if installed_activators:
                print(f"{tr.prefix}[SYSTEMD] would run daemon-reload and enable --now: {', '.join(installed_activators)}")
            else:
                print(f"{tr.prefix}[SYSTEMD] would run daemon-reload")
            return
        try:
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
            for unit_name in installed_activators:
                subprocess.run(["systemctl", "--user", "enable", "--now", unit_name], check=True)
                print(f"[SYSTEMD] enabled & started {unit_name}")
        except (FileNotFoundError, subprocess.CalledProcessError, OSError) as exc:
            print(
                f"[WARN] systemd --user unavailable or failed ({exc}); units were written to {dst_dir} "
                "but timers/paths were not enabled.",
                file=sys.stderr,
            )


def prune_stale_backups(tr: Tracker, *, max_age_days: int = 14) -> int:
    """Safely prune stale managed *.bak files older than max_age_days, keeping the latest backup per base name."""
    import time

    cutoff = time.time() - max_age_days * 86400
    managed_dirs = (
        HOME / ".local/bin",
        HOME / ".config/systemd/user",
        HOME / ".gemini/config",
    )
    removed = 0
    for d in managed_dirs:
        if not d.is_dir():
            continue
        groups: dict[str, list[Path]] = {}
        for entry in sorted(d.iterdir()):
            if not entry.is_file() or entry.is_symlink():
                continue
            name = entry.name
            if not name.endswith(".bak"):
                continue
            # Only manage backups corresponding to a live file in the same directory
            base_name = name[:-4]
            if not base_name or not (d / base_name).exists():
                continue
            groups.setdefault(base_name, []).append(entry)
        for _base, files in groups.items():
            # Keep the newest backup per base name; remove older backups beyond max_age_days.
            try:
                files_sorted = sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)
            except OSError:
                continue
            for bak in files_sorted[1:]:
                try:
                    if bak.stat().st_mtime >= cutoff:
                        continue
                except OSError:
                    continue
                if tr.dry_run:
                    print(f"{tr.prefix}[PRUNE] would remove stale backup: {bak}")
                else:
                    try:
                        bak.unlink(missing_ok=True)
                        print(f"[PRUNE] removed stale backup: {bak}")
                    except OSError as exc:
                        print(f"[WARN] failed to remove stale backup {bak}: {exc}", file=sys.stderr)
                        continue
                removed += 1
    return removed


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


def _maintenance_lock_cm(dry_run: bool):
    import contextlib

    if dry_run:
        return contextlib.nullcontext()
    fr_src = str(REPO_DIR / "free-router" / "src")
    if fr_src not in sys.path:
        sys.path.insert(0, fr_src)
    try:
        import common as fr_common  # noqa: E402
        return fr_common.maintenance_lock(
            lock_path=HOME / ".gemini" / "config" / "free-router" / ".maintenance.lock",
            shared=False,
        )
    except Exception:
        return contextlib.nullcontext()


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
    parser.add_argument(
        "--no-probe",
        action="store_true",
        help="Skip live HTTP /models and local Ollama/LM Studio probing during post-apply autoconfig.",
    )
    parser.add_argument(
        "--include-paid-fallback",
        action="store_true",
        help="Append discovered paid providers (OpenAI/Anthropic/xAI) to free-router fallback tail during autoconfig.",
    )
    parser.add_argument(
        "--force-templates",
        action="store_true",
        help="Overwrite locally-optimized dynamic chains/models in free-router.env and opencode.json with repo templates.",
    )
    parser.add_argument(
        "--allow-unverified",
        action="store_true",
        help="Allow unverified remote installers (CodeGraph install.sh) and release archives lacking a published SHA-256.",
    )
    parser.add_argument(
        "--upgrade-devtools",
        action="store_true",
        help="Upgrade already-installed devtools to pinned releases (atomic swap with .prev backup).",
    )
    parser.add_argument(
        "--prune-backups",
        action="store_true",
        help="Prune stale managed *.bak files older than 14 days (keeps latest backup per file).",
    )
    args = parser.parse_args()

    components = parse_components(args.only)
    tr = Tracker(
        dry_run=args.dry_run,
        no_backup=args.no_backup,
        codegraph_planned=("codegraph" in components),
        allow_unverified=args.allow_unverified,
    )

    rtk_already = "rtk" in components
    discovered_keys: dict[str, str] | None = None
    if "free-router" in components or "opencode" in components:
        discovered_keys = discover_local_api_keys()
    with _maintenance_lock_cm(args.dry_run):
        for comp in components:
            if comp == "codegraph":
                apply_codegraph(tr)
            elif comp == "rtk":
                apply_rtk(tr, upgrade=args.upgrade_devtools)
            elif comp == "devtools":
                apply_devtools(tr, include_rtk=not rtk_already, upgrade=args.upgrade_devtools)
            elif comp == "git-hooks":
                apply_git_hooks(tr)
            elif comp == "antigravity":
                apply_antigravity(tr)
            elif comp == "claude-code":
                apply_claude_code(tr, planned_components=set(components))
            elif comp == "codex":
                apply_codex(tr, planned_components=set(components))
            elif comp == "t3-code":
                apply_t3_code(tr)
            elif comp == "grok-build":
                apply_grok_build(tr, planned_components=set(components))
            elif comp == "free-router":
                apply_free_router(tr, force_templates=args.force_templates, discovered_keys=discovered_keys)
            elif comp == "opencode":
                apply_opencode(tr, force_templates=args.force_templates, discovered_keys=discovered_keys)
            elif comp == "dsh":
                apply_dsh(tr)
            elif comp == "bin":
                apply_bin(tr)
            elif comp == "systemd":
                apply_systemd(tr, enable=args.enable_systemd)

        if "free-router" in components or "opencode" in components:
            try:
                ds_autoconfig = _load_autoconfig()
            except Exception as exc:
                tr.record_error(f"failed to import free-router/src/autoconfig.py: {exc}")
            else:
                ac = ds_autoconfig.run_autoconfig(
                    home=HOME,
                    dry_run=tr.dry_run,
                    probe_live=(not args.no_probe and not tr.dry_run),
                    probe_local=(not args.no_probe and not tr.dry_run),
                    include_paid_fallback=args.include_paid_fallback,
                )
                provs = ac.get("discovered_providers") or {}
                changes = ac.get("changes") or []
                print(
                    f"{tr.prefix}autoconfig: {len(provs)} provider(s), "
                    f"{ac.get('models_count', 0)} model(s), {len(changes)} change(s)"
                )
                for ch in changes:
                    print(f"{tr.prefix}  * {ch}")

        if args.prune_backups or not tr.dry_run:
            prune_stale_backups(tr, max_age_days=14)

    tr.summary()
    return 1 if tr.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
