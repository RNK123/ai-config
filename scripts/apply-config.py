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

ALL_COMPONENTS = ("codegraph", "antigravity", "free-router", "opencode", "dsh", "bin", "systemd")
CODEGRAPH_INSTALL_URL = "https://raw.githubusercontent.com/colbymchenry/codegraph/main/install.sh"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def expand_home(text: str) -> str:
    return text.replace("$HOME", HOME_STR)


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.match(value.strip()))


def read_text_safe(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def write_file(path: Path, content: str, *, executable: bool = False, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        path.chmod(mode)
    elif executable:
        path.chmod(0o755)


def backup_once(path: Path, *, enabled: bool) -> None:
    """Create ``<path>.bak`` once before modifying an existing file."""
    if not enabled:
        return
    if not path.is_file():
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
        """Write a text file with backup + dry-run support."""
        exists = path.is_file()
        if exists:
            current = read_text_safe(path)
            if current is not None and current == content:
                self._record("unchanged", path)
                if mode is not None:
                    if not self.dry_run:
                        path.chmod(mode)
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

    # mcp_config.free-router.json -> merge into mcp_config.json
    src = src_dir / "mcp_config.free-router.json"
    dst = dst_dir / "mcp_config.json"
    if src.is_file():
        try:
            template = json.loads(read_text_safe(src) or "{}")
        except json.JSONDecodeError:
            print(f"{tr.prefix}[WARN] failed to parse {src}", file=sys.stderr)
            return

        # Expand $HOME in the template
        def expand_obj(obj: Any) -> Any:
            if isinstance(obj, dict):
                return {k: expand_obj(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [expand_obj(v) for v in obj]
            if isinstance(obj, str):
                return expand_home(obj)
            return obj

        template = expand_obj(template)
        template_servers = template.get("mcpServers", {})

        # Load existing local mcp_config.json
        existing: dict[str, Any] = {}
        if dst.is_file():
            try:
                existing = json.loads(read_text_safe(dst) or "{}")
            except json.JSONDecodeError:
                existing = {}

        existing_servers = existing.get("mcpServers", {})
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

    # Copy src/*.py
    src_py = src_dir / "src"
    if src_py.is_dir():
        for py_file in sorted(src_py.glob("*.py")):
            tr.copy(py_file, dst_dir / py_file.name)

    # Copy bin/free-router
    fr_bin = src_dir / "bin" / "free-router"
    if fr_bin.is_file():
        tr.copy(fr_bin, HOME / ".local/bin/free-router", executable=True)

    # Merge env template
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

        # Parse template lines (skip the 4-line auto-generated template banner)
        raw_lines = template_text.splitlines()
        if raw_lines and raw_lines[0].startswith("# Template generated automatically from"):
            idx = 0
            while idx < len(raw_lines) and (raw_lines[idx].startswith("#") or not raw_lines[idx].strip()):
                idx += 1
                if idx >= 5:
                    break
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
                # Check local for a real value
                local_val = local_values.get(key, "")
                if local_val and not is_placeholder(local_val):
                    out_lines.append(f"{key}={local_val}")
                else:
                    out_lines.append(f"{key}={val}")
                    tr.note_missing(f"free-router.env:{key}")
            else:
                # Non-placeholder: update from template with $HOME expanded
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
) -> dict[str, Any]:
    """Recursively merge template dict into local, preserving secrets and tracking placeholders."""
    result: dict[str, Any] = {}
    for key, tval in template.items():
        path = f"{prefix}:{key}" if prefix == "opencode.json" else f"{prefix}.{key}"
        lval = local.get(key)
        if isinstance(tval, dict):
            result[key] = _merge_dict(
                tval,
                lval if isinstance(lval, dict) else {},
                tr,
                prefix=path,
                preserve_extra_local=(key in ("provider", "mcp")),
            )
        elif isinstance(tval, list):
            result[key] = tval
        elif isinstance(tval, str) and is_placeholder(tval):
            if isinstance(lval, str) and lval and not is_placeholder(lval):
                result[key] = lval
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
        try:
            template = json.loads(read_text_safe(template_path) or "{}")
        except json.JSONDecodeError:
            print(f"{tr.prefix}[WARN] failed to parse {template_path}", file=sys.stderr)
            return
        template = _expand_json(template)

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

        local: dict[str, Any] = {}
        if dst_json.is_file():
            try:
                local = json.loads(read_text_safe(dst_json) or "{}")
            except json.JSONDecodeError:
                local = {}

        merged = _merge_dict(template, local, tr)
        content = json.dumps(merged, indent=2, ensure_ascii=False) + "\n"
        tr.write(dst_json, content, mode=0o600)

    # Copy AGENTS.md
    agents_src = src_dir / "AGENTS.md"
    if agents_src.is_file():
        content = expand_home(read_text_safe(agents_src) or "")
        tr.write(dst_dir / "AGENTS.md", content)

    # Copy plugins (preserve subdirs, do not delete unrelated local plugins)
    plugins_src = src_dir / "plugins"
    plugins_dst = dst_dir / "plugins"
    if plugins_src.is_dir():
        for src_file in sorted(plugins_src.rglob("*")):
            if not src_file.is_file():
                continue
            if any(part in ("__pycache__", "node_modules", ".git") for part in src_file.parts):
                continue
            rel = src_file.relative_to(plugins_src)
            dst_file = plugins_dst / rel
            tr.copy(src_file, dst_file)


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

    # Check if local has a real DSH account token
    local_account: str | None = None
    if local_text:
        m = DSH_ACCOUNT_RE.search(local_text)
        if m:
            local_account = m.group(0)

    # Process template
    out_lines: list[str] = []
    for raw in template_text.splitlines():
        line = expand_home(raw)
        if DSH_PLACEHOLDER in line:
            if local_account:
                line = line.replace(DSH_PLACEHOLDER, local_account)
            else:
                tr.note_missing("dsh/cordis.patch.yml:DSH_OPENCODE_GO_ACCOUNT")
        out_lines.append(line)

    content = "\n".join(out_lines) + "\n"
    tr.write(dst, content)


# ---------------------------------------------------------------------------
# Component: bin
# ---------------------------------------------------------------------------


def apply_bin(tr: Tracker) -> None:
    src_dir = REPO_DIR / "bin"
    dst_dir = HOME / ".local/bin"
    for name in ("bg-build", "bench-run"):
        src = src_dir / name
        if src.is_file():
            tr.copy(src, dst_dir / name, executable=True)


# ---------------------------------------------------------------------------
# Component: systemd
# ---------------------------------------------------------------------------


def apply_systemd(tr: Tracker, *, enable: bool = False) -> None:
    src_dir = REPO_DIR / "free-router" / "systemd"
    dst_dir = HOME / ".config/systemd/user"
    installed_timers: list[str] = []
    if src_dir.is_dir():
        for unit in sorted(src_dir.glob("free-router-*")):
            if unit.suffix in (".service", ".timer"):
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
        help="Reload systemd --user and enable/start free-router timers after installing units.",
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
