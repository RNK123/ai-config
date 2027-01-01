"""Keep the machine and the repository in step without ever losing a change.

For each file we remember the content both sides last agreed on. Then:
  only the repository changed -> "apply" it to the machine
  only the machine changed    -> "adopt" it into the repository
  both changed                -> "conflict": touch nothing and say so
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

import leaks
import merge

EXPANDED = {".json", ".toml", ".yml", ".template"}  # programs that do not understand $HOME
KEPT_BACKUPS = 30


class Item(NamedTuple):
    source: Path
    target: Path
    how: str = "copy"  # copy, merge, secrets (all ours but the keys) or seed (only when missing)
    rules: merge.Rules = merge.Rules()
    mask: str = ""  # text that differs on each machine and stays there
    before: tuple[Path, ...] = ()  # shared parts placed in front of the source


class Change(NamedTuple):
    item: Item
    action: str  # same, apply, adopt, conflict or broken
    detail: str = ""


def write(path: Path, content: str | bytes, mode: int) -> None:
    """Replace a file in one step."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(content if isinstance(content, bytes) else content.encode())
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def delete(path: Path) -> None:
    """Delete a file, and the folders that held nothing else."""
    path.unlink(missing_ok=True)
    for folder in path.parents:
        try:
            folder.rmdir()
        except OSError:
            return


def read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _runs(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


def syntax_error(path: Path, content: str) -> str | None:
    try:
        if path.suffix == ".json":
            json.loads(content)
        elif path.suffix == ".toml":
            tomllib.loads(content)
        elif path.suffix == ".py" or content.startswith("#!/usr/bin/env python3"):
            compile(content, str(path), "exec", dont_inherit=True)
    except (ValueError, SyntaxError) as exc:
        return f"does not parse ({exc})"
    return None


class Stack:
    def __init__(self, repo: Path, home: Path):
        self.repo, self.home = repo, home
        self.manifest = tomllib.loads((repo / "ai-config.toml").read_text(encoding="utf-8"))
        self.folder = home / ".local/state/ai-config"
        self.state_file = self.folder / "state.json"
        self.real = home == Path.home()  # anywhere else is a rehearsal: never touch the system
        self.agreed: dict[str, dict[str, str]] = read_json(self.state_file).get("files", {})

    # What goes where

    def items(self) -> list[Item]:
        found = []
        for entry in self.manifest["install"]:
            if "needs" in entry and not self._at(entry["needs"]).exists():
                continue
            *before, last = [entry["from"]] if isinstance(entry["from"], str) else entry["from"]
            source, shared = self.repo / last, tuple(self.repo / name for name in before)
            rules = merge.Rules(tuple(entry.get("default", ())), tuple(entry.get("union", ())), entry.get("groups", {}))
            files = [source] if source.is_file() else sorted(p for p in source.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
            if not files:
                raise ValueError(f"ai-config.toml: nothing at {last}")
            for to in [entry["to"]] if isinstance(entry["to"], str) else entry["to"]:
                for path in files:
                    target = self._at(to) if path == source else self._at(to) / path.relative_to(source)
                    found.append(Item(path, target, entry.get("how", "copy"), rules, entry.get("mask", ""), shared if path == source else ()))
        return found

    def _at(self, name: str) -> Path:
        return self.home / name.removeprefix("~/")

    def name(self, path: Path) -> str:
        return leaks.to_portable(str(path), self.home).replace("$HOME", "~", 1)

    # Comparing both sides in the same portable form

    def _parse(self, item: Item, content: str) -> dict[str, Any]:
        doc = tomllib.loads(content) if item.source.suffix == ".toml" else json.loads(content or "{}")
        if not isinstance(doc, dict):
            raise ValueError("an object was expected")
        return doc

    def _ours(self, item: Item, live: str) -> Any:
        """Our part of a live file, as the repository would write it."""
        live = leaks.to_portable(live, self.home)
        if item.how == "merge":
            return merge.project(self._parse(item, live), self._parse(item, item.source.read_text()), item.rules)
        if item.how == "secrets":
            return merge.hide(self._parse(item, live))
        return re.sub(item.mask, self._blank(item), live) if item.mask else live

    def _blank(self, item: Item) -> str:
        """The text standing for the masked value: the fixed start of the pattern, then <YOURS>."""
        return re.split(r"[\[(\\.]", item.mask)[0] + "<YOURS>"

    def _source(self, item: Item) -> str:
        return "\n".join(path.read_text(encoding="utf-8") for path in (*item.before, item.source))

    def compare(self, item: Item) -> tuple[str, str | None]:
        """Fingerprints of (repository, machine)."""

        def mark(content: Any) -> str:
            plain = content if isinstance(content, str) else json.dumps(content, sort_keys=True)
            return hashlib.sha256(plain.encode()).hexdigest()

        source = self._source(item)
        wanted = self._parse(item, source) if item.how in ("merge", "secrets") else source
        if not item.target.exists():
            return mark(wanted), None
        found = mark(self._ours(item, item.target.read_text(encoding="utf-8")))
        if item.how == "copy" and _runs(item.source) and not _runs(item.target):
            found += " cannot run"
        return mark(wanted), found

    def examine(self, item: Item) -> Change:
        try:
            if item.target.is_symlink():
                return Change(item, "broken", "it is a link")
            if item.how == "seed":
                return Change(item, "same" if item.target.exists() else "apply")
            wanted, found = self.compare(item)
        except (OSError, ValueError) as exc:
            return Change(item, "broken", str(exc))
        before = self.agreed.get(self.name(item.target), {}).get("mark")
        if found == wanted:
            return Change(item, "same")
        if found is None or found == before or found == f"{wanted} cannot run":
            return Change(item, "apply")
        return Change(item, "adopt" if wanted == before else "conflict")

    def status(self) -> list[Change]:
        return [self.examine(item) for item in self.items()]

    def difference(self, item: Item) -> str:
        """Repository against machine, with every secret blanked."""

        def lines(content: Any) -> list[str]:
            return (content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False)).splitlines()

        source = self._source(item)
        ours = self._parse(item, source) if item.how in ("merge", "secrets") else source
        live = self._ours(item, item.target.read_text(encoding="utf-8")) if item.target.exists() else ""
        text = "\n".join(difflib.unified_diff(lines(ours), lines(live), "repository", self.name(item.target), lineterm=""))
        for secret in leaks.live_secrets(self.home):
            text = text.replace(secret, "***")
        for pattern in leaks.PATTERNS.values():
            text = pattern.sub("***", text)
        return text

    # Repository -> machine

    def _rendered(self, item: Item) -> str:
        source = self._source(item)
        live = item.target.read_text(encoding="utf-8") if item.target.exists() else ""
        if item.source.suffix in EXPANDED:
            source = source.replace("$HOME", str(self.home))
        if item.how == "merge" and item.source.suffix == ".toml":
            return merge.toml_set(live, self._parse(item, source), item.rules)
        if item.how in ("merge", "secrets"):
            doc, now = self._parse(item, source), self._parse(item, live)
            doc = merge.overlay(now, doc, item.rules) if item.how == "merge" else merge.reveal(doc, now)
            return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if item.mask:
            kept = re.findall(item.mask, live)
            for value in kept:
                source = source.replace(self._blank(item), value, 1)
            if kept:
                source = source.replace(self._blank(item), kept[-1])
        return source

    def apply(self, force: bool = False, only: frozenset[str] = frozenset()) -> list[Change]:
        """Install what the repository changed. With force, also over differing local changes."""
        done, backup = [], Backup(self.folder)
        backup.keep(self.state_file)
        try:
            for item in self.items():
                if only and self.name(item.target) not in only:
                    continue
                change = self.examine(item)
                if change.action == "apply" or (force and change.action in ("adopt", "conflict")):
                    try:
                        content = self._rendered(item)
                    except ValueError as exc:
                        done.append(Change(item, "broken", str(exc)))
                        continue
                    backup.keep(item.target)
                    write(item.target, content, self._mode(item))
                    after = self.examine(item)
                    if after.action not in ("same", "apply", "adopt") or self.compare(item)[0] != self.compare(item)[1]:
                        raise RuntimeError(f"{self.name(item.target)} does not read back as written")
                    change = Change(item, "applied")
                if change.action in ("same", "applied"):
                    self._agree(item)
                done.append(change)
            removed = self._remove_old(backup)
        except BaseException:
            backup.restore()
            raise
        self._save()
        self._tell_system([c.item.target for c in done if c.action == "applied"] + removed)
        backup.close()
        return done

    def _mode(self, item: Item) -> int:
        if item.target.exists():
            return stat.S_IMODE(item.target.stat().st_mode) | (0o111 if item.how == "copy" and _runs(item.source) else 0)
        if item.how == "copy" and not item.mask:
            return 0o755 if _runs(item.source) else 0o644
        return 0o600

    def _agree(self, item: Item) -> None:
        if item.how != "seed":
            self.agreed[self.name(item.target)] = {"mark": self.compare(item)[0], "how": item.how}

    def _save(self) -> None:
        write(self.state_file, json.dumps({"repo": str(self.repo), "files": self.agreed}, indent=1, sort_keys=True), 0o600)

    def _unit(self, verb: str, path: Path) -> None:
        if self.real and path.suffix in (".timer", ".path") and path.parent == self._at(".config/systemd/user"):
            _run("systemctl", "--user", verb, "--now", path.name)

    def _remove_old(self, backup: Backup) -> list[Path]:
        """Files the repository no longer has, unless they were changed here, and the `gone` list."""
        current = {self.name(item.target) for item in self.items()}
        old = [path for name in self.manifest.get("gone", ()) for path in sorted(self.home.glob(name.removeprefix("~/")))]
        for name in [n for n in self.agreed if n not in current]:
            path, entry = self._at(name), self.agreed.pop(name)
            if entry["how"] == "copy" and path.is_file():
                portable = leaks.to_portable(path.read_text(encoding="utf-8"), self.home)
                if hashlib.sha256(portable.encode()).hexdigest() == entry["mark"]:
                    old.append(path)
        removed = []
        for path in old:
            if path.is_file() and not path.is_symlink() and self.name(path) not in current:
                self._unit("disable", path)
                backup.keep(path)
                delete(path)
                removed.append(path)
        return removed

    def _tell_system(self, touched: list[Path]) -> None:
        if not self.real:
            return
        units = self._at(".config/systemd/user")
        if any(path.parent == units for path in touched):
            _run("systemctl", "--user", "daemon-reload")
            for timer in self.manifest.get("timers", ()):
                _run("systemctl", "--user", "enable", "--now", timer)
        hooks = self._at(".local/share/git-hooks")
        if hooks.is_dir() and not _run("git", "config", "--global", "core.hooksPath"):
            _run("git", "config", "--global", "core.hooksPath", str(hooks))

    # Machine -> repository

    def adopt(self, wanted: Callable[[Change], bool] = lambda change: change.action == "adopt") -> list[Change]:
        """Bring local changes into the repository. A change holding a secret is refused."""
        done, secrets = [], leaks.live_secrets(self.home)
        for item in self.items():
            change = self.examine(item)
            if not wanted(change) or not item.target.exists():
                continue
            ours = self._ours(item, item.target.read_text(encoding="utf-8"))
            shared = self._source(item).removesuffix(item.source.read_text(encoding="utf-8"))
            if shared and not ours.startswith(shared):
                done.append(Change(item, "broken", "the shared part was changed here: change it in the repository instead"))
                continue
            if shared:
                ours = ours.removeprefix(shared)
            if item.how == "merge" and item.source.suffix == ".toml":
                ours = merge.toml_set(item.source.read_text(encoding="utf-8"), ours, merge.Rules())
            elif not isinstance(ours, str):
                ours = json.dumps(ours, indent=2, ensure_ascii=False) + "\n"
            problems = leaks.scan_text(self.name(item.target), ours, secrets, self.home)
            if error := syntax_error(item.source, ours):
                problems.append(f"{self.name(item.target)}: {error}")
            if problems:
                done.append(Change(item, "broken", "; ".join(problems)))
                continue
            write(item.source, ours, stat.S_IMODE(item.source.stat().st_mode))
            self._agree(item)
            done.append(Change(item, "adopted"))
        self._save()
        return done


def _run(*command: str) -> str:
    """Output of a system command, or nothing when it fails or does not exist here."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


class Backup:
    """Previous version of everything one apply changes. It may hold secrets: owner only."""

    def __init__(self, folder: Path, stamp: str = ""):
        self.root = folder / "backups"
        self.folder = self.root / (stamp or datetime.now().strftime("%Y-%m-%d_%H-%M-%S-%f"))
        self.index: dict[str, str | None] = read_json(self.folder / "index.json")

    def keep(self, path: Path) -> None:
        if str(path) in self.index:
            return
        self.folder.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        self.index[str(path)] = None
        if path.exists():
            self.index[str(path)] = copy = f"{len(self.index)}-{path.name}"
            shutil.copy2(path, self.folder / copy)
        write(self.folder / "index.json", json.dumps(self.index, indent=1), 0o600)

    def restore(self) -> list[Path]:
        for name, copy in self.index.items():
            path = Path(name)
            if copy:
                kept = self.folder / copy
                write(path, kept.read_bytes(), stat.S_IMODE(kept.stat().st_mode))
            else:
                delete(path)
        self.folder.rename(self.folder.with_name(f"{self.folder.name}.undone"))
        return [Path(name) for name in self.index]

    def close(self) -> None:
        """Forget a backup of nothing, and the oldest ones."""
        if len(self.index) < 2:
            shutil.rmtree(self.folder)
        for old in sorted(self.root.iterdir())[:-KEPT_BACKUPS]:
            shutil.rmtree(old)


def undo(stack: Stack) -> list[Path]:
    """Put back what the last apply replaced."""
    root = stack.folder / "backups"
    stamps = sorted(p.name for p in root.iterdir() if p.suffix != ".undone") if root.is_dir() else []
    if not stamps:
        raise ValueError("nothing to undo")
    backup = Backup(stack.folder, stamps[-1])
    for name, copy in backup.index.items():
        if copy is None:
            stack._unit("disable", Path(name))
    restored = backup.restore()
    if stack.real and any(path.parent.name == "user" for path in restored):
        _run("systemctl", "--user", "daemon-reload")
    for path in restored:
        if path.exists():
            stack._unit("enable", path)
    return [path for path in restored if path != stack.state_file]
