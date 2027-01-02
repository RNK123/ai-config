"""Install and update the programs listed in devtools.toml.

A download is refused unless its publisher gives its SHA-256. A new version is tried
before it replaces the old one, which is kept as <name>.prev.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urljoin
from urllib.request import Request, urlopen

MAX_BYTES = 300 * 1024 * 1024
Tool = dict[str, Any]


class Release(NamedTuple):
    version: str
    url: str
    sha256: str
    age: timedelta


def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"not a secure address: {url}")
    with urlopen(Request(url, headers={"User-Agent": "ai-config"}), timeout=60) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("the download is too large")
    return data


def latest(tool: Tool) -> Release:
    if "manifest" in tool:
        doc = json.loads(fetch(tool["manifest"]))
        version, file = doc["release"]["version"], doc["release"]["targets"]["linux-x64"]
        url, digest = urljoin(tool["manifest"], file["url"]), file["sha256"]
    else:
        doc = json.loads(fetch(f"https://api.github.com/repos/{tool['github']}/releases/latest"))
        version = doc["tag_name"]
        file = next((asset for asset in doc["assets"] if re.fullmatch(tool["asset"], asset["name"])), None)
        if file is None:
            raise ValueError("the latest release has nothing for this computer")
        url, digest = file["browser_download_url"], (file.get("digest") or "").removeprefix("sha256:")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("no SHA-256 is published for it")
    age = datetime.now(UTC) - datetime.fromisoformat(doc["published_at"])
    return Release(version.removeprefix("v"), url, digest, age)


def unpack(data: bytes, url: str, name: str) -> bytes:
    """The program itself. Nothing else leaves the archive."""
    if url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist():
                if Path(entry.filename).name == name and 0 < entry.file_size <= MAX_BYTES:
                    return archive.read(entry)
    elif url.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive:
                if Path(member.name).name == name and member.isfile() and member.size <= MAX_BYTES:
                    return archive.extractfile(member).read()
    else:
        return gzip.GzipFile(fileobj=io.BytesIO(data)).read(MAX_BYTES)
    raise ValueError("the program is not in the archive")


def unpack_folder(data: bytes, into: Path) -> Path:
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        if sum(member.size for member in archive) > MAX_BYTES:
            raise ValueError("the archive is too large")
        archive.extractall(into, filter="data")
    [root] = into.iterdir()
    return root


def run(tool: Tool, program: Path, args: list[str], text: str = "") -> subprocess.CompletedProcess[str]:
    """Run a program, through our own wrapper when it has one."""
    command, env = [str(program)], dict(os.environ)
    if "wrapper" in tool:
        command, env[tool["wrapper_env"]] = [os.path.expanduser(tool["wrapper"])], str(program)
    return subprocess.run([*command, *args], input=text, capture_output=True, text=True, timeout=30, env=env)


def is_version(tool: Tool, program: Path, version: str) -> bool:
    try:
        done = run(tool, program, ["--version"])
        return bool(re.search(rf"\b{re.escape(version)}\b", done.stdout + "\n" + done.stderr))
    except (OSError, subprocess.TimeoutExpired):
        return False


def trial(tool: Tool, program: Path) -> None:
    """Try a new version on a small example. Raises when it does not work."""
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "sample.txt").write_text("needle\n")
        for check in ({"args": ["--version"]}, *tool.get("check", ())):
            args = [arg.replace("{dir}", folder) for arg in check["args"]]
            done = run(tool, program, args, check.get("input", ""))
            made = "makes" not in check or Path(folder, check["makes"]).exists()
            if done.returncode or check.get("expect", "") not in done.stdout or not made:
                raise ValueError(f"the new version fails on: {' '.join(check['args'])}")


def update(name: str, tool: Tool, home: Path, min_age: timedelta) -> str:
    """Install the latest version if needed. Returns it, or nothing when there was nothing to do."""
    target = home / tool.get("to", f".local/bin/{name}")
    inside = tool.get("program", "")  # set when the tool is a whole folder
    release = latest(tool)
    if target.exists():
        young = release.age < min_age or release.version == tool.get("skip")
        if young or is_version(tool, target / inside, release.version):
            return ""
    data = fetch(release.url)
    if hashlib.sha256(data).hexdigest() != release.sha256:
        raise ValueError("the download does not match its SHA-256")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=f".{name}.") as tmp:
        if inside:
            new = unpack_folder(data, Path(tmp))
        else:
            new = Path(tmp, name)
            new.write_bytes(unpack(data, release.url, name))
            new.chmod(0o755)
        trial(tool, new / inside)
        old = target.with_name(f"{target.name}.prev")
        moved_dir = False
        if target.is_dir():
            shutil.rmtree(old, ignore_errors=True)
            target.rename(old)
            moved_dir = True
        elif target.exists():
            shutil.copy2(target, old)
        try:
            new.rename(target)
        except Exception:
            if moved_dir and old.exists() and not target.exists():
                old.rename(target)
            raise
    for link in tool.get("links", ()):
        path = home / ".local/bin" / Path(link).name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        path.symlink_to(target / link)
    return release.version


def update_all(config: Path, home: Path) -> tuple[list[str], list[str]]:
    """What was installed, and what went wrong."""
    table = tomllib.loads(config.read_text(encoding="utf-8"))
    min_age = timedelta(days=table["min_age_days"])

    def attempt(entry: tuple[str, Tool]) -> tuple[str, str]:
        name, tool = entry
        try:
            version = update(name, tool, home, min_age)
            return (f"{name} {version}" if version else ""), ""
        except (OSError, EOFError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile, subprocess.TimeoutExpired) as exc:
            return "", f"{name}: {exc}"

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(attempt, table["tool"].items()))
    return [done for done, _ in results if done], [problem for _, problem in results if problem]
