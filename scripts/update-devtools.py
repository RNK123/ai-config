#!/usr/bin/env python3
"""Adaptive devtools auto-updater for ai-config.

Keeps pinned Blood and core CLI tools up-to-date with:
- Published SHA-256 verification (fail-closed)
- Strict archive extraction (zip/tar traversal, symlink, hardlink & device rejection)
- Staged smoke tests (including bwrap-sandboxed blood-browser) before touching live binaries
- Atomic install with `.prev` backups and `--rollback TOOL`
- CLI flag-drift & release-notes adaptation radar + `anomalyco/blood` milestone watch
- Flock-guarded `--sync-pins` auto-bump of `scripts/apply-config.py`
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
HOME = Path.home()
STATE_DIR = HOME / ".local/state/ai-config"
STATE_FILE = STATE_DIR / "devtools-state.json"
ADAPT_MD = STATE_DIR / "devtools-adaptations.md"
APPLY_CONFIG_PATH = REPO_DIR / "scripts/apply-config.py"
USER_AGENT = "ai-config-update-devtools/1.0"
MAX_HTTP_BYTES = 5 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024
_HTTP_MAX_RETRIES = 3
_MAX_RATE_LIMIT_WAIT_S = 30.0
# Subprocess timeouts (seconds), aligned with verify-stack.py and ai-config-devtools-update.service.
DEVTOOLS_TEST_TIMEOUT_S = 120
DEVTOOLS_PUSH_TIMEOUT_S = 240

WATCHED_REPOS: tuple[str, ...] = ("anomalyco/blood",)

TOOLS: dict[str, dict[str, str]] = {
    # Blood ecosystem (100% offline CLIs + bwrap-sandboxed blood-browser)
    "blood-browser": {
        "group": "blood",
        "source": "github",
        "repo": "context-dot-dev/blood-browser",
        "asset_regex": r"^blood-browser-linux-x64\.gz$",
        "kind": "gzip-libexec",
    },
    "uq": {
        "group": "blood",
        "source": "github",
        "repo": "kaumnen/uq",
        "asset_regex": r"^uq_linux_amd64\.tar\.gz$",
        "kind": "tar.gz",
    },
    "bgrep": {
        "group": "blood",
        "source": "anomaly",
        "url": "https://anoma.ly/release/bgrep/cli/stable.json",
        "target_key": "linux-x64",
        "kind": "tar.gz",
    },
    "bfd": {
        "group": "blood",
        "source": "anomaly",
        "url": "https://anoma.ly/release/bfd/cli/stable.json",
        "target_key": "linux-x64",
        "kind": "tar.gz",
    },
    "bjq": {
        "group": "blood",
        "source": "anomaly",
        "url": "https://anoma.ly/release/bjq/cli/stable.json",
        "target_key": "linux-x64",
        "kind": "tar.gz",
    },
    "bdu": {
        "group": "blood",
        "source": "anomaly",
        "url": "https://anoma.ly/release/bdu/cli/stable.json",
        "target_key": "linux-x64",
        "kind": "tar.gz",
    },
    # Core CLI optimizers
    "rtk": {
        "group": "core",
        "source": "github",
        "repo": "rtk-ai/rtk",
        "asset_regex": r"^rtk-x86_64-unknown-linux-musl\.tar\.gz$",
        "kind": "tar.gz",
    },
    "ast-grep": {
        "group": "core",
        "source": "github",
        "repo": "ast-grep/ast-grep",
        "asset_regex": r"^app-x86_64-unknown-linux-gnu\.zip$",
        "kind": "zip",
    },
    "sccache": {
        "group": "core",
        "source": "github",
        "repo": "mozilla/sccache",
        "asset_regex": r"^sccache-v?\d+\.\d+\.\d+[^/]*-x86_64-unknown-linux-musl\.tar\.gz$",
        "kind": "tar.gz",
    },
    "mold": {
        "group": "core",
        "source": "github",
        "repo": "rui314/mold",
        "asset_regex": r"^mold-v?\d+\.\d+\.\d+[^/]*-x86_64-linux\.tar\.gz$",
        "kind": "mold",
    },
}

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CHECKSUM_ASSET_NAMES = ("SHA256SUMS", "SHA256SUMS.txt", "checksums.txt", "CHECKSUMS.txt")
_CLI_FLAG_RE = re.compile(r"(?<![A-Za-z0-9-])--[a-z0-9][a-z0-9-]*")
_BLOOD_BROWSER_SENSITIVE_RE = re.compile(
    r"(file|dir|path|profile|state|cert|ca|cookie|secret|attach|download|ext|har|trace|"
    r"log|cache|storage|user-data|sandbox|tls|proxy|host|bind|listen|mcp|cdp|webdriver)",
    re.IGNORECASE,
)
_BLOOD_BROWSER_WRAPPER_FLAGS = frozenset(
    {"--output", "--print-to-pdf", "--ca-file", "--token-file", "--cookie-file", "--html"}
)
_RELEASE_NOTES_RE = re.compile(
    r"\b(breaking|deprecated|removed|renamed|security|audit|tls|sandbox|incompatible|1\.0\.0)\b",
    re.IGNORECASE,
)
_RELEASE_NOTES_HIGH_SET = frozenset(
    {"breaking", "security", "audit", "tls", "sandbox", "incompatible", "1.0.0"}
)
_WATCH_TAG_RE = re.compile(r"^v?(0\.[1-9]|[1-9]\.)")
_WATCH_NOTES_RE = re.compile(r"\b(audit|tls|crypto|sandbox|breaking|1\.0)\b", re.IGNORECASE)

_GH_TOKEN_CACHE: tuple[bool, str | None] = (False, None)


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write_bytes_atomic(dst: Path, data: bytes, *, mode: int = 0o600) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd = -1
    tmp_path: Path | None = None
    try:
        for _ in range(16):
            cand = dst.parent / f".{dst.name}.tmp.{os.getpid()}.{os.urandom(6).hex()}"
            try:
                tmp_fd = os.open(
                    str(cand),
                    os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    mode,
                )
                tmp_path = cand
                break
            except FileExistsError:
                continue
        if tmp_fd < 0 or tmp_path is None:
            raise RuntimeError(f"failed to allocate temp file for {dst}")
        os.fchmod(tmp_fd, mode)
        view = memoryview(data)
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
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _copy_atomic(src: Path, dst: Path, *, mode: int | None = None) -> None:
    st = os.lstat(src)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"refusing to copy non-regular file or symlink: {src}")
    target_mode = mode if mode is not None else stat.S_IMODE(st.st_mode)
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_fd = -1
    tmp_fd = -1
    tmp_path: Path | None = None
    try:
        src_fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        for _ in range(16):
            cand = dst.parent / f".{dst.name}.tmp.{os.getpid()}.{os.urandom(6).hex()}"
            try:
                tmp_fd = os.open(
                    str(cand),
                    os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    target_mode,
                )
                tmp_path = cand
                break
            except FileExistsError:
                continue
        if tmp_fd < 0 or tmp_path is None:
            raise RuntimeError(f"failed to allocate temp file for {dst}")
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


def _atomic_symlink(target: Path, link: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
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


def _github_token() -> str | None:
    global _GH_TOKEN_CACHE
    loaded, cached = _GH_TOKEN_CACHE
    if loaded:
        return cached
    tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip() or None
    if not tok and shutil.which("gh"):
        try:
            res = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                tok = res.stdout.strip() or None
        except (OSError, subprocess.TimeoutExpired):
            tok = None
    _GH_TOKEN_CACHE = (True, tok)
    return tok


def _http_headers(*, github: bool = False) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT}
    if github:
        headers["Accept"] = "application/vnd.github+json"
        tok = _github_token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
    return headers


def _require_https_url(url: str, label: str = "url") -> str:
    """Fail closed unless url uses https:// with a non-empty host."""
    cleaned = str(url or "").strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise RuntimeError(f"refusing non-HTTPS {label}: {cleaned!r}")
    return cleaned


def _is_retryable_http_error(exc: urllib.error.HTTPError) -> bool:
    if exc.code == 429:
        return True
    if exc.code == 403:
        headers = exc.headers or {}
        remaining = str(headers.get("X-RateLimit-Remaining") or headers.get("x-ratelimit-remaining") or "").strip()
        retry_after = str(headers.get("Retry-After") or headers.get("retry-after") or "").strip()
        if remaining == "0" or retry_after:
            return True
        reason = str(getattr(exc, "reason", "") or "").lower()
        if "rate limit" in reason:
            return True
    return False


def _retry_wait_seconds(exc: urllib.error.HTTPError, attempt: int) -> float:
    """Compute capped retry delay honoring Retry-After and X-RateLimit-Reset."""
    headers = exc.headers or {}
    retry_after = str(headers.get("Retry-After") or headers.get("retry-after") or "").strip()
    if retry_after:
        try:
            wait = float(retry_after)
            return max(0.0, min(wait, _MAX_RATE_LIMIT_WAIT_S))
        except ValueError:
            pass
    reset = str(headers.get("X-RateLimit-Reset") or headers.get("x-ratelimit-reset") or "").strip()
    if reset:
        try:
            wait = float(reset) - time.time()
            return max(0.0, min(wait, _MAX_RATE_LIMIT_WAIT_S))
        except ValueError:
            pass
    return min(float(2 ** max(0, attempt)), _MAX_RATE_LIMIT_WAIT_S)


def _urlopen_with_retry(req: urllib.request.Request, *, timeout: int):
    for attempt in range(_HTTP_MAX_RETRIES + 1):
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if attempt >= _HTTP_MAX_RETRIES or not _is_retryable_http_error(exc):
                raise
            wait = _retry_wait_seconds(exc, attempt)
            try:
                exc.close()
            except Exception:
                pass
            time.sleep(wait)
    raise RuntimeError("unreachable retry loop exit")


def _read_bounded(resp: Any, max_bytes: int, url: str) -> bytes:
    """Read at most max_bytes+1 bytes and fail closed on oversized responses."""
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise RuntimeError(f"response from {url} exceeds max size ({max_bytes} bytes)")
    return raw


def _http_json(url: str, *, github: bool = False, timeout: int = 25, max_bytes: int = MAX_HTTP_BYTES) -> dict[str, Any]:
    safe_url = _require_https_url(url, "JSON URL")
    req = urllib.request.Request(safe_url, headers=_http_headers(github=github))
    with _urlopen_with_retry(req, timeout=timeout) as resp:
        raw = _read_bounded(resp, max_bytes, safe_url).decode("utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise RuntimeError(f"unexpected JSON payload from {safe_url}")
    return data


def _http_text(url: str, *, github: bool = False, timeout: int = 25, max_bytes: int = MAX_HTTP_BYTES) -> str:
    safe_url = _require_https_url(url, "text URL")
    req = urllib.request.Request(safe_url, headers=_http_headers(github=github))
    with _urlopen_with_retry(req, timeout=timeout) as resp:
        return _read_bounded(resp, max_bytes, safe_url).decode("utf-8", errors="replace")


def _download_file(url: str, dest: Path, *, timeout: int = 120, max_bytes: int = MAX_DOWNLOAD_BYTES) -> None:
    safe_url = _require_https_url(url, "download URL")
    req = urllib.request.Request(safe_url, headers=_http_headers(github=False))
    total = 0
    try:
        with _urlopen_with_retry(req, timeout=timeout) as resp, dest.open("wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RuntimeError(f"download from {safe_url} exceeds max size ({max_bytes} bytes)")
                out.write(chunk)
    except Exception:
        dest.unlink(missing_ok=True)
        raise


def _parse_checksum_text(text: str, asset_name: str) -> str | None:
    """Parse a published SHA-256 digest matching exact basename `asset_name`."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if len(lines) == 1:
        parts = lines[0].split()
        if len(parts) == 1 and _SHA256_RE.match(parts[0]):
            return parts[0].lower()
    bsd_re = re.compile(r"^SHA256\s*\((.+?)\)\s*=\s*([0-9a-fA-F]{64})$")
    for line in lines:
        m = bsd_re.match(line)
        if m:
            fname = Path(m.group(1).strip()).name
            if fname == asset_name:
                return m.group(2).lower()
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and _SHA256_RE.match(parts[0]):
            fname = Path(parts[1].lstrip("*").strip()).name
            if fname == asset_name:
                return parts[0].lower()
    return None


def fetch_latest(name: str, spec: dict[str, str]) -> dict[str, Any]:
    """Resolve latest upstream release metadata and fail-closed SHA-256 digest."""
    source = spec["source"]
    if source == "github":
        repo = spec["repo"]
        data = _http_json(f"https://api.github.com/repos/{repo}/releases/latest", github=True)
        tag = str(data.get("tag_name") or "").strip()
        if not tag:
            raise RuntimeError(f"missing tag_name in GitHub release for {name}")
        assets = data.get("assets") or []
        pattern = re.compile(spec["asset_regex"])
        matched: dict[str, Any] | None = None
        for asset in assets:
            aname = str(asset.get("name") or "")
            if pattern.search(aname):
                matched = asset
                break
        if matched is None:
            raise RuntimeError(f"no release asset matching {spec['asset_regex']!r} for {name} ({tag})")
        asset_name = str(matched.get("name") or "")
        dl_url = str(matched.get("browser_download_url") or "").strip()
        if not dl_url:
            raise RuntimeError(f"missing download URL for {name} asset {asset_name}")
        dl_url = _require_https_url(dl_url, f"{name} download URL")

        sha: str | None = None
        raw_digest = str(matched.get("digest") or "").strip()
        if raw_digest.lower().startswith("sha256:"):
            cand = raw_digest[7:].strip()
            if _SHA256_RE.match(cand):
                sha = cand.lower()
        elif _SHA256_RE.match(raw_digest):
            sha = raw_digest.lower()

        if not sha:
            checksum_names = {
                *_CHECKSUM_ASSET_NAMES,
                f"{asset_name}.sha256",
                f"{asset_name}.sha256sum",
            }
            for asset in assets:
                aname = str(asset.get("name") or "")
                ck_url = str(asset.get("browser_download_url") or "").strip()
                if aname in checksum_names and ck_url:
                    try:
                        safe_ck_url = _require_https_url(ck_url, f"{name} checksum URL")
                        ck_text = _http_text(safe_ck_url, github=False)
                        parsed = _parse_checksum_text(ck_text, asset_name)
                        if parsed:
                            sha = parsed
                            break
                    except Exception as exc:
                        print(f"[WARN] failed to fetch checksum {aname} for {name}: {exc}", file=sys.stderr)
                        continue

        if not sha or not _SHA256_RE.match(sha):
            raise RuntimeError(f"missing published SHA-256 for {name} ({tag})")

        return {
            "version": tag,
            "url": dl_url,
            "sha256": sha.lower(),
            "asset_name": asset_name,
            "release_notes": str(data.get("body") or ""),
            "release_url": str(data.get("html_url") or ""),
            "published_at": str(data.get("published_at") or ""),
        }

    if source == "anomaly":
        data = _http_json(spec["url"], github=False)
        rel = data.get("release")
        if not isinstance(rel, dict):
            raise RuntimeError(f"missing 'release' object in Anomaly manifest for {name}")
        version = str(rel.get("version") or "").strip()
        targets = rel.get("targets")
        if not version or not isinstance(targets, dict):
            raise RuntimeError(f"invalid Anomaly manifest structure for {name}")
        target = targets.get(spec["target_key"])
        if not isinstance(target, dict):
            raise RuntimeError(f"missing Anomaly target {spec['target_key']!r} for {name}")
        dl_url = str(target.get("url") or "").strip()
        if not dl_url:
            raise RuntimeError(f"missing Anomaly download URL for {name}")
        if dl_url.startswith("/"):
            dl_url = f"https://anoma.ly{dl_url}"
        dl_url = _require_https_url(dl_url, f"{name} Anomaly download URL")
        sha = str(target.get("sha256") or "").strip().lower()
        if not _SHA256_RE.match(sha):
            raise RuntimeError(f"missing published SHA-256 for {name} ({version})")
        return {
            "version": version,
            "url": dl_url,
            "sha256": sha,
            "asset_name": dl_url.rsplit("/", 1)[-1],
            "release_notes": str(rel.get("notes") or rel.get("changelog") or ""),
            "release_url": str(rel.get("url") or spec["url"]),
            "published_at": str(rel.get("published_at") or rel.get("date") or ""),
        }

    raise RuntimeError(f"unsupported source {source!r} for {name}")


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> None:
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


def _safe_extract_tar(tf: tarfile.TarFile, dest: Path) -> None:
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


def _verify_sha256(archive: Path, expected: str) -> str:
    h = hashlib.sha256()
    with archive.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected.lower():
        raise RuntimeError(f"SHA-256 mismatch: expected {expected.lower()}, got {actual}")
    return actual


def _blood_browser_wrapper() -> Path:
    live = HOME / ".local/bin/blood-browser"
    if live.is_file() and os.access(live, os.X_OK):
        return live
    return REPO_DIR / "bin/blood-browser"


def _run_cmd(
    cmd: list[str],
    *,
    inp: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=inp,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def smoke_test_staged(name: str, staged_bin: Path) -> tuple[bool, str]:
    """Run functional smoke tests on a staged binary before overwriting live target."""
    try:
        os.chmod(staged_bin, 0o755)
    except OSError as exc:
        return False, f"chmod failed: {exc}"

    try:
        if name == "blood-browser":
            wrapper = _blood_browser_wrapper()
            if not wrapper.is_file():
                return False, f"blood-browser wrapper missing: {wrapper}"
            env = {**os.environ, "BLOOD_BROWSER_BIN": str(staged_bin)}
            r1 = _run_cmd([str(wrapper), "--no-net", "--sandbox-info"], env=env, timeout=20)
            if r1.returncode != 0 or "sandbox=bwrap" not in r1.stdout:
                return False, f"sandbox-info failed (rc={r1.returncode}): {(r1.stderr or r1.stdout).strip()[:200]}"
            if "binary=" in r1.stdout and str(staged_bin) not in r1.stdout and str(staged_bin.resolve()) not in r1.stdout:
                return False, f"wrapper ignored BLOOD_BROWSER_BIN: {r1.stdout.strip()[:200]}"

            r2 = _run_cmd(
                [str(wrapper), "--no-net", "markdown", "--html", "<h1>smoke</h1><p>ok</p>"],
                env=env,
                timeout=25,
            )
            if r2.returncode != 0 or "smoke" not in r2.stdout.lower():
                return False, f"markdown smoke failed (rc={r2.returncode}): {(r2.stderr or r2.stdout).strip()[:200]}"

            with tempfile.TemporaryDirectory() as td:
                out_png = Path(td) / "out.png"
                r3 = _run_cmd(
                    [str(wrapper), "--no-net", "screenshot", "--html", "<h1>ok</h1>", "-o", str(out_png)],
                    env=env,
                    timeout=30,
                )
                if r3.returncode != 0 or not out_png.is_file() or not out_png.read_bytes().startswith(b"\x89PNG"):
                    return False, f"screenshot smoke failed (rc={r3.returncode}): {(r3.stderr or r3.stdout).strip()[:200]}"
            return True, "blood-browser bwrap+markdown+screenshot ok"

        # Common --version check for all remaining CLIs
        rv = _run_cmd([str(staged_bin), "--version"], timeout=15)
        if rv.returncode != 0:
            return False, f"--version failed (rc={rv.returncode}): {(rv.stderr or rv.stdout).strip()[:200]}"

        if name == "uq":
            r1 = _run_cmd([str(staged_bin), ".a.b[1]"], inp="a:\n  b: [1, 2]\n", timeout=15)
            if r1.returncode != 0 or r1.stdout.strip() != "2":
                return False, f"uq YAML smoke failed (rc={r1.returncode}, out={r1.stdout!r})"
            r2 = _run_cmd([str(staged_bin), "-p", "json", ".x"], inp='{"x":7}\n', timeout=15)
            if r2.returncode != 0 or r2.stdout.strip() != "7":
                return False, f"uq JSON smoke failed (rc={r2.returncode}, out={r2.stdout!r})"
        elif name == "bgrep":
            with tempfile.TemporaryDirectory() as td:
                f = Path(td) / "sample.txt"
                f.write_text("alpha\nneedle_match\nomega\n", encoding="utf-8")
                r = _run_cmd([str(staged_bin), "needle", str(f)], timeout=15)
                if r.returncode != 0 or "needle" not in r.stdout:
                    return False, f"bgrep search smoke failed (rc={r.returncode}, out={r.stdout!r})"
        elif name == "bfd":
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "smoke.txt").write_text("ok\n", encoding="utf-8")
                r = _run_cmd([str(staged_bin), "-t", "f", ".", td], timeout=15)
                if r.returncode != 0 or "smoke.txt" not in r.stdout:
                    return False, f"bfd find smoke failed (rc={r.returncode}, out={r.stdout!r})"
        elif name == "bjq":
            r = _run_cmd([str(staged_bin), ".a"], inp='{"a":42}\n', timeout=15)
            if r.returncode != 0 or r.stdout.strip() != "42":
                return False, f"bjq JSON smoke failed (rc={r.returncode}, out={r.stdout!r})"
        elif name == "bdu":
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "smoke.txt").write_text("data\n", encoding="utf-8")
                r = _run_cmd([str(staged_bin), "-s", td], timeout=15)
                if r.returncode != 0 or not r.stdout.strip():
                    return False, f"bdu usage smoke failed (rc={r.returncode}, out={r.stdout!r})"
        elif name == "rtk":
            r = _run_cmd([str(staged_bin), "gain", "--help"], timeout=15)
            if r.returncode != 0:
                return False, f"rtk gain --help failed (rc={r.returncode})"
        elif name in ("ast-grep", "sccache", "mold"):
            pass
        return True, f"{name} smoke ok"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"smoke test exception: {exc}"


def target_path(name: str, kind: str) -> Path:
    if kind == "gzip-libexec":
        return HOME / ".local/libexec" / name / name
    if kind == "mold":
        return HOME / ".local/opt/mold"
    return HOME / ".local/bin" / name


def target_binary_path(name: str, kind: str) -> Path:
    if kind == "mold":
        return HOME / ".local/opt/mold/bin/mold"
    return target_path(name, kind)


def _install_atomic_binary(staged_bin: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_file() and not dst.is_symlink():
        _copy_atomic(dst, dst.with_name(f"{dst.name}.prev"))
    _copy_atomic(staged_bin, dst, mode=0o755)


def _install_atomic_mold(staged_root: Path, opt_mold: Path, bin_dir: Path) -> None:
    opt_mold.parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex[:8]
    staging = opt_mold.parent / f".mold.staging.{os.getpid()}.{token}"
    prev = opt_mold.with_name("mold.prev")
    prev_old = opt_mold.parent / f".mold.prev_old.{os.getpid()}.{token}"
    moved_prev = False
    moved_cur = False
    try:
        shutil.copytree(staged_root, staging, symlinks=True)
        if prev.exists() or prev.is_symlink():
            os.replace(prev, prev_old)
            moved_prev = True
        if opt_mold.exists() or opt_mold.is_symlink():
            os.replace(opt_mold, prev)
            moved_cur = True
        try:
            os.replace(staging, opt_mold)
        except Exception:
            if moved_cur and (prev.exists() or prev.is_symlink()):
                os.replace(prev, opt_mold)
                moved_cur = False
            if moved_prev and (prev_old.exists() or prev_old.is_symlink()):
                os.replace(prev_old, prev)
                moved_prev = False
            raise
        for link_name in ("mold", "ld.mold"):
            _atomic_symlink(opt_mold / "bin" / link_name, bin_dir / link_name)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if moved_prev and (prev_old.exists() or prev_old.is_symlink()):
            if prev_old.is_dir() and not prev_old.is_symlink():
                shutil.rmtree(prev_old, ignore_errors=True)
            else:
                prev_old.unlink(missing_ok=True)


def rollback_tool(name: str, state: dict[str, Any] | None = None) -> dict[str, Any]:
    """Atomically restore `<tool>.prev` backup and record rollback in state."""
    if name not in TOOLS:
        raise ValueError(f"unknown tool: {name}")
    kind = TOOLS[name]["kind"]
    st = load_state() if state is None else state
    bin_dir = HOME / ".local/bin"

    if kind == "mold":
        opt_mold = target_path(name, kind)
        prev = opt_mold.with_name("mold.prev")
        if not prev.is_dir():
            raise FileNotFoundError(f"no backup found at {prev}")
        # Verify both prev/'bin'/'mold' and prev/'bin'/'ld.mold' exist before swapping anything.
        if not (prev / "bin" / "mold").exists() or not (prev / "bin" / "ld.mold").exists():
            raise FileNotFoundError(f"incomplete backup at {prev}: missing bin/mold or bin/ld.mold")
        bin_dir.mkdir(parents=True, exist_ok=True)
        token = uuid.uuid4().hex[:8]
        curr_tmp = opt_mold.parent / f".mold.rollback_cur.{os.getpid()}.{token}"
        moved_cur = False
        staged_links: list[Path] = []
        try:
            # Stage temporary symlinks pointing to opt_mold/bin/link_name BEFORE calling os.replace(opt_mold, curr_tmp).
            for link_name in ("mold", "ld.mold"):
                tmp_link = bin_dir / f".{link_name}.rollback.{os.getpid()}.{token}"
                if tmp_link.is_symlink() or tmp_link.exists():
                    tmp_link.unlink()
                tmp_link.symlink_to(opt_mold / "bin" / link_name)
                staged_links.append(tmp_link)
            if opt_mold.exists() or opt_mold.is_symlink():
                os.replace(opt_mold, curr_tmp)
                moved_cur = True
            try:
                os.replace(prev, opt_mold)
            except Exception:
                if moved_cur and curr_tmp.exists():
                    os.replace(curr_tmp, opt_mold)
                    moved_cur = False
                raise
            # After os.replace(prev, opt_mold), verify restored dir and swap symlinks atomically.
            # On any error after prev -> opt_mold succeeds, move opt_mold back to prev FIRST so
            # os.replace(curr_tmp, opt_mold) never fails with ENOTEMPTY and loses curr_tmp.
            try:
                if not (opt_mold / "bin" / "mold").exists() or not (opt_mold / "bin" / "ld.mold").exists():
                    raise FileNotFoundError(f"restored mold missing bin/mold or bin/ld.mold at {opt_mold}")
                # Atomically os.replace staged temp symlinks into bin_dir/link_name BEFORE moving curr_tmp -> prev.
                for tmp_link, link_name in zip(staged_links, ("mold", "ld.mold")):
                    os.replace(tmp_link, bin_dir / link_name)
                staged_links.clear()
            except Exception:
                try:
                    if opt_mold.exists() or opt_mold.is_symlink():
                        os.replace(opt_mold, prev)
                finally:
                    if moved_cur and curr_tmp.exists():
                        os.replace(curr_tmp, opt_mold)
                        moved_cur = False
                raise
            # Symmetric swap: preserve previous active dir as mold.prev so repeated rollbacks stay idempotent.
            if moved_cur and curr_tmp.exists():
                os.replace(curr_tmp, prev)
                moved_cur = False
        finally:
            # Unlink any leftover staged temp symlinks.
            for tmp_link in staged_links:
                try:
                    if tmp_link.is_symlink() or tmp_link.exists():
                        tmp_link.unlink()
                except OSError:
                    pass
            # Clean up curr_tmp if still moved_cur.
            if moved_cur and curr_tmp.exists():
                if curr_tmp.is_dir() and not curr_tmp.is_symlink():
                    shutil.rmtree(curr_tmp, ignore_errors=True)
                else:
                    curr_tmp.unlink(missing_ok=True)
    else:
        dst = target_path(name, kind)
        prev = dst.with_name(f"{dst.name}.prev")
        if not prev.is_file():
            raise FileNotFoundError(f"no backup found at {prev}")
        _copy_atomic(prev, dst, mode=0o755)

    tools_map = st.setdefault("tools", {})
    entry = dict(tools_map.get(name) or {})
    if entry.get("prev_version"):
        entry["version"] = entry["prev_version"]
    if entry.get("prev_sha256"):
        entry["sha256"] = entry["prev_sha256"]
    entry["status"] = "rolled_back"
    entry["updated_at"] = _now_iso()
    tools_map[name] = entry
    save_state(st)
    write_adaptations_md(st)
    return {"tool": name, "status": "rolled_back", "version": entry.get("version", "")}


def _read_apply_config_pins(apply_path: Path) -> dict[str, dict[str, str]]:
    """Safely parse DEVTOOL_RELEASES and DEVTOOL_SHA256 from scripts/apply-config.py."""
    if not apply_path.is_file():
        return {}
    tree = ast.parse(apply_path.read_text(encoding="utf-8"), filename=str(apply_path))
    releases: dict[str, tuple[str, str]] = {}
    shas: dict[str, str] = {}
    for node in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_node = node.value
        if target_name == "DEVTOOL_RELEASES" and value_node is not None:
            val = ast.literal_eval(value_node)
            if isinstance(val, dict):
                releases = val
        elif target_name == "DEVTOOL_SHA256" and value_node is not None:
            val = ast.literal_eval(value_node)
            if isinstance(val, dict):
                shas = {str(k): str(v).lower() for k, v in val.items()}
    out: dict[str, dict[str, str]] = {}
    for name, pair in releases.items():
        if isinstance(pair, (tuple, list)) and len(pair) >= 2:
            out[str(name)] = {
                "url": str(pair[0]),
                "kind": str(pair[1]),
                "sha256": shas.get(str(name), ""),
            }
    return out


def capture_cli_flags(name: str, bin_path: Path) -> list[str]:
    """Capture sorted unique `--flag` options exposed by a tool's help output."""
    if not bin_path.is_file():
        return []
    flags: set[str] = set()
    if name == "blood-browser":
        wrapper = _blood_browser_wrapper()
        if not wrapper.is_file():
            return []
        env = {**os.environ, "BLOOD_BROWSER_BIN": str(bin_path)}
        subcmds = (["--help"], ["serve", "--help"], ["agent", "--help"], ["run", "--help"], ["mcp", "--help"])
        for sub in subcmds:
            try:
                res = _run_cmd([str(wrapper), "--no-net", *sub], env=env, timeout=15)
                flags.update(_CLI_FLAG_RE.findall((res.stdout or "") + "\n" + (res.stderr or "")))
            except (OSError, subprocess.TimeoutExpired):
                continue
        return sorted(flags)

    if name in ("uq", "bgrep", "bfd", "bjq", "bdu"):
        try:
            res = _run_cmd([str(bin_path), "--help"], timeout=15)
            flags.update(_CLI_FLAG_RE.findall((res.stdout or "") + "\n" + (res.stderr or "")))
        except (OSError, subprocess.TimeoutExpired):
            pass
        return sorted(flags)

    return []


def _make_alert(
    *,
    tool: str,
    version: str,
    kind: str,
    severity: str,
    summary: str,
    details: Any = None,
) -> dict[str, Any]:
    return {
        "id": f"{tool}:{version}:{kind}",
        "tool": tool,
        "version": version,
        "kind": kind,
        "severity": severity,
        "summary": summary,
        "details": details if details is not None else {},
        "ts": _now_iso(),
        "acked": False,
    }


def detect_adaptations(
    name: str,
    old_entry: dict[str, Any] | None,
    new_version: str,
    new_flags: list[str],
    release_notes: str,
) -> list[dict[str, Any]]:
    """Detect CLI flag drift and release-notes adaptation triggers."""
    alerts: list[dict[str, Any]] = []
    old_flags = list((old_entry or {}).get("flags") or [])
    if old_flags:
        old_set = set(old_flags)
        new_set = set(new_flags)
        added = sorted(new_set - old_set)
        removed = sorted(old_set - new_set)

        if name == "blood-browser":
            sensitive_added = [f for f in added if _BLOOD_BROWSER_SENSITIVE_RE.search(f)]
            removed_wrapper = sorted(_BLOOD_BROWSER_WRAPPER_FLAGS & set(removed))
            other_added = [f for f in added if f not in sensitive_added]
            other_removed = [f for f in removed if f not in removed_wrapper]
            if sensitive_added:
                alerts.append(
                    _make_alert(
                        tool=name,
                        version=new_version,
                        kind="new_sensitive_flags",
                        severity="high",
                        summary=f"blood-browser {new_version} added sandbox-sensitive flags: {', '.join(sensitive_added)}",
                        details={"added": sensitive_added},
                    )
                )
            if removed_wrapper:
                alerts.append(
                    _make_alert(
                        tool=name,
                        version=new_version,
                        kind="wrapper_flag_removed",
                        severity="high",
                        summary=f"blood-browser {new_version} removed wrapper-marshalled flags: {', '.join(removed_wrapper)}",
                        details={"removed": removed_wrapper},
                    )
                )
            if other_added or other_removed:
                alerts.append(
                    _make_alert(
                        tool=name,
                        version=new_version,
                        kind="cli_flags_changed",
                        severity="info",
                        summary=f"blood-browser {new_version} CLI flags changed (+{len(other_added)}/-{len(other_removed)})",
                        details={"added": other_added, "removed": other_removed},
                    )
                )
        elif added or removed:
            alerts.append(
                _make_alert(
                    tool=name,
                    version=new_version,
                    kind="cli_flags_changed",
                    severity="info",
                    summary=f"{name} {new_version} CLI flags changed (+{len(added)}/-{len(removed)})",
                    details={"added": added, "removed": removed},
                )
            )

    if release_notes:
        hits = sorted({m.group(1).lower() for m in _RELEASE_NOTES_RE.finditer(release_notes)})
        if hits:
            sev = "high" if any(h in _RELEASE_NOTES_HIGH_SET for h in hits) else "medium"
            alerts.append(
                _make_alert(
                    tool=name,
                    version=new_version,
                    kind="release_notes_keyword",
                    severity=sev,
                    summary=f"{name} {new_version} release notes mention: {', '.join(hits)}",
                    details={"keywords": hits},
                )
            )
    return alerts


def check_watched_repos(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Watch upstream ecosystem milestones (e.g. anomalyco/blood) and alert once per tag."""
    alerts: list[dict[str, Any]] = []
    watched = state.setdefault("watched", {})
    for repo in WATCHED_REPOS:
        try:
            data = _http_json(f"https://api.github.com/repos/{repo}/releases/latest", github=True)
        except Exception:
            continue
        tag = str(data.get("tag_name") or "").strip()
        if not tag:
            continue
        notes = str(data.get("body") or "")
        url = str(data.get("html_url") or "")
        prev_tag = str((watched.get(repo) or {}).get("last_tag") or "")
        watched[repo] = {"last_tag": tag, "checked_at": _now_iso(), "url": url}
        if tag != prev_tag:
            tag_hit = bool(_WATCH_TAG_RE.match(tag))
            notes_hits = sorted({m.group(1).lower() for m in _WATCH_NOTES_RE.finditer(notes)})
            if tag_hit or notes_hits:
                reason = f"milestone tag {tag}" if tag_hit else f"notes mention {', '.join(notes_hits)}"
                alerts.append(
                    _make_alert(
                        tool=repo,
                        version=tag,
                        kind="watched_repo_milestone",
                        severity="medium",
                        summary=f"{repo} released {tag} ({reason}) — re-evaluate Blood ecosystem integration",
                        details={"repo": repo, "tag": tag, "url": url, "keywords": notes_hits},
                    )
                )
    return alerts


def _find_dict_span(text: str, var_name: str) -> tuple[int, int]:
    tree = ast.parse(text)
    for node in tree.body:
        tname: str | None = None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            tname = node.target.id
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tname = node.targets[0].id
        if tname == var_name and node.lineno is not None and node.end_lineno is not None:
            return node.lineno - 1, node.end_lineno
    raise RuntimeError(f"could not locate {var_name} in apply-config.py")


def patch_apply_config_pins(apply_path: Path, updates: dict[str, dict[str, Any]]) -> bool:
    """Update DEVTOOL_RELEASES URLs and DEVTOOL_SHA256 digests in apply-config.py cleanly."""
    if not updates:
        return False
    orig_text = apply_path.read_text(encoding="utf-8")
    lines = orig_text.splitlines(keepends=True)

    # 1) Patch DEVTOOL_RELEASES
    r_start, r_end = _find_dict_span("".join(lines), "DEVTOOL_RELEASES")
    rel_block = "".join(lines[r_start:r_end])
    for name, info in updates.items():
        new_url = str(info.get("url") or "").strip()
        if not new_url:
            continue
        pat_multi = re.compile(rf'("{re.escape(name)}"\s*:\s*\(\s*\n\s*")([^"]+)(")')
        pat_inline = re.compile(rf'("{re.escape(name)}"\s*:\s*\(\s*")([^"]+)(")')
        if pat_multi.search(rel_block):
            rel_block = pat_multi.sub(lambda m: f"{m.group(1)}{new_url}{m.group(3)}", rel_block, count=1)
        elif pat_inline.search(rel_block):
            rel_block = pat_inline.sub(lambda m: f"{m.group(1)}{new_url}{m.group(3)}", rel_block, count=1)
    lines[r_start:r_end] = rel_block.splitlines(keepends=True)

    # 2) Patch or insert into DEVTOOL_SHA256
    s_start, s_end = _find_dict_span("".join(lines), "DEVTOOL_SHA256")
    sha_block = "".join(lines[s_start:s_end])
    for name, info in updates.items():
        new_sha = str(info.get("sha256") or "").strip().lower()
        if not _SHA256_RE.match(new_sha):
            continue
        pat_sha = re.compile(rf'("{re.escape(name)}"\s*:\s*")([0-9a-fA-F]{{64}})(")')
        if pat_sha.search(sha_block):
            sha_block = pat_sha.sub(lambda m: f"{m.group(1)}{new_sha}{m.group(3)}", sha_block, count=1)
        else:
            close_idx = sha_block.rfind("}")
            if close_idx < 0:
                raise RuntimeError("malformed DEVTOOL_SHA256 block")
            prefix = sha_block[:close_idx]
            if prefix and not prefix.endswith("\n"):
                prefix += "\n"
            sha_block = f'{prefix}    "{name}": "{new_sha}",\n{sha_block[close_idx:]}'
    lines[s_start:s_end] = sha_block.splitlines(keepends=True)

    new_text = "".join(lines)
    if new_text == orig_text:
        return False

    compile(new_text, str(apply_path), "exec")
    mode = stat.S_IMODE(apply_path.stat().st_mode)
    _write_bytes_atomic(apply_path, new_text.encode("utf-8"), mode=mode)
    return True


def _sync_lock_path() -> Path:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and Path(xdg).is_dir():
        return Path(xdg) / "ai-config-sync.lock"
    return Path(f"/tmp/ai-config-sync-{os.getuid()}.lock")


def sync_repo_pins(updates: dict[str, dict[str, Any]], *, quiet: bool = False) -> dict[str, Any]:
    """Flock-guarded auto-bump of scripts/apply-config.py pins, tested, committed & pushed."""
    if not updates:
        return {"status": "unchanged"}
    lock_path = _sync_lock_path()
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        if (REPO_DIR / ".git/index.lock").exists():
            return {"status": "skipped_git_lock"}
        st = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if st.returncode != 0:
            return {"status": "skipped_git_error", "detail": st.stderr.strip()}
        if st.stdout.strip():
            return {"status": "skipped_dirty_repo"}

        orig_bytes = APPLY_CONFIG_PATH.read_bytes()
        orig_mode = stat.S_IMODE(APPLY_CONFIG_PATH.stat().st_mode)
        changed = patch_apply_config_pins(APPLY_CONFIG_PATH, updates)
        if not changed:
            return {"status": "unchanged"}

        test_cmd = [
            sys.executable,
            "-m",
            "unittest",
            "tests/test_blood_browser_wrapper.py",
            "tests/test_devtools_updater.py",
        ]
        test_res = subprocess.run(
            test_cmd,
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=DEVTOOLS_TEST_TIMEOUT_S,
            check=False,
        )
        if test_res.returncode != 0:
            _write_bytes_atomic(APPLY_CONFIG_PATH, orig_bytes, mode=orig_mode)
            return {
                "status": "reverted_tests_failed",
                "detail": (test_res.stderr or test_res.stdout).strip()[-400:],
            }

        bumps = ", ".join(
            f"{k}={v.get('version', 'pinned')}" for k, v in sorted(updates.items())
        )
        commit_msg = f"chore(devtools): auto-bump {bumps}"
        add_res = subprocess.run(
            ["git", "add", "--", "scripts/apply-config.py"],
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if add_res.returncode != 0:
            _write_bytes_atomic(APPLY_CONFIG_PATH, orig_bytes, mode=orig_mode)
            return {"status": "git_add_failed", "detail": add_res.stderr.strip()}

        commit_res = subprocess.run(
            ["git", "commit", "-m", commit_msg, "--", "scripts/apply-config.py"],
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if commit_res.returncode != 0:
            return {"status": "git_commit_failed", "detail": (commit_res.stderr or commit_res.stdout).strip()}

        push_res = subprocess.run(
            ["git", "push"],
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=DEVTOOLS_PUSH_TIMEOUT_S,
            check=False,
        )
        if push_res.returncode != 0:
            return {
                "status": "committed_push_failed",
                "commit_msg": commit_msg,
                "detail": (push_res.stderr or push_res.stdout).strip()[-400:],
            }
        if not quiet:
            print(f"[SYNC-PINS] committed & pushed: {commit_msg}")
        return {"status": "synced", "commit_msg": commit_msg}
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def load_state() -> dict[str, Any]:
    if STATE_FILE.is_file():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("schema_version", 1)
                data.setdefault("tools", {})
                data.setdefault("watched", {})
                data.setdefault("alerts", [])
                data.setdefault("notified_alert_ids", [])
                return data
        except Exception:
            pass
    return {
        "schema_version": 1,
        "last_run": "",
        "tools": {},
        "watched": {},
        "alerts": [],
        "notified_alert_ids": [],
    }


def save_state(state: dict[str, Any]) -> None:
    payload = (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _write_bytes_atomic(STATE_FILE, payload, mode=0o600)


def _merge_alerts(state: dict[str, Any], new_alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    existing = state.setdefault("alerts", [])
    existing_ids = {str(a.get("id") or "") for a in existing}
    added: list[dict[str, Any]] = []
    for alert in new_alerts:
        aid = str(alert.get("id") or "")
        if aid and aid in existing_ids:
            continue
        existing.append(alert)
        if aid:
            existing_ids.add(aid)
        added.append(alert)
    return added


def write_adaptations_md(state: dict[str, Any]) -> None:
    lines = [
        "# ai-config Devtools Status & Adaptation Radar",
        "",
        f"- **Last run:** `{state.get('last_run') or 'never'}`",
        "",
        "## Installed Tools",
        "",
        "| Tool | Version | Status | SHA-256 (prefix) | Flags |",
        "|------|---------|--------|------------------|-------|",
    ]
    tools_map = state.get("tools") or {}
    for name in TOOLS:
        entry = tools_map.get(name) or {}
        ver = entry.get("version") or "-"
        st = entry.get("status") or "unknown"
        sha = (entry.get("sha256") or "")[:12] or "-"
        nflags = len(entry.get("flags") or [])
        lines.append(f"| `{name}` | `{ver}` | `{st}` | `{sha}` | {nflags} |")

    watched = state.get("watched") or {}
    if watched:
        lines.extend(["", "## Watched Upstream Milestones", ""])
        for repo, info in sorted(watched.items()):
            lines.append(f"- `{repo}`: `{info.get('last_tag', '-')}` (checked `{info.get('checked_at', '-')}`)")

    unacked = [a for a in (state.get("alerts") or []) if not a.get("acked")]
    lines.extend(["", f"## Active Alerts ({len(unacked)})", ""])
    if not unacked:
        lines.append("No unread adaptation alerts.")
    else:
        for a in unacked:
            lines.append(f"- **[{str(a.get('severity', 'info')).upper()}]** `{a.get('tool')}` (`{a.get('kind')}`): {a.get('summary')}")
        lines.extend(
            [
                "",
                "Acknowledge after reviewing: `ai-config-update-devtools --ack-alerts`",
                "Rollback any tool: `ai-config-update-devtools --rollback <tool>`",
            ]
        )
    lines.append("")
    _write_bytes_atomic(ADAPT_MD, "\n".join(lines).encode("utf-8"), mode=0o600)


def send_notifications(state: dict[str, Any]) -> int:
    notify_bin = shutil.which("notify-send")
    if not notify_bin:
        return 0
    notified = set(state.setdefault("notified_alert_ids", []))
    sent = 0
    for alert in state.get("alerts") or []:
        aid = str(alert.get("id") or "")
        if alert.get("acked") or (aid and aid in notified):
            continue
        sev = str(alert.get("severity") or "info").lower()
        urgency = "critical" if sev == "high" else ("normal" if sev == "medium" else "low")
        try:
            subprocess.run(
                [notify_bin, "-u", urgency, "ai-config devtools", str(alert.get("summary") or aid)],
                capture_output=True,
                timeout=10,
                check=False,
            )
            if aid:
                state["notified_alert_ids"].append(aid)
                notified.add(aid)
            sent += 1
        except (OSError, subprocess.TimeoutExpired):
            continue
    return sent


def _extract_staged_binary(name: str, kind: str, archive: Path, extract_dir: Path) -> tuple[Path, Path | None]:
    """Extract archive safely and return `(staged_bin, staged_root_for_mold)`."""
    if kind == "gzip-libexec":
        raw_bin = extract_dir / name
        with gzip.open(archive, "rb") as gz, raw_bin.open("wb") as out:
            shutil.copyfileobj(gz, out)
        return raw_bin, None
    if kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            _safe_extract_zip(zf, extract_dir)
    else:
        with tarfile.open(archive, "r:gz") as tf:
            _safe_extract_tar(tf, extract_dir)

    if kind == "mold":
        roots = [p for p in extract_dir.iterdir() if p.is_dir()]
        if not roots:
            raise RuntimeError("unexpected mold archive layout")
        staged_bin = roots[0] / "bin" / "mold"
        if not staged_bin.is_file():
            raise RuntimeError("binary 'bin/mold' not found in mold archive")
        return staged_bin, roots[0]

    matches = [p for p in extract_dir.rglob(name) if p.is_file()]
    if not matches:
        raise RuntimeError(f"binary '{name}' not found in archive")
    return matches[0], None


def update_tool(
    name: str,
    spec: dict[str, str],
    state: dict[str, Any],
    pins: dict[str, dict[str, str]],
    *,
    check_only: bool = False,
    prefetched_latest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Check and (unless check_only) stage, smoke-test, and atomically install one tool."""
    kind = spec["kind"]
    bin_path = target_binary_path(name, kind)
    bin_exists = bin_path.is_file() and os.access(bin_path, os.X_OK)
    old_entry = dict((state.get("tools") or {}).get(name) or {})

    if prefetched_latest is not None:
        latest = prefetched_latest
    else:
        try:
            latest = fetch_latest(name, spec)
        except Exception as exc:
            return {"tool": name, "status": "fetch_error", "error": str(exc)}

    latest_sha = latest["sha256"]
    latest_ver = latest["version"]
    latest_url = latest["url"]
    pin = pins.get(name) or {}

    state_sha = str(old_entry.get("sha256") or "").lower()
    needs_update = False
    is_baseline = False
    if not bin_exists:
        needs_update = True
    elif state_sha:
        needs_update = state_sha != latest_sha
    else:
        pinned_sha = str(pin.get("sha256") or "").lower()
        pinned_url = str(pin.get("url") or "")
        if pinned_sha and pinned_sha == latest_sha:
            is_baseline = True
        elif not pinned_sha and pinned_url == latest_url:
            is_baseline = True
        else:
            needs_update = True

    if is_baseline:
        if old_entry.get("sha256", "").lower() == latest_sha and old_entry.get("flags"):
            flags = list(old_entry["flags"])
        else:
            flags = capture_cli_flags(name, bin_path)
        state.setdefault("tools", {})[name] = {
            "version": latest_ver,
            "sha256": latest_sha,
            "url": latest_url,
            "flags": flags,
            "status": "up_to_date",
            "updated_at": _now_iso(),
        }
        return {
            "tool": name,
            "status": "baseline",
            "version": latest_ver,
            "sha256": latest_sha,
            "url": latest_url,
            "pin_needed": (pin.get("url") != latest_url or pin.get("sha256", "").lower() != latest_sha),
        }

    if not needs_update:
        if not old_entry.get("flags"):
            old_entry["flags"] = capture_cli_flags(name, bin_path)
        old_entry["status"] = "up_to_date"
        state.setdefault("tools", {})[name] = old_entry
        return {
            "tool": name,
            "status": "up_to_date",
            "version": latest_ver,
            "sha256": latest_sha,
            "url": latest_url,
            "pin_needed": (pin.get("url") != latest_url or pin.get("sha256", "").lower() != latest_sha),
        }

    if check_only:
        alerts = detect_adaptations(name, old_entry if old_entry else None, latest_ver, list(old_entry.get("flags") or []), latest.get("release_notes", ""))
        _merge_alerts(state, alerts)
        return {
            "tool": name,
            "status": "update_available",
            "from_version": old_entry.get("version") or "unknown",
            "version": latest_ver,
            "sha256": latest_sha,
            "url": latest_url,
            "alerts": len(alerts),
        }

    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / (latest.get("asset_name") or "pkg")
            _download_file(latest_url, archive)
            _verify_sha256(archive, latest_sha)
            extract_dir = tmp_path / "ext"
            extract_dir.mkdir()
            staged_bin, staged_root = _extract_staged_binary(name, kind, archive, extract_dir)

            smoke_ok, smoke_detail = smoke_test_staged(name, staged_bin)
            if not smoke_ok:
                alert = _make_alert(
                    tool=name,
                    version=latest_ver,
                    kind="smoke_test_failed",
                    severity="high",
                    summary=f"Blocked upgrade of {name} -> {latest_ver}: staged smoke test failed ({smoke_detail})",
                    details={"reason": smoke_detail, "url": latest_url, "sha256": latest_sha},
                )
                _merge_alerts(state, [alert])
                entry = dict(old_entry)
                entry["status"] = "blocked_smoke_failed"
                entry["blocked_version"] = latest_ver
                entry["blocked_reason"] = smoke_detail
                entry["updated_at"] = _now_iso()
                state.setdefault("tools", {})[name] = entry
                return {
                    "tool": name,
                    "status": "blocked_smoke_failed",
                    "version": latest_ver,
                    "error": smoke_detail,
                }

            new_flags = capture_cli_flags(name, staged_bin)
            alerts = detect_adaptations(name, old_entry if old_entry else None, latest_ver, new_flags, latest.get("release_notes", ""))
            _merge_alerts(state, alerts)

            if kind == "mold":
                assert staged_root is not None
                _install_atomic_mold(staged_root, target_path(name, kind), HOME / ".local/bin")
            else:
                _install_atomic_binary(staged_bin, target_path(name, kind))

        new_entry = {
            "version": latest_ver,
            "sha256": latest_sha,
            "url": latest_url,
            "flags": new_flags,
            "status": "upgraded" if bin_exists else "installed",
            "updated_at": _now_iso(),
        }
        if old_entry.get("version"):
            new_entry["prev_version"] = old_entry["version"]
        if old_entry.get("sha256"):
            new_entry["prev_sha256"] = old_entry["sha256"]
        state.setdefault("tools", {})[name] = new_entry
        return {
            "tool": name,
            "status": new_entry["status"],
            "from_version": old_entry.get("version") or "pinned",
            "version": latest_ver,
            "sha256": latest_sha,
            "url": latest_url,
            "alerts": len(alerts),
            "pin_needed": True,
        }
    except Exception as exc:
        return {"tool": name, "status": "install_error", "version": latest_ver, "error": str(exc)}


def _select_tools(only: str | None, group: str) -> list[str]:
    if only:
        names = [x.strip() for x in only.split(",") if x.strip()]
        unknown = [x for x in names if x not in TOOLS]
        if unknown:
            raise ValueError(f"unknown tool(s): {', '.join(unknown)}")
        return names
    if group == "all":
        return list(TOOLS.keys())
    return [name for name, spec in TOOLS.items() if spec["group"] == group]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Adaptive SHA-256 devtool auto-updater, smoke-tester, and flag-drift radar for ai-config."
    )
    parser.add_argument("--only", help="Comma-separated list of tools to operate on.")
    parser.add_argument("--group", choices=("all", "blood", "core"), default="all", help="Tool group filter.")
    parser.add_argument("--check-only", action="store_true", help="Check upstream releases without installing.")
    parser.add_argument("--status", action="store_true", help="Show local state, versions, and active alerts (offline).")
    parser.add_argument("--ack-alerts", action="store_true", help="Acknowledge all unread adaptation alerts.")
    parser.add_argument("--rollback", metavar="TOOL", help="Atomically restore previous `.prev` backup for TOOL.")
    parser.add_argument("--sync-pins", action="store_true", help="Sync updated URLs & SHA-256 pins into scripts/apply-config.py, test, commit, and push.")
    parser.add_argument("--notify", action="store_true", help="Send deduplicated desktop notifications for unread alerts.")
    parser.add_argument("--quiet", action="store_true", help="Suppress routine up-to-date output.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report.")
    args = parser.parse_args(argv)

    if args.rollback:
        try:
            res = rollback_tool(args.rollback)
        except Exception as exc:
            if args.as_json:
                print(json.dumps({"error": str(exc)}))
            else:
                print(f"[ERROR] rollback {args.rollback}: {exc}", file=sys.stderr)
            return 1
        if args.as_json:
            print(json.dumps(res, indent=2))
        elif not args.quiet:
            print(f"[ROLLBACK] {args.rollback} restored ({res.get('version') or 'previous'})")
        return 0

    state = load_state()

    if args.ack_alerts:
        acked = 0
        for alert in state.get("alerts") or []:
            if not alert.get("acked"):
                alert["acked"] = True
                acked += 1
        save_state(state)
        write_adaptations_md(state)
        if args.as_json:
            print(json.dumps({"acked": acked}))
        elif not args.quiet:
            print(f"[ACK] acknowledged {acked} alert(s)")
        return 0

    if args.status:
        unacked = [a for a in (state.get("alerts") or []) if not a.get("acked")]
        payload = {
            "last_run": state.get("last_run"),
            "tools": state.get("tools"),
            "watched": state.get("watched"),
            "unread_alerts": unacked,
        }
        if args.as_json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Last run: {state.get('last_run') or 'never'}")
            for name in TOOLS:
                entry = (state.get("tools") or {}).get(name) or {}
                print(
                    f"  {name:14s}  {str(entry.get('version') or '-'):12s}  "
                    f"{str(entry.get('status') or 'untracked'):20s}  flags={len(entry.get('flags') or [])}"
                )
            if state.get("watched"):
                print("Watched:")
                for repo, info in sorted(state["watched"].items()):
                    print(f"  {repo}: {info.get('last_tag', '-')}")
            print(f"Unread alerts: {len(unacked)}")
            for a in unacked:
                print(f"  [{str(a.get('severity', 'info')).upper()}] {a.get('summary')}")
        return 0

    try:
        selected = _select_tools(args.only, args.group)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    pins = _read_apply_config_pins(APPLY_CONFIG_PATH)
    results: list[dict[str, Any]] = []
    pin_updates: dict[str, dict[str, Any]] = {}
    errors = 0

    prefetched: dict[str, tuple[dict[str, Any] | None, str | None]] = {}
    if len(selected) > 1:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {name: pool.submit(fetch_latest, name, TOOLS[name]) for name in selected}
            for name, fut in futs.items():
                try:
                    prefetched[name] = (fut.result(), None)
                except Exception as exc:
                    prefetched[name] = (None, str(exc))

    for name in selected:
        if name in prefetched:
            latest, err = prefetched[name]
            if err is not None or latest is None:
                res = {"tool": name, "status": "fetch_error", "error": err or "fetch failed"}
                results.append(res)
                errors += 1
                continue
            res = update_tool(
                name, TOOLS[name], state, pins,
                check_only=args.check_only, prefetched_latest=latest,
            )
        else:
            res = update_tool(name, TOOLS[name], state, pins, check_only=args.check_only)
        results.append(res)
        st_code = res.get("status", "")
        if st_code in ("fetch_error", "install_error", "blocked_smoke_failed"):
            errors += 1
        elif res.get("pin_needed") and not args.check_only and res.get("url") and res.get("sha256"):
            pin_updates[name] = {
                "url": res["url"],
                "sha256": res["sha256"],
                "version": res.get("version", ""),
            }

    watch_alerts = check_watched_repos(state)
    _merge_alerts(state, watch_alerts)

    state["last_run"] = _now_iso()
    notified_count = send_notifications(state) if args.notify else 0
    save_state(state)
    write_adaptations_md(state)

    sync_result: dict[str, Any] | None = None
    if args.sync_pins and not args.check_only and pin_updates:
        sync_result = sync_repo_pins(pin_updates, quiet=args.quiet or args.as_json)

    unread = [a for a in (state.get("alerts") or []) if not a.get("acked")]
    report = {
        "last_run": state["last_run"],
        "results": results,
        "watched": state.get("watched"),
        "sync_pins": sync_result,
        "unread_alerts": len(unread),
        "notified": notified_count,
        "errors": errors,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        for r in results:
            st_code = r["status"]
            if args.quiet and st_code in ("up_to_date", "baseline"):
                continue
            detail = f" ({r['error']})" if r.get("error") else f" {r.get('version', '')}"
            print(f"[{st_code.upper()}] {r['tool']}{detail}")
        if sync_result and not args.quiet:
            print(f"[SYNC-PINS] {sync_result['status']}")
        if unread and not args.quiet:
            print(f"[ALERTS] {len(unread)} unread adaptation alert(s) — see {ADAPT_MD}")

    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
