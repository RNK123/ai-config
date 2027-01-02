"""Hand a whole coding task to OpenCode running a free model."""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

import engine
import state
import text

RULES = """[Instructions]
- Stay strictly inside the current workspace directory.
- Wrap heavy builds and test suites with `~/.local/bin/bg-build` and cap parallelism at 4.
- Do NOT run `git commit` or `git push`: the caller reviews the changes.
- End with a concise summary: modified files, commands and tests run, blockers."""
ENV_NAMES = {
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TERM", "TMPDIR", "TZ", "CI",
    "NODE_EXTRA_CA_CERTS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
}  # fmt: skip
IGNORED_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
FINAL = {"succeeded", "failed", "cancelled"}

_running: set[int] = set()
atexit.register(lambda: [_kill_group(pgid) for pgid in list(_running)])


def run(
    workspace: str,
    task: str,
    timeout_s: float,
    on_proc: Callable[[int | None], None] | None = None,
) -> tuple[str, str]:
    """Return (summary, model). Never lets a second model build on a failed half-edit."""
    cwd = Path(workspace).expanduser().resolve()
    if not cwd.is_dir() or cwd in (Path("/"), Path.home().resolve()):
        raise engine.NoAnswer(f"not a usable workspace: {workspace}")
    deadline = time.monotonic() + timeout_s
    keys = engine.known_keys()
    prompt = f"{RULES}\n\n{text.redact(task, keys)}"
    labels, notes = engine.candidates("agent", set())
    for label in labels:
        left = deadline - time.monotonic()
        if left < 20:
            notes.append("out of time")
            break
        before, started = _fingerprint(cwd), time.monotonic()
        state.claim(label)
        try:
            if on_proc is None:
                answer, tokens_in, tokens_out = _opencode(label, prompt, cwd, left)
            else:
                answer, tokens_in, tokens_out = _opencode(label, prompt, cwd, left, on_proc=on_proc)
        except RuntimeError as exc:
            reason = text.redact(str(exc), keys)[:300]
            state.record_error(label, None, reason)
            notes.append(f"{label}: {reason}")
            if before is None or _fingerprint(cwd) != before:
                notes.append("files changed meanwhile and were left as they are: review them with git diff")
                break
            continue
        state.record_ok(label, time.monotonic() - started, tokens_in, tokens_out)
        return answer, label
    raise engine.NoAnswer("the task was not completed (" + "; ".join(notes or ["no model configured"]) + ")")


def _fingerprint(cwd: Path) -> str | None:
    """Changes when a file of the workspace changes. None when it cannot be computed."""
    digest = hashlib.sha256()

    def git(*args: str) -> bytes:
        return subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=10, check=True).stdout

    def add(path: Path) -> None:
        info = path.lstat()
        digest.update(f"{path}|{info.st_size}|{info.st_mtime_ns}|".encode("utf-8", "surrogateescape"))

    try:
        if subprocess.run(["git", "rev-parse"], cwd=cwd, capture_output=True, timeout=10).returncode == 0:
            digest.update(git("status", "--porcelain=v1", "-z", "."))
            digest.update(git("diff", "HEAD", "--", "."))
            for name in git("ls-files", "-z", "--others", "--exclude-standard").split(bytes(1)):
                if name:
                    add(cwd / os.fsdecode(name))
            return digest.hexdigest()
        count = 0
        for folder, dirs, files in os.walk(cwd):
            dirs[:] = sorted(set(dirs) - IGNORED_DIRS)
            for name in sorted(files):
                add(Path(folder, name))
                count += 1
                if count > 20000:
                    return None
        return digest.hexdigest()
    except (OSError, subprocess.SubprocessError):
        return None


def _opencode(
    label: str,
    prompt: str,
    cwd: Path,
    timeout_s: float,
    on_proc: Callable[[int | None], None] | None = None,
) -> tuple[str, int, int]:
    """One OpenCode run, apart from the user's own sessions. Returns (text, tokens in, tokens out)."""
    binary = shutil.which("opencode") or str(Path.home() / ".opencode/bin/opencode")
    env = {k: v for k, v in os.environ.items() if k in ENV_NAMES or k.startswith(("LC_", "SSL_"))}
    if key := os.environ.get("OPENCODE_GO_API_KEY") or engine.env_keys().get("OPENCODE_GO_API_KEY"):
        env["OPENCODE_API_KEY"] = key
    with tempfile.TemporaryDirectory(prefix="free-agent-", ignore_cleanup_errors=True) as tmp:
        cfg = {**state.read_json(engine.OPENCODE_FILE), "mcp": {}}
        if isinstance(cfg.get("plugins"), list):
            cfg["plugins"] = [
                p
                for p in cfg["plugins"]
                if isinstance(
                    (name := p if isinstance(p, str) else p.get("package") if isinstance(p, dict) else None),
                    str,
                )
                and ("delegation-guard" in name or "/rtk" in name)
            ]
        state.write_json(Path(tmp, "config/opencode.json"), cfg)
        env |= {
            "OPENCODE_HEADLESS_WORKER": "1",
            "OPENCODE_CONFIG_DIR": f"{tmp}/config",
            "XDG_DATA_HOME": f"{tmp}/data",
            "XDG_STATE_HOME": f"{tmp}/state",
        }
        command = [binary, "run", "--standalone", "--archived", "--format", "json", "-m", label, "--auto"]
        pipe = subprocess.PIPE
        try:
            proc = subprocess.Popen(
                command, cwd=cwd, env=env, stdin=pipe, stdout=pipe, stderr=pipe, text=True, start_new_session=True
            )
        except OSError as exc:
            raise RuntimeError(f"OpenCode cannot be started: {exc.strerror}") from exc
        _running.add(proc.pid)
        if on_proc is not None:
            on_proc(proc.pid)
        with proc:
            try:
                out, err = proc.communicate(prompt, timeout=timeout_s)
            except subprocess.TimeoutExpired:
                raise RuntimeError("timeout") from None
            finally:
                _kill_group(proc.pid)
                _running.discard(proc.pid)
                if on_proc is not None:
                    on_proc(None)
    return _parse(out, err, proc.returncode)


def _parse(out: str, err: str, code: int) -> tuple[str, int, int]:
    texts, errors, tokens = [], [], [0, 0]
    for line in out.splitlines():
        try:
            event = json.loads(line)
            part = event.get("part") or {}
        except (ValueError, AttributeError):
            continue
        if event.get("type") == "text" and part.get("text"):
            texts.append(part["text"])
        elif event.get("type") == "error":
            errors.append(json.dumps(event.get("error") or event, ensure_ascii=False))
        elif used := part.get("tokens"):
            tokens[0] += used.get("input") or 0
            tokens[1] += used.get("output") or 0
    answer = text.clean("\n".join(texts))
    if code != 0 or not answer:
        raise RuntimeError("; ".join(errors) or err.strip()[-300:] or f"no answer, exit code {code}")
    return answer, *tokens


def _kill_group(pgid: int, grace_s: float = 3) -> None:
    try:
        os.killpg(pgid, signal.SIGTERM)
        until = time.monotonic() + grace_s
        while time.monotonic() < until:
            os.killpg(pgid, 0)
            time.sleep(0.05)
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass  # everything in the group has ended


# Background jobs: one JSON file each, written by the worker itself.


def _job_file(job_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}", job_id):
        raise ValueError("invalid job id")
    return state.JOBS_DIR / f"{job_id}.json"


def _save(job: dict[str, Any], **changes: Any) -> dict[str, Any]:
    job.update(changes)
    state.write_json(_job_file(job["job_id"]), job)
    return job


def _start_time(pid: int | None) -> int:
    """Kernel start time of a live process, 0 when it is gone. Tells a reused pid apart."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    except OSError:
        return 0
    return 0 if fields[0] in "ZX" else int(fields[19])


def start(workspace: str, task: str, timeout_s: float) -> dict[str, Any]:
    state.JOBS_DIR.mkdir(parents=True, exist_ok=True)
    for old in state.JOBS_DIR.iterdir():
        if old.stat().st_mtime < time.time() - 7 * state.DAY:
            old.unlink(missing_ok=True)
    job_id = secrets.token_hex(16)
    log = state.JOBS_DIR / f"{job_id}.log"
    job = _save({
        "job_id": job_id, "status": "queued", "workspace_dir": workspace,
        "task": text.redact(task, engine.known_keys()), "timeout_seconds": timeout_s,
        "created_at": time.time(), "started_at": None, "finished_at": None, "pid": None, "pid_start": 0,
        "child_pid": None, "child_pid_start": 0,
        "log_path": str(log), "status_path": str(_job_file(job_id)), "result": "", "error": "", "model": "",
    })  # fmt: skip
    command = [sys.executable, str(Path(__file__).with_name("server.py")), "--agent-job", job_id]
    with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "w") as out:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True)
    threading.Thread(target=child.wait, daemon=True).start()  # reap it, or it stays a zombie
    return job


def work(job_id: str) -> None:
    """Body of the background process."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # so that `finally` also stops OpenCode
    job = state.read_json(_job_file(job_id))
    if job.get("status") != "queued":
        return
    pid = os.getpid()
    _save(job, status="running", started_at=time.time(), pid=pid, pid_start=_start_time(pid))
    def on_proc(child_pid: int | None) -> None:
        _save(job, child_pid=child_pid, child_pid_start=_start_time(child_pid) if child_pid else 0)

    try:
        answer, label = run(job["workspace_dir"], job["task"], job["timeout_seconds"], on_proc=on_proc)
        _save(job, status="succeeded", result=answer, model=label, finished_at=time.time())
    except Exception as exc:
        reason = text.redact(str(exc) or type(exc).__name__, engine.known_keys())
        _save(job, status="failed", error=reason, finished_at=time.time())


def status(job_id: str) -> dict[str, Any]:
    job = state.read_json(_job_file(job_id))
    if not job:
        raise ValueError("unknown job id")
    if job["status"] in FINAL:
        return job
    never_started = job["status"] == "queued" and time.time() - job["created_at"] > 30
    died = job["status"] == "running" and _start_time(job["pid"]) != job["pid_start"]
    if never_started or died:
        job = state.read_json(_job_file(job_id))  # it may have finished in between
        if job["status"] not in FINAL:
            _save(job, status="failed", error="the worker stopped unexpectedly", finished_at=time.time())
    return job


def cancel(job_id: str) -> dict[str, Any]:
    job = status(job_id)
    if job["status"] != "running":
        return job if job["status"] in FINAL else _save(job, status="cancelled", finished_at=time.time())
    child_pid = job.get("child_pid")
    child_start = job.get("child_pid_start") or 0
    _kill_group(job["pid"], grace_s=6)
    if isinstance(child_pid, int) and child_pid > 0:
        current_start = _start_time(child_pid)
        if current_start and (not child_start or current_start == child_start):
            _kill_group(child_pid, grace_s=3)
    job = state.read_json(_job_file(job_id))
    return job if job["status"] in FINAL else _save(job, status="cancelled", finished_at=time.time())
