"""Is everything in order? Each check returns the problems it found."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import leaks
import sync


def repository(repo: Path, home: Path, tests: bool = True) -> list[str]:
    """Nothing secret, every file readable by its program, tests green."""
    problems = leaks.scan_repo(repo, home)
    for name in sync._run("git", "-C", str(repo), "ls-files").splitlines():
        path = repo / name
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix in (".js", ".mjs"):
            error = _fails(repo, "node", "--check", name)
        elif content.startswith(("#!/usr/bin/env bash", "#!/bin/bash", "#!/bin/sh")):
            error = _fails(repo, "bash", "-n", name)
        else:
            error = sync.syntax_error(path, content)
        if error:
            problems.append(f"{name}: {error}")
    if tests:
        scripts = sorted(str(path.relative_to(repo)) for path in (repo / "tests").glob("*.mjs"))
        for command in ([sys.executable, "-m", "unittest", "discover", "-s", "tests"], ["node", "--test", *scripts]):
            if error := _fails(repo, *command):
                problems.append(f"tests: {error}")
    return problems


def _fails(repo: Path, *command: str) -> str | None:
    # Inside a git hook, GIT_* variables would send the tests' own repositories to this one.
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    done = subprocess.run(command, cwd=repo, env=env, capture_output=True, text=True, timeout=600)
    if not done.returncode:
        return None
    return "\n".join((done.stdout + done.stderr).strip().splitlines()[-25:]) or "failed"


def machine(stack: sync.Stack) -> list[str]:
    """What is installed matches, tool servers answer, timers run."""
    changes, problems, servers = stack.status(), [], {}
    for change in changes:
        if change.action in ("conflict", "broken"):
            problems.append(f"{stack.name(change.item.target)}: {change.detail or change.action}")
        if change.item.how == "merge" and change.item.source.suffix == ".json":
            servers |= json.loads(change.item.source.read_text(encoding="utf-8")).get("mcpServers", {})
    for name, server in servers.items():
        if "command" in server:
            command = [part.replace("$HOME", str(stack.home)) for part in (server["command"], *server.get("args", ()))]
            if not _answers(command):
                problems.append(f"{name}: this tool server does not answer")
    for timer in stack.manifest.get("timers", ()):
        if sync._run("systemctl", "--user", "is-active", timer).strip() != "active":
            problems.append(f"{timer}: not running")
        service = timer.replace(".timer", ".service")
        if sync._run("systemctl", "--user", "show", "--property=Result", "--value", service).strip() not in ("success", ""):
            problems.append(f"{service}: its last run failed")
    return problems


def _answers(command: list[str]) -> bool:
    """Ask a tool server for its tools, the way an assistant does."""
    hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "ai-config", "version": "1"}}
    messages = (
        {"id": 1, "method": "initialize", "params": hello},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
    )
    text = "".join(json.dumps({"jsonrpc": "2.0", **message}) + "\n" for message in messages)
    try:
        output = subprocess.run(command, input=text, capture_output=True, text=True, timeout=20).stdout
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"").decode(errors="replace")
    except OSError:
        return False
    return '"tools"' in output
