"""What the router can do. Shared by the MCP server and the command line."""

from __future__ import annotations

import ast
import json
import os
import stat
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

import agent
import engine
import text

PLAIN = "Answer directly: no tool calls, no thinking blocks, no XML tags around the answer."
CRITIC = """You are an independent adversarial code reviewer.
Hunt for real bugs, security flaws, path or auth bypasses, races, resource leaks, regressions and unhandled edge cases. Skip praise and style.
List each defect as [BLOCKER], [HIGH] or [NIT] with its file and line or symbol, and a concrete fix. If there is none, say briefly what you checked.
End with exactly one line: [VERDICT: PASS] or [VERDICT: CHANGES_REQUESTED]."""
ANALYST = """You are a precise code and document analyst.
Every line starts with its number (`N: `): cite those exact numbers. Name only symbols, paths and values that are in the files. Be concise and structured."""
WRITER = "Output only the raw content of the requested file, ready to be saved as is: no explanation, no code fence around it."
NO_VERDICT = "[VERDICT: CHANGES_REQUESTED] (added by free-router: the reviewer gave no verdict)"


def _role(base: str, quality: str) -> str:
    if quality not in ("", "fast", "thorough"):
        raise ValueError(f"unknown quality: {quality} (expected fast or thorough)")
    roles = engine.policy()["roles"]
    if quality and f"{base}_{quality}" in roles:
        return f"{base}_{quality}"
    return base


def ask(
    prompt: str,
    system: str = "",
    max_tokens: int = 4096,
    mode: str = "default",
    exclude_model: str = "",
    total_s: float | None = None,
    quality: str = "",
) -> str:
    excluded = _labels_matching(exclude_model)
    if mode == "critic":
        rules = f"{CRITIC}\n\n{system}" if system else CRITIC
        answer = engine.ask(_role("review", quality), _chat(rules, f"Review the following.\n\n{prompt}"), max_tokens, excluded, total_s)
        if not text.verdict(answer.text):
            answer = answer._replace(text=f"{answer.text}\n\n{NO_VERDICT}")
        return _signed(answer)
    messages = [{"role": "system", "content": system}] if system else []
    messages.append({"role": "user", "content": prompt})
    return _signed(engine.ask(_role("ask", quality), messages, max_tokens, excluded, total_s))


def analyze(
    paths: list[str],
    instruction: str,
    max_tokens: int = 6144,
    total_s: float | None = None,
    quality: str = "",
) -> str:
    if not any(Path(p).expanduser().is_file() for p in paths):
        raise ValueError(f"no readable file among: {', '.join(paths) or 'nothing given'}")
    files = text.read_files(paths, engine.policy()["limits"]["max_input_bytes"] - 20_000, numbered=True)
    return _signed(engine.ask(_role("analyze", quality), _chat(ANALYST, f"{instruction}\n\n{files}"), max_tokens, (), total_s))


def draft(
    output_path: str,
    instruction: str,
    context_paths: list[str] | None = None,
    max_tokens: int = 8192,
    total_s: float | None = None,
    quality: str = "",
) -> str:
    path = Path(output_path).expanduser().absolute()
    text.check_draft_target(path)
    request = f"File to write: {path}\n\n{instruction}"
    if context_paths:
        request += "\n\nContext files:\n" + text.read_files(context_paths, 600_000)
    answer = engine.ask(_role("draft", quality), _chat(WRITER, request), max_tokens, (), total_s)
    if answer.truncated:
        raise engine.NoAnswer(f"{answer.label} ran out of room, nothing was written: raise max_tokens or ask for less")
    body = text.strip_fence(answer.text).rstrip() + "\n"
    _write(path, body)
    count = body.count("\n")
    return f"Wrote {count} lines ({len(body)} chars) to {path} via {answer.label}.{_syntax_warning(path, body)}"


def agent_task(
    workspace_dir: str, task: str, timeout_seconds: float | None = None, background: bool = False, longest_s: float = 165
) -> str:
    workspace = str(Path(workspace_dir).expanduser().resolve())
    if not background:
        summary, label = agent.run(workspace, task, min(timeout_seconds or 160, longest_s))
        return f"{summary}\n\n[free-router: {label}]"
    job = agent.start(workspace, task, min(timeout_seconds or 300, 600))
    return f"Started in the background: job_id={job['job_id']}\nFollow it with free_agent_status. Then review the git diff and run the tests yourself."


def agent_status(job_id: str, action: str = "status") -> str:
    job = agent.cancel(job_id) if action == "cancel" else agent.status(job_id)
    lines = [f"job_id={job['job_id']}", f"status={job['status']}", f"workspace_dir={job['workspace_dir']}"]
    if job["started_at"]:
        lines.append(f"elapsed_s={int((job['finished_at'] or time.time()) - job['started_at'])}")
    if job["error"]:
        lines.append(f"error={job['error']}")
    if job["result"]:
        lines.append(f"\n{job['result']}\n\n[free-router: {job['model']}]")
    return "\n".join(lines)


def _chat(system: str, user: str) -> list[dict[str, str]]:
    return [{"role": "system", "content": f"{system}\n{PLAIN}"}, {"role": "user", "content": user}]


def _signed(answer: engine.Answer) -> str:
    cut = "\n\n[cut off: raise max_tokens for the rest]" if answer.truncated else ""
    return f"{answer.text}{cut}\n\n[free-router: {answer.label}]"


def _labels_matching(name: str) -> tuple[str, ...]:
    """Accept a full label or any part of it, such as 'gpt-oss'."""
    labels = {label for role in engine.policy()["roles"].values() for label in role}
    return tuple(label for label in labels if name and name.lower() in label.lower())


def _write(path: Path, body: str) -> None:
    """Replace the file in one step and keep its permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    handle, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _syntax_warning(path: Path, body: str) -> str:
    parsers: dict[str, Any] = {".py": ast.parse, ".json": json.loads, ".toml": tomllib.loads}
    try:
        parsers.get(path.suffix, str)(body)
    except (SyntaxError, ValueError) as exc:
        return f" WARNING: it does not parse: {exc}"
    return ""
