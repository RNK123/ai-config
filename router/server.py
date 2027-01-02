"""free-router as an MCP server on stdin/stdout, for every assistant."""

from __future__ import annotations

import json
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent
import engine
import tools

TEXT = {"type": "string"}
NUMBER = {"type": "integer"}
PATHS = {"type": "array", "items": TEXT}
QUALITY = {
    **TEXT,
    "enum": ["fast", "thorough"],
    "description": "fast (quick lookups/boilerplate) or thorough (deep code audits, tricky drafts/questions)",
}


def _tool(call: Any, description: str, required: list[str], **properties: Any) -> dict[str, Any]:
    schema = {"type": "object", "properties": properties, "required": required}
    return {"call": call, "description": description, "inputSchema": schema}


TOOLS = {
    "free_ask": _tool(
        tools.ask,
        "Ask a free model: question, explanation, second opinion. mode=critic gives an adversarial code review.",
        ["prompt"],
        prompt=TEXT,
        system=TEXT,
        max_tokens={**NUMBER, "description": "default 4096"},
        mode={**TEXT, "enum": ["default", "critic"]},
        exclude_model={**TEXT, "description": "model to avoid, for example the author of the code under review"},
        quality=QUALITY,
    ),
    "free_analyze_files": _tool(
        tools.analyze,
        "Have a free model read local files and answer about them with line numbers, without loading them in your context.",
        ["paths", "instruction"],
        paths=PATHS,
        instruction=TEXT,
        max_tokens={**NUMBER, "description": "default 6144"},
        quality=QUALITY,
    ),
    "free_write_draft": _tool(
        tools.draft,
        "Have a free model write one complete file (code, tests, docs) to output_path. Review it afterwards.",
        ["output_path", "instruction"],
        output_path=TEXT,
        instruction=TEXT,
        context_paths={**PATHS, "description": "files to read first, including output_path itself to revise it"},
        max_tokens={**NUMBER, "description": "default 8192"},
        quality=QUALITY,
    ),
    "free_agent_task": _tool(
        tools.agent_task,
        "Delegate a well-specified multi-file task to a free autonomous agent (OpenCode) in workspace_dir. "
        "Use background=true beyond 2 minutes, then free_agent_status. Review the diff and run the tests yourself.",
        ["workspace_dir", "task"],
        workspace_dir=TEXT,
        task=TEXT,
        timeout_seconds={**NUMBER, "description": "default 160, at most 165; in the background default 300, at most 600"},
        background={"type": "boolean"},
    ),
    "free_agent_status": _tool(
        tools.agent_status,
        "Follow or cancel a background free_agent_task.",
        ["job_id"],
        job_id=TEXT,
        action={**TEXT, "enum": ["status", "cancel"]},
    ),
}


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    tool = TOOLS.get(name)
    try:
        if not tool:
            raise ValueError(f"unknown tool: {name}")
        schema = tool["inputSchema"]
        if missing := [key for key in schema["required"] if not arguments.get(key)]:
            raise ValueError(f"missing: {', '.join(missing)}")
        # Edits to the policy or to the keys apply to the next call, without a restart.
        for cached in (engine.policy, engine.env_keys, engine.connections):
            cached.cache_clear()
        known = {k: v for k, v in arguments.items() if k in schema["properties"] and v is not None}
        return {"content": [{"type": "text", "text": tool["call"](**known)}]}
    except Exception as exc:
        return {"content": [{"type": "text", "text": f"Error: {exc or type(exc).__name__}"}], "isError": True}


def handle(message: dict[str, Any]) -> dict[str, Any] | None:
    method, params = message.get("method"), message.get("params") or {}
    if "id" not in message or method is None:
        return None
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    if method == "initialize":
        version = params.get("protocolVersion") or "2025-06-18"
        info = {"name": "free-router", "version": "2.0.0"}
        return {**reply, "result": {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": info}}
    if method == "ping":
        return {**reply, "result": {}}
    if method == "tools/list":
        listed = [{"name": n, "description": t["description"], "inputSchema": t["inputSchema"]} for n, t in TOOLS.items()]
        return {**reply, "result": {"tools": listed}}
    if method == "tools/call":
        return {**reply, "result": call_tool(params.get("name", ""), params.get("arguments") or {})}
    return {**reply, "error": {"code": -32601, "message": f"unknown method: {method}"}}


def main() -> None:
    if sys.argv[1:2] == ["--agent-job"]:
        agent.work(sys.argv[2])
        return
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # a normal exit also stops running agents
    output, running = threading.Lock(), []

    def answer(message: dict[str, Any]) -> None:
        if reply := handle(message):
            with output:
                print(json.dumps(reply), flush=True)

    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        if message.get("method") == "tools/call":
            thread = threading.Thread(target=answer, args=(message,), daemon=True)
            thread.start()
            running.append(thread)
        else:
            answer(message)
    until = time.monotonic() + 5  # the client has left: finish what is nearly done, then stop
    for thread in running:
        thread.join(max(0, until - time.monotonic()))


if __name__ == "__main__":
    main()
