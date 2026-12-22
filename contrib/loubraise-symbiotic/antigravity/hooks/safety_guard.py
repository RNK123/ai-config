#!/usr/bin/env python3
"""Antigravity PreToolUse safety guard: prevents accidental secret leaks."""

import json
import os
import re
import sys

SECRET_PATHS = [
    os.path.realpath(os.path.expanduser("~/.gemini/.env")),
    os.path.realpath(os.path.expanduser("~/.dsh/.credentials.yaml")),
    os.path.realpath(os.path.expanduser("~/.config/antigravity/byok-secrets.json")),
]

SECRET_BASENAME_RE = re.compile(
    r"(?:/\.gemini/\.env|~/\.gemini/\.env|\$HOME/\.gemini/\.env"
    r"|/\.dsh/\.credentials\.yaml|~/\.dsh/\.credentials\.yaml|\$HOME/\.dsh/\.credentials\.yaml"
    r"|/\.config/antigravity/byok-secrets\.json|~/\.config/antigravity/byok-secrets\.json|\$HOME/\.config/antigravity/byok-secrets\.json)\b"
)

READ_CMD_RE = re.compile(
    r"\b(cat|head|tail|less|more|nl|sed|awk|grep|rg|bat|strings|base64|xxd|od|cut|print|type)\b"
)

ENV_VARS_RE = re.compile(
    r"\$(?:\{)?(?:GEMINI_API_KEY|NVIDIA_API_KEY|OPENROUTER_API_KEY|INFRON_API_KEY|GROQ_API_KEY|OPENCODE_GO_API_KEY)\b"
)

PRINT_ENV_RE = re.compile(r"\b(echo|printf|printenv|env|export\s+-p|set)\b")

ALLOWED_WRAPPERS_RE = re.compile(
    r"^\s*(?:eval\b.*&&\s*)?(?:llm-free|gemini-with-env|dev-delegate|quota-status)\b"
)


def allow() -> None:
    print(json.dumps({"decision": "allow"}))


def deny(reason: str) -> None:
    print(json.dumps({"decision": "deny", "reason": reason}))


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        allow()
        return

    tool_call = payload.get("toolCall") or {}
    name = (tool_call.get("name") or "").lower()
    args = tool_call.get("args") or {}

    if name == "read_file":
        raw_path = args.get("Path") or ""
        if raw_path:
            resolved = os.path.realpath(os.path.expanduser(raw_path))
            if resolved in SECRET_PATHS:
                deny(f"Blocked direct read of secret file: {raw_path}")
                return
        allow()
        return

    if name == "run_command":
        cmd = args.get("CommandLine") or ""
        if ALLOWED_WRAPPERS_RE.match(cmd) and not ENV_VARS_RE.search(cmd) and not SECRET_BASENAME_RE.search(cmd):
            allow()
            return

        # Block commands that directly print secret files (allow sourcing ~/.gemini/.env)
        for segment in re.split(r"(?:&&|\|\||;|\|)", cmd):
            seg = segment.strip()
            if SECRET_BASENAME_RE.search(seg):
                # Allow sourcing without printing
                if re.match(r"^(?:source|\.)\s+", seg) and not READ_CMD_RE.search(seg):
                    continue
                if READ_CMD_RE.search(seg):
                    deny("Blocked shell command that prints a secret credentials file.")
                    return

            # Block echoing/printing API key env vars (allow tests like [[ -z "${GEMINI_API_KEY:-}" ]])
            if ENV_VARS_RE.search(seg) and PRINT_ENV_RE.search(seg):
                deny("Blocked shell command that prints an API key environment variable.")
                return

        allow()
        return

    allow()


if __name__ == "__main__":
    main()
