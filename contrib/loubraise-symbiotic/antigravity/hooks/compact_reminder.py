#!/usr/bin/env python3
"""Antigravity PreInvocation hook: UI-only /compact reminder (0 model tokens).

Fires only on invocationNum == 0. Checks transcriptPath byte size against
thresholds and records the highest notified bucket per conversationId so each
threshold notifies only once until the transcript shrinks (after /compact).
"""

import json
import os
import sys

THRESHOLDS = [
    (400_000, "400 Ko"),
    (240_000, "240 Ko"),
    (120_000, "120 Ko"),
]


def load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(path: str, data: dict) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception:
        pass


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print("{}")
        return

    if payload.get("invocationNum", -1) != 0:
        print("{}")
        return

    transcript_path = payload.get("transcriptPath") or ""
    if not transcript_path or not os.path.isfile(transcript_path):
        print("{}")
        return

    try:
        size = os.path.getsize(transcript_path)
    except OSError:
        print("{}")
        return

    bucket = 0
    label = ""
    for thresh, lbl in THRESHOLDS:
        if size >= thresh:
            bucket = thresh
            label = lbl
            break

    conv_id = payload.get("conversationId") or "default"
    artifact_dir = payload.get("artifactDirectoryPath") or ""
    if artifact_dir:
        state_path = os.path.join(artifact_dir, "scratch", ".compact_hook_state.json")
    else:
        state_path = os.path.expanduser("~/.cache/llm-free/compact_hook_state.json")

    state = load_state(state_path)
    prev_bucket = int(state.get(conv_id, 0) or 0)

    if bucket == 0:
        if prev_bucket != 0:
            state.pop(conv_id, None)
            save_state(state_path, state)
        print("{}")
        return

    if bucket < prev_bucket:
        # Transcript shrunk (e.g. after /compact) -> reset to current bucket
        state[conv_id] = bucket
        save_state(state_path, state)
        print("{}")
        return

    if bucket == prev_bucket:
        print("{}")
        return

    state[conv_id] = bucket
    save_state(state_path, state)

    size_kb = size // 1024
    msg = (
        f"> **Conseil quota (0 token IA)** : le transcript atteint **{size_kb} Ko** "
        f"(seuil {label}). Lancez `/compact` avant un nouveau sujet pour réduire le "
        f"coût de chaque tour."
    )
    print(
        json.dumps(
            {
                "injectSteps": [
                    {
                        "systemMessage": {
                            "systemMessage": "",
                            "metadata": {"user_markdown": msg},
                        }
                    }
                ]
            }
        )
    )


if __name__ == "__main__":
    main()
