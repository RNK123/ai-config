"""Ask a chat model, and move on to the next one when it fails."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import time
import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import state
import text

POLICY_FILE = Path(__file__).with_name("router.toml")
OPENCODE_FILE = Path(os.environ.get("FREE_ROUTER_OPENCODE") or Path.home() / ".config/opencode/opencode.json")
ENV_FILE = Path(os.environ.get("FREE_ROUTER_ENV") or Path.home() / ".gemini/config/free-router.env")
MAX_ANSWER = 32768
_TOO_LONG = re.compile(r"context|too (?:long|large|many)|maximum|exceed", re.I)


class NoAnswer(RuntimeError):
    """Every candidate was unavailable or failed."""


class Failed(Exception):
    def __init__(self, status: int | None, reason: str, retry_after: float | None = None):
        super().__init__(reason)
        self.status, self.reason, self.retry_after = status, reason, retry_after


class Answer(NamedTuple):
    text: str
    label: str
    truncated: bool


@lru_cache
def policy() -> dict[str, Any]:
    return tomllib.loads(POLICY_FILE.read_text(encoding="utf-8"))


@lru_cache
def env_keys() -> dict[str, str]:
    try:
        lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    pairs = (ln.removeprefix("export ").split("=", 1) for ln in map(str.strip, lines) if "=" in ln and ln[0] != "#")
    return {name.strip(): value.strip().strip("\"'") for name, value in pairs}


@lru_cache
def connections() -> dict[str, tuple[str, str]]:
    """Provider -> (base URL, key), for the providers that have a real key."""
    found = {}
    for name, entry in state.read_json(OPENCODE_FILE).get("provider", {}).items():
        options = entry.get("options", {})
        found[name.lower()] = (options.get("baseURL", ""), options.get("apiKey", ""))
    for name, entry in policy().get("providers", {}).items():
        if "base_url" in entry:
            key = os.environ.get(entry["key_env"]) or env_keys().get(entry["key_env"], "")
            found[name] = (entry["base_url"], key)
    return {n: (url.rstrip("/"), key) for n, (url, key) in found.items() if url and key and not key.startswith("__")}


def known_keys() -> set[str]:
    named = {value for name, value in env_keys().items() if re.search("KEY|TOKEN|SECRET", name)}
    return named | {key for _, key in connections().values()}


def candidates(role: str, exclude: set[str]) -> tuple[list[str], list[str]]:
    """Usable models in configured order, weak ones last, and why the others are out."""
    current, now = state.load(), time.time()
    good, weak, skipped = [], [], []
    for label in policy()["roles"][role]:
        provider = state.provider_of(label)
        rpm = policy().get("providers", {}).get(provider, {}).get("rpm", 15)
        if label.lower() in exclude:
            continue
        if provider not in connections():
            skipped.append(f"{label}: no key")
        elif until := state.cooling(current, label, now):
            skipped.append(f"{label}: resting for {int(until - now)} s")
        elif state.calls_last_minute(current, provider, now) >= rpm:
            skipped.append(f"{label}: {rpm} calls in the last minute")
        else:
            (weak if state.is_weak(current, label, now) else good).append(label)
    return good + weak, skipped


def ask(
    role: str,
    messages: list[dict[str, str]],
    max_tokens: int = 4096,
    exclude: tuple[str, ...] = (),
    total_s: float | None = None,
) -> Answer:
    limits = policy()["limits"]
    total = total_s or limits["total_s"]
    deadline = time.monotonic() + total
    keys = known_keys()
    messages = [{**m, "content": text.redact(m["content"], keys)} for m in messages]
    size = sum(len(m["content"].encode()) for m in messages)
    if size > limits["max_input_bytes"]:
        raise NoAnswer(f"input too large: {size} bytes")
    labels, notes = candidates(role, {e.lower() for e in exclude})
    for idx, label in enumerate(labels):
        left = deadline - time.monotonic()
        if left < 10:
            notes.append("out of time")
            break
        budget = answer_budget(label, size, max_tokens)
        if not budget:
            notes.append(f"{label}: input too large for it")
            continue
        state.claim(label)
        started = time.monotonic()
        try:
            # 70 %: a slow model must leave room for a second try.
            budget_s = min(left, 0.7 * total) if idx < len(labels) - 1 else left
            raw, used, truncated = _call(label, messages, budget, started + budget_s, limits)
            answer = text.clean(raw)
            if reason := text.problem(answer):
                raise Failed(None, reason)
        except Failed as exc:
            reason = text.redact(exc.reason, keys)[:160]
            state.record_error(label, exc.status, reason, exc.retry_after)
            notes.append(f"{label}: {exc.status or ''} {reason}")
            continue
        tokens_in = used.get("prompt_tokens") or size // 4
        tokens_out = used.get("completion_tokens") or len(answer) // 4
        state.record_ok(label, time.monotonic() - started, tokens_in, tokens_out)
        return Answer(answer, label, truncated)
    raise NoAnswer("no free model could answer (" + "; ".join(notes or ["none configured"]) + ")")


def answer_budget(label: str, size: int, wanted: int) -> int:
    """Answer tokens to request, or 0 when the input cannot fit this provider."""
    per_minute = policy().get("providers", {}).get(state.provider_of(label), {}).get("tokens_per_minute")
    if not per_minute:
        return min(max(wanted, 16384), MAX_ANSWER)  # thinking counts too, and can take 8,000 before the first word
    room = int(per_minute - size / 3.2)
    return min(max(wanted, 512), room) if room >= 512 else 0


Reply = tuple[str, dict[str, int], bool]


def _call(label: str, messages: list[dict[str, str]], budget: int, deadline: float, limits: dict[str, Any]) -> Reply:
    provider, model = label.split("/", 1)
    base, key = connections()[provider.lower()]
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {key}",
        "User-Agent": "ai-config-free-router/2",
    }
    body: dict[str, Any] = {"model": model, "messages": messages, "max_tokens": budget, "stream": True}
    if provider.lower() == "opencode-go":
        seed = f"{os.getcwd()}:{time.strftime('%Y-%m-%d')}"  # one session per day, for prompt caching
        headers["x-opencode-session"] = "ses_" + hashlib.sha256(seed.encode()).hexdigest()[:26]
        body["reasoning_effort"] = "medium"  # default reasoning exceeds answer_start_s on real code audits
    try:
        try:
            return _stream(base, headers, {**body, "stream_options": {"include_usage": True}}, deadline, limits)
        except Failed as exc:
            if exc.status != 400 or "stream_options" not in exc.reason:
                raise
            return _stream(base, headers, body, deadline, limits)
    except TimeoutError as exc:
        raise Failed(None, "timeout") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise Failed(None, "network") from exc


def _stream(base: str, headers: dict[str, str], body: dict[str, Any], deadline: float, limits: dict[str, Any]) -> Reply:
    url = urlsplit(base)
    kind = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    started = time.monotonic()
    silent_until, answer_by = started + limits["first_token_s"], started + limits["answer_start_s"]
    conn = kind(url.netloc, timeout=15)
    try:
        conn.connect()
        sock = conn.sock  # kept: http.client drops its own reference once the reply starts
        sock.settimeout(max(0.1, min(silent_until, deadline) - time.monotonic()))
        conn.request("POST", f"{url.path}/chat/completions", json.dumps(body).encode(), headers)
        reply = conn.getresponse()
        if reply.status != 200:
            raise _http_error(reply)
        parts: list[str] = []
        used: dict[str, int] = {}
        finish, thinking = None, False
        while True:
            limit = deadline if parts else min(deadline, answer_by if thinking else silent_until)
            left = limit - time.monotonic()
            if left <= 0:
                raise TimeoutError
            sock.settimeout(left)
            line = reply.readline()
            if not line:
                break
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                break
            try:
                event = json.loads(data)
            except ValueError:
                continue
            if error := event.get("error"):
                raise Failed(None, str(error.get("message") or error) if isinstance(error, dict) else str(error))
            used = event.get("usage") or used
            for choice in event.get("choices") or []:
                delta = choice.get("delta") or {}
                if delta.get("content"):
                    parts.append(delta["content"])
                thinking = thinking or bool(delta.get("reasoning_content") or delta.get("reasoning"))
                finish = choice.get("finish_reason") or finish
        if parts and finish is None:
            raise Failed(None, "network")  # cut off in the middle
        return "".join(parts), used, finish == "length"
    finally:
        conn.close()


def _http_error(reply: http.client.HTTPResponse) -> Failed:
    raw = reply.read(4000).decode("utf-8", "replace")
    try:
        data = json.loads(raw)
        data = data[0] if isinstance(data, list) else data
        error = data.get("error", data)
        raw = str(error.get("message") or error) if isinstance(error, dict) else str(error)
    except (ValueError, AttributeError, IndexError):
        pass
    status = 413 if reply.status in (400, 422) and _TOO_LONG.search(raw) else reply.status
    try:
        wait = float(reply.headers.get("Retry-After") or 0) or None
    except ValueError:
        wait = None
    return Failed(status, " ".join(raw.split()), wait)
