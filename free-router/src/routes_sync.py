"""Keep subagent-model-guard routes.ts aligned with OpenCode agent defaults.

`ai-config-verify` (`cross_layer_rules_audit`) and `tests/test_opencode_plugins.mjs`
require `BUILTIN_AGENT_DEFAULTS` to match `opencode.json` / `opencode.json.template`
agent models, and each default must appear in that agent's allowed route list.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

try:
    import common as _common
except ImportError:  # pragma: no cover
    _common = None


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o644) -> None:
    if _common is not None:
        _common.atomic_write_text(path, text, mode=mode, backup=False)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

ROLE_ROUTE_ARRAYS: dict[str, str] = {
    "worker": "CODING_WORKER_ROUTES",
    "general": "CODING_WORKER_ROUTES",
    "explore": "CODING_WORKER_ROUTES",
    "architect": "ARCHITECT_ROUTES",
    "vision": "VISION_ROUTES",
    "mega": "MEGA_ROUTES",
    "fast": "FAST_ROUTES",
    "uncensored": "UNCENSORED_ROUTES",
    "summarizer": "SUMMARIZER_ROUTES",
    "reviewer": "REVIEWER_FREE_ROUTES",
    "boss": "BOSS_ROUTES",
    "build": "PRIMARY_ROUTES",
    "plan": "PRIMARY_ROUTES",
    "compaction": "PRIMARY_ROUTES",
}

_DEFAULTS_BLOCK_RE = re.compile(
    r"(export const BUILTIN_AGENT_DEFAULTS: Record<string, string> = \{)(.*?)(\n\})",
    re.DOTALL,
)
_DEFAULT_ENTRY_RE = re.compile(r'^(\s*)(\w+)\s*:\s*"([^"]*)"(,?)\s*$', re.MULTILINE)


def live_routes_path(home: Path | None = None) -> Path:
    root = home if home is not None else Path.home()
    return root / ".config" / "opencode" / "plugins" / "subagent-model-guard" / "routes.ts"


def agent_defaults_from_opencode(opencode_data: dict[str, Any] | None) -> dict[str, str]:
    data = opencode_data or {}
    agents = data.get("agents") or data.get("agent") or {}
    out: dict[str, str] = {}
    if isinstance(agents, dict):
        for role, cfg in agents.items():
            if isinstance(cfg, dict) and str(cfg.get("model") or "").strip():
                out[str(role)] = str(cfg["model"]).strip()
    return out


def parse_builtin_defaults(routes_text: str) -> dict[str, str]:
    match = _DEFAULTS_BLOCK_RE.search(routes_text or "")
    if not match:
        return {}
    return {role: model for _, role, model, _ in _DEFAULT_ENTRY_RE.findall(match.group(2))}


def _array_span(routes_text: str, array_name: str) -> tuple[int, int] | None:
    marker = f"export const {array_name} = ["
    start = routes_text.find(marker)
    if start < 0:
        return None
    idx = start + len(marker)
    depth = 1
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False
    n = len(routes_text)
    while idx < n and depth:
        ch = routes_text[idx]
        nxt = routes_text[idx + 1] if idx + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            idx += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                idx += 2
                continue
            idx += 1
            continue
        if in_quote is not None:
            if ch == "\\" and idx + 1 < n:
                idx += 2
                continue
            if ch == in_quote:
                in_quote = None
            idx += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            idx += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            idx += 2
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            idx += 1
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        idx += 1
    if depth:
        return None
    return start + len(marker), idx - 1


def _array_entries(routes_text: str, array_name: str) -> list[str]:
    span = _array_span(routes_text, array_name)
    if span is None:
        return []
    body = routes_text[span[0] : span[1]]
    return re.findall(r'"([^"]+)"', body)


def _ensure_route_in_array(routes_text: str, array_name: str, route: str) -> str:
    if not route:
        return routes_text
    entries = _array_entries(routes_text, array_name)
    if any(item.lower() == route.lower() for item in entries):
        return routes_text
    span = _array_span(routes_text, array_name)
    if span is None:
        return routes_text
    body = routes_text[span[0] : span[1]]
    insertion = f'\n  "{route}",'
    if body.strip():
        trimmed = body.rstrip()
        if not trimmed.endswith(","):
            trimmed += ","
        new_body = trimmed + insertion + "\n"
    else:
        new_body = insertion + "\n"
    return routes_text[: span[0]] + new_body + routes_text[span[1] :]


def _drop_routes_from_arrays(routes_text: str, retired: Iterable[str]) -> str:
    retired_l = {item.strip().lower() for item in retired if item and item.strip()}
    if not retired_l:
        return routes_text
    names = set(ROLE_ROUTE_ARRAYS.values()) | {
        "GO_OFF_QUOTA_ROUTES",
        "GO_ECO_ROUTES",
        "GO_PRO_ROUTES",
        "GO_REVIEWER_ONLY_ROUTES",
        "GO_HEAVY_ROUTES",
        "PRIMARY_ROUTES",
        "BOSS_ROUTES",
        "ZEN_FREE_ROUTES",
        "CODING_WORKER_ROUTES",
        "SECONDARY_FREE_ROUTES",
        "ARCHITECT_ROUTES",
        "VISION_ROUTES",
        "MEGA_ROUTES",
        "FAST_ROUTES",
        "UNCENSORED_ROUTES",
        "SUMMARIZER_ROUTES",
        "REVIEWER_FREE_ROUTES",
    }
    text = routes_text
    for name in names:
        span = _array_span(text, name)
        if span is None:
            continue
        body = text[span[0] : span[1]]
        kept_lines: list[str] = []
        changed = False
        for line in body.splitlines(keepends=True):
            match = re.search(r'"([^"]+)"', line)
            if match and match.group(1).lower() in retired_l:
                changed = True
                continue
            kept_lines.append(line)
        if changed:
            text = text[: span[0]] + "".join(kept_lines) + text[span[1] :]
    return text


def _local_providers_from_opencode(opencode_data: dict[str, Any] | None) -> frozenset[str]:
    out: set[str] = set()
    if not isinstance(opencode_data, dict):
        return frozenset(out)
    for pname, pdata in (opencode_data.get("provider") or {}).items():
        if not isinstance(pdata, dict):
            continue
        opts = pdata.get("options") or {}
        if not isinstance(opts, dict):
            opts = {}
        base = ""
        for key in ("baseURL", "baseUrl", "apiBase"):
            val = opts.get(key)
            if isinstance(val, str) and val.strip():
                base = val.strip()
                break
        try:
            host = (urlparse(base).hostname or "").lower()
        except Exception:
            host = ""
        if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
            out.add(str(pname).strip().lower())
    return frozenset(out)


def _is_paid_route(model: str, local_providers: set[str] | frozenset[str] | None = None) -> bool:
    if _common is None:
        return False
    norm = (model or "").strip().lower()
    if not norm:
        return False
    provider = norm.split("/", 1)[0] if "/" in norm else norm
    local_set = {str(x).lower() for x in (local_providers or [])}
    if provider in local_set:
        return False
    try:
        return _common.provider_cost_bucket(norm) == _common.BUCKET_PAID
    except Exception:
        return False


def align_routes_text(
    routes_text: str,
    agent_defaults: dict[str, str],
    *,
    retired: Iterable[str] | None = None,
    local_providers: Iterable[str] | None = None,
) -> tuple[str, list[str]]:
    """Return updated routes.ts text and human-readable change notes."""
    changes: list[str] = []
    text = _drop_routes_from_arrays(routes_text, retired or [])
    if text != routes_text:
        changes.append("PRUNE retired routes from routes.ts")

    match = _DEFAULTS_BLOCK_RE.search(text)
    if not match:
        return text, changes

    current = parse_builtin_defaults(text)
    desired = dict(current)
    for role, model in agent_defaults.items():
        if role in desired or role in ROLE_ROUTE_ARRAYS or role in current:
            desired[role] = model

    if desired != current:
        def _rewrite(block: str) -> str:
            seen: set[str] = set()

            def _sub(entry: re.Match[str]) -> str:
                indent, role, model, comma = entry.group(1), entry.group(2), entry.group(3), entry.group(4)
                seen.add(role)
                new_model = desired.get(role, model)
                if new_model != model:
                    changes.append(f"ALIGN routes.ts BUILTIN_AGENT_DEFAULTS.{role}: {model} -> {new_model}")
                return f'{indent}{role}: "{new_model}"{comma}'

            rewritten = _DEFAULT_ENTRY_RE.sub(_sub, block)
            extras = [role for role in desired if role not in seen]
            if extras:
                extra_lines = "".join(f'  {role}: "{desired[role]}",\n' for role in extras)
                rewritten = rewritten.rstrip() + "\n" + extra_lines
                for role in extras:
                    changes.append(f"ADD routes.ts BUILTIN_AGENT_DEFAULTS.{role}={desired[role]}")
            return rewritten

        text = text[: match.start(2)] + _rewrite(match.group(2)) + text[match.end(2) :]

    local_set = {str(x).lower() for x in (local_providers or [])}
    for role, model in desired.items():
        array_name = ROLE_ROUTE_ARRAYS.get(role)
        if not array_name or not model:
            continue
        if _is_paid_route(model, local_providers=local_set):
            continue
        updated = _ensure_route_in_array(text, array_name, model)
        if updated != text:
            changes.append(f"ADD {model} to routes.ts {array_name}")
            text = updated
    return text, changes


def align_routes_file(
    routes_path: Path,
    agent_defaults: dict[str, str],
    *,
    retired: Iterable[str] | None = None,
    dry_run: bool = False,
    mode: int = 0o644,
    local_providers: Iterable[str] | None = None,
) -> list[str]:
    if not routes_path.is_file():
        return []
    original = routes_path.read_text(encoding="utf-8")
    updated, changes = align_routes_text(original, agent_defaults, retired=retired, local_providers=local_providers)
    if not changes or updated == original:
        return []
    if not dry_run:
        _atomic_write_text(routes_path, updated, mode=mode)
    return changes


def align_routes_with_opencode(
    opencode_data: dict[str, Any] | None,
    *,
    routes_paths: Iterable[Path] | None = None,
    retired: Iterable[str] | None = None,
    dry_run: bool = False,
    home: Path | None = None,
    local_providers: Iterable[str] | None = None,
) -> list[str]:
    defaults = agent_defaults_from_opencode(opencode_data)
    if not defaults:
        return []
    if local_providers is None:
        local_providers = _local_providers_from_opencode(opencode_data)
    paths = list(routes_paths) if routes_paths is not None else [live_routes_path(home)]
    changes: list[str] = []
    for path in paths:
        changes.extend(
            align_routes_file(path, defaults, retired=retired, dry_run=dry_run, local_providers=local_providers)
        )
    return changes


def align_routes_plan_with_template(
    template_text: str,
    routes_text: str,
) -> tuple[str, list[str]]:
    try:
        template = json.loads(template_text)
    except Exception:
        return routes_text, []
    if not isinstance(template, dict):
        return routes_text, []
    return align_routes_text(
        routes_text,
        agent_defaults_from_opencode(template),
        local_providers=_local_providers_from_opencode(template),
    )
