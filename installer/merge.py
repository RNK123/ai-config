"""Put our settings in a file that other programs also write, and read them back."""

from __future__ import annotations

import copy
import json
import re
import tomllib
from collections.abc import Iterator
from typing import Any, NamedTuple

import leaks

MISSING: Any = object()
Keys = tuple[Any, ...]


class Rules(NamedTuple):
    """Dotted prefixes that need more than a plain replacement."""

    default: tuple[str, ...] = ()  # set only when absent: the user's choice wins
    union: tuple[str, ...] = ()  # lists we add to, without removing anything
    groups: dict[str, str] = {}  # lists where only the entries containing this text are ours


def leaves(doc: dict[str, Any], above: Keys = ()) -> Iterator[tuple[Keys, Any]]:
    for key, value in doc.items():
        if isinstance(value, dict) and value:
            yield from leaves(value, (*above, key))
        else:
            yield (*above, key), value


def get(doc: Any, keys: Keys) -> Any:
    for key in keys:
        if not isinstance(doc, dict) or key not in doc:
            return MISSING
        doc = doc[key]
    return doc


def put(doc: dict[str, Any], keys: Keys, value: Any) -> None:
    for key in keys[:-1]:
        doc = doc.setdefault(key, {})
        if not isinstance(doc, dict):
            raise ValueError(f"{'.'.join(map(str, keys))}: another kind of value is already there")
    doc[keys[-1]] = copy.deepcopy(value)


def _under(keys: Keys, prefixes: Any) -> str | None:
    dotted = ".".join(map(str, keys))
    return next((p for p in prefixes if dotted == p or dotted.startswith(f"{p}.")), None)


def _list(value: Any, keys: Keys) -> list[Any]:
    if value is MISSING:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{'.'.join(map(str, keys))}: a list was expected")
    return value


def overlay(live: dict[str, Any], ours: dict[str, Any], rules: Rules) -> dict[str, Any]:
    """The live document with our settings in it. Everything else is kept."""
    out = copy.deepcopy(live)
    for keys, value in leaves(ours):
        now = get(out, keys)
        if _under(keys, rules.default):
            if now is MISSING:
                put(out, keys, value)
        elif _under(keys, rules.union):
            now = _list(now, keys)
            put(out, keys, now + [entry for entry in value if entry not in now])
        elif prefix := _under(keys, rules.groups):
            marker, now = rules.groups[prefix], _list(now, keys)
            mine = [i for i, entry in enumerate(now) if marker in json.dumps(entry)]
            at = mine[0] if mine else len(now)
            others = [entry for i, entry in enumerate(now) if i not in mine]
            put(out, keys, others[:at] + value + others[at:])
        else:
            put(out, keys, value)
    return out


def project(live: dict[str, Any], ours: dict[str, Any], rules: Rules) -> dict[str, Any]:
    """Our settings as they are now in the live document. Equal to `ours` when nothing differs."""
    out: dict[str, Any] = {}
    for keys, value in leaves(ours):
        now = get(live, keys)
        if now is MISSING:
            continue
        if _under(keys, rules.default):
            now = value
        elif _under(keys, rules.union):
            now = [entry for entry in value if entry in _list(now, keys)]
        elif prefix := _under(keys, rules.groups):
            now = [entry for entry in _list(now, keys) if rules.groups[prefix] in json.dumps(entry)]
        put(out, keys, now)
    return out


def _same(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _strip_toml_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for i, ch in enumerate(line):
        if quote == '"':
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "#":
            return line[:i]
    return line


def toml_set(content: str, ours: dict[str, Any], rules: Rules) -> str:
    """Like overlay, but on TOML text, so that comments and layout survive."""
    before = tomllib.loads(content)
    wanted = overlay(before, ours, rules)
    for keys, _ in leaves(ours):
        value = get(wanted, keys)
        if not _same(value, get(before, keys)):
            content = _toml_put(content, keys, value)
    try:
        exact = _same(tomllib.loads(content), wanted)
    except tomllib.TOMLDecodeError:
        exact = False
    if not exact:
        raise ValueError("this TOML layout cannot be edited safely")
    return content


def _toml_key(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else json.dumps(key)


def _toml_value(value: Any) -> str:
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(_toml_value, value)) + "]"
    return json.dumps(value, ensure_ascii=False)


def _toml_put(content: str, keys: Keys, value: Any) -> str:
    lines = content.splitlines()
    line = f"{_toml_key(keys[-1])} = {_toml_value(value)}"
    header = f"[{'.'.join(map(_toml_key, keys[:-1]))}]"
    tables = [i for i, text in enumerate(lines) if text.lstrip().startswith("[")]
    if len(keys) == 1:
        start = 0
    else:
        start = next((i + 1 for i in tables if _strip_toml_comment(lines[i]).strip() == header), -1)
        if start < 0:
            return "\n".join([*lines, *([""] if lines else []), header, line]) + "\n"
    end = next((i for i in tables if i >= start), len(lines))
    for i in range(start, end):
        if re.match(rf"\s*{re.escape(_toml_key(keys[-1]))}\s*=", lines[i]):
            lines[i] = line
            return "\n".join(lines) + "\n"
    while end > start and not lines[end - 1].strip():
        end -= 1
    lines.insert(end, line)
    return "\n".join(lines) + "\n"


# Files we own completely, except for the secrets in them.


def hide(doc: Any, keys: Keys = ()) -> Any:
    """Replace each secret by a named placeholder."""
    if isinstance(doc, dict):
        return {key: hide(value, (*keys, key)) for key, value in doc.items()}
    if isinstance(doc, list):
        return [hide(value, (*keys, i)) for i, value in enumerate(doc)]
    if not (keys and isinstance(doc, str) and doc and leaks.is_secret_name(str(keys[-1]))):
        return doc
    if doc.startswith(("__YOUR_", "{", "$")):
        return doc
    owner = f"{keys[1]}_api_key" if keys[0] == "provider" and len(keys) > 2 else str(keys[-1])
    return f"__YOUR_{re.sub(r'[^A-Z0-9]+', '_', owner.upper())}__"


def reveal(doc: Any, live: Any, keys: Keys = ()) -> Any:
    """Put the live secrets back in place of the placeholders. An unknown one stays as it is."""
    if isinstance(doc, dict):
        inner = live if isinstance(live, dict) else {}
        return {key: reveal(value, inner.get(key), (*keys, key)) for key, value in doc.items()}
    if isinstance(doc, list):
        inner = live if isinstance(live, list) else []
        return [reveal(value, inner[i] if i < len(inner) else None, (*keys, i)) for i, value in enumerate(doc)]
    return live if isinstance(doc, str) and doc.startswith("__YOUR_") and isinstance(live, str) and live else doc
