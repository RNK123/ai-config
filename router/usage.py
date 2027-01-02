from __future__ import annotations

import time
import urllib.request
import urllib.error
import json
from typing import Any

import engine
import state


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _get(url: str, key: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {key}", "User-Agent": "ai-config-free-router/2"})
    try:
        with _OPENER.open(req, timeout=15) as r:
            data = r.read()
    except urllib.error.HTTPError as e:
        raise OSError(f"HTTP {e.code}") from e
    except Exception as e:
        raise OSError(str(e)) from e
    try:
        obj = json.loads(data.decode("utf-8", "replace"))
    except Exception as e:
        raise ValueError(str(e)) from e
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    return obj


def _g(d: dict, *names: str) -> Any:
    for n in names:
        if n in d:
            return d[n]
    return None


def _iso_to_ts(v: Any) -> int:
    if isinstance(v, (int, float)):
        n = float(v)
        return int(n / 1000 if n > 1e11 else n)
    if isinstance(v, str) and v.strip():
        try:
            import datetime

            s = v.strip().replace("Z", "+00:00")
            dt = datetime.datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return int(dt.timestamp())
        except Exception:
            return 0
    return 0


def refresh() -> list[str]:
    warnings: list[str] = []
    prev: dict[str, Any] = {}
    try:
        loaded = state.read_json(state.QUOTA_FILE)
        if isinstance(loaded, dict):
            prev = loaded
    except Exception:
        pass

    now = int(time.time())
    data: dict[str, Any] = {"version": 2, "updated_at": now, "errors": {}}
    conns = engine.connections()

    # opencode-go
    oc = conns.get("opencode-go")
    if oc:
        _base, key = oc
        try:
            raw = _get("https://opencode.ai/inference/go/v1/usage", key)
            wrapped = raw.get("usage") or raw.get("data") or raw
            if not isinstance(wrapped, dict):
                wrapped = raw
            windows: dict[str, dict] = {}
            rate_limited = False
            for name in ("rolling", "weekly", "monthly"):
                w = _g(wrapped, name, name.capitalize())
                if not isinstance(w, dict):
                    w = {}
                status = str(_g(w, "status", "Status") or "ok")
                try:
                    percent = float(_g(w, "used_percent", "usedPercent", "percent", "percentage"))
                except (TypeError, ValueError):
                    percent = 0.0
                if percent is None:
                    percent = 0.0
                resets_raw = _g(w, "resets_at", "resetsAt", "reset_at", "resetAt", "reset_time", "resetTime")
                reset_ts = _iso_to_ts(resets_raw)
                hours_left = max(0.0, (reset_ts - now) / 3600.0) if reset_ts > now else 0.0
                windows[name] = {
                    "status": status,
                    "percent": percent,
                    "resets_at": resets_raw if isinstance(resets_raw, str) else (str(resets_raw) if resets_raw is not None else ""),
                    "reset_ts": reset_ts,
                    "hours_left": hours_left,
                }
                if percent >= 100 or (status.strip() and status.lower() not in ("ok", "active")):
                    rate_limited = True
            data["opencode_go"] = {
                "fetched_at": now,
                "mode": "rate_limited" if rate_limited else "normal",
                "rate_limited": rate_limited,
                "rolling": windows["rolling"],
                "weekly": windows["weekly"],
                "monthly": windows["monthly"],
            }
        except Exception as exc:
            if isinstance(prev.get("opencode_go"), dict):
                data["opencode_go"] = prev["opencode_go"]
            msg = str(exc)[:160]
            data["errors"]["opencode-go"] = msg
            warnings.append(f"opencode-go quota unavailable: {msg}")

    # openrouter
    orr = conns.get("openrouter")
    if orr:
        _base, key = orr
        try:
            raw = _get("https://openrouter.ai/api/v1/key", key)
            d = raw.get("data") if isinstance(raw.get("data"), dict) else raw
            if not isinstance(d, dict):
                d = {}
            limit_remaining = d.get("limit_remaining", None)
            if limit_remaining is not None:
                limit_remaining = float(limit_remaining)
            data["openrouter"] = {
                "fetched_at": now,
                "limit_remaining": limit_remaining,
                "paid_blocked": limit_remaining is not None and limit_remaining <= 0.25,
            }
        except Exception as exc:
            if isinstance(prev.get("openrouter"), dict):
                data["openrouter"] = prev["openrouter"]
            msg = str(exc)[:160]
            data["errors"]["openrouter"] = msg
            warnings.append(f"openrouter quota unavailable: {msg}")

    # models
    policy = engine.policy()
    roles = policy.get("roles", {}) if isinstance(policy, dict) else {}
    providers_used: set[str] = set()
    labels_by_provider: dict[str, list[str]] = {}
    for _role, models in (roles.items() if isinstance(roles, dict) else []):
        for entry in (models or []):
            if "/" in str(entry):
                prov, model = str(entry).split("/", 1)
                prov = prov.lower()
                providers_used.add(prov)
                labels_by_provider.setdefault(prov, []).append(model)

    for prov in providers_used:
        conn = conns.get(prov)
        if not conn:
            continue
        base_url, key = conn
        try:
            raw = _get(f"{base_url.rstrip('/')}/models", key)
            items = raw.get("data", [])
            if not isinstance(items, list) or not items:
                continue
            ids = {str(x.get("id", "")).lower() for x in items if isinstance(x, dict)}
            ids |= {i.removeprefix("models/") for i in ids if i.startswith("models/")}
            for label in dict.fromkeys(labels_by_provider.get(prov, [])):  # a model can serve several roles
                if label.lower() not in ids:
                    warnings.append(f"{prov}/{label} is no longer offered")
        except Exception as exc:
            msg = str(exc)[:160]
            data["errors"][f"{prov}/models"] = msg
            warnings.append(f"{prov} models check failed: {msg}")
            continue

    state.write_json(state.QUOTA_FILE, data)
    return warnings


__all__ = ["refresh", "_get"]
