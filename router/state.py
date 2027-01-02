"""Router state persistence and helpers."""

import contextlib, fcntl, json, os, tempfile, time
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(os.environ.get("FREE_ROUTER_HOME") or Path.home() / ".gemini/config/free-router")
STATE_FILE = ROOT / "router-state.json"
QUOTA_FILE = ROOT / "quota-state.json"
PROBE_FILE = ROOT / "probe-report.json"
JOBS_DIR = ROOT / "agent-jobs"
LOCK_FILE = ROOT / ".router-state.lock"
DAY = 86400


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def read_json(path):
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _fresh():
    return {"version": 2, "model_cooldowns": {}, "provider_cooldowns": {}, "recent": {}, "calls": {}, "daily": {}}


def _dict(v):
    return v if isinstance(v, dict) else {}


def _until(entry):
    try:
        return float(entry.get("until", 0) or 0) if isinstance(entry, dict) else 0.0
    except (TypeError, ValueError):
        return 0.0


def load():
    data = read_json(STATE_FILE)
    if not isinstance(data, dict) or data.get("version") != 2:
        return _fresh()
    out = _fresh()
    for name in ("model_cooldowns", "provider_cooldowns"):
        out[name] = {k.lower(): v for k, v in _dict(data.get(name)).items() if isinstance(v, dict) and isinstance(v.get("reason", ""), str)}
    out["recent"] = {k.lower(): v for k, v in _dict(data.get("recent")).items()
                     if isinstance(v, dict) and isinstance(v.get("results", ""), str) and isinstance(v.get("at", 0), (int, float))}
    out["calls"] = {k.lower(): [t for t in v if isinstance(t, (int, float))] for k, v in _dict(data.get("calls")).items() if isinstance(v, list)}
    out["daily"] = {d: dict(v) for d, v in _dict(data.get("daily")).items() if isinstance(v, dict)}
    return out


@contextlib.contextmanager
def locked():
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "a") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        state = load()
        try:
            yield state
        except BaseException:
            fcntl.flock(lf, fcntl.LOCK_UN)
            raise
        _prune(state)
        write_json(STATE_FILE, state)
        fcntl.flock(lf, fcntl.LOCK_UN)


def _prune(state):
    now = time.time()
    for name in ("model_cooldowns", "provider_cooldowns"):
        state[name] = {k: v for k, v in _dict(state.get(name)).items() if isinstance(v, dict) and _until(v) > now}
    state["calls"] = {k: [t for t in v if isinstance(t, (int, float)) and now - t < 60]
                      for k, v in _dict(state.get("calls")).items() if isinstance(v, list)}
    state["calls"] = {k: v for k, v in state["calls"].items() if v}
    state["recent"] = {k: v for k, v in _dict(state.get("recent")).items()
                       if isinstance(v, dict) and isinstance(v.get("at", 0), (int, float)) and v["at"] >= now - 7 * 86400}
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).date().isoformat()
    state["daily"] = {d: v for d, v in _dict(state.get("daily")).items() if isinstance(v, dict) and d >= cutoff}


def provider_of(label):
    return label.lower().split("/", 1)[0]


def cooling(state, label, now):
    label = label.lower()
    best = 0.0
    for section, key in (("model_cooldowns", label), ("provider_cooldowns", provider_of(label))):
        until = _until(_dict(state.get(section, {})).get(key))
        if until > now:
            best = max(best, until - now)
    return best


def calls_last_minute(state, provider, now):
    values = _dict(state.get("calls", {})).get(provider.lower(), [])
    return sum(1 for t in values if isinstance(t, (int, float)) and now - t < 60) if isinstance(values, list) else 0


def is_weak(state, label, now):
    r = _dict(state.get("recent", {})).get(label.lower())
    if not isinstance(r, dict) or not isinstance(r.get("results", ""), str):
        return False
    results = r["results"]
    if len(results) < 4 or now - r.get("at", 0) >= 6 * 3600:
        return False
    last10 = results[-10:]
    return last10.count("1") < len(last10) / 2


_SIMPLE_COOLDOWNS = {402: (24 * 3600, True), 401: (12 * 3600, True), 403: (12 * 3600, False), 404: (7 * 86400, False), 413: (0, False)}


def cooldown_for(status, reason, retry_after, now):
    if status in _SIMPLE_COOLDOWNS:
        return _SIMPLE_COOLDOWNS[status]
    reason_l = (reason or "").lower()
    if status == 429:
        if any(w in reason_l for w in ("per day", "daily", "rpd", "tpd")):
            midnight = datetime.fromtimestamp(now, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            return (midnight.timestamp() - now), True
        return max(20, min(retry_after if retry_after is not None else 60, 3600)), True
    if status is not None and 500 <= status < 600:
        return 180, False
    if reason_l in ("timeout", "network"):
        return 180, False
    return 600, False


def _touch_recent(state, label, result):
    now = time.time()
    recent = state.setdefault("recent", {})
    r = recent.get(label) if isinstance(recent, dict) else None
    if not isinstance(r, dict):
        r = recent[label] = {"results": "", "at": now}
    base = r.get("results", "") if isinstance(r.get("results", ""), str) else ""
    r["results"] = (base + result)[-20:]
    r["at"] = now
    return now


def _daily(state, label, now):
    day = state.setdefault("daily", {}).setdefault(datetime.fromtimestamp(now, timezone.utc).date().isoformat(), {})
    d = day.get(label) if isinstance(day, dict) else None
    if not isinstance(d, dict):
        d = day[label] = {"ok": 0, "err": 0, "in": 0, "out": 0, "seconds": 0.0}
    return d


def claim(label):
    with locked() as state:
        calls = state.setdefault("calls", {})
        if not isinstance(calls, dict):
            calls = state["calls"] = {}
        prov = provider_of(label)
        if not isinstance(calls.get(prov), list):
            calls[prov] = []
        calls[prov].append(time.time())


def record_ok(label, seconds, tokens_in, tokens_out):
    label = label.lower()
    with locked() as state:
        now = _touch_recent(state, label, "1")
        d = _daily(state, label, now)
        d["ok"] += 1
        d["in"] += tokens_in
        d["out"] += tokens_out
        d["seconds"] += seconds
        state.setdefault("model_cooldowns", {}).pop(label, None)


def record_error(label, status, reason, retry_after=None):
    label = label.lower()
    with locked() as state:
        now = _touch_recent(state, label, "0")
        _daily(state, label, now)["err"] += 1
        secs, whole = cooldown_for(status, reason, retry_after, now)
        if secs > 0:
            section = state.setdefault("provider_cooldowns" if whole else "model_cooldowns", {})
            key = provider_of(label) if whole else label
            if _until(section.get(key)) <= now + secs:
                section[key] = {"until": now + secs, "reason": reason}


def reset():
    with locked() as state:
        state["model_cooldowns"] = {}
        state["provider_cooldowns"] = {}
        state["recent"] = {}


def usage(days=7):
    state = load()
    today = datetime.now(timezone.utc).date()
    totals = {}
    for i in range(days):
        for label, value in _dict(state.get("daily", {})).get((today - timedelta(days=i)).isoformat(), {}).items():
            if not isinstance(value, dict):
                continue
            t = totals.setdefault(label, {"ok": 0, "err": 0, "in": 0, "out": 0, "seconds": 0.0})
            for k in ("ok", "err", "in", "out", "seconds"):
                if isinstance(value.get(k, 0), (int, float)):
                    t[k] += value[k]
    return totals
