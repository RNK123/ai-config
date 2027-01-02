"""Read-only weekly health and model discovery radar for free-router.

Never modifies router.toml or router-state.json.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import engine
import state
import text
import usage

_EXCLUDE_RE = re.compile(
    r"tts|audio|image|video|embed|live|transcribe|guard|whisper|orpheus|"
    r"aqa|lyria|genie|banana|seedance|wan-|robotics|computer-use|research|-batch",
    re.I,
)
_LINE_NUM_RE = re.compile(r"\b([1-8])\b")


def _check_bug(ans: str) -> bool:
    low = ans.lower()
    return any(word in low for word in ("unlink", "rmdir", "rmtree", "dir", "folder", "dossier"))


def _check_json(ans: str) -> bool:
    try:
        return json.loads(text.strip_fence(ans).strip()) == {"host": "127.0.0.1", "port": 8080}
    except (ValueError, TypeError):
        return False


def _check_line(ans: str) -> bool:
    found = set(_LINE_NUM_RE.findall(ans))
    return found == {"6"}


CHECKS: tuple[tuple[str, str, Any], ...] = (
    (
        "bug",
        "Name the bug in this Python function in one short sentence.\n"
        "def cleanup(path):\n"
        "    if path.is_dir():\n"
        "        path.unlink()\n",
        _check_bug,
    ),
    (
        "json",
        "Return only a raw JSON object with keys host (string) and port (integer), no prose:\n"
        "host: 127.0.0.1\nport: 8080\n",
        _check_json,
    ),
    (
        "line",
        "Which exact line number mutates `total`? Answer with only the line number.\n"
        "1: def run(items):\n"
        "2:     total = 0\n"
        "3:     label = 'sum'\n"
        "4:     for item in items:\n"
        "5:         if item > 0:\n"
        "6:             total += item\n"
        "7:     print(label)\n"
        "8:     return total\n",
        _check_line,
    ),
)


def probe_model(label: str, timeout_s: float = 35.0) -> dict[str, Any]:
    limits = engine.policy()["limits"]
    passed = 0
    total_s = 0.0
    errors: list[str] = []
    for name, prompt, check in CHECKS:
        started = time.monotonic()
        budget = engine.answer_budget(label, len(prompt.encode()), 1024) or 1024
        try:
            raw, _used, _trunc = engine._call(label, [{"role": "user", "content": prompt}], budget, started + timeout_s, limits)
            ans = text.clean(raw)
            if reason := text.problem(ans):
                errors.append(f"{name}:{reason}")
            elif check(ans):
                passed += 1
            else:
                errors.append(f"{name}:wrong")
        except Exception as exc:
            errors.append(f"{name}:{str(exc)[:80]}")
        total_s += time.monotonic() - started
    status = "ok" if passed >= 2 else ("weak" if passed == 1 else "fail")
    return {"score": passed, "total": len(CHECKS), "avg_s": round(total_s / len(CHECKS), 2), "status": status, "errors": errors}


def _num(val: Any) -> float | None:
    try:
        return float(val) if val is not None and not isinstance(val, bool) else None
    except (TypeError, ValueError):
        return None


def _interesting(provider: str, item: dict[str, Any]) -> bool:
    model_id = str(item.get("id", ""))
    if not model_id or _EXCLUDE_RE.search(model_id):
        return False
    if provider == "vercel":
        pricing = item.get("pricing")
        if not isinstance(pricing, dict):
            return False
        pin, pout = _num(pricing.get("input")), _num(pricing.get("output"))
        return pin is not None and pout is not None and pin <= 0.35e-6 and pout <= 1.5e-6
    return True


def discover(
    conns: dict[str, tuple[str, str]],
    policy: dict[str, Any],
    prev_known: dict[str, list[str]],
) -> tuple[list[str], dict[str, list[str]], dict[str, list[str]], list[str]]:
    roles = policy.get("roles", {}) if isinstance(policy, dict) else {}
    configured: dict[str, list[str]] = {}
    for models in roles.values():
        for label in models:
            if "/" in label:
                prov, model = label.split("/", 1)
                prov = prov.lower()
                configured.setdefault(prov, [])
                if model not in configured[prov]:
                    configured[prov].append(model)
    providers = set(configured) | {p.lower() for p in policy.get("providers", {})}
    removed: list[str] = []
    new_candidates: dict[str, list[str]] = {}
    current_known: dict[str, list[str]] = dict(prev_known)
    fetch_errors: list[str] = []

    for prov in sorted(providers):
        conn = conns.get(prov)
        if not conn:
            continue
        base_url, key = conn
        try:
            raw = usage._get(f"{base_url.rstrip('/')}/models", key)
            items = [x for x in (raw.get("data") or []) if isinstance(x, dict)]
        except Exception as exc:
            fetch_errors.append(f"{prov}: {str(exc)[:120]}")
            continue
        if not items:
            continue
        ids = {str(x.get("id", "")).lower() for x in items}
        ids |= {i.removeprefix("models/") for i in ids if i.startswith("models/")}
        for model in configured.get(prov, []):
            if model.lower() not in ids:
                removed.append(f"{prov}/{model}")
        interesting = sorted({str(x.get("id", "")).removeprefix("models/") for x in items if _interesting(prov, x)})
        had_baseline = bool(prev_known.get(prov))
        if had_baseline:
            prev_set = set(prev_known[prov])
            fresh = [m for m in interesting if m not in prev_set]
            if fresh:
                new_candidates[prov] = fresh
        current_known[prov] = interesting
    return removed, new_candidates, current_known, fetch_errors


def _active_models(policy: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for models in policy.get("roles", {}).values():
        for label in models:
            if label not in seen:
                seen.append(label)
    return seen


def run(extra_models: list[str] | tuple[str, ...] = (), notify: bool = False, timeout_s: float = 35.0) -> dict[str, Any]:
    prev = state.read_json(state.PROBE_FILE)
    prev_known = prev.get("known_models") if isinstance(prev.get("known_models"), dict) else {}
    policy = engine.policy()
    active = _active_models(policy)
    to_probe = list(dict.fromkeys([*active, *extra_models]))
    conns = engine.connections()

    by_provider: dict[str, list[str]] = {}
    for label in to_probe:
        by_provider.setdefault(state.provider_of(label), []).append(label)

    def _probe_group(labels: list[str]) -> dict[str, dict[str, Any]]:
        return {label: probe_model(label, timeout_s) for label in labels}

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(4, len(by_provider)))) as pool:
        for group_res in pool.map(_probe_group, by_provider.values()):
            results.update(group_res)

    removed, new_candidates, current_known, fetch_errors = discover(conns, policy, prev_known)

    alerts: list[str] = [f"Modèle disparu : {label}" for label in removed]
    for label in active:
        res = results[label]
        if res["score"] < 2:
            alerts.append(f"Modèle dégradé ({res['score']}/{res['total']}) : {label}")
        if res["avg_s"] > 45:
            alerts.append(f"Modèle très lent ({res['avg_s']} s) : {label}")
    for prov, models in new_candidates.items():
        shown = ", ".join(models[:10])
        suffix = f" (+{len(models) - 10})" if len(models) > 10 else ""
        alerts.append(f"Nouveaux modèles à essayer ({prov}) : {shown}{suffix}")

    report = {
        "at": int(time.time()),
        "models": results,
        "removed": removed,
        "new_candidates": new_candidates,
        "known_models": current_known,
        "fetch_errors": fetch_errors,
        "alerts": alerts,
    }
    state.write_json(state.PROBE_FILE, report)
    if notify and alerts:
        try:
            subprocess.run(["notify-send", "Free Router — Radar modèles", "\n".join(alerts[:4])], timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
    return report


def format_report(report: dict[str, Any]) -> str:
    lines = ["Radar modèles :"]
    for label, res in sorted(report.get("models", {}).items()):
        lines.append(f"  {label:<46} {res['score']}/{res['total']}  {res['avg_s']:>5.2f} s  [{res['status']}]")
    alerts = report.get("alerts") or []
    if alerts:
        lines.append("")
        lines.extend(f"! {a}" for a in alerts)
    else:
        lines.append("Tous les modèles actifs sont en forme.")
    return "\n".join(lines)
