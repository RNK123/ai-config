"""Task/Outcome Ledger and Critic Decision Logic for free-router."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, Iterator

import common
import policy

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
_DEFAULT_LEDGER_PATH = STATE_DIR / "task-ledger.json"
_DEFAULT_LEDGER_LOCK_PATH = STATE_DIR / ".task-ledger.lock"
LEDGER_PATH = _DEFAULT_LEDGER_PATH
LEDGER_LOCK_PATH = _DEFAULT_LEDGER_LOCK_PATH


def resolve_paths(state_path: Path | None = None) -> tuple[Path, Path]:
    """Return effective (ledger_path, lock_path), following router state_path in tests."""
    if LEDGER_PATH != _DEFAULT_LEDGER_PATH or LEDGER_LOCK_PATH != _DEFAULT_LEDGER_LOCK_PATH:
        return LEDGER_PATH, LEDGER_LOCK_PATH
    if state_path is not None:
        base = Path(state_path).parent
        return base / "task-ledger.json", base / ".task-ledger.lock"
    return LEDGER_PATH, LEDGER_LOCK_PATH
MAX_LEDGER_TASKS = 500
VALID_OUTCOMES = frozenset({"accepted", "changes_requested", "rejected", "failed", "escalated"})
BUCKET_QUOTA_WEIGHTS: dict[str, float] = {
    policy.BUCKET_RENEWING_FREE: 0.0,
    policy.BUCKET_SECONDARY_FREE: 0.0,
    policy.BUCKET_GO_ECO: 1.0,
    policy.BUCKET_GO_PRO: 2.0,
    policy.BUCKET_PAID_LAST_RESORT if hasattr(policy, "BUCKET_PAID_LAST_RESORT") else policy.BUCKET_PAID: 5.0,
}


def new_task_id() -> str:
    return f"tsk-{uuid.uuid4().hex[:12]}"


def provider_from_label(label: str) -> str:
    if "/" in label:
        return label.split("/", 1)[0].strip().lower()
    return (label.strip().lower() or "unknown")


def quota_units_for_label(label: str, *, cache_hit: bool = False) -> float:
    if cache_hit:
        return 0.0
    return BUCKET_QUOTA_WEIGHTS.get(policy.provider_cost_bucket(label), 1.0)


def make_attempt(attempt_num: int, model: str, status: str, *, duration_s: float = 0.0,
                 input_tokens: int = 0, output_tokens: int = 0, error: str = "",
                 verdict: str | None = None, cache_hit: bool = False) -> dict[str, Any]:
    total_tokens = int(input_tokens) + int(output_tokens)
    label = model
    bucket = policy.provider_cost_bucket(label)
    return {
        "attempt": int(attempt_num),
        "model": model,
        "provider": provider_from_label(label),
        "bucket": bucket,
        "status": status,
        "duration_s": round(float(duration_s), 3),
        "input_tokens": int(input_tokens),
        "output_tokens": int(output_tokens),
        "total_tokens": total_tokens,
        "requests": 0 if cache_hit else 1,
        "quota_units": 0.0 if cache_hit else BUCKET_QUOTA_WEIGHTS.get(bucket, 1.0),
        "error": (error or "")[:200],
        "verdict": verdict,
        "cache_hit": bool(cache_hit),
    }


def decide_critic_action(verdict: str | None, *, attempt_count: int = 1, max_retries: int = 1,
                        reviewed_model: str | None = None) -> dict[str, Any]:
    if verdict == "PASS":
        return {"verdict": "PASS", "action": "accept", "should_retry": False,
                "should_escalate": False, "outcome": "accepted", "exclude_model": None}
    if verdict == "CHANGES_REQUESTED":
        if attempt_count <= max_retries:
            return {"verdict": "CHANGES_REQUESTED", "action": "retry", "should_retry": True,
                    "should_escalate": False, "outcome": "changes_requested",
                    "exclude_model": reviewed_model or None}
        return {"verdict": "CHANGES_REQUESTED", "action": "escalate", "should_retry": False,
                "should_escalate": True, "outcome": "escalated",
                "exclude_model": reviewed_model or None}
    return {"verdict": "UNKNOWN", "action": "retry_critic", "should_retry": True,
            "should_escalate": False, "outcome": "rejected", "exclude_model": None}


@contextlib.contextmanager
def _locked_ledger(ledger_path: Path = LEDGER_PATH, lock_path: Path = LEDGER_LOCK_PATH, *, shared: bool = False) -> Iterator[tuple[dict[str, Any], Path]]:
    ledger_path = Path(ledger_path)
    lock_path = Path(lock_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(ledger_path.parent, 0o700)
    except OSError:
        pass
    try:
        os.chmod(lock_path.parent, 0o700)
    except OSError:
        pass
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lock_path, 0o600)
    except OSError:
        pass
    fh = os.fdopen(fd, "r+")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        data = None
        if ledger_path.exists():
            try:
                with open(ledger_path, "r", encoding="utf-8") as rf:
                    data = json.load(rf)
            except (OSError, json.JSONDecodeError):
                data = None
        if not isinstance(data, dict):
            data = {"version": 1, "tasks": [], "redactions_total": 0}
        data.setdefault("version", 1)
        data.setdefault("tasks", [])
        data.setdefault("redactions_total", 0)
        yield data, ledger_path
        if not shared:
            tasks = data.get("tasks", [])
            if isinstance(tasks, list) and len(tasks) > MAX_LEDGER_TASKS:
                data["tasks"] = tasks[-MAX_LEDGER_TASKS:]
            common.atomic_write_json(ledger_path, data, mode=0o600)
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


def _totals_for(attempts: list[dict[str, Any]]) -> dict[str, Any]:
    attempt_count = len(attempts)
    requests = sum(int(a.get("requests", 0) or 0) for a in attempts)
    input_tokens = sum(int(a.get("input_tokens", 0) or 0) for a in attempts)
    output_tokens = sum(int(a.get("output_tokens", 0) or 0) for a in attempts)
    total_tokens = sum(int(a.get("total_tokens", 0) or 0) for a in attempts)
    quota_units = sum(float(a.get("quota_units", 0) or 0) for a in attempts)
    cache_hits = sum(1 for a in attempts if a.get("cache_hit"))
    duration_s = sum(float(a.get("duration_s", 0) or 0) for a in attempts)
    return {
        "attempt_count": attempt_count,
        "requests": requests,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
        "quota_units": quota_units,
        "cache_hits": cache_hits,
        "duration_s": duration_s,
    }


def record_task(task_id: str, role: str, attempts: list[dict[str, Any]], outcome: str, *,
                final_model: str | None = None, verdict: str | None = None,
                tests_status: str | None = None, human_retry: bool = False,
                reviewed_task_id: str | None = None, escalated_from: str | None = None,
                redactions: int = 0, duration_s: float | None = None, note: str = "",
                ledger_path: Path = LEDGER_PATH, lock_path: Path = LEDGER_LOCK_PATH,
                now: float | None = None) -> dict[str, Any]:
    if outcome not in VALID_OUTCOMES:
        outcome = "failed"
    attempts = list(attempts or [])
    totals = _totals_for(attempts)
    if duration_s is None:
        duration_s = totals["duration_s"]
    if final_model is None and attempts:
        final_model = attempts[-1].get("model")
    final_provider = provider_from_label(final_model) if final_model else None
    final_bucket = None
    if final_model:
        try:
            final_bucket = policy.provider_cost_bucket(final_model)
        except Exception:
            final_bucket = None
    ts = float(now if now is not None else time.time())
    entry = {
        "task_id": task_id,
        "ts": ts,
        "role": role,
        "attempts": attempts,
        "outcome": outcome,
        "final_model": final_model,
        "final_provider": final_provider,
        "final_bucket": final_bucket,
        "verdict": verdict,
        "tests_status": tests_status,
        "human_retry": bool(human_retry),
        "reviewed_task_id": reviewed_task_id,
        "escalated_from": escalated_from,
        "redactions": int(redactions or 0),
        "duration_s": round(float(duration_s), 3),
        "note": note,
        "attempt_count": totals["attempt_count"],
        "requests": totals["requests"],
        "input_tokens": totals["input_tokens"],
        "output_tokens": totals["output_tokens"],
        "total_tokens": totals["total_tokens"],
        "quota_units": totals["quota_units"],
        "cache_hits": totals["cache_hits"],
    }
    with _locked_ledger(ledger_path, lock_path) as (data, _path):
        data["tasks"].append(entry)
        data["redactions_total"] = int(data.get("redactions_total", 0)) + max(0, int(redactions or 0))
        if reviewed_task_id is not None and verdict in ("PASS", "CHANGES_REQUESTED"):
            for t in reversed(data["tasks"]):
                if t.get("task_id") == reviewed_task_id and t is not entry:
                    if verdict == "CHANGES_REQUESTED":
                        t["outcome"] = "changes_requested"
                    else:
                        t["outcome"] = "accepted"
                    t["verdict"] = verdict
                    t["updated_ts"] = ts
                    break
    return entry


def update_task_outcome(task_id: str, outcome: str, *, tests_status: str | None = None,
                        human_retry: bool | None = None, verdict: str | None = None,
                        escalated_to: str | None = None, note: str | None = None,
                        ledger_path: Path = LEDGER_PATH, lock_path: Path = LEDGER_LOCK_PATH,
                        now: float | None = None) -> bool:
    if outcome not in VALID_OUTCOMES:
        raise ValueError(f"Invalid outcome {outcome!r}; expected one of {sorted(VALID_OUTCOMES)}")
    with _locked_ledger(ledger_path, lock_path) as (data, _path):
        tasks = data.get("tasks", [])
        for t in reversed(tasks):
            if t.get("task_id") == task_id:
                t["outcome"] = outcome
                if tests_status is not None:
                    t["tests_status"] = tests_status
                if human_retry is not None:
                    t["human_retry"] = bool(human_retry)
                if verdict is not None:
                    t["verdict"] = verdict
                if escalated_to is not None:
                    t["escalated_to"] = escalated_to
                if note is not None:
                    t["note"] = note
                t["updated_ts"] = float(now if now is not None else time.time())
                return True
    return False


def record_redactions(count: int, *, ledger_path: Path = LEDGER_PATH, lock_path: Path = LEDGER_LOCK_PATH) -> None:
    if count and count > 0:
        with _locked_ledger(ledger_path, lock_path) as (data, _path):
            data["redactions_total"] = int(data.get("redactions_total", 0)) + int(count)


def _group_stats(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    g_tasks = len(tasks)
    accepted = sum(1 for t in tasks if t.get("outcome") == "accepted")
    changes_requested = sum(1 for t in tasks if t.get("outcome") == "changes_requested")
    rejected = sum(1 for t in tasks if t.get("outcome") == "rejected")
    failed = sum(1 for t in tasks if t.get("outcome") == "failed")
    escalated = sum(1 for t in tasks if t.get("outcome") == "escalated")
    human_retries = sum(1 for t in tasks if t.get("human_retry"))
    cache_hits = sum(int(t.get("cache_hits", 0) or 0) for t in tasks)
    attempts = sum(int(t.get("attempt_count", 0) or 0) for t in tasks)
    requests = sum(int(t.get("requests", 0) or 0) for t in tasks)
    total_tokens = sum(int(t.get("total_tokens", 0) or 0) for t in tasks)
    quota_units = sum(float(t.get("quota_units", 0) or 0) for t in tasks)
    return {
        "tasks": g_tasks,
        "accepted": accepted,
        "changes_requested": changes_requested,
        "rejected": rejected,
        "failed": failed,
        "escalated": escalated,
        "human_retries": human_retries,
        "cache_hits": cache_hits,
        "acceptance_rate": round(accepted / g_tasks, 4) if g_tasks else 0.0,
        "failure_rate": round((g_tasks - accepted) / g_tasks, 4) if g_tasks else 0.0,
        "attempts": attempts,
        "avg_attempts": round(attempts / g_tasks, 3) if g_tasks else 0.0,
        "requests": requests,
        "total_tokens": total_tokens,
        "quota_units": round(quota_units, 3),
        "requests_per_accepted": round(requests / accepted, 2) if accepted else None,
        "tokens_per_accepted": round(total_tokens / accepted, 1) if accepted else None,
        "quota_units_per_accepted": round(quota_units / accepted, 3) if accepted else None,
    }


def summarize_ledger(*, ledger_path: Path = LEDGER_PATH, lock_path: Path = LEDGER_LOCK_PATH,
                     since_s: float | None = None, now: float | None = None) -> dict[str, Any]:
    now_ts = float(now if now is not None else time.time())
    with _locked_ledger(ledger_path, lock_path, shared=True) as (data, _path):
        tasks = list(data.get("tasks", []))
        redactions_total = int(data.get("redactions_total", 0) or 0)
    if since_s is not None:
        cutoff = now_ts - float(since_s)
        tasks = [t for t in tasks if float(t.get("ts", 0) or 0) >= cutoff]
    totals = _group_stats(tasks)

    def key_role(t):
        return t.get("role") or "unknown"

    def key_model(t):
        m = t.get("final_model")
        if not m and t.get("attempts"):
            m = (t["attempts"][0] or {}).get("model")
        return m or "unknown"

    def key_provider(t):
        p = t.get("final_provider")
        if not p:
            m = key_model(t)
            p = provider_from_label(m) if m else "unknown"
        return p or "unknown"

    def build(keys_fn):
        groups: dict[str, list[dict[str, Any]]] = {}
        for t in tasks:
            groups.setdefault(keys_fn(t), []).append(t)
        return {k: _group_stats(v) for k, v in groups.items()}

    by_role = build(key_role)
    by_model = build(key_model)
    by_provider = build(key_provider)
    return {
        "totals": totals,
        "by_role": by_role,
        "by_model": by_model,
        "by_provider": by_provider,
        "redactions_total": redactions_total,
        "window_s": since_s,
        "now": now_ts,
    }


def _fmt_pct(val: float) -> str:
    return f"{float(val) * 100.0:.1f}%"


def _fmt_opt(val: float | None, decimals: int = 2) -> str:
    if val is None:
        return "-"
    return f"{val:.{decimals}f}"


def format_ledger_report(summary: dict[str, Any], *, limit: int = 12, compact: bool = False) -> str:
    totals = summary.get("totals", {})
    if compact:
        lines = [
            f"  tasks={totals.get('tasks', 0)} accepted={totals.get('accepted', 0)} "
            f"({_fmt_pct(totals.get('acceptance_rate', 0.0))}) "
            f"changes_req={totals.get('changes_requested', 0)} failed={totals.get('failed', 0)} "
            f"escalated={totals.get('escalated', 0)} cache_hits={totals.get('cache_hits', 0)}",
            f"  req/acc={_fmt_opt(totals.get('requests_per_accepted'), 2)} "
            f"tok/acc={_fmt_opt(totals.get('tokens_per_accepted'), 0)} "
            f"quota/acc={_fmt_opt(totals.get('quota_units_per_accepted'), 3)} "
            f"redactions={summary.get('redactions_total', 0)}",
        ]
        return "\n".join(lines)
    lines = []
    lines.append("Overall:")
    lines.append(
        f"  tasks={totals.get('tasks', 0)} accepted={totals.get('accepted', 0)} "
        f"changes_req={totals.get('changes_requested', 0)} rejected={totals.get('rejected', 0)} "
        f"failed={totals.get('failed', 0)} escalated={totals.get('escalated', 0)} "
        f"human_retries={totals.get('human_retries', 0)} cache_hits={totals.get('cache_hits', 0)}"
    )
    lines.append(
        f"  acceptance={_fmt_pct(totals.get('acceptance_rate', 0.0))} "
        f"failure={_fmt_pct(totals.get('failure_rate', 0.0))} "
        f"avg_attempts={totals.get('avg_attempts', 0.0)} "
        f"req/acc={_fmt_opt(totals.get('requests_per_accepted'), 2)} "
        f"tok/acc={_fmt_opt(totals.get('tokens_per_accepted'), 0)} "
        f"quota/acc={_fmt_opt(totals.get('quota_units_per_accepted'), 3)} "
        f"redactions={summary.get('redactions_total', 0)}"
    )
    lines.append("By Role:")
    for k, v in sorted((summary.get("by_role") or {}).items()):
        lines.append(
            f"  {k:<16} tasks={v['tasks']:<4} acc={v['accepted']:<4} "
            f"rate={_fmt_pct(v['acceptance_rate']):<6} fail={_fmt_pct(v['failure_rate']):<6} "
            f"req/acc={_fmt_opt(v['requests_per_accepted'], 2):<6} "
            f"tok/acc={_fmt_opt(v['tokens_per_accepted'], 0):<8} "
            f"q/acc={_fmt_opt(v['quota_units_per_accepted'], 3)}"
        )
    lines.append(f"By Model (top {limit}):")
    models = sorted((summary.get("by_model") or {}).items(), key=lambda kv: kv[1].get("tasks", 0), reverse=True)[:limit]
    for k, v in models:
        lines.append(
            f"  {k:<48} tasks={v['tasks']:<4} acc={v['accepted']:<4} "
            f"rate={_fmt_pct(v['acceptance_rate']):<6} fail={_fmt_pct(v['failure_rate']):<6} "
            f"req/acc={_fmt_opt(v['requests_per_accepted'], 2):<6} "
            f"tok/acc={_fmt_opt(v['tokens_per_accepted'], 0):<8} "
            f"q/acc={_fmt_opt(v['quota_units_per_accepted'], 3)}"
        )
    lines.append("By Provider:")
    for k, v in sorted((summary.get("by_provider") or {}).items()):
        lines.append(
            f"  {k:<20} tasks={v['tasks']:<4} acc={v['accepted']:<4} "
            f"rate={_fmt_pct(v['acceptance_rate']):<6} fail={_fmt_pct(v['failure_rate']):<6} "
            f"req/acc={_fmt_opt(v['requests_per_accepted'], 2):<6} "
            f"tok/acc={_fmt_opt(v['tokens_per_accepted'], 0):<8} "
            f"q/acc={_fmt_opt(v['quota_units_per_accepted'], 3)}"
        )
    return "\n".join(lines) + "\n"
