"""The `free-router` command."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import engine
import probe
import state
import text
import tools
import usage

TOTAL_S = 300  # no MCP client is waiting here


def _given(value: str | None, file: str | None, what: str) -> str:
    if file:
        value = sys.stdin.read() if file == "-" else Path(file).expanduser().read_text(encoding="utf-8")
    elif value is None and not sys.stdin.isatty():
        value = sys.stdin.read()
    if not (value or "").strip():
        raise ValueError(f"{what} is missing")
    return value


def _diff(ns: argparse.Namespace) -> str:
    """The requested changes, new files included."""

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", "-C", ns.cwd, *args], capture_output=True, text=True, errors="replace", timeout=60)

    if ns.diff_range:
        done = git("diff", ns.diff_range, "--")
    elif ns.staged:
        done = git("diff", "--cached")
    else:
        done = git("diff", "HEAD")
        done = done if done.returncode == 0 else git("diff")  # no commit yet
    if done.returncode != 0:
        raise ValueError(f"git diff failed: {done.stderr.strip()[:200]}")
    if ns.diff_range or ns.staged:
        return done.stdout
    names = git("ls-files", "-z", "--others", "--exclude-standard").stdout.split(chr(0))
    new = [Path(ns.cwd, name) for name in names if name]
    new = [p for p in new if p.is_file() and not p.is_symlink() and p.stat().st_size < 200_000 and not text.is_secret_path(p)]
    return done.stdout + (f"\nNew files:\n{text.read_files([str(p) for p in new], 400_000)}" if new else "")


def _ask(ns: argparse.Namespace) -> str:
    wants_diff = ns.diff or ns.staged or ns.diff_range
    prompt = (ns.prompt or "Explain these changes.") if wants_diff else _given(ns.prompt, ns.prompt_file, "the question")
    if wants_diff:
        prompt += f"\n\n{_diff(ns)}"
    return tools.ask(prompt, ns.system or "", ns.max_tokens, total_s=TOTAL_S, quality=ns.quality)


def _review(ns: argparse.Namespace) -> str:
    body = text.read_files(ns.files, 1_000_000, numbered=True) if ns.files else _diff(ns)
    if not body.strip():
        raise ValueError("nothing to review")
    request = f"{ns.instruction or ''}\n\n{body}".strip()
    return tools.ask(request, max_tokens=ns.max_tokens, mode="critic", exclude_model=ns.exclude_model, total_s=TOTAL_S, quality=ns.quality)


def _analyze(ns: argparse.Namespace) -> str:
    wanted = _given(ns.instruction, ns.instruction_file, "the instruction (-i)")
    return tools.analyze(ns.paths + ns.more_paths, wanted, ns.max_tokens, TOTAL_S, quality=ns.quality)


def _draft(ns: argparse.Namespace) -> str:
    wanted = _given(ns.instruction, ns.instruction_file, "the instruction (-i)")
    return tools.draft(ns.output, wanted, ns.context, ns.max_tokens, TOTAL_S, quality=ns.quality)


def _probe(ns: argparse.Namespace) -> str:
    return probe.format_report(probe.run(ns.try_models, notify=ns.notify))


def _agent(ns: argparse.Namespace) -> str:
    task = _given(ns.task or ns.task_text, ns.task_file, "the task")
    return tools.agent_task(ns.workspace, task, ns.timeout, ns.background, longest_s=600)


def _refresh(ns: argparse.Namespace) -> str:
    return "\n".join(usage.refresh()) or "Quotas à jour."


def _reset(ns: argparse.Namespace) -> str:
    state.reset()
    return "Pauses effacées."


def _status(ns: argparse.Namespace) -> str:
    now, current, quota, week = time.time(), state.load(), state.read_json(state.QUOTA_FILE), state.usage()
    resting = {**current["provider_cooldowns"], **current["model_cooldowns"]}
    resting = {name: entry for name, entry in resting.items() if entry["until"] > now}
    if ns.json:
        return json.dumps({"week": week, "resting": resting, "quota": quota}, indent=1, ensure_ascii=False)
    lines = ["Sept derniers jours :"]
    for label, row in sorted(week.items(), key=lambda item: -item[1]["ok"]):
        speed = f"{row['seconds'] / row['ok']:.1f} s en moyenne" if row["ok"] else ""
        lines.append(f"  {label:<42} {row['ok']:>5} réussies {row['err']:>4} échecs  {speed}")
    for name, entry in resting.items():
        lines.append(f"En pause encore {int((entry['until'] - now) / 60) + 1} min : {name} ({entry['reason']})")
    listed = {state.provider_of(label) for models in engine.policy()["roles"].values() for label in models}
    if missing := sorted(listed - engine.connections().keys()):
        lines.append(f"Sans clé : {', '.join(missing)}")
    if go := quota.get("opencode_go"):
        used = {name: go.get(name, {}).get("percent", 0) for name in ("rolling", "weekly", "monthly")}
        lines.append(f"OpenCode Go utilisé : {used['rolling']:.0f} % sur 5 h, {used['weekly']:.0f} % semaine, {used['monthly']:.0f} % mois")
    if isinstance(errs := quota.get("errors"), dict) and errs:
        lines.append(f"Erreurs de relevé quota : {', '.join(f'{k} ({v})' for k, v in errs.items())}")
    updated_at = quota.get("updated_at")
    if isinstance(updated_at, (int, float)) and now - updated_at > 6 * 3600:
        lines.append(f"Données de quota anciennes (relevé il y a {int((now - updated_at) // 3600)} h).")
    probe_report = state.read_json(state.PROBE_FILE)
    if probe_alerts := probe_report.get("alerts"):
        if isinstance(probe_alerts, list):
            lines.append(f"Radar modèles : {' ; '.join(str(a) for a in probe_alerts)}")
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="free-router", description="Send routine work to free models.")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    def command(name: str, run: object, about: str, max_tokens: int = 0, aliases: tuple[str, ...] = ()) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=about, description=about, aliases=aliases)
        sub.set_defaults(run=run)
        if max_tokens:
            sub.add_argument("--max-tokens", type=int, default=max_tokens)
        return sub

    def diff_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--diff", action="store_true", help="uncommitted changes, new files included")
        sub.add_argument("--staged", "--cached", action="store_true")
        sub.add_argument("--diff-range", help="for example main..HEAD")
        sub.add_argument("-C", "--cwd", default=".")

    sub = command("ask", _ask, "ask a question", 4096)
    sub.add_argument("prompt", nargs="?")
    sub.add_argument("--prompt-file", help="- for standard input")
    sub.add_argument("-s", "--system")
    sub.add_argument("-q", "--quality", choices=["fast", "thorough"], default="")
    diff_options(sub)

    sub = command("review", _review, "adversarial review of a diff or of files", 4096)
    sub.add_argument("--files", nargs="+")
    sub.add_argument("-i", "--instruction")
    sub.add_argument("--exclude-model", default="", help="the author of the code")
    sub.add_argument("-q", "--quality", choices=["fast", "thorough"], default="")
    diff_options(sub)

    sub = command("analyze", _analyze, "question about local files", 6144)
    sub.add_argument("more_paths", nargs="*", metavar="path")
    sub.add_argument("-p", "--paths", nargs="+", action="extend", default=[])
    sub.add_argument("-i", "--instruction")
    sub.add_argument("--instruction-file", help="- for standard input")
    sub.add_argument("-q", "--quality", choices=["fast", "thorough"], default="")

    sub = command("draft", _draft, "write one complete file", 8192)
    sub.add_argument("-o", "--output", required=True)
    sub.add_argument("-c", "--context", nargs="+", action="extend", default=[])
    sub.add_argument("-i", "--instruction")
    sub.add_argument("--instruction-file", help="- for standard input")
    sub.add_argument("-q", "--quality", choices=["fast", "thorough"], default="")

    sub = command("agent", _agent, "delegate a multi-file task")
    sub.add_argument("task_text", nargs="?", metavar="task")
    sub.add_argument("-T", "--task")
    sub.add_argument("--task-file", help="- for standard input")
    sub.add_argument("-w", "--workspace", default=".")
    sub.add_argument("-t", "--timeout", type=int, default=300, help="seconds, at most 600")
    sub.add_argument("--background", action="store_true")

    sub = command("agent-status", lambda ns: tools.agent_status(ns.job_id, ns.action), "follow a background task")
    sub.add_argument("job_id")
    sub.add_argument("action", nargs="?", choices=["status", "cancel"], default="status")

    sub = command("probe", _probe, "check active models and discover new candidates")
    sub.add_argument("--try", dest="try_models", nargs="+", default=[], metavar="provider/model")
    sub.add_argument("--notify", action="store_true")

    command("status", _status, "what worked lately, and what is resting").add_argument("--json", action="store_true")
    command("refresh", _refresh, "read the remaining quotas again")
    command("reset", _reset, "forget every pause", aliases=("reset-cooldowns",))
    return parser


def main(argv: list[str] | None = None) -> int:
    ns = _parser().parse_args(argv)
    try:
        print(ns.run(ns))
    except (engine.NoAnswer, text.Refused, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"free-router: {exc}", file=sys.stderr)
        return 1
    return 0
