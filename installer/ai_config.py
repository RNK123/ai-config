"""The `ai-config` command: keep this repository and the AI settings of this machine in step."""

from __future__ import annotations

import argparse
import fcntl
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check
import devtools
import leaks
import sync

REPO = Path(__file__).resolve().parents[1]
WORDS = {
    "apply": "à installer",
    "applied": "installé",
    "adopt": "modifié sur cette machine",
    "adopted": "repris dans le dépôt",
    "conflict": "modifié des deux côtés",
    "broken": "problème",
}


def show(stack: sync.Stack, changes: Iterable[sync.Change]) -> int:
    """Print what matters. Returns 1 when something needs a decision."""
    changes = [change for change in changes if change.action != "same"]
    for change in changes:
        detail = f" ({change.detail})" if change.detail else ""
        print(f"{WORDS[change.action]} : {stack.name(change.item.target)}{detail}")
    if not changes:
        print("Rien à signaler.")
    return int(any(change.action in ("conflict", "broken") for change in changes))


def report(problems: list[str]) -> int:
    print("\n".join(problems) if problems else "Tout va bien.")
    return int(bool(problems))


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def busy(repo: Path) -> str:
    """Why the repository must be left alone for now, if it must."""
    if git(repo, "branch", "--show-current") != "main":
        return "le dépôt n'est pas sur sa branche principale"
    folder = Path(git(repo, "rev-parse", "--absolute-git-dir"))
    unfinished = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "rebase-merge", "rebase-apply")
    if git(repo, "status", "--porcelain", "--untracked-files=no") or any((folder / name).exists() for name in unfinished):
        return "un travail est en cours dans le dépôt"
    waiting = git(repo, "log", "--format=%s", "@{upstream}..HEAD").splitlines()
    if any(not subject.startswith("sync:") for subject in waiting):
        return "un travail n'est pas encore publié"
    return ""


def save(stack: sync.Stack, push: bool) -> int:
    """Bring local changes into the repository and publish them. Never installs anything."""
    if reason := busy(stack.repo):
        print(f"Rien fait : {reason}.")
        return 0
    if push:
        try:
            git(stack.repo, "fetch", "--quiet")
        except subprocess.CalledProcessError:
            print("Rien fait : pas de connexion.")
            return 0
        git(stack.repo, "merge", "--ff-only", "--quiet", "@{upstream}")
        stack = sync.Stack(stack.repo, stack.home)
    adopted = stack.adopt()
    paths = sorted({str(c.item.source.relative_to(stack.repo)) for c in adopted if c.action == "adopted"})
    if paths:
        git(stack.repo, "commit", "--quiet", "-m", "sync: réglages modifiés sur cette machine", "--", *paths)
    if push and git(stack.repo, "log", "--format=%h", "@{upstream}..HEAD"):
        git(stack.repo, "push", "--quiet")
    refused = {change.item.target for change in adopted}
    return show(stack, [*adopted, *(change for change in stack.status() if change.item.target not in refused)])


def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="ai-config", description="Réglages des assistants : le dépôt et cette machine.")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("status", help="ce qui diffère (par défaut)")
    for name, text in (
        ("apply", "installer ce qui a changé dans le dépôt"),
        ("adopt", "reprendre dans le dépôt ce qui a changé sur la machine"),
        ("diff", "montrer les différences, secrets masqués"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("files", nargs="*", help="seulement ces fichiers, par exemple ~/.claude/CLAUDE.md")
        if name != "diff":
            command.add_argument("--force", action="store_true", help="même si l'autre côté a changé aussi")
    commands.add_parser("undo", help="annuler la dernière installation")
    commands.add_parser("sync", help="adopt, puis enregistrer et publier").add_argument("--no-push", action="store_true")
    command = commands.add_parser("check", help="tout vérifier")
    command.add_argument("--repo", action="store_true", help="le dépôt seulement")
    command.add_argument("--quick", action="store_true", help="sans les tests")
    commands.add_parser("scan", help="chercher des secrets dans le dépôt")
    commands.add_parser("tools", help="mettre à jour les petits programmes")
    return parser.parse_args(argv)


def main(argv: list[str], repo: Path = REPO, home: Path | None = None) -> int:
    args, stack = parse(argv), sync.Stack(repo, home or Path.home())
    if args.command == "scan":
        return report(leaks.scan_repo(repo, stack.home))
    if args.command == "check":
        problems = check.repository(repo, stack.home, tests=not args.quick)
        return report(problems if args.repo else problems + check.machine(stack))
    if args.command == "tools":
        done, problems = devtools.update_all(repo / "devtools.toml", stack.home)
        print("\n".join(f"mis à jour : {tool}" for tool in done) or "Rien de nouveau.")
        return report(problems) if problems else 0

    names = frozenset(stack.name(Path(file).expanduser().absolute()) for file in getattr(args, "files", ()))
    if unknown := names - {stack.name(item.target) for item in stack.items()}:
        print(f"Fichier non géré : {', '.join(sorted(unknown))}")
        return 2
    if args.command == "diff":
        for change in stack.status():
            if change.action != "same" and (not names or stack.name(change.item.target) in names):
                print(stack.difference(change.item))
        return 0
    if args.command in (None, "status"):
        return show(stack, stack.status())

    stack.folder.mkdir(parents=True, exist_ok=True)
    with open(stack.folder / "lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        stack = sync.Stack(repo, stack.home)
        if args.command == "apply":
            return show(stack, stack.apply(force=args.force, only=names))
        if args.command == "adopt":
            actions = ("adopt", "conflict", "apply") if args.force else ("adopt",)
            return show(stack, stack.adopt(lambda c: c.action in actions and (not names or stack.name(c.item.target) in names)))
        if args.command == "undo":
            for path in sync.undo(stack):
                print(f"remis comme avant : {stack.name(path)}")
            return 0
        return save(stack, push=not args.no_push)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except subprocess.CalledProcessError as error:
        sys.exit(f"{' '.join(error.cmd)}\n{error.stderr or error.stdout}")
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f"Erreur : {error}")
