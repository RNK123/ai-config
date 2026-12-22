#!/usr/bin/env python3
"""Sanitize, export, secret-scan, and sync local AI config to the ai-config Git repo.

Zero-leak design:
  1. Loads every real secret value from local config files in memory only.
  2. Strips/templates all API keys, tokens, passwords, and personal $HOME paths.
  3. Scans the entire repository tree against BOTH the live local secret blocklist
     AND high-confidence secret regexes before staging/committing/pushing.
  4. Aborts with non-zero exit (without committing or pushing) on any suspected leak.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HOME = Path.home()
HOME_STR = str(HOME)
REPO_DIR = Path(__file__).resolve().parent.parent
LOCK_FILE = Path("/tmp/ai-config-sync.lock")

# Env variable names whose values must ALWAYS be redacted in free-router.env.template
ENV_SECRET_KEY_RE = re.compile(
    r"(^|_)(API_KEY|KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH)$", re.IGNORECASE
)
# Explicit non-secret env keys that might match broad patterns (e.g. RPM limits)
ENV_NON_SECRET_KEYS = {
    "DEEPSEEK_TOKENLAB_RPM",
}

# High-confidence secret patterns that must NEVER appear in the public repo
HARD_SECRET_REGEXES: list[tuple[str, re.Pattern[str]]] = [
    ("OpenRouter key", re.compile(r"sk-or-v1-[A-Za-z0-9]{20,}")),
    ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI key", re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}")),
    ("Groq key", re.compile(r"gsk_[A-Za-z0-9]{20,}")),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{16,}")),
    ("NVIDIA NIM key", re.compile(r"nvapi-[A-Za-z0-9_-]{20,}")),
    ("HuggingFace token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("Cerebras key", re.compile(r"csk-[A-Za-z0-9]{20,}")),
    ("Unredacted DSH Go account ID", re.compile(r"DSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----")),
    ("Bearer literal", re.compile(r"Bearer\s+[A-Za-z0-9._-]{24,}")),
]

# Files/dirs inside repo to skip when scanning
SCAN_SKIP_DIRS = {".git", "__pycache__", "node_modules"}
# Scripts that intentionally mention regex patterns or paths
SCAN_SELF_ALLOW_FILES = {"scripts/export-sync.py"}


def normalize_home(text: str) -> str:
    """Replace absolute user home path with portable $HOME."""
    return text.replace(HOME_STR, "$HOME")


def collect_live_secrets() -> set[str]:
    """Harvest actual secret values currently present in local config files (in-memory only)."""
    secrets: set[str] = set()

    def add_secret(val: Any) -> None:
        if isinstance(val, str):
            v = val.strip().strip('"').strip("'")
            # Ignore placeholders and short strings (e.g. env var names or booleans)
            if len(v) >= 12 and not v.startswith("__YOUR_") and not v.startswith("$"):
                secrets.add(v)

    # 1) free-router.env
    env_path = HOME / ".gemini/config/free-router.env"
    if env_path.is_file():
        for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            if k not in ENV_NON_SECRET_KEYS and ENV_SECRET_KEY_RE.search(k):
                add_secret(v)

    # 2) opencode.json
    oc_path = HOME / ".config/opencode/opencode.json"
    if oc_path.is_file():
        try:
            data = json.loads(oc_path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        def walk_json(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = k.lower()
                    if kl in ("apikey", "api_key", "x-api-key", "token", "secret", "password", "authorization"):
                        add_secret(v)
                    else:
                        walk_json(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk_json(item)
        walk_json(data)

    # 3) opencode/service.json (never exported, but verify its password never leaks anywhere)
    svc_path = HOME / ".config/opencode/service.json"
    if svc_path.is_file():
        try:
            svc = json.loads(svc_path.read_text(encoding="utf-8"))
            add_secret(svc.get("password"))
        except Exception:
            pass

    # 4) mcp_config.json (harvest any secret env values across all configured MCP servers)
    mcp_path = HOME / ".gemini/config/mcp_config.json"
    if mcp_path.is_file():
        try:
            mcp_data = json.loads(mcp_path.read_text(encoding="utf-8"))
        except Exception:
            mcp_data = {}
        def walk_mcp(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, str) and (
                        k.lower() in ("apikey", "api_key", "x-api-key", "token", "secret", "password", "authorization")
                        or ENV_SECRET_KEY_RE.search(k)
                    ):
                        add_secret(v)
                    else:
                        walk_mcp(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk_mcp(item)
        walk_mcp(mcp_data)

    return secrets


def sanitize_free_router_env(src: Path) -> str:
    out_lines: list[str] = [
        "# Template generated automatically from Eren's live free-router.env.",
        "# All API keys have been redacted. Use scripts/apply-config.py to merge",
        "# updated model chains into your local ~/.gemini/config/free-router.env",
        "# without overwriting your own API keys.",
        "",
    ]
    for raw in src.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and "=" in raw:
            k, v = raw.split("=", 1)
            key_clean = k.strip()
            if key_clean not in ENV_NON_SECRET_KEYS and ENV_SECRET_KEY_RE.search(key_clean):
                out_lines.append(f"{key_clean}=__YOUR_{key_clean}__")
                continue
            out_lines.append(f"{key_clean}={normalize_home(v)}")
        else:
            out_lines.append(normalize_home(raw))
    return "\n".join(out_lines) + "\n"


def sanitize_opencode_json(src: Path) -> str:
    data = json.loads(src.read_text(encoding="utf-8"))

    def scrub(obj: Any, parent_key: str = "") -> Any:
        if isinstance(obj, dict):
            res: dict[str, Any] = {}
            for k, v in obj.items():
                kl = k.lower()
                if kl in ("apikey", "api_key", "x-api-key", "token", "secret", "password", "authorization") and isinstance(v, str):
                    tag = re.sub(r"[^A-Za-z0-9]+", "_", parent_key or k).upper().strip("_")
                    res[k] = f"__YOUR_{tag}_API_KEY__" if "key" in kl else f"__YOUR_{tag}__"
                else:
                    next_parent = k if parent_key == "provider" else parent_key or k
                    res[k] = scrub(v, next_parent)
            return res
        if isinstance(obj, list):
            return [scrub(x, parent_key) for x in obj]
        if isinstance(obj, str):
            return normalize_home(obj)
        return obj

    cleaned = scrub(data)
    return json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n"


def sanitize_cordis_patch_yml(src: Path) -> str:
    lines: list[str] = []
    for raw in src.read_text(encoding="utf-8").splitlines():
        line = normalize_home(raw)
        # Sanitize machine/account-specific Go env suffix
        line = re.sub(
            r"DSH_OPENCODE_GO_ACCOUNT_[0-9A-Fa-f]{8,}",
            "DSH_OPENCODE_GO_ACCOUNT_<YOUR_ACCOUNT_ID>",
            line,
        )
        # Defensively scrub any literal apiKey/secret/password/token value (not apiKeyEnv or maxTokens*)
        m = re.match(r"^(\s*)(apiKey|api_key|secret|password|token)(\s*:\s*)(.+)$", line, re.IGNORECASE)
        if m and not m.group(4).strip().startswith("__YOUR_"):
            line = f"{m.group(1)}{m.group(2)}{m.group(3)}__YOUR_{m.group(2).upper()}__"
        lines.append(line)
    return "\n".join(lines) + "\n"


def sanitize_mcp_config(src: Path) -> str:
    data = json.loads(src.read_text(encoding="utf-8"))
    servers = data.get("mcpServers", {})
    out: dict[str, Any] = {"mcpServers": {}}
    for key in ("free-router", "codegraph"):
        entry = servers.get(key)
        if isinstance(entry, dict):
            out["mcpServers"][key] = json.loads(normalize_home(json.dumps(entry)))
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


def sanitize_text_file(src: Path, special_ts: bool = False) -> str:
    txt = src.read_text(encoding="utf-8")
    if special_ts:
        # Make hardcoded HOME path dynamic in TypeScript plugins
        txt = txt.replace(
            f'"{HOME_STR}/.config/opencode/opencode.json"',
            '`${process.env.HOME ?? ""}/.config/opencode/opencode.json`',
        )
    return normalize_home(txt)


def write_if_changed(dst: Path, content: str, executable: bool = False) -> bool:
    dst.parent.mkdir(parents=True, exist_ok=True)
    changed = True
    if dst.is_file():
        try:
            if dst.read_text(encoding="utf-8") == content:
                changed = False
        except Exception:
            pass
    if changed:
        dst.write_text(content, encoding="utf-8")
    if executable:
        dst.chmod(0o755)
    return changed


def sync_directory_files(
    src_dir: Path,
    dst_dir: Path,
    *,
    allowed_exts: set[str] | None = None,
    skip_names: set[str] | None = None,
) -> None:
    """Mirror text files from src_dir into dst_dir cleanly, removing deleted files."""
    skip_names = skip_names or set()
    seen: set[Path] = set()
    if src_dir.is_dir():
        for src in sorted(src_dir.rglob("*")):
            if not src.is_file():
                continue
            if any(part in ("__pycache__", "node_modules", ".git") for part in src.parts):
                continue
            if src.name in skip_names:
                continue
            if allowed_exts is not None and src.suffix not in allowed_exts:
                continue
            rel = src.relative_to(src_dir)
            dst = dst_dir / rel
            seen.add(dst)
            is_exec = os.access(src, os.X_OK)
            content = sanitize_text_file(src, special_ts=(src.suffix in (".ts", ".mjs", ".js")))
            write_if_changed(dst, content, executable=is_exec)
    if dst_dir.is_dir():
        for existing in sorted(dst_dir.rglob("*")):
            if existing.is_file() and existing not in seen:
                existing.unlink()
        for existing_dir in sorted(dst_dir.rglob("*"), reverse=True):
            if existing_dir.is_dir() and not any(existing_dir.iterdir()):
                existing_dir.rmdir()


def export_all() -> None:
    """Export all sanitized AI config files into REPO_DIR."""
    # 1) Antigravity
    gemini_md = HOME / ".gemini/config/GEMINI.md"
    if gemini_md.is_file():
        write_if_changed(REPO_DIR / "antigravity/GEMINI.md", sanitize_text_file(gemini_md))

    agy_guard = HOME / ".gemini/config/agy-guard.json"
    if agy_guard.is_file():
        write_if_changed(REPO_DIR / "antigravity/agy-guard.json", sanitize_text_file(agy_guard))

    mcp_cfg = HOME / ".gemini/config/mcp_config.json"
    if mcp_cfg.is_file():
        write_if_changed(REPO_DIR / "antigravity/mcp_config.free-router.json", sanitize_mcp_config(mcp_cfg))

    # Reference plugin manifest (public git remotes only)
    plugins_ref: dict[str, Any] = {"recommended_plugins": []}
    aqg_dir = HOME / ".gemini/config/plugins/antigravity-quota-guard"
    if aqg_dir.is_dir():
        remote = ""
        try:
            remote = subprocess.check_output(
                ["git", "-C", str(aqg_dir), "remote", "get-url", "origin"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            remote = "https://github.com/Yaraill/antigravity-quota-guard.git"
        plugins_ref["recommended_plugins"].append(
            {
                "name": "antigravity-quota-guard",
                "repo": remote,
                "install_path": "$HOME/.gemini/config/plugins/antigravity-quota-guard",
                "config_file": "$HOME/.gemini/config/agy-guard.json",
            }
        )
    write_if_changed(
        REPO_DIR / "antigravity/plugins.json",
        json.dumps(plugins_ref, indent=2, ensure_ascii=False) + "\n",
    )

    # 2) free-router (code + CLI + env template + systemd units)
    sync_directory_files(
        HOME / ".gemini/config/free-router",
        REPO_DIR / "free-router/src",
        allowed_exts={".py"},
    )
    fr_bin = HOME / ".local/bin/free-router"
    if fr_bin.is_file():
        write_if_changed(
            REPO_DIR / "free-router/bin/free-router",
            sanitize_text_file(fr_bin),
            executable=True,
        )
    fr_env = HOME / ".gemini/config/free-router.env"
    if fr_env.is_file():
        write_if_changed(
            REPO_DIR / "free-router/free-router.env.template",
            sanitize_free_router_env(fr_env),
        )
    systemd_dir = HOME / ".config/systemd/user"
    for unit_name in (
        "free-router-sync.service",
        "free-router-sync.timer",
        "free-router-bench.service",
        "free-router-bench.timer",
    ):
        unit_src = systemd_dir / unit_name
        if unit_src.is_file():
            write_if_changed(
                REPO_DIR / "free-router/systemd" / unit_name,
                sanitize_text_file(unit_src),
            )

    # 3) OpenCode (config template + AGENTS.md + plugins)
    oc_json = HOME / ".config/opencode/opencode.json"
    if oc_json.is_file():
        write_if_changed(
            REPO_DIR / "opencode/opencode.json.template",
            sanitize_opencode_json(oc_json),
        )
    oc_agents = HOME / ".config/opencode/AGENTS.md"
    if oc_agents.is_file():
        write_if_changed(REPO_DIR / "opencode/AGENTS.md", sanitize_text_file(oc_agents))
    sync_directory_files(
        HOME / ".config/opencode/plugins",
        REPO_DIR / "opencode/plugins",
        allowed_exts={".ts", ".js", ".mjs", ".json", ".md"},
    )

    # 4) dsh / DeepSeek Harness
    cordis = HOME / ".dsh/profiles/desktop/cordis.patch.yml"
    if cordis.is_file():
        write_if_changed(
            REPO_DIR / "dsh/cordis.patch.yml.template",
            sanitize_cordis_patch_yml(cordis),
        )

    # 5) Resource/benchmark wrappers & sync wrapper
    for tool in ("bg-build", "bench-run", "ai-config-sync"):
        src = HOME / ".local/bin" / tool
        if src.is_file():
            write_if_changed(REPO_DIR / "bin" / tool, sanitize_text_file(src), executable=True)

    # 6) ai-config-sync systemd units (if installed)
    for unit_name in ("ai-config-sync.service", "ai-config-sync.timer"):
        unit_src = systemd_dir / unit_name
        if unit_src.is_file():
            write_if_changed(
                REPO_DIR / "systemd" / unit_name,
                sanitize_text_file(unit_src),
            )


def scan_repo_for_leaks(live_secrets: set[str]) -> list[str]:
    """Scan every file in REPO_DIR for leaked secrets or personal home paths."""
    findings: list[str] = []
    for path in sorted(REPO_DIR.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SCAN_SKIP_DIRS for part in path.parts):
            continue
        rel = path.relative_to(REPO_DIR).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue

        # 1) Exact match against ANY live secret harvested from local machine
        for secret in live_secrets:
            if secret in text:
                findings.append(f"{rel}: LIVE LOCAL SECRET MATCHED (len={len(secret)})")

        # 2) Personal home path check
        if HOME_STR in text and rel not in SCAN_SELF_ALLOW_FILES:
            findings.append(f"{rel}: contains hardcoded personal path '{HOME_STR}'")

        # 3) High-confidence secret regexes
        if rel not in SCAN_SELF_ALLOW_FILES:
            for label, regex in HARD_SECRET_REGEXES:
                if regex.search(text):
                    findings.append(f"{rel}: matched {label} regex")

    return findings


def git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(REPO_DIR), *args],
        text=True,
        capture_output=True,
        check=check,
    )


def summarize_changes(status_lines: list[str]) -> str:
    areas: list[str] = []
    seen: set[str] = set()
    for line in status_lines:
        path = line[3:].strip().split(" -> ")[-1]
        top = path.split("/", 1)[0]
        if top not in seen:
            seen.add(top)
            areas.append(top)
    if not areas:
        return "sync: update AI config"
    return f"sync: update {', '.join(areas[:5])}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Sanitize & sync local AI config to GitHub")
    parser.add_argument("--dry-run", action="store_true", help="Export and scan only; do not commit or push")
    parser.add_argument("--no-push", action="store_true", help="Commit locally if changed, but skip git push")
    parser.add_argument("--scan-only", action="store_true", help="Only run the secret leak scanner on the repo")
    parser.add_argument("--quiet", action="store_true", help="Suppress output when nothing changed")
    parser.add_argument("-m", "--message", help="Custom git commit message")
    args = parser.parse_args()

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_FILE.open("w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)

        live_secrets = collect_live_secrets()
        if not args.scan_only:
            export_all()

        findings = scan_repo_for_leaks(live_secrets)
        if findings:
            print("ABORT: Potential secret/PII leak detected — refusing to commit or push!", file=sys.stderr)
            for item in findings:
                print(f"  - {item}", file=sys.stderr)
            return 2

        if args.scan_only:
            if not args.quiet:
                print(f"[OK] Secret scan passed ({len(live_secrets)} local secrets checked, 0 leaks).")
            return 0

        status = git("status", "--porcelain").stdout.splitlines()
        if not status:
            if not args.quiet:
                print("[OK] ai-config already up to date (0 changes).")
            return 0

        if args.dry_run:
            print(f"[DRY-RUN] Secret scan passed ({len(live_secrets)} local secrets checked, 0 leaks).")
            print(f"[DRY-RUN] {len(status)} file(s) changed:")
            for line in status:
                print(f"  {line}")
            return 0

        git("add", "-A")
        msg = args.message or summarize_changes(status)
        commit_res = git("commit", "-m", msg, check=False)
        if commit_res.returncode != 0:
            print(commit_res.stderr or commit_res.stdout, file=sys.stderr)
            return commit_res.returncode

        if args.no_push:
            if not args.quiet:
                print(f"[OK] Committed locally: {msg} (--no-push)")
            return 0

        remotes = git("remote").stdout.splitlines()
        if "origin" not in remotes:
            print(f"[WARN] Committed locally ({msg}), but no 'origin' remote configured yet.")
            return 0

        # Push cleanly (never force-push)
        push_res = git("push", "origin", "HEAD", check=False)
        if push_res.returncode != 0:
            # Try rebase onto current branch on origin if remote moved, then push once
            branch = git("rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip() or "main"
            git("pull", "--rebase", "origin", branch, check=False)
            push_res = git("push", "origin", "HEAD", check=False)
            if push_res.returncode != 0:
                print(f"[ERROR] git push failed:\n{push_res.stderr}", file=sys.stderr)
                return push_res.returncode

        if not args.quiet:
            print(f"[OK] Synced & pushed to origin: {msg} ({len(status)} file(s))")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
