import json
import os
import re
import shutil
import sys
import tomllib
from pathlib import Path
from typing import Any, Callable


def claude_desktop_config_path(home: Path) -> Path:
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    return home / ".config" / "Claude" / "claude_desktop_config.json"


def extra_claude_codex_sensitive_files(home: Path) -> list[Path]:
    return [
        home / ".claude" / ".credentials.json",
        home / ".claude.json",
        claude_desktop_config_path(home),
        home / ".codex" / "auth.json",
        home / ".local" / "share" / "opencode" / "auth.json",
    ]


def extra_mcp_schema_files(repo_dir: Path) -> list[Path]:
    return [
        repo_dir / "shared" / "hooks-lib" / "guard-core.mjs",
        repo_dir / "claude-code" / "hooks" / "claude-guard.mjs",
        repo_dir / "codex" / "hooks" / "codex-guard.mjs",
        repo_dir / "claude-code" / "CLAUDE.md",
        repo_dir / "codex" / "AGENTS.md",
    ]


def _secret_keys() -> tuple[str, ...]:
    return ("token", "secret", "key", "auth", "password", "oauth", "refresh", "access")


def _is_secret_key(k: str) -> bool:
    lk = k.lower()
    return any(s in lk for s in _secret_keys())


def collect_claude_codex_secrets(home, *, add_secret, walk_json, harvest_raw_json_secrets):
    files_json = [
        home / ".claude" / ".credentials.json",
        home / ".claude" / "settings.json",
        home / ".claude.json",
        claude_desktop_config_path(home),
        home / ".codex" / "auth.json",
        home / ".local" / "share" / "opencode" / "auth.json",
    ]
    for f in files_json:
        try:
            if not f.is_file():
                continue
            txt = f.read_text(errors="replace")
        except Exception:
            continue
        try:
            data = json.loads(txt)
            walk_json(data)
        except Exception:
            try:
                harvest_raw_json_secrets(txt)
            except Exception:
                pass
        # explicit checks
        if f == home / ".claude" / ".credentials.json":
            try:
                data = json.loads(txt)
                if isinstance(data, dict):
                    o = data.get("claudeAiOauth")
                    if isinstance(o, dict):
                        for v in o.values():
                            if isinstance(v, str) and len(v) >= 12:
                                add_secret(v)
            except Exception:
                pass
        if f == home / ".codex" / "auth.json":
            try:
                data = json.loads(txt)
                if isinstance(data, dict):
                    v = data.get("OPENAI_API_KEY")
                    if isinstance(v, str):
                        add_secret(v)
                    toks = data.get("tokens")
                    if isinstance(toks, dict):
                        for v in toks.values():
                            if isinstance(v, str):
                                add_secret(v)
            except Exception:
                pass
    # config.toml
    toml_path = home / ".codex" / "config.toml"
    try:
        if toml_path.is_file():
            txt = toml_path.read_text(errors="replace")
            try:
                data = tomllib.loads(txt)
                walk_json(data)
            except Exception:
                # regex fallback
                for m in re.finditer(r'(?m)^\s*([A-Za-z_][\w-]*)\s*=\s*"([^"]+)"', txt):
                    key, val = m.group(1), m.group(2)
                    if _is_secret_key(key) and len(val) >= 12:
                        add_secret(val)
                try:
                    harvest_raw_json_secrets(txt)
                except Exception:
                    pass
    except Exception:
        pass


def sanitize_claude_settings(src, *, normalize_home, repo_fallback=None):
    try:
        data = json.loads(src.read_text())
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    fb_path = repo_fallback if repo_fallback is not None else (Path(__file__).resolve().parent.parent / "claude-code" / "settings.managed.json")
    fb_data = {}
    if fb_path is not None and Path(fb_path).is_file():
        try:
            parsed_fb = json.loads(Path(fb_path).read_text())
            if isinstance(parsed_fb, dict):
                fb_data = parsed_fb
        except Exception:
            fb_data = {}
    out = {}
    if isinstance(data.get("$schema"), str):
        out["$schema"] = data["$schema"]
    elif isinstance(fb_data.get("$schema"), str):
        out["$schema"] = fb_data["$schema"]
    # Always export managed default_if_absent hierarchy values from repo_fallback (never copy local user overrides).
    for default_key in ("model", "effortLevel"):
        fb_val = fb_data.get(default_key)
        if isinstance(fb_val, str) and fb_val.strip():
            out[default_key] = fb_val.strip()
    fb_env = fb_data.get("env")
    if isinstance(fb_env, dict):
        sub_model = fb_env.get("CLAUDE_CODE_SUBAGENT_MODEL")
        if isinstance(sub_model, str) and sub_model.strip():
            out["env"] = {"CLAUDE_CODE_SUBAGENT_MODEL": sub_model.strip()}
    perms = data.get("permissions")
    deny_items = []
    if isinstance(perms, dict):
        deny = perms.get("deny")
        if isinstance(deny, list):
            targets = (".env", "free-router.env", ".credentials.json", "auth.json")
            for item in deny:
                if isinstance(item, str) and item.startswith("Read(") and any(t in item for t in targets):
                    deny_items.append(normalize_home(item))
    if deny_items:
        out.setdefault("permissions", {})["deny"] = deny_items
    # hooks
    managed_hooks = {}
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            if not isinstance(groups, list):
                continue
            kept = []
            for g in groups:
                if not isinstance(g, dict):
                    continue
                inner = g.get("hooks")
                if not isinstance(inner, list):
                    continue
                if any(isinstance(h, dict) and "claude-guard.mjs" in str(h.get("command", "")) for h in inner):
                    # normalize strings
                    ng = {}
                    for k, v in g.items():
                        if isinstance(v, str):
                            ng[k] = normalize_home(v)
                        elif isinstance(v, list):
                            ng[k] = [normalize_home(x) if isinstance(x, str) else x for x in v]
                        else:
                            ng[k] = v
                    # normalize inner hooks
                    ninner = []
                    for h in inner:
                        if isinstance(h, dict):
                            nh = {}
                            for k, v in h.items():
                                nh[k] = normalize_home(v) if isinstance(v, str) else v
                            ninner.append(nh)
                        else:
                            ninner.append(h)
                    ng["hooks"] = ninner
                    kept.append(ng)
            if kept:
                managed_hooks[event] = kept
    if not managed_hooks:
        return None
    out["hooks"] = managed_hooks
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


def sanitize_claude_mcp_servers(src, *, scrub_json, repo_fallback=None):
    try:
        data = json.loads(src.read_text())
    except Exception:
        data = {}
    managed = {}
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if isinstance(servers, dict):
        for name in ("free-router", "codegraph"):
            if name in servers and isinstance(servers[name], dict):
                managed[name] = scrub_json(servers[name], preserve_env_refs=True)
    # fallback
    if repo_fallback is not None and repo_fallback.is_file():
        try:
            fb = json.loads(repo_fallback.read_text())
            fbs = fb.get("mcpServers") if isinstance(fb, dict) else None
            if isinstance(fbs, dict):
                for name in ("free-router", "codegraph"):
                    if name not in managed and name in fbs and isinstance(fbs[name], dict):
                        managed[name] = scrub_json(fbs[name], preserve_env_refs=True)
        except Exception:
            pass
    # order
    ordered = {}
    for name in ("free-router", "codegraph"):
        if name in managed:
            ordered[name] = managed[name]
    if not ordered:
        return None
    return json.dumps({"mcpServers": ordered}, indent=2, ensure_ascii=False) + "\n"


def sanitize_codex_hooks(src, *, normalize_home):
    try:
        data = json.loads(src.read_text())
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return None
    managed = {}
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        kept = []
        for g in groups:
            if not isinstance(g, dict):
                continue
            inner = g.get("hooks")
            if not isinstance(inner, list):
                continue
            if any(isinstance(h, dict) and "codex-guard.mjs" in str(h.get("command", "")) for h in inner):
                ng = {}
                for k, v in g.items():
                    if isinstance(v, str):
                        ng[k] = normalize_home(v)
                    elif isinstance(v, list):
                        ng[k] = [normalize_home(x) if isinstance(x, str) else x for x in v]
                    else:
                        ng[k] = v
                ninner = []
                for h in inner:
                    if isinstance(h, dict):
                        nh = {}
                        for k, v in h.items():
                            nh[k] = normalize_home(v) if isinstance(v, str) else v
                        ninner.append(nh)
                    else:
                        ninner.append(h)
                ng["hooks"] = ninner
                kept.append(ng)
        if kept:
            managed[event] = kept
    if not managed:
        return None
    return json.dumps({"hooks": managed}, indent=2, ensure_ascii=False) + "\n"


_ALLOWED_REASONING_EFFORTS = frozenset({"low", "medium", "high", "xhigh"})


def sanitize_codex_config_toml(src, *, scrub_json, repo_fallback=None):
    try:
        data = tomllib.loads(src.read_text())
    except Exception:
        return None
    fb_data = {}
    if repo_fallback is not None and repo_fallback.is_file():
        try:
            parsed_fb = tomllib.loads(repo_fallback.read_text())
            if isinstance(parsed_fb, dict):
                fb_data = parsed_fb
        except Exception:
            fb_data = {}

    codex_hooks = None
    features = data.get("features")
    if isinstance(features, dict) and isinstance(features.get("codex_hooks"), bool):
        codex_hooks = features["codex_hooks"]
    mcp_servers = data.get("mcp_servers")
    if not isinstance(mcp_servers, dict):
        mcp_servers = {}
    managed = {}
    for name in ("free-router", "codegraph"):
        if name in mcp_servers and isinstance(mcp_servers[name], dict):
            managed[name] = scrub_json(mcp_servers[name], preserve_env_refs=True)
    # fallback
    fbs = fb_data.get("mcp_servers")
    if isinstance(fbs, dict):
        for name in ("free-router", "codegraph"):
            if name not in managed and name in fbs and isinstance(fbs[name], dict):
                managed[name] = scrub_json(fbs[name], preserve_env_refs=True)

    # default_if_absent hierarchy keys (never export top-level user model or private profiles)
    effort = data.get("model_reasoning_effort")
    if not (isinstance(effort, str) and effort in _ALLOWED_REASONING_EFFORTS):
        fb_effort = fb_data.get("model_reasoning_effort")
        effort = fb_effort if isinstance(fb_effort, str) and fb_effort in _ALLOWED_REASONING_EFFORTS else None

    src_profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
    fb_profiles = fb_data.get("profiles") if isinstance(fb_data.get("profiles"), dict) else {}
    managed_profiles = {}
    for pname in ("routine", "subagent", "deep"):
        p_entry = {}
        raw_p = src_profiles.get(pname) if isinstance(src_profiles.get(pname), dict) else {}
        fb_p = fb_profiles.get(pname) if isinstance(fb_profiles.get(pname), dict) else {}
        if pname in ("routine", "subagent"):
            p_model = raw_p.get("model") if isinstance(raw_p.get("model"), str) and raw_p.get("model") else fb_p.get("model")
            if isinstance(p_model, str) and p_model.strip() and not p_model.startswith("sk-"):
                p_entry["model"] = p_model.strip()
        p_eff = raw_p.get("model_reasoning_effort")
        if not (isinstance(p_eff, str) and p_eff in _ALLOWED_REASONING_EFFORTS):
            p_eff = fb_p.get("model_reasoning_effort")
        if isinstance(p_eff, str) and p_eff in _ALLOWED_REASONING_EFFORTS:
            p_entry["model_reasoning_effort"] = p_eff
        if p_entry:
            managed_profiles[pname] = p_entry

    src_agents = data.get("agents") if isinstance(data.get("agents"), dict) else {}
    fb_agents = fb_data.get("agents") if isinstance(fb_data.get("agents"), dict) else {}
    managed_agents = {}
    for akey in ("max_threads", "max_depth"):
        aval = src_agents.get(akey)
        if not (isinstance(aval, int) and not isinstance(aval, bool) and aval > 0):
            aval = fb_agents.get(akey)
        if isinstance(aval, int) and not isinstance(aval, bool) and aval > 0:
            managed_agents[akey] = aval

    if codex_hooks is None and not managed and effort is None and not managed_profiles and not managed_agents:
        return None
    if codex_hooks is None:
        codex_hooks = True
    # render canonical
    lines = [
        "# Managed slice for ~/.codex/config.toml (shared by Codex CLI & Codex Desktop GUI).",
        "# Strictly enforced on every apply: [features] and [mcp_servers.*].",
        "# default_if_absent (added only when missing, never overwritten): top-level",
        "# model_reasoning_effort, [profiles.routine], [profiles.subagent], [profiles.deep], [agents].",
        "# Initial defaults below apply only when creating a brand-new config.toml;",
        "# existing user model, approval_policy, sandbox_mode, projects, profiles, and",
        "# custom MCP servers are preserved verbatim by scripts/apply-config.py.",
        "# default: approval_policy = \"on-request\"",
        "# default: sandbox_mode = \"workspace-write\"",
        "",
    ]
    if effort:
        lines.append(f'model_reasoning_effort = {json.dumps(effort)}')
        lines.append("")
    lines.extend([
        "[features]",
        f"codex_hooks = {'true' if codex_hooks else 'false'}",
        "",
    ])
    if "free-router" in managed:
        e = managed["free-router"]
        lines.append("[mcp_servers.free-router]")
        lines.append(f'command = {json.dumps(e.get("command"))}')
        lines.append(f'args = {json.dumps(e.get("args", []))}')
        lines.append(f'startup_timeout_sec = {e.get("startup_timeout_sec", 20)}')
        lines.append("")
    if "codegraph" in managed:
        e = managed["codegraph"]
        lines.append("[mcp_servers.codegraph]")
        lines.append(f'command = {json.dumps(e.get("command"))}')
        lines.append(f'args = {json.dumps(e.get("args", []))}')
        lines.append(f'startup_timeout_sec = {e.get("startup_timeout_sec", 20)}')
        lines.append("")
    for pname in ("routine", "subagent", "deep"):
        if pname in managed_profiles:
            pe = managed_profiles[pname]
            lines.append(f"[profiles.{pname}]")
            for k in ("model", "model_reasoning_effort"):
                if k in pe:
                    lines.append(f"{k} = {json.dumps(pe[k])}")
            lines.append("")
    if managed_agents:
        lines.append("[agents]")
        for k in ("max_threads", "max_depth"):
            if k in managed_agents:
                lines.append(f"{k} = {managed_agents[k]}")
        lines.append("")
    out = "\n".join(lines)
    try:
        tomllib.loads(out)
    except Exception:
        return None
    return out


def check_claude_codex_cross_layer(repo_dir, req_fn, *, run_fn):
    errors = []
    # root docs
    for rel in ("CLAUDE.md", "AGENTS.md"):
        p = repo_dir / rel
        if not req_fn(p):
            errors.append(f"missing {rel}")
            continue
        try:
            txt = p.read_text()
            n = len(txt.splitlines())
            if n >= 40:
                errors.append(f"{rel} too long: {n}")
            if "ai-config-verify" not in txt:
                errors.append(f"{rel} missing ai-config-verify")
            if "ai-config-sync --scan-only" not in txt:
                errors.append(f"{rel} missing ai-config-sync --scan-only")
        except Exception as e:
            errors.append(f"{rel}: {e}")
    # nested
    for rel in ("claude-code/CLAUDE.md", "codex/AGENTS.md"):
        p = repo_dir / rel
        if not req_fn(p):
            errors.append(f"missing {rel}")
            continue
        try:
            txt = p.read_text()
            for token in ("bg-build", "bench-run", "ai-config-verify", "HARNESS_DECISIONS.md"):
                if token not in txt:
                    errors.append(f"{rel} missing {token}")
            low = txt.lower()
            if rel == "claude-code/CLAUDE.md":
                for tier in ("opus", "sonnet", "haiku"):
                    if tier not in low:
                        errors.append(f"{rel} missing model tier {tier}")
            if rel == "codex/AGENTS.md":
                for tier in ("routine", "subagent", "deep"):
                    if tier not in low:
                        errors.append(f"{rel} missing effort profile {tier}")
        except Exception as e:
            errors.append(f"{rel}: {e}")
    # JSON syntax + hierarchy/matcher checks
    for rel in ("claude-code/settings.managed.json", "claude-code/mcp_servers.managed.json", "codex/hooks.json"):
        p = repo_dir / rel
        try:
            parsed = json.loads(p.read_text())
            if rel == "claude-code/settings.managed.json":
                if parsed.get("model") != "sonnet":
                    errors.append("settings.managed.json model != sonnet")
                if parsed.get("effortLevel") != "medium":
                    errors.append("settings.managed.json effortLevel != medium")
                if (parsed.get("env") or {}).get("CLAUDE_CODE_SUBAGENT_MODEL") != "haiku":
                    errors.append("settings.managed.json CLAUDE_CODE_SUBAGENT_MODEL != haiku")
                for ev in ("PreToolUse", "PostToolUse"):
                    matchers = [g.get("matcher", "") for g in (parsed.get("hooks") or {}).get(ev, []) if isinstance(g, dict)]
                    if not any("mcp__free-router__.*" in m for m in matchers):
                        errors.append(f"settings.managed.json {ev} missing mcp__free-router__.* matcher")
            if rel == "codex/hooks.json":
                for ev in ("PreToolUse", "PostToolUse"):
                    matchers = [g.get("matcher", "") for g in (parsed.get("hooks") or {}).get(ev, []) if isinstance(g, dict)]
                    if not any("mcp__free-router__.*" in m for m in matchers):
                        errors.append(f"codex/hooks.json {ev} missing mcp__free-router__.* matcher")
        except Exception as e:
            errors.append(f"{rel}: {e}")
    # TOML
    toml_path = repo_dir / "codex" / "config.managed.toml"
    try:
        d = tomllib.loads(toml_path.read_text())
        if not isinstance(d.get("model_reasoning_effort"), str):
            errors.append("config.managed.toml missing model_reasoning_effort")
        if not (isinstance(d.get("features"), dict) and d["features"].get("codex_hooks") is True):
            errors.append("config.managed.toml codex_hooks not true")
        if "free-router" not in d.get("mcp_servers", {}):
            errors.append("config.managed.toml missing free-router")
        profs = d.get("profiles") if isinstance(d.get("profiles"), dict) else {}
        for pname in ("routine", "subagent", "deep"):
            if not isinstance(profs.get(pname), dict):
                errors.append(f"config.managed.toml missing profiles.{pname}")
        if not isinstance(d.get("agents"), dict):
            errors.append("config.managed.toml missing agents")
    except Exception as e:
        errors.append(f"config.managed.toml: {e}")
    # Starlark
    rules_path = repo_dir / "codex" / "rules" / "ai-config.rules"
    try:
        txt = rules_path.read_text()
        if not txt.strip():
            errors.append("ai-config.rules empty")
        if "prefix_rule(" not in txt:
            errors.append("ai-config.rules missing prefix_rule(")
        # balanced brackets outside quotes/comments
        depth_p = depth_b = depth_c = 0
        in_str = False
        esc = False
        for line in txt.splitlines():
            code = line.split("#", 1)[0]
            for ch in code:
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                    continue
                if ch == '"':
                    in_str = True
                elif ch == "(":
                    depth_p += 1
                elif ch == ")":
                    depth_p -= 1
                elif ch == "[":
                    depth_b += 1
                elif ch == "]":
                    depth_b -= 1
                elif ch == "{":
                    depth_c += 1
                elif ch == "}":
                    depth_c -= 1
        if depth_p or depth_b or depth_c:
            errors.append("ai-config.rules unbalanced brackets")
    except Exception as e:
        errors.append(f"ai-config.rules: {e}")
    codex_bin = shutil.which("codex")
    if codex_bin:
        try:
            r = run_fn([codex_bin, "execpolicy", "check", "--rules", str(rules_path), "--", "rm", "-rf", "/"], timeout=5)
            stderr = getattr(r, "stderr", "") or ""
            if "parse" in stderr.lower() or "syntax" in stderr.lower() or "usage" in stderr.lower():
                errors.append(f"codex rules parse error: {stderr[:200]}")
        except Exception as e:
            errors.append(f"codex execpolicy: {e}")
    node = shutil.which("node")
    if node:
        for rel in ("shared/hooks-lib/guard-core.mjs", "claude-code/hooks/claude-guard.mjs", "codex/hooks/codex-guard.mjs"):
            p = repo_dir / rel
            try:
                r = run_fn(["node", "--check", str(p)], timeout=5)
                if getattr(r, "returncode", 0) != 0:
                    errors.append(f"node --check {rel}: {getattr(r,'stderr','')[:200]}")
            except Exception as e:
                errors.append(f"node --check {rel}: {e}")
    return errors


def check_claude_codex_parity(repo_dir, home, *, expand_home_fn, compare_verbatim_fn, problems):
    def _tree_verbatim(src_rel, dst_dir, *, exec_mjs=False, exec_preserve=False):
        src = repo_dir / src_rel
        if not src.exists():
            return
        if src.is_file():
            exec_bit = (exec_mjs and src.suffix == ".mjs") or (exec_preserve and os.access(src, os.X_OK))
            compare_verbatim_fn(src, dst_dir, exec_bit=exec_bit)
            return
        for p in sorted(src.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(src)
                dst = dst_dir / rel
                exec_bit = (exec_mjs and p.suffix == ".mjs") or (exec_preserve and os.access(p, os.X_OK))
                compare_verbatim_fn(p, dst, exec_bit=exec_bit)

    def _norm_hook_group(g):
        return json.dumps(g, sort_keys=True)

    def _find_managed_group(groups, marker):
        for g in groups or []:
            inner = g.get("hooks") if isinstance(g, dict) else None
            if isinstance(inner, list) and any(isinstance(h, dict) and marker in str(h.get("command", "")) for h in inner):
                return g
        return None

    # shared hooks-lib
    if (home / ".local/share/ai-config/hooks-lib").is_dir() or (home / ".claude").is_dir() or (home / ".codex").is_dir():
        _tree_verbatim("shared/hooks-lib", home / ".local/share/ai-config/hooks-lib", exec_preserve=True)

    # claude-code
    if (home / ".claude").is_dir():
        _tree_verbatim("claude-code/CLAUDE.md", home / ".claude/CLAUDE.md")
        _tree_verbatim("claude-code/hooks", home / ".claude/hooks", exec_mjs=True)
        _tree_verbatim("claude-code/skills", home / ".claude/skills", exec_preserve=True)
        # managed fragment parity on settings.json
        try:
            src = repo_dir / "claude-code" / "settings.managed.json"
            managed = json.loads(expand_home_fn(src.read_text()))
            live_path = home / ".claude" / "settings.json"
            if live_path.is_file():
                live = json.loads(live_path.read_text())
                # deny items
                managed_deny = managed.get("permissions", {}).get("deny", [])
                live_deny = live.get("permissions", {}).get("deny", []) if isinstance(live.get("permissions"), dict) else []
                for item in managed_deny:
                    if item not in live_deny:
                        problems.append(f"claude settings missing deny: {item}")
                # hooks
                managed_hooks = managed.get("hooks", {})
                live_hooks = live.get("hooks", {}) if isinstance(live.get("hooks"), dict) else {}
                for event in ("PreToolUse", "PostToolUse"):
                    mg = _find_managed_group(managed_hooks.get(event, []), "claude-guard.mjs")
                    lg = _find_managed_group(live_hooks.get(event, []), "claude-guard.mjs")
                    if mg is not None and lg is None:
                        problems.append(f"claude settings missing {event} claude-guard hook")
                    elif mg is not None and lg is not None and _norm_hook_group(mg) != _norm_hook_group(lg):
                        problems.append(f"claude settings {event} hook mismatch")
                # default_if_absent hierarchy keys: check presence only (preserve user customization)
                for default_key in ("model", "effortLevel"):
                    if default_key in managed and not (isinstance(live.get(default_key), str) and live.get(default_key)):
                        problems.append(f"claude settings missing {default_key}")
                managed_env = managed.get("env") if isinstance(managed.get("env"), dict) else {}
                live_env = live.get("env") if isinstance(live.get("env"), dict) else {}
                for env_key in managed_env:
                    if not (isinstance(live_env.get(env_key), str) and live_env.get(env_key)):
                        problems.append(f"claude settings missing env.{env_key}")
        except Exception as e:
            problems.append(f"claude settings parity: {e}")
        # mcp parity on .claude.json
        try:
            src = repo_dir / "claude-code" / "mcp_servers.managed.json"
            managed = json.loads(expand_home_fn(src.read_text()))
            live_path = home / ".claude.json"
            if live_path.is_file():
                live = json.loads(live_path.read_text())
                ls = live.get("mcpServers", {}) if isinstance(live, dict) else {}
                ms = managed.get("mcpServers", {})
                if "free-router" in ms:
                    if ls.get("free-router", {}).get("command") != ms["free-router"].get("command") or ls.get("free-router", {}).get("args") != ms["free-router"].get("args"):
                        problems.append("claude.json free-router mismatch")
                if "codegraph" in ms and ((home / ".local/bin/codegraph").is_file() or shutil.which("codegraph")):
                    if ls.get("codegraph", {}).get("args") != ms["codegraph"].get("args"):
                        problems.append("claude.json codegraph mismatch")
        except Exception as e:
            problems.append(f"claude.json parity: {e}")
        # desktop config
        dcp = claude_desktop_config_path(home)
        if dcp.parent.is_dir():
            try:
                src = repo_dir / "claude-code" / "mcp_servers.managed.json"
                managed = json.loads(expand_home_fn(src.read_text()))
                if dcp.is_file():
                    live = json.loads(dcp.read_text())
                    ls = live.get("mcpServers", {}) if isinstance(live, dict) else {}
                    ms = managed.get("mcpServers", {})
                    if "free-router" in ms:
                        if ls.get("free-router", {}).get("command") != ms["free-router"].get("command") or ls.get("free-router", {}).get("args") != ms["free-router"].get("args"):
                            problems.append("desktop config free-router mismatch")
                    if "codegraph" in ms and ((home / ".local/bin/codegraph").is_file() or shutil.which("codegraph")):
                        if ls.get("codegraph", {}).get("args") != ms["codegraph"].get("args"):
                            problems.append("desktop config codegraph mismatch")
            except Exception as e:
                problems.append(f"desktop parity: {e}")

    # codex
    if (home / ".codex").is_dir():
        _tree_verbatim("codex/AGENTS.md", home / ".codex/AGENTS.md")
        _tree_verbatim("codex/hooks", home / ".codex/hooks", exec_mjs=True)
        _tree_verbatim("codex/rules/ai-config.rules", home / ".codex/rules/ai-config.rules")
        _tree_verbatim("codex/skills", home / ".codex/skills", exec_preserve=True)
        # hooks.json parity
        try:
            src = repo_dir / "codex" / "hooks.json"
            managed = json.loads(expand_home_fn(src.read_text()))
            live_path = home / ".codex" / "hooks.json"
            if live_path.is_file():
                live = json.loads(live_path.read_text())
                managed_hooks = managed.get("hooks", {})
                live_hooks = live.get("hooks", {}) if isinstance(live.get("hooks"), dict) else {}
                for event in ("PreToolUse", "PostToolUse"):
                    mg = _find_managed_group(managed_hooks.get(event, []), "codex-guard.mjs")
                    lg = _find_managed_group(live_hooks.get(event, []), "codex-guard.mjs")
                    if mg is not None and lg is None:
                        problems.append(f"codex hooks missing {event} codex-guard hook")
                    elif mg is not None and lg is not None and _norm_hook_group(mg) != _norm_hook_group(lg):
                        problems.append(f"codex hooks {event} mismatch")
        except Exception as e:
            problems.append(f"codex hooks parity: {e}")
        # config.toml parity
        try:
            src = repo_dir / "codex" / "config.managed.toml"
            managed = tomllib.loads(expand_home_fn(src.read_text()))
            live_path = home / ".codex" / "config.toml"
            if live_path.is_file():
                live = tomllib.loads(live_path.read_text())
                if managed.get("features", {}).get("codex_hooks") is True:
                    if not (isinstance(live.get("features"), dict) and live["features"].get("codex_hooks") is True):
                        problems.append("codex config codex_hooks mismatch")
                ms = managed.get("mcp_servers", {})
                ls = live.get("mcp_servers", {}) if isinstance(live.get("mcp_servers"), dict) else {}
                if "free-router" in ms:
                    if ls.get("free-router", {}).get("command") != ms["free-router"].get("command") or ls.get("free-router", {}).get("args") != ms["free-router"].get("args"):
                        problems.append("codex config free-router mismatch")
                if "codegraph" in ms and ((home / ".local/bin/codegraph").is_file() or shutil.which("codegraph")):
                    if ls.get("codegraph", {}).get("args") != ms["codegraph"].get("args"):
                        problems.append("codex config codegraph mismatch")
                # default_if_absent hierarchy keys: check presence only (preserve user customization)
                if "model_reasoning_effort" in managed and not (isinstance(live.get("model_reasoning_effort"), str) and live.get("model_reasoning_effort")):
                    problems.append("codex config missing model_reasoning_effort")
                mp = managed.get("profiles") if isinstance(managed.get("profiles"), dict) else {}
                lp = live.get("profiles") if isinstance(live.get("profiles"), dict) else {}
                for pname in ("routine", "subagent", "deep"):
                    if pname in mp and not isinstance(lp.get(pname), dict):
                        problems.append(f"codex config missing profiles.{pname}")
                if isinstance(managed.get("agents"), dict) and not isinstance(live.get("agents"), dict):
                    problems.append("codex config missing agents")
        except Exception as e:
            problems.append(f"codex config parity: {e}")
