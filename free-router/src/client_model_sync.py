"""Sync derived model selections to T3 Code (FreeRouter/OpenCode Go) clients.

Autonomous (stdlib only). Derives model selections from the free-router dynamic
routes file and applies them to T3 Code settings without touching unrelated keys.

Antigravity, Claude Code and Codex are intentionally never touched.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable


def _home() -> Path:
    return Path.home()


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_dynamic_routes(path: Path | str | None = None) -> dict[str, Any]:
    if path is None:
        path = _home() / ".gemini" / "config" / "free-router" / "dynamic-routes.json"
    p = Path(path)
    try:
        if not p.is_file():
            return {}
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        return data
    except Exception:
        return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def ordered_opencode_labels(routes: dict[str, Any] | None) -> list[str]:
    routes = routes if isinstance(routes, dict) else {}
    out: list[str] = []
    seen: set[str] = set()

    def add(label: Any) -> None:
        if not isinstance(label, str):
            return
        s = label.strip()
        if not s or s in seen:
            return
        seen.add(s)
        out.append(s)

    # go_* pools
    for key in ("go_off_quota", "go_eco", "go_pro", "go_reviewer", "go_heavy"):
        for item in _as_list(routes.get(key)):
            add(item)

    # suggestion_pools: all lists in order
    sp = routes.get("suggestion_pools")
    if isinstance(sp, dict):
        for _k, v in sp.items():
            for item in _as_list(v):
                add(item)
    elif isinstance(sp, list):
        for item in sp:
            if isinstance(item, list):
                for x in item:
                    add(x)
            else:
                add(item)

    # builtin_agent_defaults values
    bad = routes.get("builtin_agent_defaults")
    if isinstance(bad, dict):
        for v in bad.values():
            add(v)
    elif isinstance(bad, list):
        for v in bad:
            add(v)

    # free_routes
    for item in _as_list(routes.get("free_routes")):
        add(item)

    return out


def _is_forbidden_or_paid_textgen(model: str) -> bool:
    """Return True if a T3 textGenerationModelSelection points at paid OpenRouter or non-:free Infron."""
    low = (model or "").strip().lower()
    if not low:
        return False
    if low.startswith("openrouter_paid/"):
        return True
    if low.startswith("openrouter/"):
        mid = low.split("/", 1)[1].strip()
        return not (mid.endswith(":free") or mid in ("free", "openrouter/free"))
    if low.startswith(("infron/", "infron.ai/", "infron_paid/")):
        mid = low.split("/", 1)[1].strip()
        return not (mid.endswith(":free") and mid not in ("free", ":free") and not mid.startswith("~"))
    return False


def split_labels(routes: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    """Return (api_labels, gozen_labels) based on opencode-go/ and opencode/ prefixes.

    Excludes ``groq/*`` from ``api_labels`` because OpenCode's policy denies ``groq``,
    so exposing Groq models inside T3 Code's OpenCode-backed FreeRouter instance always fails.
    """
    ordered = ordered_opencode_labels(routes)
    api_labels: list[str] = []
    gozen_labels: list[str] = []
    for label in ordered:
        low = label.lower()
        if low.startswith("opencode-go/") or low.startswith("opencode/"):
            gozen_labels.append(label)
        elif low.startswith("groq/"):
            continue
        else:
            api_labels.append(label)
    return api_labels, gozen_labels


def derive_t3_sync(
    routes: dict[str, Any] | None,
    known_models: Iterable[str] | None = None,
    existing_settings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    routes = routes if isinstance(routes, dict) else {}
    api_labels, gozen_labels = split_labels(routes)

    hidden_models = None
    if known_models is not None:
        known_set = {str(m).strip() for m in known_models if isinstance(m, str) and str(m).strip()}
        hidden_models = {
            "freerouter": sorted(known_set - set(api_labels)),
            "opencode": sorted(known_set - set(gozen_labels)),
        }

    provider_instances: dict[str, Any] = {
        "freerouter": {
            "driver": "opencode",
            "displayName": "FreeRouter",
            "enabled": True,
            "usageAccess": "allowed",
        }
    }
    existing_pi: dict[str, Any] = {}
    if isinstance(existing_settings, dict):
        pi = existing_settings.get("providerInstances")
        if isinstance(pi, dict):
            existing_pi = pi
    oc_existing = existing_pi.get("opencode")
    if not (isinstance(oc_existing, dict) and oc_existing.get("displayName")):
        provider_instances["opencode"] = {"displayName": "OpenCode Go/Zen"}

    return {
        "freerouter_model_order": list(api_labels),
        "opencode_model_order": list(gozen_labels),
        "model_order": {"freerouter": list(api_labels), "opencode": list(gozen_labels)},
        "hidden_models": hidden_models,
        "providerInstances": provider_instances,
    }


def _default_t3_path() -> Path:
    return _home() / ".t3" / "userdata" / "settings.json"


def _default_routes_path() -> Path:
    return _home() / ".gemini" / "config" / "free-router" / "dynamic-routes.json"


def sync_t3_settings(
    settings_path: Path | str | None = None,
    routes_path: Path | str | None = None,
    known_models: Iterable[str] | None = None,
    dry_run: bool = False,
) -> list[str]:
    changes: list[str] = []
    sp = Path(settings_path) if settings_path else _default_t3_path()
    rp = Path(routes_path) if routes_path else _default_routes_path()
    routes = load_dynamic_routes(rp)

    settings: dict[str, Any] = {}
    if sp.exists():
        try:
            data = json.loads(sp.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                settings = data
        except Exception:
            settings = {}

    derived = derive_t3_sync(routes, known_models=known_models, existing_settings=settings)

    try:
        new_settings = json.loads(json.dumps(settings))
    except Exception:
        new_settings = dict(settings)
    if not isinstance(new_settings, dict):
        new_settings = {}

    # providerInstances
    pi = new_settings.get("providerInstances")
    if not isinstance(pi, dict):
        pi = {}
        new_settings["providerInstances"] = pi
    pi_changed = False
    fr_pi = pi.get("freerouter")
    if not isinstance(fr_pi, dict):
        fr_pi = {}
        pi["freerouter"] = fr_pi
        pi_changed = True
    desired_fr = {
        "driver": "opencode",
        "displayName": "FreeRouter",
        "enabled": True,
        "usageAccess": "allowed",
    }
    for k, v in desired_fr.items():
        if k not in fr_pi:
            fr_pi[k] = v
            pi_changed = True
    oc_pi = pi.get("opencode")
    if isinstance(oc_pi, dict):
        if not oc_pi.get("displayName"):
            oc_pi["displayName"] = "OpenCode Go/Zen"
            pi_changed = True
    if pi_changed:
        changes.append("t3: providerInstances updated")

    # providerModelPreferences
    pmp = new_settings.get("providerModelPreferences")
    if not isinstance(pmp, dict):
        pmp = {}
        new_settings["providerModelPreferences"] = pmp
    pmp_changed = False

    fr_prefs = pmp.get("freerouter")
    if not isinstance(fr_prefs, dict):
        fr_prefs = {}
        pmp["freerouter"] = fr_prefs
        pmp_changed = True
    old_fr_order = fr_prefs.get("modelOrder") if isinstance(fr_prefs.get("modelOrder"), list) else []
    new_fr_order = derived.get("freerouter_model_order")
    if not isinstance(new_fr_order, list):
        new_fr_order = []
    if new_fr_order != old_fr_order:
        fr_prefs["modelOrder"] = new_fr_order
        pmp_changed = True
        changes.append(f"t3: providerModelPreferences.freerouter.modelOrder -> {len(new_fr_order)} models")
    hidden = derived.get("hidden_models")
    if isinstance(hidden, dict):
        new_fr_hidden = hidden.get("freerouter")
        if isinstance(new_fr_hidden, list):
            old_fr_hidden = fr_prefs.get("hiddenModels") if isinstance(fr_prefs.get("hiddenModels"), list) else []
            if new_fr_hidden != old_fr_hidden:
                fr_prefs["hiddenModels"] = new_fr_hidden
                pmp_changed = True
                changes.append(f"t3: providerModelPreferences.freerouter.hiddenModels -> {len(new_fr_hidden)} models")

    oc_prefs = pmp.get("opencode")
    if not isinstance(oc_prefs, dict):
        oc_prefs = {}
        pmp["opencode"] = oc_prefs
        pmp_changed = True
    old_oc_order = oc_prefs.get("modelOrder") if isinstance(oc_prefs.get("modelOrder"), list) else []
    new_oc_order = derived.get("opencode_model_order")
    if not isinstance(new_oc_order, list):
        new_oc_order = []
    if new_oc_order != old_oc_order:
        oc_prefs["modelOrder"] = new_oc_order
        pmp_changed = True
        changes.append(f"t3: providerModelPreferences.opencode.modelOrder -> {len(new_oc_order)} models")
    if isinstance(hidden, dict):
        new_oc_hidden = hidden.get("opencode")
        if isinstance(new_oc_hidden, list):
            old_oc_hidden = oc_prefs.get("hiddenModels") if isinstance(oc_prefs.get("hiddenModels"), list) else []
            if new_oc_hidden != old_oc_hidden:
                oc_prefs["hiddenModels"] = new_oc_hidden
                pmp_changed = True
                changes.append(f"t3: providerModelPreferences.opencode.hiddenModels -> {len(new_oc_hidden)} models")

    if pmp_changed:
        changes.append("t3: providerModelPreferences updated")

    # favorites are user-managed; never modified by client_model_sync.

    # textGenerationModelSelection: keep aligned with instanceId, and never leave it on a
    # paid OpenRouter / forbidden Infron model that silently burns credits on thread titles.
    tgs = new_settings.get("textGenerationModelSelection")
    if isinstance(tgs, dict):
        iid = str(tgs.get("instanceId") or "").strip().lower()
        if iid in ("opencode", "freerouter"):
            model = tgs.get("model")
            if isinstance(model, str) and model.strip():
                m = model.strip()
                if _is_forbidden_or_paid_textgen(m):
                    preferred_fast = (
                        "gemini/gemini-3.5-flash-lite",
                        "inferaft/deepseek-v4.1-flash",
                        "opencode-go/beam-contributor",
                    )
                    replacement = next((c for c in preferred_fast if c in new_fr_order or c in new_oc_order), None)
                    if replacement is None:
                        replacement = (new_fr_order[0] if new_fr_order else (new_oc_order[0] if new_oc_order else "opencode-go/beam-contributor"))
                    new_iid = "opencode" if (replacement.startswith("opencode-go/") or replacement.startswith("opencode/")) else "freerouter"
                    tgs["model"] = replacement
                    tgs["instanceId"] = new_iid
                    changes.append(f"t3: textGenerationModelSelection -> {new_iid}/{replacement} (replaced paid/forbidden {m})")
                else:
                    new_iid = "opencode" if (m.startswith("opencode-go/") or m.startswith("opencode/")) else "freerouter"
                    if new_iid != iid:
                        tgs["instanceId"] = new_iid
                        changes.append(f"t3: textGenerationModelSelection.instanceId -> {new_iid}")

    if changes and not dry_run:
        text = json.dumps(new_settings, indent=2, ensure_ascii=False) + "\n"
        _atomic_write_text(sp, text, mode=0o600)
    return changes


def list_known_opencode_models() -> list[str] | None:
    try:
        proc = subprocess.run(
            ["opencode", "models"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    out: list[str] = []
    seen: set[str] = set()
    for line in (proc.stdout or "").splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        token = parts[0] if parts else s
        if "/" in token and token not in seen:
            seen.add(token)
            out.append(token)
    if not out:
        return None
    return sorted(out)


def sync_clients(
    dry_run: bool = False,
    routes_path: Path | str | None = None,
    settings_path: Path | str | None = None,
    known_models: Iterable[str] | None = None,
    **kwargs: Any,
) -> list[str]:
    if settings_path is None:
        for k in ("t3_settings_path", "t3_path", "settings", "t3_settings"):
            if k in kwargs and kwargs[k] is not None:
                settings_path = kwargs[k]
                break
    if routes_path is None:
        for k in ("routes",):
            if k in kwargs and kwargs[k] is not None:
                routes_path = kwargs[k]
                break
    if known_models is None and "known_models" in kwargs:
        known_models = kwargs.get("known_models")

    rp = Path(routes_path) if routes_path else _default_routes_path()

    if known_models is None:
        known_models = list_known_opencode_models()

    all_changes: list[str] = []

    try:
        ch = sync_t3_settings(
            settings_path=settings_path,
            routes_path=rp,
            known_models=known_models,
            dry_run=dry_run,
        )
        all_changes.extend(ch)
    except Exception as e:
        all_changes.append(f"t3 sync failed: {e}")

    return all_changes


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Sync derived client model selections")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--routes", dest="routes", default=None)
    args = parser.parse_args()
    changes = sync_clients(dry_run=args.dry_run, routes_path=args.routes)
    if changes:
        for c in changes:
            print(c)
    else:
        print("No changes.")
