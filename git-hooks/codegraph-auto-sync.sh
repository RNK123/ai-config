#!/usr/bin/env bash
# Detached, non-blocking incremental CodeGraph sync helper for global Git hooks.
# No-ops immediately when `.codegraph/` does not exist in the repository root.
set -u

[[ "${CODEGRAPH_NO_AUTO_SYNC:-0}" == "1" ]] && exit 0

repo_root="$(git rev-parse --show-toplevel 2>/dev/null || true)"
[[ -n "$repo_root" && -d "$repo_root/.codegraph" ]] || exit 0

cg_bin=""
if [[ -x "${HOME}/.local/bin/codegraph" ]]; then
    cg_bin="${HOME}/.local/bin/codegraph"
elif command -v codegraph >/dev/null 2>&1; then
    cg_bin="$(command -v codegraph)"
else
    exit 0
fi

git_dir="$(git rev-parse --git-dir 2>/dev/null || true)"
lock_file="${git_dir:-$repo_root/.git}/.codegraph-auto-sync.lock"
if command -v flock >/dev/null 2>&1; then
    (
        flock -n 9 || exit 0
        "$cg_bin" sync --quiet "$repo_root" >/dev/null 2>&1 || true
    ) 9>"$lock_file" </dev/null >/dev/null 2>&1 &
else
    lock_dir="${lock_file}.d"
    if mkdir "$lock_dir" 2>/dev/null; then
        (
            trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
            "$cg_bin" sync --quiet "$repo_root" >/dev/null 2>&1 || true
        ) </dev/null >/dev/null 2>&1 &
    fi
fi
exit 0
