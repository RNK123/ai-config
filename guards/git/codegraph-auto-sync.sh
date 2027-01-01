#!/usr/bin/env bash
# Detached, non-blocking incremental CodeGraph sync helper for global Git hooks.
# No-ops immediately when `.codegraph/` does not exist in the repository root.
set -u

[[ "${CODEGRAPH_NO_AUTO_SYNC:-0}" == "1" ]] && exit 0

repo_root="${CODEGRAPH_SYNC_REPO_ROOT:-}"
if [[ -z "$repo_root" ]]; then
    repo_root="$(git rev-parse --show-toplevel 2>/dev/null || true)"
fi
[[ -n "$repo_root" && -d "$repo_root/.codegraph" ]] || exit 0

cg_bin=""
if [[ -x "${HOME}/.local/bin/codegraph" ]]; then
    cg_bin="${HOME}/.local/bin/codegraph"
elif command -v codegraph >/dev/null 2>&1; then
    cg_bin="$(command -v codegraph)"
else
    exit 0
fi

git_dir="${CODEGRAPH_SYNC_GIT_DIR:-}"
if [[ -z "$git_dir" ]]; then
    git_dir="$(git rev-parse --git-dir 2>/dev/null || true)"
fi
sync_cmd=("$cg_bin" sync --quiet "$repo_root")
if command -v ionice >/dev/null 2>&1; then
    sync_cmd=(ionice -c 3 "${sync_cmd[@]}")
fi
if command -v nice >/dev/null 2>&1; then
    sync_cmd=(nice -n 15 "${sync_cmd[@]}")
fi
daemon_log="$repo_root/.codegraph/daemon.log"
if [[ -f "$daemon_log" ]]; then
    log_size="$(wc -c < "$daemon_log" 2>/dev/null || echo 0)"
    if [[ "$log_size" -gt 5242880 ]]; then
        tmp_log="${daemon_log}.tmp.$$"
        if tail -n 500 "$daemon_log" > "$tmp_log" 2>/dev/null; then
            mv -f "$tmp_log" "$daemon_log" 2>/dev/null || rm -f "$tmp_log" 2>/dev/null || true
        else
            rm -f "$tmp_log" 2>/dev/null || true
            : > "$daemon_log" 2>/dev/null || true
        fi
    fi
fi

lock_file="${git_dir:-$repo_root/.git}/.codegraph-auto-sync.lock"
if command -v flock >/dev/null 2>&1; then
    (
        flock -n 9 || exit 0
        "${sync_cmd[@]}" >/dev/null 2>&1 || true
    ) 9>"$lock_file" </dev/null >/dev/null 2>&1 &
else
    lock_dir="${lock_file}.d"
    if mkdir "$lock_dir" 2>/dev/null; then
        (
            trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
            "${sync_cmd[@]}" >/dev/null 2>&1 || true
        ) </dev/null >/dev/null 2>&1 &
    fi
fi
exit 0
