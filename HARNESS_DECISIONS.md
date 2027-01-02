# Decisions

What broke, the rule that answers it, and when to remove that rule. A rule without its cause gets in the way of newer models: review this file after each big change of model or tool.

## The rebuild of January 2027

Measured before it, over the first ten days of the project:

- 101,000 lines, 231 commits, of which 97 fixes. Most of them repaired the maintenance itself: benchmarks, catalogs, two-way sync.
- Four providers gave about 95 % of the router's useful answers. The other ones mostly cost retries.
- The Antigravity guard had blocked 1,188 reads. 41 % were then read directly anyway, and 300 blocks were followed at once by another block.

What was decided:

| Decision | Reason | Reconsider when |
|---|---|---|
| Models are listed by hand in `router.toml`; weekly `free-router probe` watches active providers for removed, new or degraded models without touching real stats or config | The automatic choice cost more care than it brought; coordinator picks `fast` vs `thorough` | A listed provider disappears more than once a month |
| No card-billed model in the router | Nothing to spend: free tiers (`groq`, `gemini`, `opencode-go` off-quota) plus free monthly allowances (`vercel` $5/mo, protected by 24h HTTP 402 quarantine) | Free models stop being good enough for routine work |
| One direction at a time: `apply` installs, `sync` saves | The two-way sync overwrote work in progress | Never |
| Economy is a reminder (once per kind per 10 min) on Claude/Codex/Cursor/Antigravity; OpenCode keeps its turn-level coordinator budget (`delegation-guard`: 2 stateful / 3 recon / 4 total) | Repeated single-read blocks cost more than they saved, while OpenCode's turn budget reliably routes multi-step work to $0 off-quota `subagent` workers (`beam-contributor`) | The share of routine work sent to free models falls, or OpenCode turn caps cause wasted turns |
| Instructions: the big model coordinates, small models execute | The owner wants the big model as the brain directing small models, not doing the work itself | Small models carry a whole task without supervision |
| Instructions: one common part, one short part per assistant | Five long copies drifted apart | Never |
| Tests run in a temporary home | Tests had polluted the real usage figures | Never |

## Permanent

| ID | What broke | Rule | Where |
|---|---|---|---|
| `circuit-breaker-ask` | An agent could quietly edit its own guards | Editing installed guards or plugins is refused, or asked | `guards/lib/guard-core.mjs`, `guards/antigravity/` |
| `pre-push-verify` | A rule written in the instructions was skipped in long sessions | The push hook runs `ai-config check --repo` | `guards/git/pre-push` |
| `opencode-shell-safety` | Subagents searched the whole disk and looked for passwords in OpenCode's files | Both refused; read-only diagnosis stays allowed | `opencode-plugins/delegation-guard` |
| `delegation-guard-wrappers` | `sudo`, `env`, `timeout`… hid the real command from the guards | Safe wrappers are unwrapped; `env -S` and `time -o` are not trusted | `opencode-plugins/delegation-guard` |
| `failed-run-billing` | Slow failures were invisible in the figures | Failures are counted next to successes | `router/state.py` |
| `provider-402-quarantine` | A provider that became paid was retried for hours | HTTP 402 rests the whole provider for a day | `router/state.py` |
| `free-router-output-sanitizer` | Models leaked their thinking or tool calls into files | Removed from answers; a broken draft is never written | `router/text.py`, `router/tools.py` |
| `opencode-lock-reclaim-parity` | Two OpenCode sessions could take the same abandoned lock | A second lock and a re-check before removing it | `opencode-plugins/subagent-model-guard` |
| `systemd-failure-alerting` | Failed scheduled jobs went unnoticed | Daily and weekly jobs notify on failure; `ai-config check` reads the last result of every job | `systemd/`, `installer/check.py` |
| `export-sync-ahead-guard` | The timer saved old settings over unpublished work | `sync` does nothing while work is in progress or unpublished | `installer/ai_config.py` |

## Until something changes

| ID | What broke | Rule | Remove when |
|---|---|---|---|
| `groq-8k-tpm` | Groq refuses inputs above its 8,000 tokens per minute | Skipped for big inputs; not used by OpenCode subagents | Its free limit reaches 32,000 |
| `thinking-ttft-budget-cap` | Silent models used up the time of the whole request | 35 s to start, at most 70 % of the time for one model | Thinking models answer faster |
| `opencode-go-reasoning-effort` | `beam-contributor` timed out at 60 s on real code audits (default max reasoning), while `iceman-contributor-free` crawled/overloaded on synchronous roles | Send `reasoning_effort="medium"` on `opencode-go` chat calls and drop `iceman-contributor-free` from synchronous roles (keep as `agent` fallback only) | Default reasoning finishes well under 60 s and `iceman-contributor-free` stops stalling/overloading |
| `zen-go-429` | OpenCode's free models refuse while OpenCode Go is active | They come last | The two limits are separated |
| `deepseek-peak-x2` | DeepSeek costs double on OpenCode Go at peak hours | Peak hours in `routes.json` | The double price ends |
| `low-rpm-free` | `apinex` and `routeway` allow 5 requests a minute | One subagent at a time | They allow 20 |
| `headless-opencode-no-mcp` | Each background OpenCode started a 200 MB helper | Started without tool servers | OpenCode gets an option for it |
| `opencode-universal-loop-guard` | Models repeated the same call or the same failing edit | Stopped after 2 to 4 repeats | The figures show no more loops |
| `opencode-edit-lineno-and-recon-root-causes` | Line numbers copied from a read broke the edits | Removed when the result is unique | OpenCode stops numbering lines |
| `claude-codex-single-hook-rtk-chain` | Two hooks changing the same command cancelled each other | One hook does everything in order | Both tools chain hooks reliably |
| `swarm-model-caps` | Costly subagents emptied a 5-hour quota | At most two Neon workers; Helium (Low) is default worker (Medium only for real logic/audits); Carbon, Opus, Helium xHigh and Hydrogen xHigh refused | Quotas or model names change |
| `rule-guard-2strike` | The same failing command was run again and again | The third identical run pauses once | The figures show it is useless |
| `rule-guard-compact-and-read-root-causes` | Context warnings stayed on after a compaction | Reset by `/compact` | Antigravity changes its transcript format |
| `cross-subscription-t3-delegation` | Work stayed on the subscription that was running out | In T3 Code: read what is available, then `t3-quota`, then delegate | T3 Code balances by itself |
| `t3-default-opencode-go-balance` | One subscription took 78 % of the traffic in T3 Code | The user picks the main model; the fallback is OpenCode Go | T3 Code balances by itself |
| `blood-browser-bwrap` | The browser engine is young and unaudited | It runs in a sandbox, without access to the home folder | It is audited and sandboxed upstream |
| `blood-cli-side-by-side` | Replacing `rg`, `fd` and `jq` broke scripts | Installed next to them, never instead | They reach full parity |
| `devtools-auto-update` | Pinned tools fell behind, untested ones got installed | Weekly update, tried first, previous version kept | The system's package manager provides them |

## Closed by the rebuild

Their cause is gone with the code that had it: `high-ctx-130k`, `rule-guard-tiny-manifest-exempt`, `antigravity-tier0-delegation-boost`, `rule-guard-loop-and-credit-fixes` and `claude-codex-delegation-and-hierarchy` (blocking for economy); `export-sync-push-banner` and `claude-desktop-codex-surgical-merge` (old export and install scripts); `onboard-path-trigger-limit`, `optimize-vision-nonzen-and-broken-zen`, `free-router-upstream-402-demotions-xml-signals`, `free-router-ledger-cache-reserve-and-dsh-drift`, `free-router-paid-tail-and-pace-calibration`, `model-selection-role-audit` and `inferaft-free-ended` (automatic choice of models); `t3-code-verify-coverage` (now an ordinary entry of `ai-config.toml`); `handoff-uncertainty` (now one line of the common instructions).

Their full text is in Git, before the commit "rebuild around one installer".
