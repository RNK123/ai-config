---
name: blood-browser
description: Fast bwrap-sandboxed headless browser CLI (27 MB, ~30 MB RAM, no Chromium, $0 AGY quota) for JS-rendered Markdown/HTML/text/links/tables/JSON extraction, headless screenshots/PDFs, and lightweight CDP/WebDriver automation. Use for non-authenticated JS pages, localhost UI checks, or scraping; do not use for authenticated flows, CAPTCHAs, or media (use the browser subagent).
---

# `blood-browser` — Fast Sandboxed Headless Browser

## When to Use vs Skip
- **Use `blood-browser`** ($0 AGY quota, ~20 ms start, ~30 MB RAM): JS-rendered docs/SPAs (`markdown --main-only`), structured scraping (`extract`, `tables`, `links`, `metadata`, `eval`), headless PNG/PDF capture of localhost or public pages (`screenshot`, `pdf`, `render`), lightweight Playwright/Puppeteer/Selenium backend (`serve --cdp` / `serve --webdriver`).
- **Use Antigravity `browser` subagent instead**: logged-in/authenticated web apps, multi-step visual UI flows, Cloudflare/WAF/CAPTCHA pages, audio/video, or high-fidelity Chromium edge cases.
- **Use `search_web` / `context7` / `curl` instead**: static docs, plain JSON APIs, or general web search.

## Core Commands
```sh
blood-browser markdown <url> --main-only
blood-browser links <url> ; blood-browser tables <url> --format json
blood-browser extract <url> --spec '{"title":"h1","items":[".card"]}'
blood-browser eval <url> --script 'document.title'
blood-browser screenshot <url> -o /tmp/page.png --full-page   # or: pdf <url> -o /tmp/page.pdf
blood-browser screenshot --no-net --html '<h1>hi</h1>' -o /tmp/offline.png
blood-browser serve --cdp --host 127.0.0.1 --port 9222   # Playwright/Puppeteer; stop when done
```
Useful flags: `--timeout-ms 15000`, `--wait-until networkidle2`, `--wait-for <css>`, `--viewport 1280x720`, `--no-javascript`, `--allow-private-networks` (trusted localhost/LAN when auth/MCP used), `--sandbox-info`.

## Security Invariants (Pre-Alpha / Unaudited TLS)
- Runs inside `bubblewrap` (`bwrap`) by default: `$HOME`, secrets, env vars, and host workspace are invisible; `-o` / `--ca-file` / `run FILE.js` are marshalled strictly per-file.
- **Never** pass real passwords, API keys, or session cookies into `blood-browser` (unaudited custom TLS).
- **Never** pass `--unsafe-no-sandbox` on untrusted external URLs.
- Always bind `serve` to `127.0.0.1`, keep `--memory-mb` bounded, and terminate background servers before finishing.
