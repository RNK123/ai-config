// Shell parsing, security inspection, and build-rewriting helpers for rule-guard.mjs.
// Pure Node.js built-ins only, strictly fail-open (< 10 ms).
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const HOME_DIR = os.homedir();

export const PROTECTED_SECRET_REL_PATHS = [
  '.gemini/config/free-router.env',
  '.gemini/.env',
  '.config/opencode/service.json',
  '.local/share/opencode/auth.json',
  '.claude/.credentials.json',
  '.codex/auth.json',
  '.dsh/.credentials.yaml',
  '.config/antigravity/byok-secrets.json',
  '.netrc',
  '.aws/credentials',
  '.kube/config',
  '.docker/config.json',
  '.npmrc',
  '.pypirc',
];

export function realpathSafe(p) {
  if (!p) return '';
  try {
    return fs.realpathSync(p);
  } catch {
    try {
      const parent = fs.realpathSync(path.dirname(p));
      return path.join(parent, path.basename(p));
    } catch {
      return path.normalize(p);
    }
  }
}

export function resolveCanonicalPath(rawPath, cwd) {
  if (!rawPath || typeof rawPath !== 'string') return '';
  const trimmed = rawPath.trim();
  if (!trimmed) return '';
  const expanded =
    trimmed === '~'
      ? HOME_DIR
      : trimmed.startsWith('~/')
        ? path.join(HOME_DIR, trimmed.slice(2))
        : trimmed;
  const resolved = path.isAbsolute(expanded)
    ? path.normalize(expanded)
    : path.resolve(cwd || process.cwd(), expanded);
  return realpathSafe(resolved);
}

let _protectedSecretAbsSet = null;
let _sshDirAbs = null;
let _gnupgDirAbs = null;

export function getProtectedSecretAbsSet() {
  if (!_protectedSecretAbsSet) {
    _protectedSecretAbsSet = new Set(
      PROTECTED_SECRET_REL_PATHS.flatMap((rel) => {
        const joined = path.join(HOME_DIR, rel);
        return [path.normalize(joined), realpathSafe(joined)];
      })
    );
  }
  return _protectedSecretAbsSet;
}

export function getSshDirAbs() {
  if (_sshDirAbs === null) {
    _sshDirAbs = realpathSafe(path.join(HOME_DIR, '.ssh'));
  }
  return _sshDirAbs;
}

export function getGnupgDirAbs() {
  if (_gnupgDirAbs === null) {
    _gnupgDirAbs = realpathSafe(path.join(HOME_DIR, '.gnupg'));
  }
  return _gnupgDirAbs;
}

const SECRET_BACKUP_SUFFIX_PATTERN = '(?:\\.(?:bak|old|tmp|orig)|~)*';
const SECRET_BACKUP_SUFFIX_RE = /(?:\.(?:bak|old|tmp|orig)|~)+$/i;
const SAFE_DOTENV_SUFFIX_RE = /^\.env\.(?:example|template|sample|dist|schema|defaults?)$/i;
const SSH_SENSITIVE_FILES = new Set(['config', 'authorized_keys', 'known_hosts']);

export function isProtectedSecretPath(rawPath, cwd) {
  if (!rawPath || typeof rawPath !== 'string') return false;
  const expanded =
    rawPath === '~'
      ? HOME_DIR
      : rawPath.startsWith('~/')
        ? path.join(HOME_DIR, rawPath.slice(2))
        : rawPath;
  const normalized = path.isAbsolute(expanded)
    ? path.normalize(expanded)
    : path.resolve(cwd || process.cwd(), expanded);
  const canonical = realpathSafe(normalized);
  const protectedSet = getProtectedSecretAbsSet();
  const sshDirAbs = getSshDirAbs();
  const gnupgDirAbs = getGnupgDirAbs();
  for (const candidate of [normalized, canonical]) {
    if (protectedSet.has(candidate)) return true;
    const stripped = candidate.replace(SECRET_BACKUP_SUFFIX_RE, '');
    if (stripped !== candidate && protectedSet.has(stripped)) return true;
    const dir = path.dirname(candidate);
    const base = path.basename(candidate);
    const baseStripped = base.replace(SECRET_BACKUP_SUFFIX_RE, '');
    if (
      (dir === sshDirAbs || dir === path.join(HOME_DIR, '.ssh')) &&
      ((/^id_[A-Za-z0-9._-]+$/.test(baseStripped) && !baseStripped.endsWith('.pub')) ||
        SSH_SENSITIVE_FILES.has(baseStripped))
    ) {
      return true;
    }
    if (
      candidate === path.join(gnupgDirAbs, 'secring.gpg') ||
      candidate.startsWith(path.join(gnupgDirAbs, 'private-keys-v1.d') + path.sep) ||
      candidate.startsWith(path.join(HOME_DIR, '.gnupg', 'private-keys-v1.d') + path.sep)
    ) {
      return true;
    }
    if (
      (baseStripped === '.env' || /^\.env\.[A-Za-z0-9._-]+$/i.test(baseStripped)) &&
      !SAFE_DOTENV_SUFFIX_RE.test(baseStripped)
    ) {
      return true;
    }
    if (candidate === '/etc/shadow' || candidate === '/etc/gshadow') return true;
    if (/^\/proc\/(?:self|\d+)\/environ$/.test(candidate)) return true;
  }
  return false;
}

const CIRCUIT_BREAKER_EXACT_PATHS = new Set(
  [
    '.gemini/config/hooks.json',
    '.gemini/config/agy-guard.json',
    '.claude/settings.json',
    '.codex/hooks.json',
  ].flatMap((rel) => {
    const joined = path.join(HOME_DIR, rel);
    return [path.normalize(joined), realpathSafe(joined)];
  })
);

const CIRCUIT_BREAKER_DIRS = [
  '.gemini/config/hooks',
  '.config/opencode/plugins',
  '.local/share/git-hooks',
  '.claude/hooks',
  '.codex/hooks',
  '.codex/rules',
  '.local/share/ai-config/hooks-lib',
].flatMap((rel) => {
  const joined = path.join(HOME_DIR, rel);
  return [...new Set([path.normalize(joined), realpathSafe(joined)])];
});

export function isCircuitBreakerPath(rawPath, cwd) {
  if (!rawPath || typeof rawPath !== 'string') return false;
  const canonical = resolveCanonicalPath(rawPath, cwd);
  const expanded =
    rawPath === '~'
      ? HOME_DIR
      : rawPath.startsWith('~/')
        ? path.join(HOME_DIR, rawPath.slice(2))
        : rawPath;
  const normalized = path.isAbsolute(expanded)
    ? path.normalize(expanded)
    : path.resolve(cwd || process.cwd(), expanded);
  for (const candidate of [normalized, canonical]) {
    if (!candidate) continue;
    if (CIRCUIT_BREAKER_EXACT_PATHS.has(candidate)) return true;
    for (const dir of CIRCUIT_BREAKER_DIRS) {
      if (candidate === dir || candidate.startsWith(dir + path.sep)) return true;
    }
  }
  return false;
}

const COUNT_LINES_CHUNK_BYTES = 64 * 1024;

export function countLinesFast(filePath, maxCheckBytes = 0, maxLines = 0) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size === 0) return 0;
    const byteLimit = Number.isFinite(maxCheckBytes) && maxCheckBytes > 0 ? Math.min(st.size, Math.floor(maxCheckBytes)) : st.size;
    const threshold = Number.isFinite(maxLines) && maxLines > 0 ? Math.floor(maxLines) : 0;
    const chunkSize = Math.min(COUNT_LINES_CHUNK_BYTES, byteLimit);
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(chunkSize);
      let offset = 0;
      let newlines = 0;
      let lastByte = 0;
      while (offset < byteLimit) {
        const toRead = Math.min(chunkSize, byteLimit - offset);
        const bytesRead = fs.readSync(fd, buf, 0, toRead, offset);
        if (bytesRead === 0) break;
        for (let i = 0; i < bytesRead; i += 1) {
          if (buf[i] === 0x0a) {
            newlines += 1;
            if (threshold > 0 && newlines > threshold) {
              return newlines;
            }
          }
        }
        lastByte = buf[bytesRead - 1];
        offset += bytesRead;
      }
      if (offset === 0) return 0;
      if (offset < st.size) {
        return Math.max(1, newlines + 1);
      }
      const lines = lastByte === 0x0a ? newlines : newlines + 1;
      return Math.max(1, lines);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return 0;
  }
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const HOME_PREFIX_PATTERN = `(?:~|\\x24HOME|\\x24\\{HOME\\}|${escapeRegExp(HOME_DIR)})`;

export function buildProtectedSecretCmdRe(relPaths = PROTECTED_SECRET_REL_PATHS, homePrefix = HOME_PREFIX_PATTERN) {
  const homeBranches = [];
  const relativeBranches = [];
  for (const rel of relPaths) {
    const exact = `${escapeRegExp(rel)}${SECRET_BACKUP_SUFFIX_PATTERN}`;
    homeBranches.push(exact);
    if (rel.includes('/')) {
      relativeBranches.push(`(?:\\/|^)${exact}`);
    }
    const slash = rel.lastIndexOf('/');
    const dir = slash >= 0 ? rel.slice(0, slash + 1) : '';
    const base = slash >= 0 ? rel.slice(slash + 1) : rel;
    const dotIdx = base.lastIndexOf('.');
    if (dotIdx > 0) {
      // Catch extension/stem globs such as free-router.e*, service.js*, .credentials.*, byok-secrets*
      const stem = base.slice(0, dotIdx);
      homeBranches.push(`${escapeRegExp(dir + stem)}(?:\\.[A-Za-z0-9_-]*)?[*?\\[][^\\s"'\\);|&>]*`);
    } else if (base.length > 2) {
      // Dotfiles without second extension (e.g. .gemini/.env, .netrc)
      const prefix = dir ? base.slice(0, 2) : base.slice(0, -1);
      homeBranches.push(`${escapeRegExp(dir + prefix)}[A-Za-z0-9._-]*[*?\\[][^\\s"'\\);|&>]*`);
    }
  }
  homeBranches.push(`\\.ssh\\/id_[A-Za-z0-9._*?\\[\\]-]+(?<!\\.pub)${SECRET_BACKUP_SUFFIX_PATTERN}`);
  homeBranches.push(`\\.ssh\\/(?:config|authorized_keys|known_hosts)${SECRET_BACKUP_SUFFIX_PATTERN}`);
  homeBranches.push(`\\.gnupg\\/(?:secring\\.gpg${SECRET_BACKUP_SUFFIX_PATTERN}|private-keys-v1\\.d\\/[^\\s"'\\);|&>]+)`);

  return new RegExp(
    `(?:^|[\\s"'=:(<])(?:` +
      `${homePrefix}\\/(?:${homeBranches.join('|')})|` +
      `${relativeBranches.join('|')}|` +
      `(?:\\/|^)\\.env(?:\\.(?!(?:example|template|sample|dist|schema|defaults?)(?:$|[\\s"'\\);|&>\`]))[A-Za-z0-9._-]+)?${SECRET_BACKUP_SUFFIX_PATTERN}|` +
      `\\/etc\\/(?:shadow|gshadow)|` +
      `\\/proc\\/(?:self|\\d+|\\*)\\/environ` +
      `)(?=$|[\\s"'\\);|&>\`])`
  );
}

let PROTECTED_SECRET_CMD_RE = null;

export function getProtectedSecretCmdRe() {
  if (!PROTECTED_SECRET_CMD_RE) {
    PROTECTED_SECRET_CMD_RE = buildProtectedSecretCmdRe();
  }
  return PROTECTED_SECRET_CMD_RE;
}

const SAFE_SECRET_FILE_VERB_RE = /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*)(?:ls|stat|chmod|chown|test|\[|\[\[)(?:\s|$)/;
const SECRET_ENV_VAR_EXPANSION_RE =
  /\$(?:\{)?[A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|GH_TOKEN|GITHUB_TOKEN)\b/;
const SECRET_ENV_NAME_RE =
  /(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|GH_TOKEN|GITHUB_TOKEN|PASSWORD|PASSWD|CREDENTIAL)/i;
const ENV_PRINT_CMD_RE = /\b(?:echo|printf|printenv|env|export\s+-p|declare\s+-[a-zA-Z]*x[a-zA-Z]*)\b/;
const INLINE_ENV_DUMP_RE = /\b(?:os\.environ|process\.env|ENV\b|%ENV\b|\/proc\/(?:self|\d+)\/environ)/;
const SAFE_ENV_NAME_SRC =
  '(?:HOME|PATH|TMPDIR|USER|PWD|SHELL|TERM|LANG|CI|NODE_ENV|RTK_DISABLED|XDG_[A-Z0-9_]+|LC_[A-Z0-9_]+|AGY_[A-Z0-9_]+)';
const SAFE_SINGLE_ENV_READ_RE = new RegExp(
  `\\b(?:os\\.environ\\s*\\[\\s*(['"])${SAFE_ENV_NAME_SRC}\\1\\s*\\]|os\\.environ\\.get\\s*\\(\\s*(['"])${SAFE_ENV_NAME_SRC}\\2\\s*(?=[,)])|os\\.getenv\\s*\\(\\s*(['"])${SAFE_ENV_NAME_SRC}\\3\\s*(?=[,)])|process\\.env\\s*\\[\\s*(['"])${SAFE_ENV_NAME_SRC}\\4\\s*\\]|process\\.env\\.${SAFE_ENV_NAME_SRC}(?![A-Za-z0-9_]))`,
  'g'
);

function hasUnsafeInlineEnvAccess(code) {
  if (!code) return false;
  const scrubbed = code.replace(SAFE_SINGLE_ENV_READ_RE, (match) =>
    SECRET_ENV_NAME_RE.test(match) ? match : '__SAFE_ENV__'
  );
  return INLINE_ENV_DUMP_RE.test(scrubbed);
}

const BENCH_SEGMENT_RE =
  /^(?:(?:[\w./-]*\/)?vitest\b[^\n]*\bbench\b|cargo\s+bench\b|pytest\b[^\n]*--benchmark|go\s+test\b[^\n]*-bench\b|hyperfine\b)/i;

const HEAVY_BUILD_SEGMENT_RE =
  /^(?:(?:[\w./-]*\/)?(?:vitest|jest|pytest|tsdown|tsc|gradle|gradlew|ninja|oxlint|jscpd|esbuild|rollup|webpack|turbo|mvn)\b|python3?\s+-m\s+(?:pytest|unittest)\b|uv\s+run\s+pytest\b|cargo\s+(?:build|test|clippy|check)\b|cmake\s+--build\b|make(?:\s+|$)|vite\s+build\b|(?:pnpm|npm|yarn|bun)\s+(?:run\s+)?(?:build(?::[\w-]+)?|test(?::[\w-]+)?|check(?::[\w-]+)?|lint(?::[\w-]+)?|typecheck(?::[\w-]+)?|bundle(?::[\w-]+)?|duplication|--filter\b[^\n]*\b(?:build|test|bundle|check|lint)\b)|go\s+(?:build|test)\b|dotnet\s+(?:build|test)\b|meson\s+(?:compile|test)\b|flutter\s+(?:build|test)\b)/i;

const ALREADY_WRAPPED_SEG_RE =
  /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*)(?:(?:~\/\.local\/bin\/|\/home\/[^/\s]+\/\.local\/bin\/)?(?:bg-build|bench-run)\b|(?:BG_BUILD_DISABLE=1|BENCH_RUN_NO_LOCK=1)\b)/;

const SCRIPT_BINS = new Set(['python', 'python3', 'node', 'perl', 'ruby']);
const WRAPPER_BINS = new Set(['env', 'command', 'time', 'nice', 'ionice', 'nohup', 'rtk']);

const SHELL_PARSE_CACHE_MAX = 64;
const _extractHeredocsCache = new Map();
const _splitShellChainsCache = new Map();
const _splitShellPipesCache = new Map();
const _tokenizeShellSegmentCache = new Map();

function _cacheSet(cache, key, value) {
  if (cache.size >= SHELL_PARSE_CACHE_MAX) cache.clear();
  cache.set(key, value);
}

export function extractHeredocs(cmd) {
  if (typeof cmd === 'string') {
    const cached = _extractHeredocsCache.get(cmd);
    if (cached !== undefined) {
      return { blocks: cached.blocks, commandWithoutBodies: cached.commandWithoutBodies };
    }
  }
  const blocks = [];
  if (typeof cmd !== 'string' || !cmd.includes('<<')) {
    const result = { blocks, commandWithoutBodies: typeof cmd === 'string' ? cmd : '' };
    if (typeof cmd === 'string') _cacheSet(_extractHeredocsCache, cmd, result);
    return { blocks: result.blocks, commandWithoutBodies: result.commandWithoutBodies };
  }
  const lines = cmd.split('\n');
  const headerLines = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    headerLines.push(line);
    // Match all heredoc openers on this line (excluding <<< here-strings)
    const openers = [...line.matchAll(/(?<!<)<<(?!<)(-?)\s*(?:'([^']+)'|"([^"]+)"|\\?([^\s;&|<>'"()]+))/g)];
    if (openers.length > 0) {
      const { redirects } = tokenizeShellSegment(stripLineComment(line));
      const outRedirects = redirects.filter((r) => r.op === '>' || r.op === '>>');
      let teeTarget = null;
      let teeAppend = false;
      if (outRedirects.length === 0) {
        for (const pipeSeg of splitShellPipes(stripLineComment(line))) {
          const parsed = tokenizeShellSegment(pipeSeg);
          const { bin, rest } = unwrapCommandTokens(parsed.tokens);
          if (bin === 'tee') {
            teeAppend = rest.some((t) => t === '-a' || t === '--append');
            const dest = rest.find((t) => t && !t.startsWith('-'));
            if (dest) teeTarget = dest;
          }
        }
      }
      i += 1;
      for (let oi = 0; oi < openers.length; oi += 1) {
        const m = openers[oi];
        const stripTabs = m[1] === '-';
        const delim = m[2] || m[3] || m[4];
        const redir = outRedirects[oi] || (openers.length === 1 ? outRedirects[0] : null);
        const target = redir ? redir.target : oi === 0 ? teeTarget : null;
        const append = redir ? redir.op === '>>' : oi === 0 ? teeAppend : false;
        const body = [];
        while (i < lines.length) {
          const cur = stripTabs ? lines[i].replace(/^\t+/, '') : lines[i];
          if (cur === delim) {
            i += 1;
            break;
          }
          body.push(lines[i]);
          i += 1;
        }
        blocks.push({ delimiter: delim, target, append, lineCount: body.length, body: body.join('\n') });
      }
    } else {
      i += 1;
    }
  }
  const _result = { blocks, commandWithoutBodies: headerLines.join('\n') };
  if (typeof cmd === 'string') _cacheSet(_extractHeredocsCache, cmd, _result);
  return { blocks: _result.blocks, commandWithoutBodies: _result.commandWithoutBodies };
}

function stripLineComment(line) {
  let out = '';
  let quote = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < line.length) {
        out += ch + line[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      out += ch;
      continue;
    }
    if (ch === '\\' && i + 1 < line.length) {
      out += ch + line[i + 1];
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /[\s;&|(]/.test(line[i - 1]))) {
      break;
    }
    out += ch;
  }
  return out;
}

export function stripUnquotedComments(cmd) {
  if (typeof cmd !== 'string') return '';
  return cmd.split('\n').map(stripLineComment).join('\n');
}

export function splitShellChains(cmd) {
  if (typeof cmd === 'string') {
    const cached = _splitShellChainsCache.get(cmd);
    if (cached !== undefined) return [...cached];
  }
  if (typeof cmd !== 'string') return [];
  const cleaned = stripUnquotedComments(cmd);
  const out = [];
  let cur = '';
  let quote = '';
  let parenDepth = 0;
  let inBacktick = false;
  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cleaned.length) {
        cur += ch + cleaned[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      cur += ch;
      continue;
    }
    if (ch === '\\' && i + 1 < cleaned.length) {
      cur += ch + cleaned[i + 1];
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '`') {
      inBacktick = !inBacktick;
      cur += ch;
      continue;
    }
    if (ch === '(') {
      parenDepth += 1;
      cur += ch;
      continue;
    }
    if (ch === ')' && parenDepth > 0) {
      parenDepth -= 1;
      cur += ch;
      continue;
    }
    if (parenDepth === 0 && !inBacktick) {
      if ((ch === '&' && cleaned[i + 1] === '&') || (ch === '|' && cleaned[i + 1] === '|')) {
        if (cur.trim()) out.push(cur.trim());
        cur = '';
        i += 1;
        continue;
      }
      if (ch === '&') {
        const prev = i > 0 ? cleaned[i - 1] : '';
        const next = cleaned[i + 1] || '';
        const isRedirectOrPipe = prev === '>' || prev === '<' || prev === '|' || next === '>';
        if (!isRedirectOrPipe) {
          if (cur.trim()) out.push(cur.trim());
          cur = '';
          continue;
        }
      }
      if (ch === ';' || ch === '\n') {
        if (cur.trim()) out.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  const _result = out;
  if (typeof cmd === 'string') _cacheSet(_splitShellChainsCache, cmd, _result);
  return [..._result];
}

export function splitShellPipes(chain) {
  if (typeof chain === 'string') {
    const cached = _splitShellPipesCache.get(chain);
    if (cached !== undefined) return [...cached];
  }
  if (typeof chain !== 'string') return [];
  const out = [];
  let cur = '';
  let quote = '';
  let parenDepth = 0;
  let inBacktick = false;
  for (let i = 0; i < chain.length; i += 1) {
    const ch = chain[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < chain.length) {
        cur += ch + chain[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      cur += ch;
      continue;
    }
    if (ch === '\\' && i + 1 < chain.length) {
      cur += ch + chain[i + 1];
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '`') {
      inBacktick = !inBacktick;
      cur += ch;
      continue;
    }
    if (ch === '(') {
      parenDepth += 1;
      cur += ch;
      continue;
    }
    if (ch === ')' && parenDepth > 0) {
      parenDepth -= 1;
      cur += ch;
      continue;
    }
    if (parenDepth === 0 && !inBacktick && ch === '|' && chain[i + 1] !== '|') {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
      if (chain[i + 1] === '&') i += 1;
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  const _result = out;
  if (typeof chain === 'string') _cacheSet(_splitShellPipesCache, chain, _result);
  return [..._result];
}

export function tokenizeShellSegment(seg) {
  if (typeof seg === 'string') {
    const cached = _tokenizeShellSegmentCache.get(seg);
    if (cached !== undefined) return { tokens: [...cached.tokens], redirects: cached.redirects.map((r) => ({ ...r })) };
  }
  const tokens = [];
  const redirects = [];
  if (typeof seg !== 'string') return { tokens, redirects };
  const s = seg.trim().replace(/^\(+\s*/, '').replace(/\s*\)+$/, '');
  let i = 0;
  let quote = '';
  let buf = '';
  let hasToken = false;

  const flush = () => {
    if (hasToken) {
      tokens.push(buf);
      buf = '';
      hasToken = false;
    }
  };

  while (i < s.length) {
    const ch = s[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < s.length) {
        buf += s[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = '';
      } else {
        buf += ch;
      }
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) {
      buf += s[i + 1];
      hasToken = true;
      i += 2;
      continue;
    }
    if (/\s/.test(ch)) {
      flush();
      i += 1;
      continue;
    }
    // Redirections (skip heredoc << and fd dup >&2 / 2>&1)
    if (ch === '>' || ch === '<') {
      const fdPrefix = hasToken && /^\d+$/.test(buf);
      if (fdPrefix) {
        buf = '';
        hasToken = false;
      } else {
        flush();
      }
      if (ch === '<' && s[i + 1] === '<') {
        i += 2;
        if (s[i] === '<' || s[i] === '-') i += 1;
        while (i < s.length && /\s/.test(s[i])) i += 1;
        while (i < s.length && !/\s/.test(s[i])) i += 1;
        continue;
      }
      if (ch === '>' && s[i + 1] === '&') {
        i += 2;
        while (i < s.length && !/\s/.test(s[i])) i += 1;
        continue;
      }
      let op = ch;
      if (ch === '>' && s[i + 1] === '>') {
        op = '>>';
        i += 2;
      } else {
        i += 1;
      }
      while (i < s.length && /\s/.test(s[i])) i += 1;
      let target = '';
      let rq = '';
      while (i < s.length) {
        const rc = s[i];
        if (rq) {
          if (rc === '\\' && rq === '"' && i + 1 < s.length) {
            target += s[i + 1];
            i += 2;
            continue;
          }
          if (rc === rq) rq = '';
          else target += rc;
          i += 1;
          continue;
        }
        if (rc === "'" || rc === '"') {
          rq = rc;
          i += 1;
          continue;
        }
        if (/\s|[;&|<>]/.test(rc)) break;
        target += rc;
        i += 1;
      }
      if (target) redirects.push({ op, target });
      continue;
    }
    buf += ch;
    hasToken = true;
    i += 1;
  }
  flush();
  const _result = { tokens, redirects };
  if (typeof seg === 'string') _cacheSet(_tokenizeShellSegmentCache, seg, _result);
  return { tokens: [..._result.tokens], redirects: _result.redirects.map((r) => ({ ...r })) };
}

function unwrapCommandTokens(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const t = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
      idx += 1;
      continue;
    }
    const base = path.basename(t);
    if (WRAPPER_BINS.has(base)) {
      let probe = idx + 1;
      while (probe < tokens.length) {
        const pt = tokens[probe];
        if (base === 'env' && /^[A-Za-z_][A-Za-z0-9_]*=/.test(pt)) {
          probe += 1;
          continue;
        }
        if (pt.startsWith('-')) {
          if (
            (base === 'nice' && pt === '-n') ||
            (base === 'ionice' && (pt === '-c' || pt === '-n')) ||
            (base === 'env' && (pt === '-u' || pt === '--unset' || pt === '-C' || pt === '--chdir'))
          ) {
            probe += 2;
          } else {
            probe += 1;
          }
          continue;
        }
        break;
      }
      // Keep bare `env` (or `env -0`) as the command itself so env-dump blocking catches it
      if (base === 'env' && probe >= tokens.length) {
        break;
      }
      if (base === 'rtk') {
        if (probe >= tokens.length) break;
        if (tokens[probe] === 'read') {
          return { bin: 'cat', rawBin: 'rtk read', rest: tokens.slice(probe + 1) };
        }
        if (tokens[probe] === 'proxy' && probe + 1 < tokens.length) {
          probe += 1;
        }
      }
      idx = probe;
      continue;
    }
    break;
  }
  const bin = idx < tokens.length ? path.basename(tokens[idx]) : '';
  return { bin, rawBin: tokens[idx] || '', rest: tokens.slice(idx + 1) };
}

function advanceCwdIfCd(tokens, currentCwd) {
  const { bin, rest } = unwrapCommandTokens(tokens);
  if (bin !== 'cd') return currentCwd;
  const target = rest.find((t) => t && !t.startsWith('-'));
  if (!target || target === '-') return currentCwd;
  return resolveCanonicalPath(target, currentCwd);
}

export function checkSecretCommand(cmdLine, cwd = process.cwd()) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);

  // Raw pattern scan catches globs and unquoted/quoted direct paths even inside subshells
  const rawSegments = commandWithoutBodies
    .split(/(?:&&|\|\||[;\n|])+/)
    .map((s) => s.trim().replace(/^\(+\s*/, '').replace(/\s*\)+$/, ''))
    .filter(Boolean);

  for (const seg of rawSegments) {
    if (getProtectedSecretCmdRe().test(seg)) {
      const hasSubshell = /\$\(|`|<[(]/.test(seg);
      if (!SAFE_SECRET_FILE_VERB_RE.test(seg) || hasSubshell) {
        return '[rule-guard] Blocked shell command accessing a protected secret/credential file. Use the templates of the ai-config repository instead.';
      }
    }
    if (SECRET_ENV_VAR_EXPANSION_RE.test(seg) && ENV_PRINT_CMD_RE.test(seg)) {
      return '[rule-guard] Blocked shell command printing an API key or secret environment variable.';
    }
  }

  let effectiveCwd = cwd || process.cwd();
  for (const chain of splitShellChains(commandWithoutBodies)) {
    const pipes = splitShellPipes(chain);
    for (const seg of pipes) {
      const hasSubshell = /\$\(|`|<[(]/.test(seg);
      const safeVerb = !hasSubshell && SAFE_SECRET_FILE_VERB_RE.test(seg.trim());
      const { tokens, redirects } = tokenizeShellSegment(seg);
      const { bin, rest } = unwrapCommandTokens(tokens);

      if (!safeVerb) {
        for (const cand of [...rest, ...redirects.map((r) => r.target)]) {
          if (!cand || cand.startsWith('-')) continue;
          if (isProtectedSecretPath(cand, effectiveCwd)) {
            return '[rule-guard] Blocked shell command accessing a protected secret/credential file. Use the templates of the ai-config repository instead.';
          }
        }
      }

      if (bin === 'printenv') {
        const nonFlags = rest.filter((t) => !t.startsWith('-'));
        if (nonFlags.length === 0) {
          return '[rule-guard] Blocked bare `printenv` dump (can leak API keys in environment). Query a specific non-secret variable instead.';
        }
        if (nonFlags.some((v) => SECRET_ENV_NAME_RE.test(v))) {
          return '[rule-guard] Blocked `printenv` on a secret/API-key environment variable.';
        }
      } else if (bin === 'env') {
        const nonFlags = rest.filter((t) => !t.startsWith('-') && !t.includes('='));
        if (nonFlags.length === 0) {
          return '[rule-guard] Blocked bare `env` dump (can leak API keys in environment).';
        }
      } else if (
        (bin === 'export' && (rest.length === 0 || (rest.length === 1 && rest[0] === '-p'))) ||
        (bin === 'declare' && rest.length === 1 && /^-[a-zA-Z]*x[a-zA-Z]*$/.test(rest[0])) ||
        (bin === 'set' && rest.length === 0)
      ) {
        return '[rule-guard] Blocked shell environment dump (`export -p`/`declare -x`/`set`) that can leak API keys.';
      } else if (SCRIPT_BINS.has(bin)) {
        const codeIdx = rest.findIndex((t) => t === '-c' || t === '-e');
        const code = codeIdx >= 0 ? rest[codeIdx + 1] || '' : '';
        if (code && hasUnsafeInlineEnvAccess(code)) {
          return '[rule-guard] Blocked inline script dumping environment variables or /proc/*/environ.';
        }
        if (code) {
          for (const lit of extractQuotedLiterals(code)) {
            if (isProtectedSecretPath(lit, effectiveCwd)) {
              return '[rule-guard] Blocked inline script accessing a protected secret/credential file.';
            }
          }
        }
      }
    }
    if (pipes.length === 1) {
      effectiveCwd = advanceCwdIfCd(tokenizeShellSegment(pipes[0]).tokens, effectiveCwd);
    }
  }
  return null;
}

function extractQuotedLiterals(code) {
  const out = [];
  const re = /'([^'\\\n]{2,240})'|"([^"\\\n]{2,240})"/g;
  let m;
  while ((m = re.exec(code)) !== null) {
    out.push(m[1] ?? m[2] ?? '');
  }
  return out;
}

export function inspectShellWriteBypass(cmdLine, cwd = process.cwd()) {
  const out = [];
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return out;

  const { blocks, commandWithoutBodies } = extractHeredocs(cmdLine);

  // Track cd before heredocs using top-level cwd (best-effort)
  let effectiveCwd = cwd || process.cwd();
  for (const chain of splitShellChains(commandWithoutBodies)) {
    const pipes = splitShellPipes(chain);
    if (pipes.length === 1) {
      const parsed = tokenizeShellSegment(pipes[0]);
      const nextCwd = advanceCwdIfCd(parsed.tokens, effectiveCwd);
      if (nextCwd !== effectiveCwd) {
        effectiveCwd = nextCwd;
        continue;
      }
    }

    for (let pi = 0; pi < pipes.length; pi += 1) {
      const seg = pipes[pi];
      const { tokens, redirects } = tokenizeShellSegment(seg);
      const { bin, rest } = unwrapCommandTokens(tokens);

      // Inline scripts writing files
      if (SCRIPT_BINS.has(bin)) {
        const codeIdx = rest.findIndex((t) => t === '-c' || t === '-e');
        const code = codeIdx >= 0 ? rest[codeIdx + 1] || '' : '';
        if (
          code &&
          /\b(?:writeFileSync\s*\(|writeFile\s*\(|write_text\s*\(|write_bytes\s*\(|open\s*\([^)]*,\s*['"][wa])/.test(
            code
          )
        ) {
          const writePathMatch =
            code.match(/\b(?:writeFileSync|writeFile|appendFileSync|appendFile|open)\s*\(\s*[rRuUbBfF]?(['"])([^'"\n]+)\1/) ||
            code.match(/\bPath\s*\(\s*[rRuUbBfF]?(['"])([^'"\n]+)\1\s*\)\s*\.\s*write_(?:text|bytes)\s*\(/);
          let target = writePathMatch ? writePathMatch[2] : '';
          if (!target) {
            const literals = extractQuotedLiterals(code);
            target =
              literals.find(
                (l) => !l.includes('\n') && /[/.a-zA-Z0-9_-]/.test(l) && !/^[rwa+bt]+$/.test(l)
              ) || '';
          }
          if (target) {
            const newlineCount = code.split('\n').length;
            const escapedNewlines = (code.match(/\\n/g) || []).length + 1;
            const sizeEst = code.length > 2400 ? Math.ceil(code.length / 40) : 0;
            const estLines = Math.max(newlineCount, escapedNewlines, sizeEst);
            const resolved = resolveCanonicalPath(target, effectiveCwd);
            if (resolved) {
              out.push({
                resolved,
                base: path.basename(resolved),
                lineCount: estLines,
                append: /open\s*\([^)]*,\s*['"]a|appendFile/i.test(code),
              });
            }
          }
        }
      }

      // Common copy/write binaries (dd of=, tee, cp, curl -o, wget -O)
      const pushBinWrite = (rawTarget, append = false) => {
        if (!rawTarget || rawTarget === '-' || rawTarget === '/dev/null') return;
        const resolved = resolveCanonicalPath(rawTarget, effectiveCwd);
        if (resolved) {
          out.push({ resolved, base: path.basename(resolved), lineCount: 0, append });
        }
      };
      if (bin === 'dd') {
        for (const tok of rest) {
          if (tok.startsWith('of=')) pushBinWrite(tok.slice(3), false);
        }
      } else if (bin === 'tee' && blocks.length === 0) {
        const append = rest.some((t) => t === '-a' || t === '--append');
        for (const tok of rest) {
          if (tok && !tok.startsWith('-')) pushBinWrite(tok, append);
        }
      } else if (bin === 'cp') {
        const positional = [];
        for (let ti = 0; ti < rest.length; ti += 1) {
          const tok = rest[ti];
          if (tok === '--') {
            positional.push(...rest.slice(ti + 1));
            break;
          }
          if (tok === '-t' || tok === '--target-directory') {
            if (rest[ti + 1]) pushBinWrite(rest[ti + 1], false);
            ti += 1;
            continue;
          }
          if (tok.startsWith('--target-directory=')) {
            pushBinWrite(tok.slice('--target-directory='.length), false);
            continue;
          }
          if (!tok.startsWith('-')) positional.push(tok);
        }
        if (positional.length >= 2) pushBinWrite(positional[positional.length - 1], false);
      } else if (bin === 'curl') {
        for (let ti = 0; ti < rest.length; ti += 1) {
          const tok = rest[ti];
          if ((tok === '-o' || tok === '--output') && rest[ti + 1]) {
            pushBinWrite(rest[ti + 1], false);
            ti += 1;
          } else if (tok.startsWith('--output=')) {
            pushBinWrite(tok.slice('--output='.length), false);
          } else if (tok.startsWith('-o') && tok.length > 2) {
            pushBinWrite(tok.slice(2), false);
          }
        }
      } else if (bin === 'wget') {
        for (let ti = 0; ti < rest.length; ti += 1) {
          const tok = rest[ti];
          if ((tok === '-O' || tok === '--output-document') && rest[ti + 1]) {
            pushBinWrite(rest[ti + 1], false);
            ti += 1;
          } else if (tok.startsWith('--output-document=')) {
            pushBinWrite(tok.slice('--output-document='.length), false);
          } else if (tok.startsWith('-O') && tok.length > 2) {
            pushBinWrite(tok.slice(2), false);
          }
        }
      }

      // Large multi-line printf / echo redirected to file or piped into tee
      if (bin === 'printf' || bin === 'echo') {
        const joined = rest.join(' ');
        const lines = Math.max(
          joined.split('\n').length,
          (joined.match(/\\n/g) || []).length + 1,
          seg.split('\n').length,
          (seg.match(/\\n/g) || []).length + 1
        );
        if (lines > 30) {
          const outRedir = redirects.find((r) => r.op === '>' || r.op === '>>');
          if (outRedir) {
            const resolved = resolveCanonicalPath(outRedir.target, effectiveCwd);
            if (resolved) {
              out.push({
                resolved,
                base: path.basename(resolved),
                lineCount: lines,
                append: outRedir.op === '>>',
              });
            }
          } else if (pi + 1 < pipes.length) {
            const nextParsed = tokenizeShellSegment(pipes[pi + 1]);
            const nextUnwrapped = unwrapCommandTokens(nextParsed.tokens);
            if (nextUnwrapped.bin === 'tee') {
              const append = nextUnwrapped.rest.some((t) => t === '-a' || t === '--append');
              for (const tok of nextUnwrapped.rest) {
                if (!tok || tok.startsWith('-') || tok === '/dev/null') continue;
                const resolved = resolveCanonicalPath(tok, effectiveCwd);
                if (resolved) {
                  out.push({
                    resolved,
                    base: path.basename(resolved),
                    lineCount: lines,
                    append,
                  });
                }
              }
            }
          }
        }
      }
    }
  }

  for (const h of blocks) {
    if (!h.target) continue;
    const resolved = resolveCanonicalPath(h.target, effectiveCwd);
    if (resolved) {
      out.push({
        resolved,
        base: path.basename(resolved),
        lineCount: h.lineCount,
        append: h.append,
      });
    }
  }
  return out;
}

export function checkForcePushCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);
  for (const chain of splitShellChains(commandWithoutBodies)) {
    for (const seg of splitShellPipes(chain)) {
      const { tokens } = tokenizeShellSegment(seg);
      const { bin, rest } = unwrapCommandTokens(tokens);
      if (bin !== 'git') continue;
      // Skip global git flags (-C dir, -c k=v, --git-dir=...)
      let idx = 0;
      while (idx < rest.length && rest[idx].startsWith('-')) {
        if (rest[idx] === '-C' || rest[idx] === '-c' || rest[idx] === '--git-dir' || rest[idx] === '--work-tree') {
          idx += 2;
        } else {
          idx += 1;
        }
      }
      if (rest[idx] !== 'push') continue;
      const pushArgs = rest.slice(idx + 1);
      const isForce = pushArgs.some(
        (t) =>
          t === '-f' ||
          t === '--force' ||
          t === '--force-with-lease' ||
          t.startsWith('--force-with-lease=') ||
          t === '--force-if-includes' ||
          /^\+[^\s]/.test(t)
      );
      if (isForce) {
        return '[rule-guard] Force push detected (`git push --force`/`-f`/`+refspec`). Policy forbids unasked force-push; confirm to proceed.';
      }
    }
  }
  return null;
}

const SAFE_RM_RELATIVE_DIRS = new Set([
  'node_modules', 'dist', 'build', 'target', '.next', '.cache', '__pycache__',
  '.pytest_cache', 'coverage', '.turbo', '.parcel-cache', '.venv', '.ruff_cache',
]);
const DANGEROUS_CHMOD_TARGETS = new Set(['/', '~', '$HOME', '${HOME}', HOME_DIR, '/etc', '/usr', '/var', '/boot', '/opt', '/home']);
const PIPE_PURE_SHELL_BINS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish']);
const PIPE_INTERPRETER_BINS = new Set(['python', 'python3', 'node', 'perl', 'ruby']);
const BENIGN_EXIT_ONE_BINS = new Set(['rg', 'grep', 'egrep', 'fgrep', 'diff', 'cmp', 'test', '[']);

export function isBenignExitOneCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return false;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);
  const chains = splitShellChains(commandWithoutBodies);
  if (chains.length === 0) return false;
  const pipes = splitShellPipes(chains[chains.length - 1]);
  if (pipes.length === 0) return false;
  const { tokens } = tokenizeShellSegment(pipes[pipes.length - 1]);
  const { bin, rest } = unwrapCommandTokens(tokens);
  if (!bin) return false;
  if (BENIGN_EXIT_ONE_BINS.has(bin)) return true;
  if (bin === 'git') {
    let idx = 0;
    while (idx < rest.length && rest[idx].startsWith('-')) {
      if (rest[idx] === '-C' || rest[idx] === '-c' || rest[idx] === '--git-dir' || rest[idx] === '--work-tree') idx += 2;
      else idx += 1;
    }
    if (rest[idx] === 'diff' && rest.slice(idx + 1).includes('--quiet')) return true;
  }
  return false;
}
const RAW_DISK_BINS_RE = /^(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted|wipefs|shred|blkdiscard)$/;

function isSafeRmTarget(tok) {
  if (!tok || tok.includes('?') || tok.includes('..')) return false;
  const starCount = (tok.match(/\*/g) || []).length;
  let candidate = tok;
  if (starCount > 0) {
    if (starCount !== 1 || !tok.endsWith('/*')) return false;
    candidate = tok.slice(0, -2);
    if (!candidate || candidate.endsWith('/')) return false;
  }
  if (/^\/(?:var\/)?tmp\/[^/\s]/.test(candidate)) return true;
  const cleaned = candidate.replace(/^\.\//, '').replace(/\/+$/, '');
  if (!cleaned || cleaned.startsWith('/') || cleaned.startsWith('~') || cleaned.startsWith('$')) return false;
  const firstSeg = cleaned.split('/')[0];
  return SAFE_RM_RELATIVE_DIRS.has(firstSeg);
}

export function checkDestructiveCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);
  for (const chain of splitShellChains(commandWithoutBodies)) {
    const pipes = splitShellPipes(chain);
    if (pipes.length >= 2) {
      const first = unwrapCommandTokens(tokenizeShellSegment(pipes[0]).tokens);
      const last = unwrapCommandTokens(tokenizeShellSegment(pipes[pipes.length - 1]).tokens);
      if (
        (first.bin === 'curl' || first.bin === 'wget') &&
        (PIPE_PURE_SHELL_BINS.has(last.bin) ||
          (PIPE_INTERPRETER_BINS.has(last.bin) &&
            !last.rest.some((t) => t === '-c' || t === '-e' || t === '-m' || (t && !t.startsWith('-') && t !== '-'))))
      ) {
        return `[rule-guard] Destructive/high-risk command detected (\`${first.bin} | ${last.bin}\` remote pipe-to-shell). Confirm to proceed.`;
      }
    }
    if (/\b(?:sh|bash|zsh|dash)\b[^|;&\n]*<\(\s*(?:curl|wget)\b/.test(chain)) {
      return '[rule-guard] Destructive/high-risk command detected (remote process-substitution execution). Confirm to proceed.';
    }
    for (const seg of pipes) {
      const { tokens } = tokenizeShellSegment(seg);
      const { bin, rest } = unwrapCommandTokens(tokens);
      if (!bin) continue;
      if (RAW_DISK_BINS_RE.test(bin)) {
        return `[rule-guard] Destructive disk command detected (\`${bin}\`). Confirm to proceed.`;
      }
      if (bin === 'dd') {
        const ofArg = rest.find((t) => t.startsWith('of='));
        if (ofArg && /^of=(?:\/dev\/|\/$)/.test(ofArg)) {
          return `[rule-guard] Destructive \`dd\` target detected (\`${ofArg}\`). Confirm to proceed.`;
        }
      }
      if (bin === 'rm') {
        let hasR = false;
        let hasF = false;
        const targets = [];
        let endFlags = false;
        for (const t of rest) {
          if (!endFlags && t === '--') { endFlags = true; continue; }
          if (!endFlags && t.startsWith('--')) {
            if (t === '--recursive') hasR = true;
            if (t === '--force') hasF = true;
            continue;
          }
          if (!endFlags && t.startsWith('-') && t.length > 1) {
            if (/[rR]/.test(t)) hasR = true;
            if (/f/.test(t)) hasF = true;
            continue;
          }
          targets.push(t);
        }
        if (hasR && hasF && targets.length > 0 && targets.some((t) => !isSafeRmTarget(t))) {
          return `[rule-guard] Destructive recursive delete detected (\`rm -rf ${targets.join(' ')}\`). Confirm to proceed.`;
        }
      }
      if (bin === 'chmod' || bin === 'chown') {
        const recursive = rest.some((t) => t === '-R' || t === '--recursive' || (/^-[A-Za-z]+$/.test(t) && t.includes('R')));
        const targets = rest.filter((t) => !t.startsWith('-')).slice(1);
        if (recursive && targets.some((t) => t === '*' || t.includes('*') || DANGEROUS_CHMOD_TARGETS.has(t.replace(/\/+$/, '') || '/'))) {
          return `[rule-guard] Broad recursive permission change detected (\`${bin} -R\`). Confirm to proceed.`;
        }
      }
      if (bin === 'git') {
        let idx = 0;
        while (idx < rest.length && rest[idx].startsWith('-')) {
          if (rest[idx] === '-C' || rest[idx] === '-c' || rest[idx] === '--git-dir' || rest[idx] === '--work-tree') idx += 2;
          else idx += 1;
        }
        const sub = rest[idx];
        const subArgs = rest.slice(idx + 1);
        if (sub === 'reset' && subArgs.includes('--hard')) {
          return '[rule-guard] Destructive git command detected (`git reset --hard`). Confirm to proceed.';
        }
        if (sub === 'clean') {
          const hasF = subArgs.some((t) => t === '--force' || (/^-[A-Za-z]+$/.test(t) && t.includes('f')));
          const hasDX = subArgs.some((t) => /^-[A-Za-z]+$/.test(t) && (t.includes('d') || t.includes('x') || t.includes('X')));
          if (hasF && hasDX) {
            return '[rule-guard] Destructive git command detected (`git clean -fd/-fdx`). Confirm to proceed.';
          }
        }
      }
    }
  }
  return null;
}

const CIRCUIT_MUTATING_BINS = new Set(['rm', 'mv', 'cp', 'chmod', 'chown', 'truncate', 'ln', 'install', 'tee']);

export function checkCircuitBreakerCommand(cmdLine, cwd = process.cwd()) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);
  let effectiveCwd = cwd || process.cwd();
  for (const chain of splitShellChains(commandWithoutBodies)) {
    const pipes = splitShellPipes(chain);
    for (const seg of pipes) {
      const { tokens } = tokenizeShellSegment(seg);
      const { bin, rest } = unwrapCommandTokens(tokens);
      if (!bin) continue;
      if (CIRCUIT_MUTATING_BINS.has(bin) || (bin === 'sed' && rest.some((t) => t === '-i' || t.startsWith('-i')))) {
        const nonFlags = rest.filter((t) => t && !t.startsWith('-'));
        const targets =
          bin === 'cp' || bin === 'install' || bin === 'ln'
            ? nonFlags.length >= 2
              ? [nonFlags[nonFlags.length - 1]]
              : nonFlags
            : nonFlags;
        for (const t of targets) {
          if (isCircuitBreakerPath(t, effectiveCwd)) {
            return `[rule-guard] Circuit-breaker protection: shell command modifies live harness hook/permission file (\`${t}\`). Change it in the ai-config repository and run ai-config apply, or confirm to proceed.`;
          }
        }
      }
    }
    if (pipes.length === 1) {
      effectiveCwd = advanceCwdIfCd(tokenizeShellSegment(pipes[0]).tokens, effectiveCwd);
    }
  }
  const writeBypass = inspectShellWriteBypass(cmdLine, cwd);
  for (const w of writeBypass) {
    if (w?.resolved && isCircuitBreakerPath(w.resolved, cwd)) {
      return `[rule-guard] Circuit-breaker protection: shell redirect/write targets live harness file (\`${w.resolved}\`). Change it in the ai-config repository and run ai-config apply, or confirm to proceed.`;
    }
  }
  return null;
}

export function normalizeCommandSignature(cmdLine) {
  if (typeof cmdLine !== 'string') return '';
  let s = cmdLine.trim().replace(/\s+/g, ' ');
  s = s.replace(/^(?:(?:RTK_DISABLED=1|BG_BUILD_DISABLE=1|BENCH_RUN_NO_LOCK=1)\s+)+/, '');
  s = s.replace(/^(?:(?:~\/\.local\/bin\/|\/[^\s]+\/)?(?:rtk|bg-build|bench-run)\s+)+/, '');
  if (!s) return '';
  return crypto.createHash('sha256').update(s).digest('hex').slice(0, 32);
}

function capUnquotedSpan(span) {
  let out = span;
  out = out.replace(/(\s|^)-j\s*\$\(nproc[^)]*\)/g, '$1-j4');
  out = out.replace(/(\s|^)-j\s*([5-9]|\d{2,})\b/g, '$1-j4');
  out = out.replace(/(--jobs)([=\s]+)(?:\$\(nproc[^)]*\)|(?:[5-9]|\d{2,})\b)/gi, (_, flag, sep) => `${flag}${sep}4`);
  out = out.replace(/(--max-?workers)([=\s]+)(?:[5-9]|\d{2,})\b/gi, (_, flag, sep) => `${flag}${sep}4`);
  out = out.replace(/(--test-threads)([=\s]+)(?:[5-9]|\d{2,})\b/gi, (_, flag, sep) => `${flag}${sep}4`);
  out = out.replace(/(CARGO_BUILD_JOBS=)(?:[5-9]|\d{2,})\b/g, (_, prefix) => `${prefix}4`);
  out = out.replace(/(CMAKE_BUILD_PARALLEL_LEVEL=)(?:[5-9]|\d{2,})\b/g, (_, prefix) => `${prefix}4`);
  // Cap pytest-xdist `-n` / `--numprocesses` only on pytest command segments (never `head -n` / `git log -n`).
  out = out.replace(
    /(\bpytest\b[^\n;&|]*?\s(?:-n|--numprocesses))((?:[=\s]+)(?:auto|logical|\$\(nproc[^)]*\)|(?:[5-9]|\d{2,})\b)|(?:[5-9]|\d{2,})\b)/g,
    (_, head, tail) => {
      const sepMatch = tail.match(/^[=\s]+/);
      return `${head}${sepMatch ? sepMatch[0] : ''}4`;
    },
  );
  return out;
}

export function capParallelismFlags(cmd) {
  if (typeof cmd !== 'string' || !cmd) return cmd;
  let out = '';
  let buf = '';
  let quote = '';
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cmd.length) {
        out += ch + cmd[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      out += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      if (buf) {
        out += capUnquotedSpan(buf);
        buf = '';
      }
      quote = ch;
      out += ch;
      continue;
    }
    buf += ch;
  }
  if (buf) out += capUnquotedSpan(buf);
  return out;
}

function shellSingleQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

function stripQuotedContent(cmd) {
  let out = '';
  let quote = '';
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cmd.length) {
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      out += ' ';
      continue;
    }
    out += ch;
  }
  return out;
}

function extractBuildSegments(cmd) {
  const { commandWithoutBodies } = extractHeredocs(cmd);
  const unquoted = stripQuotedContent(stripUnquotedComments(commandWithoutBodies));
  return unquoted
    .split(/(?:&&|\|\||[;\n|])+/)
    .map((seg) => seg.trim().replace(/^\(+\s*/, '').trim())
    .filter(Boolean);
}

export function rewriteBuildOrBenchCommand(cmdLine) {
  if (typeof cmdLine !== 'string') return null;
  const trimmed = cmdLine.trim();
  if (!trimmed) return null;

  const capped = capParallelismFlags(trimmed);
  const rawSegments = extractBuildSegments(capped);

  // Check ALREADY_WRAPPED only on actual unquoted segments (never inside echo strings)
  if (rawSegments.some((s) => ALREADY_WRAPPED_SEG_RE.test(s))) {
    return capped !== trimmed ? capped : null;
  }

  const normalized = rawSegments.map((seg) =>
    seg.replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)|(?:env|rtk|npx|command|time)\s+)+/i, '').trim()
  );

  const isBench = normalized.some((s) => BENCH_SEGMENT_RE.test(s));
  const isHeavyBuild = !isBench && normalized.some((s) => HEAVY_BUILD_SEGMENT_RE.test(s));
  if (!isBench && !isHeavyBuild) {
    return capped !== trimmed ? capped : null;
  }

  const wrapper = isBench ? '~/.local/bin/bench-run' : '~/.local/bin/bg-build';
  const hasShellMeta = /[|><;&`\r\n$()]/.test(capped) || /^\s*[A-Za-z_][A-Za-z0-9_]*=/.test(capped);
  if (hasShellMeta) {
    return `${wrapper} bash -c ${shellSingleQuote(capped)}`;
  }
  return `${wrapper} ${capped}`;
}
