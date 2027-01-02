// Shell parsing, security inspection, and build-rewriting helpers for rule-guard.mjs.
// Pure Node.js built-ins only, strictly fail-open.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const HOME_DIR = os.homedir();

export const PROTECTED_SECRET_REL_PATHS = [
  '.gemini/config/free-router.env', '.gemini/.env', '.config/opencode/service.json',
  '.local/share/opencode/auth.json', '.claude/.credentials.json', '.codex/auth.json',
  '.dsh/.credentials.yaml', '.config/antigravity/byok-secrets.json',
  '.netrc', '.aws/credentials', '.kube/config', '.docker/config.json', '.npmrc', '.pypirc',
];

const SECRET_BACKUP_SUFFIX_PATTERN = '(?:\\.(?:bak|old|tmp|orig)|~)*';
const SECRET_BACKUP_SUFFIX_RE = /(?:\.(?:bak|old|tmp|orig)|~)+$/i;
const SAFE_DOTENV_SUFFIX_RE = /^\.env\.(?:example|template|sample|dist|schema|defaults?)$/i;
const SSH_SENSITIVE_FILES = new Set(['config', 'authorized_keys', 'known_hosts']);
const CIRCUIT_EXACT_REL = [
  '.gemini/config/hooks.json', '.gemini/config/agy-guard.json',
  '.claude/settings.json', '.codex/hooks.json',
];
const CIRCUIT_DIR_REL = [
  '.gemini/config/hooks', '.config/opencode/plugins', '.local/share/git-hooks',
  '.claude/hooks', '.codex/hooks', '.codex/rules', '.local/share/ai-config/hooks-lib',
];

export function realpathSafe(p) {
  if (!p) return '';
  try {
    return fs.realpathSync(p);
  } catch {
    try {
      return path.join(fs.realpathSync(path.dirname(p)), path.basename(p));
    } catch {
      return path.normalize(p);
    }
  }
}

function expandNormalized(rawPath, cwd, trim = false) {
  if (!rawPath || typeof rawPath !== 'string') return '';
  const s = trim ? rawPath.trim() : rawPath;
  if (!s) return '';
  const expanded = s === '~' ? HOME_DIR : s.startsWith('~/') ? path.join(HOME_DIR, s.slice(2)) : s;
  return path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(cwd || process.cwd(), expanded);
}

export function resolveCanonicalPath(rawPath, cwd) {
  const normalized = expandNormalized(rawPath, cwd, true);
  return normalized ? realpathSafe(normalized) : '';
}

const expandPair = (rel) => {
  const joined = path.join(HOME_DIR, rel);
  return [...new Set([path.normalize(joined), realpathSafe(joined)])];
};

let _protectedSecretAbsSet = null;
let _sshDirAbs = null;
let _gnupgDirAbs = null;
let _circuitExact = null;
let _circuitDirs = null;

export const getProtectedSecretAbsSet = () =>
  (_protectedSecretAbsSet ??= new Set(PROTECTED_SECRET_REL_PATHS.flatMap(expandPair)));
export const getSshDirAbs = () => (_sshDirAbs ??= realpathSafe(path.join(HOME_DIR, '.ssh')));
export const getGnupgDirAbs = () => (_gnupgDirAbs ??= realpathSafe(path.join(HOME_DIR, '.gnupg')));

export function isProtectedSecretPath(rawPath, cwd) {
  const normalized = expandNormalized(rawPath, cwd);
  if (!normalized) return false;
  const protectedSet = getProtectedSecretAbsSet();
  const sshDir = getSshDirAbs();
  const gnupgDir = getGnupgDirAbs();
  const gnupgPriv = path.join(gnupgDir, 'private-keys-v1.d') + path.sep;
  const gnupgSecring = path.join(gnupgDir, 'secring.gpg');
  for (const candidate of new Set([normalized, realpathSafe(normalized)])) {
    if (protectedSet.has(candidate)) return true;
    const stripped = candidate.replace(SECRET_BACKUP_SUFFIX_RE, '');
    if (stripped !== candidate && protectedSet.has(stripped)) return true;
    const baseStripped = path.basename(candidate).replace(SECRET_BACKUP_SUFFIX_RE, '');
    if (
      path.dirname(candidate) === sshDir &&
      ((/^id_[A-Za-z0-9._-]+$/.test(baseStripped) && !baseStripped.endsWith('.pub')) || SSH_SENSITIVE_FILES.has(baseStripped))
    ) return true;
    if (candidate === gnupgSecring || candidate.startsWith(gnupgPriv)) return true;
    if ((baseStripped === '.env' || /^\.env\.[A-Za-z0-9._-]+$/i.test(baseStripped)) && !SAFE_DOTENV_SUFFIX_RE.test(baseStripped)) {
      return true;
    }
    if (candidate === '/etc/shadow' || candidate === '/etc/gshadow' || /^\/proc\/(?:self|\d+)\/environ$/.test(candidate)) {
      return true;
    }
  }
  return false;
}

export function isCircuitBreakerPath(rawPath, cwd) {
  const normalized = expandNormalized(rawPath, cwd);
  if (!normalized) return false;
  _circuitExact ??= new Set(CIRCUIT_EXACT_REL.flatMap(expandPair));
  _circuitDirs ??= CIRCUIT_DIR_REL.flatMap(expandPair);
  for (const candidate of new Set([normalized, realpathSafe(normalized)])) {
    if (_circuitExact.has(candidate)) return true;
    if (_circuitDirs.some((dir) => candidate === dir || candidate.startsWith(dir + path.sep))) return true;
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
      let offset = 0, newlines = 0, lastByte = 0;
      while (offset < byteLimit) {
        const bytesRead = fs.readSync(fd, buf, 0, Math.min(chunkSize, byteLimit - offset), offset);
        if (bytesRead === 0) break;
        for (let i = 0; i < bytesRead; i += 1) {
          if (buf[i] === 0x0a && ++newlines > threshold && threshold > 0) return newlines;
        }
        lastByte = buf[bytesRead - 1];
        offset += bytesRead;
      }
      if (offset === 0) return 0;
      return Math.max(1, offset < st.size ? newlines + 1 : lastByte === 0x0a ? newlines : newlines + 1);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return 0;
  }
}

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const HOME_PREFIX_PATTERN = `(?:~|\\$HOME|\\$\\{HOME\\}|${escapeRegExp(HOME_DIR)})`;

export function buildProtectedSecretCmdRe(relPaths = PROTECTED_SECRET_REL_PATHS, homePrefix = HOME_PREFIX_PATTERN) {
  const homeBranches = [];
  const relativeBranches = [];
  for (const rel of relPaths) {
    const exact = `${escapeRegExp(rel)}${SECRET_BACKUP_SUFFIX_PATTERN}`;
    homeBranches.push(exact);
    if (rel.includes('/')) relativeBranches.push(`(?:\\/|^)${exact}`);
    const slash = rel.lastIndexOf('/');
    const dir = slash >= 0 ? rel.slice(0, slash + 1) : '';
    const base = slash >= 0 ? rel.slice(slash + 1) : rel;
    const dotIdx = base.lastIndexOf('.');
    if (dotIdx > 0) {
      homeBranches.push(`${escapeRegExp(dir + base.slice(0, dotIdx))}(?:\\.[A-Za-z0-9_-]*)?[*?\\[][^\\s"'\\);|&>]*`);
    } else if (base.length > 2) {
      homeBranches.push(`${escapeRegExp(dir + (dir ? base.slice(0, 2) : base.slice(0, -1)))}[A-Za-z0-9._-]*[*?\\[][^\\s"'\\);|&>]*`);
    }
  }
  homeBranches.push(
    `\\.ssh\\/id_[A-Za-z0-9._*?\\[\\]-]+(?<!\\.pub)${SECRET_BACKUP_SUFFIX_PATTERN}`,
    `\\.ssh\\/(?:${[...SSH_SENSITIVE_FILES].join('|')})${SECRET_BACKUP_SUFFIX_PATTERN}`,
    `\\.gnupg\\/(?:secring\\.gpg${SECRET_BACKUP_SUFFIX_PATTERN}|private-keys-v1\\.d\\/[^\\s"'\\);|&>]+)`,
  );
  return new RegExp(
    `(?:^|[\\s"'=:(<])(?:${homePrefix}\\/(?:${homeBranches.join('|')})|${relativeBranches.join('|')}|` +
      `(?:\\/|^)\\.env(?:\\.(?!(?:example|template|sample|dist|schema|defaults?)(?:$|[\\s"'\\);|&>\`]))[A-Za-z0-9._-]+)?${SECRET_BACKUP_SUFFIX_PATTERN}|` +
      `\\/etc\\/(?:shadow|gshadow)|\\/proc\\/(?:self|\\d+|\\*)\\/environ)(?=$|[\\s"'\\);|&>\`])`
  );
}

let _protectedSecretCmdRe = null;
export const getProtectedSecretCmdRe = () => (_protectedSecretCmdRe ??= buildProtectedSecretCmdRe());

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

const hasUnsafeInlineEnvAccess = (code) =>
  Boolean(code) && INLINE_ENV_DUMP_RE.test(code.replace(SAFE_SINGLE_ENV_READ_RE, (m) => (SECRET_ENV_NAME_RE.test(m) ? m : '__SAFE_ENV__')));

const BENCH_SEGMENT_RE =
  /^(?:(?:[\w./-]*\/)?vitest\b[^\n]*\bbench\b|cargo\s+bench\b|pytest\b[^\n]*--benchmark|go\s+test\b[^\n]*-bench\b|hyperfine\b)/i;
const HEAVY_BUILD_SEGMENT_RE =
  /^(?:(?:[\w./-]*\/)?(?:vitest|jest|pytest|tsdown|tsc|gradle|gradlew|ninja|oxlint|jscpd|esbuild|rollup|webpack|turbo|mvn)\b|python3?\s+-m\s+(?:pytest|unittest)\b|uv\s+run\s+pytest\b|cargo\s+(?:build|test|clippy|check)\b|cmake\s+--build\b|make(?:\s+|$)|vite\s+build\b|(?:pnpm|npm|yarn|bun)\s+(?:run\s+)?(?:build(?::[\w-]+)?|test(?::[\w-]+)?|check(?::[\w-]+)?|lint(?::[\w-]+)?|typecheck(?::[\w-]+)?|bundle(?::[\w-]+)?|duplication|--filter\b[^\n]*\b(?:build|test|bundle|check|lint)\b)|go\s+(?:build|test)\b|dotnet\s+(?:build|test)\b|meson\s+(?:compile|test)\b|flutter\s+(?:build|test)\b)/i;
const ALREADY_WRAPPED_SEG_RE =
  /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*)(?:(?:~\/\.local\/bin\/|\/home\/[^/\s]+\/\.local\/bin\/)?(?:bg-build|bench-run)\b|(?:BG_BUILD_DISABLE=1|BENCH_RUN_NO_LOCK=1)\b)/;

const SCRIPT_BINS = new Set(['python', 'python3', 'node', 'perl', 'ruby']);
const WRAPPER_BINS = new Set(['env', 'command', 'time', 'nice', 'ionice', 'nohup', 'rtk']);
const SHELL_PARSE_CACHE_MAX = 64;

function memo(cache, key, compute) {
  if (typeof key === 'string' && cache.has(key)) return cache.get(key);
  const value = compute();
  if (typeof key === 'string') {
    if (cache.size >= SHELL_PARSE_CACHE_MAX) cache.clear();
    cache.set(key, value);
  }
  return value;
}

const _heredocsCache = new Map();
const _chainsCache = new Map();
const _pipesCache = new Map();
const _tokensCache = new Map();

/** Shared quote/escape-aware scanner. Callback returns number of extra chars consumed or `true` to stop. */
function scanShell(str, onChar, { trackNesting = false } = {}) {
  let quote = '', paren = 0, backtick = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < str.length) {
        if (onChar(ch + str[i + 1], i, { quote, paren, backtick, escaped: true }) === true) return;
        i += 1;
        continue;
      }
      const wasClose = ch === quote;
      if (wasClose) quote = '';
      if (onChar(ch, i, { quote: wasClose ? '' : quote, prevQuote: wasClose ? ch : quote, paren, backtick }) === true) return;
      continue;
    }
    if (ch === '\\' && i + 1 < str.length) {
      if (onChar(ch + str[i + 1], i, { quote, paren, backtick, escaped: true }) === true) return;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      if (onChar(ch, i, { quote, prevQuote: '', paren, backtick }) === true) return;
      continue;
    }
    if (trackNesting) {
      if (ch === '`') backtick = !backtick;
      else if (ch === '(') paren += 1;
      else if (ch === ')' && paren > 0) paren -= 1;
    }
    const res = onChar(ch, i, { quote, prevQuote: '', paren, backtick });
    if (res === true) return;
    if (typeof res === 'number') i += res;
  }
}

function stripLineComment(line) {
  let out = '';
  scanShell(line, (tok, i, { quote, prevQuote, escaped }) => {
    if (!quote && !prevQuote && !escaped && tok === '#' && (i === 0 || /[\s;&|(]/.test(line[i - 1]))) return true;
    out += tok;
  });
  return out;
}

export const stripUnquotedComments = (cmd) =>
  typeof cmd === 'string' ? cmd.split('\n').map(stripLineComment).join('\n') : '';

function teeTargets(rest) {
  const append = rest.some((t) => t === '-a' || t === '--append');
  return rest.filter((t) => t && !t.startsWith('-') && t !== '-' && t !== '/dev/null').map((target) => ({ target, append }));
}

export function extractHeredocs(cmd) {
  return memo(_heredocsCache, cmd, () => {
    const blocks = [];
    if (typeof cmd !== 'string' || !cmd.includes('<<')) {
      return { blocks, commandWithoutBodies: typeof cmd === 'string' ? cmd : '' };
    }
    const lines = cmd.split('\n');
    const headerLines = [];
    for (let i = 0; i < lines.length; ) {
      const line = lines[i];
      headerLines.push(line);
      const openers = [...line.matchAll(/(?<!<)<<(?!<)(-?)\s*(?:'([^']+)'|"([^"]+)"|\\?([^\s;&|<>'"()]+))/g)];
      if (!openers.length) { i += 1; continue; }
      const cleanLine = stripLineComment(line);
      const outRedirects = tokenizeShellSegment(cleanLine).redirects.filter((r) => r.op === '>' || r.op === '>>');
      let teeDest = null;
      if (!outRedirects.length) {
        for (const pipeSeg of splitShellPipes(cleanLine)) {
          const { bin, rest } = unwrapCommandTokens(tokenizeShellSegment(pipeSeg).tokens);
          if (bin === 'tee') {
            const first = teeTargets(rest)[0];
            if (first) teeDest = first;
          }
        }
      }
      i += 1;
      openers.forEach((m, oi) => {
        const stripTabs = m[1] === '-';
        const delim = m[2] || m[3] || m[4];
        const redir = outRedirects[oi] || (openers.length === 1 ? outRedirects[0] : null);
        const target = redir ? redir.target : oi === 0 && teeDest ? teeDest.target : null;
        const append = redir ? redir.op === '>>' : oi === 0 && teeDest ? teeDest.append : false;
        const body = [];
        while (i < lines.length) {
          const cur = stripTabs ? lines[i].replace(/^\t+/, '') : lines[i];
          i += 1;
          if (cur === delim) break;
          body.push(lines[i - 1]);
        }
        blocks.push({ delimiter: delim, target, append, lineCount: body.length, body: body.join('\n') });
      });
    }
    return { blocks, commandWithoutBodies: headerLines.join('\n') };
  });
}

export function splitShellChains(cmd) {
  return [...memo(_chainsCache, cmd, () => {
    if (typeof cmd !== 'string') return [];
    const cleaned = stripUnquotedComments(cmd);
    const out = [];
    let cur = '';
    const flush = () => { if (cur.trim()) out.push(cur.trim()); cur = ''; };
    scanShell(cleaned, (tok, i, { quote, prevQuote, paren, backtick, escaped }) => {
      if (!quote && !prevQuote && !escaped && paren === 0 && !backtick) {
        const next = cleaned[i + 1] || '';
        const prev = i > 0 ? cleaned[i - 1] : '';
        if ((tok === '&' && next === '&') || (tok === '|' && next === '|')) { flush(); return 1; }
        if (tok === '&' && !'><|'.includes(prev || '\0') && next !== '>') { flush(); return 0; }
        if (tok === ';' || tok === '\n') { flush(); return 0; }
      }
      cur += tok;
    }, { trackNesting: true });
    flush();
    return out;
  })];
}

export function splitShellPipes(chain) {
  return [...memo(_pipesCache, chain, () => {
    if (typeof chain !== 'string') return [];
    const out = [];
    let cur = '';
    scanShell(chain, (tok, i, { quote, prevQuote, paren, backtick, escaped }) => {
      if (!quote && !prevQuote && !escaped && paren === 0 && !backtick && tok === '|' && chain[i + 1] !== '|') {
        if (cur.trim()) out.push(cur.trim());
        cur = '';
        return chain[i + 1] === '&' ? 1 : 0;
      }
      cur += tok;
    }, { trackNesting: true });
    if (cur.trim()) out.push(cur.trim());
    return out;
  })];
}

export function tokenizeShellSegment(seg) {
  const cached = memo(_tokensCache, seg, () => {
    const tokens = [], redirects = [];
    if (typeof seg !== 'string') return { tokens, redirects };
    const s = seg.trim().replace(/^\(+\s*/, '').replace(/\s*\)+$/, '');
    let buf = '', hasToken = false, quote = '';
    const flush = () => { if (hasToken) { tokens.push(buf); buf = ''; hasToken = false; } };
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (quote) {
        if (ch === '\\' && quote === '"' && i + 1 < s.length) { buf += s[i + 1]; i += 1; continue; }
        if (ch === quote) quote = '';
        else buf += ch;
        continue;
      }
      if (ch === "'" || ch === '"') { quote = ch; hasToken = true; continue; }
      if (ch === '\\' && i + 1 < s.length) { buf += s[i + 1]; hasToken = true; i += 1; continue; }
      if (/\s/.test(ch)) { flush(); continue; }
      if (ch === '>' || ch === '<') {
        if (hasToken && /^\d+$/.test(buf)) { buf = ''; hasToken = false; } else flush();
        if (ch === '<' && s[i + 1] === '<') {
          i += 2;
          if (s[i] === '<' || s[i] === '-') i += 1;
          while (i < s.length && /\s/.test(s[i])) i += 1;
          while (i < s.length && !/\s/.test(s[i])) i += 1;
          i -= 1;
          continue;
        }
        if (ch === '>' && s[i + 1] === '&') {
          i += 2;
          while (i < s.length && !/\s/.test(s[i])) i += 1;
          i -= 1;
          continue;
        }
        const op = ch === '>' && s[i + 1] === '>' ? (i += 1, '>>') : ch;
        i += 1;
        while (i < s.length && /\s/.test(s[i])) i += 1;
        let target = '', rq = '';
        while (i < s.length) {
          const rc = s[i];
          if (rq) {
            if (rc === '\\' && rq === '"' && i + 1 < s.length) { target += s[i + 1]; i += 2; continue; }
            if (rc === rq) rq = '';
            else target += rc;
            i += 1;
            continue;
          }
          if (rc === "'" || rc === '"') { rq = rc; i += 1; continue; }
          if (/\s|[;&|<>]/.test(rc)) break;
          target += rc;
          i += 1;
        }
        if (target) redirects.push({ op, target });
        i -= 1;
        continue;
      }
      buf += ch;
      hasToken = true;
    }
    flush();
    return { tokens, redirects };
  });
  return { tokens: [...cached.tokens], redirects: cached.redirects.map((r) => ({ ...r })) };
}

function unwrapCommandTokens(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const t = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { idx += 1; continue; }
    const base = path.basename(t);
    if (!WRAPPER_BINS.has(base)) break;
    let probe = idx + 1;
    while (probe < tokens.length) {
      const pt = tokens[probe];
      if (base === 'env' && /^[A-Za-z_][A-Za-z0-9_]*=/.test(pt)) { probe += 1; continue; }
      if (!pt.startsWith('-')) break;
      const takesArg = (base === 'nice' && pt === '-n') || (base === 'ionice' && (pt === '-c' || pt === '-n')) ||
        (base === 'env' && (pt === '-u' || pt === '--unset' || pt === '-C' || pt === '--chdir'));
      probe += takesArg ? 2 : 1;
    }
    if (base === 'env' && probe >= tokens.length) break;
    if (base === 'rtk') {
      if (probe >= tokens.length) break;
      if (tokens[probe] === 'read') return { bin: 'cat', rawBin: 'rtk read', rest: tokens.slice(probe + 1) };
      if (tokens[probe] === 'proxy' && probe + 1 < tokens.length) probe += 1;
    }
    idx = probe;
  }
  return { bin: idx < tokens.length ? path.basename(tokens[idx]) : '', rawBin: tokens[idx] || '', rest: tokens.slice(idx + 1) };
}

function advanceCwdIfCd(tokens, currentCwd) {
  const { bin, rest } = unwrapCommandTokens(tokens);
  if (bin !== 'cd') return currentCwd;
  const target = rest.find((t) => t && !t.startsWith('-'));
  return !target || target === '-' ? currentCwd : resolveCanonicalPath(target, currentCwd);
}

function gitSubcommand(rest) {
  let idx = 0;
  while (idx < rest.length && rest[idx].startsWith('-')) {
    const flag = rest[idx];
    idx += flag === '-C' || flag === '-c' || flag === '--git-dir' || flag === '--work-tree' ? 2 : 1;
  }
  return { sub: rest[idx], subArgs: rest.slice(idx + 1) };
}

const extractQuotedLiterals = (code) =>
  [...code.matchAll(/'([^'\\\n]{2,240})'|"([^"\\\n]{2,240})"/g)].map((m) => m[1] ?? m[2] ?? '');

const SECRET_FILE_MSG = '[rule-guard] Blocked shell command accessing a protected secret/credential file. Use the templates of the ai-config repository instead.';
const CB_MSG = (label, target) => `[rule-guard] Circuit-breaker protection: ${label} (\`${target}\`). Change it in the ai-config repository and run ai-config apply, or confirm to proceed.`;

function forEachChain(cmdLine, cwd, fn) {
  const { blocks, commandWithoutBodies } = extractHeredocs(cmdLine);
  let effectiveCwd = cwd || process.cwd();
  for (const chain of splitShellChains(commandWithoutBodies)) {
    const pipes = splitShellPipes(chain);
    const parsedPipes = pipes.map((seg) => {
      const { tokens, redirects } = tokenizeShellSegment(seg);
      return { seg, tokens, redirects, ...unwrapCommandTokens(tokens) };
    });
    const res = fn({ chain, pipes: parsedPipes, cwd: effectiveCwd });
    if (res !== undefined) return { result: res, blocks, effectiveCwd };
    if (parsedPipes.length === 1) effectiveCwd = advanceCwdIfCd(parsedPipes[0].tokens, effectiveCwd);
  }
  return { result: undefined, blocks, effectiveCwd };
}

export function checkSecretCommand(cmdLine, cwd = process.cwd()) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);
  const rawSegments = commandWithoutBodies.split(/(?:&&|\|\||[;\n|])+/).map((s) => s.trim().replace(/^\(+\s*/, '').replace(/\s*\)+$/, '')).filter(Boolean);
  for (const seg of rawSegments) {
    if (getProtectedSecretCmdRe().test(seg) && (!SAFE_SECRET_FILE_VERB_RE.test(seg) || /\$\(|`|<[(]/.test(seg))) {
      return SECRET_FILE_MSG;
    }
    if (SECRET_ENV_VAR_EXPANSION_RE.test(seg) && ENV_PRINT_CMD_RE.test(seg)) {
      return '[rule-guard] Blocked shell command printing an API key or secret environment variable.';
    }
  }
  return forEachChain(cmdLine, cwd, ({ pipes, cwd: effCwd }) => {
    for (const { seg, bin, rest, redirects } of pipes) {
      const safeVerb = !/\$\(|`|<[(]/.test(seg) && SAFE_SECRET_FILE_VERB_RE.test(seg.trim());
      if (!safeVerb && [...rest, ...redirects.map((r) => r.target)].some((c) => c && !c.startsWith('-') && isProtectedSecretPath(c, effCwd))) {
        return SECRET_FILE_MSG;
      }
      if (bin === 'printenv') {
        const nonFlags = rest.filter((t) => !t.startsWith('-'));
        if (!nonFlags.length) return '[rule-guard] Blocked bare `printenv` dump (can leak API keys in environment). Query a specific non-secret variable instead.';
        if (nonFlags.some((v) => SECRET_ENV_NAME_RE.test(v))) return '[rule-guard] Blocked `printenv` on a secret/API-key environment variable.';
      } else if (bin === 'env') {
        if (!rest.some((t) => !t.startsWith('-') && !t.includes('='))) {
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
        if (code && hasUnsafeInlineEnvAccess(code)) return '[rule-guard] Blocked inline script dumping environment variables or /proc/*/environ.';
        if (code && extractQuotedLiterals(code).some((lit) => isProtectedSecretPath(lit, effCwd))) {
          return '[rule-guard] Blocked inline script accessing a protected secret/credential file.';
        }
      }
    }
  }).result ?? null;
}

function extractFlagTargets(rest, shortFlag, longFlag) {
  const targets = [];
  for (let i = 0; i < rest.length; i += 1) {
    const t = rest[i];
    if ((t === shortFlag || t === longFlag) && rest[i + 1]) { targets.push(rest[i + 1]); i += 1; }
    else if (t.startsWith(`${longFlag}=`)) targets.push(t.slice(longFlag.length + 1));
    else if (shortFlag && t.startsWith(shortFlag) && t.length > shortFlag.length) targets.push(t.slice(shortFlag.length));
  }
  return targets;
}

export function inspectShellWriteBypass(cmdLine, cwd = process.cwd()) {
  const out = [];
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return out;
  const pushWrite = (effCwd, rawTarget, append = false, lineCount = 0) => {
    if (!rawTarget || rawTarget === '-' || rawTarget === '/dev/null') return;
    const resolved = resolveCanonicalPath(rawTarget, effCwd);
    if (resolved) out.push({ resolved, base: path.basename(resolved), lineCount, append });
  };
  const { blocks, effectiveCwd } = forEachChain(cmdLine, cwd, ({ pipes, cwd: effCwd }) => {
    pipes.forEach(({ seg, bin, rest, redirects }, pi) => {
      if (SCRIPT_BINS.has(bin)) {
        const codeIdx = rest.findIndex((t) => t === '-c' || t === '-e');
        const code = codeIdx >= 0 ? rest[codeIdx + 1] || '' : '';
        if (code && /\b(?:writeFileSync\s*\(|writeFile\s*\(|write_text\s*\(|write_bytes\s*\(|open\s*\([^)]*,\s*['"][wa])/.test(code)) {
          const m =
            code.match(/\b(?:writeFileSync|writeFile|appendFileSync|appendFile|open)\s*\(\s*[rRuUbBfF]?(['"])([^'"\n]+)\1/) ||
            code.match(/\bPath\s*\(\s*[rRuUbBfF]?(['"])([^'"\n]+)\1\s*\)\s*\.\s*write_(?:text|bytes)\s*\(/);
          const target = m?.[2] || extractQuotedLiterals(code).find((l) => !l.includes('\n') && /[/.a-zA-Z0-9_-]/.test(l) && !/^[rwa+bt]+$/.test(l)) || '';
          if (target) {
            const estLines = Math.max(code.split('\n').length, (code.match(/\\n/g) || []).length + 1, code.length > 2400 ? Math.ceil(code.length / 40) : 0);
            pushWrite(effCwd, target, /open\s*\([^)]*,\s*['"]a|appendFile/i.test(code), estLines);
          }
        }
      }
      if (bin === 'dd') rest.filter((t) => t.startsWith('of=')).forEach((t) => pushWrite(effCwd, t.slice(3)));
      else if (bin === 'tee' && !extractHeredocs(cmdLine).blocks.length) teeTargets(rest).forEach(({ target, append }) => pushWrite(effCwd, target, append));
      else if (bin === 'cp') {
        const pos = [];
        for (let i = 0; i < rest.length; i += 1) {
          const t = rest[i];
          if (t === '--') { pos.push(...rest.slice(i + 1)); break; }
          if (t === '-t' || t === '--target-directory') { if (rest[i + 1]) pushWrite(effCwd, rest[i + 1]); i += 1; continue; }
          if (t.startsWith('--target-directory=')) { pushWrite(effCwd, t.slice('--target-directory='.length)); continue; }
          if (!t.startsWith('-')) pos.push(t);
        }
        if (pos.length >= 2) pushWrite(effCwd, pos[pos.length - 1]);
      } else if (bin === 'curl') extractFlagTargets(rest, '-o', '--output').forEach((t) => pushWrite(effCwd, t));
      else if (bin === 'wget') extractFlagTargets(rest, '-O', '--output-document').forEach((t) => pushWrite(effCwd, t));

      if (bin === 'printf' || bin === 'echo') {
        const joined = rest.join(' ');
        const lines = Math.max(joined.split('\n').length, (joined.match(/\\n/g) || []).length + 1, seg.split('\n').length, (seg.match(/\\n/g) || []).length + 1);
        if (lines > 30) {
          const outRedir = redirects.find((r) => r.op === '>' || r.op === '>>');
          if (outRedir) pushWrite(effCwd, outRedir.target, outRedir.op === '>>', lines);
          else if (pipes[pi + 1]?.bin === 'tee') {
            teeTargets(pipes[pi + 1].rest).forEach(({ target, append }) => pushWrite(effCwd, target, append, lines));
          }
        }
      }
    });
  });
  for (const h of blocks) if (h.target) pushWrite(effectiveCwd, h.target, h.append, h.lineCount);
  return out;
}

export function checkForcePushCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  return forEachChain(cmdLine, process.cwd(), ({ pipes }) => {
    for (const { bin, rest } of pipes) {
      if (bin !== 'git') continue;
      const { sub, subArgs } = gitSubcommand(rest);
      if (sub === 'push' && subArgs.some((t) => t === '-f' || t === '--force' || t === '--force-with-lease' || t.startsWith('--force-with-lease=') || t === '--force-if-includes' || /^\+[^\s]/.test(t))) {
        return '[rule-guard] Force push detected (`git push --force`/`-f`/`+refspec`). Policy forbids unasked force-push; confirm to proceed.';
      }
    }
  }).result ?? null;
}

const SAFE_RM_RELATIVE_DIRS = new Set([
  'node_modules', 'dist', 'build', 'target', '.next', '.cache', '__pycache__',
  '.pytest_cache', 'coverage', '.turbo', '.parcel-cache', '.venv', '.ruff_cache',
]);
const DANGEROUS_CHMOD_TARGETS = new Set(['/', '~', '$HOME', '${HOME}', HOME_DIR, '/etc', '/usr', '/var', '/boot', '/opt', '/home']);
const PIPE_PURE_SHELL_BINS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish']);
const BENIGN_EXIT_ONE_BINS = new Set(['rg', 'grep', 'egrep', 'fgrep', 'diff', 'cmp', 'test', '[']);
const RAW_DISK_BINS_RE = /^(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted|wipefs|shred|blkdiscard)$/;

export function isBenignExitOneCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return false;
  const { commandWithoutBodies } = extractHeredocs(cmdLine);
  const chains = splitShellChains(commandWithoutBodies);
  const pipes = chains.length ? splitShellPipes(chains[chains.length - 1]) : [];
  if (!pipes.length) return false;
  const { bin, rest } = unwrapCommandTokens(tokenizeShellSegment(pipes[pipes.length - 1]).tokens);
  if (!bin) return false;
  if (BENIGN_EXIT_ONE_BINS.has(bin)) return true;
  if (bin === 'git') {
    const { sub, subArgs } = gitSubcommand(rest);
    return sub === 'diff' && subArgs.includes('--quiet');
  }
  return false;
}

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
  return Boolean(cleaned) && !cleaned.startsWith('/') && !cleaned.startsWith('~') && !cleaned.startsWith('$') && SAFE_RM_RELATIVE_DIRS.has(cleaned.split('/')[0]);
}

export function checkDestructiveCommand(cmdLine) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  return forEachChain(cmdLine, process.cwd(), ({ chain, pipes }) => {
    if (pipes.length >= 2) {
      const first = pipes[0];
      const last = pipes[pipes.length - 1];
      if (
        (first.bin === 'curl' || first.bin === 'wget') &&
        (PIPE_PURE_SHELL_BINS.has(last.bin) ||
          (SCRIPT_BINS.has(last.bin) && !last.rest.some((t) => t === '-c' || t === '-e' || t === '-m' || (t && !t.startsWith('-') && t !== '-'))))
      ) return `[rule-guard] Destructive/high-risk command detected (\`${first.bin} | ${last.bin}\` remote pipe-to-shell). Confirm to proceed.`;
    }
    if (/\b(?:sh|bash|zsh|dash)\b[^|;&\n]*<\(\s*(?:curl|wget)\b/.test(chain)) {
      return '[rule-guard] Destructive/high-risk command detected (remote process-substitution execution). Confirm to proceed.';
    }
    for (const { bin, rest } of pipes) {
      if (!bin) continue;
      if (RAW_DISK_BINS_RE.test(bin)) return `[rule-guard] Destructive disk command detected (\`${bin}\`). Confirm to proceed.`;
      if (bin === 'dd') {
        const ofArg = rest.find((t) => t.startsWith('of='));
        if (ofArg && /^of=(?:\/dev\/|\/$)/.test(ofArg)) return `[rule-guard] Destructive \`dd\` target detected (\`${ofArg}\`). Confirm to proceed.`;
      }
      if (bin === 'rm') {
        let hasR = false, hasF = false, endFlags = false;
        const targets = [];
        for (const t of rest) {
          if (!endFlags && t === '--') { endFlags = true; continue; }
          if (!endFlags && t.startsWith('--')) { hasR ||= t === '--recursive'; hasF ||= t === '--force'; continue; }
          if (!endFlags && t.startsWith('-') && t.length > 1) { hasR ||= /[rR]/.test(t); hasF ||= /f/.test(t); continue; }
          targets.push(t);
        }
        if (hasR && hasF && targets.some((t) => !isSafeRmTarget(t))) {
          return `[rule-guard] Destructive recursive delete detected (\`rm -rf ${targets.join(' ')}\`). Confirm to proceed.`;
        }
      }
      if (bin === 'chmod' || bin === 'chown') {
        const recursive = rest.some((t) => t === '-R' || t === '--recursive' || (/^-[A-Za-z]+$/.test(t) && t.includes('R')));
        const targets = rest.filter((t) => !t.startsWith('-')).slice(1);
        if (recursive && targets.some((t) => t.includes('*') || DANGEROUS_CHMOD_TARGETS.has(t.replace(/\/+$/, '') || '/'))) {
          return `[rule-guard] Broad recursive permission change detected (\`${bin} -R\`). Confirm to proceed.`;
        }
      }
      if (bin === 'git') {
        const { sub, subArgs } = gitSubcommand(rest);
        if (sub === 'reset' && subArgs.includes('--hard')) return '[rule-guard] Destructive git command detected (`git reset --hard`). Confirm to proceed.';
        if (
          sub === 'clean' &&
          subArgs.some((t) => t === '--force' || (/^-[A-Za-z]+$/.test(t) && t.includes('f'))) &&
          subArgs.some((t) => /^-[A-Za-z]+$/.test(t) && /[dxX]/.test(t))
        ) return '[rule-guard] Destructive git command detected (`git clean -fd/-fdx`). Confirm to proceed.';
      }
    }
  }).result ?? null;
}

const CIRCUIT_MUTATING_BINS = new Set(['rm', 'mv', 'cp', 'chmod', 'chown', 'truncate', 'ln', 'install', 'tee']);

export function checkCircuitBreakerCommand(cmdLine, cwd = process.cwd()) {
  if (typeof cmdLine !== 'string' || !cmdLine.trim()) return null;
  const direct = forEachChain(cmdLine, cwd, ({ pipes, cwd: effCwd }) => {
    for (const { bin, rest } of pipes) {
      if (!CIRCUIT_MUTATING_BINS.has(bin) && !(bin === 'sed' && rest.some((t) => t.startsWith('-i')))) continue;
      const nonFlags = rest.filter((t) => t && !t.startsWith('-'));
      const targets = (bin === 'cp' || bin === 'install' || bin === 'ln') && nonFlags.length >= 2 ? [nonFlags[nonFlags.length - 1]] : nonFlags;
      for (const t of targets) {
        if (isCircuitBreakerPath(t, effCwd)) return CB_MSG('shell command modifies live harness hook/permission file', t);
      }
    }
  }).result;
  if (direct) return direct;
  const bypass = inspectShellWriteBypass(cmdLine, cwd).find((w) => w?.resolved && isCircuitBreakerPath(w.resolved, cwd));
  return bypass ? CB_MSG('shell redirect/write targets live harness file', bypass.resolved) : null;
}

export function normalizeCommandSignature(cmdLine) {
  if (typeof cmdLine !== 'string') return '';
  const s = cmdLine.trim().replace(/\s+/g, ' ')
    .replace(/^(?:(?:RTK_DISABLED=1|BG_BUILD_DISABLE=1|BENCH_RUN_NO_LOCK=1)\s+)+/, '')
    .replace(/^(?:(?:~\/\.local\/bin\/|\/[^\s]+\/)?(?:rtk|bg-build|bench-run)\s+)+/, '');
  return s ? crypto.createHash('sha256').update(s).digest('hex').slice(0, 32) : '';
}

const CAP_RULES = [
  [/(\s|^)-j\s*\$\(nproc[^)]*\)/g, '$1-j4'],
  [/(\s|^)-j\s*([5-9]|\d{2,})\b/g, '$1-j4'],
  [/(--jobs)([=\s]+)(?:\$\(nproc[^)]*\)|(?:[5-9]|\d{2,})\b)/gi, (_, flag, sep) => `${flag}${sep}4`],
  [/(--max-?workers)([=\s]+)(?:[5-9]|\d{2,})\b/gi, (_, flag, sep) => `${flag}${sep}4`],
  [/(--test-threads)([=\s]+)(?:[5-9]|\d{2,})\b/gi, (_, flag, sep) => `${flag}${sep}4`],
  [/(CARGO_BUILD_JOBS=)(?:[5-9]|\d{2,})\b/g, (_, prefix) => `${prefix}4`],
  [/(CMAKE_BUILD_PARALLEL_LEVEL=)(?:[5-9]|\d{2,})\b/g, (_, prefix) => `${prefix}4`],
];

function capUnquotedSpan(span) {
  let out = span;
  for (const [re, repl] of CAP_RULES) out = out.replace(re, repl);
  return out.replace(
    /(\bpytest\b[^\n;&|]*?\s(?:-n|--numprocesses))((?:[=\s]+)(?:auto|logical|\$\(nproc[^)]*\)|(?:[5-9]|\d{2,})\b)|(?:[5-9]|\d{2,})\b)/g,
    (_, head, tail) => `${head}${tail.match(/^[=\s]+/)?.[0] || ''}4`
  );
}

export function capParallelismFlags(cmd) {
  if (typeof cmd !== 'string' || !cmd) return cmd;
  let out = '', buf = '';
  const flush = () => { if (buf) { out += capUnquotedSpan(buf); buf = ''; } };
  scanShell(cmd, (tok, _i, { quote, prevQuote, escaped }) => {
    if (quote || prevQuote) { flush(); out += tok; }
    else if (escaped) buf += tok;
    else buf += tok;
  });
  flush();
  return out;
}

const shellSingleQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

function stripQuotedContent(cmd) {
  let out = '';
  scanShell(cmd, (tok, _i, { quote, prevQuote }) => {
    if (quote && !prevQuote) out += tok === "'" || tok === '"' ? ' ' : '';
    else if (!prevQuote) out += tok;
  });
  return out;
}

export function rewriteBuildOrBenchCommand(cmdLine) {
  if (typeof cmdLine !== 'string') return null;
  const trimmed = cmdLine.trim();
  if (!trimmed) return null;
  const capped = capParallelismFlags(trimmed);
  const rawSegments = stripQuotedContent(stripUnquotedComments(extractHeredocs(capped).commandWithoutBodies))
    .split(/(?:&&|\|\||[;\n|])+/)
    .map((seg) => seg.trim().replace(/^\(+\s*/, '').trim())
    .filter(Boolean);
  if (rawSegments.some((s) => ALREADY_WRAPPED_SEG_RE.test(s))) return capped !== trimmed ? capped : null;
  const normalized = rawSegments.map((seg) => seg.replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)|(?:env|rtk|npx|command|time)\s+)+/i, '').trim());
  const isBench = normalized.some((s) => BENCH_SEGMENT_RE.test(s));
  const isHeavyBuild = !isBench && normalized.some((s) => HEAVY_BUILD_SEGMENT_RE.test(s));
  if (!isBench && !isHeavyBuild) return capped !== trimmed ? capped : null;
  const wrapper = isBench ? '~/.local/bin/bench-run' : '~/.local/bin/bg-build';
  return /[|><;&`\r\n$()]/.test(capped) || /^\s*[A-Za-z_][A-Za-z0-9_]*=/.test(capped)
    ? `${wrapper} bash -c ${shellSingleQuote(capped)}`
    : `${wrapper} ${capped}`;
}
