import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  handleReadGuard,
  handleEditGuard,
  handleMcpToolTracker,
  handlePostToolUse,
  handleRunCommandGuard,
  handleInvokeSubagentGuard,
} from '../antigravity/hooks/rule-guard.mjs';
import {
  inspectShellReadBypass,
  inspectShellWriteBypass,
  inspectShellLargeDiffBypass,
  extractVerifiedCliToolUsage,
  extractStandaloneFreeRouterTargets,
  LARGE_DIFF_MIN_LINES,
} from '../antigravity/hooks/rule-guard-shell.mjs';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rule-guard-delegation-'));
after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

let counter = 0;
function convId() {
  return `deleg-${++counter}-${Date.now()}`;
}
function writeFile(p, lines) {
  const content =
    typeof lines === 'number'
      ? Array.from({ length: lines }, (_, i) => `line ${i + 1}`).join('\n') + '\n'
      : lines;
  fs.writeFileSync(p, content, 'utf8');
}
function makeLines(n, prefix = 'line') {
  return Array.from({ length: n }, (_, i) => `${prefix} ${i + 1}`).join('\n') + '\n';
}

function initTempGitRepo(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const cleanEnv = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
  );
  const git = (...args) =>
    execFileSync('git', args, { cwd: dir, env: cleanEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  git('init');
  git('config', 'user.name', 'Test User');
  git('config', 'user.email', 'test@example.com');
  git('config', 'core.hooksPath', '/dev/null');
  writeFile(path.join(dir, 'small.txt'), 10);
  writeFile(path.join(dir, 'big.txt'), 220);
  git('add', '.');
  git('commit', '-m', 'initial commit');

  // Create a second commit with > 180L diff for `git show HEAD` and `git diff HEAD~1..HEAD`
  writeFile(path.join(dir, 'big.txt'), makeLines(220, 'v2-line'));
  git('add', 'big.txt');
  git('commit', '-m', 'large refactor');

  // Stage a > 180L diff and leave an unstaged > 180L diff + tiny <= 10L diff on small.txt
  writeFile(path.join(dir, 'staged_big.txt'), makeLines(190, 'staged'));
  git('add', 'staged_big.txt');
  writeFile(path.join(dir, 'big.txt'), makeLines(220, 'unstaged-v3'));
  writeFile(path.join(dir, 'small.txt'), makeLines(12, 'small-v2'));
}

// 1. Multi-file edit_file threshold, micro-edit exemption, digest-keyed override cap, and unlocks
test('multi-file edit_file enforces >=100L 3-file gate, micro-edit exemption, digest-keyed 2-override cap, and fallbacks', () => {
  const files = ['m1.js', 'm2.js', 'm3.js', 'm4.js', 'm5.js', 'micro.js'].map((n) => {
    const p = path.join(tmpDir, n);
    writeFile(p, 20);
    return p;
  });

  // 3 files x 30L = 90L (< 100L) all allowed on first try
  const cidSmall = convId();
  for (let i = 0; i < 3; i += 1) {
    const res = handleEditGuard({
      conversationId: cidSmall,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: files[i], Edits: [{ Target: 'line 1', Replacement: makeLines(30) }] } },
    });
    assert.equal(res.decision, 'allow', `3 files totaling 90L (<100L) must stay allowed (file ${i})`);
  }

  // 3 files reaching 110L (>= 100L) denies 3rd file; different payload stays denied; exact repeat unlocks 1/2 only
  const cid = convId();
  assert.equal(
    handleEditGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: files[0], Edits: [{ Target: 'line 1', Replacement: makeLines(40) }] } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleEditGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: files[1], Edits: [{ Target: 'line 1', Replacement: makeLines(40) }] } },
    }).decision,
    'allow'
  );

  const edit3A = { Path: files[2], Edits: [{ Target: 'line 1', Replacement: makeLines(30, 'a') }] };
  const edit3B = { Path: files[2], Edits: [{ Target: 'line 1', Replacement: makeLines(30, 'b') }] };
  const d3 = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit3A } });
  assert.equal(d3.decision, 'deny');
  assert.match(d3.reason || '', /1\/2; no blanket bypass/);

  // Different payload on same file must NOT consume override for edit3A
  const d3Diff = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit3B } });
  assert.equal(d3Diff.decision, 'deny', 'override must be keyed by exact edit digest');

  // Exact repeat of edit3A succeeds (override 1/2)
  assert.equal(
    handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit3A } }).decision,
    'allow'
  );

  // Micro-edit (<= 10L) on another file stays allowed even while over multi-file threshold
  assert.equal(
    handleEditGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: files[5], Edits: [{ Target: 'line 1', Replacement: makeLines(5) }] } },
    }).decision,
    'allow',
    '<= 10L surgical micro-edit must not force launching free-router agent'
  );

  // 4th substantial file edit still denied first (NO 15m blanket bypass), then allowed via override 2/2
  const edit4 = { Path: files[3], Edits: [{ Target: 'line 1', Replacement: makeLines(30, 'c') }] };
  const d4 = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit4 } });
  assert.equal(d4.decision, 'deny');
  assert.match(d4.reason || '', /2\/2; no blanket bypass/);
  assert.equal(
    handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit4 } }).decision,
    'allow'
  );

  // 5th substantial file edit hits hard cap (2/2 used): even exact repeat stays denied
  const edit5 = { Path: files[4], Edits: [{ Target: 'line 1', Replacement: makeLines(30, 'd') }] };
  const d5a = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit5 } });
  assert.equal(d5a.decision, 'deny');
  assert.match(d5a.reason || '', /2\/2 surgical overrides/);
  const d5b = handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit5 } });
  assert.equal(d5b.decision, 'deny', '3rd override must stay blocked until free-router agent runs');

  // Running CLI `free-router agent` resets overrides and unlocks follow-up surgical edits
  assert.equal(
    handleRunCommandGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'run_command', args: { CommandLine: '~/.local/bin/free-router agent -w . -T "apply edits"' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleEditGuard({ conversationId: cid, cwd: tmpDir, toolCall: { name: 'edit_file', args: edit5 } }).decision,
    'allow',
    'CLI free-router agent must unlock follow-up surgical edits'
  );

  // PostToolUse failure on free_agent_task unlocks __agent__ fallback
  const cidFail = convId();
  for (let i = 0; i < 2; i += 1) {
    assert.equal(
      handleEditGuard({
        conversationId: cidFail,
        cwd: tmpDir,
        toolCall: { name: 'edit_file', args: { Path: files[i], Edits: [{ Target: 'line 1', Replacement: makeLines(45) }] } },
      }).decision,
      'allow'
    );
  }
  assert.equal(
    handleEditGuard({
      conversationId: cidFail,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: files[2], Edits: [{ Target: 'line 1', Replacement: makeLines(30) }] } },
    }).decision,
    'deny'
  );
  handlePostToolUse({
    conversationId: cidFail,
    cwd: tmpDir,
    error: 'provider timeout',
    toolCall: {
      name: 'call_mcp_tool',
      args: { ServerName: 'free-router', ToolName: 'free_agent_task', Arguments: JSON.stringify({ workspace_dir: tmpDir, task: 'edit' }) },
    },
  });
  assert.equal(
    handleEditGuard({
      conversationId: cidFail,
      cwd: tmpDir,
      toolCall: { name: 'edit_file', args: { Path: files[2], Edits: [{ Target: 'line 1', Replacement: makeLines(30) }] } },
    }).decision,
    'allow',
    'free_agent_task failure must unlock automatic fallback'
  );
});

// 2. Large raw `git diff` / `git show` -> `free-router ask`
test('large git diff / git show steered to free-router ask while compact/small/filtered diffs stay allowed', () => {
  const repoDir = path.join(tmpDir, 'git-diff-repo');
  initTempGitRepo(repoDir);

  // Compact, small, redirected, and filtered diffs ALWAYS pass on first call
  const cidSafe = convId();
  for (const cmd of [
    'git diff -- small.txt',
    'git diff --stat',
    'git diff --name-only',
    'git diff --shortstat',
    'git diff --numstat',
    'git show -s --stat HEAD',
    'git show --no-patch HEAD',
    'git show HEAD:small.txt',
    'git diff | wc -l',
    'git diff | grep v3',
    'git diff | head -n 80',
    `git diff > ${path.join(tmpDir, 'saved.patch')}`,
    `git diff | tee ${path.join(tmpDir, 'saved_tee.patch')} > /dev/null`,
  ]) {
    const r = handleRunCommandGuard({
      conversationId: cidSafe,
      cwd: repoDir,
      toolCall: { name: 'run_command', args: { CommandLine: cmd } },
    });
    assert.equal(r.decision, 'allow', `safe/compact diff command must pass: ${cmd}`);
  }

  // Raw large `git diff` (> 150L) denied with `--diff` hint, then allowed on 1-repeat override
  const cidDiff = convId();
  const rDiff1 = handleRunCommandGuard({
    conversationId: cidDiff,
    cwd: repoDir,
    toolCall: { name: 'run_command', args: { CommandLine: 'git diff' } },
  });
  assert.equal(rDiff1.decision, 'deny');
  assert.match(rDiff1.reason || '', /free-router ask/);
  assert.match(rDiff1.reason || '', /--diff/);
  const rDiff2 = handleRunCommandGuard({
    conversationId: cidDiff,
    cwd: repoDir,
    toolCall: { name: 'run_command', args: { CommandLine: 'git diff' } },
  });
  assert.equal(rDiff2.decision, 'allow', '1-repeat override must allow pre-commit verification');

  // Raw large `git diff --staged`, `git diff HEAD~1..HEAD`, and `git show HEAD`
  const rStaged = handleRunCommandGuard({
    conversationId: convId(),
    cwd: repoDir,
    toolCall: { name: 'run_command', args: { CommandLine: 'git diff --staged' } },
  });
  assert.equal(rStaged.decision, 'deny');
  assert.match(rStaged.reason || '', /--staged/);

  const rRange = handleRunCommandGuard({
    conversationId: convId(),
    cwd: repoDir,
    toolCall: { name: 'run_command', args: { CommandLine: 'git diff HEAD~1..HEAD' } },
  });
  assert.equal(rRange.decision, 'deny');
  assert.match(rRange.reason || '', /--diff-range "HEAD~1\.\.HEAD"/);

  const rShow = handleRunCommandGuard({
    conversationId: convId(),
    cwd: repoDir,
    toolCall: { name: 'run_command', args: { CommandLine: 'git show HEAD' } },
  });
  assert.equal(rShow.decision, 'deny');
  assert.match(rShow.reason || '', /--diff-range "HEAD~1\.\.HEAD"/);

  // `git diff | tee file` still dumps raw diff to stdout, so it stays gated
  const rTeeDiff = handleRunCommandGuard({
    conversationId: convId(),
    cwd: repoDir,
    toolCall: { name: 'run_command', args: { CommandLine: `git diff | tee ${path.join(tmpDir, 'loud_tee.patch')}` } },
  });
  assert.equal(rTeeDiff.decision, 'deny');

  // CLI `free-router ask --staged` unlocks raw `git diff` via recordCliUsage
  const cidUnlockCli = convId();
  assert.equal(extractVerifiedCliToolUsage('free-router ask --staged "review"', repoDir).usedAskDiff, true);
  assert.equal(
    handleRunCommandGuard({
      conversationId: cidUnlockCli,
      cwd: repoDir,
      toolCall: { name: 'run_command', args: { CommandLine: '~/.local/bin/free-router ask --staged "review diff"' } },
    }).decision,
    'allow'
  );
  assert.equal(
    handleRunCommandGuard({
      conversationId: cidUnlockCli,
      cwd: repoDir,
      toolCall: { name: 'run_command', args: { CommandLine: 'git diff' } },
    }).decision,
    'allow',
    'CLI free-router ask --staged must unlock raw git diff'
  );

  // MCP `free_ask` unlocks raw `git diff`
  const cidUnlockMcp = convId();
  handleMcpToolTracker({
    conversationId: cidUnlockMcp,
    cwd: repoDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: { ServerName: 'free-router', ToolName: 'free_ask', Arguments: JSON.stringify({ prompt: 'review diff' }) },
    },
  });
  assert.equal(
    handleRunCommandGuard({
      conversationId: cidUnlockMcp,
      cwd: repoDir,
      toolCall: { name: 'run_command', args: { CommandLine: 'git diff' } },
    }).decision,
    'allow'
  );

  // PostToolUse failure on standalone CLI `free-router ask` unlocks __ask__ fallback
  const cidFailAsk = convId();
  assert.deepEqual(extractStandaloneFreeRouterTargets('free-router ask --diff "review"', repoDir), ['__ask__']);
  handlePostToolUse({
    conversationId: cidFailAsk,
    cwd: repoDir,
    error: 'all providers failed',
    toolCall: { name: 'run_command', args: { CommandLine: '~/.local/bin/free-router ask --diff "review"' } },
  });
  assert.equal(
    handleRunCommandGuard({
      conversationId: cidFailAsk,
      cwd: repoDir,
      toolCall: { name: 'run_command', args: { CommandLine: 'git diff' } },
    }).decision,
    'allow',
    'CLI free-router ask error must unlock __ask__ fallback'
  );

  // Unit test `inspectShellLargeDiffBypass` for `git -C <dir> diff` and `rtk git diff` with mock measurer
  const seen = [];
  const mockMeasure = (dir, sub, args) => {
    seen.push({ dir, sub, args });
    return { diffLines: LARGE_DIFF_MIN_LINES + 50, fileCount: 3 };
  };
  const dC = inspectShellLargeDiffBypass(`git -C ${repoDir} diff main..HEAD`, tmpDir, { measureGitDiffLines: mockMeasure });
  assert.equal(dC.length, 1);
  assert.equal(dC[0].repoDir, repoDir);
  assert.equal(dC[0].diffRange, 'main..HEAD');

  const dRtk = inspectShellLargeDiffBypass('rtk git diff', repoDir, { measureGitDiffLines: mockMeasure });
  assert.equal(dRtk.length, 1);
  assert.equal(dRtk[0].diffLines, LARGE_DIFF_MIN_LINES + 50);
});

// 3. Shell blind spots: `jq` full dump vs targeted query + `printf`/`echo` piped to `tee`
test('shell guard blocks jq full-file dumps and large printf|tee writes while allowing targeted jq queries', () => {
  const bigJson = path.join(tmpDir, 'big_config.json');
  const obj = Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`k${i}`, i]));
  fs.writeFileSync(bigJson, JSON.stringify(obj, null, 2) + '\n', 'utf8');

  // Full dumps caught
  const rDot = inspectShellReadBypass(`jq . ${bigJson}`, tmpDir);
  assert.equal(rDot.length, 1);
  assert.equal(rDot[0].resolved, fs.realpathSync(bigJson));

  const rRedir = inspectShellReadBypass(`jq -r '.' < ${bigJson}`, tmpDir);
  assert.equal(rRedir.length, 1);

  assert.equal(
    handleRunCommandGuard({
      conversationId: convId(),
      cwd: tmpDir,
      toolCall: { name: 'run_command', args: { CommandLine: `jq . ${bigJson}` } },
    }).decision,
    'deny'
  );

  // Targeted jq field queries stay allowed (zero false positives)
  assert.equal(inspectShellReadBypass(`jq '.k0' ${bigJson}`, tmpDir).length, 0);
  assert.equal(
    handleRunCommandGuard({
      conversationId: convId(),
      cwd: tmpDir,
      toolCall: { name: 'run_command', args: { CommandLine: `jq '.k0' ${bigJson}` } },
    }).decision,
    'allow'
  );

  // Large `printf ... | tee new_script.sh` (> 75L general threshold) caught as write bypass
  const outScript = path.join(tmpDir, 'new_script.sh');
  const body80 = Array.from({ length: 80 }, (_, i) => `echo line_${i}`).join('\\n');
  const teeWrites = inspectShellWriteBypass(`printf "${body80}\\n" | tee ${outScript}`, tmpDir);
  assert.ok(teeWrites.some((w) => w.resolved === path.resolve(outScript) && w.lineCount >= 80));

  const rTeeDeny = handleRunCommandGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'run_command', args: { CommandLine: `printf "${body80}\\n" | tee ${outScript}` } },
  });
  assert.equal(rTeeDeny.decision, 'deny');
  assert.match(rTeeDeny.reason || '', /free_write_draft/);

  // Small `printf | tee` allowed
  const smallOut = path.join(tmpDir, 'tiny_tee.txt');
  assert.equal(
    handleRunCommandGuard({
      conversationId: convId(),
      cwd: tmpDir,
      toolCall: { name: 'run_command', args: { CommandLine: `printf "ok\\n" | tee ${smallOut}` } },
    }).decision,
    'allow'
  );
});

// 4. Multi-file narrow-slice salami-slicing (>=4 distinct >120L unanalyzed files & >=180L total)
test('narrow <=60L slices across 3 large files stay allowed; 4th file (>=180L total) nudges free_analyze_files', () => {
  const files = ['ns1.js', 'ns2.js', 'ns3.js', 'ns4.js', 'ns5.js'].map((n) => {
    const p = path.join(tmpDir, n);
    writeFile(p, 200);
    return p;
  });

  const cid = convId();
  for (let i = 0; i < 3; i += 1) {
    assert.equal(
      handleReadGuard({
        conversationId: cid,
        cwd: tmpDir,
        toolCall: { name: 'read_file', args: { Path: files[i], StartLine: 1, EndLine: 50 } },
      }).decision,
      'allow',
      `narrow slice #${i + 1} (<= 3 files) must remain allowed`
    );
  }

  // 4th distinct large unanalyzed file pushes narrow total to 200L (>= 180L) -> denied with batched analyze hint
  const r4 = handleReadGuard({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'read_file', args: { Path: files[3], StartLine: 1, EndLine: 50 } },
  });
  assert.equal(r4.decision, 'deny');
  assert.match(r4.reason || '', /free_analyze_files/);
  assert.match(r4.reason || '', /Narrow-slicing 4 distinct unanalyzed files/);

  // 1-repeat override allowed for genuine surgical lookup
  assert.equal(
    handleReadGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'read_file', args: { Path: files[3], StartLine: 1, EndLine: 50 } },
    }).decision,
    'allow'
  );

  // Calling free_analyze_files clears narrow tracking so subsequent slices pass
  handleMcpToolTracker({
    conversationId: cid,
    cwd: tmpDir,
    toolCall: {
      name: 'call_mcp_tool',
      args: {
        ServerName: 'free-router',
        ToolName: 'free_analyze_files',
        Arguments: JSON.stringify({ paths: files, instruction: 'summarize all narrow slice test modules' }),
      },
    },
  });
  assert.equal(
    handleReadGuard({
      conversationId: cid,
      cwd: tmpDir,
      toolCall: { name: 'read_file', args: { Path: files[4], StartLine: 1, EndLine: 50 } },
    }).decision,
    'allow'
  );
});

// 5. `invoke_subagent(TypeName="research")` guard
test('invoke_subagent research with expensive model nudges free_analyze_files; flash and web research stay allowed', () => {
  const cid = convId();
  const payload = {
    conversationId: cid,
    cwd: tmpDir,
    toolCall: { name: 'invoke_subagent', args: { TypeName: 'research', Model: 'inherit', Prompt: 'Explore src/ auth modules' } },
  };
  const r1 = handleInvokeSubagentGuard(payload);
  assert.equal(r1.decision, 'deny');
  assert.match(r1.reason || '', /free_analyze_files/);
  assert.match(r1.reason || '', /flash_lite/);

  // 1-repeat override allows
  const r2 = handleInvokeSubagentGuard(payload);
  assert.equal(r2.decision, 'allow');

  // Unset model (defaults to inherit) also nudged
  const rDefault = handleInvokeSubagentGuard({
    conversationId: convId(),
    cwd: tmpDir,
    toolCall: { name: 'invoke_subagent', args: { TypeName: 'research', Prompt: 'Map database schema files' } },
  });
  assert.equal(rDefault.decision, 'deny');

  // Cheap flash / flash_lite models allowed immediately
  for (const model of ['flash', 'flash_lite']) {
    assert.equal(
      handleInvokeSubagentGuard({
        conversationId: convId(),
        cwd: tmpDir,
        toolCall: { name: 'invoke_subagent', args: { TypeName: 'research', Model: model, Prompt: 'Explore src/ auth modules' } },
      }).decision,
      'allow',
      `research with ${model} must pass immediately`
    );
  }

  // Web-focused research with inherit allowed immediately
  assert.equal(
    handleInvokeSubagentGuard({
      conversationId: convId(),
      cwd: tmpDir,
      toolCall: {
        name: 'invoke_subagent',
        args: { TypeName: 'research', Model: 'inherit', Prompt: 'Use search_web to check https://nodejs.org/api/test.html' },
      },
    }).decision,
    'allow'
  );
});
