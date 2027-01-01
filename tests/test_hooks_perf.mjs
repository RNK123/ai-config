import test, { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

// Importing target modules assuming execution from root containing /antigravity

import { runFastSyntaxCheck } from '../guards/antigravity/fast-syntax-check.mjs';

describe('Antigravity Hook Suite', () => {

  describe('Shell Parse Cache Performance', () => {
  });

  describe('Inlined Fast Syntax Check', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-test-'));

    after(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('should handle markdown files silently (return {})', () => {
      const mdPath = path.join(tmpDir, 'test.md');
      fs.writeFileSync(mdPath, '# Hello');
      const result = runFastSyntaxCheck({ toolCall: { args: { Path: mdPath } } });
      assert.deepEqual(result, {});
    });

    it('should validate JSON syntax', () => {
      const validJson = path.join(tmpDir, 'valid.json');
      fs.writeFileSync(validJson, '{"foo": "bar"}');
      assert.deepEqual(runFastSyntaxCheck({ toolCall: { args: { Path: validJson } } }), {});

      const invalidJson = path.join(tmpDir, 'invalid.json');
      fs.writeFileSync(invalidJson, '{"foo": "bar"'); // Missing brace
      const result = runFastSyntaxCheck({ toolCall: { args: { Path: invalidJson } } });
      assert.ok(result.overwriteResult, 'Should detect invalid JSON');
    });

    it('should validate JS syntax', () => {
      const validJs = path.join(tmpDir, 'valid.js');
      fs.writeFileSync(validJs, 'console.log("hello");');
      assert.deepEqual(runFastSyntaxCheck({ toolCall: { args: { Path: validJs } } }), {});

      const invalidJs = path.join(tmpDir, 'invalid.js');
      fs.writeFileSync(invalidJs, 'const x = ;'); // Syntax error
      const result = runFastSyntaxCheck({ toolCall: { args: { Path: invalidJs } } });
      assert.ok(result.overwriteResult, 'Should detect invalid JS syntax');
    });
  });

  describe('Configuration Invariants', () => {
    it('should satisfy hooks.json invariants', () => {
      const hooks = JSON.parse(fs.readFileSync('./settings/antigravity-hooks.json', 'utf8'));
      
      // 1. No fast-syntax-check key
      assert.strictEqual(hooks['fast-syntax-check'], undefined);
      
      // 2. PostToolUse matcher includes edit_file and write_file
      const postToolUse = hooks['rule-guard']?.PostToolUse?.[0];
      assert.ok(postToolUse, 'PostToolUse hook missing');
      assert.ok(postToolUse.matcher.includes('edit_file'), 'Matcher missing edit_file');
      assert.ok(postToolUse.matcher.includes('write_file'), 'Matcher missing write_file');
    });

    it('should satisfy agy-guard.json invariants', () => {
      const guard = JSON.parse(fs.readFileSync('./settings/agy-guard.json', 'utf8'));
      assert.strictEqual(guard.contextWarnTokens, 130000);
      assert.strictEqual(guard.contextWarnStepTokens, 25000);
    });
  });

  describe('Path Security Invariants', () => {
    const targetFiles = [
      './guards/antigravity/rule-guard.mjs',
      './guards/antigravity/rule-guard-shell.mjs',
      './guards/antigravity/fast-syntax-check.mjs'
    ];

    it('should contain no hardcoded /home/<username> paths', () => {
      const hardcodedUserRegex = /\/home\/(?!(?:[a-zA-Z0-9_\-\.]+$))(?![^\/\s]+$)[a-z0-9_-]+/g;

      for (const file of targetFiles) {
        const content = fs.readFileSync(file, 'utf8');
        const matches = content.match(hardcodedUserRegex);
        assert.strictEqual(matches, null, `Hardcoded path detected in ${file}: ${matches}`);
      }
    });
  });

  describe('Large Diff --stat Regression', () => {
  });
});
