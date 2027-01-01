#!/usr/bin/env node
// Called by Claude Code and Cursor before and after each tool. The rules are in lib/guard.mjs.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const self = fileURLToPath(import.meta.url);
const nearby = path.join(path.dirname(self), 'lib', 'guard.mjs');
const installed = path.join(os.homedir(), '.local', 'share', 'ai-config', 'hooks-lib', 'guard.mjs');
const { createGuard, main } = await import(pathToFileURL(fs.existsSync(nearby) ? nearby : installed).href);

export const handleHook = createGuard('claude');
if (process.argv[1] && fs.realpathSync(process.argv[1]) === self) await main(handleHook);
