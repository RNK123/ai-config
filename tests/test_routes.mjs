/** The models OpenCode may use: a list kept by hand, so it can go wrong by hand. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { readDynamicRoutes } from '../opencode-plugins/subagent-model-guard/dynamic-routes.ts';

const { model, provider } = JSON.parse(readFileSync(new URL('../settings/opencode.json', import.meta.url), 'utf8'));
const routes = readDynamicRoutes();

test('the list shipped with the plugin is the one in use', () => {
  assert.equal(routes.stale, false);
});

test('the default model of OpenCode and of each agent is allowed', () => {
  for (const [agent, name] of Object.entries({ opencode: model, ...routes.builtinAgentDefaults })) {
    assert.ok(routes.freeKeys.has(name.toLowerCase()), `${agent}: ${name}`);
  }
});

test('every model outside OpenCode itself is set up in its settings', () => {
  const known = Object.entries(provider).flatMap(([name, { models }]) => Object.keys(models ?? {}).map((id) => `${name}/${id}`.toLowerCase()));
  const missing = [...routes.freeKeys].filter((name) => !/^opencode(-go)?\//.test(name) && !known.includes(name));
  assert.deepEqual(missing, []);
});
