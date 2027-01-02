/** The models OpenCode may use: a list kept by hand, so it can go wrong by hand. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { readDynamicRoutes } from '../opencode-plugins/subagent-model-guard/dynamic-routes.ts';
import {
  GO_ECO_ROUTES,
  GO_HEAVY_ROUTES,
  GO_OFF_QUOTA_ROUTES,
  GO_PRO_ROUTES,
  GO_REVIEWER_ONLY_ROUTES,
} from '../opencode-plugins/subagent-model-guard/routes.ts';

const { model, provider } = JSON.parse(readFileSync(new URL('../settings/opencode.json', import.meta.url), 'utf8'));
const routes = readDynamicRoutes();

function parseSkillGoTiers(markdown) {
  const tiers = {};
  let inGo = false;
  let current = null;
  for (const raw of markdown.split(/\r?\n/)) {
    const line = raw.trim();
    if (/^#\s+OpenCode Go\b/i.test(line)) {
      inGo = true;
      current = null;
      continue;
    }
    if (inGo && /^#\s+/.test(line)) break;
    if (!inGo) continue;
    const heading = /^##\s+([a-z_]+)\s*$/i.exec(line);
    if (heading) {
      current = heading[1].toLowerCase();
      tiers[current] = [];
      continue;
    }
    if (current) {
      const item = /^-\s+([a-z0-9._-]+)\s*:/i.exec(line);
      if (item) tiers[current].push(`opencode-go/${item[1].toLowerCase()}`);
    }
  }
  return tiers;
}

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

test('OpenCode Go tiers match across routes.ts, routes.json, and budget-models SKILL.md', () => {
  const routesJson = JSON.parse(readFileSync(new URL('../opencode-plugins/subagent-model-guard/routes.json', import.meta.url), 'utf8'));
  const skillMd = readFileSync(new URL('../skills/budget-models/SKILL.md', import.meta.url), 'utf8');
  const skillTiers = parseSkillGoTiers(skillMd);

  const normalize = (list) => [...new Set(list.map((m) => m.toLowerCase()))].sort();
  const pairs = [
    ['off_quota', GO_OFF_QUOTA_ROUTES, routesJson.go_off_quota, skillTiers.off_quota],
    ['eco', GO_ECO_ROUTES, routesJson.go_eco, skillTiers.eco],
    ['pro', GO_PRO_ROUTES, routesJson.go_pro, skillTiers.pro],
    ['reviewer', GO_REVIEWER_ONLY_ROUTES, routesJson.go_reviewer, skillTiers.reviewer],
    ['heavy', GO_HEAVY_ROUTES, routesJson.go_heavy, skillTiers.heavy],
  ];

  for (const [tier, tsList, jsonList, skillList] of pairs) {
    assert.ok(Array.isArray(skillList) && skillList.length > 0, `SKILL.md missing OpenCode Go tier: ${tier}`);
    assert.deepEqual(normalize(tsList), normalize(jsonList), `routes.ts vs routes.json mismatch for ${tier}`);
    assert.deepEqual(normalize(tsList), normalize(skillList), `routes.ts vs SKILL.md mismatch for ${tier}`);
  }
});
