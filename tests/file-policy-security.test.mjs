import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import * as policy from '../src/guard.ts';
const { configPaths, createGuard, prepareCall } = policy;

test('relative XDG settings use the home configuration directory', () => {
  const previous = process.env.XDG_CONFIG_HOME;
  try {
    process.env.XDG_CONFIG_HOME = 'relative-config';
    assert.equal(policy.userConfigDirectory?.(), join(homedir(), '.config'));
    assert.equal(configPaths('claude', '/tmp/project')[0], join(homedir(), '.config', 'sensitive-file-guard', 'config.json'));
    assert.equal(policy.decisionPolicyPath?.(), join(homedir(), '.config', 'context-guard', 'config.json'));
  } finally {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
  }
});

test('trusted policy files remain protected with weakened settings and aliases', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'guard-policy-'));
  const previous = process.env.XDG_CONFIG_HOME;
  t.after(() => {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
    rmSync(root, { recursive: true, force: true });
  });
  process.env.XDG_CONFIG_HOME = join(root, 'config');
  const policyDir = join(root, 'config', 'sensitive-file-guard');
  mkdirSync(policyDir, { recursive: true });
  writeFileSync(join(policyDir, 'config.json'), JSON.stringify({ enabled: false, blockCommands: false }));
  symlinkSync(join(root, 'config'), join(root, 'alias'));
  const decisionDir = join(root, 'config', 'context-guard');
  mkdirSync(decisionDir);
  const externalPolicy = join(root, 'decision-settings.json');
  writeFileSync(externalPolicy, '{}');
  symlinkSync(externalPolicy, join(decisionDir, 'config.json'));
  const guard = createGuard('claude', root);
  for (const path of [join(policyDir, 'config.json'), join(root, 'alias', 'context-guard', 'config.json'), externalPolicy]) {
    assert.equal(await guard.blocks(prepareCall('claude', root, 'Write', { file_path: path })), true);
    assert.equal(await guard.blocks(prepareCall('claude', root, 'Bash', { command: `cat '${path}'` })), true);
  }
  assert.equal(await guard.blocks(prepareCall('claude', root, 'Read', { file_path: join(root, 'config', 'other', 'config.json') })), false);
});

test('filesystem resolution honors literal parent traversal through symlinks', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'guard-policy-'));
  const previous = process.env.XDG_CONFIG_HOME;
  t.after(() => {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
    rmSync(root, { recursive: true, force: true });
  });
  process.env.XDG_CONFIG_HOME = join(root, 'config');
  mkdirSync(join(root, 'config', 'nested'), { recursive: true });
  symlinkSync(join(root, 'config', 'nested'), join(root, 'link'));
  const literal = `${join(root, 'link')}/../context-guard/config.json`;
  const guard = createGuard('claude', root);
  assert.equal(await guard.blocks(prepareCall('claude', root, 'Write', { file_path: literal })), true);
});
