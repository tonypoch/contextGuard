import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const hook = fileURLToPath(new URL('../adapters/hook.ts', import.meta.url));
const wrapper = fileURLToPath(new URL('../adapters/pre-hook.sh', import.meta.url));
function execute(t, phase, payload, config = false) {
  const cwd = mkdtempSync(join(tmpdir(), 'claude-security-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  if (config) {
    mkdirSync(join(cwd, 'config', 'context-guard'), { recursive: true });
    writeFileSync(join(cwd, 'config', 'context-guard', 'config.json'), '{invalid');
  }
  const result = spawnSync(process.execPath, [hook, 'claude', phase], {
    cwd, env: { ...process.env, HOME: cwd, XDG_CONFIG_HOME: join(cwd, 'config') },
    input: typeof payload === 'string' ? payload : JSON.stringify({ cwd, ...payload }), encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
  });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test('skill shell commands receive native permission denials', t => {
  const result = execute(t, 'before', { hook_event_name: 'PreSkillShellCommand', tool_name: 'Bash', tool_input: { command: 'cat .env' } });
  assert.equal(result.hookSpecificOutput.permissionDecision, 'deny');
  assert.equal(result.hookSpecificOutput.hookEventName, 'PreToolUse');
  assert.deepEqual(execute(t, 'before', { hook_event_name: 'PreSkillShellCommand', tool_name: 'Bash', tool_input: { command: 'echo hello' } }), {});
});

test('user prompt expansion checks its source prompt', t => {
  const result = execute(t, 'prompt', { hook_event_name: 'UserPromptExpansion', prompt: '/sample' }, true);
  assert.equal(result.decision, 'block');
  assert.deepEqual(execute(t, 'prompt', { hook_event_name: 'UserPromptExpansion', prompt: '/sample' }), {});
});

test('unparseable and oversized post hooks stop the turn instead of releasing output', t => {
  for (const payload of ['{', 'x'.repeat(8 * 1024 * 1024 + 1)]) {
    assert.equal(execute(t, 'after', payload).continue, false);
  }
});

test('Claude post-hook shim stops the turn when its Node runtime cannot start', () => {
  const result = spawnSync('/bin/sh', [wrapper, '/does-not-exist/context-guard-node', 'claude', 'after'], {
    input: '{}', encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).continue, false);
});

test('unknown output keys never survive quarantine', t => {
  const result = execute(t, 'after', { hook_event_name: 'PostToolUse', tool_name: 'mcp__test__fetch', tool_input: {}, tool_response: { 'untrusted-key-fixture': 'value' } }, true);
  assert.doesNotMatch(JSON.stringify(result), /untrusted-key-fixture/);
  assert.ok(result.continue === false || result.hookSpecificOutput.updatedToolOutput);
});
