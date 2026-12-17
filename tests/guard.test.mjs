import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const root = fileURLToPath(new URL('../', import.meta.url));
// In-process adapter tests must not use a developer's enabled classifier.
const testConfig = mkdtempSync(join(tmpdir(), 'context-guard-test-config-'));
process.env.XDG_CONFIG_HOME = testConfig;
test.after(() => rmSync(testConfig, { force: true, recursive: true }));
function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'sensitive-file-guard-'));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  return cwd;
}
function hook(host, payload, sessionCwd = payload.cwd) {
  const event = payload.hook_event_name ?? payload.hookEventName ?? payload.phase;
  const phase = event === 'PostToolUse' || event === 'after' ? 'after' : 'before';
  const run = spawnSync(process.execPath, [join(root, 'adapters/hook.ts'), host, phase], {
    cwd: sessionCwd, encoding: 'utf8', input: JSON.stringify(payload),
    env: { ...process.env, HOME: payload.cwd, XDG_CONFIG_HOME: join(payload.cwd, 'config') },
  });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

for (const [host, event] of [
  ['claude', { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '.env' } }],
  ['codex', { hook_event_name: 'PreToolUse', tool_name: 'apply_patch', tool_input: { command: '*** Begin Patch\n*** Update File: README\n*** Move to: .env\n*** End Patch' } }],
  ['antigravity', { hookEventName: 'PreToolUse', toolCall: { name: 'run_command', args: { CommandLine: 'cat .env' } } }],
  ['hermes', { phase: 'before', tool: 'read_file', args: { path: '.env' } }],
]) {
  test(`${host}: denies its native tool payload before execution`, (t) => {
    const result = hook(host, { cwd: fixture(t), ...event });
    assert.equal(result.hookSpecificOutput?.permissionDecision ?? result.decision ?? result.block, host === 'hermes' ? true : 'deny');
  });
}

test('Malformed pre-hook input returns a native denial for each host', (t) => {
  const cwd = fixture(t);
  for (const host of ['claude', 'codex', 'antigravity', 'hermes']) {
    const run = spawnSync(process.execPath, [join(root, 'adapters/hook.ts'), host, 'before'], {
      cwd, input: '{', encoding: 'utf8',
    });
    assert.equal(run.status, 0, run.stderr);
    const result = JSON.parse(run.stdout);
    assert.equal(result.hookSpecificOutput?.permissionDecision ?? result.decision ?? result.block, host === 'hermes' ? true : 'deny');
  }
});

test('The fail-open hosts receive a denial if the Node hook cannot start', (t) => {
  const cwd = fixture(t);
  for (const host of ['antigravity', 'codex']) {
    const run = spawnSync('/bin/sh', [join(root, 'adapters/pre-hook.sh'), join(cwd, 'unavailable-node'), host], {
      cwd, input: '{}', encoding: 'utf8',
    });
    assert.equal(run.status, 0, run.stderr);
    const result = JSON.parse(run.stdout);
    assert.equal(result.hookSpecificOutput?.permissionDecision ?? result.decision, 'deny');
  }
});

test('Pre-hook launcher preserves a healthy allow decision', (t) => {
  const cwd = fixture(t);
  const run = spawnSync('/bin/sh', [join(root, 'adapters/pre-hook.sh'), process.execPath, 'antigravity'], {
    cwd, input: JSON.stringify({ cwd, hookEventName: 'PreToolUse', toolCall: { name: 'read_file', args: { path: 'public.txt' } } }),
    encoding: 'utf8',
  });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), {});
});

test('Project policy can add blocked files but cannot disable user protection', (t) => {
  const cwd = fixture(t);
  const conf = join(cwd, 'config', 'sensitive-file-guard');
  mkdirSync(conf, { recursive: true });
  writeFileSync(join(conf, 'config.json'), '{"extraBlockedFiles":["global.fixture"]}');
  writeFileSync(join(cwd, '.sensitive-file-guard.json'),
    '{"enabled":false,"blockCommands":false,"allowedFiles":["global.fixture"],"extraBlockedFiles":["local.fixture"]}');
  const pre = { cwd, hook_event_name: 'PreToolUse', tool_name: 'Bash' };
  for (const path of ['global.fixture', 'local.fixture']) {
    assert.equal(hook('claude', { ...pre, tool_input: { command: `cat ${path}` } }).hookSpecificOutput?.permissionDecision, 'deny');
  }
});

test('Claude replacement preserves response shape and masks a symlink target using file context', (t) => {
  const cwd = fixture(t);
  writeFileSync(join(cwd, '.env.local'), 'PORT=12345');
  symlinkSync('.env.local', join(cwd, 'settings'));
  const result = hook('claude', {
    cwd, hook_event_name: 'PostToolUse', tool_name: 'Read',
    tool_input: { file_path: 'settings' }, tool_response: { file: { content: '1\tPORT=12345', numLines: 1 } },
  });
  assert.deepEqual(result.hookSpecificOutput.updatedToolOutput, { file: { content: '1\tPORT=[REDACTED]', numLines: 1 } });
});

test('Claude keeps file sensitivity across separate hook invocations', (t) => {
  const cwd = fixture(t);
  writeFileSync(join(cwd, '.sensitive-file-guard.json'), '{"extraSensitiveDirs":["sensitive-fixture"]}');
  mkdirSync(join(cwd, 'sensitive-fixture'));
  writeFileSync(join(cwd, 'sensitive-fixture/data'), 'PORT=12345');
  symlinkSync('sensitive-fixture/data', join(cwd, 'temporary-name'));
  const call = { cwd, session_id: 's1', tool_use_id: 'c1', tool_name: 'Read', tool_input: { file_path: 'temporary-name' } };
  assert.deepEqual(hook('claude', { ...call, hook_event_name: 'PreToolUse' }), {});
  unlinkSync(join(cwd, 'temporary-name'));
  const output = hook('claude', { ...call, hook_event_name: 'PostToolUse',
    tool_response: { file: { content: 'PORT=12345', numLines: 1 } } });
  assert.equal(output.hookSpecificOutput?.updatedToolOutput.file.content, 'PORT=[REDACTED]');
});

test('Codex blocks sensitive shell paths but allows env templates and does not replace output', (t) => {
  const cwd = fixture(t);
  const payload = { cwd, hook_event_name: 'PreToolUse', tool_name: 'Bash' };
  assert.equal(hook('codex', { ...payload, tool_input: { command: 'cat .env.production' } }).hookSpecificOutput.permissionDecision, 'deny');
  assert.deepEqual(hook('codex', { ...payload, tool_input: { command: 'cat .env.example' } }), {});
  assert.deepEqual(hook('codex', { ...payload, hook_event_name: 'PostToolUse' }), {});
});

test('Codex does not treat the executable and flags as file targets in a sensitive cwd', (t) => {
  const cwd = fixture(t);
  const workdir = join(cwd, '.ssh');
  mkdirSync(workdir);
  writeFileSync(join(workdir, 'settings'), 'fixture');
  const payload = { cwd, hook_event_name: 'PreToolUse', tool_name: 'Bash' };
  assert.deepEqual(hook('codex', { ...payload, tool_input: { command: 'ls -l', workdir } }), {});
  assert.equal(hook('codex', { ...payload, tool_input: { command: 'cat settings', workdir } }).hookSpecificOutput.permissionDecision, 'deny');
});

test('Codex uses the session policy for commands with a different execution cwd', (t) => {
  const sessionCwd = fixture(t);
  const cwd = fixture(t);
  writeFileSync(join(sessionCwd, '.sensitive-file-guard.json'), '{"extraBlockedFiles":["protected.fixture"]}');
  const result = hook('codex', {
    cwd, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'cat protected.fixture' },
  }, sessionCwd);
  assert.equal(result.hookSpecificOutput?.permissionDecision, 'deny');
});

test('Claude file paths do not interpret omp selector punctuation', (t) => {
  assert.deepEqual(hook('claude', {
    cwd: fixture(t), hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '.env?example' },
  }), {});
});

test('Antigravity masks output from the read_file path without duplicating the result', (t) => {
  assert.deepEqual(hook('antigravity', {
    cwd: fixture(t), hookEventName: 'PostToolUse', toolCall: { name: 'read_file', args: { AbsolutePath: '/project/.env.local' } },
    result: 'PORT=12345',
  }), { overwriteResult: 'PORT=[REDACTED]' });
});

test('Antigravity checks the arguments of a lazily loaded MCP tool', (t) => {
  const result = hook('antigravity', {
    cwd: fixture(t), hookEventName: 'PreToolUse',
    toolCall: { name: 'call_mcp_tool', args: { ServerName: 'fs', ToolName: 'read_file', Arguments: { path: '.env' } } },
  });
  assert.equal(result.decision, 'deny');
});

test('Hermes checks the source and destination of its native patch move', (t) => {
  const cwd = fixture(t);
  for (const move of ['.env -> public.txt', 'public.txt -> .env']) {
    const result = hook('hermes', {
      cwd, phase: 'before', tool: 'patch', args: { patch: `*** Begin Patch\n*** Move File: ${move}\n*** End Patch` },
    });
    assert.equal(result.block, true);
  }
});

test('Hermes replacement keeps the tool string valid JSON', (t) => {
  const result = hook('hermes', {
    cwd: fixture(t), phase: 'after', tool: 'read_file', args: { path: '.env.local' },
    result: '{"content":"PORT=12345\\nMODE=dev","total_lines":2,"id":9007199254740993}',
  });
  assert.equal(result.result, '{"content":"PORT=[REDACTED]\\nMODE=[REDACTED]","total_lines":2,"id":9007199254740993}');
});

test('Structured output masks values inherited from credential fields without changing their JSON types', (t) => {
  const result = hook('hermes', {
    cwd: fixture(t), phase: 'after', tool: 'read_file', args: { path: 'report.json' },
    result: '{"credentials":{"primary":"fixture","enabled":true,"backup":["fixture",9007199254740993]},"id":9007199254740993}',
  });
  assert.equal(result.result, '{"credentials":{"primary":"[REDACTED]","enabled":false,"backup":["[REDACTED]",0]},"id":9007199254740993}');
});

test('Hermes database protection follows a configured home directory', (t) => {
  const cwd = fixture(t);
  const run = spawnSync(process.execPath, ['adapters/hook.ts', 'hermes', 'before'], {
    cwd: root, encoding: 'utf8',
    env: { ...process.env, HOME: cwd, HERMES_HOME: join(cwd, 'hermes-profile'), XDG_CONFIG_HOME: join(cwd, 'config') },
    input: JSON.stringify({ cwd, phase: 'before', tool: 'read_file', args: { path: 'hermes-profile/state.db-wal' } }),
  });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).block, true);
});

test('omp keeps project overrides and patch section targets', async (t) => {
  const cwd = fixture(t);
  mkdirSync(join(cwd, '.omp'));
  writeFileSync(join(cwd, '.omp', 'sensitive-file-guard.json'), '{"allowedFiles":[".env"],"extraBlockedFiles":["custom"]}');
  const { default: extension } = await import('../adapters/omp.ts');
  const { before } = piHooks(extension);
  assert.equal((await before({ toolName: 'read', input: { path: '.env:10' } }, { cwd })).block, true);
  const decision = await before({ toolName: 'edit', input: { input: '[custom#ABCD]\n' } }, { cwd });
  assert.equal(decision.block, true);
});

test('omp bash resolves a literal workdir with a leading at sign', async (t) => {
  const cwd = fixture(t);
  mkdirSync(join(cwd, '@fixture'));
  writeFileSync(join(cwd, '@fixture', '.env.local'), 'PORT=12345');
  symlinkSync('.env.local', join(cwd, '@fixture', 'settings'));
  const { default: extension } = await import('../adapters/omp.ts');
  const { after } = piHooks(extension);
  const result = await after({
    toolName: 'bash', input: { cwd: '@fixture', command: 'cat settings' },
    content: [{ type: 'text', text: 'PORT=12345' }],
  }, { cwd });
  assert.deepEqual(result?.content, [{ type: 'text', text: 'PORT=[REDACTED]' }]);
});

function piHooks(extension) {
  const events = {};
  extension({ on: (name, fn) => { events[name] = fn; }, registerCommand() {}, setLabel() {} });
  return { before: events.tool_call, after: events.tool_result };
}

test('Pi remembers file sensitivity when the tool removes a temporary path', async (t) => {
  const cwd = fixture(t);
  writeFileSync(join(cwd, '.sensitive-file-guard.json'), '{"extraSensitiveDirs":["sensitive-fixture"]}');
  mkdirSync(join(cwd, 'sensitive-fixture'));
  writeFileSync(join(cwd, 'sensitive-fixture/data'), 'PORT=12345');
  symlinkSync('sensitive-fixture/data', join(cwd, 'temporary-name'));
  const { default: extension } = await import('../adapters/antigravipi.ts');
  const { before, after } = piHooks(extension);
  const event = { toolCallId: 'c1', toolName: 'read', input: { path: 'temporary-name' } };
  assert.equal(await before(event, { cwd }), undefined);
  unlinkSync(join(cwd, 'temporary-name'));
  const result = await after({ ...event, content: [{ type: 'text', text: 'PORT=12345' }] }, { cwd });
  assert.equal(result?.content[0].text, 'PORT=[REDACTED]');
});

test('Pi redacts text while preserving non-text parts', async (t) => {
  const cwd = fixture(t);
  const { default: extension } = await import('../adapters/antigravipi.ts');
  const { before, after } = piHooks(extension);
  assert.equal((await before({ toolName: 'read', input: { path: '.env' } }, { cwd })).block, true);
  const image = { type: 'image', data: 'data', mimeType: 'image/png' };
  const result = await after({ toolName: 'read', input: { path: '.env.local' }, content: [{ type: 'text', text: 'PORT=12345' }, image] }, { cwd });
  assert.deepEqual(result.content, [{ type: 'text', text: 'PORT=[REDACTED]' }, image]);
});

test('OpenCode rejects protected paths and redacts output using the original call args', async (t) => {
  const cwd = fixture(t);
  const { default: plugin } = await import('../adapters/opencode/index.ts');
  const events = await plugin({ directory: cwd });
  const input = { tool: 'read', sessionID: 's', callID: 'c' };
  await assert.rejects(events['tool.execute.before'](input, { args: { filePath: '.env' } }), /protected/i);
  const args = { filePath: '.env.local' };
  await events['tool.execute.before'](input, { args });
  const output = { title: '.env.local', output: '<content>\n1: PORT=12345\n</content>', metadata: {} };
  await events['tool.execute.after']({ ...input, args }, output);
  assert.equal(output.output, '<content>\n1: PORT=[REDACTED]\n</content>');
});

test('OpenCode masks raw MCP results without modifying binary attachments', async (t) => {
  const { default: plugin } = await import('../adapters/opencode/index.ts');
  const events = await plugin({ directory: fixture(t) });
  const image = { type: 'image', data: 'asset-data', mimeType: 'image/png' };
  const output = {
    content: [
      { type: 'text', text: 'PORT=12345' },
      { type: 'resource', resource: { uri: 'fixture://settings', text: 'MODE=dev' } },
      image,
    ],
    structuredContent: { api_key: 'fixture-value', rows: 1 },
  };
  await events['tool.execute.after']({ tool: 'mcp_read', args: { path: '.env.local' } }, output);
  assert.deepEqual(output, {
    content: [
      { type: 'text', text: 'PORT=[REDACTED]' },
      { type: 'resource', resource: { uri: 'fixture://settings', text: 'MODE=[REDACTED]' } },
      image,
    ],
    structuredContent: { api_key: '[REDACTED]', rows: 1 },
  });
});
