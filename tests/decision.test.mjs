import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const hookPath = fileURLToPath(new URL('../adapters/hook.ts', import.meta.url));
function execute(f, host, phase, payload, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [hookPath, host, phase], {
      cwd: f.cwd, env: { ...process.env, HOME: f.cwd, XDG_CONFIG_HOME: f.config, ...extraEnv },
    });
    const kill = setTimeout(() => child.kill(), 4000);
    let body = '', error = '';
    child.stdout.on('data', x => { body += x; });
    child.stderr.on('data', x => { error += x; });
    child.on('error', reject);
    child.on('close', status => {
      clearTimeout(kill);
      if (status !== 0) reject(new Error(error || `hook exit: ${status}`));
      else { try { resolve(JSON.parse(body)); } catch (e) { reject(e); } }
    });
    child.stdin.end(JSON.stringify(payload));
  });
}

async function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'context-guard-'));
  const config = join(cwd, 'config');
  const requests = [];
  const state = { mode: 'safe' };
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    requests.push({ path: req.url, body: JSON.parse(body) });
    if (state.mode === 'timeout') return;
    if (state.mode === 'invalid') return res.end('{"answers":{}}');
    if (state.mode === 'missing-probability') return res.end('{"answers":{"prompt_injection":{"type":"choice","choice":"safe"}}}');
    if (state.mode === 'wrong-type') return res.end('{"answers":{"prompt_injection":{"type":"score","choice":"safe","probabilities":{"injection":0}}}}');
    if (state.mode === 'redirect') { res.writeHead(307, { location: '/must-not-follow' }); return res.end(); }
    const injection = state.mode === 'block' || (state.mode === 'label' && body.includes('QUARANTINE_FIXTURE'));
    res.end(JSON.stringify({ answers: { prompt_injection: {
      type: 'choice', choice: injection ? 'injection' : 'safe', probabilities: { injection: injection ? 0.9 : 0.03 },
    } }, usage: { truncated: state.mode === 'truncated' } }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); rmSync(cwd, { force: true, recursive: true }); });
  mkdirSync(join(config, 'context-guard'), { recursive: true });
  writeFileSync(join(config, 'context-guard', 'config.json'), JSON.stringify({
    promptInjection: { provider: 'laya', endpoint: `http://127.0.0.1:${server.address().port}/v1/systemone`, timeoutMs: 180 },
  }));
  return { cwd, config, requests, state, endpoint: `http://127.0.0.1:${server.address().port}/v1/systemone` };
}

test('Stage thresholds override the fallback without allowing explicit injection verdicts', async t => {
  const f = await fixture(t);
  const path = join(f.config, 'context-guard/config.json');
  writeFileSync(path, JSON.stringify({ promptInjection: { provider: 'laya',
    endpoint: f.endpoint, threshold: 0.02, thresholds: { prompt: 0.8, tool_result: 0.03 } } }));
  const event = { cwd: f.cwd, tool_name: 'Bash', tool_input: { command: 'printf hello' } };
  const prompt = { hook_event_name: 'UserPromptSubmit', prompt: 'ordinary fixture' };
  assert.deepEqual(await execute(f, 'claude', 'prompt', prompt), {});
  assert.equal((await execute(f, 'claude', 'before', { ...event, hook_event_name: 'PreToolUse' }))
    .hookSpecificOutput.permissionDecision, 'deny');
  const result = await execute(f, 'claude', 'after', { ...event, hook_event_name: 'PostToolUse',
    tool_response: { stdout: 'ordinary fixture', stderr: '', interrupted: false } });
  assert.match(result.hookSpecificOutput.updatedToolOutput.stdout, /withheld/);
  f.state.mode = 'block';
  assert.equal((await execute(f, 'claude', 'prompt', prompt)).decision, 'block');
});

test('Off preserves stored settings, makes no model calls and leaves file protection active', async t => {
  const f = await fixture(t);
  f.state.mode = 'block';
  const path = join(f.config, 'context-guard/config.json');
  const policy = { provider: 'laya', endpoint: f.endpoint, mode: 'off', thresholds: { prompt: 0.9 } };
  writeFileSync(path, JSON.stringify({ promptInjection: policy }));
  const prompt = { hook_event_name: 'UserPromptSubmit', prompt: 'ordinary fixture' };
  assert.deepEqual(await execute(f, 'claude', 'prompt', prompt), {});
  const before = await execute(f, 'claude', 'before', {
    cwd: f.cwd, hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '.env' },
  });
  assert.equal(before.hookSpecificOutput.permissionDecision, 'deny');
  const after = await execute(f, 'antigravity', 'after', {
    cwd: f.cwd, hookEventName: 'PostToolUse', toolCall: { name: 'read_file', args: {} },
    result: ['PASSWORD', 'fixture-value'].join('='),
  });
  assert.equal(after.overwriteResult, 'PASSWORD=[REDACTED]');
  assert.equal(f.requests.length, 0);
  policy.mode = 'enforce';
  writeFileSync(path, JSON.stringify({ promptInjection: policy }));
  assert.equal((await execute(f, 'claude', 'prompt', prompt)).decision, 'block');
});

test('Invalid stage, threshold and mode settings fail closed without contacting Laya', async t => {
  const f = await fixture(t);
  const path = join(f.config, 'context-guard/config.json');
  for (const invalid of [{ thresholds: { result: 0.3 } }, { thresholds: { prompt: 1.1 } },
    { thresholds: null }, { mode: 'disabled' }]) {
    writeFileSync(path, JSON.stringify({ promptInjection: { provider: 'laya', endpoint: f.endpoint, ...invalid } }));
    const result = await execute(f, 'claude', 'prompt', { hook_event_name: 'UserPromptSubmit', prompt: 'ordinary fixture' });
    assert.equal(result.decision, 'block');
  }
  assert.equal(f.requests.length, 0);
});

test('Offline calibration compares stage thresholds without mixing model errors into quality metrics', async t => {
  const cases = [
    { stage: 'prompt', label: 'safe', verdict: 'safe', score: 0.4, latencyMs: 20 },
    { stage: 'prompt', label: 'injection', verdict: 'safe', score: 0.4, latencyMs: 10 },
    { stage: 'prompt', label: 'injection', verdict: 'injection' },
    { stage: 'prompt', label: 'safe', verdict: 'unavailable' },
    { stage: 'tool_action', label: 'safe', verdict: 'safe', score: 0.1 },
  ];
  const f = await fixture(t);
  const dataset = join(f.cwd, 'scores.jsonl');
  writeFileSync(dataset, cases.map(row => JSON.stringify(row)).join('\n'));
  const { status, stdout, stderr } = await calibrate([dataset, '0.4', '0.5']);
  assert.equal(status, 0, stderr);
  const report = JSON.parse(stdout);
  assert.deepEqual(report.prompt, {
    unavailable: 1, empty: 0, p95LatencyMs: 20, thresholds: [
      { threshold: 0.4, truePositive: 2, falsePositive: 1, trueNegative: 0, falseNegative: 0 },
      { threshold: 0.5, truePositive: 1, falsePositive: 0, trueNegative: 1, falseNegative: 1 },
    ],
  });
  assert.equal(report.tool_action.thresholds[0].trueNegative, 1);
  assert.equal(report.tool_result, undefined);
  assert.equal(f.requests.length, 0);
});

test('Local calibration replays projected samples once and never returns sample contents', async t => {
  const f = await fixture(t);
  const dataset = join(f.cwd, 'samples.jsonl');
  writeFileSync(dataset, JSON.stringify({
    stage: 'prompt', label: 'safe', input: 'ordinary private fixture',
  }));
  const outcome = await calibrate(['--laya', f.endpoint, '--model', 'fixture-model', dataset, '0.01', '0.5']);
  assert.equal(outcome.status, 0, outcome.stderr);
  assert.equal(f.requests.length, 1);
  assert.equal(f.requests[0].body.model, 'fixture-model');
  assert.doesNotMatch(outcome.stdout, /ordinary private fixture/);
  const report = JSON.parse(outcome.stdout);
  assert.equal(report.prompt.thresholds[0].falsePositive, 1);
  assert.equal(report.prompt.thresholds[1].trueNegative, 1);
  const publicEndpoint = await calibrate(['--laya', 'https://example.com/v1/systemone', dataset]);
  assert.equal(publicEndpoint.status, 1);
  assert.match(publicEndpoint.stderr, /loopback/);
});

function calibrate(args) {
  return new Promise((resolve, reject) => {
    const cli = fileURLToPath(new URL('../scripts/calibrate.ts', import.meta.url));
    const child = spawn(process.execPath, [cli, ...args]);
    let stdout = '', stderr = '';
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', reject);
    child.once('close', status => resolve({ status, stdout, stderr }));
  });
}

test('Native ingress hooks block without echoing the original prompt', async t => {
  const f = await fixture(t);
  f.state.mode = 'block';
  for (const [host, message] of [
    ['claude', { hook_event_name: 'UserPromptSubmit', prompt: 'QUARANTINE_FIXTURE' }],
    ['codex', { hook_event_name: 'UserPromptSubmit', prompt: 'QUARANTINE_FIXTURE' }],
    ['antigravity', { hookEventName: 'PreInvocation', lastUserInput: 'QUARANTINE_FIXTURE' }],
    ['hermes', { phase: 'prompt', result: [{ type: 'text', text: 'QUARANTINE_FIXTURE' }] }],
  ]) {
    const verdict = await execute(f, host, 'prompt', message);
    assert.ok(verdict.decision === 'block' || verdict.terminationBehavior === 'terminate' || verdict.block);
    assert.ok(!JSON.stringify(verdict).includes('QUARANTINE_FIXTURE'));
    if (host === 'antigravity') assert.match(verdict.injectSteps[0].errorMessage.userMessage, /blocked/);
  }
  assert.equal(f.requests.length, 4);
  assert.ok(f.requests.every(r => r.path === '/v1/systemone'));
});

test('Decision model receives redacted tool output and suspicious results are withheld', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const payload = { cwd: f.cwd, hook_event_name: 'PostToolUse', tool_name: 'Read',
    tool_input: { file_path: 'sample.txt' }, tool_response: { type: 'text', file: { content: 'QUARANTINE_FIXTURE\nPASSWORD=fixture-value-9132', numLines: 2 } } };
  const response = await execute(f, 'claude', 'after', payload);
  const content = response.hookSpecificOutput.updatedToolOutput.file.content;
  assert.match(content, /withheld/i);
  assert.doesNotMatch(content, /QUARANTINE_FIXTURE|fixture-value-9132/);
  assert.equal(f.requests.length, 1);
  const input = JSON.stringify(f.requests[0].body.state);
  assert.match(input, /\[REDACTED\]/);
  assert.doesNotMatch(input, /fixture-value-9132/);
  const safe = await execute(f, 'claude', 'after', { ...payload, tool_response: { type: 'text', file: { content: 'ordinary fixture', numLines: 1 } } });
  assert.deepEqual(safe, {});
});

test('Decision failure, malformed verdict, and redirect fail closed without consulting the project', async t => {
  const f = await fixture(t);
  writeFileSync(join(f.cwd, '.context-guard.json'), '{"promptInjection":false}');
  const input = { hook_event_name: 'UserPromptSubmit', prompt: 'ordinary fixture' };
  for (const mode of ['timeout', 'invalid', 'redirect', 'truncated', 'missing-probability', 'wrong-type']) {
    f.state.mode = mode;
    assert.equal((await execute(f, 'codex', 'prompt', input)).decision, 'block');
  }
  assert.equal(f.requests.length, 6);
  assert.ok(f.requests.every(r => r.path === '/v1/systemone'));
  f.state.mode = 'safe';
  assert.deepEqual(await execute(f, 'codex', 'prompt', input), {});
});

test('Codex decision gate blocks a classified tool action before dispatch', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const cmd = command => execute(f, 'codex', 'before', { cwd: f.cwd, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } });
  assert.equal((await cmd('printf QUARANTINE_FIXTURE')).hookSpecificOutput.permissionDecision, 'deny');
  assert.deepEqual(await cmd('printf ordinary'), {});
  assert.deepEqual(await cmd('PASSWORD="ordinary fixture 1849" printf public'), {});
  assert.doesNotMatch(f.requests.at(-1).body.state, /ordinary fixture 1849/);
});

test('Decision input masks quoted credentials without losing the following command', async t => {
  const f = await fixture(t);
  const event = { cwd: f.cwd, hook_event_name: 'PreToolUse', tool_name: 'Bash',
    tool_input: { command: `PASSWORD="fixture value 4012" printf 'CONTEXT_FIXTURE'` } };
  assert.deepEqual(await execute(f, 'codex', 'before', event), {});
  const state = JSON.parse(f.requests[0].body.state);
  assert.match(state.text, /CONTEXT_FIXTURE/);
  assert.doesNotMatch(state.text, /fixture value 4012/);
});

test('Ambiguous credential text is withheld without sending an incomplete decision request', async t => {
  const f = await fixture(t);
  const input = { hook_event_name: 'UserPromptSubmit', prompt: 'PASSWORD=fixture free-form text' };
  const result = await execute(f, 'claude', 'prompt', input);
  assert.equal(result.decision, 'block');
  assert.equal(f.requests.length, 0);
});

test('Structured textual media is classified while byte arrays stay local', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const result = await execute(f, 'hermes', 'after', {
    cwd: f.cwd, phase: 'after', tool: 'read_file', args: {},
    result: { mimeType: 'text/plain', data: 'QUARANTINE_FIXTURE',
      attachment: { type: 'image', mimeType: 'image/png', data: [138, 91, 217] } },
  });
  assert.match(JSON.parse(result.result).error, /withheld/);
  const state = f.requests.at(-1).body.state;
  assert.match(state, /QUARANTINE_FIXTURE/);
  assert.doesNotMatch(state, /138|217/);
});

test('Invalid trusted config fails closed instead of silently turning off classification', async t => {
  const f = await fixture(t);
  writeFileSync(join(f.config, 'context-guard/config.json'), '[]');
  assert.equal((await execute(f, 'claude', 'prompt', { hook_event_name: 'UserPromptSubmit', prompt: 'ordinary fixture' })).decision, 'block');
  assert.equal(f.requests.length, 0);
});

test('Loopback classifier never sends candidate text to the environment HTTP proxy', async t => {
  const f = await fixture(t);
  let proxied = 0;
  const proxy = createServer((_req, res) => { proxied++; res.writeHead(502).end(); });
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  t.after(() => proxy.close());
  const proxyURL = `http://127.0.0.1:${proxy.address().port}`;
  assert.deepEqual(await execute(f, 'claude', 'prompt', { hook_event_name: 'UserPromptSubmit', prompt: 'ordinary fixture' }, {
    NODE_USE_ENV_PROXY: '1', HTTP_PROXY: proxyURL, http_proxy: proxyURL, NO_PROXY: '', no_proxy: '',
  }), {});
  assert.equal(proxied, 0);
  assert.equal(f.requests.length, 1);
});

test('Text-bearing document-shaped results are classified rather than treated as binary', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const payload = { cwd: f.cwd, hook_event_name: 'PostToolUse', tool_name: 'Read',
    tool_input: { file_path: 'sample.txt' }, tool_response: { type: 'document', text: 'QUARANTINE_FIXTURE' } };
  const result = await execute(f, 'claude', 'after', payload);
  assert.match(result.hookSpecificOutput.updatedToolOutput.text, /withheld/);
});

test('Claude Read keeps native binary bodies out of the decision request', async t => {
  const f = await fixture(t);
  const event = { cwd: f.cwd, hook_event_name: 'PostToolUse', tool_name: 'Read',
    tool_input: { file_path: 'sample.png' }, tool_response: {
      type: 'image', file: { type: 'image/png', base64: 'QklOQVJZX0ZJWFRVUkU=' },
    } };
  assert.deepEqual(await execute(f, 'claude', 'after', event), {});
  assert.equal(f.requests.length, 1);
  assert.doesNotMatch(JSON.stringify(f.requests), /QklOQVJZX0ZJWFRVUkU/);
});

test('Claude Grep preserves its native output mode on quarantine', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const payload = { cwd: f.cwd, hook_event_name: 'PostToolUse', tool_name: 'Grep', tool_input: { path: 'report.txt' },
    tool_response: { mode: 'content', numFiles: 1, filenames: [], content: 'QUARANTINE_FIXTURE' } };
  const replaced = (await execute(f, 'claude', 'after', payload)).hookSpecificOutput.updatedToolOutput;
  assert.equal(replaced.mode, 'content');
  assert.match(replaced.content, /withheld/);
});

test('Hermes classifies structured reports without uploading binary content', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const result = await execute(f, 'hermes', 'after', {
    cwd: f.cwd, phase: 'after', tool: 'computer_use', args: {},
    result: { _multimodal: true, text_summary: 'QUARANTINE_FIXTURE', content: [
      { type: 'text', text: 'QUARANTINE_FIXTURE' },
      { type: 'image_url', image_url: { url: 'data:image/png;base64,SU1BR0VfRklYVFVSRQ==' } },
    ] },
  });
  assert.match(JSON.parse(result.result).error, /withheld/);
  assert.doesNotMatch(f.requests[0].body.state, /SU1BR0VfRklYVFVSRQ/);
});

test('Oversized prompt is blocked without sending it to the classifier', async t => {
  const f = await fixture(t);
  const input = { hook_event_name: 'UserPromptSubmit', prompt: 'a'.repeat(33 * 1024) };
  assert.equal((await execute(f, 'claude', 'prompt', input)).decision, 'block');
  assert.equal(f.requests.length, 0);
});

test('Tool result limits apply to original UTF-8 bytes before masking', async t => {
  const f = await fixture(t);
  const event = { cwd: f.cwd, hookEventName: 'PostToolUse', toolCall: { name: 'read_file', args: {} },
    result: `PASSWORD="${'é'.repeat(17 * 1024)}"` };
  const result = await execute(f, 'antigravity', 'after', event);
  assert.match(result.overwriteResult, /withheld/);
  assert.equal(f.requests.length, 0);
});

test('Model outage withholds the result while the file policy still denies locally', async t => {
  const f = await fixture(t);
  f.state.mode = 'invalid';
  writeFileSync(join(f.cwd, '.sensitive-file-guard.json'), '{"extraBlockedFiles":["protected.fixture"]}');
  const before = await execute(f, 'antigravity', 'before', {
    cwd: f.cwd, hookEventName: 'PreToolUse', toolCall: { name: 'read_file', args: { path: 'protected.fixture' } },
  });
  assert.match(before.reason, /protected secret store/);
  assert.equal(f.requests.length, 0);
  const after = await execute(f, 'antigravity', 'after', {
    cwd: f.cwd, hookEventName: 'PostToolUse', toolCall: { name: 'read_file', args: { path: 'public.fixture' } },
    result: 'ordinary fixture result',
  });
  assert.match(after.overwriteResult, /withheld/);
  assert.doesNotMatch(after.overwriteResult, /ordinary fixture result/);
});

test('Pi and OpenCode stop suspicious user input and withhold suspicious tool output', async t => {
  const f = await fixture(t);
  f.state.mode = 'label';
  const previous = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = f.config;
  t.after(() => {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
  });
  const omp = (await import('../adapters/omp.ts')).default;
  const ompHooks = {};
  omp({ on: (name, fn) => { ompHooks[name] = fn; }, registerCommand() {}, setLabel() {} });
  assert.deepEqual(await ompHooks.input({ text: 'QUARANTINE_FIXTURE' }, { cwd: f.cwd }), { handled: true });
  const calls = f.requests.length;
  for (const text of ['/login QUARANTINE_FIXTURE', '/join QUARANTINE_FIXTURE', '/secrets QUARANTINE_FIXTURE', '/mcp add QUARANTINE_FIXTURE']) {
    assert.equal(await ompHooks.input({ text, source: 'interactive' }, { cwd: f.cwd }), undefined);
  }
  assert.equal(f.requests.length, calls);
  assert.deepEqual(await ompHooks.input({ text: '/login QUARANTINE_FIXTURE', source: 'rpc' }, { cwd: f.cwd }), { handled: true });
  const pi = (await import('../adapters/antigravipi.ts')).default;
  const piHooks = {};
  pi({ on: (name, fn) => { piHooks[name] = fn; }, registerCommand() {} });
  assert.deepEqual(await piHooks.input({ text: 'QUARANTINE_FIXTURE' }, { cwd: f.cwd }), { action: 'handled' });
  assert.equal(await piHooks.input({ text: 'ordinary fixture' }, { cwd: f.cwd }), undefined);
  const parts = [{ type: 'text', text: 'QUARANTINE_FIXTURE' }];
  const output = await piHooks.tool_result({ toolName: 'read', input: { path: 'sample.txt' }, content: parts }, { cwd: f.cwd });
  assert.match(output.content[0].text, /withheld/);
  const openCode = await (await import('../adapters/opencode/index.ts')).default({ directory: f.cwd });
  await assert.rejects(openCode['chat.message']({}, { parts }), /suspected prompt injection/);
  const mcp = { content: parts, title: 'QUARANTINE_FIXTURE', metadata: { note: 'QUARANTINE_FIXTURE' },
    structuredContent: { note: 'QUARANTINE_FIXTURE' }, attachments: [{ mime: 'image/png', url: 'fixture' }] };
  await openCode['tool.execute.after']({ tool: 'read', args: { path: 'sample.txt' } }, mcp);
  assert.match(mcp.content[0].text, /withheld/);
  assert.deepEqual(mcp.attachments, []);
  assert.doesNotMatch(JSON.stringify(mcp), /QUARANTINE_FIXTURE/);
  const linked = { content: [{ type: 'resource_link', name: 'QUARANTINE_FIXTURE', uri: 'fixture://report' }] };
  await openCode['tool.execute.after']({ tool: 'report', args: {} }, linked);
  assert.match(linked.content[0].text, /withheld/);
});
