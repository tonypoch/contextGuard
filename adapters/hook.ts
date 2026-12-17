import { blockReason, createGuard, prepareCall, record, stringArg, type Host } from '../src/guard.ts';
import { cloakText, cloakValue } from '../src/redact.ts';
import { actionText, createDecisionGuard, decisionUnavailable, promptText, resultText, resultWithheld } from '../src/decision.ts';
import { rememberPath, takePath } from '../src/path-context.ts';

type Phase = 'prompt' | 'before' | 'after';

function stopResult() {
  return { continue: false, stopReason: 'ContextGuard: tool result could not be safely replaced; stopping this turn.' };
}

// Construct replacements from known schemas, never from untrusted object keys.
function quarantineClaude(tool: string, value: unknown): unknown | undefined {
  if (tool.startsWith('mcp__')) return resultWithheld;
  const response = record(value);
  if (tool === 'Bash' && typeof response.stdout === 'string' && typeof response.stderr === 'string' &&
      typeof response.interrupted === 'boolean') {
    return { stdout: resultWithheld, stderr: '', interrupted: false, isImage: false };
  }
  if (tool === 'Read') {
    const file = record(response.file);
    if (typeof file.content === 'string') {
      const replacement: Record<string, unknown> = { content: resultWithheld };
      for (const key of ['numLines', 'startLine', 'totalLines']) {
        if (typeof file[key] === 'number') replacement[key] = 0;
      }
      if (typeof file.filePath === 'string') replacement.filePath = '';
      return { ...(response.type === 'text' ? { type: 'text' } : {}), file: replacement };
    }
    if (response.type === 'document' && typeof response.text === 'string') {
      return { type: 'document', text: resultWithheld };
    }
  }
  if (tool === 'Grep' && typeof response.numFiles === 'number' && Array.isArray(response.filenames)) {
    const mode = ['content', 'files_with_matches', 'count'].includes(String(response.mode)) ? response.mode : 'content';
    return { mode, numFiles: 0, filenames: [], content: resultWithheld };
  }
  if (tool === 'REPL' && typeof response.code === 'string' &&
      typeof response.stdout === 'string' && typeof response.stderr === 'string') {
    return { code: '', stdout: '', stderr: '', result: resultWithheld, toolsUsed: [],
      images: [], documents: [], imagePagesFailed: [] };
  }
  return undefined;
}

function denyPrompt(host: Host, reason: string) {
  if (host === 'antigravity') return { terminationBehavior: 'terminate', injectSteps: [{ errorMessage: { userMessage: reason } }] };
  if (host === 'hermes') return { block: true, reason };
  return { decision: 'block', reason };
}

function deny(host: Host, reason: string) {
  if (host === 'antigravity') return { decision: 'deny', reason };
  if (host === 'hermes') return { block: true, reason };
  return { hookSpecificOutput: {
    hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason,
  } };
}

async function run(host: Host, phase: Phase, payload: Record<string, unknown>) {
  const antigravity = host === 'antigravity';
  const hermes = host === 'hermes';
  const event = stringArg(payload, antigravity ? 'hookEventName' : hermes ? 'phase' : 'hook_event_name');
  const expected = hermes ? phase
    : phase === 'prompt' ? (antigravity ? 'PreInvocation' : 'UserPromptSubmit')
    : phase === 'before' ? 'PreToolUse' : 'PostToolUse';
  if (event !== expected && !(host === 'claude' &&
      ((phase === 'prompt' && event === 'UserPromptExpansion') ||
       (phase === 'before' && event === 'PreSkillShellCommand')))) throw new Error('Unexpected hook event');
  if (phase === 'after' && host === 'codex') return {};

  const decision = createDecisionGuard();
  if (phase === 'prompt') {
    if (!decision.enabled) return {};
    const prompt = payload[antigravity ? 'lastUserInput' : hermes ? 'result' : 'prompt'];
    if (typeof prompt !== 'string' && !Array.isArray(prompt)) return denyPrompt(host, decisionUnavailable);
    const reason = await decision.inspect('prompt', promptText(prompt));
    return reason ? denyPrompt(host, reason) : {};
  }

  const toolCall = antigravity ? record(payload.toolCall) : payload;
  let tool = stringArg(toolCall, antigravity ? 'name' : hermes ? 'tool' : 'tool_name');
  if (tool === undefined) throw new Error('Missing tool name');
  let args = toolCall[antigravity || hermes ? 'args' : 'tool_input'];
  if (antigravity && tool === 'call_mcp_tool') {
    const envelope = record(args);
    tool = stringArg(envelope, 'ToolName') ?? tool;
    args = envelope.Arguments;
    if (typeof args === 'string') {
      args = JSON.parse(args);
    }
  }
  const cwd = stringArg(payload, 'cwd') ?? process.cwd();
  const workspace = host === 'codex' ? stringArg(payload, 'workspace_cwd') ?? process.cwd() : cwd;
  const guard = createGuard(host, workspace);
  const call = prepareCall(host, cwd, tool, args);
  const sessionId = stringArg(payload, antigravity ? 'sessionId' : 'session_id') ?? cwd;
  const callId = antigravity ? stringArg(toolCall, 'id', 'toolCallId') ?? stringArg(payload, 'toolCallId')
    : stringArg(payload, 'tool_use_id', 'tool_call_id');
  const track = callId !== undefined && host !== 'codex' && event !== 'PreSkillShellCommand';
  if (phase === 'before') {
    if (await guard.blocks(call)) return deny(host, blockReason);
    const reason = decision.enabled ? await decision.inspect('tool_action', actionText(tool, call)) : undefined;
    if (reason) return deny(host, reason);
    if (track && await guard.aggressive(call)) await rememberPath(host, sessionId, callId);
    return {};
  }
  const snapshot = track && await takePath(host, sessionId, callId);
  if (!snapshot && !guard.enabled && !decision.enabled) return {};

  const aggressive = snapshot || await guard.aggressive(call);
  if (antigravity) {
    const raw = payload.result;
    if (typeof raw !== 'string') return {};
    const result = decision.enabled && await decision.inspect('tool_result', resultText(raw, aggressive))
      ? resultWithheld : cloakText(raw, aggressive);
    return result === raw ? {} : { overwriteResult: result };
  }
  if (hermes) {
    const raw = payload.result;
    if (typeof raw !== 'string' && (raw === null || typeof raw !== 'object')) return {};
    let decoded: unknown = raw;
    let isJson = typeof raw !== 'string';
    if (typeof raw === 'string') {
      try {
        decoded = JSON.parse(raw, (_key, value, { source } = { source: "" }) =>
          typeof value === 'number' ? JSON.rawJSON(source) : value);
        isJson = true;
      } catch {
        // Some Hermes tools return plain text.
      }
    }
    if (decision.enabled && await decision.inspect('tool_result', resultText(decoded, aggressive))) {
      return { result: JSON.stringify({ error: resultWithheld }) };
    }
    const masked = cloakValue(decoded, aggressive);
    if (masked === decoded) return {};
    return { result: isJson ? JSON.stringify(masked) : masked };
  }

  const raw = payload.tool_response;
  let candidate = raw;
  if (tool === 'Bash' && record(raw).isImage === true) {
    const { stdout: _binary, ...rest } = record(raw);
    candidate = rest;
  }
  if (decision.enabled && await decision.inspect('tool_result', resultText(candidate, aggressive))) {
    const updatedToolOutput = quarantineClaude(tool, raw);
    if (updatedToolOutput === undefined) return stopResult();
    return { hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput } };
  }
  const masked = cloakValue(raw, aggressive);
  return masked === raw ? {} : { hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: masked } };
}

const host = process.argv[2];
const phase = process.argv[3];
if ((host !== 'claude' && host !== 'codex' && host !== 'antigravity' && host !== 'hermes') ||
    (phase !== 'prompt' && phase !== 'before' && phase !== 'after')) {
  process.stderr.write('Usage: node adapters/hook.ts claude|codex|antigravity|hermes prompt|before|after\n');
  process.exitCode = 1;
} else {
  try {
    process.stdin.setEncoding('utf8');
    let input = '';
    let bytes = 0;
    for await (const chunk of process.stdin) {
      bytes += Buffer.byteLength(chunk);
      if (bytes <= 8 * 1024 * 1024) input += chunk;
    }
    if (bytes > 8 * 1024 * 1024) throw new Error('Hook input too large');
    const result = await run(host, phase, record(JSON.parse(input)));
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch {
    // Never echo raw tool input, result, or parse errors back to the agent.
    const reason = 'ContextGuard: policy check failed; tool call blocked.';
    if (phase === 'prompt') process.stdout.write(`${JSON.stringify(denyPrompt(host, decisionUnavailable))}\n`);
    else if (phase === 'before') process.stdout.write(`${JSON.stringify(deny(host, reason))}\n`);
    else if (host === 'antigravity') process.stdout.write(`${JSON.stringify({ overwriteResult: resultWithheld })}\n`);
    else if (host === 'claude' && phase === 'after') process.stdout.write(`${JSON.stringify(stopResult())}\n`);
    else {
      process.stderr.write('ContextGuard: could not process hook payload.\n');
      process.exitCode = 1;
    }
  }
}
