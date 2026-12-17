import { blockReason, configPaths, createGuard, prepareCall } from '../src/guard.ts';
import { cloakText } from '../src/redact.ts';
import { actionText, createDecisionGuard, promptText, resultWithheld } from '../src/decision.ts';
import { pathContexts } from '../src/path-context.ts';

interface Context {
  cwd: string;
  hasUI?: boolean;
  ui?: { notify(message: string, level: 'warning' | 'info'): void };
}
interface Call {
  toolCallId?: string;
  toolName: string;
  input: unknown;
}
interface Part {
  type: string;
  text?: string;
}
interface Result extends Call {
  content: Part[];
}
export interface PiEvents {
  on(name: 'session_start', handler: (event: unknown, ctx: Context) => void): void;
  on(name: 'input', handler: (event: { text: string; source?: string }, ctx: Context) =>
    Promise<{ action: 'handled' } | { handled: true } | undefined>): void;
  on(name: 'tool_call', handler: (event: Call, ctx: Context) => Promise<{ block: true; reason: string } | undefined>): void;
  on(name: 'tool_result', handler: (event: Result, ctx: Context) => Promise<{ content: Part[] } | undefined>): void;
  registerCommand(name: string, options: { description: string; handler: (args: string, ctx: Context) => Promise<void> }): void;
}

export function installPiGuard(pi: PiEvents, host: 'omp' | 'pi') {
  let cwd = process.cwd();
  let guard = createGuard(host, cwd);
  let decision = createDecisionGuard();
  const snapshots = pathContexts();
  function forWorkspace(ctx: Context, reload = false) {
    if (reload || cwd !== ctx.cwd) {
      cwd = ctx.cwd;
      guard = createGuard(host, cwd);
      if (reload) decision = createDecisionGuard();
    }
    return guard;
  }
  pi.on('session_start', (_event, ctx) => {
    snapshots.clear();
    forWorkspace(ctx, true);
  });
  pi.on('input', async (event, ctx) => {
    if (!decision.enabled) return;
    // omp dispatches its native credential commands after the interactive input hook.
    if (host === 'omp' && event.source === 'interactive' &&
        /^\/(?:login|join|secrets|mcp)(?:[\s:]|$)/.test(event.text.trimStart())) return;
    const reason = await decision.inspect('prompt', promptText(event.text));
    if (!reason) return;
    if (ctx.hasUI) ctx.ui?.notify(reason, 'warning');
    return host === 'omp' ? { handled: true } : { action: 'handled' };
  });
  pi.on('tool_call', async (event, ctx) => {
    const call = prepareCall(host, ctx.cwd, event.toolName, event.input);
    const policy = forWorkspace(ctx);
    const reason = await policy.blocks(call) ? blockReason
      : decision.enabled ? await decision.inspect('tool_action', actionText(event.toolName, call)) : undefined;
    if (!reason) {
      if (event.toolCallId && await policy.aggressive(call)) snapshots.remember(event.toolCallId);
      return;
    }
    if (ctx.hasUI) ctx.ui?.notify(reason, 'warning');
    return { block: true, reason };
  });
  pi.on('tool_result', async (event, ctx) => {
    const policy = forWorkspace(ctx);
    const snapshot = snapshots.take(event.toolCallId);
    if (!snapshot && !policy.enabled && !decision.enabled) return;
    const aggressive = snapshot || await policy.aggressive(prepareCall(host, ctx.cwd, event.toolName, event.input));
    if (decision.enabled && await decision.inspect('tool_result', promptText(event.content, aggressive))) {
      if (ctx.hasUI) ctx.ui?.notify(resultWithheld, 'warning');
      return { content: [{ type: 'text', text: resultWithheld }] };
    }
    let content: Part[] | undefined;
    for (const [i, part] of event.content.entries()) {
      if (part.type !== 'text' || typeof part.text !== 'string') continue;
      const text = cloakText(part.text, aggressive);
      if (text !== part.text) {
        content ??= event.content.slice();
        content[i] = { ...part, text };
      }
    }
    if (content === undefined) return;
    if (ctx.hasUI) ctx.ui?.notify(`Cloaked sensitive data in ${event.toolName} output`, 'warning');
    return { content };
  });
  pi.registerCommand('context-guard-status', {
    description: 'Show ContextGuard status and reload configuration',
    async handler(_args, ctx) {
      const policy = forWorkspace(ctx, true);
      ctx.ui?.notify(`ContextGuard: file protection ${policy.enabled ? 'active' : 'disabled'}. ` +
        `Decision policy: ${decision.status}. ` +
        `Command scanning: ${policy.blockCommands ? 'enabled' : 'disabled'}. ` +
        `Blocked basenames: ${policy.strictFiles.join(', ')} (plus directory-specific stores). ` +
        `Config: ${configPaths(host, ctx.cwd).join(', ')}`, 'info');
    },
  });
}
