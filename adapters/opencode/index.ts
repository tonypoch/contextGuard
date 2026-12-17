import { blockReason, createGuard, prepareCall } from '../../src/guard.ts';
import { cloakText, cloakValue } from '../../src/redact.ts';
import { actionText, createDecisionGuard, promptText, resultText, resultWithheld } from '../../src/decision.ts';
import { pathContexts } from '../../src/path-context.ts';

interface ToolResult {
  title?: string;
  metadata?: unknown;
  output?: string;
  content?: { type: string; text?: string; resource?: { text?: string } }[];
  structuredContent?: unknown;
  attachments?: unknown[];
}

interface ToolEvent {
  tool: string;
  sessionID?: string;
  callID?: string;
}

function callKey({ sessionID, callID }: ToolEvent) {
  return sessionID && callID ? JSON.stringify([sessionID, callID]) : undefined;
}

export default async function contextGuard({ directory }: { directory: string }) {
  const guard = createGuard('opencode', directory);
  const decision = createDecisionGuard();
  const snapshots = pathContexts();
  return {
    'chat.message': async (_: unknown, { parts }: { parts: unknown[] }) => {
      if (!decision.enabled) return;
      const reason = await decision.inspect('prompt', promptText(parts));
      if (reason) throw new Error(reason);
    },
    'tool.execute.before': async (event: ToolEvent, { args }: { args: unknown }) => {
      const call = prepareCall('opencode', directory, event.tool, args);
      if (await guard.blocks(call)) throw new Error(blockReason);
      const reason = decision.enabled ? await decision.inspect('tool_action', actionText(event.tool, call)) : undefined;
      if (reason) throw new Error(reason);
      const key = callKey(event);
      if (key !== undefined && await guard.aggressive(call)) snapshots.remember(key);
    },
    'tool.execute.after': async (event: ToolEvent & { args: unknown }, output?: ToolResult) => {
      const snapshot = snapshots.take(callKey(event));
      if ((!snapshot && !guard.enabled && !decision.enabled) || output === undefined) return;
      const aggressive = snapshot || await guard.aggressive(prepareCall('opencode', directory, event.tool, event.args));
      if (decision.enabled) {
        const { title, metadata, output: text, content, structuredContent } = output;
        if (await decision.inspect('tool_result', resultText([title, metadata, text, content, structuredContent], aggressive))) {
          if (output.title !== undefined) output.title = resultWithheld;
          if (output.metadata !== undefined) output.metadata = {};
          if (output.output !== undefined) output.output = resultWithheld;
          if (output.content !== undefined) output.content = [{ type: 'text', text: resultWithheld }];
          if (output.structuredContent !== undefined) output.structuredContent = { error: resultWithheld };
          if (output.attachments !== undefined) output.attachments = [];
          return;
        }
      }
      if (typeof output.title === 'string') output.title = cloakText(output.title, aggressive);
      if (output.metadata !== undefined) output.metadata = cloakValue(output.metadata, aggressive);
      if (typeof output.output === 'string') output.output = cloakText(output.output, aggressive);
      for (const block of output.content ?? []) {
        if (block.type === 'text' && typeof block.text === 'string') block.text = cloakText(block.text, aggressive);
        if (block.type === 'resource' && typeof block.resource?.text === 'string') {
          block.resource.text = cloakText(block.resource.text, aggressive);
        }
      }
      if (output.structuredContent !== undefined) output.structuredContent = cloakValue(output.structuredContent, aggressive);
    },
  };
}
