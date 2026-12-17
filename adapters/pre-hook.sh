#!/bin/sh
# Run from a trusted absolute path. Buffer stdout so a failed Node process
# cannot leave partial JSON before the host's denial response.
node_bin=$1
host=$2
phase=${3:-before}
case "$host:$phase" in
  antigravity:before) denial='{"decision":"deny","reason":"ContextGuard: policy check failed; tool call blocked."}' ;;
  codex:before) denial='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"ContextGuard: policy check failed; tool call blocked."}}' ;;
  antigravity:prompt) denial='{"terminationBehavior":"terminate","injectSteps":[{"errorMessage":{"userMessage":"ContextGuard: decision check unavailable; content withheld."}}]}' ;;
  codex:prompt) denial='{"decision":"block","reason":"ContextGuard: decision check unavailable; content withheld."}' ;;
  claude:after) denial='{"continue":false,"stopReason":"ContextGuard: tool result could not be safely replaced; stopping this turn."}' ;;
  *) exit 2 ;;
esac

case "$node_bin" in
  /*)
    if output=$("$node_bin" "${0%/*}/hook.ts" "$host" "$phase" 2>/dev/null) && [ -n "$output" ]; then
      printf '%s\n' "$output"
      exit 0
    fi
    ;;
esac
printf '%s\n' "$denial"
