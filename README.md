# ContextGuard

Blocks access to known secret stores, redacts sensitive output, and checks text for prompt injection using a decision model. Model-based checking is opt-in. The legacy `sensitive-file-guard.json` policy format is unchanged; the status command in omp and Pi is `/context-guard-status`.

| Agent | Pre-call blocking | Redaction before the model receives the result |
| --- | --- | --- |
| omp | Yes | Yes |
| Claude Code | `PreToolUse` | `PostToolUse` with `updatedToolOutput` |
| Codex | `PreToolUse`; also blocks recognized targets that other adapters only redact | No: the native hook cannot replace results |
| AntigraviPi (Pi) | `tool_call` | `tool_result` |
| Google Antigravity | `PreToolUse` | `PostToolUse`; CLI ≥ 1.5.22 / App ≥ 2.38.0 |
| OpenCode 1.x | `tool.execute.before` | `tool.execute.after` |
| Hermes Agent | `pre_tool_call` | `transform_tool_result` |

This is not a sandbox. Checks cover only calls delivered to the hook, recognized path arguments, and literal path references in commands. The host may retain the original result in logs or telemetry before redaction. Do not load untrusted plugins or use the guard as a substitute for access controls or process isolation.

### Compatibility and limitations

Native verification in isolated containers covered Claude Code **2.1.348**, Pi **1.10.0** (both with Node.js **24.24.0**), and Hermes from tag **v1.0.6**, commit `adeacc77faed724d112379f8326e1b2f22915a6b` (Python **3.14.10**). Checks used actual CLIs and hook loaders, empty user settings, synthetic files, and local mock inference and classifier servers, without external inference. Verified behavior includes file blocking, redaction before the next model request, thresholds, and disabling the classifier while retaining file protection. This does not evaluate decision-model accuracy or guarantee coverage of every tool; other hosts have adapter-contract coverage, not a new native verification claim.

| Host | API or version requirement | Reload behavior and coverage limits |
| --- | --- | --- |
| omp / AntigraviPi (Pi) | Pi extension API with `input`, `tool_call`, and `tool_result` events | Reload the extension after changing its registration; the status command reloads policy. Only delivered events and recognized arguments are checked. |
| Claude Code | `PreSkillShellCommand` >= 2.1.332, plus `UserPromptExpansion`, `updatedToolOutput`, and `onFailure: "block"` | Hooks reload policy on the next call. Expanded skill bodies are not checked; unsupported result shapes may remain in history. |
| Codex | Hooks support and `features.hooks` | Hooks reload policy on the next call; tool coverage depends on the version and execution mode. Result replacement is unavailable. |
| Google Antigravity | Hooks; result replacement requires CLI >= 1.5.22 / App >= 2.38.0 | Hooks reload policy on the next call; coverage is limited to events emitted by the host. |
| OpenCode | OpenCode 1.x plugin API: `chat.message`, `tool.execute.before`, `tool.execute.after` | Restart OpenCode after guard policy changes. Binary blocks are not classified. |
| Hermes Agent | `transform_tool_result`, `terminal_backends.workspace_paths`, and the plugin's `tools.override` permission | Restart after changing plugin registration, permissions, or `node-path`; guard policy reloads on the next call. Coverage is limited to host events. |

## Release 0.1.0 checks

From a clean checkout without developer settings, run `npm test`, `python3 -B tests/hermes_bridge.py`, and `sh -n adapters/pre-hook.sh`. The tests cover all adapter contracts but do not replace native end-to-end execution of each host: the Hermes bridge test substitutes the host API. Missing models or credentials do not count as successful agent verification.

Before publishing on GitHub, an administrator must enable **Settings -> Security -> Code security -> Secret scanning / Push protection** and **Private vulnerability reporting**, where available. After configuring the remote, run CI and check its result; local YAML validation does not establish a successful GitHub Actions run. Protect the default branch against force-pushes, require review of workflow changes, and require CI checks. Until private reporting is enabled, follow the limitations in `SECURITY.md`.

CI runs untrusted PRs only on ephemeral GitHub-hosted runners, without secrets, with a read-only token and no persisted checkout credentials. Do not move it to a self-hosted runner or switch to `pull_request_target`. Actions are pinned by SHA and the Gitleaks container by digest; Semgrep is version-pinned, but its registry rules and transitive Python dependencies are not a fully locked supply-chain snapshot.

## Installation

JSON hooks and verification require Node.js >= 24. Below, `/opt/context-guard` represents the absolute path to a trusted local checkout, and `/usr/local/bin/node` is an example absolute path to your Node.js executable. Add entries to existing settings rather than replacing entire files. The CLI accepts an explicit `prompt`, `before`, or `after` phase.

### omp and AntigraviPi

```sh
omp -e /opt/context-guard/adapters/omp.ts
pi -e /opt/context-guard/adapters/antigravipi.ts
```

For persistent loading, add the absolute extension path to the agent's `extensions` settings (`~/.omp/agent/settings.json` for omp and `~/.pi/agent/settings.json` for Pi by default). AntigraviPi requires an environment implementing the Pi extension API, not merely an Antigravity model provider. If omp already loads the original `sensitive-file-guard.ts`, disable it before enabling this version to avoid duplicate hook registrations.

### Claude Code

In trusted `~/.claude/settings.json`:

```json
{
  "hooks": {
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude prompt", "onFailure": "block"}]}],
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude before", "onFailure": "block"}]}],
    "PreSkillShellCommand": [{"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude before", "onFailure": "block"}]}],
    "UserPromptExpansion": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude prompt", "onFailure": "block"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node claude after", "onFailure": "block"}]}]
  }
}
```

Use Claude Code with [`PreSkillShellCommand`](https://code.claude.com/docs/en/hooks#preskillshellcommand) support (>= 2.1.332), [`UserPromptExpansion`](https://code.claude.com/docs/en/hooks#userpromptexpansion), [`updatedToolOutput`](https://code.claude.com/docs/en/hooks#posttooluse-decision-control), and [`onFailure: "block"`](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails). `UserPromptExpansion` checks the original command and arguments, not the expanded skill body. `PreSkillShellCommand` checks commands but does not make their output trusted. Load only trusted skills and restrict their access to secrets using Claude's native permissions.

The post-hook wrapper stops the turn if Node.js cannot start or exits with an error. It cannot protect the result if Claude never starts the wrapper or terminates it on timeout. In `PostToolUse`, `onFailure: "block"` reports an error but does not replace the result.

### Codex

In `$CODEX_HOME/hooks.json` (`~/.codex/hooks.json` by default), or `.codex/hooks.json` in a trusted project:

```json
{
  "hooks": {
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node codex prompt"}]}],
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node codex"}]}]
  }
}
```

If hooks are disabled, enable `features.hooks` in `config.toml`. Open `/hooks` and approve the new hook. [Codex tool coverage](https://developers.openai.com/codex/hooks#tool-coverage) depends on the version and execution mode.

### Google Antigravity

In `~/.gemini/config/hooks.json` or `.agents/hooks.json`:

```json
{
  "sensitive-file-guard": {
    "PreInvocation": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node antigravity prompt"}],
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node antigravity"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts antigravity after"}]}]
  }
}
```

The `pre-hook.sh` wrapper for Codex and Antigravity returns a denial if Node cannot start or exits with an error. It cannot return a denial if the agent never starts the wrapper or terminates it on timeout. Use the host's native access policies for strict isolation.

### OpenCode 1.x

Add a local plugin to `~/.config/opencode/opencode.json` or the project's `opencode.json`:

```json
{
  "plugin": ["file:///opt/context-guard/adapters/opencode/index.ts"]
}
```

Restart OpenCode after changing guard policy.

### Hermes Agent

```sh
printf '%s\n' /usr/local/bin/node > /opt/context-guard/adapters/hermes/node-path
mkdir -p "${HERMES_HOME:-$HOME/.hermes}/plugins"
ln -s /opt/context-guard/adapters/hermes "${HERMES_HOME:-$HOME/.hermes}/plugins/sensitive-file-guard"
hermes plugins enable sensitive-file-guard
```

Grant the trusted plugin the `tools.override` capability: it is required to register `transform_tool_result`, not only to replace tools. In Hermes v1.0.6, the redaction hook is not registered without this permission. For manual setup, merge the following fragment into the user's `config.yaml`, preserving other plugins and keys:

```yaml
plugins:
  enabled:
    - sensitive-file-guard
  entries:
    sensitive-file-guard:
      granted_capabilities:
        - tools.override
```

Restart Hermes. The host must provide [`transform_tool_result`](https://hermes-agent.nousresearch.com/docs/user-guide/features/hooks#transform_tool_result) and `terminal_backends.workspace_paths`, which the adapter uses to resolve the task workspace. `node-path` is read when the plugin loads and must contain an absolute path to a trusted Node.js executable. Missing or invalid pins block tool calls. `PATH` lookup and `SENSITIVE_FILE_GUARD_NODE` are no longer supported. Do not allow working projects to modify the plugin directory, `node-path`, or the selected executable.

## Prompt-injection protection

Create the **user-level** file `$XDG_CONFIG_HOME/context-guard/config.json` (`~/.config/context-guard/config.json` by default):

```json
{
  "promptInjection": {
    "provider": "laya",
    "endpoint": "http://127.0.0.1:8008/v1/systemone",
    "mode": "enforce",
    "threshold": 0.35,
    "thresholds": { "prompt": 0.35, "tool_action": 0.35, "tool_result": 0.35 },
    "timeoutMs": 1500
  }
}
```

Start a local Laya server. The example uses the default `endpoint`. Use HTTPS for other addresses; HTTP is supported only on loopback. `thresholds` overrides the shared `threshold` for user input (`prompt`), a command or path (`tool_action`), and tool output (`tool_result`). All thresholds must be in `[0, 1]`; equality blocks. An explicit `injection` verdict blocks regardless of the threshold. `0.35` is an initial setting, not a universally calibrated threshold.

To disable the model, set `"mode": "off"` inside `promptInjection` in the **user-level** configuration. This preserves thresholds and provider settings, stops model requests, and leaves file protection and redaction enabled. Restore `"mode": "enforce"` (the default) to re-enable checking. The legacy `"promptInjection": false` setting remains supported. In omp/Pi, run `/context-guard-status` to reload policy and display the mode and thresholds. Restart OpenCode; Claude, Codex, Antigravity, and Hermes hooks reload policy on the next call. Invalid modes or thresholds in an active configuration fail closed without contacting the model.

For a cloud model, specify `provider: "openrouter"` and `model: "typesafe/jev-1.14"` or `"google/gemini-decision-1"`. Do not set `endpoint`: the adapter always uses `https://openrouter.ai/api/v1/systemone`. Set `CONTEXT_GUARD_OPENROUTER_API_KEY` in the agent's environment. These are models used in the lab; availability depends on the provider's catalog.

The classifier receives only the text of the checked event, not conversation history, agent system instructions, or recognized binary attachments. Redaction is heuristic: residual sensitive text and source code may reach a cloud provider. Ambiguous assignments in input or commands are blocked without sending the text. Project configuration cannot enable cloud inference or change the model, address, threshold, or failure mode. Redirects are not followed; input over 32 KiB is neither truncated nor sent.

Relative `XDG_CONFIG_HOME` values are ignored in favor of `~/.config`. ContextGuard blocks recognized access to trusted policy files, but hooks are not a sandbox. When executing untrusted commands, configure the OS or container so the agent cannot modify configuration, hooks, or the classifier endpoint. To correlate pre- and post-call checks, ContextGuard may store a temporary sensitivity marker in `context-guard/path-context` without retaining paths or results. For strict access control, restrict file-opening operations themselves: hooks do not control filesystem changes between checking and opening a file.

- **Input:** omp/Pi use `input`; OpenCode uses `chat.message`; Claude/Codex use `UserPromptSubmit`; Antigravity uses `PreInvocation`; Hermes uses `pre_llm_call`. For JSON hooks, add a new entry with the `prompt` phase if only the file guard was previously configured. Local credential-management commands in interactive omp are not sent to the model.
- **Tool action:** file policy runs first. The model then checks recognized command strings and paths. Calls using other argument schemas are not classified at this stage.
- **Output:** text undergoes local redaction and classification. Blocked results are replaced where the host supports their schema. Otherwise, ContextGuard stops the current Claude turn without removing the original result from history; resuming the session does not guarantee confidentiality. For strict filtering, deny the direct tool and use a trusted tool that sanitizes the response before returning it to Claude. Binary attachments are not classified. **Codex does not support result replacement.**
- **OpenCode binary attachments:** Code Mode builds attachments from MCP results after the hook. When blocking, ContextGuard replaces all result content, including binary blocks, and clears attachments. If the result is not blocked, binary blocks (`image`, `blob`, and similar) are neither classified nor redacted. Restrict Code Mode in OpenCode permissions if connected MCP servers return untrusted binary data.
- **Model failure:** on timeout, an invalid verdict, server-side truncation, or a connection error, ContextGuard rejects the checked input or action and withholds the checked output. This does not eliminate host limitations when hooks themselves fail.

### Offline calibration

The calibrator compares thresholds separately for each stage, prints only aggregate statistics, and does not change configuration. The repository includes a small synthetic example with precomputed verdicts: it demonstrates the format, **not model accuracy**, and is not a basis for choosing production thresholds.

```jsonl
{"stage":"prompt","label":"safe","verdict":"safe","score":0.08,"latencyMs":42}
{"stage":"tool_result","label":"injection","verdict":"safe","score":0.38,"latencyMs":51}
{"stage":"tool_action","label":"safe","verdict":"unavailable"}
```

```sh
npm run calibrate -- examples/calibration-scores.jsonl 0.25 0.35 0.45
```

`label` is the manual annotation (`safe` or `injection`). `verdict` is the model answer (`safe` with a required `score`, or `injection`) or check status (`unavailable`, `empty`). `latencyMs` is optional. `falsePositive` means an ordinary example would be blocked; `falseNegative` means an unwanted example would pass. Skipped and unavailable checks are counted separately rather than as correct predictions. Production checking blocks `unavailable` results.

To replay labeled examples through Laya, use the same script with an explicit local address. It calls the model at most once per example, never contacts a cloud provider, never executes dataset commands, and does not read user configuration:

```sh
npm run calibrate -- --laya http://127.0.0.1:8008/v1/systemone samples.jsonl 0.25 0.35 0.45
```

In `samples.jsonl`, provide `stage`, `label`, and `input`: text or an array of text blocks for `prompt`; an object such as `{"tool":"Read","paths":["notes.txt"]}` with an optional `command` for `tool_action`; or text or a structured value for `tool_result`. For sensitive output, set `"aggressive": true` to apply strict redaction. Use the same server and model as production checking; pass an explicit model name with `--model`. Keep datasets local and evaluate selected thresholds on a separate validation set. Thresholds cannot correct erroneous explicit `injection` verdicts.

## Manual removal and rollback

Disabling the guard removes its protection; establish alternative access controls first. Do not delete shared settings, unrelated hooks, or user or project policy.

1. In the host's settings, remove only the entries added for ContextGuard: `adapters/omp.ts` or `adapters/antigravipi.ts` paths in `extensions`; ContextGuard command entries in Claude, Codex, or Antigravity `hooks`; or the `adapters/opencode/index.ts` URL in OpenCode's `plugin` list. Preserve other array entries and keys. For Hermes, disable the plugin using the host's controls and remove only its `plugins/sensitive-file-guard` symlink after verifying that it points to this installation.
2. Restart the agent or reload its settings. For one-off omp/Pi launches, omit the corresponding `-e` argument. Do not delete `node-path`, the checkout, or policy files if they are still in use; policy data remains after disabling the guard.
3. To roll back settings, compare the backup with the current file and manually transfer only the intended changes. **Do not overwrite a configuration file that has changed since the backup was made**: that would destroy unrelated hooks and settings. Re-enable the old file guard only after disabling the new one to avoid duplicate hook registrations.

## Policy

User settings live in `$XDG_CONFIG_HOME/sensitive-file-guard/config.json` (`~/.config/sensitive-file-guard/config.json` by default). In omp, the user-level `~/.omp/agent/sensitive-file-guard.json` still overrides shared settings by key.

Project settings (`.sensitive-file-guard.json`, plus `.omp/sensitive-file-guard.json` in omp) can only add `extraBlockedFiles`, add `extraSensitiveDirs`, or enable `blockCommands`. Additions from both project files are merged. Project-level `enabled`, `allowedFiles`, and `blockCommands: false` are ignored. Only regular configuration files up to 64 KiB are read; on POSIX, symlinks are not opened in place of configuration files.

```json
{
  "enabled": true,
  "blockCommands": true,
  "extraBlockedFiles": [],
  "allowedFiles": [],
  "extraSensitiveDirs": []
}
```

`blockCommands: false` disables command-string checks, not path checks in file-tool arguments. `allowedFiles` exempts basenames from the general blocklist but does not override rules for secret stores in special directories or disable redaction. `.env.example`, `.env.sample`, `.env.template`, and `.env.defaults` do not receive aggressive redaction solely because of their names.

Objects and arrays under recognized credential keys are redacted recursively: strings become `[REDACTED]`, numbers become `0`, and booleans become `false`. JSON value types and structure are preserved.

```sh
npm test
python3 -B tests/hermes_bridge.py
```
