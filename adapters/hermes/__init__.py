"""Hermes hooks backed by the shared ContextGuard policy."""

import json
import os
from pathlib import Path
import subprocess

PLUGIN_DIR = Path(__file__).resolve().parent
HOOK = PLUGIN_DIR.parent / "hook.ts"
SAFE_ENV = ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "HERMES_HOME", "SYSTEMROOT",
            "CONTEXT_GUARD_OPENROUTER_API_KEY")


def _call(node, phase, tool_name, args, task_id, *, result=None, tool_call_id=None):
    if node is None:
        raise ValueError("Missing or invalid Node pin")
    cwd = None
    if phase != "prompt":
        from terminal_backends.workspace_paths import _resolve_path_for_task

        cwd = str(_resolve_path_for_task(".", task_id))
    response = subprocess.run(
        [str(node), str(HOOK), "hermes", phase],
        env={key: os.environ[key] for key in SAFE_ENV if key in os.environ},
        input=json.dumps({"phase": phase, "tool": tool_name, "args": args,
                          "cwd": cwd, "session_id": task_id, "tool_call_id": tool_call_id,
                          "result": result}),
        encoding="utf-8",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=5,
    )
    return json.loads(response.stdout)


def _before(node, tool_name, args, task_id, **kwargs):
    try:
        result = _call(node, "before", tool_name, args, task_id, tool_call_id=kwargs.get("tool_call_id"))
        if result.get("block"):
            return {"action": "block", "message": result["reason"]}
    except (ImportError, OSError, subprocess.SubprocessError, ValueError):
        return {"action": "block", "message": "ContextGuard: policy check failed; tool call blocked."}
    return None


def _text_parts(parts):
    if not isinstance(parts, list):
        return parts
    return [{"type": "text", "text": part["text"]} for part in parts
            if isinstance(part, dict) and part.get("type") in ("text", "input_text")
            and isinstance(part.get("text"), str)]


def _after(node, tool_name, args, result, task_id, **kwargs):
    try:
        if isinstance(result, dict) and result.get("_multimodal") is True:
            result = {"content": _text_parts(result.get("content")),
                      "text_summary": result.get("text_summary")}
        return _call(node, "after", tool_name, args, task_id, result=result,
                     tool_call_id=kwargs.get("tool_call_id")).get("result")
    except (ImportError, OSError, subprocess.SubprocessError, ValueError):
        return json.dumps({"error": "ContextGuard: result withheld because redaction failed."})


def register(ctx):
    node = None
    try:
        path = Path((PLUGIN_DIR / "node-path").read_text(encoding="utf-8").strip())
        if path.is_absolute():
            target = path.resolve(strict=True)
            if target.is_file() and os.access(target, os.X_OK):
                node = target
    except (OSError, ValueError):
        pass

    def before(tool_name, args, task_id, **kwargs):
        return _before(node, tool_name, args, task_id, **kwargs)

    def after(tool_name, args, result, task_id, **kwargs):
        return _after(node, tool_name, args, result, task_id, **kwargs)

    def prompt(session_id, user_message, **kwargs):
        try:
            verdict = _call(node, "prompt", None, None, session_id, result=_text_parts(user_message))
            if verdict.get("block"):
                return {"action": "block", "message": verdict["reason"]}
        except (OSError, subprocess.SubprocessError, ValueError):
            return {"action": "block", "message": "ContextGuard: decision check unavailable; content withheld."}
        return None

    ctx.register_hook("pre_llm_call", prompt)
    ctx.register_hook("pre_tool_call", before)
    ctx.register_hook("transform_tool_result", after)
