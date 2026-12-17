"""Exercise the installed plugin and Node bridge without a live Hermes session."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types

ROOT = Path(__file__).resolve().parents[1]


def main():
    node = shutil.which("node")
    assert node, "Node.js is required"
    with tempfile.TemporaryDirectory() as temp:
        config = Path(temp) / "config"
        os.environ["XDG_CONFIG_HOME"] = str(config)
        install = Path(temp) / "install"
        shutil.copytree(ROOT / "adapters", install / "adapters", ignore=shutil.ignore_patterns("node-path"))
        shutil.copytree(ROOT / "src", install / "src")
        shutil.copyfile(ROOT / "package.json", install / "package.json")
        plugin = install / "adapters" / "hermes"
        spec = importlib.util.spec_from_file_location("hermes_guard_fixture", plugin / "__init__.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        workspaces = {task: Path(temp) / task for task in ("strict", "ordinary")}
        for path in workspaces.values():
            path.mkdir()
        workspaces["strict"].joinpath(".sensitive-file-guard.json").write_text(
            '{"extraBlockedFiles":["protected.fixture"],"extraSensitiveDirs":["masked"]}', encoding="utf-8"
        )
        host = types.ModuleType("terminal_backends.workspace_paths")
        host._resolve_path_for_task = lambda relative, task: workspaces[task] / relative
        sys.modules[host.__name__] = host

        hooks = {}
        ctx = types.SimpleNamespace(register_hook=hooks.__setitem__)
        module.register(ctx)
        blocked = hooks["pre_tool_call"]("read_file", {"path": "ordinary.fixture"}, "ordinary")
        assert blocked and blocked["action"] == "block", "missing interpreter pin must block"

        plugin.joinpath("node-path").write_text(node + "\n", encoding="utf-8")
        module.register(ctx)
        os.environ["PATH"] = ""
        before = hooks["pre_tool_call"]
        after = hooks["transform_tool_result"]
        assert before("read_file", {"path": "protected.fixture"}, "strict")["action"] == "block"
        assert before("read_file", {"path": "protected.fixture"}, "ordinary") is None
        result = after("read_file", {"path": "masked/settings"}, '{"content":"PORT=12345"}', "strict")
        assert json.loads(result) == {"content": "PORT=[REDACTED]"}, result
        ingress = hooks["pre_llm_call"]
        assert ingress("ordinary", [{"type": "text", "text": "ordinary caption"},
                                    {"type": "image_url", "image_url": {"url": "a" * (9 * 1024 * 1024)}}]) is None
        temporary = workspaces["strict"] / "temporary-name"
        (workspaces["strict"] / "masked").mkdir()
        (workspaces["strict"] / "masked" / "data").write_text("PORT=12345", encoding="utf-8")
        temporary.symlink_to("masked/data")
        assert before("read_file", {"path": temporary.name}, "strict", tool_call_id="read-1") is None
        temporary.unlink()
        result = after("read_file", {"path": temporary.name}, '{"content":"PORT=12345"}',
                       "strict", tool_call_id="read-1")
        assert json.loads(result) == {"content": "PORT=[REDACTED]"}, result
        config.joinpath("context-guard").mkdir(parents=True, exist_ok=True)
        config.joinpath("context-guard/config.json").write_text("[]", encoding="utf-8")
        assert ingress("ordinary", "ordinary fixture")["action"] == "block"
    print("Hermes bridge: missing pin blocks; pinned Node works without PATH; task policy and redaction work")


if __name__ == "__main__":
    main()
