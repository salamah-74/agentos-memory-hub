"""Bounded lifecycle hook for Claude and Codex; no transcript scraping or model subprocess."""
import argparse
import json
from pathlib import Path
import sys
import time
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.core import digest
from agentos.memory import Memory, for_actor

GUIDANCE = """Shared persistent memory is available through the hivemynd-memory MCP server.
At task start use memory_context with current task terms and the active project (or global).
Before finishing significant work, use memory_propose for decisions, implemented changes,
verified fixes, preferences/corrections and unresolved work. Supply source file hashes and
exact quotes when available. The current session's model performs semantic selection;
hooks only capture conservative candidate lines. Never claim proposals are approved facts.
Obsidian is canonical. Vault writes remain approval-gated; never approve your own plan.
Use memory_update with the superseded id when facts change. No raw transcripts or secrets.
Memory outages must not block ordinary work. Report pending capture or approval limits.
"""


def tick(config, actor):
    # A single bounded process, only on lifecycle activity; no permanent daemon or model calls.
    command = [sys.executable, "-B", str(Path(__file__).with_name("memory_tick.py")), "--config", config, "--actor", actor]
    flags = (subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if sys.platform == "win32" else 0
    subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=flags, close_fds=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--actor", choices=["claude", "codex"], required=True)
    args = parser.parse_args()
    event = {}
    memory = None
    try:
        raw = sys.stdin.buffer.read(1024*1024+1)
        if len(raw) > 1024*1024:
            raise ValueError("Oversize event")
        event = json.loads(raw)
        memory = Memory(for_actor(args.config, args.actor, quick=True))
        kind = event.get("hook_event_name", "")
        if kind in ("SessionStart", "UserPromptSubmit"):
            memory.capture(event)
            project = memory.project(event.get("cwd", ""))
            prompt = str(event.get("prompt", ""))
            # Derive relevance terms in memory; never persist the entire user prompt.
            import re
            query = " ".join(re.findall(r"[a-zA-Z][a-zA-Z0-9_-]{2,}", prompt)[:35])[:350]
            context = memory.retrieve(query=query, project=project, budget=4500 if kind == "SessionStart" else 3500)
            content = (GUIDANCE if kind == "SessionStart" else "") + context["text"]
            if kind == "SessionStart":
                content += "\nConfigured project names: " + ", ".join(memory.settings["targets"]) + "."
            content += "\nPending memory proposals: " + str(context["pending_count"]) + "."
            print(json.dumps({"hookSpecificOutput": {"hookEventName": kind, "additionalContext": content}}))
            if kind == "SessionStart" and context["pending_count"]:
                tick(args.config, args.actor)
        elif kind in ("Stop", "SessionEnd", "PreCompact"):
            memory.capture(event)
            # Persist before returning; delivery outlives the session in a bounded one-shot worker.
            if kind == "Stop" and memory.pending_count():
                tick(args.config, args.actor)
            if kind == "Stop":
                print("{}")
        elif kind == "PostToolUse":
            tool = str(event.get("tool_name", ""))
            # MCP and AgentOS own their reporting; no recursive synthetic events.
            command = str(event.get("tool_input", {}).get("command", ""))
            if "memory_" not in tool and "agentos" not in command.lower() and "memory_hook" not in command:
                memory.capture(event)
    except Exception as error:
        if memory:
            try:
                memory.diagnostic("hook_failure", kind=event.get("hook_event_name"), error_type=type(error).__name__)
            except Exception:
                pass
        # Fail open with a visible diagnostic, never a silent success or a blocking decision.
        print(json.dumps({"systemMessage": "Shared memory capture/retrieval needs attention (" + type(error).__name__ + "). Pending records are retained."}))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
