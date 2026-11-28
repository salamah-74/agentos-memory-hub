"""Shared read/propose-only MCP endpoint; extends the existing AgentOS Hub."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.memory import Memory, for_actor


def schema(properties, required=()):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


STRING = {"type": "string"}
TOOLS = [
    {"name": "memory_status", "description": "Check shared Obsidian memory, pending queue and approval status", "inputSchema": schema({})},
    {"name": "memory_search", "description": "Search permitted canonical Obsidian notes; excludes pending proposals", "inputSchema": schema({"query": STRING}, ["query"])},
    {"name": "memory_read", "description": "Read a permitted canonical Obsidian note with agent-specific receipt", "inputSchema": schema({"target": STRING}, ["target"])},
    {"name": "memory_context", "description": "Retrieve bounded project/global preferences, decisions and unresolved context for the current task", "inputSchema": schema({"query": STRING, "project": STRING, "budget": {"type": "integer", "minimum": 500, "maximum": 10000}})},
    {"name": "memory_propose", "description": "Capture an attributed durable-memory candidate and stage it for owner approval; never writes the vault", "inputSchema": schema({"content": STRING, "category": STRING, "subject": STRING, "project": STRING,
        "evidence": {"type": "array", "maxItems": 8, "items": schema({"path": STRING, "sha256": STRING, "quote": STRING}, ["path", "sha256"]) }}, ["content", "category", "subject"])},
    {"name": "memory_update", "description": "Propose a superseding memory; preserve original history and require exact owner approval", "inputSchema": schema({"content": STRING, "category": STRING, "subject": STRING, "project": STRING, "supersedes": STRING,
        "evidence": {"type": "array", "maxItems": 8, "items": schema({"path": STRING, "sha256": STRING, "quote": STRING}, ["path", "sha256"]) }}, ["content", "category", "subject", "supersedes"])},
    {"name": "memory_pending", "description": "Inspect unapproved memory proposals, clearly separate from canonical knowledge", "inputSchema": schema({"limit": {"type": "integer", "minimum": 1, "maximum": 50}})},
]
for tool in TOOLS:
    tool["annotations"] = {"readOnlyHint": tool["name"] not in ("memory_propose", "memory_update"),
                           "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def dispatch(memory, name, args, cwd):
    tool = next((t for t in TOOLS if t["name"] == name), None)
    if not tool or not isinstance(args, dict):
        raise ValueError("Unknown memory tool")
    s = tool["inputSchema"]
    if set(args) - set(s["properties"]) or not set(s["required"]) <= set(args):
        raise ValueError("Invalid memory arguments")
    for key, value in args.items():
        kind = s["properties"][key]["type"]
        if kind == "string" and not isinstance(value, str) or kind == "integer" and type(value) is not int or kind == "array" and not isinstance(value, list):
            raise ValueError("Invalid memory argument type")
    if name == "memory_status":
        return memory.status()
    if name == "memory_search":
        if not 1 <= len(args["query"]) <= 300:
            raise ValueError("Bounded query required")
        return memory.hub.search(args["query"], limit=8)
    if name == "memory_read":
        return memory.hub.read(args["target"])
    if name == "memory_context":
        return memory.retrieve(**{**args, "project": memory.project(cwd, args.get("project"))})
    if name == "memory_pending":
        return memory.pending(**args)
    args = {**args, "project": memory.project(cwd, args.get("project"))}
    if "evidence" in args:
        args["evidence"] = [{**item, "path": str((Path(cwd) / item["path"]).resolve())}
                            for item in args["evidence"]]
    candidate = memory.propose(**args, source="active-session:" + memory.hub.actor)
    return {"candidate": candidate, "consolidation": memory.consolidate()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--actor", choices=["claude", "codex"], required=True)
    args = parser.parse_args()
    for raw in sys.stdin.buffer:
        if len(raw) > 65536:
            break
        message = {}
        try:
            message = json.loads(raw)
            if "id" not in message:
                continue
            method = message.get("method")
            if method == "initialize":
                result = {"protocolVersion": message.get("params", {}).get("protocolVersion", "2024-11-05"),
                          "capabilities": {"tools": {}}, "serverInfo": {"name": "hivemynd-memory", "version": "1.0.0"},
                          "instructions": "Retrieve task context automatically. Propose significant factual memories with source evidence before finishing. Proposals require owner approval and are not canonical."}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = message.get("params", {})
                try:
                    memory = Memory(for_actor(args.config, args.actor))
                    value = dispatch(memory, params.get("name"), params.get("arguments", {}), str(Path.cwd()))
                    result = {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}], "isError": False}
                except Exception as error:
                    from agentos.core import SafetyError
                    detail = str(error)[:240] if isinstance(error, SafetyError) else "Inspect owner diagnostics; queued records retained."
                    result = {"content": [{"type": "text", "text": json.dumps({"error_type": type(error).__name__, "message": detail})}], "isError": True}
            else:
                raise ValueError("Unsupported method")
            response = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        except Exception:
            response = {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None,
                        "error": {"code": -32602, "message": "Invalid memory request"}}
        print(json.dumps(response, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
