"""Project-scoped stdio MCP server. Tools retrieve knowledge and stage proposals."""
import argparse
import json
import sys

from .core import Hub
from .knowledge import Knowledge

TOOLS = [
    {"name": "knowledge_status", "description": "Read FactoryOS-v2 knowledge connection and permission status", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "knowledge_read", "description": "Read an exact authorized FactoryOS-v2 note with its verified receipt", "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"], "additionalProperties": False}},
    {"name": "knowledge_search", "description": "Search authorized FactoryOS-v2 notes", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"], "additionalProperties": False}},
    {"name": "knowledge_propose", "description": "Stage a factual project-note append for exact owner approval", "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "content": {"type": "string"}, "source": {"type": "string"}}, "required": ["target", "content"], "additionalProperties": False}},
]


def handle(message, config, actor):
    method = message.get("method")
    if method == "initialize":
        requested = message.get("params", {}).get("protocolVersion", "2024-11-05")
        return {"protocolVersion": requested, "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "factoryos-v2-knowledge", "version": "1.0.0"}}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        params = message.get("params", {})
        name = params.get("name")
        schema = next((tool for tool in TOOLS if tool["name"] == name), None)
        request = params.get("arguments", {})
        if not schema or not isinstance(request, dict):
            raise ValueError("Unknown knowledge tool or invalid arguments")
        properties = schema["inputSchema"]["properties"]
        if not set(request) <= set(properties) or not set(schema["inputSchema"].get("required", [])) <= set(request):
            raise ValueError("Knowledge arguments do not match the allowed schema")
        try:
            result = Knowledge(Hub(config), actor).dispatch(name.removeprefix("knowledge_"), request)
            return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}], "isError": False}
        except Exception as error:
            return {"content": [{"type": "text", "text": str(error)}], "isError": True}
    raise ValueError("Unsupported MCP method")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--actor", choices=["codex", "claude"], required=True)
    args = parser.parse_args()
    while True:
        raw = sys.stdin.buffer.readline(65537)
        if not raw:
            break
        if len(raw) > 65536:
            return
        message = {}
        try:
            message = json.loads(raw)
            if "id" not in message:
                continue
            result = handle(message, args.config, args.actor)
            response = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        except Exception:
            response = {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None,
                        "error": {"code": -32602, "message": "Invalid or unsupported knowledge request"}}
        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
