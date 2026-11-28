"""Absolute-path entry point for project-scoped Codex and Claude MCP clients."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.mcp import main

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
