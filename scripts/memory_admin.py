"""Owner CLI. MCP clients cannot apply plans or change memory configuration."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.memory import Memory, for_actor


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--config", default=str(Path(__file__).resolve().parents[1] / "config.local.json"))
    p.add_argument("--actor", choices=["codex", "claude"], default="codex")
    p.add_argument("operation", choices=["status", "pending", "retry", "apply", "resolve"])
    p.add_argument("--plan")
    p.add_argument("--approval")
    p.add_argument("--candidate")
    p.add_argument("--decision", choices=["reject", "review"])
    args = p.parse_args()
    m = Memory(for_actor(args.config, args.actor))
    if args.operation == "status":
        result = m.status()
    elif args.operation == "pending":
        result = m.pending(50)
    elif args.operation == "retry":
        result = m.consolidate(force=True)
    elif args.operation == "resolve":
        result = m.resolve(args.candidate, args.decision, args.approval)
    else:
        result = m.apply(args.plan, args.approval)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
