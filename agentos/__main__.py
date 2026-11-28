import argparse
import json
from pathlib import Path
import sys

from .core import Hub, SafetyError, read_bounded


def main():
    parser = argparse.ArgumentParser(description="Audited local Obsidian access; writes disabled by default")
    parser.add_argument("--config", default="config.local.json")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("health")
    read = commands.add_parser("read")
    read.add_argument("path")
    search = commands.add_parser("search")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=20)
    context = commands.add_parser("context")
    context.add_argument("query")
    context.add_argument("--budget", type=int, default=6000, help="Output character budget")
    stage = commands.add_parser("stage")
    stage.add_argument("target")
    stage.add_argument("--content-file", required=True)
    expected = stage.add_mutually_exclusive_group()
    expected.add_argument("--expected-before", help="Refuse a plan based on an outdated note hash")
    expected.add_argument("--expected-absent", action="store_true", help="Refuse if a new note appeared while preparing it")
    expected.add_argument("--after-plan", help="Prepare an exact update dependent on a preceding verified write plan")
    apply = commands.add_parser("apply")
    apply.add_argument("plan_id")
    apply.add_argument("--approval", required=True)
    index = commands.add_parser("index")
    index.add_argument("project")
    index.add_argument("--snapshot", help="Validated, explicitly fetched GitHub documentation snapshot")
    project_context = commands.add_parser("project-context")
    project_context.add_argument("project")
    project_context.add_argument("--snapshot")
    knowledge = commands.add_parser("knowledge", help="Scoped FactoryOS-v2 knowledge operations")
    knowledge.add_argument("operation", choices=["status", "read", "search", "propose", "sync", "configure", "plan", "apply", "history"])
    knowledge.add_argument("--actor", default="codex")
    knowledge.add_argument("--request-file", default="-", help="Bounded JSON input file, or standard input")
    args = parser.parse_args()
    try:
        hub = Hub(args.config)
        if args.command == "knowledge":
            from .knowledge import Knowledge
            if args.request_file == "-":
                raw = sys.stdin.buffer.read(65537)
            else:
                source = Path(args.request_file).resolve(strict=True)
                if hub.workspace not in source.parents or hub.vault in source.parents:
                    raise SafetyError("Knowledge requests must be inside the integration workspace")
                raw = read_bounded(source, 65536)
            if len(raw) > 65536:
                raise SafetyError("Knowledge request exceeds limit")
            request = json.loads(raw.decode("utf-8-sig")) if raw.strip() else {}
            if not isinstance(request, dict):
                raise SafetyError("Knowledge request must be an object")
            result = Knowledge(hub, args.actor).dispatch(args.operation, request)
        elif args.command == "health":
            result = hub.listener.health()
        elif args.command == "read":
            result = hub.read(args.path)
        elif args.command == "search":
            result = hub.search(args.query, args.limit)
        elif args.command == "context":
            result = hub.context(args.query, args.budget)
        elif args.command == "stage":
            source = Path(args.content_file).resolve(strict=True)
            if hub.vault == source or hub.vault in source.parents:
                raise SafetyError("Stage content from the workspace; use audited read for existing notes")
            if hub.workspace not in source.parents:
                raise SafetyError("Proposed content must be inside this workspace")
            result = hub.stage(args.target, read_bounded(source, hub.limit).decode("utf-8-sig"), args.expected_before, args.expected_absent, args.after_plan)
        elif args.command == "apply":
            result = hub.apply(args.plan_id, args.approval)
        elif args.command == "project-context":
            from .indexer import project_context
            result = project_context(hub, args.project, args.snapshot)
        else:
            from .indexer import stage_index
            result = stage_index(hub, args.project, args.snapshot)
        result["telemetry_contract"] = {"version": 1, "owner": "agentos", "global_hook_action": "skip"}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (SafetyError, OSError, ValueError, KeyError) as error:
        print(json.dumps({"error": str(error), "type": type(error).__name__,
                          "telemetry_contract": {"version": 1, "owner": "agentos", "global_hook_action": "skip"}}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
