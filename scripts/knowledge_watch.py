"""Local configurable synchronization worker. Every outbound note change is staged for approval."""
import argparse
from pathlib import Path
import os
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.core import Hub, SafetyError
from agentos.knowledge import Knowledge, atomic_json, now
from agentos.locking import FileLock


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default=str(Path(__file__).resolve().parents[1]/"config.local.json"))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    initial = Hub(args.config)
    with FileLock(initial.state / "knowledge" / "worker.lock"):
        next_run = 0
        last_error = None
        while True:
            knowledge = Knowledge(Hub(args.config), "owner")
            active = knowledge.config["enabled"] and knowledge.config["mode"] == "automatic"
            status = {"pid": os.getpid(), "at": now(), "state": "running" if active else "paused"}
            if last_error:
                status.update({"state": "failed" if active else "paused", "last_error": last_error})
            atomic_json(knowledge.root / "worker-status.json", status)
            try:
                if args.once or time.monotonic() >= next_run:
                    knowledge.sync_once("automatic")
                    last_error = None
                    next_run = time.monotonic() + knowledge.config["interval_seconds"]
                if not knowledge.config["enabled"] or knowledge.config["mode"] != "automatic":
                    next_run = 0
            except (OSError, SafetyError, ValueError) as error:
                knowledge.record("worker_failure", error_type=type(error).__name__)
                last_error = {"error_type": type(error).__name__, "at": now()}
                # Back off after a failure so a persistent error cannot re-read notes every few seconds.
                next_run = time.monotonic() + knowledge.config["interval_seconds"]
                status.update({"state": "failed", "error_type": type(error).__name__, "at": now()})
                atomic_json(knowledge.root / "worker-status.json", status)
            if args.once:
                return 1 if last_error else 0
            time.sleep(min(5, knowledge.config["interval_seconds"]))


if __name__ == "__main__":
    sys.exit(main())
