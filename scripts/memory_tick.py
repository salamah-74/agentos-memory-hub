"""On-demand queue retry, never an always-running service or paid model process."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.memory import Memory, for_actor
from agentos.locking import FileLock


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--actor", choices=["claude", "codex"], required=True)
    args = parser.parse_args()
    m = Memory(for_actor(args.config, args.actor))
    try:
        with FileLock(m.root / "tick.lock"):
            m.diagnostic("retry_worker_started")
            result = m.consolidate()
            m.diagnostic("retry_worker_finished", staged=len(result["plans"]))
    except Exception as error:
        m.diagnostic("retry_worker_deferred", error_type=type(error).__name__)


if __name__ == "__main__":
    main()
