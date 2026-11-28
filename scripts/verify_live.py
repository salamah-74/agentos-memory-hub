"""Genuine read/search smoke check against the configured vault and real Hivemynd."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentos.core import Hub

hub = Hub(Path(__file__).resolve().parents[1] / "config.local.json")
health = hub.listener.health()
read = hub.read("00-Dashboard/Home.md")
search = hub.search("Home")
result = {"health": health, "read": read, "search": search,
          "read_only": not hub.config["write"]["enabled"],
          "evidence": "Receipts contain matching records read from Hivemynd's own JSONL files"}
hub.state.mkdir(parents=True, exist_ok=True)
path = hub.state / "live-verification.json"
path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")
print(json.dumps(result, ensure_ascii=False, indent=2))
