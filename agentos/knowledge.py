"""Scoped FactoryOS-v2 knowledge retrieval and approval-controlled synchronization."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import time

from .core import Hub, SafetyError, canonical, digest, relative_note, reject_secrets
from .indexer import local_snapshot
from .locking import FileLock

PROJECT = "FactoryOS-v2"
START = "<!-- agentos:FactoryOS-v2:documentation:start -->"
END = "<!-- agentos:FactoryOS-v2:documentation:end -->"


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".knowledge-", delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


def safe_text(content, allow_empty=False):
    if not isinstance(content, str) or (not allow_empty and not content.strip()) or "\x00" in content:
        raise SafetyError("Knowledge content must be nonempty Markdown text")
    reject_secrets(content)
    return content


class Knowledge:
    def __init__(self, hub: Hub, actor="codex"):
        self.hub = hub
        self.actor = actor
        self.config = hub.config.get("knowledge")
        if not isinstance(self.config, dict):
            raise SafetyError("FactoryOS-v2 knowledge is not configured")
        if actor not in self.config.get("agents", {}):
            raise SafetyError("Agent is not authorized for project knowledge")
        self.hub.requester = actor
        self.root = hub.state / "knowledge"
        self.root.mkdir(parents=True, exist_ok=True)
        self.state_path = self.root / "state.json"
        self.history_path = self.root / "history.jsonl"
        self.validate(self.config)

    def validate(self, config):
        if type(config.get("enabled")) is not bool or type(config.get("read_enabled")) is not bool:
            raise SafetyError("Knowledge enable/read controls must be booleans")
        if type(config.get("proposals_enabled")) is not bool:
            raise SafetyError("Knowledge proposal control must be a boolean")
        if config.get("mode") not in ("manual", "automatic"):
            raise SafetyError("Knowledge mode must be manual or automatic")
        interval = config.get("interval_seconds")
        if type(interval) is not int or not 15 <= interval <= 86400:
            raise SafetyError("Knowledge interval must be 15–86400 seconds")
        project = self.hub.config.get("projects", {}).get(PROJECT)
        if not project or not project.get("root"):
            raise SafetyError("The active local FactoryOS-v2 project is required")
        sources = config.get("source_docs", [])
        if not isinstance(sources, list) or not sources or len(sources) != len(set(sources)):
            raise SafetyError("Select distinct approved source documents")
        for source in sources:
            if source not in project["docs"]:
                raise SafetyError("Source document is outside the approved project manifest")
        notes = config.get("read_notes", [])
        if not isinstance(notes, list) or len(notes) > 24 or len(notes) != len(set(notes)):
            raise SafetyError("Select at most 24 distinct project notes")
        for note in notes + [config.get("documentation_note", "")]:
            relative_note(note)
            if note != "01-Projects/FactoryOS-v2.md" and not note.startswith("01-Projects/FactoryOS-v2/"):
                raise SafetyError("Knowledge notes must belong to FactoryOS-v2")
            if note not in self.hub.config.get("write", {}).get("allowed_notes", []):
                raise SafetyError("Knowledge scope must use exact approved note targets")
        allowed = {"status", "read", "search", "propose", "sync", "apply", "configure", "history", "plan"}
        for actor, permissions in config.get("agents", {}).items():
            if not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", actor) or not isinstance(permissions, list) or not set(permissions) <= allowed:
                raise SafetyError("Invalid agent knowledge permissions")

    def authorize(self, operation, target=None):
        if operation not in self.config["agents"][self.actor]:
            raise SafetyError("Agent lacks permission for this knowledge operation")
        if operation in ("read", "search") and not self.config["read_enabled"]:
            raise SafetyError("Project knowledge reads are disabled")
        if operation in ("propose", "apply") and not self.config["proposals_enabled"]:
            raise SafetyError("Project knowledge proposals/writes are disabled")
        if target is not None and target not in self.config["read_notes"]:
            raise SafetyError("Note is outside this agent's project scope")

    def state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8")) if self.state_path.exists() else {"cache": {}}

    def record(self, event, **metadata):
        with self.history_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": now(), "event": event, "actor": self.actor, **metadata}) + "\n")

    def retry_read(self, callback):
        for attempt in range(3):
            try:
                return callback()
            except (ConnectionError, TimeoutError):
                if attempt == 2:
                    raise
                time.sleep(0.2 * (2 ** attempt))

    def status(self):
        self.authorize("status")
        try:
            health = self.hub.listener.health()
            connected, failure = True, None
        except (OSError, SafetyError) as error:
            health, connected, failure = None, False, type(error).__name__
        heartbeat = self.root / "worker-status.json"
        worker = json.loads(heartbeat.read_text(encoding="utf-8")) if heartbeat.exists() else {"state": "stopped"}
        if worker.get("at"):
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(worker["at"])).total_seconds()
            worker["heartbeat_recent"] = age < 30
        return {"project": PROJECT, "connected": connected, "health": health, "error_type": failure, "worker": worker,
                "settings": self.config, "vault_writes_enabled": self.hub.config["write"]["enabled"],
                "approval_required": True, "credential_identity": "codex", "requested_by": self.actor,
                "state": self.state(), "retired_projects": self.hub.config.get("retired_projects", [])}

    def read(self, target):
        self.authorize("read", target)
        result = self.retry_read(lambda: self.hub.read(target))
        safe_text(result["content"], allow_empty=True)
        self.record("read", target=target, sha256=result["receipt"]["sha256"], receipt=result["receipt"]["id"])
        return result

    def search(self, query):
        self.authorize("search")
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= 300:
            raise SafetyError("Use a literal knowledge query of 1–300 characters")
        result = self.retry_read(lambda: self.hub.search(query, allowed_notes=self.config["read_notes"]))
        self.record("search", query_sha256=digest(query.encode()), receipt=result["receipt"]["id"])
        return result

    def optional_read(self, target):
        try:
            return self.read(target)
        except FileNotFoundError:
            return {"path": target, "content": "", "receipt": None, "missing": True}

    def plan(self, plan_id):
        self.authorize("plan")
        manifest, data = self.hub.load_plan(plan_id)
        self.authorize("read", manifest["target"])
        return {"plan_id": plan_id, "target": manifest["target"], "content": data.decode("utf-8"),
                "before_sha256": manifest["before_sha256"], "content_sha256": manifest["content_sha256"],
                "after_plan": manifest.get("after_plan"), "approval_required": True}

    def propose(self, target, content, source="agent work summary"):
        self.authorize("propose", target)
        safe_text(content)
        if not isinstance(source, str) or not 1 <= len(source) <= 160 or "\n" in source:
            raise SafetyError("Use a bounded source description")
        safe_text(source)
        if "<!-- agentos" in content:
            raise SafetyError("Reserved synchronization markers cannot be proposed by agents")
        identity = digest(canonical({"actor": self.actor, "target": target, "content": content, "source": source}))
        marker = "<!-- agentos-finding:" + identity + " -->"
        with FileLock(self.root / "sync.lock"):
            current = self.optional_read(target)
            if marker in current["content"]:
                return {"status": "unchanged", "target": target, "duplicate": True}
            proposed = current["content"].rstrip() + "\n\n" + marker + "\n" + content.strip() + \
                "\n\nSource " + source + ". Requested by " + self.actor + ". Prepared " + now() + ".\n"
            plan = self.hub.stage(target, proposed, expected_before=current["receipt"]["sha256"] if current["receipt"] else None,
                                  expected_absent=bool(current.get("missing")))
            self.record("proposed", target=target, plan_id=plan["plan_id"], content_sha256=digest(content.encode()))
            return plan

    def configure(self, changes):
        self.authorize("configure")
        permitted = {"enabled", "mode", "interval_seconds", "read_enabled", "proposals_enabled", "source_docs", "read_notes", "agents"}
        if not isinstance(changes, dict) or not set(changes) <= permitted:
            raise SafetyError("Unsupported knowledge configuration field")
        with FileLock(self.root / "sync.lock"):
            original = json.loads(self.hub.config_path.read_text(encoding="utf-8"))
            updated = {**original["knowledge"], **changes}
            self.validate(updated)
            backup = self.hub.state / "backups" / ("knowledge-config-" + digest(canonical(original)) + ".json")
            if not backup.exists():
                atomic_json(backup, original)
            original["knowledge"] = updated
            atomic_json(self.hub.config_path, original)
            self.record("configured", fields=sorted(changes), enabled=updated["enabled"], mode=updated["mode"])
        return {"settings": updated, "vault_modified": False}

    def sync_once(self, trigger="manual"):
        self.authorize("sync")
        if trigger not in ("manual", "automatic"):
            raise SafetyError("Unknown synchronization trigger")
        if not self.config["enabled"] or (trigger == "automatic" and self.config["mode"] != "automatic"):
            return {"status": "disabled", "transfers": 0, "vault_modified": False}
        self.authorize("read")
        self.authorize("propose")
        with FileLock(self.root / "sync.lock"):
            state = self.state()
            pulled = []
            for target in self.config["read_notes"]:
                path = self.hub.note_path(target)
                if not path.exists():
                    continue
                stat = path.stat()
                stamp = [stat.st_mtime_ns, stat.st_size]
                previous = state["cache"].get(target)
                if previous and previous["stamp"] == stamp:
                    continue
                note = self.read(target)
                filename = digest(target.encode()) + ".json"
                atomic_json(self.root / "cache" / filename, {**note, "retrieved_at": now(), "source": "Obsidian"})
                state["cache"][target] = {"stamp": stamp, "sha256": note["receipt"]["sha256"],
                                         "receipt": note["receipt"]["id"], "retrieved_at": now()}
                pulled.append(target)
            project = self.hub.config["projects"][PROJECT]
            snapshot = local_snapshot(self.hub, project)
            selected = [f for f in snapshot["files"] if f["path"] in self.config["source_docs"]]
            fingerprint = digest(canonical({"revision": snapshot["revision"], "files": [(f["path"], f["sha256"]) for f in selected]}))
            target = self.config["documentation_note"]
            pending_current = True
            if state.get("pending_plan"):
                manifest, _ = self.hub.load_plan(state["pending_plan"])
                cached_hash = state["cache"].get(target, {}).get("sha256")
                pending_current = manifest["before_sha256"] == cached_hash
            if state.get("staged_fingerprint") == fingerprint and pending_current:
                staged = {"status": "unchanged", "plan_id": state.get("pending_plan")}
            else:
                current = self.optional_read(target)
                blocks = ["# FactoryOS v2 synchronized documentation", "", "Source revision `" + snapshot["revision"] + "`.", ""]
                for item in selected:
                    text = safe_text(item["content"])
                    blocks += ["## Source " + item["path"], "", "SHA-256 `" + item["sha256"] + "`.", "", text, ""]
                managed = "\n".join(blocks)
                existing = current["content"]
                if START in existing or END in existing:
                    if existing.count(START) != 1 or existing.count(END) != 1 or existing.index(START) > existing.index(END):
                        raise SafetyError("Conflicting documentation markers require owner review")
                    begin, end = existing.index(START), existing.index(END) + len(END)
                    prior = existing[begin:end]
                    if digest(prior.encode()) != state.get("published_block_sha256"):
                        raise SafetyError("Obsidian documentation was edited; automatic replacement was refused")
                    proposed = existing[:begin] + START + "\n" + managed + END + existing[end:]
                else:
                    proposed = existing.rstrip() + "\n\n" + START + "\n" + managed + END + "\n"
                safe_text(proposed)
                staged = self.hub.stage(target, proposed,
                                        expected_before=current["receipt"]["sha256"] if current["receipt"] else None,
                                        expected_absent=bool(current.get("missing")))
                state["staged_fingerprint"] = fingerprint
                state["pending_plan"] = staged["plan_id"]
            state["last_sync"] = now()
            atomic_json(self.state_path, state)
            self.record("sync", trigger=trigger, pulled=pulled, plan_id=staged.get("plan_id"), source_revision=snapshot["revision"])
            return {"status": "ok", "pulled": pulled, "staged": staged, "source_revision": snapshot["revision"],
                    "approval_required": bool(staged.get("plan_id")), "vault_modified": False}

    def apply(self, plan_id, approval):
        self.authorize("apply")
        if approval != plan_id:
            raise SafetyError("Owner approval must match the exact reviewed plan hash")
        manifest, data = self.hub.load_plan(plan_id)
        self.authorize("propose", manifest["target"])
        safe_text(data.decode("utf-8"))
        with FileLock(self.root / "sync.lock"):
            # The main configuration stays read-only. The approved capability exists only for this exact operation.
            config = {**self.hub.config, "write": {"enabled": True, "allowed_notes": [manifest["target"]]}}
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="config.approved-",
                                                 suffix=".local.json", dir=self.hub.workspace, delete=False) as handle:
                    temporary = Path(handle.name)
                    json.dump(config, handle, ensure_ascii=False)
                scoped = Hub(temporary, listener=self.hub.listener)
                scoped.requester = self.actor
                receipt = scoped.apply(plan_id, approval)
            finally:
                if temporary:
                    temporary.unlink(missing_ok=True)
            state = self.state()
            content = data.decode("utf-8")
            if START in content and END in content:
                block = content[content.index(START):content.index(END) + len(END)]
                state["published_block_sha256"] = digest(block.encode())
            if state.get("pending_plan") == plan_id:
                state["pending_plan"] = None
            atomic_json(self.state_path, state)
            self.record("approved_write", target=manifest["target"], plan_id=plan_id, receipt=receipt["id"])
            return receipt

    def history(self):
        self.authorize("history")
        lines = self.history_path.read_text(encoding="utf-8").splitlines() if self.history_path.exists() else []
        return {"events": [json.loads(line) for line in lines[-100:]]}

    def dispatch(self, operation, request):
        actions = {"status": lambda: self.status(), "read": lambda: self.read(request["target"]),
                   "search": lambda: self.search(request["query"]),
                   "propose": lambda: self.propose(request["target"], request["content"], request.get("source", "agent work summary")),
                   "sync": lambda: self.sync_once(request.get("trigger", "manual")),
                   "configure": lambda: self.configure(request), "plan": lambda: self.plan(request["plan_id"]),
                   "apply": lambda: self.apply(request["plan_id"], request.get("approval")), "history": lambda: self.history()}
        if operation not in actions:
            raise SafetyError("Unknown knowledge operation")
        try:
            return actions[operation]()
        except Exception as error:
            self.record("failed", operation=operation, error_type=type(error).__name__)
            raise
