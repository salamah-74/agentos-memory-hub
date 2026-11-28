"""Lifecycle resilience in isolated vaults. Fixture evidence is never live evidence."""
import copy
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import test_integration as fixtures
from agentos.core import Hub, SafetyError, digest
from agentos.memory import Memory, MAX_EVENTS, MAX_CANDIDATES


class MemoryTests(unittest.TestCase):
    reload = fixtures.HubTests.reload
    tearDown = fixtures.HubTests.tearDown

    def setUp(self):
        fixtures.HubTests.setUp(self)
        self.config["memory"] = {"enabled": True, "targets": {"global": "Notes/Existing.md", "Fixture": "Notes/New.md"},
                                 "project_roots": {"Fixture": [str(self.workspace)]}, "evidence_roots": [str(self.workspace)]}
        self.reload()
        self.memory = Memory(self.hub)

    def test_identity_and_actor_policy_are_distinct(self):
        self.config["hivemynd"]["agent"] = "claude"
        self.reload()
        receipt = self.hub.read("Notes/Existing.md")["receipt"]
        self.assertTrue(receipt["source"].startswith("agentos/claude/"))
        self.assertEqual(receipt["events"][0]["entry"]["agent"], "claude")
        self.settings.write_text(json.dumps({"policies": {"claude": {"deny": "Notes", "readOnly": True}}}))
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")

    def test_duplicate_cross_agent_and_restart(self):
        first = self.memory.propose("Decision: use an atomic file replacement.", "decision", "Replacement")
        self.hub.actor = "claude"
        second = Memory(self.hub).propose("decision: use an atomic file replacement.", "decision", "Replacement")
        self.assertEqual(first["id"], second["id"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(Memory(self.hub).pending_count(), 1)

    def test_offline_retry_retained_and_recovers(self):
        self.memory.propose("Decision: use a bounded queue.", "decision", "Queue")
        self.listener.fail = True
        self.assertEqual(self.memory.consolidate()["plans"], [])
        self.assertEqual(Memory(self.hub).pending()["candidates"][0]["state"], "retry")
        self.listener.fail = False
        self.assertEqual(len(Memory(self.hub).consolidate(force=True)["plans"]), 1)

    def test_canonical_is_unchanged_until_exact_approval(self):
        before = (self.vault/"Notes/Existing.md").read_bytes()
        self.memory.propose("Decision: use bounded context.", "decision", "Context")
        plan = self.memory.consolidate()["plans"][0]["plan_id"]
        self.assertEqual((self.vault/"Notes/Existing.md").read_bytes(), before)
        with self.assertRaises(SafetyError):
            self.memory.apply(plan, "not-approved")
        receipt = self.memory.apply(plan, plan)
        self.assertTrue(receipt["hivemynd_verified"])
        self.assertEqual((self.hub.state/"backups"/(plan+".md")).read_bytes(), before)
        self.assertFalse(json.loads(self.config_file.read_text())["write"]["enabled"])

    def test_pending_is_excluded_from_retrieval(self):
        self.memory.propose("Decision: unreleased-candidate-31415.", "decision", "Pending")
        context = self.memory.retrieve("unreleased-candidate", budget=500)
        self.assertNotIn("31415", context["text"])
        self.assertLessEqual(context["characters"], 500)

    def test_offline_cache_requires_unchanged_canonical_file_and_current_policy(self):
        self.memory.retrieve()
        self.listener.fail = True
        result = self.memory.retrieve()
        self.assertIn("offline cache", result["text"])
        (self.vault/"Notes/Existing.md").write_text("Changed canonical bytes")
        self.assertNotIn("real fixture task", self.memory.retrieve()["text"])
        self.settings.write_text(json.dumps({"policies": {"codex": {"deny": "Notes"}}}))
        with self.assertRaises(SafetyError):
            self.memory.retrieve()

    def test_evidence_false_hash_quote_and_secret_are_rejected(self):
        f = self.workspace/"proof.txt"
        f.write_text("Decision: fixture approved choice.\n")
        evidence = {"path": str(f), "sha256": digest(f.read_bytes()), "quote": "fixture approved choice"}
        self.memory.propose("Decision: fixture approved choice.", "decision", "Proof", evidence=[evidence])
        with self.assertRaises(SafetyError):
            self.memory.propose("Another decision", evidence=[{**evidence, "sha256": "0"*64}])
        with self.assertRaises(SafetyError):
            self.memory.propose("Another decision", evidence=[{**evidence, "quote": "invented quote"}])
        with self.assertRaises(SafetyError):
            self.memory.propose("password = 'not-for-memory-at-all'")
        with self.assertRaises(SafetyError):
            self.memory.propose("Contact alice@example.invalid")
        f.write_text("Changed proof")
        self.assertFalse(self.memory.consolidate()["plans"])

    def test_conflicting_candidate_requires_review(self):
        first = self.memory.propose("Decision: use SQLite.", "decision", "Storage")
        other = self.memory.propose("Decision: use a remote service.", "decision", "Storage")
        self.assertEqual(other["state"], "conflict")
        self.assertNotIn("remote service", self.hub.load_plan(self.memory.consolidate()["plans"][0]["plan_id"])[1].decode())
        with self.assertRaises(SafetyError):
            self.memory.resolve(other["id"], "review", other["id"])
        self.memory.resolve(first["id"], "reject", first["id"])
        self.memory.resolve(other["id"], "review", other["id"])
        plan = self.memory.consolidate(force=True)["plans"][0]["plan_id"]
        content = self.hub.load_plan(plan)[1].decode()
        self.assertIn("remote service", content)
        self.assertNotIn("use SQLite", content)

    def test_intervening_canonical_edit_blocks_apply(self):
        self.memory.propose("Decision: fixture-only optimistic locking.", "decision", "Lock")
        plan = self.memory.consolidate()["plans"][0]["plan_id"]
        f = self.vault/"Notes/Existing.md"
        f.write_text("Owner's intervening change")
        with self.assertRaises(SafetyError):
            self.memory.apply(plan, plan)
        self.assertEqual(f.read_text(), "Owner's intervening change")

    def test_hook_significance_dedup_secrets_and_no_full_transcript(self):
        event = {"hook_event_name": "Stop", "session_id": "fixture-session", "cwd": "",
                 "last_assistant_message": "Hello ordinary chat\nDecision: choose atomic updates.\nDecision: password is sensitive.\nUnresolved: native visual check pending."}
        self.memory.capture(event)
        self.memory.capture(event)
        rows = self.memory.pending()["candidates"]
        self.assertEqual(len(rows), 2)
        with self.memory.db() as con:
            payload = con.execute("SELECT payload FROM events").fetchone()[0]
        self.assertNotIn("Hello ordinary", payload)
        self.assertNotIn("password", payload)

    def test_queue_full_does_not_delete_prior_pending_events(self):
        with patch("agentos.memory.MAX_EVENTS", 1):
            self.memory.event({"hook_event_name": "Stop", "session_id": "one"}, "codex", "global")
            with self.assertRaises(SafetyError):
                self.memory.event({"hook_event_name": "Stop", "session_id": "two"}, "codex", "global")
        with self.memory.db() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM events WHERE processed=0").fetchone()[0], 1)

    def test_new_candidate_plan_keeps_earlier_unapproved_candidate(self):
        self.memory.propose("Decision: preserve proposal one.", "decision", "One")
        self.memory.consolidate()
        self.memory.propose("Decision: preserve proposal two.", "decision", "Two")
        plan = self.memory.consolidate()["plans"][0]["plan_id"]
        content = self.hub.load_plan(plan)[1].decode()
        self.assertIn("proposal one", content)
        self.assertIn("proposal two", content)

    def test_committed_superseded_memory_is_not_injected_as_current(self):
        first = self.memory.propose("Decision: retired-special-value.", "decision", "Old")
        plan = self.memory.consolidate()["plans"][0]["plan_id"]
        self.memory.apply(plan, plan)
        self.memory.propose("Decision: replacement-special-value.", "decision", "New", supersedes=first["id"])
        plan = self.memory.consolidate(force=True)["plans"][0]["plan_id"]
        self.memory.apply(plan, plan)
        context = self.memory.retrieve("special-value", budget=6000)["text"]
        self.assertNotIn("retired-special-value", context)
        self.assertIn("replacement-special-value", context)


if __name__ == "__main__":
    unittest.main()
