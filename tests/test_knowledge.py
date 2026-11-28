"""Knowledge tests use isolated temporary vaults and fixture receipts."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import test_integration as fixtures
from agentos.core import Hub, SafetyError
from agentos.knowledge import Knowledge, START, END


class KnowledgeTests(unittest.TestCase):
    reload = fixtures.HubTests.reload
    tearDown = fixtures.HubTests.tearDown

    def setUp(self):
        fixtures.HubTests.setUp(self)
        notes = self.vault / "01-Projects/FactoryOS-v2"
        notes.mkdir(parents=True)
        self.note = "01-Projects/FactoryOS-v2/Documentation.md"
        self.summary = "01-Projects/FactoryOS-v2.md"
        (self.vault / self.summary).write_text("# FactoryOS-v2\nOwner project knowledge.\n", encoding="utf-8")
        self.project = self.workspace / "project"
        self.project.mkdir()
        subprocess.run(["git", "init", "-q", str(self.project)], check=True)
        (self.project/"README.md").write_text("# FactoryOS-v2\nFixture project documentation.\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.project), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.project), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"], check=True)
        self.config["read_folders"].append("01-Projects")
        self.config["write"]["allowed_notes"] += [self.note, self.summary]
        self.config["projects"] = {"FactoryOS-v2": {"root": str(self.project), "repository": "fixture/FactoryOS-v2", "docs": ["README.md"], "note": self.summary}}
        self.config["knowledge"] = {"enabled": True, "mode": "manual", "interval_seconds": 15,
            "read_enabled": True, "proposals_enabled": True, "source_docs": ["README.md"],
            "read_notes": [self.note, self.summary], "documentation_note": self.note,
            "agents": {"owner": ["status", "read", "search", "propose", "sync", "apply", "configure", "plan", "history"],
                       "agent": ["status", "read", "search", "propose", "sync", "plan", "history"]}}
        self.reload()

    def knowledge(self, actor="owner"):
        return Knowledge(self.hub, actor)

    def test_scoped_search_never_reads_unselected_notes(self):
        result = self.knowledge("agent").search("fixture")
        self.assertEqual(result["matches"], [])
        self.assertEqual(result["scanned"], 1)
        with self.assertRaises(SafetyError):
            self.knowledge("agent").read("Notes/Existing.md")

    def test_agent_proposes_but_cannot_apply_or_configure(self):
        knowledge = self.knowledge("agent")
        plan = knowledge.propose(self.summary, "# Verified fixture finding\n", "unit fixture")
        with self.assertRaises(SafetyError):
            knowledge.apply(plan["plan_id"], plan["plan_id"])
        with self.assertRaises(SafetyError):
            knowledge.configure({"enabled": False})
        self.assertNotIn("finding", (self.vault/self.summary).read_text())
        self.knowledge().apply(plan["plan_id"], plan["plan_id"])
        self.assertTrue(self.knowledge("agent").propose(self.summary, "# Verified fixture finding\n", "unit fixture")["duplicate"])
        self.assertFalse(json.loads(self.config_file.read_text())["write"]["enabled"])

    def test_disabled_and_manual_automatic_sync_perform_no_vault_operations(self):
        before = len(self.listener.calls)
        self.assertEqual(self.knowledge().sync_once("automatic")["status"], "disabled")
        self.config["knowledge"]["enabled"] = False
        self.reload()
        self.assertEqual(self.knowledge().sync_once("manual")["status"], "disabled")
        self.assertEqual(len(self.listener.calls), before)

    def test_sync_preserves_user_content_and_avoids_duplicate_plans(self):
        (self.vault/self.note).write_text("# User-authored introduction\n", encoding="utf-8")
        first = self.knowledge().sync_once()
        plan = first["staged"]["plan_id"]
        proposed = self.knowledge().plan(plan)["content"]
        self.assertTrue(proposed.startswith("# User-authored introduction"))
        self.knowledge().apply(plan, plan)
        second = self.knowledge().sync_once()
        self.assertEqual(second["staged"]["status"], "unchanged")
        content = (self.vault/self.note).read_text()
        self.assertEqual(content.count(START), 1)
        self.assertEqual(content.count(END), 1)

    def test_user_edit_in_managed_section_blocks_source_replacement(self):
        first = self.knowledge().sync_once()
        plan = first["staged"]["plan_id"]
        self.knowledge().apply(plan, plan)
        path = self.vault/self.note
        path.write_text(path.read_text().replace("Fixture project documentation.", "Owner changed this section."))
        (self.project/"README.md").write_text("# FactoryOS-v2\nNew source content.\n")
        with self.assertRaisesRegex(SafetyError, "edited"):
            self.knowledge().sync_once()
        self.assertIn("Owner changed", path.read_text())

    def test_secret_and_arbitrary_scope_changes_are_rejected(self):
        with self.assertRaises(SafetyError):
            self.knowledge().propose(self.summary, "token github_pat_" + "A"*40)
        for changes in [{"source_docs": ["../private.json"]}, {"read_notes": ["00-Dashboard/Home.md"]}, {"interval_seconds": 0}]:
            with self.assertRaises(SafetyError):
                self.knowledge().configure(changes)

    def test_mcp_exposes_only_scoped_read_search_and_proposal_tools(self):
        from agentos import mcp
        names = {tool['name'] for tool in mcp.TOOLS}
        self.assertEqual(names, {'knowledge_status','knowledge_read','knowledge_search','knowledge_propose'})
        with patch.object(mcp, 'Hub', return_value=self.hub):
            result = mcp.handle({'method':'tools/call','params':{'name':'knowledge_read','arguments':{'target':self.summary}}}, self.config_file, 'agent')
            self.assertFalse(result['isError'])
            denied = mcp.handle({'method':'tools/call','params':{'name':'knowledge_read','arguments':{'target':'Notes/Existing.md'}}}, self.config_file, 'agent')
            self.assertTrue(denied['isError'])
        with self.assertRaises(ValueError):
            mcp.handle({'method':'tools/call','params':{'name':'knowledge_apply','arguments':{}}}, self.config_file, 'agent')

    def test_pending_sync_plan_rebases_when_owner_adds_introduction(self):
        first = self.knowledge().sync_once()['staged']['plan_id']
        (self.vault/self.note).write_text('# Owner introduction\n',encoding='utf-8')
        second = self.knowledge().sync_once()['staged']['plan_id']
        self.assertNotEqual(first, second)
        self.assertTrue(self.knowledge().plan(second)['content'].startswith('# Owner introduction'))

    def test_missing_write_receipt_never_repeats_filesystem_write(self):
        plan = self.knowledge().propose(self.summary, "# One approved update\n")
        original = self.listener.request
        def request(method, route, body=None):
            previous = self.listener.persist
            if route == '/pulse' and body.get('kind') == 'write':
                self.listener.persist = False
            try:
                return original(method, route, body)
            finally:
                self.listener.persist = previous
        self.listener.request = request
        with self.assertRaises(SafetyError):
            self.knowledge().apply(plan["plan_id"], plan["plan_id"])
        self.assertIn("One approved update", (self.vault/self.summary).read_text())
        self.assertFalse(json.loads(self.config_file.read_text())["write"]["enabled"])
        self.assertEqual(len([call for call in self.listener.calls if call[1].startswith('/prewrite')]), 1)
