"""Isolated fixtures only. These tests never use the real vault, key or listener."""
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from agentos.core import Hub, Listener, SafetyError, digest, safe_path
from agentos.indexer import git_blob, validate_snapshot, stage_index, project_context

TEST_ROOT = Path(__file__).resolve().parents[1]/".agentos/test-fixtures"


def fixture_directory():
    TEST_ROOT.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=TEST_ROOT)


class FixtureListener:
    """Test double writes only the temporary fixture's log, never live evidence."""
    def __init__(self, vault):
        self.vault, self.calls, self.persist, self.fail, self.prewrite_deny = vault, [], True, False, False

    def health(self):
        if self.fail:
            raise SafetyError("test listener unavailable")
        return {"ok": True, "version": "test-fixture", "notes": 1}

    def request(self, method, route, body=None):
        self.calls.append((method, route, body))
        if self.fail or (route.startswith("/prewrite") and self.prewrite_deny):
            raise SafetyError("test rejection")
        if route == "/pulse" and self.persist:
            directory = self.vault/".obsidian/plugins/hivemynd/access-log"
            directory.mkdir(parents=True, exist_ok=True)
            action = "search" if body["kind"] == "scan" else body["kind"]
            groups = [body["texts"]] if action == "search" else [[note] for note in body["texts"]]
            with (directory/"2000-01-01.jsonl").open("a", encoding="utf-8") as handle:
                for group in groups:
                    handle.write(json.dumps({"t": int(time.time()*1000), "agent": body["agent"],
                        "action": action, "notes": group, "source": body["source"],
                        "purpose": "UNIT TEST FIXTURE"})+"\n")
        return {"ok": True, "lit": len(body.get("texts", []))} if body else {}


class HubTests(unittest.TestCase):
    def setUp(self):
        self.temp = fixture_directory()
        root = Path(self.temp.name)
        self.vault, self.workspace = root/"vault", root/"workspace"
        self.workspace.mkdir()
        (self.vault/"Notes").mkdir(parents=True)
        (self.vault/"Notes/Existing.md").write_text("# Existing\nA real fixture task.\n", encoding="utf-8")
        self.settings = self.vault/".obsidian/plugins/hivemynd/data.json"
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text(json.dumps({"policies": {}, "logSearches": True}))
        self.config = {"vault": str(self.vault), "state_dir": ".agentos", "read_folders": ["Notes"],
                       "hivemynd": {"verify_seconds": 0}, "max_note_bytes": 50000,
                       "write": {"enabled": False, "allowed_notes": ["Notes/New.md", "Notes/Existing.md"]}}
        self.config_file = self.workspace/"config.json"
        self.listener = FixtureListener(self.vault)
        self.reload()

    def reload(self):
        self.config_file.write_text(json.dumps(self.config), encoding="utf-8")
        self.hub = Hub(self.config_file, listener=self.listener)

    def tearDown(self):
        assert TEST_ROOT in Path(self.temp.name).resolve().parents
        self.temp.cleanup()

    def test_read_and_correlate_log(self):
        result = self.hub.read("Notes/Existing.md")
        self.assertIn("fixture task", result["content"])
        self.assertTrue(result["receipt"]["hivemynd_verified"])
        self.assertEqual(result["receipt"]["sha256"], digest((self.vault/"Notes/Existing.md").read_bytes()))

    def test_search_logs_only_actual_matches(self):
        result = self.hub.search("fixture")
        self.assertEqual([m["path"] for m in result["matches"]], ["Notes/Existing.md"])
        self.assertEqual(result["receipt"]["events"][0]["entry"]["action"], "search")

    def test_empty_search_no_fabricated_pulse(self):
        result = self.hub.search("missing-string")
        self.assertEqual(result["matches"], [])
        self.assertEqual(self.listener.calls, [])
        self.assertFalse(result["receipt"]["hivemynd_verified"])

    def test_context_budget_and_audit(self):
        result = self.hub.context("fixture", 100)
        self.assertLessEqual(result["characters"], 100)
        self.assertTrue(result["notes"][0]["receipt"]["hivemynd_verified"])

    def test_path_attacks(self):
        for rel in ["../secret.md", "Notes/../secret.md", "C:/secret.md", "C:secret.md", "//host/note.md",
                    "Notes\\Existing.md", "Notes/Existing.md:ads", ".obsidian/data.md", "Notes/.secret.md",
                    "Notes/nul.md", "Notes/x./file.md", "Notes//file.md", "Notes/a.txt", "Notes/x\x00.md"]:
            with self.subTest(rel=rel), self.assertRaises(SafetyError):
                self.hub.read(rel)
        self.assertEqual(self.listener.calls, [])

    def test_read_outside_allowlist(self):
        with self.assertRaises(SafetyError):
            self.hub.read("Elsewhere/Note.md")

    def test_retired_note_is_excluded_from_read_search_and_staging(self):
        self.config["retired_notes"] = ["Notes/Existing.md"]
        self.reload()
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")
        self.assertEqual(self.hub.search("fixture")["matches"], [])
        with self.assertRaises(SafetyError):
            self.hub.stage("Notes/Existing.md", "Historical note replacement")

    def test_dependent_update_waits_for_verified_create_and_preserves_backup(self):
        first = self.hub.stage("Notes/New.md", "# Initial approved content\n")
        second = self.hub.stage("Notes/New.md", "# Updated approved content\n", after_plan=first["plan_id"])
        self.assertFalse((self.vault/"Notes/New.md").exists())
        self.config["write"]["enabled"] = True
        self.reload()
        with self.assertRaisesRegex(SafetyError, "preceding plan"):
            self.hub.apply(second["plan_id"], second["plan_id"])
        self.hub.apply(first["plan_id"], first["plan_id"])
        self.hub.apply(second["plan_id"], second["plan_id"])
        self.assertEqual((self.vault/"Notes/New.md").read_text(), "# Updated approved content\n")
        self.assertEqual((self.hub.state/"backups"/(second["plan_id"]+".md")).read_text(), "# Initial approved content\n")

    def test_dependent_plan_cannot_switch_note_targets(self):
        first = self.hub.stage("Notes/New.md", "# First\n")
        with self.assertRaises(SafetyError):
            self.hub.stage("Notes/Existing.md", "# Other\n", after_plan=first["plan_id"])

    def test_hidden_folder_policy_and_fallback(self):
        self.settings.write_text(json.dumps({"logSearches": True, "policies": {"another-agent": {"deny": "Notes"}}}))
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")
        self.assertEqual(self.hub.search("fixture")["matches"], [])

    def test_scoped_policy(self):
        self.settings.write_text(json.dumps({"logSearches": True, "policies": {
            "another-agent": {"deny": "Notes"}, "codex": {"deny": "", "readOnly": True}}}))
        self.hub.read("Notes/Existing.md")
        self.config["write"]["enabled"] = True
        self.reload()
        plan = self.hub.stage("Notes/New.md", "approved text")["plan_id"]
        with self.assertRaises(SafetyError):
            self.hub.apply(plan, plan)

    def test_listener_required(self):
        self.listener.fail = True
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")

    def test_missing_persisted_event_is_failure(self):
        self.listener.persist = False
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")
        journal = (self.hub.state/"operations.jsonl").read_text()
        self.assertIn("telemetry_unverified", journal)

    def test_log_not_trusted_for_wrong_source(self):
        self.hub.read("Notes/Existing.md")
        self.listener.persist = False
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")

    def test_stage_does_not_write_vault(self):
        result = self.hub.stage("Notes/New.md", "# Proposed\n")
        self.assertFalse((self.vault/"Notes/New.md").exists())
        self.assertTrue(Path(result["review_file"]).exists())
        self.assertFalse(result["vault_modified"])
        self.assertEqual(self.listener.calls, [])

    def test_expected_hash_prevents_stale_progress_plan(self):
        with self.assertRaises(SafetyError):
            self.hub.stage("Notes/Existing.md", "stale content", expected_before="0"*64)
        self.assertFalse((self.hub.state/"plans").exists())

    def test_write_disabled(self):
        plan = self.hub.stage("Notes/New.md", "text")["plan_id"]
        with self.assertRaises(SafetyError):
            self.hub.apply(plan, plan)
        self.assertFalse((self.vault/"Notes/New.md").exists())

    def test_plan_requires_exact_approval(self):
        self.config["write"]["enabled"] = True
        self.reload()
        plan = self.hub.stage("Notes/New.md", "text")["plan_id"]
        with self.assertRaises(SafetyError):
            self.hub.apply(plan, "yes")

    def test_create_update_backup(self):
        self.config["write"]["enabled"] = True
        self.reload()
        plan = self.hub.stage("Notes/New.md", "# First\n")["plan_id"]
        self.assertTrue(self.hub.apply(plan, plan)["hivemynd_verified"])
        plan2 = self.hub.stage("Notes/New.md", "# Second\n")["plan_id"]
        self.hub.apply(plan2, plan2)
        self.assertEqual((self.vault/"Notes/New.md").read_text(), "# Second\n")
        self.assertEqual((self.hub.state/"backups"/(plan2+".md")).read_text(), "# First\n")

    def test_stale_plan_cannot_overwrite(self):
        self.config["write"]["enabled"] = True
        self.reload()
        plan = self.hub.stage("Notes/Existing.md", "# Replacement")["plan_id"]
        (self.vault/"Notes/Existing.md").write_text("User edit")
        with self.assertRaises(SafetyError):
            self.hub.apply(plan, plan)
        self.assertEqual((self.vault/"Notes/Existing.md").read_text(), "User edit")

    def test_tampered_plan_rejected(self):
        self.config["write"]["enabled"] = True
        self.reload()
        result = self.hub.stage("Notes/New.md", "reviewed")
        Path(result["review_file"]).write_text("unreviewed")
        with self.assertRaises(SafetyError):
            self.hub.apply(result["plan_id"], result["plan_id"])

    def test_prewrite_denial_keeps_file_absent(self):
        self.config["write"]["enabled"] = True
        self.reload()
        plan = self.hub.stage("Notes/New.md", "text")["plan_id"]
        self.listener.prewrite_deny = True
        with self.assertRaises(SafetyError):
            self.hub.apply(plan, plan)
        self.assertFalse((self.vault/"Notes/New.md").exists())

    def test_hardlink_escape(self):
        outside = self.workspace/"outside.md"
        outside.write_text("outside")
        try:
            os.link(outside, self.vault/"Notes/linked.md")
        except PermissionError:
            self.skipTest("Sandbox does not grant hardlink creation")
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/linked.md")

    def test_symlink_escape(self):
        outside = self.workspace/"outside.md"
        outside.write_text("outside")
        try:
            (self.vault/"Notes/linked.md").symlink_to(outside)
        except OSError:
            self.skipTest("OS does not grant symlink creation")
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/linked.md")

    def test_secret_in_proposed_note(self):
        with self.assertRaises(SafetyError):
            self.hub.stage("Notes/New.md", "-----BEGIN RSA PRIVATE KEY-----")

    def test_oversized_note(self):
        self.config["max_note_bytes"] = 3
        self.reload()
        with self.assertRaises(SafetyError):
            self.hub.read("Notes/Existing.md")

    def test_readonly_allowlist_cannot_stage_any_note(self):
        with self.assertRaises(SafetyError):
            self.hub.stage("Notes/Arbitrary.md", "text")

    def test_new_note_stage_refuses_concurrent_creation(self):
        staged = self.hub.stage("Notes/New.md", "proposed", expected_absent=True)
        self.assertIsNone(json.loads(Path(staged['manifest']).read_text())['before_sha256'])
        (self.vault / "Notes/New.md").write_text("Other session's work")
        with self.assertRaisesRegex(SafetyError, "New note appeared"):
            self.hub.stage("Notes/New.md", "proposed", expected_absent=True)
        self.assertEqual((self.vault / "Notes/New.md").read_text(), "Other session's work")

    def test_project_workflow_uses_source_without_vault_write(self):
        raw = b"# Fixture architecture\nA documented design decision.\n"
        self.config["projects"] = {"FixtureProject": {"repository": "fixture/project",
            "docs": ["docs/architecture.md"], "note": "Notes/New.md"}}
        self.reload()
        snapshot = {"repository": "fixture/project", "revision": "a"*40, "origin": "UNIT TEST FIXTURE",
            "files": [{"path": "docs/architecture.md", "content": raw.decode(),
                       "git_blob_sha": git_blob(raw), "sha256": digest(raw)}]}
        path = self.workspace/"snapshot.json"
        path.write_text(json.dumps(snapshot))
        staged = stage_index(self.hub, "FixtureProject", path)
        self.assertIn("documented design decision", Path(staged["review_file"]).read_text())
        self.assertFalse((self.vault/"Notes/New.md").exists())
        context = project_context(self.hub, "FixtureProject", path)
        self.assertEqual(context["project_documents"][0]["sha256"], digest(raw))
        self.assertEqual(context["vault"]["notes"], [])


class ListenerTests(unittest.TestCase):
    def test_reject_remote_proxy_redirect_urls(self):
        for url in ["https://127.0.0.1", "http://localhost:27183", "http://0.0.0.0:27183",
                    "http://example.com", "http://127.0.0.1@evil.com", "http://127.0.0.1/path",
                    "http://127.0.0.1?key=x", "http://127.0.0.1#fragment"]:
            with self.subTest(url=url), self.assertRaises(SafetyError):
                Listener({"url": url, "key_file": "unused"}, Path("vault"), Path("workspace"))

    def test_invalid_key_bare_health_is_not_success(self):
        listener = object.__new__(Listener)
        with patch.object(listener, "request", return_value={"ok": True}), self.assertRaises(SafetyError):
            listener.health()

    def test_prewrite_plain_deny_is_honored(self):
        # A synthetic key must satisfy the same outside-Git rule as a real key.
        # The workspace itself is now version controlled.
        with tempfile.TemporaryDirectory(prefix="agentos-listener-fixture-") as folder:
            key = Path(folder)/"key"
            key.write_text("fixture-secret")
            listener = Listener({"url": "http://127.0.0.1:27183", "key_file": str(key)}, Path(folder)/"v", Path(folder)/"w")
            with patch("agentos.core.http.client.HTTPConnection") as connection:
                response = connection.return_value.getresponse.return_value
                response.status = 200
                response.getheader.return_value = None
                response.read.return_value = b'{"decision":"deny","reason":"hold"}'
                with self.assertRaises(SafetyError):
                    listener.request("POST", "/prewrite/codex", {})


class IndexTests(unittest.TestCase):
    def test_hash_and_exact_manifest(self):
        raw = b"# Actual fetched content\n"
        project = {"repository": "owner/repo", "docs": ["README.md"]}
        snapshot = {"repository": "owner/repo", "revision": "a"*40, "files": [{
            "path": "README.md", "content": raw.decode(), "sha256": digest(raw), "git_blob_sha": git_blob(raw)}]}
        validate_snapshot(snapshot, project)
        tampered = copy.deepcopy(snapshot)
        tampered["files"][0]["content"] = "changed"
        with self.assertRaises(SafetyError):
            validate_snapshot(tampered, project)
        snapshot["files"].append(snapshot["files"][0])
        with self.assertRaises(SafetyError):
            validate_snapshot(snapshot, project)


if __name__ == "__main__":
    unittest.main()
