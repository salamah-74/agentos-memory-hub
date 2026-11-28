import unittest
import argparse
import json
from pathlib import Path
import tempfile
from unittest.mock import patch
from scripts import project_workflow as workflow
from scripts.project_workflow import combine_progress


class ProgressTests(unittest.TestCase):
    def test_preserves_note_and_refuses_duplicate(self):
        report = "# Work\n" + "\n".join("## " + s + "\nNone." for s in
            ("Completed", "Validation", "Decisions", "Outstanding issues", "Sources"))
        combined = combine_progress("# Existing\nDecisions remain.\n", report)
        self.assertTrue(combined.startswith("# Existing\nDecisions remain."))
        with self.assertRaises(ValueError):
            combine_progress(combined, report)

    def test_rejects_incomplete_report(self):
        with self.assertRaises(ValueError):
            combine_progress("# Note", "Done")

    def test_child_cli_uses_agentos_directory_and_absolute_config(self):
        with patch.object(workflow.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = '{}'
            workflow.cli("read", "01-Projects/FactoryOS.md")
            self.assertEqual(run.call_args.kwargs["cwd"], workflow.ROOT)
            self.assertIn(str(workflow.CONFIG), run.call_args.args[0])

    def test_after_only_stages_with_original_hash_for_both_projects(self):
        fixtures = workflow.ROOT / '.agentos/test-fixtures'
        fixtures.mkdir(parents=True, exist_ok=True)
        for project in ('FactoryOS-v2', 'AirMX'):
            with self.subTest(project=project), tempfile.TemporaryDirectory(dir=fixtures) as folder:
                root = Path(folder)
                config = root/'config.json'
                original = json.dumps({'write': {'enabled': False}, 'projects': {project: {'note': '01-Projects/'+project+'.md'}}})
                config.write_text(original)
                report = root/'report.md'
                report.write_text('# Test fixture only\n'+'\n'.join('## '+s+'\nNone.' for s in workflow.SECTIONS))
                with patch.object(workflow,'ROOT',root), patch.object(workflow,'CONFIG',config), patch.object(workflow,'cli') as cli:
                    cli.side_effect = [{'content':'# Existing decisions', 'receipt':{'sha256':'a'*64}}, {'plan_id':'fixture','vault_modified':False}]
                    result = workflow.run(argparse.Namespace(phase='after',project=project,report_file=str(report)))
                    self.assertTrue(result['approval_required'])
                    self.assertEqual([c.args[0] for c in cli.call_args_list], ['read','stage'])
                    self.assertIn('--expected-before',cli.call_args_list[1].args)
                    self.assertIn('a'*64,cli.call_args_list[1].args)
                    self.assertEqual(config.read_text(), original)
                    prepared = next((root/'.agentos/progress').glob('*.md')).read_text()
                    self.assertTrue(prepared.startswith('# Existing decisions'))

    def test_missing_note_is_allowed_only_for_approved_bootstrap(self):
        entry = {'note': '01-Projects/FactoryOS-v2.md', 'allow_missing_note': True}
        with patch.object(workflow, 'cli', side_effect=workflow.CLIError({'type': 'FileNotFoundError', 'error': 'absent'})):
            note = workflow.project_note(entry, 'FactoryOS-v2')
            self.assertTrue(note['missing'])
            self.assertIsNone(note['receipt'])
            with self.assertRaises(workflow.CLIError):
                workflow.project_note({'note': entry['note']}, 'FactoryOS-v2')
        for kind in ('SafetyError', 'PermissionError', 'ConnectionRefusedError', 'UnknownCLIError'):
            with self.subTest(kind=kind), patch.object(workflow, 'cli', side_effect=workflow.CLIError({'type': kind, 'error': 'denied'})):
                with self.assertRaises(workflow.CLIError):
                    workflow.project_note(entry, 'FactoryOS-v2')

    def test_local_context_is_fresh_and_after_stages_new_note_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config = root / 'config.json'
            entry = {'note': '01-Projects/FactoryOS-v2.md', 'root': str(root / 'project'), 'allow_missing_note': True}
            config.write_text(json.dumps({'write': {'enabled': False}, 'projects': {'FactoryOS-v2': entry}}))
            missing = workflow.CLIError({'type': 'FileNotFoundError', 'error': 'absent'})
            context = {'revision': 'a' * 40, 'working_tree_modified': True, 'project_documents': []}
            with patch.object(workflow, 'ROOT', root), patch.object(workflow, 'CONFIG', config), patch.object(workflow, 'cli') as cli:
                cli.side_effect = [missing, context]
                before = workflow.run(argparse.Namespace(phase='before', project='FactoryOS-v2', head='a' * 40))
                self.assertTrue(before['project_note']['missing'])
                self.assertTrue(before['context']['working_tree_modified'])
                self.assertEqual(cli.call_args.args, ('project-context', 'FactoryOS-v2'))
                cli.side_effect = [missing, context]
                with self.assertRaisesRegex(ValueError, 'verified task revision'):
                    workflow.run(argparse.Namespace(phase='before', project='FactoryOS-v2', head='b' * 40))
                report = root / 'report.md'
                report.write_text('# Fixture\n' + '\n'.join('## ' + s + '\nNone.' for s in workflow.SECTIONS))
                cli.side_effect = [missing, {'plan_id': 'fixture', 'vault_modified': False}]
                after = workflow.run(argparse.Namespace(phase='after', project='FactoryOS-v2', report_file=str(report)))
                self.assertFalse(after['vault_modified'])
                self.assertIn('--expected-absent', cli.call_args.args)
                self.assertNotIn('--expected-before', cli.call_args.args)


