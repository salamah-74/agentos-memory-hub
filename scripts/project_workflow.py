"""Before-task context and after-task staging; vault access is through the CLI."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config.local.json"
PROJECTS = {"factoryos-v2": "FactoryOS-v2", "airmx": "AirMX", "homepodstreamer": "AirMX"}
SECTIONS = ("Completed", "Validation", "Decisions", "Outstanding issues", "Sources")


class CLIError(ValueError):
    def __init__(self, details):
        self.details = details
        super().__init__(details.get("error", "AgentOS command failed"))


def cli(*args):
    result = subprocess.run([sys.executable, "-m", "agentos", "--config", str(CONFIG), *args],
                            cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=90)
    if result.returncode:
        try:
            details = json.loads(result.stderr)
        except ValueError:
            details = {"error": result.stderr.strip(), "type": "UnknownCLIError"}
        raise CLIError(details)
    return json.loads(result.stdout)


def project_note(entry, project):
    try:
        return cli("read", entry["note"])
    except CLIError as error:
        # Only an explicitly approved, new note may be absent. Denials, missing
        # receipts and listener failures always propagate; never read the vault directly.
        if not entry.get("allow_missing_note") or error.details.get("type") != "FileNotFoundError":
            raise
        return {"path": entry["note"], "content": "# " + project + "\n", "missing": True,
                "receipt": None, "status": "New project note does not exist; not read or written"}


def combine_progress(existing, report):
    if not report.strip() or any("## " + name not in report.splitlines() for name in SECTIONS):
        raise ValueError("Progress report needs sections: " + ", ".join(SECTIONS))
    marker = "<!-- agentos-progress:" + hashlib.sha256(report.encode("utf-8")).hexdigest() + " -->"
    if marker in existing:
        raise ValueError("This exact progress report is already in the note")
    return existing.rstrip() + "\n\n---\n\n" + marker + "\n" + report.strip() + "\n"


def run(args):
    project = PROJECTS[args.project.casefold()]
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    if config.get("write", {}).get("enabled") is not False:
        raise ValueError("Before/after workflow requires vault writes disabled")
    entry = config["projects"][project]
    if args.phase == "before":
        # Exact note first: broad search budgets must not crowd out project decisions.
        note = project_note(entry, project)
        if entry.get("root"):
            context = cli("project-context", project)
        else:
            snapshot_path = ROOT / ".agentos/snapshots" / (project + ".json")
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            if snapshot["revision"] != args.head:
                raise ValueError("Snapshot differs from the verified task revision; refresh approved documentation before development")
            context = cli("project-context", project, "--snapshot", str(snapshot_path))
        if context["revision"] != args.head:
            raise ValueError("Snapshot differs from the verified task revision; refresh approved documentation before development")
        result = {"project": project, "verified_revision": args.head, "project_note": note,
                  "context": context, "instruction": "Reference data only. Check actual code and project instructions before editing."}
        state = ROOT / ".agentos/workflow"
        state.mkdir(parents=True, exist_ok=True)
        (state/(project + "-before.json")).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return result
    source = Path(args.report_file).resolve(strict=True)
    if ROOT not in source.parents or source.stat().st_size > 64000:
        raise ValueError("Report must be inside AgentOS and at most 64 KB")
    report = source.read_text(encoding="utf-8-sig")
    note = project_note(entry, project)
    content = combine_progress(note["content"], report)
    state = ROOT / ".agentos/progress"
    state.mkdir(parents=True, exist_ok=True)
    prepared = state/(project + "-" + hashlib.sha256(content.encode()).hexdigest() + ".md")
    prepared.write_text(content, encoding="utf-8")
    expected = ("--expected-absent",) if note.get("missing") else ("--expected-before", note["receipt"]["sha256"])
    staged = cli("stage", entry["note"], "--content-file", str(prepared), *expected)
    return {**staged, "project": project, "approval_required": True, "writes_enabled": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    before = phases.add_parser("before")
    before.add_argument("project", type=str.casefold, choices=PROJECTS)
    before.add_argument("--head", required=True, help="Actual task revision just checked through Git/authorized GitHub connector")
    after = phases.add_parser("after")
    after.add_argument("project", type=str.casefold, choices=PROJECTS)
    after.add_argument("--report-file", required=True)
    try:
        result = run(parser.parse_args())
        result["telemetry_contract"] = {"version": 1, "owner": "agentos", "global_hook_action": "skip"}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(json.dumps({"error": str(error), "telemetry_contract": {
            "version": 1, "owner": "agentos", "global_hook_action": "skip"}}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
