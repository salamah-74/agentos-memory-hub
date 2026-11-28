"""Explicit documentation manifests only. No clone, source-tree import or network access."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

from .core import SafetyError, beneath, digest, read_bounded, safe_path


def git(root, *args):
    result = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), *args],
                            capture_output=True, text=True, encoding="utf-8", timeout=15, check=True)
    return result.stdout.strip()


def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def local_snapshot(hub, project):
    root = Path(project["root"]).resolve(strict=True)
    if beneath(root, hub.vault) or beneath(hub.vault, root):
        raise SafetyError("Project code and vault must be separate")
    if Path(git(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise SafetyError("Project root must be the actual Git root")
    files = []
    for rel in project["docs"]:
        path = safe_path(root, rel)
        git(root, "ls-files", "--error-unmatch", "--", rel)
        raw = read_bounded(path, hub.limit)
        files.append({"path": rel, "content": raw.decode("utf-8"), "sha256": digest(raw),
                      "git_blob_sha": git_blob(raw)})
    status = git(root, "status", "--porcelain", "--untracked-files=no")
    return {"repository": project["repository"], "revision": git(root, "rev-parse", "HEAD"),
            "origin": "local tracked documentation", "dirty": bool(status), "files": files}


def validate_snapshot(snapshot, project):
    if snapshot["repository"] != project["repository"] or not re.fullmatch(r"[0-9a-f]{40}", snapshot["revision"]):
        raise SafetyError("Snapshot repository/revision does not match the approved manifest")
    expected = set(project["docs"])
    paths = [item["path"] for item in snapshot["files"]]
    if len(paths) != len(set(paths)) or set(paths) != expected:
        raise SafetyError("Snapshot must contain exactly the approved documentation files")
    for item in snapshot["files"]:
        # Also validate path syntax without touching a local project directory.
        from .core import relative_note
        relative_note(item["path"])
        raw = item["content"].encode("utf-8")
        if digest(raw) != item["sha256"] or git_blob(raw) != item["git_blob_sha"]:
            raise SafetyError("Documentation content hash mismatch")
    return snapshot


def excerpt(content, limit=2000):
    # Deterministic excerpts rather than generated assertions about completed work.
    lines = content.splitlines()
    summary = "\n".join(lines)[:limit]
    return summary + ("\n\n[Excerpt truncated; follow the source for the complete document.]" if len(content) > limit else "")


def stage_index(hub, name, snapshot_path=None):
    project = hub.config.get("projects", {}).get(name)
    if not project:
        raise SafetyError("Project is not approved/configured; provide its actual repository first")
    if snapshot_path:
        path = Path(snapshot_path).resolve(strict=True)
        if not beneath(path, hub.workspace) or beneath(path, hub.vault):
            raise SafetyError("Snapshot must be in the workspace, outside the vault")
        snapshot = json.loads(read_bounded(path, 2*1024*1024))
    else:
        snapshot = local_snapshot(hub, project)
    validate_snapshot(snapshot, project)
    repo, rev = snapshot["repository"], snapshot["revision"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise SafetyError("Invalid GitHub repository name")
    rows = [f"# {name} — documentation index", "", f"Source: https://github.com/{repo}",
            f"Revision: `{rev}`", f"Acquisition: {snapshot['origin']}",
            f"Working tree modified: {snapshot.get('dirty', 'not applicable (GitHub snapshot)')}", "",
            "These are excerpts of existing project documentation. Claims and test results below are recorded by the source; this indexing operation did not run or verify project software.",
            "Refresh this index before relying on it for development. Source code and operational databases remain outside Obsidian.", ""]
    for item in snapshot["files"]:
        from urllib.parse import quote
        url = f"https://github.com/{repo}/blob/{rev}/{quote(item['path'], safe='/')}"
        rows += [f"## {item['path']}", "", f"[Source document]({url})", f"SHA-256: `{item['sha256']}`", "",
                 *["> " + line for line in excerpt(item["content"]).splitlines()], ""]
    result = hub.stage(project["note"], "\n".join(rows))
    hub._journal({"kind": "project_documentation_index", "project": name,
                  "repository": repo, "revision": rev, "files": [f["path"] for f in snapshot["files"]],
                  "status": "staged_only", "plan_id": result["plan_id"], "vault_modified": False})
    return result


def project_context(hub, name, snapshot_path=None):
    project = hub.config.get("projects", {}).get(name)
    if not project:
        raise SafetyError("Project is not approved/configured")
    if snapshot_path:
        path = Path(snapshot_path).resolve(strict=True)
        if not beneath(path, hub.workspace) or beneath(path, hub.vault):
            raise SafetyError("Snapshot must be inside the workspace and outside the vault")
        snapshot = json.loads(read_bounded(path, 2*1024*1024))
    else:
        snapshot = local_snapshot(hub, project)
    validate_snapshot(snapshot, project)
    vault_context = hub.context(name)
    hub._journal({"kind": "project_context", "project": name, "revision": snapshot["revision"],
                  "files": [f["path"] for f in snapshot["files"]], "status": "read",
                  "hivemynd_reported": False, "reason": "These source documents are outside Obsidian"})
    return {"project": name, "repository": snapshot["repository"], "revision": snapshot["revision"],
            "origin": snapshot["origin"], "working_tree_modified": snapshot.get("dirty", False),
            "freshness": "Captured revision; compare with verified HEAD. Local working-tree changes are reported separately.", "vault": vault_context,
            "project_documents": [{"path": f["path"], "sha256": f["sha256"], "excerpt": excerpt(f["content"])}
                                  for f in snapshot["files"]]}
