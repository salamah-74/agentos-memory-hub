"""Seal connector-fetched UTF-8 documentation; no network or credential handling."""
import argparse
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("input")
parser.add_argument("output")
args = parser.parse_args()
workspace = Path(__file__).resolve().parents[1]
source, target = Path(args.input).resolve(), Path(args.output).resolve()
if workspace not in source.parents or workspace not in target.parents:
    raise SystemExit("Input and output must be inside this integration workspace")
if source.stat().st_size > 2*1024*1024:
    raise SystemExit("Snapshot exceeds 2 MiB")
snapshot = json.loads(source.read_text(encoding="utf-8"))
for item in snapshot["files"]:
    data = item["content"].encode("utf-8")
    actual = hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    if actual != item["git_blob_sha"]:
        raise SystemExit("Git blob hash mismatch: " + item["path"])
    item["sha256"] = hashlib.sha256(data).hexdigest()
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"Verified and sealed {len(snapshot['files'])} source documents")
