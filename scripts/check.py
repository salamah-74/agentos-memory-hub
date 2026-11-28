"""Run isolated tests and save a machine-readable report outside the vault."""
import json
from pathlib import Path
import sys
import unittest

workspace = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(workspace))
suite = unittest.defaultTestLoader.discover(str(workspace/"tests"))
result = unittest.TextTestRunner(verbosity=1).run(suite)
report = {"tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
          "skipped": [{"test": str(test), "reason": reason} for test, reason in result.skipped],
          "passed": result.testsRun-len(result.failures)-len(result.errors)-len(result.skipped)}
state = workspace/".agentos"
state.mkdir(exist_ok=True)
(state/"test-results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
print(json.dumps(report, indent=2))
raise SystemExit(0 if result.wasSuccessful() else 1)
