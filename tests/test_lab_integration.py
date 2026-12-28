"""End-to-end run against the local Juice Shop lab. Skipped unless CLAVIS_LAB=1.

Start the lab first with `clavis lab up`; the test only reads lab/targets.json and runs the
non-ZAP checks, so it takes a few minutes.
"""

import contextlib
import io
import json
import os
import unittest
from pathlib import Path

from clavis.cli import default_root, main


@unittest.skipUnless(os.environ.get("CLAVIS_LAB") == "1", "set CLAVIS_LAB=1 with the lab running")
class LabIntegrationTest(unittest.TestCase):
    def test_known_weaknesses_are_found(self):
        root = default_root()
        config = root / "lab" / "targets.json"
        self.assertTrue(config.exists(), "run `clavis lab up` first")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            main(["--config", str(config), "run", "--execute", "--offline"], root=root)
        report = Path(out.getvalue().strip().splitlines()[-1].split(": ", 1)[1]).parent
        results = json.loads((report / "summary.json").read_text())["results"]
        rules = {f["rule"] for r in results for f in r["findings"]}
        self.assertIn("csp-missing", rules)
        self.assertTrue(any(r["type"] == "trivy_image" and r["findings"] for r in results))


if __name__ == "__main__":
    unittest.main()
