import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from clavis.cli import main
from tests.helpers import fake_resolver, targets, write_json

FAKE_SEMGREP = """#!/bin/sh
if [ -n "$FAKE_CLEAN" ]; then
  echo '{"results": []}' > semgrep.json
else
  echo '{"results": [{"check_id": "r.eval", "path": "a.py", "start": {"line": 1}, "extra": {"severity": "ERROR"}}]}' > semgrep.json
fi
"""
FAKE_TRIVY = """#!/bin/sh
echo '{"Results": []}' > trivy.json
"""
TODAY = date(2026, 12, 28)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        self.repo = Path(self.tmp.name) / "repo"
        self.bin = Path(self.tmp.name) / "bin"
        for folder in (self.root, self.repo, self.bin):
            folder.mkdir()
        for name, body in (("semgrep", FAKE_SEMGREP), ("trivy", FAKE_TRIVY)):
            path = self.bin / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        self.env = mock.patch.dict(os.environ, {"PATH": str(self.bin), "FAKE_CLEAN": ""})
        self.versions = mock.patch("clavis.runners.tool_versions", return_value={"semgrep": "fake"})
        self.env.start()
        self.versions.start()
        self.resolver = fake_resolver({"app.example.test": ["192.0.2.10"], "evil.example.test": ["198.51.100.9"]})

    def tearDown(self):
        self.versions.stop()
        self.env.stop()
        self.tmp.cleanup()

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv), root=self.root, resolver=self.resolver, today=TODAY)
        return code, out.getvalue() + err.getvalue()

    def config(self, **overrides):
        write_json(self.root / "targets.json", targets(**overrides))

    def reports(self):
        return sorted(p for p in (self.root / "reports").iterdir() if p.is_dir())

    def test_init_creates_private_template(self):
        code, _ = self.cli("init")
        self.assertEqual(code, 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.root / "targets.json").st_mode), 0o600)
        self.assertIn("authorization", json.loads((self.root / "targets.json").read_text()))

    def test_plan_marks_out_of_scope_targets(self):
        self.config(web=["https://app.example.test"], servers=["evil.example.test"])
        code, output = self.cli("plan", "--zap")
        self.assertEqual(code, 0)
        self.assertIn("alcance OK   https://app.example.test", output)
        self.assertIn("FUERA DE ALCANCE evil.example.test", output)
        self.assertIn("zap: https://app.example.test", output)
        self.assertNotIn("nmap:", output)

    def test_plan_scans_every_validated_ip_with_the_right_family(self):
        self.resolver = fake_resolver({"dual.example.test": ["192.0.2.30", "2001:db8::30"]})
        self.config(servers=["dual.example.test"], allowed_networks=["192.0.2.0/24", "2001:db8::/32"])
        with mock.patch("clavis.runners.shutil.which", return_value="/usr/bin/nmap"):
            from clavis.runners import plan_tasks
            from clavis.scope import load_targets
            tasks, _ = plan_tasks(load_targets(self.root / "targets.json"), resolver=self.resolver)
        commands = {t["target"]: t["command"] for t in tasks}
        self.assertNotIn("-6", commands["192.0.2.30"])
        self.assertEqual(commands["2001:db8::30"][:2], ["nmap", "-6"])
        self.assertEqual(commands["2001:db8::30"][-1], "2001:db8::30")

    def test_zap_uses_host_network_only_for_loopback_targets(self):
        from clavis.runners import plan_tasks
        from clavis.scope import validate_targets
        self.resolver = fake_resolver({"localhost": ["127.0.0.1"], "app.example.test": ["192.0.2.10"]})
        data = validate_targets(targets(web=["https://localhost:8443", "https://app.example.test"],
                                        allowed_networks=["127.0.0.0/8", "192.0.2.0/24"]))
        tasks, _ = plan_tasks(data, zap=True, resolver=self.resolver)
        zap = {t["target"]: t["command"] for t in tasks if t["kind"] == "zap"}
        self.assertIn("--network=host", zap["https://localhost:8443"])
        self.assertNotIn("--network=host", zap["https://app.example.test"])

    def test_run_without_execute_does_nothing(self):
        self.config(repos=[str(self.repo)])
        code, output = self.cli("run")
        self.assertEqual(code, 0)
        self.assertIn("--execute", output)
        self.assertFalse((self.root / "reports").exists())

    def test_execute_refused_without_authorization(self):
        self.config(repos=[str(self.repo)], authorization={"owner": "", "reference": "", "expires": ""})
        code, output = self.cli("run", "--execute")
        self.assertEqual(code, 2)
        self.assertIn("autorización", output)
        self.assertFalse((self.root / "reports").exists())

    def test_execute_refused_when_any_target_out_of_scope(self):
        self.config(servers=["evil.example.test"], repos=[str(self.repo)])
        code, output = self.cli("run", "--execute")
        self.assertEqual(code, 2)
        self.assertIn("fuera de alcance", output)

    def test_full_cycle_run_triage_fail_on_retest_diff(self):
        self.config(repos=[str(self.repo)])
        code, _ = self.cli("run", "--execute", "--fail-on", "high")
        self.assertEqual(code, 3)
        [first] = self.reports()
        self.assertEqual(stat.S_IMODE(os.stat(first).st_mode), 0o700)
        audit = json.loads((first / "audit.json").read_text())
        self.assertEqual(audit["authorization"]["reference"], "AUTH-1")
        self.assertEqual(len((self.root / "reports" / "audit.log").read_text().splitlines()), 1)

        _, listing = self.cli("findings", str(first))
        finding_id = listing.split()[0]
        self.assertIn("sin verificar", listing)

        code, _ = self.cli("triage", finding_id, "--status", "accepted_risk", "--reason", "legacy module, ticket open")
        self.assertEqual(code, 0)
        self.cli("render", str(first))
        _, listing = self.cli("findings", str(first))
        self.assertIn("riesgo aceptado", listing)
        self.cli("triage", finding_id, "--status", "unverified")

        os.environ["FAKE_CLEAN"] = "1"
        code, output = self.cli("retest", str(first), finding_id, "--execute")
        self.assertEqual(code, 0)
        self.assertIn("CORREGIDO", output)
        second = self.reports()[-1]
        self.assertEqual(json.loads((second / "summary.json").read_text())["meta"]["retest_of"]["finding"], finding_id)

        code, output = self.cli("diff", str(first), str(second), "--json")
        self.assertEqual(code, 0)
        self.assertEqual([f["id"] for f in json.loads(output)["fixed"]], [finding_id])

    def test_missing_tool_is_skipped(self):
        (self.bin / "trivy").unlink()
        self.config(repos=[str(self.repo)])
        code, _ = self.cli("run", "--execute")
        self.assertEqual(code, 0)
        data = json.loads((self.reports()[0] / "summary.json").read_text())
        states = {r["type"]: r["state"] for r in data["results"]}
        self.assertEqual(states, {"semgrep": "completed", "trivy": "skipped", "sbom": "skipped", "gitleaks": "skipped"})
        gitleaks = next(r for r in data["results"] if r["type"] == "gitleaks")
        self.assertIn("Git", gitleaks["detail"])

    def test_triage_requires_reason(self):
        code, output = self.cli("triage", "abc", "--status", "verified")
        self.assertEqual(code, 2)
        self.assertIn("--reason", output)


if __name__ == "__main__":
    unittest.main()
