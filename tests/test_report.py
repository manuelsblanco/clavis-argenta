import json
import tempfile
import unittest
from pathlib import Path

from clavis.findings import make_finding
from clavis.report import coverage, load_report, rebuild_report, render_sarif, write_report


def result_with(findings, kind="semgrep", target="/repo", state="completed"):
    for finding in findings:
        finding["task"] = f"{kind}|{target}"
    return {"type": kind, "target": target, "asset": target, "state": state, "command": ["semgrep"],
            "findings": findings}


def sample_findings():
    return [
        make_finding(source="semgrep", asset="/repo", rule="eval", title="<script>alert(1)</script>",
                     severity="high", remediation="Fix", location="app.py:3",
                     evidence={"path": "app.py", "line": 3}),
        make_finding(source="headers", asset="https://a.test", rule="csp-missing", title="CSP",
                     severity="medium", remediation="Add CSP"),
    ]


META = {"clavis_version": "test", "started": "s", "finished": "f", "profile": "quiet",
        "profile_settings": {"nmap_top_ports": 20, "zap_minutes": 1}, "semgrep_configs": ["p/x"],
        "scope": {"authorization": {"owner": "o", "reference": "r", "expires": "2099-01-01"},
                  "allowed_networks": [], "never_touch": [], "digest": "abc"},
        "resolution": [{"target": "https://b.test", "ips": ["198.51.100.1"], "allowed": False, "reason": "fuera"}],
        "tool_versions": {"semgrep": "1.0"}}


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_writes_all_formats_and_applies_triage(self):
        findings = sample_findings()
        triage = {findings[0]["id"]: {"status": "false_positive", "reason": "test code"}}
        write_report(self.folder, META, [result_with(findings)], triage)
        for name in ("summary.json", "summary.md", "summary.html", "summary.sarif"):
            self.assertTrue((self.folder / name).is_file(), name)
        meta, results = load_report(self.folder)
        self.assertEqual(results[0]["findings"][0]["status"], "false_positive")
        html = (self.folder / "summary.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        md = (self.folder / "summary.md").read_text(encoding="utf-8")
        self.assertIn("## Qué no se ha revisado", md)
        self.assertIn("0 alta", md)  # the high finding is a false positive
        self.assertIn("Qué hacer primero", html)
        self.assertIn("Descartados por una persona", html)

    def test_sarif_locations_levels_and_suppressions(self):
        findings = sample_findings()
        findings[1]["status"] = "accepted_risk"
        sarif = render_sarif([result_with(findings)])
        results = sarif["runs"][0]["results"]
        self.assertEqual(results[0]["level"], "error")
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3)
        self.assertNotIn("locations", results[1])
        self.assertIn("suppressions", results[1])

    def test_coverage_lists_gaps(self):
        results = [result_with([], kind="nmap", target="192.0.2.1"), result_with([], kind="trivy", state="skipped")]
        titles = [title for title, _ in coverage(META, results)]
        self.assertTrue(any("puertos TCP" in t for t in titles))
        self.assertTrue(any("no ejecutada" in t for t in titles))
        self.assertTrue(any("fuera del alcance" in t for t in titles))

    def test_rebuild_upgrades_legacy_report(self):
        out = self.folder / "01-semgrep-repo"
        out.mkdir()
        (out / "semgrep.json").write_text(json.dumps({"results": [
            {"check_id": "x.y", "path": "/repo/a.py", "start": {"line": 1}, "extra": {"severity": "WARNING"}}]}),
            encoding="utf-8")
        legacy = [{"type": "semgrep", "target": "/repo", "state": "completed", "output": str(out)},
                  {"type": "web_headers", "target": "https://a.test", "state": "completed",
                   "data": {"status": 200, "headers": {}, "hints": ["x"]}}]
        (self.folder / "summary.json").write_text(json.dumps(legacy), encoding="utf-8")
        _, results = rebuild_report(self.folder, {})
        self.assertEqual(results[0]["findings"][0]["severity"], "medium")
        self.assertEqual(results[0]["output"], "01-semgrep-repo")
        self.assertIn("Informe antiguo", results[1]["parse_note"])
        self.assertEqual(json.loads((self.folder / "summary.json").read_text())["format"], 2)

    def test_rebuild_rejects_output_outside_report(self):
        with tempfile.TemporaryDirectory() as other:
            data = {"format": 2, "meta": {}, "results": [
                {"type": "semgrep", "target": "/repo", "state": "completed", "output": other}]}
            (self.folder / "summary.json").write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                rebuild_report(self.folder, {})


if __name__ == "__main__":
    unittest.main()
