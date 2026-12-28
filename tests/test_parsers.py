import json
import tempfile
import unittest
from pathlib import Path

from clavis.parsers import nmap_responsive_ports, parse_output, parse_zap_text, zap_failures

NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="23"><state state="closed" reason="conn-refused"/><service name="telnet"/></port>
</ports></host></nmaprun>"""

SEMGREP = {"results": [{"check_id": "python.lang.security.audit.eval-detected", "path": "/repo/app/main.py",
                        "start": {"line": 12},
                        "extra": {"severity": "ERROR", "message": "Avoid eval",
                                  "metadata": {"cwe": ["CWE-95: Eval Injection"], "confidence": "LOW"}}}]}

TRIVY = {"Results": [{"Target": "requirements.txt",
                      "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-0001", "PkgName": "flask",
                                           "InstalledVersion": "1.0", "FixedVersion": "2.0",
                                           "Severity": "HIGH", "CweIDs": ["CWE-20"]}]},
                     {"Target": ".env",
                      "Secrets": [{"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "StartLine": 3,
                                   "Category": "AWS", "Match": "AKIASECRETVALUE", "Code": {"Lines": []}}]},
                     {"Target": "Dockerfile",
                      "Misconfigurations": [{"ID": "DS002", "Title": "Root user", "Severity": "HIGH",
                                             "Resolution": "Add USER", "CauseMetadata": {"StartLine": 1}}]}]}

ZAP = {"site": [{"alerts": [{"pluginid": "10038", "alertRef": "10038-1", "name": "CSP Header Not Set",
                             "riskcode": "2", "confidence": "3", "cweid": "693", "count": "4",
                             "solution": "<p>Set CSP</p>",
                             "instances": [{"uri": "https://app.example.test/", "method": "GET", "evidence": ""}]},
                            {"pluginid": "99999", "name": "Unknown rule", "riskcode": "1", "confidence": "1",
                             "cweid": "-1", "count": "1", "solution": "<p>Do &amp; fix</p>", "instances": []}]}]}

ZAP_TEXT = "WARN-NEW: Missing Anti-clickjacking Header [10020] x 2\n\thttps://app.example.test/ (200 OK)\nFAIL-NEW: Bad [1] x 1\n"


class ParsersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nmap_reports_only_open_ports(self):
        (self.folder / "nmap.xml").write_text(NMAP_XML, encoding="utf-8")
        findings, error = parse_output("nmap", self.folder, "srv.example.test")
        self.assertIsNone(error)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["location"], "192.0.2.10:22/tcp")
        self.assertEqual(findings[0]["evidence"]["product"], "OpenSSH 9.6")

    def test_nmap_responsive_ports(self):
        (self.folder / "nmap.xml").write_text(NMAP_XML, encoding="utf-8")
        self.assertEqual(nmap_responsive_ports(self.folder), 2)
        filtered = NMAP_XML.replace('state="open"', 'state="filtered"').replace('state="closed"', 'state="filtered"')
        (self.folder / "nmap.xml").write_text(filtered, encoding="utf-8")
        self.assertEqual(nmap_responsive_ports(self.folder), 0)

    def test_semgrep_normalizes_severity_cwe_and_relative_path(self):
        (self.folder / "semgrep.json").write_text(json.dumps(SEMGREP), encoding="utf-8")
        [finding], _ = parse_output("semgrep", self.folder, "/repo")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(finding["cwe"], "CWE-95")
        self.assertEqual(finding["location"], "app/main.py:12")

    def test_trivy_never_copies_secret_value(self):
        (self.folder / "trivy.json").write_text(json.dumps(TRIVY), encoding="utf-8")
        findings, _ = parse_output("trivy", self.folder, "/repo")
        self.assertEqual({f["severity"] for f in findings}, {"high", "critical"})
        self.assertNotIn("AKIASECRETVALUE", json.dumps(findings))
        vuln = next(f for f in findings if f["rule"] == "CVE-2024-0001")
        self.assertIn("2.0", vuln["remediation"])

    def test_zap_json_maps_risk_and_falls_back_to_solution(self):
        (self.folder / "zap.json").write_text(json.dumps(ZAP), encoding="utf-8")
        findings, _ = parse_output("zap", self.folder, "https://app.example.test")
        csp = next(f for f in findings if f["title"] == "CSP Header Not Set")
        unknown = next(f for f in findings if f["title"] == "Unknown rule")
        self.assertEqual((csp["severity"], csp["confidence"], csp["cwe"], csp["count"]), ("medium", "high", "CWE-693", 4))
        self.assertEqual(unknown["remediation"], "Do & fix")
        self.assertIsNone(unknown["cwe"])
        self.assertIsNotNone(unknown["counterevidence"])

    def test_zap_text_fallback(self):
        findings = parse_zap_text(ZAP_TEXT, "https://app.example.test")
        self.assertEqual([f["severity"] for f in findings], ["low", "high"])
        self.assertEqual(findings[0]["urls"], ["https://app.example.test/"])

    def test_zap_failures(self):
        text = "Using the Automation Framework\nAutomation plan failures:\n\tJob spider failed: alert\n\tJob x failed\nDone\n"
        self.assertEqual(zap_failures(text), ["Job spider failed: alert", "Job x failed"])
        self.assertEqual(zap_failures("all good"), [])

    def test_broken_output_returns_error(self):
        (self.folder / "semgrep.json").write_text("{broken", encoding="utf-8")
        findings, error = parse_output("semgrep", self.folder, "/repo")
        self.assertEqual(findings, [])
        self.assertIn("No se pudo interpretar", error)


if __name__ == "__main__":
    unittest.main()
