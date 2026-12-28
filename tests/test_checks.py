import json
import tempfile
import unittest
from pathlib import Path

from clavis.dnscheck import check_domain, txt_records
from clavis.explain import area_of, build_groups, recommended_version
from clavis.findings import make_finding
from clavis.parsers import parse_output

TLS_XML = """<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="443"><script id="ssl-enum-ciphers">
<table key="TLSv1.0"><table key="ciphers"><table><elem key="name">TLS_RSA_WITH_3DES_EDE_CBC_SHA</elem><elem key="strength">C</elem></table></table>
<table key="warnings"><elem>64-bit block cipher 3DES vulnerable to SWEET32 attack</elem></table></table>
<table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</elem><elem key="strength">A</elem></table></table></table>
<elem key="least strength">C</elem></script></port></ports></host></nmaprun>"""

GITLEAKS = [{"RuleID": "aws-access-token", "File": "config/old.env", "StartLine": 2, "Commit": "0123456789abcdef",
             "Author": "Jane Doe", "Email": "jane@example.test", "Secret": "REDACTED", "Match": "REDACTED",
             "Date": "2024-01-01T00:00:00Z", "Description": "AWS"}]

TRIVY_LICENSES = {"Results": [{"Target": "package-lock.json", "Licenses": [
    {"Severity": "HIGH", "Category": "restricted", "PkgName": "gpl-lib", "Name": "GPL-3.0", "FilePath": ""},
    {"Severity": "LOW", "Category": "notice", "PkgName": "mit-lib", "Name": "MIT", "FilePath": ""}]}]}


class ParsersExtraTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_tls_ciphers(self):
        (self.folder / "tls.xml").write_text(TLS_XML, encoding="utf-8")
        findings, error = parse_output("tls_ciphers", self.folder, "https://a.test")
        self.assertIsNone(error)
        rules = {f["rule"]: f for f in findings}
        self.assertIn("tls-protocol-TLSv1.0", rules)
        self.assertEqual(rules["tls-weak-ciphers"]["severity"], "medium")
        self.assertIn("SWEET32", json.dumps(rules["tls-weak-ciphers"]["evidence"]))

    def test_gitleaks_never_copies_personal_data(self):
        (self.folder / "gitleaks.json").write_text(json.dumps(GITLEAKS), encoding="utf-8")
        [finding], _ = parse_output("gitleaks", self.folder, "/repo")
        dumped = json.dumps(finding)
        self.assertNotIn("Jane", dumped)
        self.assertNotIn("jane@example.test", dumped)
        self.assertEqual(finding["evidence"]["commit"], "0123456789ab")
        self.assertEqual(area_of(finding), "secrets")

    def test_licenses_skip_permissive(self):
        (self.folder / "trivy.json").write_text(json.dumps(TRIVY_LICENSES), encoding="utf-8")
        findings, _ = parse_output("trivy", self.folder, "/repo")
        self.assertEqual([f["rule"] for f in findings], ["license:GPL-3.0"])
        self.assertEqual(area_of(findings[0]), "licenses")


class DnsTest(unittest.TestCase):
    def resolver(self, records):
        return lambda name, rtype: records.get((name, rtype), [])

    def test_missing_everything(self):
        _, findings = check_domain("example.test", self.resolver({}))
        self.assertEqual({f["rule"] for f in findings}, {"spf-missing", "dmarc-missing", "caa-missing", "dnssec-missing"})

    def test_well_configured(self):
        records = {("example.test", "MX"): ["10 mx.example.test."],
                   ("example.test", "TXT"): ['"v=spf1 include:_spf.example.test " "-all"'],
                   ("_dmarc.example.test", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:d@example.test"'],
                   ("example.test", "CAA"): ['0 issue "letsencrypt.org"'],
                   ("example.test", "DS"): ["12345 13 2 ABCDEF"]}
        _, findings = check_domain("example.test", self.resolver(records))
        self.assertEqual(findings, [])

    def test_weak_policies(self):
        records = {("example.test", "TXT"): ['"v=spf1 +all"'],
                   ("_dmarc.example.test", "TXT"): ['"v=DMARC1; p=none"']}
        rules = {f["rule"] for f in check_domain("example.test", self.resolver(records))[1]}
        self.assertTrue({"spf-pass-all", "dmarc-monitor-only", "dmarc-no-reports"} <= rules)

    def test_txt_chunks_are_joined(self):
        self.assertEqual(txt_records(['"v=spf1 " "-all"']), ["v=spf1 -all"])


class GroupingTest(unittest.TestCase):
    def vuln(self, cve, fixed, installed="0.4.0", target="package-lock.json"):
        f = make_finding(source="trivy", asset="/repo", rule=cve, title=cve, severity="high", remediation="x",
                         location=f"{target}:jsonwebtoken",
                         evidence={"package": "jsonwebtoken", "installed": installed, "fixed": fixed})
        f["task"] = "trivy|/repo"
        return f

    def test_vulnerabilities_of_one_package_become_one_action(self):
        groups = build_groups([self.vuln("CVE-1", "4.2.2"), self.vuln("CVE-2", "9.0.0"), self.vuln("CVE-3", "5.0.0")])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["title"], "Actualizar jsonwebtoken 0.4.0 → 9.0.0")
        self.assertIn("3 vulnerabilidades", groups[0]["subtitle"])

    def test_several_installed_versions_become_one_action(self):
        groups = build_groups([self.vuln("CVE-1", "9.0.0"),
                               self.vuln("CVE-1", "9.0.0", installed="0.1.0", target="frontend/package-lock.json")])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["title"], "Actualizar jsonwebtoken 0.1.0, 0.4.0 → 9.0.0")
        self.assertIn("frontend/package-lock.json", groups[0]["subtitle"])

    def test_repo_and_image_share_one_action(self):
        image = self.vuln("CVE-1", "9.0.0", target="Node.js")
        image.update({"asset": "registry.test/app:1@sha256:abc", "task": "trivy_image|registry.test/app:1"})
        self.assertEqual(area_of(image), "images")
        groups = build_groups([self.vuln("CVE-1", "9.0.0"), image])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["area"], "deps")
        self.assertIn("imagen app:1", groups[0]["subtitle"])
        self.assertIn("reconstruir la imagen", groups[0]["fix"])

    def test_recommended_version(self):
        self.assertEqual(recommended_version("8.3.0", ["8.3.7, 8.2.5, 7.3.8", "8.3.5"]), "8.3.7")
        self.assertEqual(recommended_version("3.3.0", ["4.2.0", "4.0.0"]), "4.2.0")
        self.assertIsNone(recommended_version("1.0", ["", "2.0"]))


if __name__ == "__main__":
    unittest.main()
