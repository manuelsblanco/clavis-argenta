import tempfile
import unittest

from clavis.enrich import correlate, enrich_exploitability, is_counted, prioritize, topic_key
from clavis.findings import make_finding


def headers(rule="hsts-missing"):
    return make_finding(source="headers", asset="https://a.test", rule=rule, title="HSTS", severity="medium",
                        remediation="x", confidence="high")


def zap(rule="10035-1"):
    return make_finding(source="zap", asset="https://a.test", rule=rule, title="ZAP HSTS", severity="low",
                        remediation="x", confidence="medium")


def vuln(cve, severity="high", fixed="2.0"):
    return make_finding(source="trivy", asset="/repo", rule=cve, title=cve, severity=severity, remediation="x",
                        location=f"package-lock.json:{cve}", confidence="high",
                        evidence={"package": "lib", "installed": "1.0", "fixed": fixed})


class CorrelateTest(unittest.TestCase):
    def test_same_problem_from_two_tools_is_one(self):
        h, z = headers(), zap()
        results = [{"findings": [h]}, {"findings": [z]}]
        correlate(results)
        self.assertEqual(z["duplicate_of"], h["id"])
        self.assertEqual(h["corroborated_by"][0]["source"], "zap")
        self.assertFalse(is_counted(z))
        self.assertTrue(is_counted(h))

    def test_secret_in_tree_and_history(self):
        trivy = make_finding(source="trivy", asset="/r", rule="secret:aws", title="t", severity="critical",
                             remediation="x", evidence={"file": "a.env", "line": 3})
        leak = make_finding(source="gitleaks", asset="/r", rule="secret:aws", title="g", severity="high",
                            remediation="x", evidence={"file": "a.env", "line": 3, "commit": "abc"})
        correlate([{"findings": [leak, trivy]}])
        self.assertEqual(leak["duplicate_of"], trivy["id"])

    def test_unrelated_findings_untouched(self):
        self.assertIsNone(topic_key(make_finding(source="nmap", asset="h", rule="open-port", title="p",
                                                 severity="info", remediation="x")))

    def test_recorrelation_is_idempotent(self):
        h, z = headers(), zap()
        results = [{"findings": [h, z]}]
        correlate(results)
        correlate(results)
        self.assertEqual(len(h["corroborated_by"]), 1)


class ExploitabilityTest(unittest.TestCase):
    def fetch(self, url):
        self.calls.append(url)
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2021-0001", "dateAdded": "2021-01-01",
                                         "knownRansomwareCampaignUse": "Known"}]}
        return {"data": [{"cve": "CVE-2021-0001", "epss": "0.91", "percentile": "0.99"},
                         {"cve": "CVE-2022-0002", "epss": "0.002", "percentile": "0.4"}]}

    def setUp(self):
        self.calls = []

    def test_enrich_and_cache(self):
        a, b, ghsa = vuln("CVE-2021-0001"), vuln("CVE-2022-0002"), vuln("GHSA-xxxx")
        with tempfile.TemporaryDirectory() as cache:
            status = enrich_exploitability([{"findings": [a, b, ghsa]}], cache, fetch=self.fetch)
            self.assertEqual((status["kev"], status["epss"]), ("ok", "ok"))
            self.assertTrue(a["kev"])
            self.assertFalse(b["kev"])
            self.assertAlmostEqual(a["epss"], 0.91)
            self.assertNotIn("kev", ghsa)
            calls = len(self.calls)
            enrich_exploitability([{"findings": [vuln("CVE-2021-0001")]}], cache, fetch=self.fetch)
            self.assertEqual(len(self.calls), calls)  # served from cache

    def test_offline_and_failures(self):
        with tempfile.TemporaryDirectory() as cache:
            status = enrich_exploitability([{"findings": [vuln("CVE-2021-0001")]}], cache, offline=True)
            self.assertIn("offline", status["kev"])

            def broken(url):
                raise OSError("sin red")
            status = enrich_exploitability([{"findings": [vuln("CVE-2021-0001")]}], cache, fetch=broken)
            self.assertIn("sin red", status["kev"])

    def test_offline_uses_stale_cache_without_network(self):
        with tempfile.TemporaryDirectory() as cache:
            enrich_exploitability([{"findings": [vuln("CVE-2021-0001")]}], cache, fetch=self.fetch)
            calls = len(self.calls)
            finding = vuln("CVE-2021-0001")
            status = enrich_exploitability([{"findings": [finding]}], cache, offline=True, fetch=self.fetch)
            self.assertEqual(len(self.calls), calls)
            self.assertTrue(status["kev"].startswith("ok"))
            self.assertIn("kev", finding)


class PrioritizeTest(unittest.TestCase):
    def test_kev_and_epss_raise_priority_with_reasons(self):
        plain, exploited = vuln("CVE-1"), vuln("CVE-2")
        exploited.update({"kev": True, "epss": 0.9})
        low = vuln("CVE-3")
        low["confidence"] = "low"
        prioritize([{"findings": [plain, exploited, low]}])
        self.assertGreater(exploited["priority"], plain["priority"])
        self.assertGreater(plain["priority"], low["priority"])
        self.assertTrue(any("KEV" in r for r in exploited["priority_reasons"]))
        self.assertLessEqual(exploited["priority"], 100)


if __name__ == "__main__":
    unittest.main()
