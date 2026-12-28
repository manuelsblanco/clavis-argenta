import unittest

from clavis.findings import (fingerprint, is_active, make_finding, normalize_cwe, severity_at_least,
                             sort_findings)


def finding(**kwargs):
    base = dict(source="headers", asset="https://a.test", rule="r", title="t", severity="low", remediation="x")
    base.update(kwargs)
    return make_finding(**base)


class FindingsTest(unittest.TestCase):
    def test_fingerprint_is_stable_and_specific(self):
        self.assertEqual(fingerprint("a", "b", "c", "d"), fingerprint("a", "b", "c", "d"))
        self.assertNotEqual(fingerprint("a", "b", "c", "d"), fingerprint("a", "b", "c", "e"))

    def test_rejects_unknown_severity(self):
        with self.assertRaises(ValueError):
            finding(severity="urgent")

    def test_normalize_cwe(self):
        self.assertEqual(normalize_cwe("CWE-79: Improper Neutralization"), "CWE-79")
        self.assertEqual(normalize_cwe(352), "CWE-352")
        self.assertIsNone(normalize_cwe("-1"))
        self.assertIsNone(normalize_cwe(None))

    def test_severity_threshold(self):
        self.assertTrue(severity_at_least("critical", "high"))
        self.assertFalse(severity_at_least("medium", "high"))

    def test_sort_and_activity(self):
        low, high = finding(severity="low", rule="a"), finding(severity="high", rule="b")
        self.assertEqual(sort_findings([low, high])[0], high)
        high["status"] = "false_positive"
        self.assertFalse(is_active(high))
        self.assertTrue(is_active(low))


if __name__ == "__main__":
    unittest.main()
