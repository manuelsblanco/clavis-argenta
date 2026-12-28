import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from clavis.findings import make_finding
from clavis.history import diff_results, find_finding, load_triage, report_folders, set_triage


def finding(rule, task="semgrep|/repo"):
    item = make_finding(source="semgrep", asset="/repo", rule=rule, title=rule, severity="low", remediation="x")
    item["task"] = task
    return item


def run(findings, state="completed", kind="semgrep", target="/repo"):
    return [{"type": kind, "target": target, "state": state, "findings": findings}]


class TriageTest(unittest.TestCase):
    def test_requires_reason_and_persists_privately(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(ValueError):
                set_triage(root, "abc", "false_positive", "")
            with self.assertRaises(ValueError):
                set_triage(root, "abc", "bogus", "x")
            set_triage(root, "abc", "verified", "curl shows header missing")
            self.assertEqual(load_triage(root)["abc"]["status"], "verified")
            mode = stat.S_IMODE(os.stat(Path(root) / "triage.json").st_mode)
            self.assertEqual(mode, 0o600)
            set_triage(root, "abc", "unverified", "")
            self.assertEqual(load_triage(root), {})


class ReportFoldersTest(unittest.TestCase):
    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores directory permissions")
    def test_unreadable_sibling_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "20260101-000000"
            good.mkdir()
            (good / "summary.json").write_text("{}", encoding="utf-8")
            locked = Path(tmp) / "private"
            locked.mkdir()
            locked.chmod(0)
            try:
                self.assertEqual(report_folders(tmp), [good])
            finally:
                locked.chmod(0o700)


class DiffTest(unittest.TestCase):
    def test_new_fixed_persistent(self):
        a, b, c = finding("a"), finding("b"), finding("c")
        result = diff_results(run([a, b]), run([b, c]))
        self.assertEqual([f["rule"] for f in result["new"]], ["c"])
        self.assertEqual([f["rule"] for f in result["fixed"]], ["a"])
        self.assertEqual([f["rule"] for f in result["persistent"]], ["b"])

    def test_zap_disappearance_is_only_probably_fixed(self):
        zap = make_finding(source="zap", asset="https://a.test", rule="10038", title="CSP", severity="medium",
                           remediation="x")
        zap["task"] = "zap|https://a.test"
        result = diff_results(run([zap], kind="zap", target="https://a.test"),
                              run([], kind="zap", target="https://a.test"))
        self.assertEqual(result["fixed"], [])
        self.assertEqual([f["id"] for f in result["probably_fixed"]], [zap["id"]])

    def test_missing_because_check_failed_is_not_fixed(self):
        result = diff_results(run([finding("a")]), run([], state="error"))
        self.assertEqual(result["fixed"], [])
        self.assertEqual(len(result["not_retested"]), 1)

    def test_find_finding(self):
        item = finding("a")
        self.assertEqual(find_finding(run([item]), item["id"])[1], item)
        with self.assertRaises(ValueError):
            find_finding(run([item]), "missing")


if __name__ == "__main__":
    unittest.main()
