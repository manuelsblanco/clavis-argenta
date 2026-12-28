import tempfile
import unittest
from datetime import date

from clavis.scope import (ScopeError, check_authorization, evaluate_host, scope_digest,
                          validate_targets)
from tests.helpers import fake_resolver, targets


class ValidateTargetsTest(unittest.TestCase):
    def test_minimal_legacy_config_gets_defaults(self):
        data = validate_targets({"web": [], "servers": [], "repos": []})
        self.assertEqual(data["profile"], "quiet")
        self.assertEqual(data["allowed_networks"], [])

    def test_rejects_unknown_keys(self):
        with self.assertRaises(ScopeError):
            validate_targets({**targets(), "extra": 1})

    def test_rejects_web_url_with_path_or_http(self):
        for url in ("http://app.example.test", "https://app.example.test/admin", "https://u:p@app.example.test"):
            with self.subTest(url=url), self.assertRaises(ScopeError):
                validate_targets(targets(web=[url]))

    def test_rejects_invalid_network_and_never_touch(self):
        with self.assertRaises(ScopeError):
            validate_targets(targets(allowed_networks=["not-a-network"]))
        with self.assertRaises(ScopeError):
            validate_targets(targets(never_touch=["bad host!"]))

    def test_rejects_relative_or_missing_repo(self):
        with self.assertRaises(ScopeError):
            validate_targets(targets(repos=["relative/path"]))
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(validate_targets(targets(repos=[folder]))["repos"], [folder])

    def test_rejects_bad_timeouts_and_profile(self):
        with self.assertRaises(ScopeError):
            validate_targets(targets(timeouts={"zap": 0}))
        with self.assertRaises(ScopeError):
            validate_targets(targets(timeouts={"unknown": 10}))
        with self.assertRaises(ScopeError):
            validate_targets(targets(profile="aggressive"))


class AuthorizationTest(unittest.TestCase):
    def test_valid_authorization(self):
        self.assertEqual(check_authorization(validate_targets(targets()), date(2026, 1, 1)), date(2099, 1, 1))

    def test_missing_fields(self):
        data = validate_targets(targets(authorization={"owner": "", "reference": "", "expires": ""}))
        with self.assertRaisesRegex(ScopeError, "owner"):
            check_authorization(data, date(2026, 1, 1))

    def test_expired(self):
        data = validate_targets(targets(authorization={"owner": "a", "reference": "b", "expires": "2020-01-01"}))
        with self.assertRaisesRegex(ScopeError, "caducó"):
            check_authorization(data, date(2026, 1, 1))

    def test_network_targets_need_allowed_networks(self):
        data = validate_targets(targets(allowed_networks=[], servers=["host.example.test"]))
        with self.assertRaisesRegex(ScopeError, "allowed_networks"):
            check_authorization(data, date(2026, 1, 1))


class EvaluateHostTest(unittest.TestCase):
    def test_in_scope(self):
        verdict = evaluate_host("app.example.test", validate_targets(targets()),
                                fake_resolver({"app.example.test": ["192.0.2.10"]}))
        self.assertTrue(verdict["allowed"])
        self.assertEqual(verdict["ips"], ["192.0.2.10"])

    def test_any_address_outside_blocks(self):
        verdict = evaluate_host("app.example.test", validate_targets(targets()),
                                fake_resolver({"app.example.test": ["192.0.2.10", "198.51.100.7"]}))
        self.assertFalse(verdict["allowed"])
        self.assertIn("198.51.100.7", verdict["reason"])

    def test_never_touch_by_network_and_by_domain(self):
        resolver = fake_resolver({"db.example.test": ["192.0.2.20"]})
        by_ip = evaluate_host("db.example.test", validate_targets(targets(never_touch=["192.0.2.20/32"])), resolver)
        by_name = evaluate_host("db.example.test", validate_targets(targets(never_touch=["example.test"])), resolver)
        self.assertFalse(by_ip["allowed"])
        self.assertFalse(by_name["allowed"])

    def test_unresolvable(self):
        verdict = evaluate_host("missing.example.test", validate_targets(targets()), fake_resolver({}))
        self.assertFalse(verdict["allowed"])
        self.assertIn("resolver", verdict["reason"])

    def test_ip_literal_is_not_resolved(self):
        verdict = evaluate_host("192.0.2.5", validate_targets(targets()), fake_resolver({}))
        self.assertTrue(verdict["allowed"])


class DigestTest(unittest.TestCase):
    def test_digest_is_order_independent(self):
        self.assertEqual(scope_digest({"a": 1, "b": 2}), scope_digest({"b": 2, "a": 1}))


if __name__ == "__main__":
    unittest.main()
