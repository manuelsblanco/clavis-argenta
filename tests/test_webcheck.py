import unittest

from datetime import date

from clavis.webcheck import analyze_headers, analyze_security_txt, check_web, redact_headers

URL = "https://app.example.test"
GOOD = [("strict-transport-security", "max-age=31536000; includeSubDomains"),
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"), ("referrer-policy", "no-referrer"),
        ("permissions-policy", "camera=()"), ("content-type", "text/html"),
        ("set-cookie", "session=<redactado>; Secure; HttpOnly; SameSite=Lax")]


def rules(findings):
    return {f["rule"] for f in findings}


class AnalyzeHeadersTest(unittest.TestCase):
    def test_hardened_response_has_no_findings(self):
        self.assertEqual(analyze_headers(URL, 200, GOOD), [])

    def test_missing_headers(self):
        found = rules(analyze_headers(URL, 200, [("content-type", "text/html")]))
        self.assertTrue({"hsts-missing", "csp-missing", "nosniff-missing", "clickjacking",
                         "referrer-policy-missing", "permissions-policy-missing"} <= found)

    def test_weak_values(self):
        pairs = [("strict-transport-security", "max-age=300"),
                 ("content-security-policy", "script-src 'self' 'unsafe-inline'"),
                 ("server", "nginx/1.25.3"), ("set-cookie", "sid=<redactado>; HttpOnly")]
        findings = analyze_headers(URL, 200, pairs)
        self.assertTrue({"hsts-weak", "csp-weak", "version-disclosure-server", "cookie-flags"} <= rules(findings))
        cookie = next(f for f in findings if f["rule"] == "cookie-flags")
        self.assertEqual(cookie["severity"], "medium")
        self.assertEqual(cookie["location"], "sid")

    def test_redirect_adds_counterevidence(self):
        hsts = next(f for f in analyze_headers(URL, 301, []) if f["rule"] == "hsts-missing")
        self.assertIn("redirección", hsts["counterevidence"])

    def test_cookie_values_are_redacted(self):
        pairs = redact_headers([("Set-Cookie", "session=topsecret; Secure"), ("Authorization", "Bearer x")])
        self.assertEqual(pairs, [("set-cookie", "session=<redactado>; Secure"), ("authorization", "<redactado>")])


class SecurityTxtTest(unittest.TestCase):
    def test_missing_expired_and_valid(self):
        today = date(2026, 12, 28)
        self.assertEqual(analyze_security_txt(URL, 404, b"", today)[0]["rule"], "security-txt-missing")
        expired = b"Contact: mailto:a@b.test\nExpires: 2020-01-01T00:00:00Z\n"
        self.assertEqual(analyze_security_txt(URL, 200, expired, today)[0]["rule"], "security-txt-expired")
        valid = b"# comment\nContact: mailto:a@b.test\nExpires: 2099-01-01T00:00:00Z\n"
        self.assertEqual(analyze_security_txt(URL, 200, valid, today), [])


class CheckWebTest(unittest.TestCase):
    def test_notes_head_get_mismatch_and_merges_tls(self):
        def fetcher(url, method, timeout, ca_file=""):
            if url.endswith("security.txt"):
                return 200, [], b"Contact: mailto:security@example.test\nExpires: 2099-01-01T00:00:00Z\n"
            if method == "GET":
                return 200, [("Strict-Transport-Security", "max-age=31536000")], b""
            return 200, [], b""

        def tls_checker(url, timeout, ca_file=""):
            return {"version": "TLSv1.3"}, []

        data, findings = check_web(URL, fetcher=fetcher, tls_checker=tls_checker)
        self.assertEqual(data["tls"], {"version": "TLSv1.3"})
        self.assertTrue(data["notes"])
        self.assertNotIn("hsts-missing", rules(findings))

    def test_keeps_tls_findings_when_get_fails(self):
        def fetcher(url, method, timeout, ca_file=""):
            raise OSError("certificate verify failed")

        tls_finding = {"rule": "tls-cert-invalid"}
        data, findings = check_web(URL, fetcher=fetcher, tls_checker=lambda url, timeout, ca_file="": ({}, [tls_finding]))
        self.assertIn("certificate verify failed", data["error"])
        self.assertEqual(findings, [tls_finding])


if __name__ == "__main__":
    unittest.main()
