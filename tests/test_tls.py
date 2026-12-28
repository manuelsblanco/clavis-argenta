import ssl
import unittest
from unittest import mock

from clavis import webcheck

URL = "https://app.example.test"


class FakeTls:
    def __init__(self, version="TLSv1.3", not_after="Jan  1 00:00:00 2030 GMT"):
        self._version, self._not_after = version, not_after

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getpeercert(self):
        return {"notAfter": self._not_after, "issuer": ((("organizationName", "Test CA"),),)}

    def version(self):
        return self._version

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)


def patched(tls=None, error=None):
    context = mock.Mock()
    if error:
        context.wrap_socket.side_effect = error
    else:
        context.wrap_socket.return_value = tls
    return (mock.patch.object(webcheck.socket, "create_connection", return_value=mock.MagicMock()),
            mock.patch.object(webcheck.ssl, "create_default_context", return_value=context))


class CheckTlsTest(unittest.TestCase):
    def run_check(self, tls=None, error=None, now=None, legacy=None):
        conn, ctx = patched(tls, error)
        with conn, ctx:
            return webcheck.check_tls(URL, now=now, legacy_probe=lambda *a: legacy)

    def test_healthy_certificate(self):
        info, findings = self.run_check(FakeTls(), now=ssl.cert_time_to_seconds("Jan  1 00:00:00 2029 GMT"))
        self.assertEqual(findings, [])
        self.assertEqual(info["issuer"], "Test CA")
        self.assertIn("no comprobable", info["legacy_tls"])

    def test_expiring_certificate_and_legacy_protocol(self):
        now = ssl.cert_time_to_seconds("Dec 20 00:00:00 2029 GMT")
        _, findings = self.run_check(FakeTls(), now=now, legacy=True)
        self.assertEqual({f["rule"] for f in findings}, {"tls-cert-expiring", "tls-legacy-accepted"})

    def test_invalid_certificate(self):
        error = ssl.SSLCertVerificationError("certificate verify failed")
        error.verify_message = "self-signed certificate"
        _, findings = self.run_check(error=error)
        self.assertEqual(findings[0]["rule"], "tls-cert-invalid")
        self.assertEqual(findings[0]["severity"], "high")

    def test_legacy_only_server(self):
        _, findings = self.run_check(error=ssl.SSLError("unsupported protocol"), legacy=True)
        self.assertEqual([f["rule"] for f in findings], ["tls-legacy-only"])

    def test_connection_error_is_info_not_finding(self):
        info, findings = self.run_check(error=OSError("refused"))
        self.assertEqual(findings, [])
        self.assertIn("refused", info["error"])


if __name__ == "__main__":
    unittest.main()
