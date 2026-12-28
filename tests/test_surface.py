import tempfile
import unittest
from pathlib import Path

from clavis.findings import make_finding
from clavis.surface import describe, fmt_duration

META = {"profile_settings": {"nmap_top_ports": 20, "nmap_max_rate": 2, "nmap_versions": False, "zap_minutes": 1},
        "semgrep_configs": ["p/owasp-top-ten"]}
TLS_XML = """<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="443">
<script id="ssl-enum-ciphers"><table key="TLSv1.2"></table><table key="TLSv1.3"></table>
<elem key="least strength">A</elem></script></port></ports></host></nmaprun>"""


def finding(rule, source="headers"):
    return make_finding(source=source, asset="https://a.test", rule=rule, title=rule, severity="medium", remediation="x")


class SurfaceTest(unittest.TestCase):
    def test_web_controls_show_passes_and_failures(self):
        item = {"type": "web_headers", "state": "completed", "findings": [finding("csp-missing")],
                "data": {"tls": {"version": "TLSv1.3", "issuer": "CA", "days_left": 40}}}
        info = describe(item, META, "/nonexistent")
        controls = dict(info["controls"])
        self.assertFalse(controls["Política de seguridad de contenido (CSP)"])
        self.assertTrue(controls["Obliga a usar HTTPS (HSTS)"])
        self.assertIn("TLSv1.3", info["result"])

    def test_tls_ciphers_summary_from_nmap_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "out").mkdir()
            (Path(tmp) / "out" / "tls.xml").write_text(TLS_XML, encoding="utf-8")
            info = describe({"type": "tls_ciphers", "state": "completed", "findings": [], "output": "out"}, META, tmp)
        self.assertIn("TLSv1.2, TLSv1.3", info["result"])
        self.assertTrue(all(ok for _, ok in info["controls"]))

    def test_zap_counts_and_nmap_description(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "z").mkdir()
            (Path(tmp) / "z" / "stdout.txt").write_text("FAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 3\tPASS: 50\n")
            info = describe({"type": "zap", "state": "review", "findings": [], "output": "z", "authenticated": True},
                            META, tmp)
        self.assertIn("50 reglas sin problemas", info["result"])
        self.assertIn("con la sesión iniciada", info["what"])
        nmap = describe({"type": "nmap", "state": "completed", "findings": []}, META, "/x")
        self.assertIn("20 puertos", nmap["what"])
        self.assertIn("Ningún puerto abierto", nmap["result"])

    def test_skipped_check_explains_why(self):
        info = describe({"type": "gitleaks", "state": "skipped", "findings": [], "detail": "No está instalado gitleaks"},
                        META, "/x")
        self.assertIn("No está instalado", info["result"])
        self.assertEqual(info["controls"], [])

    def test_fmt_duration(self):
        self.assertEqual(fmt_duration(0.2), "<1 s")
        self.assertEqual(fmt_duration(87), "1 min 27 s")


if __name__ == "__main__":
    unittest.main()
