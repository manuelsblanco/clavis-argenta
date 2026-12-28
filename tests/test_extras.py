import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from clavis import assist
from clavis.cli import default_root, main
from clavis.discover import candidate_names, discover
from clavis.exports import findings_csv, history
from clavis.findings import make_finding
from clavis.lab import lab_targets
from clavis.report import write_report

from helpers import fake_resolver, targets, write_json

META = {"clavis_version": "test", "started": "2026-01-01T10:00:00+00:00", "finished": "f", "profile": "quiet",
        "profile_settings": {}, "semgrep_configs": [],
        "scope": {"authorization": {"owner": "o", "reference": "r", "expires": "2099-01-01"},
                  "allowed_networks": [], "never_touch": [], "digest": "abc"}, "resolution": [], "tool_versions": {}}


def web_result(findings, target="https://app.example.test"):
    for finding in findings:
        finding["task"] = f"web_headers|{target}"
    return {"type": "web_headers", "target": target, "asset": target, "state": "completed", "command": [],
            "findings": findings}


def leaky_findings():
    return [
        make_finding(source="headers", asset="https://app.example.test", rule="csp-missing",
                     title="Falta CSP en app.example.test", severity="medium", remediation="Add CSP",
                     evidence={"header": "Set-Cookie: session=abcdef123456; Path=/",
                               "contact": "admin@example.test", "ip": "192.0.2.10",
                               "auth": "Authorization: Bearer eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl",
                               "file": "/home/someone/work/repo/app.js"}),
        make_finding(source="gitleaks", asset="/repo", rule="generic-api-key", title="Secret in config",
                     severity="high", remediation="Rotate", location="config.js:3"),
    ]


class FakeClient:
    def __init__(self, response):
        self.calls = []
        self.response = response
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def response(payload, stop_reason="end_turn"):
    return SimpleNamespace(stop_reason=stop_reason, model="claude-test",
                           content=[SimpleNamespace(type="text", text=json.dumps(payload))])


class AssistTest(unittest.TestCase):
    def test_payload_is_redacted_and_never_includes_secrets(self):
        results = [web_result(leaky_findings()[:1]), web_result(leaky_findings()[1:], "/repo")]
        payload = assist.build_payload(results, targets(web=["https://app.example.test"]))
        self.assertEqual(len(payload), 1)  # the gitleaks finding is never sent
        text = json.dumps(payload)
        for leaked in ("app.example.test", "admin@example.test", "192.0.2.10", "abcdef123456",
                       "eyJhbGciOi", "/home/someone"):
            self.assertNotIn(leaked, text)
        self.assertIn("<asset-1>", text)
        self.assertIn("<email>", text)

    def test_request_uses_structured_output_and_fallback(self):
        request = assist.build_request([{"id": "x"}], model="claude-opus-5-6")
        self.assertEqual(request["output_config"]["format"]["type"], "json_schema")
        self.assertEqual(request["fallbacks"], "default")
        self.assertIn(assist.FALLBACK_BETA, request["betas"])

    def test_response_keeps_only_known_ids_and_valid_verdicts(self):
        client = FakeClient(response({"suggestions": [
            {"id": "a", "verdict": "likely_false_positive", "rationale": "test fixture", "next_step": "check"},
            {"id": "zzz", "verdict": "likely_true_positive", "rationale": "", "next_step": ""},
            {"id": "b", "verdict": "delete_everything", "rationale": "", "next_step": ""}]}))
        result = assist.request_suggestions([{"id": "a"}, {"id": "b"}], client=client)
        self.assertEqual(list(result["suggestions"]), ["a"])
        self.assertEqual(len(client.calls), 1)

    def test_unusable_stop_reason_is_an_error(self):
        client = FakeClient(response({}, stop_reason="refusal"))
        with self.assertRaises(ValueError):
            assist.request_suggestions([{"id": "a"}], client=client)


class AssistCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.report = self.root / "reports" / "20260101-100000"
        self.report.mkdir(parents=True)
        write_json(self.root / "targets.json", targets(web=["https://app.example.test"]))
        write_report(self.report, META, [web_result(leaky_findings()[:1])], {})
        self.finding_id = json.loads((self.report / "summary.json").read_text())["results"][0]["findings"][0]["id"]

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(list(argv), root=self.root, resolver=fake_resolver({}), today=date(2026, 1, 1))
        return code, out.getvalue()

    def test_dry_run_sends_nothing(self):
        with mock.patch("clavis.assist.default_client") as client:
            code, output = self.cli("assist", str(self.report))
        self.assertEqual(code, 0)
        client.assert_not_called()
        self.assertIn("Simulación", output)
        self.assertNotIn("app.example.test", output.split("Simulación")[0])
        self.assertFalse((self.report / assist.ASSIST_FILE).exists())

    def test_execute_stores_suggestions_and_renders_them_as_unverified(self):
        fake = FakeClient(response({"suggestions": [
            {"id": self.finding_id, "verdict": "likely_true_positive", "rationale": "No CSP header seen",
             "next_step": "curl -I"}]}))
        with mock.patch("clavis.assist.default_client", return_value=fake):
            code, output = self.cli("assist", str(self.report), "--execute")
        self.assertEqual(code, 0, output)
        stored = self.report / assist.ASSIST_FILE
        self.assertEqual(stat.S_IMODE(os.stat(stored).st_mode), 0o600)
        html = (self.report / "summary.html").read_text(encoding="utf-8")
        self.assertIn("Sugerencia de IA (no verificada)", html)
        status = json.loads((self.report / "summary.json").read_text())["results"][0]["findings"][0]["status"]
        self.assertEqual(status, "unverified")

    def test_export_csv_and_history(self):
        code, output = self.cli("export", str(self.report))
        self.assertEqual(code, 0, output)
        csv_text = (self.report / "findings.csv").read_text(encoding="utf-8")
        self.assertTrue(csv_text.startswith("id,priority,severity"))
        code, output = self.cli("history", "--json")
        self.assertEqual(code, 0, output)
        self.assertEqual(len(json.loads(output)["runs"]), 1)

    def test_discover_requires_execute(self):
        with mock.patch("clavis.discover.fetch_ct_names") as fetch:
            code, output = self.cli("discover", "example.test")
        self.assertEqual(code, 0)
        fetch.assert_not_called()
        self.assertIn("--execute", output)


class ExportsTest(unittest.TestCase):
    def test_csv_neutralizes_formulas(self):
        finding = make_finding(source="headers", asset="https://a.test", rule="r", title="=HYPERLINK(\"x\")",
                               severity="low", remediation="-cmd")
        text = findings_csv([web_result([finding], "https://a.test")])
        self.assertIn("'=HYPERLINK", text)
        self.assertIn("'-cmd", text)

    def test_mean_time_to_fix(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            finding = make_finding(source="headers", asset="https://a.test", rule="r", title="t",
                                   severity="medium", remediation="x")
            for name, started, findings in (("20260101-000000", "2026-01-01T00:00:00+00:00", [finding]),
                                            ("20260104-000000", "2026-01-04T00:00:00+00:00", [])):
                folder = reports / name
                folder.mkdir()
                write_report(folder, {**META, "started": started}, [web_result([dict(f) for f in findings],
                                                                               "https://a.test")], {})
            runs, mttr = history(reports)
        self.assertEqual(len(runs), 2)
        self.assertEqual(mttr["medium"], (3.0, 1))


class DiscoverTest(unittest.TestCase):
    def test_candidates_are_limited_to_the_domain(self):
        names = candidate_names(["*.example.test\nwww.example.test", "evil.test", "EXAMPLE.TEST."], "example.test")
        self.assertEqual(names, ["example.test", "www.example.test"])

    def test_discover_classifies_without_changing_scope(self):
        data = targets(web=["https://www.example.test"])
        resolver = fake_resolver({"www.example.test": ["192.0.2.5"], "api.example.test": ["192.0.2.6"],
                                  "old.example.test": ["203.0.113.1"]})
        rows = discover("example.test", data, fetch=lambda d: ["www.example.test", "api.example.test",
                                                               "old.example.test", "gone.example.test"],
                        resolver=resolver)
        status = {row["name"]: row["status"] for row in rows}
        self.assertIn("ya está", status["www.example.test"])
        self.assertIn("candidato", status["api.example.test"])
        self.assertIn("fuera", status["old.example.test"])
        self.assertIn("no resuelve", status["gone.example.test"])
        self.assertEqual(data["web"], ["https://www.example.test"])


class MiscTest(unittest.TestCase):
    def test_lab_targets_only_loopback(self):
        data = lab_targets(Path("/x/lab"), 8443, with_source=False, today=date(2026, 1, 1))
        self.assertEqual(data["allowed_networks"], ["127.0.0.0/8", "::1/128"])
        self.assertEqual(data["authorization"]["expires"], "2026-01-08")
        self.assertEqual(data["repos"], [])

    def test_default_root_honours_clavis_home(self):
        with mock.patch.dict(os.environ, {"CLAVIS_HOME": "/srv/clavis"}):
            self.assertEqual(default_root(), Path("/srv/clavis"))


if __name__ == "__main__":
    unittest.main()
