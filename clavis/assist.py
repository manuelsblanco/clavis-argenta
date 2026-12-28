"""Optional AI-assisted triage suggestions through the Claude API.

Opt-in only. By default nothing leaves the machine: `build_payload` shows exactly what would be
sent. With `--execute` the redacted payload goes to the Claude API and the answer is stored in the
report folder as suggestions. Suggestions never change a finding's status: a person still decides
with `clavis triage`.

Never sent: secret findings (any area "secrets"), raw tool output, hostnames, IP addresses, email
addresses, tokens, cookie values or absolute paths.
"""

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from .enrich import correlate, is_counted, prioritize
from .explain import area_of
from .findings import all_findings, truncate

ASSIST_FILE = "assist.json"
DEFAULT_MODEL = os.environ.get("CLAVIS_ASSIST_MODEL", "claude-opus-5-6")
DEFAULT_LIMIT = 20
VERDICTS = ("likely_true_positive", "likely_false_positive", "needs_manual_check")
VERDICT_LABEL = {"likely_true_positive": "Probablemente real", "likely_false_positive": "Probable falso positivo",
                 "needs_manual_check": "Necesita revisión manual"}
FALLBACK_BETA = "server-side-fallback-2026-07-01"
TEXT_LIMIT = 600

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
JWT_RE = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
BEARER_RE = re.compile(r"(?i)\b(bearer|basic|token|apikey|api_key|password|passwd|secret)([\"'\s:=]+)\S+")
COOKIE_RE = re.compile(r"(?i)((?:set-)?cookie:\s*[^=;\s]+=)[^;\s]+")
LONG_SECRET_RE = re.compile(r"\b[A-Za-z0-9+/_-]{32,}={0,2}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b|::1\b")

SYSTEM_PROMPT = """You help a security engineer triage findings from an authorized review of the \
engineer's own assets. Each finding comes from an automated tool (header checks, TLS checks, \
OWASP ZAP baseline, nmap, Semgrep, Trivy, DNS checks). Identifying data has been replaced with \
placeholders such as <asset-1>, <ip>, <email> or <redacted>; never try to guess the original values.

For every finding, judge whether it is likely a true positive, likely a false positive, or needs a \
manual check, based only on the evidence given. Typical false positives: test fixtures, example \
or documentation code, development-only dependencies, headers already set by another layer. When \
the evidence is not enough, say needs_manual_check. Give a short rationale and one concrete, safe, \
non-destructive next step to confirm it. Write the rationale and next step in Spanish. Return one \
suggestion per finding id you were given, and no other ids."""

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "suggestions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "verdict": {"type": "string", "enum": list(VERDICTS)},
                    "rationale": {"type": "string"},
                    "next_step": {"type": "string"},
                },
                "required": ["id", "verdict", "rationale", "next_step"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["suggestions"],
    "additionalProperties": False,
}


class Redactor:
    """Replaces identifying values with stable placeholders (the same asset keeps its label)."""

    def __init__(self, roots=()):
        self.assets = {}
        self.roots = sorted((str(r).rstrip("/") for r in roots if r), key=len, reverse=True)

    def asset(self, value):
        if not value:
            return ""
        host = urlsplit(value).hostname if "://" in value else value
        key = (host or value).lower()
        if key not in self.assets:
            self.assets[key] = f"<asset-{len(self.assets) + 1}>"
        return self.assets[key]

    def text(self, value):
        if value is None:
            return ""
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        for root in self.roots:
            value = value.replace(root + "/", "").replace(root, ".")
        for host, label in sorted(self.assets.items(), key=lambda item: -len(item[0])):
            value = re.sub(re.escape(host), label, value, flags=re.IGNORECASE)
        value = re.sub(r"(?<![\w.])/(?:home|Users|root|tmp|var|opt|srv)/\S+", "<path>", value)
        value = EMAIL_RE.sub("<email>", value)
        value = JWT_RE.sub("<token>", value)
        value = COOKIE_RE.sub(r"\1<redacted>", value)
        value = BEARER_RE.sub(r"\1\2<redacted>", value)
        value = IPV4_RE.sub("<ip>", value)
        value = IPV6_RE.sub("<ip>", value)
        value = LONG_SECRET_RE.sub("<redacted>", value)
        return truncate(value, TEXT_LIMIT)


def eligible(results, limit=DEFAULT_LIMIT):
    """Active, non-duplicate, non-secret findings, most urgent first."""
    correlate(results)
    prioritize(results)
    findings = [f for f in all_findings(results)
                if is_counted(f) and f.get("status") == "unverified" and area_of(f) != "secrets"]
    findings.sort(key=lambda f: -f.get("priority", 0))
    return findings[:limit]


def build_payload(results, data=None, limit=DEFAULT_LIMIT):
    """The exact list of redacted findings that would be sent."""
    data = data or {}
    redactor = Redactor(roots=data.get("repos", []))
    for target in [*data.get("web", []), *data.get("servers", []), *data.get("domains", [])]:
        redactor.asset(target)
    selected = eligible(results, limit)
    for finding in selected:
        redactor.asset(finding.get("asset", ""))
    payload = []
    for finding in selected:
        asset = redactor.asset(finding.get("asset", ""))
        payload.append({
            "id": finding["id"],
            "tool": finding.get("source"),
            "rule": redactor.text(finding.get("rule")),
            "severity": finding.get("severity"),
            "confidence": finding.get("confidence"),
            "cwe": finding.get("cwe"),
            "asset": asset,
            "title": redactor.text(finding.get("title")),
            "description": redactor.text(finding.get("description")),
            "location": redactor.text(finding.get("location")),
            "evidence": redactor.text(finding.get("evidence")),
            "counterevidence": redactor.text(finding.get("counterevidence")),
        })
    return payload


def build_request(payload, model=DEFAULT_MODEL):
    return {
        "model": model,
        "max_tokens": 16000,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": "Findings to triage (JSON):\n" +
                      json.dumps(payload, indent=2, ensure_ascii=False)}],
        "output_config": {"effort": "medium", "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}},
        "betas": [FALLBACK_BETA],
        "fallbacks": "default",
    }


def default_client():
    try:
        import anthropic  # optional dependency, only needed for `assist --execute`
    except ImportError as exc:
        raise OSError("`clavis assist --execute` necesita el SDK oficial: pipx inject clavis-argenta anthropic "
                      "(o pip install 'clavis-argenta[ai]')") from exc
    return anthropic.Anthropic()


def parse_response(response, sent_ids):
    if response.stop_reason != "end_turn":
        raise ValueError(f"La API no devolvió sugerencias utilizables (stop_reason={response.stop_reason})")
    text = next((block.text for block in reversed(response.content) if block.type == "text"), "")
    data = json.loads(text)
    suggestions = {}
    for item in data.get("suggestions", []):
        if item.get("id") in sent_ids and item.get("verdict") in VERDICTS:
            suggestions[item["id"]] = {"verdict": item["verdict"], "rationale": truncate(item.get("rationale", ""), 1000),
                                       "next_step": truncate(item.get("next_step", ""), 500)}
    return suggestions


def request_suggestions(payload, model=DEFAULT_MODEL, client=None):
    client = client or default_client()
    try:
        import anthropic
        errors = (anthropic.APIError,)
    except ImportError:
        anthropic, errors = None, ()
    try:
        response = client.beta.messages.create(**build_request(payload, model))
    except errors as exc:
        if isinstance(exc, anthropic.AuthenticationError):
            raise OSError("Credenciales de la API no válidas: usa `ant auth login` o define ANTHROPIC_API_KEY") from exc
        if isinstance(exc, anthropic.RateLimitError):
            raise OSError("Límite de peticiones de la API alcanzado; inténtalo más tarde") from exc
        if isinstance(exc, anthropic.APIStatusError):
            raise OSError(f"La API respondió {exc.status_code}: {exc.message}") from exc
        raise OSError(f"No se pudo contactar con la API: {exc}") from exc
    return {"model": getattr(response, "model", model),
            "suggestions": parse_response(response, {item["id"] for item in payload})}


def save_suggestions(folder, result, now):
    path = Path(folder) / ASSIST_FILE
    existing = load_suggestions(folder)
    existing.update({finding_id: {**value, "model": result["model"], "date": now}
                     for finding_id, value in result["suggestions"].items()})
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(existing, indent=2, ensure_ascii=False) + "\n")
    return path


def load_suggestions(folder):
    path = Path(folder) / ASSIST_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict) and v.get("verdict") in VERDICTS}


def attach_suggestions(results, suggestions):
    for finding in all_findings(results):
        if finding["id"] in suggestions:
            finding["assist"] = suggestions[finding["id"]]
