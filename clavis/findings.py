"""Normalized finding model shared by every check."""

import hashlib
import re

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCES = ("high", "medium", "low")
STATUSES = ("unverified", "verified", "false_positive", "accepted_risk")
INACTIVE_STATUSES = ("false_positive", "accepted_risk")
CWE_RE = re.compile(r"(?:CWE-)?(\d+)", re.IGNORECASE)


def fingerprint(source, asset, rule, location=""):
    """Stable identifier: the same issue on the same asset keeps its id across runs."""
    raw = "\x1f".join((source, asset, rule, location))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def normalize_cwe(value):
    if value in (None, "", -1, "-1", 0, "0"):
        return None
    match = CWE_RE.search(str(value))
    return f"CWE-{match.group(1)}" if match else None


def make_finding(*, source, asset, rule, title, severity, remediation, location="",
                 confidence="medium", cwe=None, evidence=None, counterevidence=None,
                 verify_with=None, count=1, urls=None):
    if severity not in SEVERITIES:
        raise ValueError(f"Unknown severity: {severity}")
    if confidence not in CONFIDENCES:
        raise ValueError(f"Unknown confidence: {confidence}")
    return {
        "id": fingerprint(source, asset, rule, location),
        "source": source,
        "asset": asset,
        "rule": rule,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "cwe": normalize_cwe(cwe),
        "location": location,
        "evidence": evidence or {},
        "counterevidence": counterevidence,
        "status": "unverified",
        "remediation": remediation,
        "verify_with": verify_with,
        "count": count,
        "urls": list(urls or []),
    }


def severity_at_least(severity, threshold):
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK[threshold]


def is_active(finding):
    return finding.get("status", "unverified") not in INACTIVE_STATUSES


def sort_findings(findings):
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.get("severity"), 0),
                                           f.get("source", ""), f.get("title", "")))


def all_findings(results):
    return [finding for item in results for finding in item.get("findings", [])]


def truncate(value, limit=300):
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"
