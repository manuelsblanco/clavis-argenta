"""Correlation across tools, exploitability data (CISA KEV, EPSS) and an explained priority score."""

import json
import os
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import VERSION
from .findings import CONFIDENCES, all_findings, is_active

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CACHE_TTL = 24 * 3600
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
EXTERNAL_SOURCES = ("headers", "tls", "zap", "nmap", "dns")
SOURCE_ORDER = ("headers", "tls", "dns", "nmap", "trivy", "semgrep", "zap", "gitleaks")

# The same weakness reported by different tools, keyed by (source, rule prefix).
TOPICS = {
    ("headers", "hsts-missing"): "hsts", ("zap", "10035"): "hsts",
    ("headers", "csp-missing"): "csp-missing", ("zap", "10038"): "csp-missing",
    ("headers", "csp-weak"): "csp-weak", ("zap", "10055"): "csp-weak",
    ("headers", "nosniff-missing"): "nosniff", ("zap", "10021"): "nosniff",
    ("headers", "clickjacking"): "framing", ("zap", "10020"): "framing",
    ("headers", "version-disclosure-server"): "server-version", ("zap", "10036"): "server-version",
    ("headers", "version-disclosure-x-powered-by"): "powered-by", ("zap", "10037"): "powered-by",
    ("headers", "permissions-policy-missing"): "permissions-policy", ("zap", "10063"): "permissions-policy",
    ("tls", "tls-legacy-accepted"): "legacy-tls", ("tls", "tls-protocol-TLSv1.0"): "legacy-tls",
    ("tls", "tls-protocol-TLSv1.1"): "legacy-tls", ("tls", "tls-protocol-SSLv3"): "legacy-tls",
}


def topic_key(finding):
    """Key under which findings from different tools describe the same problem, or None."""
    source, rule = finding.get("source"), str(finding.get("rule", ""))
    topic = TOPICS.get((source, rule)) or TOPICS.get((source, rule.split("-")[0]))
    if topic:
        return (finding.get("asset"), topic)
    is_secret = rule.startswith("secret:") or (source == "semgrep" and "secret" in rule.lower())
    if is_secret:
        evidence = finding.get("evidence") or {}
        path = evidence.get("file") or evidence.get("path")
        return (finding.get("asset"), "secret", path, evidence.get("line")) if path else None
    return None


def correlate(results):
    """Mark repeated findings as duplicates of one primary finding that lists every tool that saw it."""
    groups = {}
    for finding in all_findings(results):
        finding.pop("duplicate_of", None)
        finding.pop("corroborated_by", None)
        key = topic_key(finding)
        if key:
            groups.setdefault(key, []).append(finding)
    for members in groups.values():
        if len({m["source"] for m in members}) < 2 and len(members) < 2:
            continue
        members.sort(key=lambda f: (SOURCE_ORDER.index(f["source"]) if f["source"] in SOURCE_ORDER else 99,
                                    CONFIDENCES.index(f.get("confidence", "medium"))))
        primary = members[0]
        others = members[1:]
        primary["corroborated_by"] = [{"id": f["id"], "source": f["source"], "title": f["title"]} for f in others]
        if len({m["source"] for m in members}) > 1:
            primary["confidence"] = "high"
        for other in others:
            other["duplicate_of"] = primary["id"]


def is_counted(finding):
    """Active and not a duplicate: what counts for totals, priorities and --fail-on."""
    return is_active(finding) and not finding.get("duplicate_of")


def _get_json(url, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": f"ClavisArgenta/{VERSION}"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _cache_path(cache_dir, name):
    path = Path(cache_dir)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path / name


def load_kev(cache_dir, fetch=_get_json, now=None, offline=False):
    path = _cache_path(cache_dir, "kev.json")
    now = now or time.time()
    if offline and not path.exists():
        raise OSError("--offline y sin caché local")
    if path.exists() and (offline or now - path.stat().st_mtime < CACHE_TTL):
        data = json.loads(path.read_text(encoding="utf-8"))
    else:
        data = fetch(KEV_URL)
        path.write_text(json.dumps(data), encoding="utf-8")
    return {row["cveID"]: row for row in data.get("vulnerabilities", [])}


def load_epss(cves, cache_dir, fetch=_get_json, now=None, offline=False):
    path = _cache_path(cache_dir, "epss.json")
    now = now or time.time()
    cache = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if offline:
        if not cache:
            raise OSError("--offline y sin caché local")
        return cache
    fresh = {cve: row for cve, row in cache.items() if now - row.get("fetched", 0) < CACHE_TTL}
    missing = sorted(set(cves) - set(fresh))
    for start in range(0, len(missing), 50):
        batch = missing[start:start + 50]
        query = urllib.parse.urlencode({"cve": ",".join(batch), "limit": len(batch)})
        for row in fetch(f"{EPSS_URL}?{query}").get("data", []):
            fresh[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]), "fetched": now}
        for cve in batch:
            fresh.setdefault(cve, {"epss": None, "percentile": None, "fetched": now})
    path.write_text(json.dumps(fresh), encoding="utf-8")
    return fresh


def enrich_exploitability(results, cache_dir, offline=False, fetch=_get_json):
    """Add kev / epss to CVE findings. Only CVE identifiers leave the machine. Return a status dict."""
    findings = [f for f in all_findings(results) if CVE_RE.match(str(f.get("rule", "")))]
    status = {"cves": len(findings)}
    if not findings:
        return status
    suffix = " (caché local, --offline)" if offline else ""
    try:
        kev = load_kev(cache_dir, fetch, offline=offline)
        for finding in findings:
            entry = kev.get(finding["rule"])
            finding["kev"] = bool(entry)
            if entry:
                finding["kev_details"] = {"added": entry.get("dateAdded"),
                                          "ransomware": entry.get("knownRansomwareCampaignUse")}
        status["kev"] = "ok" + suffix
    except (OSError, ValueError, KeyError) as exc:
        status["kev"] = f"no disponible: {exc}"
    try:
        epss = load_epss({f["rule"] for f in findings}, cache_dir, fetch, offline=offline)
        for finding in findings:
            finding["epss"] = (epss.get(finding["rule"]) or {}).get("epss")
        status["epss"] = "ok" + suffix
    except (OSError, ValueError, KeyError) as exc:
        status["epss"] = f"no disponible: {exc}"
    return status


SEVERITY_BASE = {"critical": 70, "high": 50, "medium": 30, "low": 12, "info": 0}


def prioritize(results):
    """Score 0-100 with the reasons behind it, so the report can say why something comes first."""
    for finding in all_findings(results):
        score = SEVERITY_BASE.get(finding.get("severity"), 0)
        reasons = []
        if finding.get("kev"):
            score += 30
            reasons.append("Se está explotando activamente (catálogo CISA KEV)")
        epss = finding.get("epss")
        if epss is not None:
            if epss >= 0.5:
                score += 20
                reasons.append(f"Probabilidad de explotación alta (EPSS {epss:.0%})")
            elif epss >= 0.1:
                score += 10
                reasons.append(f"Probabilidad de explotación apreciable (EPSS {epss:.0%})")
            elif epss >= 0.01:
                score += 3
        if finding.get("status") == "verified":
            score += 10
            reasons.append("Confirmado por una persona")
        if finding.get("corroborated_by"):
            score += 5
            reasons.append("Lo detectan varias herramientas")
        if finding.get("source") in EXTERNAL_SOURCES and finding.get("severity") != "info":
            score += 5
            reasons.append("Visible desde fuera, sin acceso al código")
        if (finding.get("evidence") or {}).get("fixed"):
            score += 3
            reasons.append("Existe una versión corregida")
        if finding.get("confidence") == "low":
            score -= 10
            reasons.append("Confianza baja: puede ser un falso positivo")
        finding["priority"] = max(0, min(100, score))
        finding["priority_reasons"] = reasons


def cache_dir_for(root):
    return Path(os.environ.get("CLAVIS_CACHE_DIR") or Path(root) / "cache")
