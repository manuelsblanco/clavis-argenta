"""Triage decisions and comparison between runs (new / fixed / persistent)."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .findings import STATUSES, all_findings, sort_findings

TRIAGE_FILE = "triage.json"
COVERED_STATES = ("completed", "review")
# Passive crawlers do not visit the same pages every run: one absence is not enough to call something fixed.
NONDETERMINISTIC_SOURCES = ("zap",)


def load_triage(root):
    path = Path(root) / TRIAGE_FILE
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} debe ser un objeto JSON")
    return data


def set_triage(root, finding_id, status, reason, now=None):
    """Record an operator decision. Anything but 'unverified' needs a written justification."""
    if status not in STATUSES:
        raise ValueError(f"Estado no válido: {status}. Usa: {', '.join(STATUSES)}")
    reason = (reason or "").strip()
    if status != "unverified" and not reason:
        raise ValueError("Indica --reason con la evidencia (verified) o el motivo (false_positive, accepted_risk)")
    triage = load_triage(root)
    if status == "unverified":
        triage.pop(finding_id, None)
    else:
        triage[finding_id] = {"status": status, "reason": reason,
                              "at": (now or datetime.now(timezone.utc)).isoformat()}
    path = Path(root) / TRIAGE_FILE
    temp = path.with_suffix(".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(triage, indent=2, ensure_ascii=False) + "\n")
    os.replace(temp, path)
    return triage


def find_finding(results, finding_id):
    for item in results:
        for finding in item.get("findings", []):
            if finding.get("id") == finding_id:
                return item, finding
    raise ValueError(f"No hay ningún hallazgo con id {finding_id} en el informe")


def covered_tasks(results):
    return {f"{item['type']}|{item['target']}" for item in results if item.get("state") in COVERED_STATES}


def diff_results(old_results, new_results):
    """Compare two runs by stable finding id.

    A finding missing from the new run only counts as fixed if the check that found it
    completed in the new run; otherwise it is reported as not retested. Findings from
    non-deterministic sources (ZAP) are only "probably fixed" after a single absence.
    """
    old = {f["id"]: f for f in all_findings(old_results) if f.get("id")}
    new = {f["id"]: f for f in all_findings(new_results) if f.get("id")}
    covered = covered_tasks(new_results)
    fixed, probably_fixed, not_retested = [], [], []
    for finding_id, finding in old.items():
        if finding_id in new:
            continue
        if finding.get("task") not in covered:
            not_retested.append(finding)
        elif finding.get("source") in NONDETERMINISTIC_SOURCES:
            probably_fixed.append(finding)
        else:
            fixed.append(finding)
    return {
        "new": sort_findings([f for i, f in new.items() if i not in old]),
        "fixed": sort_findings(fixed),
        "probably_fixed": sort_findings(probably_fixed),
        "persistent": sort_findings([f for i, f in new.items() if i in old]),
        "not_retested": sort_findings(not_retested),
    }


def report_folders(reports_dir):
    """Report folders, oldest first (their names are UTC timestamps)."""
    reports_dir = Path(reports_dir)
    if not reports_dir.is_dir():
        return []
    folders = []
    try:
        entries = list(reports_dir.iterdir())
    except OSError:
        return []
    for entry in entries:
        try:
            if entry.is_dir() and (entry / "summary.json").is_file():
                folders.append(entry)
        except OSError:  # unreadable sibling (another user's folder, a private tmp dir...)
            continue
    return sorted(folders)


def absent_in_previous_retests(reports_dir, finding_id, exclude):
    """Count earlier retests of this finding whose check completed without it."""
    count = 0
    for folder in report_folders(reports_dir):
        if folder.resolve() == Path(exclude).resolve():
            continue
        data = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
        if not isinstance(data, dict) or (data.get("meta") or {}).get("retest_of", {}).get("finding") != finding_id:
            continue
        results = data.get("results", [])
        if all(r.get("state") in COVERED_STATES for r in results) and \
                not any(f.get("id") == finding_id for f in all_findings(results)):
            count += 1
    return count
