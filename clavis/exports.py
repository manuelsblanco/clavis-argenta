"""Exports (CSV for spreadsheets, Jira or DefectDojo) and history across runs."""

import csv
import io
from datetime import datetime

from .enrich import correlate, is_counted, prioritize
from .explain import AREAS, area_of, build_groups
from .findings import SEVERITIES, all_findings
from .history import covered_tasks, report_folders
from .report import load_report, severity_counts

CSV_COLUMNS = ("id", "priority", "severity", "status", "area", "action", "title", "asset", "location", "cwe",
               "kev", "epss", "confidence", "remediation", "verify_with", "duplicate_of")


def findings_csv(results):
    correlate(results)
    prioritize(results)
    action_of = {}
    for group in build_groups(all_findings(results)):
        for member in group["members"]:
            action_of[member["id"]] = group["title"]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for finding in sorted(all_findings(results), key=lambda f: -f.get("priority", 0)):
        row = {column: finding.get(column) for column in CSV_COLUMNS}
        row.update({"area": AREAS[area_of(finding)][0], "action": action_of.get(finding["id"], ""),
                    "kev": "sí" if finding.get("kev") else "", "epss": finding.get("epss") or ""})
        # Spreadsheet formula injection: neutralize cells that start with a formula character.
        for key, value in row.items():
            if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
                row[key] = "'" + value
        writer.writerow(row)
    return buffer.getvalue()


def history(reports_dir):
    """One row per full run (retests excluded) and the mean time to fix per severity."""
    runs = []
    for folder in report_folders(reports_dir):
        try:
            meta, results = load_report(folder)
        except (OSError, ValueError):
            continue
        if meta.get("retest_of"):
            continue
        runs.append({"report": folder.name, "started": meta.get("started"),
                     "scope": (meta.get("scope") or {}).get("digest", "")[:12],
                     "counts": severity_counts(all_findings(results)), "results": results})
    return runs, mean_time_to_fix(runs)


def mean_time_to_fix(runs):
    """Days from the first run where a finding appears to the first later run that proves it gone."""
    first_seen, durations = {}, {s: [] for s in SEVERITIES}
    by_scope = {}
    for run in runs:
        by_scope.setdefault(run["scope"], []).append(run)
    for scope_runs in by_scope.values():
        open_findings = {}
        for run in scope_runs:
            when = datetime.fromisoformat(run["started"]) if run.get("started") else None
            current = {f["id"]: f for f in all_findings(run["results"]) if is_counted(f)}
            covered = covered_tasks(run["results"])
            for finding_id, finding in list(open_findings.items()):
                if finding_id not in current and finding.get("task") in covered and when:
                    durations[finding["severity"]].append((when - first_seen[finding_id]).total_seconds() / 86400)
                    del open_findings[finding_id]
            for finding_id, finding in current.items():
                if finding_id not in open_findings and when:
                    open_findings[finding_id] = finding
                    first_seen.setdefault(finding_id, when)
    return {s: (round(sum(d) / len(d), 1), len(d)) for s, d in durations.items() if d}

