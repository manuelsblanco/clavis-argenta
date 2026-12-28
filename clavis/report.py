"""Report rendering: Markdown, JSON, HTML and SARIF from the same normalized results."""

import json
from pathlib import Path

from . import VERSION
from .assist import attach_suggestions, load_suggestions
from .enrich import correlate, enrich_exploitability, is_counted, prioritize
from .explain import AREA_ORDER, AREAS, build_groups
from .findings import SEVERITIES, all_findings, is_active, sort_findings
from .history import diff_results, report_folders
from .parsers import PARSERS, nmap_unreachable_note, parse_output
from .report_html import KIND_LABEL, SEVERITY_LABEL, STATE_LABEL, render_html

FORMAT = 2
MAX_LISTED = 500
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
STATUS_LABEL = {"unverified": "sin verificar", "verified": "verificado",
                "false_positive": "falso positivo", "accepted_risk": "riesgo aceptado"}


def load_report(folder):
    summary = Path(folder) / "summary.json"
    if not summary.is_file():
        raise ValueError(f"No existe {summary}")
    data = json.loads(summary.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return {"legacy": True}, data
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ValueError(f"Formato de informe desconocido en {summary}")
    return data["meta"], data["results"]


def output_dir(item, folder):
    """Resolve a result's raw output folder and make sure it belongs to this report."""
    raw = item.get("output")
    if not raw:
        return None
    folder = Path(folder).resolve()
    path = Path(raw)
    path = (path if path.is_absolute() else folder / path).resolve()
    if path.parent != folder or not path.is_dir():
        raise ValueError(f"La salida {raw} no pertenece a este informe")
    return path


def reparse(folder, results):
    """Rebuild findings from raw outputs (also upgrades reports from the first version)."""
    for item in results:
        kind = item.get("type")
        if kind == "web_headers" and ("findings" not in item or any("id" not in f for f in item["findings"])):
            item["findings"] = []
            item["parse_note"] = "Informe antiguo: repite la comprobación para obtener hallazgos normalizados."
        out = output_dir(item, folder)
        if out is None or kind not in PARSERS:
            continue
        item["output"] = out.name
        item.setdefault("asset", item["target"])
        findings, error = parse_output(kind, out, item["asset"])
        for finding in findings:
            finding["task"] = f"{kind}|{item['target']}"
        item["findings"] = findings
        item.pop("parse_note", None)
        if error:
            item["parse_note"] = error
        elif kind == "nmap" and nmap_unreachable_note(out):
            item.update({"state": "partial", "detail": nmap_unreachable_note(out)})
        elif kind == "zap" and not (out / "zap.json").exists():
            item["parse_note"] = "ZAP no generó el JSON; se recuperaron las advertencias de stdout.txt."
        if kind == "zap" and (out / "stdout.txt").exists() and \
                "Automation plan failures:" in (out / "stdout.txt").read_text(encoding="utf-8"):
            item["state"] = "partial"
    return results


def apply_triage(results, triage):
    for finding in all_findings(results):
        entry = triage.get(finding.get("id"))
        finding["status"] = entry["status"] if entry else "unverified"
        if entry:
            finding["triage_reason"] = entry.get("reason")
        else:
            finding.pop("triage_reason", None)


def severity_counts(findings):
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        if is_counted(finding):
            counts[finding.get("severity", "info")] += 1
    return counts


def status_counts(findings):
    counts = {status: 0 for status in STATUS_LABEL}
    for finding in findings:
        if not finding.get("duplicate_of"):
            counts[finding.get("status", "unverified")] += 1
    return counts


def coverage(meta, results):
    """What was not tested, in plain language: (title, detail) pairs."""
    gaps = []
    for item in results:
        if item.get("state") in ("skipped", "error", "partial"):
            reason = item.get("detail") or item.get("parse_note") or ""
            gaps.append((f"{KIND_LABEL.get(item['type'], item['type'])} — {item['target']}: "
                         f"{STATE_LABEL.get(item['state'], item['state']).lower()}", reason))
    for verdict in meta.get("resolution", []):
        if not verdict.get("allowed"):
            gaps.append((f"{verdict.get('target')} no se analizó: está fuera del alcance autorizado", verdict.get("reason", "")))
    kinds = {item["type"] for item in results}
    settings = meta.get("profile_settings", {})
    if "nmap" in kinds:
        gaps.append((f"Solo se revisaron los {settings.get('nmap_top_ports', '?')} puertos TCP más habituales",
                     "Los demás puertos TCP y todos los UDP no se comprobaron."))
    if "web_headers" in kinds:
        gaps.append(("Las cabeceras se revisaron solo en la página principal", "Otras rutas pueden responder distinto."))
        for item in results:
            tls = (item.get("data") or {}).get("tls") or {}
            if tls.get("legacy_tls", "").startswith("no aceptado o no comprobable"):
                gaps.append((f"No se pudo confirmar si {item['target']} acepta TLS 1.0/1.1",
                             "El OpenSSL de esta máquina puede no permitir esos protocolos; el análisis de cifrados con Nmap lo cubre si se ejecutó."))
    if "web_headers" in kinds and "zap" not in kinds:
        gaps.append(("No se recorrieron las páginas de la web", "ZAP no se ejecutó (opción --zap)."))
    zap_items = [item for item in results if item["type"] == "zap"]
    if zap_items:
        authenticated = any(item.get("authenticated") for item in zap_items)
        gaps.append((f"ZAP recorrió la web durante {settings.get('zap_minutes', '?')} min en modo pasivo"
                     + ("" if authenticated else ", sin iniciar sesión"),
                     "No se lanzaron ataques; las zonas privadas solo se revisan con web_auth."))
    if "semgrep" in kinds:
        gaps.append(("El análisis de código usa reglas genéricas (" + ", ".join(meta.get("semgrep_configs", [])) + ")",
                     "No conoce la lógica de negocio ni la configuración de producción."))
    if "trivy" in kinds:
        gaps.append(("Trivy no incluye las dependencias de desarrollo de npm/yarn",
                     "Es su comportamiento por defecto: se consideran fuera de producción."))
    enrichment = meta.get("enrichment") or {}
    for name, label in (("kev", "CISA KEV"), ("epss", "EPSS")):
        if not str(enrichment.get(name, "ok")).startswith("ok"):
            gaps.append((f"No se pudo consultar {label} para priorizar vulnerabilidades", enrichment[name]))
    gaps.append(("No se probaron el control de acceso ni la lógica de negocio",
                 "Requieren pruebas manuales o específicas de la aplicación."))
    return gaps


def previous_report(folder, meta):
    """Latest earlier report of the same scope, for the "changes" section."""
    digest = (meta.get("scope") or {}).get("digest")
    if not digest or meta.get("retest_of"):
        return None
    earlier = [f for f in report_folders(Path(folder).parent) if f.name < Path(folder).name]
    for candidate in reversed(earlier):
        try:
            other_meta, other_results = load_report(candidate)
        except (OSError, ValueError):
            continue
        if (other_meta.get("scope") or {}).get("digest") == digest and not other_meta.get("retest_of"):
            return candidate, other_results
    return None


def trend(folder, meta, limit=8):
    """Counted findings per severity for the recent full runs of this scope (including this one)."""
    digest = (meta.get("scope") or {}).get("digest")
    rows = []
    for candidate in report_folders(Path(folder).parent):
        if candidate.name > Path(folder).name:
            continue
        try:
            other_meta, other_results = load_report(candidate)
        except (OSError, ValueError):
            continue
        if (other_meta.get("scope") or {}).get("digest") == digest and not other_meta.get("retest_of"):
            rows.append((other_meta.get("started", candidate.name), severity_counts(all_findings(other_results))))
    return rows[-limit:]


def write_report(folder, meta, results, triage):
    folder = Path(folder)
    apply_triage(results, triage)
    correlate(results)
    prioritize(results)
    (folder / "summary.json").write_text(
        json.dumps({"format": FORMAT, "meta": meta, "results": results}, indent=2, ensure_ascii=False),
        encoding="utf-8")
    attach_suggestions(results, load_suggestions(folder))
    previous = previous_report(folder, meta)
    changes = None
    if previous:
        delta = diff_results(previous[1], results)
        changes = {"previous": previous[0].name, **{k: len(v) for k, v in delta.items()}}
    (folder / "summary.md").write_text(render_markdown(meta, results, changes), encoding="utf-8")
    (folder / "summary.html").write_text(
        render_html(meta, results, folder, coverage(meta, results), changes, trend(folder, meta)), encoding="utf-8")
    (folder / "summary.sarif").write_text(json.dumps(render_sarif(results), indent=2, ensure_ascii=False),
                                          encoding="utf-8")


def _compact(value):
    return json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value


def render_markdown(meta, results, changes=None):
    findings = all_findings(results)
    groups = build_groups(findings)
    sev = severity_counts(findings)
    scope = meta.get("scope", {})
    auth = scope.get("authorization", {})
    lines = ["# Informe de seguridad — Clavis Argenta", "",
             f"Inicio UTC: {meta.get('started', '?')} · Fin UTC: {meta.get('finished', '?')} · "
             f"Clavis {meta.get('clavis_version', '?')}"]
    if meta.get("retest_of"):
        lines += ["", f"Reprueba del hallazgo `{meta['retest_of'].get('finding')}` del informe "
                      f"`{meta['retest_of'].get('report')}`."]
    lines += ["", "## Resumen", "",
              f"- {len(groups)} acciones a realizar, que agrupan {sum(sev.values())} problemas: "
              + ", ".join(f"{count} {SEVERITY_LABEL[name].lower()}" for name, count in sev.items()) + ".",
              f"- {sum(1 for f in findings if f.get('kev') and is_counted(f))} vulnerabilidades se están explotando activamente (CISA KEV).",
              "- Los problemas sin verificar son indicios: confírmalos con «Cómo comprobarlo» antes de tratarlos como vulnerabilidades."]
    if changes:
        lines.append(f"- Desde el informe anterior ({changes['previous']}): {changes['new']} nuevos, "
                     f"{changes['fixed']} corregidos, {changes['probably_fixed']} probablemente corregidos, "
                     f"{changes['persistent']} persisten.")
    lines += ["", "## Qué hacer primero", ""]
    for number, group in enumerate(groups[:10], 1):
        lines += [f"{number}. **[{SEVERITY_LABEL[group['severity']]}] {group['title']}** — {group['subtitle']}",
                  f"   - Por qué importa: {group['why']}",
                  f"   - Qué hacer: {group['fix']}"]
        if group["reasons"]:
            lines.append(f"   - Prioridad {group['priority']}/100: {'; '.join(group['reasons'])}")
        if group["verify"]:
            lines.append(f"   - Cómo comprobarlo: `{group['verify']}`")
    lines += ["", "## Todas las acciones por área", ""]
    for area in AREA_ORDER:
        area_groups = [g for g in groups if g["area"] == area]
        if not area_groups:
            continue
        lines += [f"### {AREAS[area][0]} ({len(area_groups)})", ""]
        for group in area_groups[:MAX_LISTED]:
            lines.append(f"- [{SEVERITY_LABEL[group['severity']]}] {group['title']} — {group['subtitle']}"
                         f" (ids: {', '.join(m['id'] for m in group['members'][:5])}{'…' if len(group['members']) > 5 else ''})")
        lines.append("")
    discarded = [f for f in findings if not is_active(f) and not f.get("duplicate_of")]
    if discarded:
        lines += ["## Descartados por una persona", ""]
        for finding in discarded:
            lines.append(f"- `{finding['id']}` {finding['title']} — {STATUS_LABEL[finding['status']]}: {finding.get('triage_reason')}")
        lines.append("")
    lines += ["## Qué no se ha revisado", ""] + [f"- {title}" + (f": {detail}" if detail else "")
                                                 for title, detail in coverage(meta, results)]
    lines += ["", "## Alcance y autorización", "",
              f"- Responsable: {auth.get('owner', '—')} · Referencia: {auth.get('reference', '—')} · Caduca: {auth.get('expires', '—')}",
              f"- Redes autorizadas: {', '.join(scope.get('allowed_networks', [])) or '—'}",
              f"- Nunca tocar: {', '.join(scope.get('never_touch', [])) or '—'}",
              f"- Huella del alcance (SHA-256): `{scope.get('digest', '—')}`"]
    for verdict in meta.get("resolution", []):
        mark = "dentro" if verdict.get("allowed") else "FUERA"
        lines.append(f"- {verdict.get('target')} → {', '.join(verdict.get('ips', [])) or '—'}: {mark} ({verdict.get('reason')})")
    lines += ["", "## Anexo: comprobaciones y órdenes", ""]
    for item in results:
        command = item.get("command")
        lines.append(f"- {KIND_LABEL.get(item['type'], item['type'])} — {item['target']}: "
                     f"{STATE_LABEL.get(item.get('state'), item.get('state'))} · "
                     f"`{' '.join(command) if isinstance(command, list) else command}`"
                     + (f" (código {item['exit_code']})" if "exit_code" in item else ""))
        for note in [item.get("detail"), item.get("parse_note")] + (item.get("data") or {}).get("notes", []):
            if note:
                lines.append(f"  - {note}")
    lines += ["", "El detalle de cada problema está en summary.html y summary.json. "
                  "Las salidas originales están en las subcarpetas; trivy.json puede contener fragmentos de secretos."]
    return "\n".join(lines) + "\n"


def _sarif_location(finding):
    evidence = finding.get("evidence") or {}
    if finding.get("source") == "semgrep":
        path, line = evidence.get("path"), evidence.get("line")
    elif finding.get("source") in ("trivy", "gitleaks"):
        path, line = evidence.get("file") or finding.get("location", "").split(":")[0], evidence.get("line")
    else:
        return None
    if not path:
        return None
    physical = {"artifactLocation": {"uri": path}}
    if isinstance(line, int) and line > 0:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def render_sarif(results):
    rules, sarif_results = {}, []
    for finding in sort_findings(all_findings(results)):
        if finding.get("duplicate_of"):
            continue
        rule_id = f"{finding['source']}/{finding['rule']}"
        if rule_id not in rules:
            tags = [finding["source"]] + ([finding["cwe"]] if finding.get("cwe") else [])
            rules[rule_id] = {"id": rule_id, "shortDescription": {"text": finding["title"]},
                              "help": {"text": finding.get("remediation") or ""}, "properties": {"tags": tags}}
        entry = {
            "ruleId": rule_id,
            "level": SARIF_LEVEL.get(finding["severity"], "note"),
            "message": {"text": f"{finding['title']} — {finding.get('remediation') or ''}"},
            "partialFingerprints": {"clavisFindingId/v1": finding["id"]},
            "properties": {"severity": finding["severity"], "confidence": finding.get("confidence"),
                           "status": finding.get("status"), "asset": finding.get("asset"),
                           "priority": finding.get("priority"), "kev": finding.get("kev", False),
                           "epss": finding.get("epss")},
        }
        location = _sarif_location(finding)
        if location:
            entry["locations"] = [location]
        if not is_active(finding):
            entry["suppressions"] = [{"kind": "external", "justification": finding.get("triage_reason") or ""}]
        sarif_results.append(entry)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Clavis Argenta", "version": VERSION,
                                      "informationUri": "https://github.com/manuelsblanco/clavis-argenta",
                                      "rules": list(rules.values())}},
                  "results": sarif_results}],
    }


def rebuild_report(folder, triage, cache_dir=None, offline=True):
    folder = Path(folder).resolve()
    meta, results = load_report(folder)
    reparse(folder, results)
    if cache_dir is not None:
        meta["enrichment"] = enrich_exploitability(results, cache_dir, offline=offline)
    write_report(folder, meta, results, triage)
    return meta, results
