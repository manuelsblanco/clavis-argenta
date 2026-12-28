"""Turn raw tool outputs into normalized findings, without copying secrets into summaries."""

import html
import json
import os
import re
import xml.etree.ElementTree as ET

from .advice import DEFAULT_ADVICE, ZAP_RULES, zap_advice
from .findings import make_finding, normalize_cwe, truncate

ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
ZAP_CONFIDENCE = {"0": "low", "1": "low", "2": "medium", "3": "high", "4": "high"}
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
LICENSE_SEVERITY = {"forbidden": "high", "restricted": "medium", "reciprocal": "low", "unknown": "info"}
TRIVY_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info"}
ZAP_TEXT_LINE = re.compile(r"^(WARN|FAIL)-NEW: (.+?) \[(\d+)\] x (\d+)\s*$")
TAG_RE = re.compile(r"<[^>]+>")


def _plain(text):
    return html.unescape(TAG_RE.sub(" ", text or "")).strip()


def parse_nmap(folder, asset):
    findings = []
    root = ET.parse(folder / "nmap.xml").getroot()
    for host in root.findall("host"):
        address = host.find("address")
        ip = address.get("addr") if address is not None else asset
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            name = service.get("name", "desconocido") if service is not None else "desconocido"
            product = " ".join(filter(None, (service.get("product"), service.get("version")))) if service is not None else ""
            number, proto = port.get("portid"), port.get("protocol")
            findings.append(make_finding(
                source="nmap", asset=asset, rule="open-port", location=f"{ip}:{number}/{proto}",
                title=f"Puerto {number}/{proto} abierto ({name})", severity="info", confidence="high",
                evidence={"ip": ip, "service": name, "product": product, "reason": state.get("reason")},
                remediation="Confirmar que el servicio debe estar expuesto; restringir el acceso o cerrarlo si no es necesario.",
                verify_with=f"nmap -sT -Pn -p {number} {ip}"))
    return findings


def parse_semgrep(folder, asset):
    data = json.loads((folder / "semgrep.json").read_text(encoding="utf-8"))
    findings = []
    for row in data.get("results", []):
        extra = row.get("extra", {})
        metadata = extra.get("metadata", {})
        path = row.get("path", "?")
        relative = os.path.relpath(path, asset) if os.path.isabs(path) else path
        line = row.get("start", {}).get("line", 0)
        check = row.get("check_id", "regla")
        cwe = metadata.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else None
        confidence = str(metadata.get("confidence", "medium")).lower()
        findings.append(make_finding(
            source="semgrep", asset=asset, rule=check, location=f"{relative}:{line}",
            title=f"{check.rsplit('.', 1)[-1]} en {relative}:{line}",
            severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "low"),
            confidence=confidence if confidence in ("high", "medium", "low") else "medium",
            cwe=cwe, evidence={"rule": check, "path": relative, "line": line},
            counterevidence="Análisis estático: confirmar que el dato llega desde una fuente no confiable y que no hay validación previa.",
            remediation=truncate(extra.get("message") or "Revisar el código y corregir el patrón detectado.", 600),
            verify_with=f"semgrep scan --metrics=off --config r/{check} {path}"))
    return findings


def parse_trivy(folder, asset):
    data = json.loads((folder / "trivy.json").read_text(encoding="utf-8"))
    findings = []
    for group in data.get("Results", []) or []:
        target = group.get("Target", "?")
        for row in group.get("Vulnerabilities") or []:
            package, fixed = row.get("PkgName", "paquete"), row.get("FixedVersion")
            vuln_id = row.get("VulnerabilityID", "?")
            cwes = row.get("CweIDs") or []
            findings.append(make_finding(
                source="trivy", asset=asset, rule=vuln_id, location=f"{target}:{package}",
                title=f"{vuln_id} en {package} {row.get('InstalledVersion', '')} ({target})".replace("  ", " "),
                severity=TRIVY_SEVERITY.get(row.get("Severity", "UNKNOWN"), "info"), confidence="high",
                cwe=cwes[0] if cwes else None,
                evidence={"package": package, "installed": row.get("InstalledVersion"), "fixed": fixed,
                          "reference": row.get("PrimaryURL")},
                counterevidence="Confirmar que el código vulnerable del paquete se usa realmente en la aplicación.",
                remediation=f"Actualizar {package} a {fixed}." if fixed else "Revisar el aviso y actualizar o mitigar el paquete afectado.",
                verify_with=f"trivy fs --scanners vuln {asset}"))
        for row in group.get("Misconfigurations") or []:
            check_id = row.get("ID") or row.get("AVDID") or "?"
            line = (row.get("CauseMetadata") or {}).get("StartLine")
            findings.append(make_finding(
                source="trivy", asset=asset, rule=check_id, location=f"{target}:{line or ''}",
                title=f"{check_id}: {row.get('Title', 'configuración')} ({target})",
                severity=TRIVY_SEVERITY.get(row.get("Severity", "UNKNOWN"), "info"), confidence="medium",
                evidence={"file": target, "line": line, "message": truncate(row.get("Message", ""))},
                remediation=row.get("Resolution") or "Revisar la configuración indicada.",
                verify_with=f"trivy fs --scanners misconfig {asset}"))
        for row in group.get("Secrets") or []:
            rule = row.get("RuleID", "?")
            line = row.get("StartLine")
            # Never copy Match/Code: they contain the secret itself.
            findings.append(make_finding(
                source="trivy", asset=asset, rule=f"secret:{rule}", location=f"{target}:{line or ''}",
                title=f"Posible secreto {rule} en {target}:{line or '?'}",
                severity=TRIVY_SEVERITY.get(row.get("Severity", "UNKNOWN"), "info"), confidence="medium", cwe=798,
                evidence={"file": target, "line": line, "category": row.get("Category")},
                counterevidence="Puede ser un valor de ejemplo o de prueba; comprobarlo antes de rotar.",
                remediation="Verificar, retirar del repositorio (también del historial) y rotar la credencial si era real.",
                verify_with=f"trivy fs --scanners secret {asset}"))
        for row in group.get("Licenses") or []:
            category = (row.get("Category") or "unknown").lower()
            if category not in LICENSE_SEVERITY:
                continue
            package = row.get("PkgName") or row.get("FilePath") or "?"
            name = row.get("Name", "?")
            findings.append(make_finding(
                source="trivy", asset=asset, rule=f"license:{name}", location=f"{target}:{package}",
                title=f"Licencia {name} ({category}) en {package}", severity=LICENSE_SEVERITY[category],
                confidence="medium", evidence={"package": package, "license": name, "category": category,
                                               "file": row.get("FilePath") or target},
                counterevidence="La clasificación de Trivy es genérica; tu política de licencias puede permitirla.",
                remediation="Revisar con el área legal si la licencia es compatible con el uso y la distribución del producto.",
                verify_with=f"trivy fs --scanners license {asset}"))
    return findings


def parse_sbom(folder, asset):
    """The SBOM is an artifact, not a source of findings."""
    json.loads((folder / "sbom.cdx.json").read_text(encoding="utf-8"))
    return []


def sbom_components(folder):
    try:
        return len(json.loads((folder / "sbom.cdx.json").read_text(encoding="utf-8")).get("components") or [])
    except (OSError, ValueError):
        return None


def parse_gitleaks(folder, asset):
    """Secrets in Git history. Author names and e-mails are personal data and are never copied."""
    rows = json.loads((folder / "gitleaks.json").read_text(encoding="utf-8")) or []
    findings = []
    for row in rows:
        path, line, commit = row.get("File", "?"), row.get("StartLine"), (row.get("Commit") or "")[:12]
        rule = row.get("RuleID", "?")
        findings.append(make_finding(
            source="gitleaks", asset=asset, rule=f"secret:{rule}", location=f"{path}:{line or ''}@{commit}",
            title=f"Posible secreto {rule} en el historial ({path}:{line or '?'}, commit {commit or '?'})",
            severity="high", confidence="medium", cwe=798,
            evidence={"file": path, "line": line, "commit": commit, "date": row.get("Date"),
                      "description": row.get("Description")},
            counterevidence="Puede ser un valor de ejemplo o ya rotado; un secreto que solo está en commits antiguos sigue siendo recuperable.",
            remediation="Si es real, rotarlo ya: borrarlo del historial no basta porque puede haberse copiado.",
            verify_with=f"git -C {asset} show {commit}:{path}" if commit else "gitleaks detect --redact"))
    return findings


WEAK_GRADES = ("B", "C", "D", "E", "F")
LEGACY_PROTOCOLS = ("SSLv3", "TLSv1.0", "TLSv1.1")


def parse_tls_ciphers(folder, asset):
    root = ET.parse(folder / "tls.xml").getroot()
    findings = []
    for script in root.iter("script"):
        if script.get("id") != "ssl-enum-ciphers":
            continue
        port = next((p.get("portid") for p in root.iter("port")), "?")
        weak, warnings = [], set()
        for proto in script.findall("table"):
            name = proto.get("key")
            if name in LEGACY_PROTOCOLS:
                findings.append(make_finding(
                    source="tls", asset=asset, rule=f"tls-protocol-{name}", location=f"{port}/{name}",
                    title=f"El servidor acepta {name}", severity="medium", confidence="high", cwe=327,
                    evidence={"protocol": name}, remediation="Desactivar SSLv3, TLS 1.0 y TLS 1.1.",
                    verify_with=f"nmap --script ssl-enum-ciphers -p {port} <ip>"))
            for cipher in proto.findall("./table[@key='ciphers']/table"):
                elems = {e.get("key"): e.text for e in cipher.findall("elem")}
                if elems.get("strength") in WEAK_GRADES:
                    weak.append(f"{name} {elems.get('name')} ({elems.get('strength')})")
            for warning in proto.findall("./table[@key='warnings']/elem"):
                warnings.add(warning.text)
        if weak:
            worst = max(w.rsplit("(", 1)[1].rstrip(")") for w in weak)
            findings.append(make_finding(
                source="tls", asset=asset, rule="tls-weak-ciphers", location=str(port),
                title=f"Se aceptan {len(weak)} cifrados débiles (peor grado {worst})",
                severity="medium" if worst >= "C" else "low", confidence="high", cwe=327,
                evidence={"ciphers": weak[:15], "warnings": sorted(warnings)},
                remediation="Limitar los cifrados a suites con ECDHE y AES-GCM o ChaCha20 (grado A).",
                verify_with=f"nmap --script ssl-enum-ciphers -p {port} <ip>"))
    return findings


def parse_zap_json(folder, asset):
    data = json.loads((folder / "zap.json").read_text(encoding="utf-8"))
    findings = []
    for site in data.get("site", []) or []:
        for row in site.get("alerts", []) or []:
            rule_id = str(row.get("pluginid", ""))
            title = row.get("name") or row.get("alert") or "Alerta ZAP"
            if rule_id in ZAP_RULES:
                advice, tool = ZAP_RULES[rule_id]
            else:
                advice = truncate(_plain(row.get("solution")), 600) or DEFAULT_ADVICE[0]
                tool = DEFAULT_ADVICE[1]
            if rule_id == "10055" and "unsafe-inline" in title and "style" in title.lower():
                advice = "Sustituir unsafe-inline en style-src por hojas de estilo propias, hashes o nonces cuando sea viable."
            instances = row.get("instances") or []
            confidence = ZAP_CONFIDENCE.get(str(row.get("confidence", "2")), "medium")
            findings.append(make_finding(
                source="zap", asset=asset, rule=str(row.get("alertRef") or rule_id),
                title=title, severity=ZAP_RISK.get(str(row.get("riskcode", "")), "info"), confidence=confidence,
                cwe=normalize_cwe(row.get("cweid")), count=int(row.get("count", len(instances)) or 0),
                urls=[i.get("uri") for i in instances[:10] if i.get("uri")],
                evidence={"examples": [{"method": i.get("method"), "uri": i.get("uri"),
                                        "evidence": truncate(i.get("evidence", ""), 200)}
                                       for i in instances[:3]]},
                counterevidence="ZAP marcó este hallazgo como de baja confianza." if confidence == "low" else None,
                remediation=advice, verify_with=tool))
            findings[-1]["description"] = truncate(_plain(row.get("desc")), 500) or None
    return findings


def parse_zap_text(text, asset):
    findings = []
    current = None
    for line in text.splitlines():
        match = ZAP_TEXT_LINE.match(line)
        if match:
            level, title, rule_id, count = match.groups()
            advice, tool = zap_advice(rule_id)
            current = make_finding(
                source="zap", asset=asset, rule=rule_id, title=title,
                severity="high" if level == "FAIL" else "low", confidence="low",
                count=int(count), remediation=advice, verify_with=tool,
                counterevidence="Recuperado del texto de ZAP Baseline sin el informe JSON; la severidad es aproximada.")
            findings.append(current)
        elif current and line.startswith("\thttp"):
            current["urls"].append(line.strip().split(" ", 1)[0])
    return findings


def nmap_responsive_ports(folder):
    """Count ports that answered (open or closed). Zero means the scan proves nothing."""
    root = ET.parse(folder / "nmap.xml").getroot()
    answered = sum(1 for state in root.iter("state") if state.get("state") in ("open", "closed", "unfiltered"))
    extra = sum(int(e.get("count", 0)) for e in root.iter("extraports") if e.get("state") == "closed")
    return answered + extra


def nmap_unreachable_note(folder):
    """Explain an nmap run where nothing answered, or return None."""
    if not (folder / "nmap.xml").exists() or nmap_responsive_ports(folder):
        return None
    return ("Ningún puerto respondió (todos filtrados): la red local, una VPN o un cortafuegos "
            "intermedio puede estar bloqueando el escaneo. No demuestra que no haya servicios.")


def zap_failures(text):
    """Return the lines ZAP prints under "Automation plan failures:"."""
    lines = text.splitlines()
    if "Automation plan failures:" not in lines:
        return []
    start = lines.index("Automation plan failures:") + 1
    failures = []
    for line in lines[start:]:
        if not line.startswith("\t"):
            break
        failures.append(line.strip())
    return failures


PARSERS = {"nmap": ("nmap.xml", parse_nmap), "semgrep": ("semgrep.json", parse_semgrep),
           "trivy": ("trivy.json", parse_trivy), "trivy_image": ("trivy.json", parse_trivy),
           "zap": ("zap.json", parse_zap_json), "tls_ciphers": ("tls.xml", parse_tls_ciphers),
           "gitleaks": ("gitleaks.json", parse_gitleaks), "sbom": ("sbom.cdx.json", parse_sbom)}


def parse_output(kind, folder, asset):
    """Return (findings, error) for a tool output folder."""
    if kind not in PARSERS:
        return [], None
    filename, parser = PARSERS[kind]
    try:
        if (folder / filename).exists():
            return parser(folder, asset), None
        if kind == "zap" and (folder / "stdout.txt").exists():
            return parse_zap_text((folder / "stdout.txt").read_text(encoding="utf-8"), asset), None
    except (OSError, ValueError, ET.ParseError, AttributeError, TypeError) as exc:
        return [], f"No se pudo interpretar el resultado: {exc}"
    return [], None
