#!/usr/bin/env python3
"""Auditoría controlada de activos declarados por el usuario."""

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "targets.json"
TOOLS = ("nmap", "semgrep", "trivy", "zaproxy", "podman")
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")


def load_targets():
    if not CONFIG.exists():
        raise ValueError("Falta targets.json. Ejecuta: python3 clavis_argenta.py init")
    return validate_targets(json.loads(CONFIG.read_text(encoding="utf-8")))


def validate_targets(data):
    if not isinstance(data, dict) or set(data) != {"web", "servers", "repos"}:
        raise ValueError("targets.json debe contener web, servers y repos")
    for kind in ("web", "servers", "repos"):
        if not isinstance(data[kind], list) or not all(isinstance(x, str) for x in data[kind]):
            raise ValueError(f"{kind} debe ser una lista de texto")
        if len(data[kind]) != len(set(data[kind])):
            raise ValueError(f"{kind} contiene objetivos duplicados")
    for url in data["web"]:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path not in ("", "/")
                or not HOST_RE.fullmatch(parsed.hostname)):
            raise ValueError(f"URL web no válida (usa un origen HTTPS sin credenciales ni ruta): {url}")
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError(f"Puerto inválido en {url}") from exc
    for host in data["servers"]:
        if not HOST_RE.fullmatch(host) or ".." in host or host.endswith("."):
            raise ValueError(f"Host no válido: {host}")
    for repo in data["repos"]:
        path = Path(repo)
        if not path.is_absolute() or not path.is_dir():
            raise ValueError(f"El repositorio debe ser un directorio absoluto existente: {repo}")
    return data


def tasks(targets, zap=False):
    output = []
    for url in targets["web"]:
        output.append(("web_headers", url, None))
        if zap:
            output.append(("zap", url, ["podman", "run", "--rm", "--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}", "--workdir", "/zap/wrk", "-e", "HOME=/zap/wrk", "-v", "{output_dir}:/zap/wrk:rw", ZAP_IMAGE, "zap-baseline.py", "-t", url, "-m", "1", "-J", "zap.json", "-r", "zap.html"]))
    for host in targets["servers"]:
        output.append(("nmap", host, ["nmap", "-sT", "-Pn", "--top-ports", "20", "--max-rate", "2", "--max-retries", "1", "-oX", "nmap.xml", host]))
    for repo in targets["repos"]:
        output.append(("semgrep", repo, ["semgrep", "scan", "--config", "auto", "--json", "--output", "semgrep.json", repo]))
        output.append(("trivy", repo, ["trivy", "fs", "--scanners", "vuln,misconfig,secret", "--format", "json", "--output", "trivy.json", repo]))
    return output


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def check_web(url):
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ClavisArgenta/0.1 (authorized asset review)"})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        response = opener.open(request, timeout=10)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        headers = {key.lower(): value for key, value in response.headers.items()}
        hints = []
        for header, advice in (
            ("strict-transport-security", "Revisar HSTS para reforzar HTTPS."),
            ("content-security-policy", "Considerar una política CSP adecuada para la aplicación."),
            ("x-content-type-options", "Añadir X-Content-Type-Options: nosniff si procede."),
        ):
            if header not in headers:
                hints.append(advice)
        return {"status": response.status, "headers": headers, "hints": hints}


def safe_name(value):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")[:60] or "target"


def zap_text_findings(text):
    findings = []
    current = None
    pattern = re.compile(r"^(WARN|FAIL)-NEW: (.+?) \[(\d+)\] x (\d+)\s*$")
    for line in text.splitlines():
        match = pattern.match(line)
        if match:
            level, title, rule_id, count = match.groups()
            current = {
                "title": title, "severity": level, "rule_id": rule_id,
                "count": int(count), "urls": [], "remediation": zap_advice(rule_id),
                "tool": zap_tool(rule_id),
            }
            findings.append(current)
        elif current and line.startswith("\thttp"):
            current["urls"].append(line.strip().split(" ", 1)[0])
    return findings


def zap_advice(rule_id):
    return {
        "10015": "Comparar Cache-Control en páginas públicas y privadas. Si una respuesta contiene datos personales, usar una política privada o no-store según el caso.",
        "10017": "Enumerar los scripts de terceros cargados; retirar los innecesarios y verificar quién controla los restantes.",
        "10023": "Abrir la respuesta indicada y distinguir un error interno real del texto publicado en la noticia.",
        "10027": "Revisar los comentarios de los archivos señalados y retirar información interna o credenciales si aparecen.",
        "10031": "Probar valores especiales en la búsqueda y verificar que el atributo HTML se escape; añadir una prueba de regresión si falla.",
        "10035": "Contar las cabeceras HSTS de la respuesta y configurar una sola política en el proxy o la aplicación.",
        "10049": "Comprobar qué contenido se almacena; evitar caché compartida para respuestas personalizadas o autenticadas.",
        "10050": "Verificar que solo se recuperen de caché recursos y páginas que pueden compartirse. No requiere cambio si son públicos.",
        "10055": "Identificar el comodín de la CSP y sustituirlo por orígenes concretos cuando sea viable.",
        "10063": "Definir Permissions-Policy para las funciones del navegador que el sitio no utiliza.",
        "10110": "Localizar la función JavaScript señalada y revisar si recibe datos no confiables; sustituirla si permite ejecutar código dinámico.",
        "10109": "Hallazgo informativo; no requiere corrección.",
        "2": "Buscar la IP en la respuesta y confirmar si es texto público del artículo o una dirección interna real.",
        "90003": "Identificar los scripts externos con URL fija y evaluar un atributo integrity con hash; para recursos variables, revisar al proveedor.",
        "90004": "Comprobar si la aplicación necesita aislamiento entre orígenes antes de añadir COEP; probar vídeos y anuncios si se activa.",
    }.get(rule_id, "Revisar los ejemplos concretos y confirmar si requieren una corrección en este sitio.")


def zap_tool(rule_id):
    return {
        "10015": "DevTools → Red / curl -I con una cuenta de prueba",
        "10017": "DevTools → Red y código fuente de la CSP",
        "10023": "DevTools → Red o curl; revisar el HTML de la URL",
        "10027": "Editor de código y rg sobre los archivos JavaScript",
        "10031": "DevTools y prueba automatizada con Playwright",
        "10035": "curl -I; configuración de Caddy y Helmet",
        "10049": "DevTools → Red / curl -I con una cuenta de prueba",
        "10050": "DevTools → Red, columna de caché",
        "10055": "Cabecera CSP y configuración del servidor",
        "10063": "curl -I y configuración de cabeceras del servidor",
        "10110": "Editor de código y rg sobre los archivos JavaScript",
        "10109": "Ninguna; observación de ZAP",
        "2": "DevTools → Respuesta y búsqueda en el contenido fuente",
        "90003": "DevTools → Elementos y plantilla HTML",
        "90004": "curl -I y pruebas de los recursos incrustados en navegador",
    }.get(rule_id, "ZAP y revisión manual de la respuesta")


def summarize_findings(kind, folder):
    """Extrae datos útiles sin copiar secretos ni cuerpos completos al resumen."""
    findings = []
    try:
        if kind == "nmap" and (folder / "nmap.xml").exists():
            root = ET.parse(folder / "nmap.xml").getroot()
            for port in root.findall(".//port"):
                if port.find("state") is not None and port.find("state").get("state") == "open":
                    service = port.find("service")
                    label = service.get("name", "desconocido") if service is not None else "desconocido"
                    findings.append({"title": f"Puerto {port.get('portid')}/{port.get('protocol')} abierto ({label})", "remediation": "Confirmar que el servicio debe estar expuesto; restringir acceso o cerrarlo si no es necesario."})
        elif kind == "semgrep" and (folder / "semgrep.json").exists():
            data = json.loads((folder / "semgrep.json").read_text(encoding="utf-8"))
            for row in data.get("results", []):
                extra = row.get("extra", {})
                findings.append({"title": f"{row.get('check_id', 'Regla')} en {row.get('path', '?')}:{row.get('start', {}).get('line', '?')}", "severity": extra.get("severity"), "remediation": extra.get("message", "Revisar el código y corregir el patrón detectado.")})
        elif kind == "trivy" and (folder / "trivy.json").exists():
            data = json.loads((folder / "trivy.json").read_text(encoding="utf-8"))
            for group in data.get("Results", []):
                location = group.get("Target", "?")
                for row in group.get("Vulnerabilities") or []:
                    fixed = row.get("FixedVersion")
                    advice = f"Actualizar {row.get('PkgName', 'el paquete')} a {fixed}." if fixed else "Revisar el aviso y actualizar o mitigar el paquete afectado."
                    findings.append({"title": f"{row.get('VulnerabilityID', '?')} en {location}", "severity": row.get("Severity"), "remediation": advice})
                for row in group.get("Misconfigurations") or []:
                    findings.append({"title": f"{row.get('ID', '?')} en {location}", "severity": row.get("Severity"), "remediation": row.get("Resolution") or "Revisar la configuración indicada."})
                for row in group.get("Secrets") or []:
                    findings.append({"title": f"Posible secreto {row.get('RuleID', '?')} en {location}", "severity": row.get("Severity"), "remediation": "Verificar, retirar del repositorio y rotar la credencial si era real."})
        elif kind == "zap":
            if (folder / "zap.json").exists():
                data = json.loads((folder / "zap.json").read_text(encoding="utf-8"))
                for site in data.get("site", []):
                    for row in site.get("alerts", []):
                        rule_id = str(row.get("pluginid", ""))
                        title = row.get("name", "Alerta ZAP")
                        advice = zap_advice(rule_id)
                        tool = zap_tool(rule_id)
                        if rule_id == "10055" and "style-src unsafe-inline" in title:
                            advice = "Revisar los estilos inline y sustituir unsafe-inline por estilos propios, hashes o nonces cuando sea viable."
                            tool = "CSP del servidor y DevTools → Consola"
                        findings.append({"title": title, "severity": row.get("riskdesc"), "count": int(row.get("count", 0)), "remediation": advice, "tool": tool})
            elif (folder / "stdout.txt").exists():
                findings = zap_text_findings((folder / "stdout.txt").read_text(encoding="utf-8"))
    except (OSError, ValueError, ET.ParseError) as exc:
        return [], f"No se pudo interpretar el resultado: {exc}"
    return findings, None


def run_task(kind, target, command, folder):
    result = {"type": kind, "target": target}
    if kind == "web_headers":
        try:
            result.update({"state": "completed", "data": check_web(target)})
        except (OSError, ValueError) as exc:
            result.update({"state": "error", "detail": str(exc)})
        return result
    if not shutil.which(command[0]):
        result.update({"state": "skipped", "detail": f"No está instalado {command[0]}"})
        return result
    folder.mkdir(parents=True, exist_ok=True)
    command = [part.replace("{output_dir}", str(folder)) for part in command]
    try:
        completed = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=300, check=False)
        (folder / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
        (folder / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
        state = "completed" if completed.returncode == 0 else "review"
        if kind == "zap" and "Automation plan failures:" in completed.stdout:
            state = "partial"
        result.update({"state": state, "exit_code": completed.returncode, "output": str(folder)})
        findings, error = summarize_findings(kind, folder)
        result["findings"] = findings
        if kind == "zap" and not (folder / "zap.json").exists():
            if findings:
                result["parse_note"] = "ZAP no generó el JSON; se recuperaron las advertencias de stdout.txt."
            else:
                result["state"] = "error"
                result["parse_note"] = "ZAP no produjo un informe; revisar stderr.txt."
        if error:
            result["parse_note"] = error
    except subprocess.TimeoutExpired:
        result.update({"state": "error", "detail": "Tiempo máximo de 5 minutos agotado"})
    except OSError as exc:
        result.update({"state": "error", "detail": str(exc)})
    return result


def render_report(results, folder):
    lines = ["# Informe de Clavis Argenta", "", f"Fecha UTC: {datetime.now(timezone.utc).isoformat()}", ""]
    for item in results:
        lines += [f"## {item['type']}: {item['target']}", "", f"Estado: {item['state']}", ""]
        if item["type"] == "web_headers" and item["state"] == "completed":
            lines += [f"HTTP: {item['data']['status']}", ""]
            lines += ["Observaciones de endurecimiento (revisar contexto):", ""]
            lines += [f"- {hint}" for hint in item["data"]["hints"]] or ["- Sin observaciones de cabeceras."]
            lines += [""]
        elif "detail" in item:
            lines += [item["detail"], ""]
        elif "output" in item:
            lines += [f"Salida original: `{item['output']}`", "", "Revisar el resultado, aplicar una corrección en el sistema propietario y repetir el análisis.", ""]
            if item.get("findings"):
                lines += [f"Hallazgos detectados: {len(item['findings'])}", ""]
                for finding in item["findings"][:50]:
                    lines += [f"- **{finding['title']}** ({finding.get('count', 1)} coincidencias)",
                              f"  - Qué hacer: {finding['remediation']}",
                              f"  - Herramienta: {finding.get('tool') or item['type']}"]
                if len(item["findings"]) > 50:
                    lines += ["- Hay más hallazgos en summary.json y en la salida original."]
                lines += [""]
            if item.get("parse_note"):
                lines += [item["parse_note"], ""]
    (folder / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    (folder / "summary.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    render_html(results, folder)


def render_html(results, folder):
    esc = lambda value: html.escape(str(value), quote=True)
    finding_count = sum(len(item.get("findings", [])) for item in results)
    parts = ["<!doctype html><html lang='es'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             "<title>Clavis Argenta · Informe</title>",
             "<style>body{font:16px/1.5 system-ui,sans-serif;background:#f3f5f8;color:#182333;margin:0}main{max-width:980px;margin:auto;padding:2rem 1rem 4rem}header,section,article{background:white;border:1px solid #dce2e9;border-radius:12px;padding:1.2rem;margin:1rem 0}h1,h2,h3{line-height:1.2}h1{margin:.2rem 0}.muted{color:#536174}.stats{display:flex;gap:1rem;flex-wrap:wrap}.stat{background:#e8f1fa;padding:.6rem 1rem;border-radius:8px}.badge{display:inline-block;background:#e8eaf0;border-radius:1rem;padding:.1rem .6rem;font-size:.85rem}.WARN{background:#fff0cc}.FAIL,.partial,.error{background:#ffe0dc}.completed{background:#daf1e3}details{margin-top:.7rem}li{margin:.35rem 0}a{overflow-wrap:anywhere;color:#175b9d}code{overflow-wrap:anywhere}ul{padding-left:1.4rem}</style></head><body><main>",
             "<header><h1>Clavis Argenta</h1><p class='muted'>Informe local de auditoría. Las alertas requieren revisión antes de tratarlas como vulnerabilidades.</p>",
             f"<div class='stats'><span class='stat'>{len(results)} comprobaciones</span><span class='stat'>{finding_count} tipos de hallazgo</span></div></header>"]
    for item in results:
        state = item.get("state", "?")
        parts.append(f"<section><h2>{esc(item.get('type', '?'))}: {esc(item.get('target', '?'))}</h2><span class='badge {esc(state)}'>{esc(state)}</span>")
        if item.get("type") == "web_headers" and "data" in item:
            data = item["data"]
            parts.append(f"<p>HTTP: <strong>{esc(data.get('status', '?'))}</strong>. Se comprobó la presencia de tres cabeceras; esto no evalúa toda su configuración.</p>")
            hints = data.get("hints", [])
            parts.append("<p>" + ("; ".join(esc(h) for h in hints) if hints else "Sin observaciones de presencia de cabeceras.") + "</p>")
        if item.get("detail"):
            parts.append(f"<p>{esc(item['detail'])}</p>")
        if item.get("parse_note"):
            parts.append(f"<p class='muted'>{esc(item['parse_note'])}</p>")
        findings = item.get("findings", [])
        if findings:
            parts.append(f"<p><strong>{len(findings)} tipos de hallazgo</strong></p>")
            for finding in findings:
                level = str(finding.get("severity") or "INFO").split()[0]
                parts.append(f"<article><h3><span class='badge {esc(level)}'>{esc(level)}</span> {esc(finding.get('title', '?'))}</h3>")
                if finding.get("count"):
                    parts.append(f"<p>{esc(finding['count'])} coincidencias</p>")
                parts.append(f"<p><strong>Qué hacer:</strong> {esc(finding.get('remediation', 'Revisar el hallazgo.'))}</p>")
                parts.append(f"<p><strong>Con qué herramienta:</strong> {esc(finding.get('tool') or item.get('type', 'Revisión manual'))}</p>")
                if finding.get("urls"):
                    parts.append("<details><summary>Ejemplos de URL</summary><ul>")
                    for url in finding["urls"]:
                        parts.append(f"<li>{esc(url)}</li>")
                    parts.append("</ul></details>")
                parts.append("</article>")
        if item.get("output"):
            parts.append(f"<p class='muted'>Salida original: <code>{esc(item['output'])}</code></p>")
            output = Path(item["output"])
            if output.parent == folder and (output / "zap.html").is_file():
                parts.append(f"<p><a href='{esc(output.name)}/zap.html'>Abrir informe detallado de ZAP</a></p>")
        parts.append("</section>")
    parts.append("</main></body></html>")
    (folder / "summary.html").write_text("\n".join(parts), encoding="utf-8")


def rebuild_report(folder):
    summary = folder / "summary.json"
    if not summary.is_file():
        raise ValueError(f"No existe {summary}")
    results = json.loads(summary.read_text(encoding="utf-8"))
    for item in results:
        if item.get("type") == "zap" and item.get("output"):
            output = Path(item["output"])
            if not output.is_dir() or output.parent != folder:
                raise ValueError("La ruta de salida ZAP no pertenece a este informe")
            findings, error = summarize_findings("zap", output)
            item["findings"] = findings
            if error:
                item["parse_note"] = error
            elif not (output / "zap.json").exists():
                item["parse_note"] = "ZAP no generó el JSON; se recuperaron las advertencias de stdout.txt."
            if (output / "stdout.txt").exists() and "Automation plan failures:" in (output / "stdout.txt").read_text(encoding="utf-8"):
                item["state"] = "partial"
    render_report(results, folder)


def show_plan(planned):
    if not planned:
        print("No hay objetivos en targets.json")
    for kind, target, command in planned:
        available = "integrado" if command is None else ("disponible" if shutil.which(command[0]) else "ausente")
        print(f"{kind}: {target} [{available}]")


def execute_plan(planned):
    folder = ROOT / "reports" / datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True, exist_ok=False)
    results = []
    for index, (kind, target, command) in enumerate(planned, 1):
        print(f"[{index}/{len(planned)}] {kind}: {target}")
        results.append(run_task(kind, target, command, folder / f"{index:02d}-{kind}-{safe_name(target)}"))
    render_report(results, folder)
    print(f"Informe: {folder / 'summary.md'}")


def system_id():
    try:
        release = Path("/etc/os-release").read_text(encoding="utf-8").lower()
    except OSError:
        return ""
    for line in release.splitlines():
        if line.startswith("id="):
            return line.partition("=")[2].strip('"')
    return ""


def install_tools(execute=False):
    distro = system_id()
    if distro not in ("kali", "ubuntu"):
        print("La instalación automática admite Kali Linux y Ubuntu.")
        return 1
    installer = ROOT / "install-deps.sh"
    print(f"Instalador para {distro}: {installer}")
    print("Instala Nmap, Trivy, ZAP, Semgrep, Podman y la imagen oficial de ZAP Baseline.")
    if not execute:
        print("Ejecuta `clavis install --execute` para instalar estas dependencias.")
        return 0
    completed = subprocess.run([str(installer)], check=False)
    return completed.returncode


def interactive_menu():
    if not CONFIG.exists():
        CONFIG.write_text(json.dumps({"web": [], "servers": [], "repos": []}, indent=2) + "\n", encoding="utf-8")
    print("Clavis Argenta — ¿qué quieres auditar?")
    while True:
        print("\n1) Aplicación web\n2) Servidor\n3) Repositorio de código\n4) Ver objetivos y plan\n5) Herramientas instaladas\n0) Salir")
        choice = input("Opción: ").strip()
        if choice == "0":
            return 0
        if choice == "4":
            try:
                show_plan(tasks(load_targets()))
            except (ValueError, json.JSONDecodeError) as exc:
                print(f"Configuración inválida: {exc}")
            continue
        if choice == "5":
            for tool in TOOLS:
                print(f"{tool}: {shutil.which(tool) or 'ausente'}")
            continue
        if choice not in ("1", "2", "3"):
            print("Elige una opción del menú.")
            continue
        kind = {"1": "web", "2": "servers", "3": "repos"}[choice]
        label = {"web": "URL HTTPS (sin ruta)", "servers": "IP o nombre del servidor", "repos": "Ruta del repositorio local"}[kind]
        target = input(f"{label}: ").strip()
        if kind == "repos":
            target = str(Path(target).expanduser().resolve()) if target else ""
        if not target:
            print("No se añadió ningún objetivo.")
            continue
        try:
            current = load_targets()
            if target not in current[kind]:
                current[kind].append(target)
                validate_targets(current)
                CONFIG.write_text(json.dumps(current, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                print("Objetivo guardado.")
            else:
                print("El objetivo ya estaba guardado.")
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"Objetivo inválido: {exc}")
            continue
        selected = {"web": [], "servers": [], "repos": []}
        selected[kind] = [target]
        use_zap = kind == "web" and input("¿Incluir ZAP Baseline? [s/N]: ").strip().lower() in ("s", "si", "sí")
        planned = tasks(selected, zap=use_zap)
        show_plan(planned)
        if input("¿Ejecutar esta revisión ahora? [s/N]: ").strip().lower() in ("s", "si", "sí"):
            execute_plan(planned)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Auditoría controlada de activos propios")
    sub = parser.add_subparsers(dest="action")
    sub.add_parser("init")
    sub.add_parser("doctor")
    install = sub.add_parser("install", help="Preparar herramientas en Kali Linux")
    install.add_argument("--execute", action="store_true")
    render = sub.add_parser("render", help="Regenerar un informe existente en Markdown, JSON y HTML")
    render.add_argument("report", type=Path)
    sub.add_parser("plan").add_argument("--zap", action="store_true")
    run = sub.add_parser("run")
    run.add_argument("--execute", action="store_true")
    run.add_argument("--zap", action="store_true")
    args = parser.parse_args(argv)
    if args.action is None:
        if sys.stdin.isatty():
            try:
                return interactive_menu()
            except (EOFError, KeyboardInterrupt):
                print("\nSaliendo de Clavis Argenta.")
                return 0
        print("Clavis Argenta — auditoría de activos propios\n")
        parser.print_help()
        return 0
    if args.action == "init":
        if CONFIG.exists():
            print(f"Ya existe {CONFIG}; no se modificó")
        else:
            CONFIG.write_text(json.dumps({"web": [], "servers": [], "repos": []}, indent=2) + "\n", encoding="utf-8")
            print(f"Creado {CONFIG}")
        return 0
    if args.action == "doctor":
        for tool in TOOLS:
            print(f"{tool}: {shutil.which(tool) or 'ausente'}")
        return 0
    if args.action == "install":
        return install_tools(args.execute)
    if args.action == "render":
        try:
            folder = args.report.resolve()
            rebuild_report(folder)
        except (ValueError, json.JSONDecodeError) as exc:
            parser.error(str(exc))
        print(f"Informe HTML: {folder / 'summary.html'}")
        return 0
    try:
        planned = tasks(load_targets(), args.zap)
    except (ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    if not planned:
        print("No hay objetivos en targets.json")
        return 0
    if args.action == "plan" or not args.execute:
        show_plan(planned)
        if args.action == "run":
            print("Añade --execute para iniciar las comprobaciones")
        return 0
    execute_plan(planned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
