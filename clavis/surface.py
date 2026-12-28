"""Plain-language account of what each check did to each target and what it found, passes included.

The report needs to answer "what was tested and how hard": a list of problems alone does not
say that a web passed nine of eleven header controls, or that only four ports were probed.
"""

import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from .explain import AREAS, area_of

INTENSITY = {
    "passive": ("Observación", "Peticiones normales, como las de un navegador o un cliente DNS."),
    "crawl": ("Rastreo", "Recorre las páginas y observa las respuestas. No envía ataques."),
    "probe": ("Sondeo de red", "Abre conexiones TCP a puertos para ver cuáles responden."),
    "local": ("Sin contacto", "Se analiza en este equipo: no se envía nada al objetivo."),
}
KIND_INTENSITY = {"web_headers": "passive", "dns": "passive", "zap": "crawl", "nmap": "probe", "tls_ciphers": "probe",
                  "semgrep": "local", "trivy": "local", "sbom": "local", "gitleaks": "local", "trivy_image": "local"}
ASSET_KIND = {"web_headers": "web", "zap": "web", "tls_ciphers": "web", "nmap": "server", "dns": "domain",
              "semgrep": "repo", "trivy": "repo", "sbom": "repo", "gitleaks": "repo", "trivy_image": "image"}
ASSET_LABEL = {"web": "Aplicación web", "server": "Servidor", "domain": "Dominio", "repo": "Repositorio de código",
               "image": "Imagen de contenedor"}
ASSET_ORDER = ("web", "server", "domain", "repo", "image")

WEB_CONTROLS = (
    ("Obliga a usar HTTPS (HSTS)", ("hsts-",)),
    ("Política de seguridad de contenido (CSP)", ("csp-",)),
    ("Evita que se adivine el tipo de fichero (nosniff)", ("nosniff-",)),
    ("Protege frente a incrustación en otras webs", ("clickjacking",)),
    ("Controla la información de procedencia (Referrer-Policy)", ("referrer-policy-",)),
    ("Limita funciones del navegador (Permissions-Policy)", ("permissions-policy-",)),
    ("No revela versiones de software", ("version-disclosure-",)),
    ("Cookies con atributos seguros", ("cookie-",)),
    ("Certificado válido y no próximo a caducar", ("tls-cert-",)),
    ("No acepta TLS 1.0 ni 1.1", ("tls-legacy-",)),
    ("Publica un contacto de seguridad (security.txt)", ("security-txt-",)),
)
DNS_CONTROLS = (
    ("SPF: quién puede enviar correo del dominio", ("spf-",)),
    ("DMARC: qué hacer con el correo suplantado", ("dmarc-",)),
    ("CAA: qué autoridades pueden emitir certificados", ("caa-",)),
    ("DNSSEC: respuestas DNS firmadas", ("dnssec-",)),
)
TLS_CONTROLS = (
    ("No acepta SSLv3, TLS 1.0 ni TLS 1.1", ("tls-protocol-",)),
    ("Solo cifrados con nota A o B", ("tls-weak-ciphers",)),
)
ZAP_SUMMARY_RE = re.compile(r"FAIL-NEW:\s*(\d+).*?WARN-NEW:\s*(\d+).*?PASS:\s*(\d+)")


def asset_kind(item):
    return ASSET_KIND.get(item["type"], "web")


def duration(item):
    try:
        return (datetime.fromisoformat(item["finished"]) - datetime.fromisoformat(item["started"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        return None


def fmt_duration(seconds):
    if seconds is None:
        return "—"
    if seconds < 1:
        return "<1 s"
    if seconds < 60:
        return f"{seconds:.0f} s"
    return f"{int(seconds // 60)} min {int(seconds % 60):02d} s"


def _controls(item, controls):
    rules = [str(f.get("rule", "")) for f in item.get("findings", [])]
    return [(label, not any(r.startswith(p) for r in rules for p in prefixes)) for label, prefixes in controls]


def _tls_protocols(folder):
    try:
        root = ET.parse(folder / "tls.xml").getroot()
    except (OSError, ET.ParseError):
        return [], None
    protocols, grade = [], None
    for script in root.iter("script"):
        if script.get("id") != "ssl-enum-ciphers":
            continue
        protocols = [t.get("key") for t in script.findall("table") if t.get("key")]
        grade = next((e.text for e in script.findall("elem") if e.get("key") == "least strength"), None)
    return protocols, grade


def _zap_counts(folder):
    try:
        text = (folder / "stdout.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    matches = ZAP_SUMMARY_RE.findall(text)
    return tuple(int(n) for n in matches[-1]) if matches else None


def _count(n, one, many):
    return f"{n} {one if n == 1 else many}"


def describe(item, meta, folder):
    """Return {"what": str, "controls": [(label, ok)], "result": str} for one check."""
    kind, data = item["type"], item.get("data") or {}
    settings = meta.get("profile_settings") or {}
    out_dir = Path(folder) / item["output"] if item.get("output") else None
    findings = item.get("findings", [])
    controls, what, result = [], "", ""
    if kind == "web_headers":
        what = "Pide la página principal (GET y HEAD) sin seguir redirecciones, revisa la conexión TLS y busca /.well-known/security.txt."
        controls = _controls(item, WEB_CONTROLS)
        tls = data.get("tls") or {}
        if tls.get("version"):
            result = (f"Conexión {tls['version']}; certificado emitido por {tls.get('issuer', '?')}, "
                      f"caduca en {tls.get('days_left', '?')} días.")
    elif kind == "tls_ciphers":
        what = "Nmap negocia con el servidor cada versión de TLS y cada suite de cifrado para ver cuáles acepta."
        controls = _controls(item, TLS_CONTROLS)
        protocols, grade = _tls_protocols(out_dir) if out_dir else ([], None)
        if protocols:
            result = f"Acepta {', '.join(protocols)}; la peor nota de sus cifrados es {grade or '?'}."
    elif kind == "zap":
        auth = " con la sesión iniciada" if item.get("authenticated") else " sin iniciar sesión"
        what = (f"ZAP Baseline recorre la web durante hasta {settings.get('zap_minutes', '?')} min{auth} y aplica solo "
                "reglas pasivas: mira lo que responde el servidor, no envía cargas de ataque.")
        counts = _zap_counts(out_dir) if out_dir else None
        if counts:
            fail, warn, passed = counts
            result = (f"{_count(passed, 'regla sin problemas', 'reglas sin problemas')}, "
                      f"{_count(warn + fail, 'con avisos', 'con avisos')}.")
    elif kind == "nmap":
        versions = ", identificando el software de cada puerto" if settings.get("nmap_versions") else ""
        what = (f"Intenta conectar por TCP con los {settings.get('nmap_top_ports', '?')} puertos más habituales, "
                f"a {settings.get('nmap_max_rate', '?')} paquetes por segundo como máximo{versions}.")
        ports = [f for f in findings if f.get("rule") == "open-port"]
        if ports:
            listed = ", ".join(f"{f.get('location', '').split(':')[-1].split('/')[0]} ({(f.get('evidence') or {}).get('service', '?')})"
                               for f in ports)
            result = f"{_count(len(ports), 'puerto abierto', 'puertos abiertos')}: {listed}."
        elif item.get("state") == "completed":
            result = "Ningún puerto abierto entre los probados."
    elif kind == "dns":
        what = "Consulta los registros públicos TXT, CAA y DS del dominio, como haría cualquier servidor de correo."
        controls = _controls(item, DNS_CONTROLS)
    elif kind == "semgrep":
        configs = ", ".join(meta.get("semgrep_configs") or []) or "reglas de seguridad"
        what = f"Lee el código fuente con las reglas {configs}. El código no se ejecuta."
        files = {str(f.get("location", "")).rsplit(":", 1)[0] for f in findings}
        result = f"{_count(len(findings), 'problema', 'problemas')} en {_count(len(files), 'fichero', 'ficheros')}."
    elif kind == "trivy":
        what = ("Inventaría las dependencias declaradas (lockfiles), los ficheros de infraestructura, posibles secretos "
                "y las licencias, y los compara con bases de datos públicas de vulnerabilidades.")
        by_area = {}
        for finding in findings:
            by_area[area_of(finding)] = by_area.get(area_of(finding), 0) + 1
        result = "; ".join(f"{AREAS[a][0]}: {n}" for a, n in sorted(by_area.items(), key=lambda x: -x[1])) + "." if by_area else ""
    elif kind == "sbom":
        what = "Genera el inventario de componentes (SBOM CycloneDX) para poder buscar vulnerabilidades futuras sin repetir el análisis."
        if data.get("components") is not None:
            result = f"{data['components']} componentes inventariados."
    elif kind == "gitleaks":
        what = "Busca contraseñas, claves y tokens en todos los commits del historial de Git, no solo en la versión actual."
        result = f"{_count(len(findings), 'posible secreto', 'posibles secretos')}." if item.get("state") == "completed" else ""
    elif kind == "trivy_image":
        what = "Descarga la imagen y analiza los paquetes del sistema y las librerías que contiene, sin arrancarla."
        result = f"{_count(len(findings), 'vulnerabilidad', 'vulnerabilidades')}." if item.get("state") == "completed" else ""
    if kind == "web_headers" and data.get("error"):
        controls = [c for c in controls if c[0].startswith(("Certificado", "No acepta TLS"))]
        result = f"La página no respondió ({data['error']}); solo se pudo revisar TLS."
    if item.get("state") == "skipped":
        result = f"No se ejecutó: {item.get('detail') or item.get('skip_reason') or 'herramienta no disponible'}."
        controls = []
    elif item.get("state") == "error":
        result = f"Falló: {item.get('detail') or 'revisa stderr.txt en la carpeta del análisis'}."
        controls = []
    return {"what": what, "controls": controls, "result": result}
