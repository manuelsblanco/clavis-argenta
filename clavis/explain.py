"""Plain-language layer for reports: areas, why each problem matters, and findings grouped into actions."""

import re

from .enrich import TOPICS, is_counted
from .findings import SEVERITY_RANK

AREAS = {
    "web": ("Aplicación web", "Lo que ve cualquiera que visita la web: cabeceras de seguridad, certificado y respuestas."),
    "server": ("Servidores y puertos", "Servicios accesibles por red. Cada puerto abierto es una posible puerta de entrada."),
    "dns": ("Dominio y correo", "Registros DNS que protegen el dominio frente a suplantación de correo y certificados no autorizados."),
    "deps": ("Librerías de terceros", "Componentes que usa el proyecto y tienen vulnerabilidades públicas conocidas."),
    "code": ("Código fuente", "Patrones en el código que suelen provocar vulnerabilidades, como inyecciones."),
    "config": ("Configuración e infraestructura", "Ficheros de configuración (Docker, Terraform, CI…) con ajustes inseguros."),
    "secrets": ("Secretos expuestos", "Contraseñas, claves o tokens escritos en el código o en el historial de Git."),
    "licenses": ("Licencias", "Licencias de dependencias que pueden ser incompatibles con el uso del producto."),
    "images": ("Imágenes de contenedor", "Paquetes vulnerables dentro de imágenes Docker/OCI."),
}
AREA_ORDER = tuple(AREAS)

WHY = {
    "hsts-missing": "Sin HSTS, alguien en la misma red (por ejemplo, una wifi pública) puede forzar la primera conexión sin cifrar y espiarla.",
    "hsts-weak": "HSTS con una duración corta deja ventanas en las que el navegador vuelve a aceptar conexiones sin cifrar.",
    "csp-missing": "Sin una política CSP, si un atacante consigue inyectar código JavaScript, el navegador lo ejecuta sin ninguna barrera.",
    "csp-weak": "La política CSP permite ejecutar código que debería bloquear, así que protege mucho menos de lo que parece.",
    "nosniff-missing": "El navegador podría interpretar un fichero como un tipo distinto al previsto y ejecutar contenido malicioso.",
    "clickjacking": "Otra web puede mostrar la tuya dentro de un marco invisible y engañar al usuario para que pulse donde no quiere.",
    "referrer-policy-missing": "Las direcciones completas, que pueden contener datos, se envían a otras webs al seguir un enlace.",
    "permissions-policy-missing": "No se limitan las funciones del navegador (cámara, micrófono, ubicación) que puede usar el sitio o lo que incruste.",
    "version-disclosure": "Publicar la versión exacta del software ayuda a un atacante a buscar fallos conocidos de esa versión.",
    "cookie-flags": "Una cookie sin estos atributos puede viajar sin cifrar, leerse desde JavaScript o enviarse desde otras webs.",
    "security-txt": "Sin un contacto de seguridad publicado, quien descubre un fallo no sabe a quién avisar.",
    "tls-cert-invalid": "Los navegadores muestran un aviso de seguridad y los usuarios aprenden a ignorarlo, lo que facilita ataques de intermediario.",
    "tls-cert-expiring": "Cuando caduque, el sitio dejará de funcionar para los usuarios o mostrará avisos de seguridad.",
    "tls-legacy": "Las versiones antiguas de TLS tienen debilidades conocidas que permiten descifrar o manipular el tráfico.",
    "tls-weak-ciphers": "Los cifrados débiles pueden permitir a un atacante descifrar el tráfico.",
    "open-port": "Cada servicio expuesto amplía la superficie de ataque; solo deberían estar abiertos los que hacen falta.",
    "spf": "Sin SPF, cualquiera puede enviar correos que parecen venir de tu dominio (phishing).",
    "dmarc": "DMARC indica a los receptores qué hacer con correos falsificados de tu dominio; sin él, los entregan.",
    "caa": "CAA limita qué autoridades pueden emitir certificados para el dominio y reduce el riesgo de emisiones fraudulentas.",
    "dnssec": "Sin DNSSEC, las respuestas DNS del dominio pueden falsificarse en algunas redes.",
    "deps": "Una librería que usa el proyecto tiene un fallo de seguridad público; hay herramientas automáticas que lo buscan.",
    "code": "El código sigue un patrón que a menudo permite a un atacante inyectar órdenes, consultas o rutas.",
    "config": "Un ajuste inseguro en la infraestructura puede dar más acceso o exposición de la necesaria.",
    "secrets": "Cualquiera con acceso al repositorio, o a una copia antigua, puede usar ese secreto.",
    "licenses": "Usar o distribuir el producto podría incumplir las condiciones de la licencia.",
    "images": "La imagen que se despliega incluye paquetes o librerías con vulnerabilidades públicas; quien llegue al contenedor puede aprovecharlas.",
    "web": "Configuración mejorable de la aplicación web.",
}
ZAP_WHY = {
    "10015": "Respuestas con datos de usuario podrían guardarse en cachés compartidas y verlas otra persona.",
    "10017": "Cada script de otro dominio puede ejecutar código con los mismos permisos que tu web.",
    "10027": "Los comentarios del código servido pueden revelar detalles internos útiles para un atacante.",
    "10049": "Contenido personalizado podría guardarse en cachés y servirse a otros usuarios.",
    "10050": "Algunas respuestas se sirven desde caché; solo es un problema si contienen datos privados.",
    "10096": "Las marcas de tiempo expuestas pueden revelar información interna del sistema.",
    "10098": "Una política CORS demasiado abierta permite que otras webs lean respuestas de tu aplicación.",
    "10109": "Observación informativa sobre la tecnología del sitio.",
    "10110": "Funciones como eval() pueden ejecutar código inyectado si reciben datos no confiables.",
    "10112": "Observación informativa sobre la tecnología del sitio.",
    "90004": "Sin aislamiento entre orígenes, ataques de canal lateral (tipo Spectre) podrían leer datos de otras pestañas.",
    "90005": "Sin aislamiento entre orígenes, ataques de canal lateral (tipo Spectre) podrían leer datos de otras pestañas.",
}
TOPIC_WHY = {"hsts": "hsts-missing", "csp-missing": "csp-missing", "csp-weak": "csp-weak", "nosniff": "nosniff-missing",
             "framing": "clickjacking", "server-version": "version-disclosure", "powered-by": "version-disclosure",
             "permissions-policy": "permissions-policy-missing", "legacy-tls": "tls-legacy"}
WHY_PREFIXES = (("hsts", "hsts-missing"), ("version-disclosure", "version-disclosure"), ("security-txt", "security-txt"),
                ("tls-legacy", "tls-legacy"), ("tls-protocol", "tls-legacy"), ("spf", "spf"), ("dmarc", "dmarc"),
                ("caa", "caa"), ("dnssec", "dnssec"))


def finding_kind(finding):
    return (finding.get("task") or finding.get("source", "")).split("|")[0]


def area_of(finding):
    source, rule, kind = finding.get("source"), str(finding.get("rule", "")), finding_kind(finding)
    if source in ("headers", "tls", "zap"):
        return "web"
    if source == "nmap":
        return "server"
    if source == "dns":
        return "dns"
    if source == "gitleaks" or rule.startswith("secret:") or (source == "semgrep" and "secret" in rule.lower()):
        return "secrets"
    if source == "semgrep":
        return "code"
    if kind == "trivy_image":
        return "images"
    if rule.startswith("license:"):
        return "licenses"
    if (finding.get("evidence") or {}).get("package") and "installed" in (finding.get("evidence") or {}):
        return "deps"
    return "config"


def why(finding):
    rule = str(finding.get("rule", ""))
    if rule in WHY:
        return WHY[rule]
    for prefix, key in WHY_PREFIXES:
        if rule.startswith(prefix):
            return WHY[key]
    topic = TOPICS.get((finding.get("source"), rule)) or TOPICS.get((finding.get("source"), rule.split("-")[0]))
    if topic in TOPIC_WHY:
        return WHY[TOPIC_WHY[topic]]
    if finding.get("source") == "zap" and rule.split("-")[0] in ZAP_WHY:
        return ZAP_WHY[rule.split("-")[0]]
    return WHY.get(area_of(finding), "")


def _version_key(version):
    parts = re.findall(r"\d+|[A-Za-z]+", version)
    return tuple((0, int(p)) if p.isdigit() else (-1, p) for p in parts)


def recommended_version(installed, fixed_values):
    """Smallest version that fixes every advisory, from Trivy's "a, b, c" lists (one per advisory)."""
    candidates = []
    for value in fixed_values:
        options = [v.strip() for v in str(value or "").split(",") if v.strip()]
        if not options:
            return None
        # Prefer the fix on the installed major line; otherwise the lowest newer one.
        same_major = [o for o in options if o.split(".")[0] == str(installed).split(".")[0]]
        newer = [o for o in (same_major or options) if _version_key(o) > _version_key(str(installed))] or options
        candidates.append(min(newer, key=_version_key))
    return max(candidates, key=_version_key) if candidates else None


def group_key(finding):
    area, evidence = area_of(finding), finding.get("evidence") or {}
    if area in ("deps", "images"):
        return ("deps", evidence.get("package"))
    if area == "code":
        return (area, finding.get("asset"), finding.get("rule"))
    if area == "licenses":
        return (area, finding.get("asset"), finding.get("rule"))
    if area == "config":
        return (area, finding.get("asset"), finding.get("rule"))
    return (area, finding["id"])


def _where(finding):
    if area_of(finding) == "images":
        return "imagen " + str(finding.get("asset", "")).split("@")[0].rsplit("/", 1)[-1]
    return finding.get("location", "").rsplit(":", 1)[0]


def _short_rule(rule):
    return str(rule).rsplit(".", 1)[-1].replace("-", " ")


def build_groups(findings):
    """Turn counted findings into actions: one per package to upgrade, per code rule, per web issue…"""
    buckets = {}
    for finding in findings:
        if is_counted(finding):
            buckets.setdefault(group_key(finding), []).append(finding)
    groups = []
    for key, members in buckets.items():
        members.sort(key=lambda f: (-f.get("priority", 0), -SEVERITY_RANK.get(f["severity"], 0)))
        lead = members[0]
        area = key[0]
        if area == "deps" and all(area_of(m) == "images" for m in members):
            area = "images"
        lead = next((m for m in members if area_of(m) == area), lead)
        evidence = lead.get("evidence") or {}
        count = len(members)
        if area in ("deps", "images"):
            package = evidence.get("package")
            by_installed = {}
            for member in members:
                member_evidence = member.get("evidence") or {}
                by_installed.setdefault(str(member_evidence.get("installed")), []).append(member_evidence.get("fixed"))
            versions = [recommended_version(inst, fixed) for inst, fixed in by_installed.items()]
            version = None if None in versions else max(versions, key=_version_key)
            installed = ", ".join(sorted(by_installed, key=_version_key))
            title = (f"Actualizar {package} {installed} → {version}" if version
                     else f"Revisar {package} {installed} (sin versión corregida para algún aviso)")
            targets = list(dict.fromkeys(_where(m) for m in members))
            where = ", ".join(targets[:2]) + (f" y {len(targets) - 2} más" if len(targets) > 2 else "")
            subtitle = f"{where} · resuelve {count} vulnerabilidad{'es' if count > 1 else ''}"
            rebuild = " y reconstruir la imagen" if any(area_of(m) == "images" for m in members) else ""
            fix = (f"Actualizar {package} a {version} o posterior{rebuild}, y volver a ejecutar el análisis." if version else
                   "No hay versión corregida para todos los avisos: valorar sustituir la librería o mitigar el uso afectado.")
        elif area == "code":
            title = f"Corregir el patrón «{_short_rule(lead['rule'])}»"
            subtitle = f"{count} lugar{'es' if count > 1 else ''} en el código"
            fix = lead.get("remediation")
        elif area == "licenses":
            title = f"Revisar la licencia {lead['rule'].split(':', 1)[1]}"
            subtitle = f"{count} paquete{'s' if count > 1 else ''}"
            fix = lead.get("remediation")
        elif area == "config":
            title = lead["title"].split(" (")[0]
            subtitle = f"{count} fichero{'s' if count > 1 else ''}" if count > 1 else lead.get("location", "")
            fix = lead.get("remediation")
        else:
            title = lead["title"]
            subtitle = lead.get("asset", "")
            fix = lead.get("remediation")
        reasons = []
        for member in members:
            for reason in member.get("priority_reasons", []):
                if reason not in reasons:
                    reasons.append(reason)
        groups.append({
            "key": "|".join(str(part) for part in key),
            "area": area,
            "title": title,
            "subtitle": subtitle,
            "severity": max((m["severity"] for m in members), key=lambda s: SEVERITY_RANK[s]),
            "priority": lead.get("priority", 0),
            "reasons": reasons,
            "why": why(lead),
            "fix": fix,
            "verify": lead.get("verify_with"),
            "kev": any(m.get("kev") for m in members),
            "members": members,
        })
    groups.sort(key=lambda g: (-g["priority"], -SEVERITY_RANK[g["severity"]], g["title"]))
    return groups
