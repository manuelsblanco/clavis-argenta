"""Passive HTTP header and TLS review of a single HTTPS origin (no crawling, no payloads)."""

import re
import socket
import ssl
import time
from datetime import date, datetime
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import VERSION
from .findings import make_finding

USER_AGENT = f"ClavisArgenta/{VERSION} (authorized asset review)"
MAX_BODY = 64 * 1024
HSTS_MIN_AGE = 15552000  # 180 days
CERT_WARN_DAYS = 30
LEGACY_TLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def make_context(ca_file=""):
    """Default trust store, plus an extra CA (for example, a lab CA) when configured."""
    context = ssl.create_default_context()
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    return context


def fetch(url, method, timeout=10, ca_file=""):
    """Request a URL once without following redirects; return status, raw header pairs and up to 64 KiB of body."""
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=make_context(ca_file)))
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        body = response.read(MAX_BODY) if method == "GET" else b""
        return response.status, list(response.headers.items()), body


def redact_cookie(value):
    """Keep the cookie name and attributes, never its value."""
    name, _, rest = value.partition("=")
    _, _, attributes = rest.partition(";")
    return f"{name.strip()}=<redactado>" + (f";{attributes}" if attributes else "")


def redact_headers(pairs):
    redacted = []
    for key, value in pairs:
        if key.lower() == "set-cookie":
            value = redact_cookie(value)
        elif key.lower() in ("authorization", "proxy-authorization"):
            value = "<redactado>"
        redacted.append((key.lower(), value))
    return redacted


def _header(pairs, name):
    values = [value for key, value in pairs if key == name]
    return values[0] if values else None


def _csp_sources(csp, directive):
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens and tokens[0].lower() == directive:
            return [token.lower() for token in tokens[1:]]
    return None


def analyze_headers(url, status, pairs):
    """Turn a redacted header list into findings with evidence and counterevidence."""
    asset = url
    verify = f"curl -sS -D - -o /dev/null {url}"
    content_type = _header(pairs, "content-type") or ""
    is_redirect = 300 <= status < 400
    redirect_note = ("La respuesta es una redirección; la cabecera podría estar en el destino final."
                     if is_redirect else None)
    findings = []

    def add(rule, title, severity, remediation, cwe=None, evidence_header=None, counter=None,
            location="", confidence="high"):
        evidence = {"request": f"GET {url}", "status": status}
        if evidence_header:
            evidence["header"] = evidence_header
        findings.append(make_finding(
            source="headers", asset=asset, rule=rule, title=title, severity=severity,
            remediation=remediation, cwe=cwe, evidence=evidence, counterevidence=counter,
            verify_with=verify, location=location, confidence=confidence))

    hsts = _header(pairs, "strict-transport-security")
    if hsts is None:
        add("hsts-missing", "Falta Strict-Transport-Security", "medium",
            "Enviar Strict-Transport-Security con max-age de al menos 180 días.", cwe=319,
            counter=redirect_note)
    else:
        match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        if max_age < HSTS_MIN_AGE:
            add("hsts-weak", "HSTS con max-age insuficiente", "low",
                f"Subir max-age a {HSTS_MIN_AGE} segundos o más.", cwe=319,
                evidence_header=f"strict-transport-security: {hsts}")

    csp = _header(pairs, "content-security-policy")
    html_counter = None if "html" in content_type.lower() or not content_type else \
        f"La respuesta es {content_type}; CSP es relevante sobre todo en documentos HTML."
    if csp is None:
        add("csp-missing", "Falta Content-Security-Policy", "medium",
            "Definir una Content-Security-Policy adecuada a los recursos que usa la aplicación.", cwe=693,
            counter=redirect_note or html_counter)
    else:
        sources = _csp_sources(csp, "script-src") or _csp_sources(csp, "default-src") or []
        weak = [token for token in sources if token in ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "https:")]
        if weak:
            nonce_counter = ("La política incluye nonce o hash; en navegadores modernos 'unsafe-inline' se ignora."
                             if any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in sources) else None)
            add("csp-weak", "CSP permisiva para scripts", "low",
                "Sustituir " + ", ".join(weak) + " por orígenes concretos, nonces o hashes.", cwe=693,
                evidence_header=f"content-security-policy: {csp}", counter=nonce_counter)

    if (_header(pairs, "x-content-type-options") or "").strip().lower() != "nosniff":
        add("nosniff-missing", "Falta X-Content-Type-Options: nosniff", "low",
            "Enviar X-Content-Type-Options: nosniff en todas las respuestas.", cwe=693)

    xfo = (_header(pairs, "x-frame-options") or "").strip().lower()
    frame_ancestors = _csp_sources(csp or "", "frame-ancestors")
    if xfo not in ("deny", "sameorigin") and frame_ancestors is None:
        add("clickjacking", "Sin protección frente a incrustación en marcos", "medium",
            "Añadir CSP frame-ancestors 'self' (o 'none') o X-Frame-Options: DENY.", cwe=1021,
            counter=redirect_note or html_counter, confidence="medium")

    if _header(pairs, "referrer-policy") is None:
        add("referrer-policy-missing", "Falta Referrer-Policy", "info",
            "Definir Referrer-Policy, por ejemplo strict-origin-when-cross-origin.", cwe=200)
    if _header(pairs, "permissions-policy") is None:
        add("permissions-policy-missing", "Falta Permissions-Policy", "info",
            "Definir Permissions-Policy para las funciones del navegador que el sitio no usa.")

    for name in ("server", "x-powered-by"):
        value = _header(pairs, name)
        if value and re.search(r"\d", value):
            add(f"version-disclosure-{name}", f"La cabecera {name} revela una versión", "low",
                f"Retirar o generalizar la versión en {name}.", cwe=200,
                evidence_header=f"{name}: {value}", location=name)

    for key, value in pairs:
        if key != "set-cookie":
            continue
        cookie = value.split("=", 1)[0].strip()
        attributes = [a.strip().lower() for a in value.split(";")[1:]]
        flags = {a.split("=", 1)[0] for a in attributes}
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in flags]
        if missing:
            severity = "medium" if "secure" in missing else "low"
            add("cookie-flags", f"Cookie {cookie} sin " + ", ".join(missing), severity,
                "Añadir a la cookie los atributos " + ", ".join(missing) + " salvo que haya un motivo documentado.",
                cwe=614 if "secure" in missing else 1004, evidence_header=f"set-cookie: {value}",
                location=cookie,
                counter="HttpOnly puede omitirse a propósito si el JavaScript del sitio necesita leer la cookie."
                if missing == ["httponly"] else None)
    return findings


def probe_legacy_tls(host, port, timeout=10):
    """Return True if the server negotiates TLS 1.0/1.1, None if it did not or it cannot be tested locally."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.version() in LEGACY_TLS or None
    except (OSError, ssl.SSLError):
        return None


def check_tls(url, timeout=10, now=None, legacy_probe=probe_legacy_tls, ca_file=""):
    parsed = urlsplit(url)
    host, port = parsed.hostname, parsed.port or 443
    verify = f"openssl s_client -connect {host}:{port} -servername {host} </dev/null"
    findings = []
    info = {"host": host, "port": port}

    def add(rule, title, severity, remediation, cwe, evidence, confidence="high"):
        findings.append(make_finding(source="tls", asset=url, rule=rule, title=title, severity=severity,
                                     remediation=remediation, cwe=cwe, evidence=evidence,
                                     verify_with=verify, confidence=confidence))

    context = make_context(ca_file)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                info["version"] = tls.version()
                info["cipher"] = tls.cipher()[0]
    except ssl.SSLCertVerificationError as exc:
        add("tls-cert-invalid", "El certificado TLS no es válido", "high",
            "Instalar un certificado válido para el nombre, emitido por una CA de confianza y con la cadena completa.",
            295, {"error": exc.verify_message or str(exc)})
        return info, findings
    except (OSError, ssl.SSLError) as exc:
        info["error"] = str(exc)
        if isinstance(exc, ssl.SSLError):
            # A modern handshake failed: check whether the server only speaks legacy TLS.
            legacy = legacy_probe(host, port, timeout)
            info["legacy_tls"] = "aceptado" if legacy else "no aceptado o no comprobable con el OpenSSL local"
            if legacy:
                add("tls-legacy-only", "El servidor solo acepta TLS 1.0 o 1.1", "high",
                    "Habilitar TLS 1.2 o superior y desactivar TLS 1.0/1.1.", 327,
                    {"modern_handshake": str(exc), "probe": "TLSv1–TLSv1.1"})
        return info, findings

    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    days_left = int((expires - (now if now is not None else time.time())) // 86400)
    issuer = {key: value for rdn in cert.get("issuer", ()) for key, value in rdn}
    info.update({"not_after": cert["notAfter"], "days_left": days_left,
                 "issuer": issuer.get("organizationName") or issuer.get("commonName")})
    if days_left < CERT_WARN_DAYS:
        add("tls-cert-expiring", f"El certificado caduca en {days_left} días", "medium",
            "Renovar el certificado y revisar que la renovación automática funciona.", 298,
            {"not_after": cert["notAfter"]})
    if info["version"] in LEGACY_TLS:
        add("tls-legacy-negotiated", f"Se negoció {info['version']}", "high",
            "Desactivar TLS 1.0/1.1 y exigir TLS 1.2 o superior.", 327, {"version": info["version"]})
    legacy = legacy_probe(host, port, timeout)
    info["legacy_tls"] = "aceptado" if legacy else "no aceptado o no comprobable con el OpenSSL local"
    if legacy:
        add("tls-legacy-accepted", "El servidor acepta TLS 1.0 o 1.1", "medium",
            "Desactivar TLS 1.0/1.1 y exigir TLS 1.2 o superior.", 327, {"probe": "TLSv1–TLSv1.1"})
    return info, findings


def analyze_security_txt(url, status, body, today=None):
    """RFC 9116: a security.txt with a contact and a future expiry date."""
    location = f"{url.rstrip('/')}/.well-known/security.txt"
    verify = f"curl -sS {location}"

    def finding(rule, title, severity, remediation):
        return make_finding(source="headers", asset=url, rule=rule, title=title, severity=severity,
                            remediation=remediation, evidence={"request": f"GET {location}", "status": status},
                            verify_with=verify, confidence="high")

    text = body.decode("utf-8", "replace") if status == 200 else ""
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and not line.startswith("#"):
            fields.setdefault(key.strip().lower(), value.strip())
    if status != 200 or "contact" not in fields:
        return [finding("security-txt-missing", "No hay security.txt con un contacto de seguridad", "info",
                        "Publicar /.well-known/security.txt (RFC 9116) con Contact y Expires para recibir avisos de vulnerabilidades.")]
    expires = fields.get("expires", "")
    try:
        expired = datetime.fromisoformat(expires.replace("Z", "+00:00")).date() < (today or date.today())
    except ValueError:
        return [finding("security-txt-expires", "security.txt sin fecha Expires válida", "info",
                        "Añadir Expires con una fecha ISO 8601 futura (RFC 9116).")]
    if expired:
        return [finding("security-txt-expired", "security.txt caducado", "low",
                        "Actualizar Expires; un security.txt caducado indica que el contacto puede no estar atendido.")]
    return []


def check_web(url, timeout=10, fetcher=fetch, tls_checker=check_tls, ca_file=""):
    """Return (data, findings). TLS findings are kept even when the HTTP request fails."""
    tls_info, tls_findings = tls_checker(url, timeout, ca_file=ca_file)
    data = {"tls": tls_info, "notes": []}
    try:
        status, raw, _ = fetcher(url, "GET", timeout, ca_file)
    except (OSError, ValueError) as exc:
        data["error"] = f"La petición GET falló: {exc}"
        return data, tls_findings
    pairs = redact_headers(raw)
    data.update({"status": status, "headers": pairs})
    try:
        head_status, head_raw, _ = fetcher(url, "HEAD", timeout, ca_file)
        head_names = {k.lower() for k, _ in head_raw}
        get_names = {k for k, _ in pairs}
        security = {"strict-transport-security", "content-security-policy", "x-content-type-options",
                    "x-frame-options", "referrer-policy", "permissions-policy"}
        if head_status != status or (head_names & security) != (get_names & security):
            data["notes"].append(f"HEAD ({head_status}) y GET ({status}) devuelven cabeceras de seguridad distintas; "
                                 "se analizó la respuesta GET.")
    except (OSError, ValueError) as exc:
        data["notes"].append(f"La petición HEAD falló: {exc}")
    findings = analyze_headers(url, status, pairs)
    try:
        txt_status, _, txt_body = fetcher(f"{url.rstrip('/')}/.well-known/security.txt", "GET", timeout, ca_file)
        findings += analyze_security_txt(url, txt_status, txt_body)
    except (OSError, ValueError) as exc:
        data["notes"].append(f"No se pudo consultar security.txt: {exc}")
    return data, findings + tls_findings
