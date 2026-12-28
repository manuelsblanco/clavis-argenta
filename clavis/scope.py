"""Scope and authorization gate: nothing runs against a target that is not provably in scope."""

import copy
import hashlib
import ipaddress
import json
import re
import socket
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
KINDS = ("web", "servers", "repos")
OPTIONAL_KINDS = ("domains", "images")
PROFILES = ("quiet", "balanced")
TIMEOUT_KEYS = ("web_headers", "tls_ciphers", "zap", "nmap", "semgrep", "trivy", "sbom", "gitleaks",
                "trivy_image", "dns")
AUTH_FIELDS = ("owner", "reference", "expires")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?(?:@sha256:[a-f0-9]{64})?$")
ENV_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
HEADER_RE = re.compile(r"^[A-Za-z0-9-]+$")


class ScopeError(ValueError):
    """Raised when the configuration or the scope does not allow an action."""


def template():
    return {
        "authorization": {"owner": "", "reference": "", "expires": ""},
        "allowed_networks": [],
        "never_touch": [],
        "profile": "quiet",
        "timeouts": {},
        "tls_ca_file": "",
        "web_auth": {},
        "web": [],
        "servers": [],
        "repos": [],
        "domains": [],
        "images": [],
    }


def load_targets(path):
    path = Path(path)
    if not path.exists():
        raise ScopeError("Falta targets.json. Ejecuta: clavis init")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ScopeError(f"targets.json no es JSON válido: {exc}") from exc
    return validate_targets(data)


def _is_network(value):
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _valid_hostname(host):
    return bool(HOST_RE.fullmatch(host)) and ".." not in host and not host.endswith(".")


def validate_targets(data):
    """Validate the structure and return a copy with defaults for optional keys."""
    if not isinstance(data, dict):
        raise ScopeError("targets.json debe ser un objeto JSON")
    missing = [kind for kind in KINDS if kind not in data]
    if missing:
        raise ScopeError(f"targets.json debe contener {', '.join(KINDS)}; falta {', '.join(missing)}")
    unknown = set(data) - set(template())
    if unknown:
        raise ScopeError(f"Claves desconocidas en targets.json: {', '.join(sorted(unknown))}")
    result = template()
    result.update(copy.deepcopy(data))

    for kind in KINDS + OPTIONAL_KINDS + ("allowed_networks", "never_touch"):
        values = result[kind]
        if not isinstance(values, list) or not all(isinstance(x, str) for x in values):
            raise ScopeError(f"{kind} debe ser una lista de texto")
        if len(values) != len(set(values)):
            raise ScopeError(f"{kind} contiene entradas duplicadas")

    for url in result["web"]:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path not in ("", "/")
                or not _valid_hostname(parsed.hostname)):
            raise ScopeError(f"URL web no válida (usa un origen HTTPS sin credenciales ni ruta): {url}")
        try:
            parsed.port
        except ValueError as exc:
            raise ScopeError(f"Puerto inválido en {url}") from exc
    for host in result["servers"]:
        if not _valid_hostname(host):
            raise ScopeError(f"Host no válido: {host}")
    for repo in result["repos"]:
        path = Path(repo)
        if not path.is_absolute() or not path.is_dir():
            raise ScopeError(f"El repositorio debe ser un directorio absoluto existente: {repo}")
    for domain in result["domains"]:
        if not _valid_hostname(domain) or "." not in domain:
            raise ScopeError(f"Dominio no válido: {domain}")
    for image in result["images"]:
        if not IMAGE_RE.fullmatch(image):
            raise ScopeError(f"Referencia de imagen no válida: {image}")
    ca_file = result["tls_ca_file"]
    if not isinstance(ca_file, str) or (ca_file and not (Path(ca_file).is_absolute() and Path(ca_file).is_file())):
        raise ScopeError("tls_ca_file debe ser la ruta absoluta de un fichero PEM existente")
    web_auth = result["web_auth"]
    if not isinstance(web_auth, dict):
        raise ScopeError("web_auth debe ser un objeto")
    for url, auth in web_auth.items():
        if url not in result["web"]:
            raise ScopeError(f"web_auth hace referencia a una URL que no está en web: {url}")
        if (not isinstance(auth, dict) or set(auth) - {"header", "env"} or not ENV_RE.fullmatch(str(auth.get("env", "")))
                or not HEADER_RE.fullmatch(str(auth.get("header", "Authorization")))):
            raise ScopeError(f"web_auth[{url}] necesita env (nombre de variable de entorno en mayúsculas) y, opcionalmente, header")
    for network in result["allowed_networks"]:
        if not _is_network(network):
            raise ScopeError(f"allowed_networks admite IPs o rangos CIDR: {network}")
    for entry in result["never_touch"]:
        if not (_is_network(entry) or _valid_hostname(entry)):
            raise ScopeError(f"never_touch admite IPs, rangos CIDR o nombres de host: {entry}")

    if result["profile"] not in PROFILES:
        raise ScopeError(f"profile debe ser uno de: {', '.join(PROFILES)}")
    timeouts = result["timeouts"]
    if not isinstance(timeouts, dict):
        raise ScopeError("timeouts debe ser un objeto")
    for key, value in timeouts.items():
        if key not in TIMEOUT_KEYS or not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ScopeError(f"timeouts admite {', '.join(TIMEOUT_KEYS)} con segundos positivos: {key}")
    auth = result["authorization"]
    if not isinstance(auth, dict) or set(auth) - set(AUTH_FIELDS) or not all(isinstance(v, str) for v in auth.values()):
        raise ScopeError(f"authorization debe contener solo texto en: {', '.join(AUTH_FIELDS)}")
    return result


def check_authorization(data, today=None):
    """Execution gate: a complete, unexpired authorization is required to run any check."""
    today = today or date.today()
    auth = data.get("authorization") or {}
    missing = [field for field in AUTH_FIELDS if not auth.get(field, "").strip()]
    if missing:
        raise ScopeError("Falta la autorización en targets.json (authorization: "
                         + ", ".join(missing) + "). Indica responsable, referencia del permiso y caducidad.")
    try:
        expires = date.fromisoformat(auth["expires"].strip())
    except ValueError as exc:
        raise ScopeError("authorization.expires debe tener formato AAAA-MM-DD") from exc
    if expires < today:
        raise ScopeError(f"La autorización caducó el {expires.isoformat()}; renuévala antes de ejecutar")
    if (data["web"] or data["servers"]) and not data["allowed_networks"]:
        raise ScopeError("allowed_networks está vacío: declara las IPs o rangos autorizados de los objetivos web y servidores")
    return expires


def resolve_host(host, resolver=socket.getaddrinfo):
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    infos = resolver(host, None, 0, socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def _never_touch_match(host, ips, never_touch):
    host = host.lower()
    for entry in never_touch:
        if _is_network(entry):
            network = ipaddress.ip_network(entry, strict=False)
            hit = next((ip for ip in ips if ipaddress.ip_address(ip) in network), None)
            if hit:
                return f"{hit} está en never_touch ({entry})"
        elif host == entry.lower() or host.endswith("." + entry.lower()):
            return f"{host} está en never_touch ({entry})"
    return None


def evaluate_host(host, data, resolver=socket.getaddrinfo):
    """Resolve a host and decide whether every address it resolves to is in scope."""
    verdict = {"host": host, "ips": [], "allowed": False, "reason": ""}
    try:
        verdict["ips"] = resolve_host(host, resolver)
    except OSError as exc:
        verdict["reason"] = f"No se pudo resolver: {exc}"
        return verdict
    if not verdict["ips"]:
        verdict["reason"] = "La resolución no devolvió direcciones"
        return verdict
    blocked = _never_touch_match(host, verdict["ips"], data["never_touch"])
    if blocked:
        verdict["reason"] = blocked
        return verdict
    networks = [ipaddress.ip_network(n, strict=False) for n in data["allowed_networks"]]
    if not networks:
        verdict["reason"] = "allowed_networks está vacío"
        return verdict
    outside = [ip for ip in verdict["ips"] if not any(ipaddress.ip_address(ip) in n for n in networks)]
    if outside:
        verdict["reason"] = "IPs fuera de allowed_networks: " + ", ".join(outside)
        return verdict
    verdict["allowed"] = True
    verdict["reason"] = "Todas las IPs están dentro de allowed_networks"
    return verdict


def evaluate_domain(domain, data):
    """DNS record checks only talk to the resolver, but never_touch still applies."""
    blocked = _never_touch_match(domain, [], data["never_touch"])
    return {"host": domain, "target": domain, "ips": [], "allowed": blocked is None,
            "reason": blocked or "Consulta DNS pública; no se contacta con el dominio"}


def scope_digest(data):
    canonical = json.dumps(data, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
