"""Passive asset discovery from Certificate Transparency logs.

Only proposes candidates: nothing is added to the scope automatically. The query sends the
domain name to crt.sh, a public service.
"""

import json
import socket
import urllib.parse
import urllib.request

from . import VERSION
from .scope import evaluate_host

CRT_URL = "https://crt.sh/"


def fetch_ct_names(domain, timeout=60):
    query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    request = urllib.request.Request(f"{CRT_URL}?{query}", headers={"User-Agent": f"ClavisArgenta/{VERSION}"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        rows = json.loads(response.read().decode("utf-8"))
    return [row.get("name_value", "") for row in rows]


def candidate_names(raw_names, domain):
    domain = domain.lower().rstrip(".")
    names = set()
    for value in raw_names:
        for name in str(value).lower().split():
            name = name.strip().lstrip("*.").rstrip(".")
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)


def discover(domain, data, fetch=fetch_ct_names, resolver=socket.getaddrinfo):
    """Return one row per name: where it resolves and how it relates to the current scope."""
    in_scope = {urllib.parse.urlsplit(url).hostname for url in data["web"]} | set(data["servers"])
    rows = []
    for name in candidate_names(fetch(domain), domain):
        verdict = evaluate_host(name, data, resolver)
        if name in in_scope:
            status = "ya está en el alcance"
        elif verdict["allowed"]:
            status = "candidato: resuelve dentro de las redes autorizadas"
        elif verdict["ips"]:
            status = "fuera de las redes autorizadas: " + verdict["reason"]
        else:
            status = "no resuelve (certificado antiguo o nombre interno)"
        rows.append({"name": name, "ips": verdict["ips"], "status": status})
    return rows
