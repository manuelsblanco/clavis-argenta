"""Passive DNS and e-mail security checks (SPF, DMARC, CAA, DNSSEC) through the local resolver."""

import re
import subprocess

from .findings import make_finding

QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def dig(name, rtype, timeout=15):
    """Return the answer lines of `dig +short`; raise OSError if dig cannot run."""
    completed = subprocess.run(["dig", "+short", "+time=5", "+tries=2", name, rtype],
                               capture_output=True, text=True, timeout=timeout, check=False)
    if completed.returncode != 0:
        raise OSError(f"dig {rtype} {name} terminó con código {completed.returncode}: {completed.stderr.strip()}")
    return [line.strip() for line in completed.stdout.splitlines() if line.strip() and not line.startswith(";")]


def txt_records(lines):
    """Join the quoted chunks of each TXT answer line."""
    records = []
    for line in lines:
        chunks = QUOTED.findall(line)
        records.append("".join(chunks) if chunks else line)
    return records


def check_domain(domain, resolver=dig):
    """Return (data, findings) for one domain. `resolver(name, rtype)` returns dig-style answer lines."""
    findings = []
    data = {}

    def add(rule, title, severity, remediation, evidence, verify, counter=None):
        findings.append(make_finding(source="dns", asset=domain, rule=rule, title=title, severity=severity,
                                     remediation=remediation, evidence=evidence, verify_with=verify,
                                     counterevidence=counter, confidence="high"))

    mx = resolver(domain, "MX")
    data["mx"] = mx
    no_mail = None if mx else "El dominio no tiene MX; si no envía correo, basta con «v=spf1 -all» y DMARC p=reject."

    spf = [r for r in txt_records(resolver(domain, "TXT")) if r.lower().startswith("v=spf1")]
    data["spf"] = spf
    verify_spf = f"dig +short TXT {domain}"
    if not spf:
        add("spf-missing", "Falta registro SPF", "medium",
            "Publicar un registro SPF con los servidores que envían correo del dominio y terminarlo en -all o ~all.",
            {"records": []}, verify_spf, no_mail)
    elif len(spf) > 1:
        add("spf-multiple", "Hay varios registros SPF (el estándar lo trata como error)", "medium",
            "Unificar los registros SPF en uno solo.", {"records": spf}, verify_spf)
    else:
        record = spf[0].lower().split()
        if "+all" in record or "all" in record:
            add("spf-pass-all", "SPF autoriza a cualquier servidor (+all)", "high",
                "Sustituir +all por -all o ~all: ahora cualquiera puede enviar correo en nombre del dominio.",
                {"record": spf[0]}, verify_spf)
        elif "?all" in record:
            add("spf-neutral", "SPF neutral (?all) no protege frente a suplantación", "low",
                "Usar -all (o ~all durante la transición).", {"record": spf[0]}, verify_spf)
        elif not any(term.endswith("all") for term in record) and not any(t.startswith("redirect=") for t in record):
            add("spf-no-all", "SPF sin mecanismo all final", "low",
                "Terminar el registro SPF con -all o ~all.", {"record": spf[0]}, verify_spf)

    dmarc = [r for r in txt_records(resolver(f"_dmarc.{domain}", "TXT")) if r.lower().startswith("v=dmarc1")]
    data["dmarc"] = dmarc
    verify_dmarc = f"dig +short TXT _dmarc.{domain}"
    if not dmarc:
        add("dmarc-missing", "Falta política DMARC", "medium",
            "Publicar _dmarc con una política (p=quarantine o p=reject) y una dirección rua para recibir informes.",
            {"records": []}, verify_dmarc, no_mail)
    else:
        tags = {k.strip().lower(): v.strip() for k, _, v in (part.partition("=") for part in dmarc[0].split(";")) if k.strip()}
        if tags.get("p", "").lower() == "none":
            add("dmarc-monitor-only", "DMARC solo monitoriza (p=none)", "low",
                "Tras revisar los informes, pasar a p=quarantine y después a p=reject.", {"record": dmarc[0]}, verify_dmarc)
        if "rua" not in tags:
            add("dmarc-no-reports", "DMARC sin dirección de informes (rua)", "info",
                "Añadir rua=mailto:… para saber quién envía correo en nombre del dominio.", {"record": dmarc[0]}, verify_dmarc)

    caa = resolver(domain, "CAA")
    data["caa"] = caa
    if not caa:
        add("caa-missing", "Sin registro CAA", "low",
            "Publicar CAA con las autoridades de certificación que pueden emitir certificados para el dominio.",
            {"records": []}, f"dig +short CAA {domain}")

    ds = resolver(domain, "DS")
    data["dnssec"] = bool(ds)
    if not ds:
        add("dnssec-missing", "La zona no tiene DNSSEC (sin registro DS en la zona padre)", "low",
            "Firmar la zona con DNSSEC y publicar el DS en el registrador.", {"ds": []}, f"dig +short DS {domain}",
            "DNSSEC no siempre es viable con todos los proveedores DNS; valorar coste y beneficio.")
    return data, findings
