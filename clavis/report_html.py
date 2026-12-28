"""Self-contained HTML report written for people who are not security specialists.

Reading order: what is the risk, what to do first, the big picture, every problem grouped
into actions, what was not checked, and finally how the review was done. No external
resources: it opens offline and can be attached to a ticket as a single file.
"""

import hashlib
import html
import json
from datetime import datetime
from pathlib import Path

from . import VERSION
from .enrich import is_counted
from .assist import VERDICT_LABEL
from .explain import AREA_ORDER, AREAS, area_of, build_groups
from .findings import SEVERITIES, all_findings, is_active
from .surface import (ASSET_LABEL, ASSET_ORDER, INTENSITY, KIND_INTENSITY, asset_kind, describe, duration,
                      fmt_duration)

SEVERITY_LABEL = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Informativa"}
SEVERITY_ICON = {"critical": "▲", "high": "◆", "medium": "●", "low": "▼", "info": "○"}
RISK_TEXT = {"critical": "Riesgo crítico", "high": "Riesgo alto", "medium": "Riesgo medio", "low": "Riesgo bajo",
             "info": "Sin riesgos relevantes"}
STATUS_LABEL = {"unverified": "Sin verificar", "verified": "Verificado",
                "false_positive": "Falso positivo", "accepted_risk": "Riesgo aceptado"}
CONFIDENCE_LABEL = {"high": "Alta", "medium": "Media", "low": "Baja"}
STATE_LABEL = {"completed": "Completada", "review": "Completada con avisos", "partial": "Incompleta",
               "error": "Error", "skipped": "No ejecutada"}
KIND_LABEL = {"web_headers": "Cabeceras, TLS y security.txt", "tls_ciphers": "Cifrados TLS (Nmap)",
              "zap": "Rastreo pasivo (ZAP Baseline)", "nmap": "Puertos (Nmap)", "dns": "DNS y correo",
              "semgrep": "Código (Semgrep)", "trivy": "Dependencias, configuración, secretos y licencias (Trivy)",
              "sbom": "Inventario de componentes (SBOM)", "gitleaks": "Secretos en el historial (Gitleaks)",
              "trivy_image": "Imagen de contenedor (Trivy)"}
TOP_ACTIONS = 10
MAX_MEMBERS = 100


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def num(value):
    return f"{value:,}".replace(",", ".")


def fmt_date(value):
    try:
        return datetime.fromisoformat(str(value)).strftime("%d/%m/%Y %H:%M UTC")
    except ValueError:
        return str(value or "?")


def sev_badge(severity):
    severity = severity if severity in SEVERITIES else "info"
    return (f"<span class='sev sev-{severity}'><span class='sev-icon' aria-hidden='true'>{SEVERITY_ICON[severity]}</span>"
            f"{SEVERITY_LABEL[severity]}</span>")


def group_anchor(group):
    return "g-" + hashlib.sha1(group["key"].encode("utf-8")).hexdigest()[:10]


def _verdict(sev, groups, kev_count):
    level = "critical" if kev_count else next((s for s in SEVERITIES if sev[s]), "info")
    if not groups:
        sentence = "No se han encontrado problemas en lo revisado. Consulta igualmente «Qué no se ha revisado»."
    else:
        urgent = sum(1 for g in groups if g["severity"] in ("critical", "high"))
        sentence = (f"Hay {num(len(groups))} acciones pendientes, de las que {num(urgent)} son urgentes. "
                    f"Empieza por: <strong>{esc(groups[0]['title'])}</strong>.")
        if kev_count:
            sentence += (f" {num(kev_count)} vulnerabilidad{'es' if kev_count > 1 else ''} "
                         f"{'se están' if kev_count > 1 else 'se está'} explotando activamente en Internet.")
    return level, sentence


def _tiles(sev, kev_count, incomplete):
    parts = ["<div class='tiles' role='list'>"]
    for severity in SEVERITIES:
        parts.append(f"<button type='button' role='listitem' class='tile' data-filter-sev='{severity}' "
                     f"title='Ver los problemas de gravedad {SEVERITY_LABEL[severity].lower()}'>"
                     f"<span class='tile-value'>{num(sev[severity])}</span>{sev_badge(severity)}</button>")
    parts.append(f"<div role='listitem' class='tile tile-plain'><span class='tile-value'>{num(kev_count)}</span>"
                 "<span class='tile-label'>explotadas activamente</span></div>")
    parts.append(f"<a role='listitem' class='tile tile-plain' href='#no-revisado'><span class='tile-value'>{num(incomplete)}</span>"
                 "<span class='tile-label'>comprobaciones incompletas</span></a>")
    parts.append("</div>")
    return "".join(parts)


def _action_card(number, group):
    chips = "".join(f"<li class='chip{' chip-strong' if 'KEV' in reason else ''}'>{esc(reason)}</li>"
                    for reason in group["reasons"])
    verify = (f"<dt>Cómo comprobarlo</dt><dd><code>{esc(group['verify'])}</code></dd>" if group["verify"] else "")
    return (f"<article class='action sev-edge-{group['severity']}'>"
            f"<div class='action-head'><span class='action-num' aria-hidden='true'>{number}</span>"
            f"<div class='action-title'><h3>{esc(group['title'])}</h3><p class='muted'>{esc(group['subtitle'])}</p></div>"
            f"{sev_badge(group['severity'])}</div>"
            f"<dl class='action-body'><dt>Por qué importa</dt><dd>{esc(group['why'])}</dd>"
            f"<dt>Qué hacer</dt><dd>{esc(group['fix'])}</dd>{verify}</dl>"
            + (f"<ul class='chips' aria-label='Por qué está en esta posición'>{chips}</ul>" if chips else "")
            + f"<a class='more' href='#{group_anchor(group)}'>Ver los detalles</a></article>")


def _bar_row(label, value, maximum, css, tip):
    width = 0 if not maximum else max(value / maximum * 100, 0.8 if value else 0)
    return (f"<div class='bar-row'><span class='bar-label'>{label}</span>"
            f"<span class='bar-track'><span class='bar {css}' style='width:{width:.2f}%' data-tip='{esc(tip)}' "
            f"aria-hidden='true'></span></span><span class='bar-value'>{num(value)}</span></div>")


def _severity_chart(sev):
    maximum = max(sev.values()) or 1
    rows = "".join(_bar_row(sev_badge(s), sev[s], maximum, f"fill-{s}", f"{SEVERITY_LABEL[s]}: {sev[s]}")
                   for s in SEVERITIES)
    table = "".join(f"<tr><td>{SEVERITY_LABEL[s]}</td><td class='n'>{num(sev[s])}</td></tr>" for s in SEVERITIES)
    return (f"<figure class='chart'><figcaption>Problemas por gravedad</figcaption>{rows}"
            f"<details class='as-table'><summary>Ver como tabla</summary><table><thead><tr><th>Gravedad</th>"
            f"<th class='n'>Problemas</th></tr></thead><tbody>{table}</tbody></table></details></figure>")


def _legend():
    return ("<ul class='legend' aria-label='Leyenda'>" + "".join(
        f"<li><span class='swatch fill-{s}' aria-hidden='true'></span>{SEVERITY_LABEL[s]}</li>" for s in SEVERITIES)
        + "</ul>")


def _area_chart(area_sev):
    areas = [a for a in AREA_ORDER if sum(area_sev.get(a, {}).values())]
    if not areas:
        return ""
    maximum = max(sum(area_sev[a].values()) for a in areas)
    rows, table = [], []
    for area in areas:
        counts = area_sev[area]
        total = sum(counts.values())
        segments = "".join(
            f"<span class='seg fill-{s}' style='flex-grow:{counts.get(s, 0)}' "
            f"data-tip='{esc(AREAS[area][0])} · {SEVERITY_LABEL[s]}: {counts.get(s, 0)}'></span>"
            for s in SEVERITIES if counts.get(s))
        rows.append(f"<div class='bar-row'><span class='bar-label'>{esc(AREAS[area][0])}</span>"
                    f"<span class='bar-track'><span class='stack' style='width:{total / maximum * 100:.2f}%'>{segments}</span></span>"
                    f"<span class='bar-value'>{num(total)}</span></div>")
        table.append(f"<tr><td>{esc(AREAS[area][0])}</td>"
                     + "".join(f"<td class='n'>{num(counts.get(s, 0))}</td>" for s in SEVERITIES)
                     + f"<td class='n'>{num(total)}</td></tr>")
    head = "".join(f"<th class='n'>{SEVERITY_LABEL[s]}</th>" for s in SEVERITIES)
    return (f"<figure class='chart'><figcaption>Problemas por área</figcaption>{_legend()}{''.join(rows)}"
            f"<details class='as-table'><summary>Ver como tabla</summary><table><thead><tr><th>Área</th>{head}"
            f"<th class='n'>Total</th></tr></thead><tbody>{''.join(table)}</tbody></table></details></figure>")


def _trend_chart(rows):
    if len(rows) < 2:
        return ""
    maximum = max(sum(counts.values()) for _, counts in rows) or 1
    columns, table = [], []
    for started, counts in rows:
        total = sum(counts.values())
        segments = "".join(
            f"<span class='vseg fill-{s}' style='flex-grow:{counts[s]}' data-tip='{SEVERITY_LABEL[s]}: {counts[s]}'></span>"
            for s in reversed(SEVERITIES) if counts[s])
        label = fmt_date(started).split(" ")[0]
        columns.append(f"<div class='col'><span class='col-value'>{num(total)}</span>"
                       f"<span class='col-track'><span class='vstack' style='height:{total / maximum * 100:.2f}%'>{segments}</span></span>"
                       f"<span class='col-label'>{esc(label)}</span></div>")
        table.append(f"<tr><td>{esc(fmt_date(started))}</td>"
                     + "".join(f"<td class='n'>{num(counts[s])}</td>" for s in SEVERITIES) + f"<td class='n'>{num(total)}</td></tr>")
    head = "".join(f"<th class='n'>{SEVERITY_LABEL[s]}</th>" for s in SEVERITIES)
    return (f"<figure class='chart chart-wide'><figcaption>Evolución en los últimos análisis de este alcance</figcaption>"
            f"{_legend()}<div class='columns'>{''.join(columns)}</div>"
            f"<details class='as-table'><summary>Ver como tabla</summary><table><thead><tr><th>Análisis</th>{head}"
            f"<th class='n'>Total</th></tr></thead><tbody>{''.join(table)}</tbody></table></details></figure>")


def _changes(changes):
    if not changes:
        return ""
    items = [("Nuevos", changes["new"], "Aparecen por primera vez"),
             ("Corregidos", changes["fixed"], "Ya no aparecen y la comprobación terminó"),
             ("Probablemente corregidos", changes["probably_fixed"], "ZAP no los vio esta vez; confirma con otra reprueba"),
             ("Persisten", changes["persistent"], "Siguen igual"),
             ("Sin reprobar", changes["not_retested"], "Su comprobación no terminó en este análisis")]
    cells = "".join(f"<div class='delta'><span class='tile-value'>{num(value)}</span><strong>{label}</strong>"
                    f"<span class='muted'>{hint}</span></div>" for label, value, hint in items)
    return (f"<div class='changes'><h3>Cambios desde el análisis anterior</h3>"
            f"<p class='muted'>Comparado con {esc(changes['previous'])}.</p><div class='deltas'>{cells}</div></div>")


def _evidence(finding):
    parts = []
    if finding.get("counterevidence"):
        parts.append(f"<p><strong>Por qué podría no ser real:</strong> {esc(finding['counterevidence'])}</p>")
    if finding.get("triage_reason"):
        parts.append(f"<p><strong>Decisión registrada:</strong> {esc(finding['triage_reason'])}</p>")
    if finding.get("corroborated_by"):
        parts.append("<p><strong>También lo detectó:</strong> " + ", ".join(
            f"{esc(c['source'])} ({esc(c['title'])})" for c in finding["corroborated_by"]) + "</p>")
    facts = []
    if finding.get("kev"):
        facts.append("en el catálogo CISA KEV (explotación activa)")
    if finding.get("epss") is not None:
        facts.append(f"EPSS {finding['epss']:.1%}")
    if finding.get("cwe"):
        facts.append(esc(finding["cwe"]))
    facts.append(f"prioridad {finding.get('priority', 0)}/100")
    parts.append(f"<p class='muted'>{' · '.join(facts)} · origen {esc(finding.get('source'))} · id <code>{esc(finding['id'])}</code></p>")
    if finding.get("description"):
        parts.append(f"<p class='muted'><em>Descripción de la herramienta:</em> {esc(finding['description'])}</p>")
    if finding.get("evidence"):
        parts.append("<pre>" + esc(json.dumps(finding["evidence"], indent=2, ensure_ascii=False)) + "</pre>")
    if finding.get("urls"):
        parts.append("<ul class='urls'>" + "".join(f"<li>{esc(u)}</li>" for u in finding["urls"]) + "</ul>")
    return "".join(parts)


def _assist_chip(finding):
    assist = finding.get("assist")
    if not assist:
        return ""
    return f" <span class='chip chip-ai' title='Sugerencia de IA, no verificada'>IA: {esc(VERDICT_LABEL[assist['verdict']])}</span>"


def _assist_note(finding):
    assist = finding.get("assist")
    if not assist:
        return ""
    return (f"<div class='ai-note'><strong>Sugerencia de IA (no verificada)</strong> · "
            f"{esc(VERDICT_LABEL[assist['verdict']])}. {esc(assist.get('rationale', ''))}"
            f"<br><em>Para confirmarlo:</em> {esc(assist.get('next_step', ''))}"
            f"<br><span class='muted'>{esc(assist.get('model', ''))} · {esc(assist.get('date', ''))}. "
            f"La decisión es tuya: <code>clavis triage {esc(finding['id'])} --status …</code></span></div>")


def _member_rows(group):
    rows = []
    for finding in group["members"][:MAX_MEMBERS]:
        location = finding.get("location") or finding.get("asset") or ""
        rows.append(f"<tr><td>{sev_badge(finding['severity'])}</td>"
                    f"<td><details><summary>{esc(finding['title'])}{_assist_chip(finding)}</summary>"
                    f"{_assist_note(finding)}{_evidence(finding)}</details></td>"
                    f"<td class='loc'>{esc(location)}</td>"
                    f"<td>{esc(STATUS_LABEL.get(finding.get('status'), ''))}</td>"
                    f"<td>{esc(CONFIDENCE_LABEL.get(finding.get('confidence'), ''))}</td></tr>")
    extra = len(group["members"]) - MAX_MEMBERS
    more = f"<p class='muted'>Y {num(extra)} más en summary.json.</p>" if extra > 0 else ""
    return (f"<div class='table-wrap'><table class='members'><thead><tr><th>Gravedad</th><th>Problema</th><th>Dónde</th>"
            f"<th>Estado</th><th>Confianza</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>{more}")


def _group_block(group):
    search = " ".join([group["title"], group["subtitle"], *(m["id"] for m in group["members"]),
                       *(m.get("location", "") for m in group["members"]), *(m["title"] for m in group["members"])]).lower()
    kev = "<span class='chip chip-strong'>Explotación activa</span>" if group["kev"] else ""
    count = len(group["members"])
    verify = f"<dt>Cómo comprobarlo</dt><dd><code>{esc(group['verify'])}</code></dd>" if group["verify"] else ""
    reasons = (f"<dt>Prioridad {group['priority']}/100</dt><dd>{esc('; '.join(group['reasons']))}</dd>"
               if group["reasons"] else "")
    return (f"<details class='group sev-edge-{group['severity']}' id='{group_anchor(group)}' "
            f"data-sev='{group['severity']}' data-area='{group['area']}' data-search='{esc(search)}'>"
            f"<summary>{sev_badge(group['severity'])}<span class='group-title'>{esc(group['title'])}"
            f"<span class='muted'>{esc(group['subtitle'])}</span></span>{kev}"
            f"<span class='count' title='Problemas en esta acción'>{num(count)}</span></summary>"
            f"<div class='group-body'><dl class='action-body'><dt>Por qué importa</dt><dd>{esc(group['why'])}</dd>"
            f"<dt>Qué hacer</dt><dd>{esc(group['fix'])}</dd>{verify}{reasons}</dl>{_member_rows(group)}</div></details>")


def _short_asset(item):
    asset = str(item.get("asset") or item["target"])
    if asset_kind(item) == "image":
        return asset.split("@")[0]
    if asset_kind(item) == "repo":
        return Path(asset).name or asset
    return asset


def _check_block(item, meta, folder):
    info = describe(item, meta, folder)
    intensity = KIND_INTENSITY.get(item["type"], "passive")
    state = item.get("state", "?")
    counted = sum(1 for f in item.get("findings", []) if is_counted(f))
    controls = "".join(
        f"<li class='{'ok' if ok else 'ko'}'><span aria-hidden='true'>{'✓' if ok else '✕'}</span>"
        f"<span class='sr'>{'Correcto' if ok else 'Con problema'}: </span>{esc(label)}</li>"
        for label, ok in info["controls"])
    links = []
    if item.get("output") and (Path(folder) / item["output"] / "zap.html").is_file():
        links.append(f"<a href='{esc(item['output'])}/zap.html'>informe completo de ZAP</a>")
    sbom = (item.get("data") or {}).get("file") if item["type"] == "sbom" else None
    if sbom and (Path(folder) / sbom).is_file():
        links.append(f"<a href='{esc(sbom)}'>SBOM CycloneDX</a>")
    command = item.get("command")
    text = " ".join(command) if isinstance(command, list) else command
    notes = [n for n in [item.get("parse_note"), *((item.get("data") or {}).get("notes", []))] if n]
    found = (f"<span class='found'>{num(counted)} problema{'s' if counted != 1 else ''}</span>" if counted
             else "<span class='found found-none'>Sin problemas</span>") if state in ("completed", "review", "partial") else ""
    return (f"<div class='check'><div class='check-head'>"
            f"<span class='intensity int-{intensity}' title='{esc(INTENSITY[intensity][1])}'>{esc(INTENSITY[intensity][0])}</span>"
            f"<strong>{esc(KIND_LABEL.get(item['type'], item['type']))}</strong>"
            f"<span class='state state-{esc(state)}'>{esc(STATE_LABEL.get(state, state))}</span>{found}"
            f"<span class='muted dur'>{esc(fmt_duration(duration(item)))}</span></div>"
            f"<p class='what'>{esc(info['what'])}</p>"
            + (f"<ul class='controls'>{controls}</ul>" if controls else "")
            + (f"<p class='result'>{esc(info['result'])}</p>" if info["result"] else "")
            + (f"<p class='links'>{' · '.join(links)}</p>" if links else "")
            + (f"<details class='cmd'><summary>Orden exacta</summary><pre>{esc(text)}</pre>"
               + "".join(f"<p class='muted'>{esc(n)}</p>" for n in notes) + "</details>" if text else "")
            + "</div>")


def _timeline(results, meta):
    try:
        origin = datetime.fromisoformat(meta["started"])
        total = (datetime.fromisoformat(meta["finished"]) - origin).total_seconds()
    except (KeyError, TypeError, ValueError):
        return ""
    if total <= 0:
        return ""
    rows, table = [], []
    for item in results:
        seconds = duration(item)
        if seconds is None:
            continue
        offset = (datetime.fromisoformat(item["started"]) - origin).total_seconds()
        label = f"{KIND_LABEL.get(item['type'], item['type'])} · {_short_asset(item)}"
        left, width = max(offset / total * 100, 0), max(seconds / total * 100, 0.6)
        rows.append(f"<div class='bar-row tl-row'><span class='bar-label'>{esc(label)}</span><span class='bar-track tl-track'>"
                    f"<span class='tl-bar' style='margin-left:{left:.2f}%;width:{min(width, 100 - left):.2f}%' "
                    f"data-tip='{esc(fmt_duration(seconds))}'></span></span>"
                    f"<span class='bar-value'>{esc(fmt_duration(seconds))}</span></div>")
        table.append(f"<tr><td>{esc(label)}</td><td class='n'>{esc(fmt_duration(offset))}</td>"
                     f"<td class='n'>{esc(fmt_duration(seconds))}</td></tr>")
    return (f"<figure class='chart chart-wide'><figcaption>Cronología del análisis ({esc(fmt_duration(total))} en total)</figcaption>"
            f"{''.join(rows)}<details class='as-table'><summary>Ver como tabla</summary><table><thead><tr><th>Comprobación</th>"
            f"<th class='n'>Empezó a los</th><th class='n'>Duró</th></tr></thead><tbody>{''.join(table)}</tbody></table>"
            f"</details></figure>")


def _surface_section(meta, results, folder):
    resolution = {v.get("target"): v for v in meta.get("resolution", [])}
    assets = {}
    for item in results:
        assets.setdefault((asset_kind(item), str(item.get("asset") or item["target"])), []).append(item)
    cards = []
    for kind, asset in sorted(assets, key=lambda k: (ASSET_ORDER.index(k[0]) if k[0] in ASSET_ORDER else 9, k[1])):
        items = assets[(kind, asset)]
        verdict = resolution.get(asset)
        scope = ""
        if verdict:
            ips = ", ".join(verdict.get("ips", [])) or "—"
            scope = (f"<p class='scope-line'><span class='in-scope'>✓ Dentro del alcance</span> resuelve a {esc(ips)}</p>"
                     if verdict.get("allowed") else f"<p class='scope-line'><strong>Fuera del alcance:</strong> {esc(verdict.get('reason'))}</p>")
        counted = sum(1 for item in items for f in item.get("findings", []) if is_counted(f))
        cards.append(f"<article class='asset'><header><span class='asset-kind'>{esc(ASSET_LABEL.get(kind, kind))}</span>"
                     f"<h3 class='asset-name'>{esc(_short_asset(items[0]))}</h3>"
                     + (f"<p class='muted asset-full'>{esc(asset)}</p>" if asset != _short_asset(items[0]) else "") + f"{scope}"
                     f"<p class='asset-sum'>{num(len(items))} comprobaci{'ones' if len(items) != 1 else 'ón'} · "
                     f"{num(counted)} problema{'s' if counted != 1 else ''}</p></header>"
                     + "".join(_check_block(item, meta, folder) for item in items) + "</article>")
    legend = "".join(f"<li><span class='intensity int-{key}'>{esc(label)}</span> {esc(text)}</li>"
                     for key, (label, text) in INTENSITY.items())
    return (f"<section id='analizado'><h2>Qué se analizó y cómo</h2>"
            f"<p>Cada ficha es un objetivo: qué comprobaciones se le hicieron, con qué intensidad, qué se revisó y qué salió "
            f"bien o mal. <strong>Clavis no explota fallos ni modifica nada</strong>; estas son las cuatro intensidades posibles:</p>"
            f"<ul class='intensities'>{legend}</ul><div class='assets'>{''.join(cards)}</div>{_timeline(results, meta)}</section>")


def _scope_section(meta):
    scope = meta.get("scope", {})
    auth = scope.get("authorization", {})
    rows = [("Responsable", auth.get("owner")), ("Referencia del permiso", auth.get("reference")),
            ("Válida hasta", auth.get("expires")), ("Redes autorizadas", ", ".join(scope.get("allowed_networks", [])) or "—"),
            ("Nunca tocar", ", ".join(scope.get("never_touch", [])) or "—"),
            ("Huella del alcance (SHA-256)", f"<code>{esc(scope.get('digest', '—'))}</code>"),
            ("Operador", meta.get("operator")), ("Perfil de ruido", meta.get("profile"))]
    scope_rows = "".join(f"<tr><th>{label}</th><td>{value if label.startswith('Huella') else esc(value)}</td></tr>"
                         for label, value in rows)
    versions = "".join(f"<tr><th>{esc(tool)}</th><td>{esc(version or 'no instalado')}</td></tr>"
                       for tool, version in (meta.get("tool_versions") or {}).items())
    enrichment = meta.get("enrichment") or {}
    enrichment_text = (f"<p class='muted'>Priorización: CISA KEV {esc(enrichment.get('kev', 'sin datos'))}, "
                       f"EPSS {esc(enrichment.get('epss', 'sin datos'))} ({num(enrichment.get('cves', 0))} CVE).</p>"
                       if enrichment else "")
    return (f"<section id='como'><h2>Autorización y herramientas</h2>"
            f"<p>Antes de ejecutar nada, Clavis exige una autorización vigente y comprueba que todas las IPs de los objetivos "
            f"estén dentro de las redes autorizadas. Si alguna queda fuera, no se ejecuta ninguna comprobación.</p>"
            f"<div class='two'><div><h3>Alcance y autorización</h3><table class='kv'>{scope_rows}</table></div>"
            f"<div><h3>Herramientas y versiones</h3><table class='kv'>{versions}</table>{enrichment_text}</div></div></section>")


GLOSSARY = (
    ("Gravedad", "Cuánto daño podría causar el problema si se aprovecha: Crítica, Alta, Media, Baja o Informativa."),
    ("Prioridad", "Orden recomendado de 0 a 100. Combina la gravedad con si se está explotando (KEV), su probabilidad "
                  "de explotación (EPSS), si lo confirman varias herramientas y la confianza."),
    ("Confianza", "Lo seguro que es que el problema sea real. Con confianza baja conviene comprobarlo antes de actuar."),
    ("Sin verificar", "Indicio detectado automáticamente que nadie ha confirmado aún. Se confirma con «Cómo comprobarlo» "
                      "y se registra con clavis triage."),
    ("CISA KEV", "Catálogo de la agencia de ciberseguridad de EE. UU. con las vulnerabilidades que se están explotando de verdad."),
    ("EPSS", "Probabilidad estimada de que una vulnerabilidad se explote en los próximos 30 días."),
    ("CWE", "Código estándar del tipo de debilidad (por ejemplo, CWE-79 es cross-site scripting)."),
    ("Acción", "Grupo de problemas que se resuelven juntos: por ejemplo, todas las vulnerabilidades de una misma librería."),
)

CSS = """
:root{color-scheme:light;--bg:#f4f5f7;--surface:#fff;--surface-2:#f7f8fa;--border:#dfe3e8;--text:#191919;--text-2:#5c6470;
--accent:#1b64be;--critical:#dc3c3d;--high:#f18a59;--medium:#fbb315;--low:#338ced;--info:#a3a3a3;--chip:#eef1f5;--code:#f1f3f6;--good:#006c10}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme=light])){color-scheme:dark;--bg:#111214;--surface:#191919;
--surface-2:#202124;--border:#33363b;--text:#efefef;--text-2:#a3a8b0;--accent:#6aabf1;--info:#7c7c7c;--chip:#2a2d31;--code:#24262a;--good:#0aac23}}
:root[data-theme=dark]{color-scheme:dark;--bg:#111214;--surface:#191919;--surface-2:#202124;--border:#33363b;--text:#efefef;
--text-2:#a3a8b0;--accent:#6aabf1;--info:#7c7c7c;--chip:#2a2d31;--code:#24262a;--good:#0aac23}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.app{display:grid;grid-template-columns:270px minmax(0,1fr);min-height:100vh}main{padding:1.2rem 2rem 4rem;max-width:1680px;width:100%}a{color:var(--accent)}h1,h2,h3,h4{line-height:1.25;margin:.2em 0 .4em}
h2{font-size:1.35rem;margin-top:0}h3{font-size:1.05rem}.muted{color:var(--text-2)}code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--code);border-radius:6px}
code{padding:.1em .35em;overflow-wrap:anywhere}pre{padding:.7rem;white-space:pre-wrap;overflow-wrap:anywhere;max-height:22rem;overflow:auto}
section,.hero{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:1.4rem;margin:1rem 0}
.side{position:sticky;top:0;height:100vh;overflow:auto;background:var(--surface);border-right:1px solid var(--border);padding:1.2rem 1rem;display:flex;flex-direction:column;gap:1rem}
.brand{font-weight:700;font-size:1.05rem}.theme{margin-top:auto;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;padding:.4rem .7rem;cursor:pointer;font:inherit}
.side-verdict{border-left:4px solid var(--info);padding:.55rem .7rem;background:var(--surface-2);border-radius:8px;display:flex;flex-direction:column;gap:.1rem;font-size:.82rem;color:var(--text-2)}
.side-verdict strong{color:var(--text);font-size:1rem}section,.hero{scroll-margin-top:1rem}
.hero h1{font-size:1.6rem}.hero .meta{color:var(--text-2);margin:0 0 1rem}
.verdict{display:flex;gap:1rem;align-items:flex-start;border-radius:12px;padding:1rem 1.1rem;background:var(--surface-2);border-left:6px solid var(--info);margin-bottom:1.1rem}
.verdict-critical{border-left-color:var(--critical)}.verdict-high{border-left-color:var(--high)}.verdict-medium{border-left-color:var(--medium)}.verdict-low{border-left-color:var(--low)}
.verdict strong.level{display:block;font-size:1.25rem}.verdict p{margin:.25rem 0 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:.6rem}
.tile{display:flex;flex-direction:column;gap:.3rem;align-items:flex-start;text-align:left;border:1px solid var(--border);background:var(--surface);color:var(--text);
border-radius:10px;padding:.7rem .8rem;font:inherit;cursor:pointer;text-decoration:none}.tile:hover{border-color:var(--accent)}
.tile-plain{cursor:default}a.tile-plain{cursor:pointer}.tile-value{font-size:1.6rem;font-weight:650;line-height:1}.tile-label{color:var(--text-2);font-size:.9rem}
.sev{display:inline-flex;align-items:center;gap:.35rem;font-size:.85rem;font-weight:600;white-space:nowrap}
.sev-icon{font-size:.8rem}.sev-critical .sev-icon{color:var(--critical)}.sev-high .sev-icon{color:var(--high)}.sev-medium .sev-icon{color:var(--medium)}
.sev-low .sev-icon{color:var(--low)}.sev-info .sev-icon{color:var(--info)}
nav.toc{display:flex;flex-direction:column;gap:.1rem;font-size:.93rem}nav.toc a{display:flex;flex-direction:column;padding:.42rem .6rem;border-radius:8px;text-decoration:none;color:var(--text)}nav.toc a:hover,nav.toc a.active{background:var(--chip)}nav.toc a.active{font-weight:600}nav.toc small{color:var(--text-2);font-size:.76rem;font-weight:400}
.actions{display:grid;gap:.8rem;grid-template-columns:repeat(auto-fill,minmax(min(100%,520px),1fr))}.action{border:1px solid var(--border);border-left:5px solid var(--info);border-radius:12px;padding:1rem 1.1rem;background:var(--surface)}
.sev-edge-critical{border-left-color:var(--critical)!important}.sev-edge-high{border-left-color:var(--high)!important}.sev-edge-medium{border-left-color:var(--medium)!important}
.sev-edge-low{border-left-color:var(--low)!important}.sev-edge-info{border-left-color:var(--info)!important}
.action-head{display:flex;gap:.8rem;align-items:flex-start}.action-title{flex:1}.action-title h3{margin:0}.action-title p{margin:.1rem 0 0}
.action-num{flex:none;width:2rem;height:2rem;border-radius:50%;display:grid;place-items:center;background:var(--chip);font-weight:650}
.action-body{display:grid;grid-template-columns:max-content 1fr;gap:.35rem 1rem;margin:.8rem 0 .5rem}.action-body dt{color:var(--text-2);font-weight:600}.action-body dd{margin:0}
.chips{display:flex;flex-wrap:wrap;gap:.35rem;list-style:none;padding:0;margin:.4rem 0}.chip{background:var(--chip);border-radius:999px;padding:.12rem .6rem;font-size:.82rem}
.chip-ai{border:1px dashed var(--text-2);background:transparent}
.ai-note{border-left:3px dashed var(--text-2);padding:.4rem .7rem;margin:.4rem 0;font-size:.9rem}
.chip-strong{background:var(--critical);color:#fff;font-weight:600}.more{font-size:.9rem}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1.2rem}.chart{margin:0}.chart-wide{grid-column:1/-1}
figcaption{font-weight:600;margin-bottom:.6rem}.bar-row{display:grid;grid-template-columns:minmax(7rem,12rem) 1fr 3.2rem;align-items:center;gap:.6rem;margin:.35rem 0}
.bar-label{font-size:.9rem}.bar-track{height:14px;display:flex}.bar{height:14px;border-radius:0 4px 4px 0;display:block}.bar-value{text-align:right;font-variant-numeric:tabular-nums}
.stack{display:flex;gap:2px;height:14px}.seg{display:block;min-width:3px;height:14px}.seg:last-child{border-radius:0 4px 4px 0}
.fill-critical{background:var(--critical)}.fill-high{background:var(--high)}.fill-medium{background:var(--medium)}.fill-low{background:var(--low)}.fill-info{background:var(--info)}
.legend{display:flex;flex-wrap:wrap;gap:.3rem 1rem;list-style:none;padding:0;margin:0 0 .5rem;font-size:.85rem}.swatch{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:.35rem}
.columns{display:flex;gap:1rem;align-items:flex-end;height:180px;padding-top:1rem}.col{flex:1;display:flex;flex-direction:column;align-items:center;height:100%;gap:.25rem;max-width:80px}
.col-track{flex:1;width:28px;display:flex;align-items:flex-end}.vstack{width:28px;display:flex;flex-direction:column;gap:2px}.vseg{display:block;min-height:3px}.vstack .vseg:first-child{border-radius:4px 4px 0 0}
.col-label{font-size:.8rem;color:var(--text-2)}.col-value{font-size:.85rem;font-variant-numeric:tabular-nums}
[data-tip]{position:relative}[data-tip]:hover::after{content:attr(data-tip);position:absolute;left:0;bottom:calc(100% + 6px);background:var(--text);color:var(--surface);
padding:.25rem .5rem;border-radius:6px;font-size:.8rem;white-space:nowrap;z-index:5;pointer-events:none}
.as-table{margin-top:.6rem;font-size:.9rem}.as-table summary{color:var(--text-2);cursor:pointer}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .5rem;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:.85rem;color:var(--text-2);font-weight:600}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}.table-wrap{overflow-x:auto}
.kv th{width:16rem}.loc{font:12.5px/1.4 ui-monospace,Menlo,monospace;overflow-wrap:anywhere;max-width:22rem}
.changes{margin-top:1.4rem}.deltas{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.6rem}
.delta{border:1px solid var(--border);border-radius:10px;padding:.7rem .8rem;display:flex;flex-direction:column;gap:.15rem}.delta .muted{font-size:.82rem}
.filters{position:sticky;top:0;z-index:4;display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;background:var(--surface);padding:.7rem 0;border-bottom:1px solid var(--border);margin-bottom:.8rem}
.filters input[type=search]{flex:1 1 240px}.filters input,.filters select{font:inherit;color:var(--text);background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:.4rem .6rem}
.area{margin:1.4rem 0}.area>p{margin-top:0}.group{border:1px solid var(--border);border-left:5px solid var(--info);border-radius:10px;margin:.45rem 0;background:var(--surface)}
.group>summary{display:flex;gap:.8rem;align-items:center;padding:.65rem .9rem;cursor:pointer;list-style:none}.group>summary::-webkit-details-marker{display:none}
.group>summary::before{content:"▸";color:var(--text-2)}.group[open]>summary::before{content:"▾"}
.group-title{flex:1;display:flex;flex-direction:column}.group-title .muted{font-size:.85rem}
.count{background:var(--chip);border-radius:999px;padding:.05rem .6rem;font-size:.85rem;font-variant-numeric:tabular-nums}
.group-body{padding:0 1rem 1rem}.members details summary{cursor:pointer}.members td{font-size:.9rem}.urls{font-size:.82rem;overflow-wrap:anywhere}
.state{font-weight:600}.state-partial,.state-error{color:var(--critical)}.state-skipped{color:var(--text-2)}
.gaps li{margin:.5rem 0}dl.glossary dt{font-weight:600;margin-top:.6rem}dl.glossary dd{margin:.1rem 0 0}
footer{color:var(--text-2);font-size:.85rem;text-align:center;margin-top:2rem}
.did{margin:0 0 1rem}.intensities{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,300px),1fr));gap:.4rem 1rem;font-size:.9rem}
.assets{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,560px),1fr));gap:1rem;margin:1rem 0 1.4rem;align-items:start}
.asset{border:1px solid var(--border);border-radius:12px;padding:1rem 1.1rem;background:var(--surface-2)}
.asset-kind{text-transform:uppercase;font-size:.72rem;letter-spacing:.06em;color:var(--text-2);font-weight:700}.asset-name{margin:.1rem 0;font-size:1.2rem;overflow-wrap:anywhere}
.asset-full{font:12px/1.4 ui-monospace,Menlo,monospace;margin:0;overflow-wrap:anywhere}.scope-line{margin:.4rem 0 0;font-size:.88rem}.in-scope{color:var(--good);font-weight:600}.asset-sum{margin:.35rem 0 .3rem;font-weight:600}
.check{border-top:1px solid var(--border);padding:.8rem 0 .3rem}.check-head{display:flex;flex-wrap:wrap;gap:.4rem .7rem;align-items:center}.dur{margin-left:auto;font-variant-numeric:tabular-nums;font-size:.85rem}
.what{margin:.4rem 0;color:var(--text-2);font-size:.92rem}.result{margin:.35rem 0;font-size:.92rem}.links{margin:.3rem 0;font-size:.88rem}.cmd summary{font-size:.85rem;color:var(--text-2);cursor:pointer}
.intensity{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:.12rem .5rem;border-radius:999px;border:1px solid var(--border);background:var(--surface);white-space:nowrap}
.int-local{border-style:dashed}.int-probe,.int-crawl{border-color:var(--text-2)}
.controls{list-style:none;padding:0;margin:.4rem 0;display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,250px),1fr));gap:.2rem .8rem;font-size:.88rem}
.controls li{display:flex;gap:.45rem}.controls .ok span[aria-hidden]{color:var(--good);font-weight:700}.controls .ko span[aria-hidden]{color:var(--critical);font-weight:700}.controls .ko{font-weight:600}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}.found{font-size:.85rem;font-weight:600}.found-none{color:var(--good)}
.tl-row{grid-template-columns:20rem 1fr 5rem}.tl-track{background:var(--surface-2);border-radius:4px}.tl-bar{display:block;height:14px;background:var(--accent);border-radius:4px}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,380px),1fr));gap:1.5rem}
@media (max-width:900px){.app{grid-template-columns:1fr}.side{position:static;height:auto;border-right:none;border-bottom:1px solid var(--border)}
nav.toc{flex-direction:row;flex-wrap:wrap}nav.toc small{display:none}main{padding:1rem}.tl-row{grid-template-columns:8rem 1fr 3.5rem}}
@media (max-width:640px){.action-body{grid-template-columns:1fr}.bar-row{grid-template-columns:6rem 1fr 2.6rem}}
@media print{body{background:#fff}.app{display:block}.side,.filters,.as-table{display:none}section,.hero{break-inside:avoid-page;border:none}}
@media (forced-colors:active){.bar,.seg,.vseg,.swatch{forced-color-adjust:none;border:1px solid CanvasText}}
"""

JS = """
(function(){
  var root=document.documentElement,btn=document.getElementById('theme');
  if(btn){btn.addEventListener('click',function(){var dark=root.dataset.theme?root.dataset.theme==='dark':matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme=dark?'light':'dark';btn.textContent=dark?'Tema oscuro':'Tema claro';});}
  var q=document.getElementById('f-q'),sev=document.getElementById('f-sev'),area=document.getElementById('f-area'),
      info=document.getElementById('f-info'),out=document.getElementById('f-count');
  if(!q)return;
  var groups=[].slice.call(document.querySelectorAll('.group'));
  function apply(){var t=q.value.trim().toLowerCase(),n=0;
    groups.forEach(function(g){var ok=(!t||g.dataset.search.indexOf(t)>=0)&&(!sev.value||g.dataset.sev===sev.value)&&
      (!area.value||g.dataset.area===area.value)&&!(info.checked&&g.dataset.sev==='info');g.hidden=!ok;if(ok)n++;});
    [].forEach.call(document.querySelectorAll('.area'),function(a){a.hidden=!a.querySelector('.group:not([hidden])');});
    out.textContent=n+(n===1?' acción':' acciones');}
  [q,sev,area,info].forEach(function(e){e.addEventListener('input',apply);e.addEventListener('change',apply);});
  [].forEach.call(document.querySelectorAll('[data-filter-sev]'),function(b){b.addEventListener('click',function(){
    sev.value=b.dataset.filterSev;info.checked=false;apply();document.getElementById('todos').scrollIntoView({behavior:'smooth'});});});
  function openHash(){var el=document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if(el&&el.tagName==='DETAILS'){el.hidden=false;el.open=true;el.scrollIntoView();}}
  window.addEventListener('hashchange',openHash);
  window.addEventListener('beforeprint',function(){[].forEach.call(document.querySelectorAll('details'),function(d){d.open=true;});});
  apply();openHash();
  var links=[].slice.call(document.querySelectorAll('nav.toc a'));
  if('IntersectionObserver' in window){var io=new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){
    links.forEach(function(a){a.classList.toggle('active',a.getAttribute('href')==='#'+e.target.id);});}});},{rootMargin:'0px 0px -70% 0px'});
    links.forEach(function(a){var t=document.getElementById(a.getAttribute('href').slice(1));if(t)io.observe(t);});}
})();
"""


def render_html(meta, results, folder, gaps, changes=None, trend_rows=()):
    findings = all_findings(results)
    counted = [f for f in findings if is_counted(f)]
    groups = build_groups(findings)
    sev = {s: sum(1 for f in counted if f["severity"] == s) for s in SEVERITIES}
    kev_count = sum(1 for f in counted if f.get("kev"))
    incomplete = sum(1 for item in results if item.get("state") in ("partial", "error", "skipped"))
    level, sentence = _verdict(sev, groups, kev_count)
    area_sev = {}
    for finding in counted:
        area_sev.setdefault(area_of(finding), {}).setdefault(finding["severity"], 0)
        area_sev[area_of(finding)][finding["severity"]] += 1
    targets = {}
    for item in results:
        targets.setdefault(item["type"], set()).add(item.get("asset") or item["target"])
    scope_line = " · ".join(f"{num(len(v))} {one if len(v) == 1 else many}" for one, many, v in (
        ("web", "webs", targets.get("web_headers", set())), ("servidor", "servidores", targets.get("nmap", set())),
        ("dominio", "dominios", targets.get("dns", set())),
        ("repositorio", "repositorios", targets.get("semgrep", set()) | targets.get("trivy", set())),
        ("imagen", "imágenes", targets.get("trivy_image", set()))) if v)
    retest = (f"<p class='muted'>Reprueba del problema <code>{esc(meta['retest_of'].get('finding'))}</code> del análisis "
              f"{esc(meta['retest_of'].get('report'))}.</p>" if meta.get("retest_of") else "")

    total_time = None
    try:
        total_time = (datetime.fromisoformat(meta["finished"]) - datetime.fromisoformat(meta["started"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        pass
    checks_run = sum(1 for item in results if item.get("state") != "skipped")
    reference = (meta.get("scope") or {}).get("authorization", {}).get("reference", "—")
    nav = [("resumen", "Resumen", ""), ("analizado", "Qué se analizó", scope_line),
           ("primero", "Qué hacer primero", num(min(TOP_ACTIONS, len(groups))) if groups else ""),
           ("panorama", "Panorama", ""), ("todos", "Todos los problemas", f"{num(len(groups))} acciones"),
           ("no-revisado", "Qué no se ha revisado", num(len(gaps))), ("como", "Autorización y herramientas", ""),
           ("glosario", "Glosario", "")]
    nav_html = "".join(f"<a href='#{anchor}'><span>{label}</span>"
                       + (f"<small>{esc(hint)}</small>" if hint else "") + "</a>" for anchor, label, hint in nav)
    parts = ["<!doctype html><html lang='es'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             "<title>Informe de seguridad · Clavis Argenta</title>", f"<style>{CSS}</style></head><body><div class='app'>",
             f"<aside class='side'><div class='brand'>Clavis Argenta</div>"
             f"<div class='side-verdict verdict-{level}'><strong>{RISK_TEXT[level]}</strong>"
             f"<span>{esc(fmt_date(meta.get('started')))}</span><span>Autorización {esc(reference)}</span></div>"
             f"<nav class='toc' aria-label='Secciones'>{nav_html}</nav>"
             "<button type='button' class='theme' id='theme'>Cambiar tema</button></aside><main>",
             f"<header class='hero' id='resumen'><h1>Informe de seguridad</h1>"
             f"<p class='meta'>{esc(fmt_date(meta.get('started')))} · {esc(scope_line or 'sin objetivos')} · "
             f"autorización {esc(reference)}</p>{retest}"
             f"<div class='verdict verdict-{level}'><div><strong class='level'>{RISK_TEXT[level]}</strong>"
             f"<p>{sentence}</p></div></div>"
             f"<p class='did'><strong>Qué se hizo:</strong> se revisaron {esc(scope_line or 'los objetivos')} con "
             f"{num(checks_run)} comprobaciones en {esc(fmt_duration(total_time))}, sin explotar fallos ni modificar nada. "
             f"<a href='#analizado'>Ver qué se probó en cada objetivo</a>.</p>"
             f"{_tiles(sev, kev_count, incomplete)}"
             "<p class='muted'>Los problemas son indicios detectados automáticamente: confírmalos con «Cómo comprobarlo» "
             "antes de tratarlos como vulnerabilidades. Las cifras no incluyen duplicados ni los descartados.</p></header>",
             _surface_section(meta, results, folder)]

    parts.append("<section id='primero'><h2>Qué hacer primero</h2>")
    if groups:
        parts.append(f"<p class='muted'>Las {min(TOP_ACTIONS, len(groups))} acciones con más prioridad. Cada una puede "
                     "resolver varios problemas a la vez.</p><div class='actions'>")
        parts += [_action_card(i, g) for i, g in enumerate(groups[:TOP_ACTIONS], 1)]
        parts.append("</div>")
    else:
        parts.append("<p>No hay acciones pendientes.</p>")
    parts.append("</section>")

    parts.append(f"<section id='panorama'><h2>Panorama</h2><div class='charts'>{_severity_chart(sev)}"
                 f"{_area_chart(area_sev)}{_trend_chart(list(trend_rows))}</div>{_changes(changes)}</section>")

    area_options = "".join(f"<option value='{a}'>{esc(AREAS[a][0])}</option>" for a in AREA_ORDER if a in area_sev)
    sev_options = "".join(f"<option value='{s}'>{SEVERITY_LABEL[s]}</option>" for s in SEVERITIES)
    parts.append("<section id='todos'><h2>Todos los problemas</h2>"
                 "<p class='muted'>Agrupados en acciones por área. Abre una acción para ver cada problema, su evidencia "
                 "y su identificador (para clavis triage o clavis retest).</p>"
                 "<div class='filters' role='search'><input type='search' id='f-q' aria-label='Buscar' "
                 "placeholder='Buscar paquete, fichero, CVE, id…'>"
                 f"<select id='f-sev' aria-label='Gravedad'><option value=''>Todas las gravedades</option>{sev_options}</select>"
                 f"<select id='f-area' aria-label='Área'><option value=''>Todas las áreas</option>{area_options}</select>"
                 "<label><input type='checkbox' id='f-info' checked> Ocultar informativas</label>"
                 "<span id='f-count' class='muted' aria-live='polite'></span></div>")
    for area in AREA_ORDER:
        area_groups = [g for g in groups if g["area"] == area]
        if not area_groups:
            continue
        parts.append(f"<div class='area' data-area='{area}'><h3>{esc(AREAS[area][0])} "
                     f"<span class='muted'>({num(len(area_groups))})</span></h3><p class='muted'>{esc(AREAS[area][1])}</p>")
        parts += [_group_block(g) for g in area_groups]
        parts.append("</div>")
    discarded = [f for f in findings if not is_active(f) and not f.get("duplicate_of")]
    if discarded:
        rows = "".join(f"<tr><td>{esc(STATUS_LABEL[f['status']])}</td><td>{esc(f['title'])}</td>"
                       f"<td>{esc(f.get('triage_reason'))}</td><td><code>{esc(f['id'])}</code></td></tr>" for f in discarded)
        parts.append(f"<details><summary>Descartados por una persona ({num(len(discarded))})</summary><div class='table-wrap'>"
                     f"<table><thead><tr><th>Decisión</th><th>Problema</th><th>Motivo</th><th>Id</th></tr></thead>"
                     f"<tbody>{rows}</tbody></table></div></details>")
    parts.append("</section>")

    parts.append("<section id='no-revisado'><h2>Qué no se ha revisado</h2><p>Un informe sin problemas no significa que no "
                 "los haya: esto es lo que quedó fuera o no se pudo completar.</p><ul class='gaps'>"
                 + "".join(f"<li><strong>{esc(t)}</strong>" + (f"<br><span class='muted'>{esc(d)}</span>" if d else "") + "</li>"
                           for t, d in gaps) + "</ul></section>")
    parts.append(_scope_section(meta))
    parts.append("<section id='glosario'><h2>Glosario</h2><dl class='glossary'>"
                 + "".join(f"<dt>{esc(t)}</dt><dd>{esc(d)}</dd>" for t, d in GLOSSARY) + "</dl></section>")
    parts.append(f"<footer>Generado por Clavis Argenta {esc(VERSION)} · {esc(fmt_date(meta.get('finished')))}</footer>")
    parts.append(f"</main></div><script>{JS}</script></body></html>")
    return "\n".join(parts)
