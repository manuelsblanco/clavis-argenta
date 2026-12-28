"""Command-line interface and interactive menu."""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import VERSION
from .assist import DEFAULT_LIMIT, DEFAULT_MODEL, build_payload, request_suggestions, save_suggestions
from .discover import CRT_URL, discover
from .exports import findings_csv, history
from .lab import lab_down, lab_status, lab_up
from .enrich import cache_dir_for, correlate, is_counted, prioritize
from .findings import SEVERITIES, STATUSES, all_findings, severity_at_least
from .history import (COVERED_STATES, NONDETERMINISTIC_SOURCES, absent_in_previous_retests, diff_results,
                      find_finding, load_triage, set_triage)
from .report import STATUS_LABEL, apply_triage, load_report, rebuild_report
from .runners import TOOLS, ZAP_IMAGE, execute, plan_tasks, task_available, tool_versions
from .scope import ScopeError, check_authorization, load_targets, template, validate_targets



def default_root():
    """Where targets, triage and reports live: CLAVIS_HOME, the repo checkout, or the user data dir."""
    if os.environ.get("CLAVIS_HOME"):
        return Path(os.environ["CLAVIS_HOME"]).expanduser()
    checkout = Path(__file__).resolve().parent.parent
    if (checkout / "clavis_argenta.py").exists():
        return checkout
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "clavis-argenta"

EXIT_FINDINGS = 3
EXIT_ERROR = 2
YES = ("s", "si", "sí")


class Context:
    def __init__(self, root=None, resolver=None, today=None, config=None):
        self.root = Path(root or default_root())
        self.resolver = resolver or socket.getaddrinfo
        self.today = today
        self._config = Path(config).expanduser().resolve() if config else None

    @property
    def config(self):
        return self._config or self.root / "targets.json"


def write_config(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def show_plan(tasks, verdicts):
    for verdict in verdicts:
        if verdict["allowed"]:
            print(f"alcance OK   {verdict['target']} → {', '.join(verdict['ips'])}")
        else:
            print(f"FUERA DE ALCANCE {verdict['target']}: {verdict['reason']}")
    for task in tasks:
        available = "integrado" if task["command"] is None else ("disponible" if task_available(task) else "ausente")
        print(f"{task['kind']}: {task['target']} [{available}]")
    if not tasks and not verdicts:
        print("No hay objetivos en targets.json")


def authorization_status(ctx, data):
    try:
        expires = check_authorization(data, ctx.today)
        return f"Autorización vigente hasta {expires.isoformat()} ({data['authorization']['reference']})"
    except ScopeError as exc:
        return f"Aviso: {exc}"


def gate(ctx, data, verdicts):
    """Refuse to execute without a valid authorization or with any target out of scope."""
    check_authorization(data, ctx.today)
    blocked = [v for v in verdicts if not v["allowed"]]
    if blocked:
        raise ScopeError("Hay objetivos fuera de alcance; corrige targets.json antes de ejecutar: "
                         + "; ".join(f"{v['target']} ({v['reason']})" for v in blocked))


def fail_on_code(results, threshold):
    if not threshold:
        return 0
    hits = [f for f in all_findings(results) if is_counted(f) and severity_at_least(f["severity"], threshold)]
    if hits:
        print(f"{len(hits)} hallazgos activos de severidad {threshold} o superior (--fail-on).")
        return EXIT_FINDINGS
    return 0


def cmd_init(ctx, args):
    if ctx.config.exists():
        print(f"Ya existe {ctx.config}; no se modificó")
    else:
        write_config(ctx.config, template())
        print(f"Creado {ctx.config}. Completa authorization y allowed_networks antes de ejecutar.")
    return 0


def cmd_doctor(ctx, args):
    for tool, version in tool_versions().items():
        if tool in TOOLS:
            print(f"{tool}: {version or 'ausente'}")
    if shutil.which("podman"):
        present = subprocess.run(["podman", "image", "exists", ZAP_IMAGE], check=False).returncode == 0
        print(f"imagen ZAP fijada: {'descargada' if present else 'ausente (clavis install --execute)'}")
    if ctx.config.exists():
        print(authorization_status(ctx, load_targets(ctx.config)))
    return 0


def cmd_install(ctx, args):
    release = Path("/etc/os-release")
    distro = ""
    if release.exists():
        for line in release.read_text(encoding="utf-8").lower().splitlines():
            if line.startswith("id="):
                distro = line.partition("=")[2].strip('"')
    if distro not in ("kali", "ubuntu"):
        print("La instalación automática admite Kali Linux y Ubuntu.")
        return 1
    installer = ctx.root / "install-deps.sh"
    print(f"Instalador para {distro}: {installer}")
    print("Instala Nmap, Trivy, ZAP, Semgrep (versión fijada), Podman y la imagen fijada de ZAP Baseline. Necesita sudo.")
    if not args.execute:
        print("Ejecuta `clavis install --execute` para instalar estas dependencias.")
        return 0
    return subprocess.run([str(installer)], check=False).returncode


def cmd_plan(ctx, args):
    data = load_targets(ctx.config)
    tasks, verdicts = plan_tasks(data, args.zap, ctx.resolver)
    show_plan(tasks, verdicts)
    print(f"Perfil: {data['profile']}. {authorization_status(ctx, data)}")
    return 0


def cmd_run(ctx, args):
    data = load_targets(ctx.config)
    tasks, verdicts = plan_tasks(data, args.zap, ctx.resolver)
    if not args.execute:
        show_plan(tasks, verdicts)
        print(authorization_status(ctx, data))
        print("Añade --execute para iniciar las comprobaciones")
        return 0
    if not tasks and not verdicts:
        print("No hay objetivos en targets.json")
        return 0
    gate(ctx, data, verdicts)
    folder, _, results = execute(tasks, data, verdicts, ctx.root, zap=args.zap, offline=args.offline)
    print(f"Informe: {folder / 'summary.html'}")
    return fail_on_code(results, args.fail_on)


def cmd_render(ctx, args):
    folder = args.report.resolve()
    rebuild_report(folder, load_triage(ctx.root), cache_dir_for(ctx.root), offline=args.offline)
    print(f"Informe HTML: {folder / 'summary.html'}")
    return 0


def cmd_findings(ctx, args):
    _, results = load_report(args.report)
    apply_triage(results, load_triage(ctx.root))
    correlate(results)
    prioritize(results)
    ordered = sorted(all_findings(results), key=lambda f: -f.get("priority", 0))
    for finding in ordered:
        if severity_at_least(finding["severity"], args.min_severity):
            duplicate = f"  (duplicado de {finding['duplicate_of']})" if finding.get("duplicate_of") else ""
            print(f"{finding['id']}  {finding.get('priority', 0):>3}  {finding['severity']:<8} "
                  f"{STATUS_LABEL[finding['status']]:<16} {finding['title']}  [{finding['asset']}]{duplicate}")
    return 0


def cmd_triage(ctx, args):
    set_triage(ctx.root, args.id, args.status, args.reason)
    print(f"Triaje guardado para {args.id}: {args.status}. Ejecuta `clavis render <informe>` para actualizar un informe existente.")
    return 0


def cmd_diff(ctx, args):
    _, old = load_report(args.old)
    _, new = load_report(args.new)
    result = diff_results(old, new)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    labels = {"new": "Nuevos", "fixed": "Corregidos",
              "probably_fixed": "Probablemente corregidos (fuente no determinista; repite para confirmar)",
              "persistent": "Persisten",
              "not_retested": "Sin reprobar (la comprobación no terminó en el informe nuevo)"}
    for key, label in labels.items():
        print(f"\n{label}: {len(result[key])}")
        for finding in result[key]:
            print(f"  {finding['id']}  {finding['severity']:<8} {finding['title']}  [{finding['asset']}]")
    return 0


def cmd_retest(ctx, args):
    report = args.report.resolve()
    _, results = load_report(report)
    item, finding = find_finding(results, args.id)
    data = load_targets(ctx.config)
    tasks, verdicts = plan_tasks(data, zap=item["type"] == "zap", resolver=ctx.resolver)
    matching = [t for t in tasks if t["kind"] == item["type"] and t["target"] == item["target"]]
    relevant = [v for v in verdicts if v["target"] in (item["target"], item.get("asset"))]
    if not matching:
        raise ScopeError("Esa comprobación ya no está dentro del alcance actual de targets.json")
    print(f"Reprueba de {finding['id']} ({finding['title']}): se repetirá {item['type']} sobre {item['target']}.")
    if not args.execute:
        show_plan(matching, relevant)
        print("Añade --execute para lanzar la reprueba")
        return 0
    gate(ctx, data, relevant)
    folder, _, new_results = execute(matching, data, relevant, ctx.root, zap=item["type"] == "zap",
                                     retest_of={"report": report.name, "finding": finding["id"]}, offline=args.offline)
    still = any(f["id"] == finding["id"] for f in all_findings(new_results))
    if still:
        print("PERSISTE: el hallazgo vuelve a aparecer.")
    elif not all(r["state"] in COVERED_STATES for r in new_results):
        print("SIN CONCLUSIÓN: la comprobación no terminó; revisa el informe.")
    elif finding["source"] in NONDETERMINISTIC_SOURCES and \
            not absent_in_previous_retests(ctx.root / "reports", finding["id"], folder):
        print("PROBABLEMENTE CORREGIDO: ZAP no recorre siempre las mismas páginas; "
              "repite la reprueba para confirmarlo.")
    else:
        print("CORREGIDO: la comprobación terminó y el hallazgo ya no aparece.")
    print(f"Informe: {folder / 'summary.html'}")
    return fail_on_code(new_results, args.fail_on)


def cmd_lab(ctx, args):
    if args.lab_action == "up":
        print("Juice Shop es deliberadamente vulnerable: solo se publica en 127.0.0.1.")
        url, config = lab_up(ctx.root, port=args.port, with_source=args.with_source)
        print(f"Laboratorio listo en {url}\nObjetivos: {config}\n"
              f"Prueba: clavis --config {config} run --execute --zap")
    elif args.lab_action == "down":
        lab_down(ctx.root, purge=args.purge)
        print("Laboratorio detenido" + (" y borrado." if args.purge else "."))
    else:
        running, config = lab_status(ctx.root)
        print(f"Laboratorio: {'en marcha' if running else 'parado'}" + (f"\nObjetivos: {config}" if config else ""))
    return 0


def cmd_discover(ctx, args):
    data = load_targets(ctx.config)
    if not args.execute:
        print(f"Se consultará {CRT_URL} (servicio público) enviando solo el dominio «{args.domain}».\n"
              "No se modificará el alcance. Añade --execute para continuar.")
        return 0
    rows = discover(args.domain, data, resolver=ctx.resolver)
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    for row in rows:
        print(f"{row['name']:<45} {', '.join(row['ips']) or '—':<32} {row['status']}")
    print(f"\n{len(rows)} nombres. Revisa y añade a mano a targets.json solo lo que tengas autorizado.")
    return 0


def cmd_export(ctx, args):
    folder = args.report.resolve()
    _, results = load_report(folder)
    apply_triage(results, load_triage(ctx.root))
    output = args.output or folder / "findings.csv"
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
        handle.write(findings_csv(results))
    print(f"CSV: {output}")
    return 0


def cmd_history(ctx, args):
    runs, mttr = history(ctx.root / "reports")
    if args.json:
        print(json.dumps({"runs": [{k: v for k, v in run.items() if k != "results"} for run in runs],
                          "mean_days_to_fix": {s: {"days": d, "fixed": n} for s, (d, n) in mttr.items()}},
                         indent=2, ensure_ascii=False))
        return 0
    print(f"{'Informe':<28} {'Alcance':<13} " + " ".join(f"{s[:4]:>5}" for s in SEVERITIES))
    for run in runs:
        print(f"{run['report']:<28} {run['scope']:<13} " + " ".join(f"{run['counts'].get(s, 0):>5}" for s in SEVERITIES))
    if mttr:
        print("\nTiempo medio hasta corregir:")
        for severity, (days, fixed) in mttr.items():
            print(f"  {severity:<8} {days} días ({fixed} corregidos)")
    return 0


def cmd_assist(ctx, args):
    folder = args.report.resolve()
    _, results = load_report(folder)
    apply_triage(results, load_triage(ctx.root))
    data = load_targets(ctx.config) if ctx.config.exists() else {}
    payload = build_payload(results, data, args.limit)
    if not payload:
        print("No hay hallazgos pendientes de triaje que se puedan enviar.")
        return 0
    if not args.execute:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        print(f"\nSimulación: esto es exactamente lo que se enviaría a la API de Claude ({args.model}); "
              "los hallazgos de secretos no se envían nunca.\nAñade --execute para enviarlo. "
              "Las sugerencias no cambian el estado de ningún hallazgo.")
        return 0
    result = request_suggestions(payload, args.model)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    path = save_suggestions(folder, result, now)
    rebuild_report(folder, load_triage(ctx.root))
    print(f"{len(result['suggestions'])} sugerencias guardadas en {path} (modelo {result['model']}).\n"
          f"Informe actualizado: {folder / 'summary.html'}. Decide tú con `clavis triage`.")
    return 0


def _ask_list(prompt, current):
    raw = input(f"{prompt} (separados por comas; Intro mantiene {', '.join(current) or 'vacío'}): ").strip()
    return current if not raw else [part.strip() for part in raw.split(",") if part.strip()]


def edit_authorization(ctx, current):
    auth = dict(current["authorization"])
    for field, label in (("owner", "Responsable del activo"), ("reference", "Referencia del permiso"),
                         ("expires", "Caducidad (AAAA-MM-DD)")):
        value = input(f"{label} [{auth.get(field, '')}]: ").strip()
        if value:
            auth[field] = value
    current["authorization"] = auth
    current["allowed_networks"] = _ask_list("Redes autorizadas (IP o CIDR)", current["allowed_networks"])
    current["never_touch"] = _ask_list("Nunca tocar (IP, CIDR o host)", current["never_touch"])
    validate_targets(current)
    write_config(ctx.config, current)
    print("Alcance guardado. " + authorization_status(ctx, current))


def interactive_menu(ctx):
    if not ctx.config.exists():
        write_config(ctx.config, template())
    print(f"Clavis Argenta {VERSION} — ¿qué quieres revisar?")
    while True:
        print("\n1) Aplicación web\n2) Servidor\n3) Repositorio de código\n4) Autorización y alcance"
              "\n5) Ver objetivos y plan\n6) Herramientas instaladas\n0) Salir")
        choice = input("Opción: ").strip()
        try:
            if choice == "0":
                return 0
            if choice == "4":
                edit_authorization(ctx, load_targets(ctx.config))
                continue
            if choice == "5":
                cmd_plan(ctx, argparse.Namespace(zap=False))
                continue
            if choice == "6":
                cmd_doctor(ctx, argparse.Namespace())
                continue
            if choice not in ("1", "2", "3"):
                print("Elige una opción del menú.")
                continue
            kind = {"1": "web", "2": "servers", "3": "repos"}[choice]
            label = {"web": "URL HTTPS (sin ruta)", "servers": "IP o nombre del servidor",
                     "repos": "Ruta del repositorio local"}[kind]
            target = input(f"{label}: ").strip()
            if kind == "repos" and target:
                target = str(Path(target).expanduser().resolve())
            if not target:
                print("No se añadió ningún objetivo.")
                continue
            current = load_targets(ctx.config)
            if target in current[kind]:
                print("El objetivo ya estaba guardado.")
            else:
                current[kind].append(target)
                validate_targets(current)
                write_config(ctx.config, current)
                print("Objetivo guardado.")
            selected = {**current, "web": [], "servers": [], "repos": []}
            selected[kind] = [target]
            use_zap = kind == "web" and input("¿Incluir ZAP Baseline? [s/N]: ").strip().lower() in YES
            tasks, verdicts = plan_tasks(selected, use_zap, ctx.resolver)
            show_plan(tasks, verdicts)
            if input("¿Ejecutar esta revisión ahora? [s/N]: ").strip().lower() in YES:
                gate(ctx, selected, verdicts)
                folder, _, _ = execute(tasks, selected, verdicts, ctx.root, zap=use_zap)
                print(f"Informe: {folder / 'summary.html'}")
        except (ValueError, OSError) as exc:
            print(f"No se pudo completar: {exc}")


def build_parser():
    parser = argparse.ArgumentParser(prog="clavis", description="Revisión controlada de activos propios")
    parser.add_argument("--version", action="version", version=f"Clavis Argenta {VERSION}")
    parser.add_argument("--config", type=Path, help="Fichero de objetivos (por defecto, targets.json junto a Clavis)")
    sub = parser.add_subparsers(dest="action")
    sub.add_parser("init", help="Crear targets.json")
    sub.add_parser("doctor", help="Comprobar herramientas, imagen ZAP y autorización")
    install = sub.add_parser("install", help="Preparar herramientas en Kali Linux o Ubuntu")
    install.add_argument("--execute", action="store_true")
    plan = sub.add_parser("plan", help="Mostrar alcance resuelto y comprobaciones previstas")
    plan.add_argument("--zap", action="store_true")
    run = sub.add_parser("run", help="Ejecutar las comprobaciones (requiere --execute)")
    run.add_argument("--execute", action="store_true")
    run.add_argument("--zap", action="store_true")
    run.add_argument("--fail-on", choices=SEVERITIES, help="Salir con código 3 si hay hallazgos activos de esta severidad o mayor")
    run.add_argument("--offline", action="store_true", help="No consultar CISA KEV ni EPSS para priorizar")
    render = sub.add_parser("render", help="Regenerar un informe existente")
    render.add_argument("report", type=Path)
    render.add_argument("--offline", action="store_true", help="No actualizar CISA KEV ni EPSS (usa la caché si existe)")
    findings = sub.add_parser("findings", help="Listar los hallazgos de un informe con su id")
    findings.add_argument("report", type=Path)
    findings.add_argument("--min-severity", choices=SEVERITIES, default="info")
    triage = sub.add_parser("triage", help="Registrar la decisión sobre un hallazgo")
    triage.add_argument("id")
    triage.add_argument("--status", required=True, choices=STATUSES)
    triage.add_argument("--reason", default="")
    diff = sub.add_parser("diff", help="Comparar dos informes: nuevos, corregidos y persistentes")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)
    diff.add_argument("--json", action="store_true")
    retest = sub.add_parser("retest", help="Repetir la comprobación que produjo un hallazgo")
    retest.add_argument("report", type=Path)
    retest.add_argument("id")
    retest.add_argument("--execute", action="store_true")
    retest.add_argument("--fail-on", choices=SEVERITIES)
    retest.add_argument("--offline", action="store_true")
    lab = sub.add_parser("lab", help="Laboratorio local con OWASP Juice Shop (solo 127.0.0.1)")
    lab_sub = lab.add_subparsers(dest="lab_action", required=True)
    lab_up_parser = lab_sub.add_parser("up", help="Arrancar el laboratorio y crear lab/targets.json")
    lab_up_parser.add_argument("--port", type=int, default=8443)
    lab_up_parser.add_argument("--with-source", action="store_true", help="Clonar también el código para Semgrep/Trivy")
    lab_down_parser = lab_sub.add_parser("down", help="Parar el laboratorio")
    lab_down_parser.add_argument("--purge", action="store_true", help="Borrar también lab/ (certificados, código)")
    lab_sub.add_parser("status", help="Ver si el laboratorio está en marcha")
    disc = sub.add_parser("discover", help="Proponer subdominios a partir de Certificate Transparency (crt.sh)")
    disc.add_argument("domain")
    disc.add_argument("--execute", action="store_true")
    disc.add_argument("--json", action="store_true")
    export = sub.add_parser("export", help="Exportar los hallazgos de un informe a CSV")
    export.add_argument("report", type=Path)
    export.add_argument("--format", choices=("csv",), default="csv")
    export.add_argument("--output", type=Path)
    hist = sub.add_parser("history", help="Evolución entre análisis y tiempo medio hasta corregir")
    hist.add_argument("--json", action="store_true")
    assist = sub.add_parser("assist", help="Sugerencias de triaje con IA (opcional; simulación por defecto)")
    assist.add_argument("report", type=Path)
    assist.add_argument("--execute", action="store_true", help="Enviar de verdad los datos redactados a la API de Claude")
    assist.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    assist.add_argument("--model", default=DEFAULT_MODEL)
    return parser


COMMANDS = {"init": cmd_init, "doctor": cmd_doctor, "install": cmd_install, "plan": cmd_plan, "run": cmd_run,
            "render": cmd_render, "findings": cmd_findings, "triage": cmd_triage, "diff": cmd_diff,
            "retest": cmd_retest, "lab": cmd_lab, "discover": cmd_discover, "export": cmd_export,
            "history": cmd_history, "assist": cmd_assist}


def main(argv=None, root=None, resolver=None, today=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    ctx = Context(root, resolver, today, args.config)
    ctx.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.action is None:
        if sys.stdin.isatty():
            try:
                return interactive_menu(ctx)
            except (EOFError, KeyboardInterrupt):
                print("\nSaliendo de Clavis Argenta.")
                return 0
        parser.print_help()
        return 0
    try:
        return COMMANDS[args.action](ctx, args)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
