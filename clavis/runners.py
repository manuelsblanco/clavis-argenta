"""Plan checks inside the authorized scope, run them and keep an audit trail."""

import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import VERSION
from .dnscheck import check_domain
from .enrich import cache_dir_for, enrich_exploitability
from .parsers import nmap_unreachable_note, parse_output, sbom_components, zap_failures
from .history import load_triage
from .report import write_report
from .scope import evaluate_domain, evaluate_host, scope_digest
from .webcheck import check_web

PINS = json.loads((Path(__file__).with_name("pins.json")).read_text(encoding="utf-8"))
ZAP_IMAGE = PINS["zap_image"]
SEMGREP_CONFIGS = ("p/owasp-top-ten", "p/secrets")
TOOLS = ("nmap", "semgrep", "trivy", "podman", "gitleaks", "dig")
PROFILES = {
    "quiet": {"nmap_top_ports": 20, "nmap_max_rate": 2, "nmap_versions": False, "zap_minutes": 1},
    "balanced": {"nmap_top_ports": 100, "nmap_max_rate": 10, "nmap_versions": True, "zap_minutes": 3},
}
DEFAULT_TIMEOUTS = {"web_headers": 60, "tls_ciphers": 300, "zap": 900, "nmap": 300, "semgrep": 600,
                    "trivy": 600, "sbom": 900, "gitleaks": 900, "trivy_image": 1200, "dns": 120}
BUILTIN_COMMANDS = {
    "web_headers": "Python: GET y HEAD a la raíz sin seguir redirecciones, security.txt y handshake TLS",
    "dns": "dig: MX, TXT (SPF), TXT _dmarc, CAA y DS contra el resolvedor local",
}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _family(ip):
    return ["-6"] if ipaddress.ip_address(ip).version == 6 else []


def zap_task(url, verdict, profile, auth):
    # Inside its container "localhost" is the container itself: share the host network for loopback targets.
    network = ["--network=host"] if all(ipaddress.ip_address(ip).is_loopback for ip in verdict["ips"]) else []
    env, env_flags = {}, []
    if auth:
        # Only variable names go on the command line (and into the audit log); podman copies the values from
        # the environment of the process, so the token never appears in reports.
        env = {"ZAP_AUTH_HEADER": auth.get("header", "Authorization"),
               "ZAP_AUTH_HEADER_SITE": urlsplit(url).hostname, "ZAP_AUTH_HEADER_VALUE": {"from_env": auth["env"]}}
        for name in env:
            env_flags += ["-e", name]
    return {"kind": "zap", "target": url, "asset": url, "env": env, "authenticated": bool(auth), "command": [
        "podman", "run", "--rm", *network, "--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}",
        "--workdir", "/zap/wrk", "-e", "HOME=/zap/wrk", *env_flags, "-v", "{output_dir}:/zap/wrk:rw",
        ZAP_IMAGE, "zap-baseline.py", "-t", url, "-m", str(profile["zap_minutes"]),
        "-J", "zap.json", "-r", "zap.html"]}


def plan_tasks(data, zap=False, resolver=socket.getaddrinfo):
    """Return (tasks, verdicts). Targets whose resolution is out of scope get no task."""
    profile = PROFILES[data["profile"]]
    tasks, verdicts = [], []
    for url in data["web"]:
        parsed = urlsplit(url)
        verdict = evaluate_host(parsed.hostname, data, resolver)
        verdict["target"] = url
        verdicts.append(verdict)
        if not verdict["allowed"]:
            continue
        tasks.append({"kind": "web_headers", "target": url, "asset": url, "command": None,
                      "ca_file": data["tls_ca_file"]})
        port = str(parsed.port or 443)
        for ip in verdict["ips"]:
            tasks.append({"kind": "tls_ciphers", "target": f"{url} ({ip})", "asset": url, "command": [
                "nmap", *_family(ip), "-sT", "-Pn", "-p", port, "--script", "ssl-enum-ciphers",
                "--script-args", f"tls.servername={parsed.hostname}", "-oX", "tls.xml", ip]})
        if zap:
            tasks.append(zap_task(url, verdict, profile, data["web_auth"].get(url)))
    for host in data["servers"]:
        verdict = evaluate_host(host, data, resolver)
        verdict["target"] = host
        verdicts.append(verdict)
        if not verdict["allowed"]:
            continue
        # Scan the validated IPs, not the name, so a later DNS change cannot move the scan out of scope.
        versions = ["-sV", "--version-light"] if profile["nmap_versions"] else []
        for ip in verdict["ips"]:
            tasks.append({"kind": "nmap", "target": ip, "asset": host, "command": [
                "nmap", *_family(ip), "-sT", "-Pn", *versions, "--top-ports", str(profile["nmap_top_ports"]),
                "--max-rate", str(profile["nmap_max_rate"]), "--max-retries", "1", "-oX", "nmap.xml", ip]})
    for domain in data["domains"]:
        verdict = evaluate_domain(domain, data)
        verdicts.append(verdict)
        if verdict["allowed"]:
            tasks.append({"kind": "dns", "target": domain, "asset": domain, "command": None, "requires": "dig"})
    for repo in data["repos"]:
        semgrep = ["semgrep", "scan", "--metrics=off"]
        for config in SEMGREP_CONFIGS:
            semgrep += ["--config", config]
        tasks.append({"kind": "semgrep", "target": repo, "asset": repo,
                      "command": semgrep + ["--json", "--output", "semgrep.json", repo]})
        tasks.append({"kind": "trivy", "target": repo, "asset": repo, "command": [
            "trivy", "fs", "--scanners", "vuln,misconfig,secret,license", "--format", "json",
            "--output", "trivy.json", repo]})
        tasks.append({"kind": "sbom", "target": repo, "asset": repo, "command": [
            "trivy", "fs", "--format", "cyclonedx", "--output", "sbom.cdx.json", repo]})
        gitleaks = {"kind": "gitleaks", "target": repo, "asset": repo, "command": [
            "gitleaks", "detect", "--source", repo, "--redact", "--no-banner", "--exit-code", "0",
            "--report-format", "json", "--report-path", "gitleaks.json"]}
        if not (Path(repo) / ".git").exists():
            gitleaks["skip_reason"] = "No es un repositorio Git: no hay historial que revisar"
        tasks.append(gitleaks)
    for image in data["images"]:
        tasks.append({"kind": "trivy_image", "target": image, "asset": image, "command": [
            "trivy", "image", "--scanners", "vuln,secret", "--format", "json", "--output", "trivy.json", image]})
    return tasks, verdicts


def required_tool(task):
    return task.get("requires") or (task["command"][0] if task["command"] else None)


def task_available(task):
    tool = required_tool(task)
    return tool is None or shutil.which(tool) is not None


def tool_versions():
    versions = {}
    for tool in TOOLS:
        if not shutil.which(tool):
            versions[tool] = None
            continue
        flag = "-v" if tool == "dig" else "--version"
        try:
            completed = subprocess.run([tool, flag], capture_output=True, text=True, timeout=20, check=False)
            lines = (completed.stdout or completed.stderr).strip().splitlines()
            versions[tool] = lines[0] if lines else "desconocida"
        except (OSError, subprocess.TimeoutExpired):
            versions[tool] = "desconocida"
    versions["zap_image"] = ZAP_IMAGE
    versions["python"] = ".".join(map(str, sys.version_info[:3]))
    return versions


def task_key(kind, target):
    return f"{kind}|{target}"


def _task_env(task):
    """Resolve the environment for a task; raise ValueError naming a missing variable (never its value)."""
    if not task.get("env"):
        return None
    env = dict(os.environ)
    for name, value in task["env"].items():
        if isinstance(value, dict):
            source = value["from_env"]
            if not os.environ.get(source):
                raise ValueError(f"Falta la variable de entorno {source} con la credencial de prueba")
            value = os.environ[source]
        env[name] = value
    return env


def _run_builtin(task, result):
    kind, target = task["kind"], task["target"]
    try:
        if kind == "web_headers":
            data, findings = check_web(target, ca_file=task.get("ca_file", ""))
        else:
            data, findings = check_domain(target)
        result.update({"state": "partial" if data.get("error") else "completed", "data": data, "findings": findings})
        if data.get("error"):
            result["detail"] = data["error"]
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        result.update({"state": "error", "detail": str(exc)})


def run_task(task, folder, timeout):
    kind, target = task["kind"], task["target"]
    result = {"type": kind, "target": target, "asset": task["asset"], "started": _now(),
              "command": task["command"] or BUILTIN_COMMANDS[kind], "findings": []}
    if task.get("authenticated"):
        result["authenticated"] = True
    if task.get("skip_reason"):
        result.update({"state": "skipped", "detail": task["skip_reason"]})
    elif not task_available(task):
        result.update({"state": "skipped", "detail": f"No está instalado {required_tool(task)}"})
    elif task["command"] is None:
        _run_builtin(task, result)
    else:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        command = [part.replace("{output_dir}", str(folder)) for part in task["command"]]
        result["command"] = command
        try:
            completed = subprocess.run(command, cwd=folder, capture_output=True, text=True,
                                       timeout=timeout, check=False, env=_task_env(task))
            (folder / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
            (folder / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
            state = "completed" if completed.returncode == 0 else "review"
            if kind == "zap" and "Automation plan failures:" in completed.stdout:
                state = "partial"
            result.update({"state": state, "exit_code": completed.returncode, "output": folder.name})
            findings, error = parse_output(kind, folder, task["asset"])
            result["findings"] = findings
            if kind == "sbom":
                result["data"] = {"components": sbom_components(folder), "file": f"{folder.name}/sbom.cdx.json"}
            if kind == "zap" and not (folder / "zap.json").exists():
                if findings:
                    result["parse_note"] = "ZAP no generó el JSON; se recuperaron las advertencias de stdout.txt."
                else:
                    result["state"] = "error"
                    reasons = zap_failures(completed.stdout)
                    result["parse_note"] = ("ZAP no produjo un informe: " + "; ".join(reasons) if reasons
                                            else "ZAP no produjo un informe; revisar stderr.txt.")
            if error:
                result["parse_note"] = error
            elif kind == "nmap" and nmap_unreachable_note(folder):
                result.update({"state": "partial", "detail": nmap_unreachable_note(folder)})
        except subprocess.TimeoutExpired:
            result.update({"state": "error", "detail": f"Tiempo máximo de {timeout} s agotado"})
        except (OSError, ValueError) as exc:
            result.update({"state": "error", "detail": str(exc)})
    for finding in result["findings"]:
        finding["task"] = task_key(kind, target)
    result["finished"] = _now()
    return result


def execute(tasks, data, verdicts, root, zap=False, retest_of=None, versions=None, offline=False):
    """Run the planned tasks into a new private report folder and return (folder, meta, results)."""
    os.umask(0o077)
    reports = Path(root) / "reports"
    reports.mkdir(mode=0o700, exist_ok=True)
    folder = reports / datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    folder.mkdir(mode=0o700, exist_ok=False)
    timeouts = {**DEFAULT_TIMEOUTS, **data["timeouts"]}
    meta = {
        "clavis_version": VERSION,
        "started": _now(),
        "operator": getpass.getuser(),
        "profile": data["profile"],
        "profile_settings": PROFILES[data["profile"]],
        "semgrep_configs": list(SEMGREP_CONFIGS),
        "zap_enabled": zap,
        "timeouts": timeouts,
        "scope": {"authorization": data["authorization"], "allowed_networks": data["allowed_networks"],
                  "never_touch": data["never_touch"], "digest": scope_digest(data)},
        "resolution": verdicts,
        "tool_versions": versions if versions is not None else tool_versions(),
    }
    if retest_of:
        meta["retest_of"] = retest_of
    results = []
    for index, task in enumerate(tasks, 1):
        print(f"[{index}/{len(tasks)}] {task['kind']}: {task['target']}")
        output = folder / f"{index:02d}-{task['kind']}-{safe_name(task['target'])}"
        results.append(run_task(task, output, timeouts[task["kind"]]))
    meta["enrichment"] = enrich_exploitability(results, cache_dir_for(root), offline=offline)
    meta["finished"] = _now()
    write_report(folder, meta, results, load_triage(root))
    write_audit(folder, meta, results, reports)
    return folder, meta, results


def write_audit(folder, meta, results, reports):
    entry = {
        "report": folder.name, "started": meta["started"], "finished": meta["finished"],
        "operator": meta["operator"], "clavis_version": meta["clavis_version"],
        "scope_digest": meta["scope"]["digest"], "authorization": meta["scope"]["authorization"],
        "retest_of": meta.get("retest_of"),
        "tasks": [{"type": r["type"], "target": r["target"], "state": r["state"],
                   "exit_code": r.get("exit_code"), "command": r["command"],
                   "started": r["started"], "finished": r["finished"]} for r in results],
    }
    (folder / "audit.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False), encoding="utf-8")
    with (reports / "audit.log").open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry, ensure_ascii=False) + "\n")


def safe_name(value):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")[:60] or "target"
