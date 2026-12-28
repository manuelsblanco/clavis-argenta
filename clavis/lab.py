"""Local practice lab: OWASP Juice Shop behind a TLS proxy, reachable only on 127.0.0.1.

Juice Shop is deliberately vulnerable. The pod publishes a single port bound to the loopback
interface, so nothing else on the network can reach it.
"""

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from datetime import date, timedelta
from pathlib import Path

from .webcheck import make_context

POD = "clavis-lab"
PINS = json.loads(Path(__file__).with_name("pins.json").read_text(encoding="utf-8"))
JUICE_REPO = "https://github.com/juice-shop/juice-shop.git"
CADDYFILE = """{
\tadmin off
\tauto_https disable_redirects
\tdefault_sni localhost
}
https://localhost:8443 {
\ttls /certs/cert.pem /certs/key.pem
\treverse_proxy 127.0.0.1:3000
}
"""


def lab_dir(root):
    return Path(root) / "lab"


def _run(command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


def _missing_tools(with_source):
    needed = ["podman", "openssl"] + (["git"] if with_source else [])
    return [tool for tool in needed if not shutil.which(tool)]


def make_pki(pki, days=7):
    """A throwaway CA and a localhost certificate (ECDSA P-256), valid for `days`."""
    pki.mkdir(mode=0o700, parents=True, exist_ok=True)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    _run(["openssl", "req", "-x509", "-new", *ec, "-keyout", str(pki / "ca.key"), "-out", str(pki / "ca.pem"),
          "-days", str(days), "-subj", "/CN=Clavis Lab CA",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    _run(["openssl", "req", "-new", *ec, "-keyout", str(pki / "key.pem"), "-out", str(pki / "leaf.csr"),
          "-subj", "/CN=localhost"])
    (pki / "leaf.ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                                  "basicConstraints=CA:FALSE\n", encoding="utf-8")
    _run(["openssl", "x509", "-req", "-in", str(pki / "leaf.csr"), "-CA", str(pki / "ca.pem"),
          "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-out", str(pki / "cert.pem"),
          "-days", str(days), "-extfile", str(pki / "leaf.ext")])
    for name in ("ca.key", "key.pem"):
        os.chmod(pki / name, 0o600)


def wait_until_ready(url, ca_file, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5, context=make_context(ca_file)) as response:
                if response.status == 200:
                    return True
        except (OSError, urllib.error.URLError):
            time.sleep(2)
    return False


def lab_targets(folder, port, with_source, today=None):
    today = today or date.today()
    return {
        "authorization": {"owner": "Laboratorio local", "reference": "LAB-JUICE-SHOP",
                          "expires": (today + timedelta(days=7)).isoformat()},
        "allowed_networks": ["127.0.0.0/8", "::1/128"],
        "never_touch": [],
        "profile": "balanced",
        "timeouts": {"zap": 1200, "semgrep": 1500, "trivy": 1500, "trivy_image": 1500},
        "tls_ca_file": str(folder / "pki" / "ca.pem"),
        "web_auth": {},
        "web": [f"https://localhost:{port}"],
        "servers": ["127.0.0.1"],
        "repos": [str(folder / "juice-src")] if with_source else [],
        "domains": [],
        "images": [PINS["juice_shop_image"]],
    }


def lab_up(root, port=8443, with_source=False):
    missing = _missing_tools(with_source)
    if missing:
        raise OSError("Faltan herramientas para el laboratorio: " + ", ".join(missing))
    folder = lab_dir(root)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    make_pki(folder / "pki")
    (folder / "Caddyfile").write_text(CADDYFILE, encoding="utf-8")
    subprocess.run(["podman", "pod", "rm", "-f", POD], capture_output=True, check=False)
    print("Descargando imágenes fijadas (la primera vez puede tardar)…")
    for image in (PINS["juice_shop_image"], PINS["caddy_image"]):
        _run(["podman", "pull", "-q", image], timeout=1800)
    _run(["podman", "pod", "create", "--name", POD, "-p", f"127.0.0.1:{port}:8443"])
    _run(["podman", "run", "-d", "--pod", POD, "--name", f"{POD}-juice", PINS["juice_shop_image"]])
    _run(["podman", "run", "-d", "--pod", POD, "--name", f"{POD}-caddy",
          "-v", f"{folder / 'Caddyfile'}:/etc/caddy/Caddyfile:ro,Z", "-v", f"{folder / 'pki'}:/certs:ro,Z",
          PINS["caddy_image"]])
    if with_source and not (folder / "juice-src").exists():
        print("Clonando el código de Juice Shop…")
        _run(["git", "clone", "-q", "--depth", "1", JUICE_REPO, str(folder / "juice-src")], timeout=600)
    url = f"https://localhost:{port}"
    if not wait_until_ready(url + "/", str(folder / "pki" / "ca.pem")):
        raise OSError(f"Juice Shop no respondió en {url}; revisa `podman logs {POD}-juice`")
    config = folder / "targets.json"
    fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(lab_targets(folder, port, with_source), indent=2, ensure_ascii=False) + "\n")
    return url, config


def lab_down(root, purge=False):
    subprocess.run(["podman", "pod", "rm", "-f", POD], capture_output=True, check=False)
    if purge and lab_dir(root).exists():
        shutil.rmtree(lab_dir(root))


def lab_status(root):
    running = subprocess.run(["podman", "pod", "exists", POD], capture_output=True, check=False).returncode == 0
    config = lab_dir(root) / "targets.json"
    return running, config if config.exists() else None
