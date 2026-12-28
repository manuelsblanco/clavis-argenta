#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -d "$HOME/.local/bin"
if [[ -e "$HOME/.local/bin/clavis" && ! -L "$HOME/.local/bin/clavis" ]]; then
  printf 'Ya existe un archivo distinto en %s/.local/bin/clavis.\n' "$HOME" >&2
  exit 1
fi
ln -sfn "$project_dir/clavis_argenta.py" "$HOME/.local/bin/clavis"
printf 'Comando instalado en %s/.local/bin/clavis\n' "$HOME"

if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
  printf 'Añade %s/.local/bin a PATH para usar clavis desde cualquier carpeta.\n' "$HOME"
fi

install_deps=false
if [[ "${1:-}" == "--with-deps" ]]; then
  install_deps=true
elif [[ -t 0 ]]; then
  read -r -p '¿Instalar ahora las herramientas externas con sudo (Nmap, Trivy, ZAP, Semgrep, Podman)? [s/N]: ' answer
  [[ "${answer,,}" =~ ^(s|si|sí)$ ]] && install_deps=true
fi

if [[ "$install_deps" == true ]]; then
  "$project_dir/clavis_argenta.py" install --execute
else
  printf 'Herramientas externas sin instalar. Cuando quieras: clavis install --execute\n'
fi
