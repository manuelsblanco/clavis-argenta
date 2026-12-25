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

"$project_dir/clavis_argenta.py" install --execute
