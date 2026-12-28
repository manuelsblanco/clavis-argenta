#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pin() {
  python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))[sys.argv[2]])' \
    "$project_dir/clavis/pins.json" "$1"
}
zap_image="$(pin zap_image)"
semgrep_version="$(pin semgrep)"

source /etc/os-release
case "$ID" in
  kali)
    sudo apt update
    sudo apt install -y nmap trivy zaproxy pipx podman gitleaks dnsutils openssl git
    ;;
  ubuntu)
    sudo apt update
    sudo apt install -y nmap podman pipx wget gnupg ca-certificates gitleaks bind9-dnsutils openssl git
    if ! command -v zaproxy >/dev/null 2>&1; then
      sudo snap install zaproxy
    fi
    if ! command -v trivy >/dev/null 2>&1; then
      temp_dir="$(mktemp -d)"
      trap 'rm -rf "$temp_dir"' EXIT
      wget -qO "$temp_dir/trivy-public.key" https://aquasecurity.github.io/trivy-repo/deb/public.key
      gpg --dearmor < "$temp_dir/trivy-public.key" > "$temp_dir/trivy.gpg"
      sudo install -m 0644 "$temp_dir/trivy.gpg" /usr/share/keyrings/trivy.gpg
      printf '%s\n' 'deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main' | sudo tee /etc/apt/sources.list.d/trivy.list >/dev/null
      sudo apt update
      sudo apt install -y trivy
    fi
    ;;
  *)
    printf 'Distribución no admitida: %s\n' "$ID" >&2
    exit 1
    ;;
esac

if command -v semgrep >/dev/null 2>&1 && pipx list --short 2>/dev/null | grep -q '^semgrep '; then
  pipx install --force "semgrep==$semgrep_version"
elif ! command -v semgrep >/dev/null 2>&1; then
  pipx install "semgrep==$semgrep_version"
else
  printf 'Semgrep ya está instalado fuera de pipx; la versión fijada es %s.\n' "$semgrep_version"
fi
podman pull "$zap_image"
printf '\nHerramientas instaladas. Comprueba el resultado con: clavis doctor\n'
