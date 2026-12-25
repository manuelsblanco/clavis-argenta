#!/usr/bin/env bash
set -euo pipefail

source /etc/os-release
case "$ID" in
  kali)
    sudo apt update
    sudo apt install -y nmap trivy zaproxy pipx podman
    ;;
  ubuntu)
    sudo apt update
    sudo apt install -y nmap podman pipx wget gnupg ca-certificates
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

if ! command -v semgrep >/dev/null 2>&1; then
  pipx install semgrep
fi
podman pull ghcr.io/zaproxy/zaproxy:stable
printf '\nHerramientas instaladas. Comprueba el resultado con: clavis doctor\n'
