#!/usr/bin/env bash
# Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
# Mazetrix Community Edition — Production Linux Installer / Uninstaller (systemd)
#
# Usage:
#   sudo ./deploy/install-linux.sh --binary ./dist/mazetrix-linux-amd64 --config /etc/mazetrix/mazetrix.json
#   sudo ./deploy/install-linux.sh --uninstall

set -euo pipefail

BIN_SRC=""
CFG_SRC=""
MODE="sidecar"
PROFILE="monitor"
UPSTREAM=""
UNINSTALL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)    BIN_SRC="$2"; shift 2 ;;
    --config)    CFG_SRC="$2"; shift 2 ;;
    --mode)      MODE="$2"; shift 2 ;;
    --profile)   PROFILE="$2"; shift 2 ;;
    --upstream)  UPSTREAM="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--binary PATH] [--config PATH] [--mode sidecar|gateway|sensor|hub] [--profile monitor|balanced|strict] [--upstream URL] [--uninstall]"
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: run as root (sudo)." >&2
  exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  systemctl disable --now mazetrix 2>/dev/null || true
  rm -f /etc/systemd/system/mazetrix.service /usr/local/bin/mazetrix
  systemctl daemon-reload 2>/dev/null || true
  echo "Mazetrix service removed. Preserved /etc/mazetrix and /var/lib/mazetrix (remove manually if desired)."
  exit 0
fi

if [[ -z "$BIN_SRC" ]]; then
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64)  BIN_SRC="./dist/mazetrix-linux-amd64" ;;
    aarch64|arm64) BIN_SRC="./dist/mazetrix-linux-arm64" ;;
    *) echo "Unsupported arch: $ARCH (pass --binary explicitly)" >&2; exit 1 ;;
  esac
fi

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Error: binary not found at $BIN_SRC" >&2
  exit 1
fi

# Create dedicated unprivileged system user
if ! id -u mazetrix >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin mazetrix
fi

install -d -m 0750 -o root -g mazetrix /etc/mazetrix /etc/mazetrix/tls
install -d -m 0750 -o mazetrix -g mazetrix /var/lib/mazetrix /run/mazetrix
install -m 0755 "$BIN_SRC" /usr/local/bin/mazetrix

# Generate environment secrets if absent (never overwrite existing secrets)
ENV_FILE="/etc/mazetrix/mazetrix.env"
if [[ ! -f "$ENV_FILE" ]]; then
  SECRET_HEX="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
  ADMIN_HEX="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
  HUB_HEX="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
  CONN_HEX="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
# Mazetrix Community Edition — Production Secrets (chmod 0640 root:mazetrix)
MAZETRIX_SECRET=${SECRET_HEX}
MAZETRIX_ADMIN_TOKEN=${ADMIN_HEX}
MAZETRIX_HUB_TOKEN=${HUB_HEX}
MAZETRIX_CONNECTOR_TOKEN=${CONN_HEX}
EOF
  chown root:mazetrix "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  echo "[OK] Generated strong random credentials in $ENV_FILE (root:mazetrix 0640)."
fi

CFG_DST="/etc/mazetrix/mazetrix.json"
if [[ -n "$CFG_SRC" && -f "$CFG_SRC" ]]; then
  install -m 0640 -o root -g mazetrix "$CFG_SRC" "$CFG_DST"
elif [[ ! -f "$CFG_DST" ]]; then
  INIT_ARGS=(-mode "$MODE" -profile "$PROFILE" -out "$CFG_DST")
  if [[ -n "$UPSTREAM" ]]; then
    INIT_ARGS+=(-upstream "$UPSTREAM")
  fi
  /usr/local/bin/mazetrix init "${INIT_ARGS[@]}"
  chown root:mazetrix "$CFG_DST"
  chmod 0640 "$CFG_DST"
fi

# Validate config before starting service
set -a
# shellcheck source=/dev/null
source "$ENV_FILE"
set +a
/usr/local/bin/mazetrix check-config -config "$CFG_DST"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/mazetrix.service" ]]; then
  install -m 0644 "$SCRIPT_DIR/mazetrix.service" /etc/systemd/system/mazetrix.service
else
  echo "Error: $SCRIPT_DIR/mazetrix.service not found" >&2
  exit 1
fi

systemctl daemon-reload
systemctl enable --now mazetrix
sleep 1
/usr/local/bin/mazetrix doctor -config "$CFG_DST" || true
echo "[OK] Mazetrix Community Edition installed and started."
echo "     Check status: systemctl status mazetrix"
echo "     Hot reload:   systemctl reload mazetrix"
