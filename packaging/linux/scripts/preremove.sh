#!/bin/sh
set -e

DO_STOP=0
case "${1:-}" in
  remove|purge|0) DO_STOP=1 ;;
esac

if [ "$DO_STOP" -eq 1 ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now mazetrix.service >/dev/null 2>&1 || true
  elif [ -x /etc/init.d/mazetrix ] && command -v rc-service >/dev/null 2>&1; then
    rc-service mazetrix stop >/dev/null 2>&1 || true
  fi
fi
