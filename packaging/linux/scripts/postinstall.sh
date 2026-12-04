#!/bin/sh
set -e

install -d -m 0750 -o root -g mazetrix /etc/mazetrix /etc/mazetrix/tls
install -d -m 0750 -o mazetrix -g mazetrix /var/lib/mazetrix /run/mazetrix

# First-install bootstrap only: never overwrite existing config or secrets on upgrade.
if [ ! -f /etc/mazetrix/mazetrix.json ] && [ ! -f /etc/mazetrix/mazetrix.env ]; then
  if /usr/bin/mazetrix init -mode sidecar -profile balanced -out /etc/mazetrix/mazetrix.json >/dev/null 2>&1; then
    chown root:mazetrix /etc/mazetrix/mazetrix.json /etc/mazetrix/mazetrix.env
    chmod 0640 /etc/mazetrix/mazetrix.json /etc/mazetrix/mazetrix.env
  fi
fi

# SELinux context restoration on RHEL / CentOS / Rocky / AlmaLinux / Oracle Linux.
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF /usr/bin/mazetrix /etc/mazetrix /var/lib/mazetrix /usr/lib/systemd/system/mazetrix.service 2>/dev/null || true
  fi
fi

# Apply network kernel tuning when /proc/sys is writable (skipped in unprivileged containers).
if [ -f /usr/lib/sysctl.d/99-mazetrix.conf ] && [ -w /proc/sys/net/core/somaxconn ] && command -v sysctl >/dev/null 2>&1; then
  sysctl -p /usr/lib/sysctl.d/99-mazetrix.conf >/dev/null 2>&1 || true
fi

# Reload and restart systemd unit only on live systemd hosts (safe no-op in minimal containers).
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-enabled mazetrix.service >/dev/null 2>&1; then
    systemctl try-restart mazetrix.service >/dev/null 2>&1 || true
  fi
fi
