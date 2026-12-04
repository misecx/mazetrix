#!/bin/sh
set -e

if ! getent group mazetrix >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system mazetrix
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup -S mazetrix
  fi
fi

if ! id -u mazetrix >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    NOLOGIN="/usr/sbin/nologin"
    [ -x "$NOLOGIN" ] || NOLOGIN="/sbin/nologin"
    [ -x "$NOLOGIN" ] || NOLOGIN="/bin/false"
    useradd --system --gid mazetrix --no-create-home --home-dir /var/lib/mazetrix --shell "$NOLOGIN" mazetrix
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -D -H -h /var/lib/mazetrix -s /sbin/nologin -G mazetrix mazetrix
  fi
fi
