#!/usr/bin/env bash
# Copyright (c) 2026 PhuongNA (@misecx).
# Build distro-optimized Linux packages (.deb, .el9.rpm, .el8.rpm, .apk) using nfpm.
# Usage:
#   ./scripts/build-linux-packages.sh [--edition ce|ee|community] [--version 1.3.0] [--commit <sha>] [--build-date <iso>] [--out-dir dist]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

EDITION=""
VER=""
COMMIT=""
BUILD_DATE=""
OUT_DIR=""
ROOT_KEY_HEX="${ROOT_KEY_HEX:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --edition)    EDITION="$2"; shift 2 ;;
    --version)    VER="$2"; shift 2 ;;
    --commit)     COMMIT="$2"; shift 2 ;;
    --build-date) BUILD_DATE="$2"; shift 2 ;;
    --out-dir)    OUT_DIR="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--edition ce|ee|community] [--version X.Y.Z] [--commit SHA] [--build-date ISO] [--out-dir DIR]"
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

cd "$ROOT_DIR"

GO_MOD="$(go list -m)"
if [[ -z "$EDITION" ]]; then
  if [[ "$GO_MOD" == "github.com/misecx/mazetrix" ]] || [[ ! -d "${ROOT_DIR}/internal/licensing" ]]; then
    EDITION="ce"
  else
    EDITION="ee"
  fi
fi

if [[ -z "$VER" ]]; then
  if [[ -f "${ROOT_DIR}/VERSION" ]]; then
    VER="$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")"
  else
    VER="1.3.0"
  fi
fi
VER="${VER#v}"

if [[ -z "$COMMIT" ]]; then
  COMMIT="$(git rev-parse --short=12 HEAD 2>/dev/null || echo dev)"
fi
if [[ -z "$BUILD_DATE" ]]; then
  BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="${ROOT_DIR}/dist"
fi
mkdir -p "$OUT_DIR"

# Locate or install nfpm into /tmp/mazetrix-tools without touching go.mod
NFPM_BIN="$(command -v nfpm 2>/dev/null || true)"
if [[ -z "$NFPM_BIN" && -x /tmp/mazetrix-tools/nfpm ]]; then
  NFPM_BIN="/tmp/mazetrix-tools/nfpm"
fi
if [[ -z "$NFPM_BIN" ]]; then
  echo "[INFO] Installing nfpm v2.41.2 into /tmp/mazetrix-tools (go.mod untouched)..." >&2
  mkdir -p /tmp/mazetrix-tools
  (cd /tmp && GOBIN=/tmp/mazetrix-tools go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.41.2)
  NFPM_BIN="/tmp/mazetrix-tools/nfpm"
fi

BUILD_TAGS=""
PKG_NAME="mazetrix"
MAINTAINER="PhuongNA (@misecx) <security@misecx.dev>"
VENDOR="PhuongNA (@misecx)"
HOMEPAGE="https://github.com/misecx/mazetrix"
LICENSE_STR="AGPL-3.0-only"
DESCRIPTION="Zero-dependency Go cyber deception proxy, RFC 9421 Web Bot Auth, AI Labyrinth & Web-Worker PoW shield"
EXTRA_LD="-s -w -X ${GO_MOD}/internal/version.Version=${VER} -X ${GO_MOD}/internal/version.Commit=${COMMIT} -X ${GO_MOD}/internal/version.BuildDate=${BUILD_DATE}"

case "$EDITION" in
  ce)
    PKG_NAME="mazetrix"
    ;;
  *)
    echo "Unsupported --edition '${EDITION}' (Community Edition supports 'ce')" >&2
    exit 2 ;;
esac

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
STAGE_DIR="$(mktemp -d "${TMP_BASE}/mazetrix-pkg.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

echo "[INFO] Building Linux PGO-optimized binaries for ${PKG_NAME} v${VER} (${COMMIT})..."
# 1. Universal x86_64 (GOAMD64=v1) for Debian, Ubuntu, EL8/CentOS 7-8, Alpine
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build $BUILD_TAGS -trimpath -buildvcs=false -ldflags="${EXTRA_LD}" \
  -o "${STAGE_DIR}/mazetrix-amd64-v1" ./cmd/mazetrix
# 2. Modern x86_64-v2 (SSE4.2/POPCNT/CX16) for RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 go build $BUILD_TAGS -trimpath -buildvcs=false -ldflags="${EXTRA_LD}" \
  -o "${STAGE_DIR}/mazetrix-amd64-v2" ./cmd/mazetrix
# 3. Universal ARM64 (AWS Graviton / Oracle Ampere A1 / Apple VM)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v8.0 go build $BUILD_TAGS -trimpath -buildvcs=false -ldflags="${EXTRA_LD}" \
  -o "${STAGE_DIR}/mazetrix-arm64" ./cmd/mazetrix

write_nfpm_cfg() {
  local cfg_path="$1"
  local arch="$2"
  local bin_path="$3"
  local release_str="$4"
  local kind="$5"

  cat > "$cfg_path" <<EOF
name: "${PKG_NAME}"
arch: "${arch}"
platform: "linux"
version: "${VER}"
release: "${release_str}"
section: "net"
priority: "optional"
maintainer: "${MAINTAINER}"
description: "${DESCRIPTION}"
vendor: "${VENDOR}"
homepage: "${HOMEPAGE}"
license: "${LICENSE_STR}"
contents:
  - src: "${bin_path}"
    dst: /usr/bin/mazetrix
    file_info:
      mode: 0755
  - src: "${ROOT_DIR}/packaging/linux/99-mazetrix.conf"
    dst: /usr/lib/sysctl.d/99-mazetrix.conf
    file_info:
      mode: 0644
  - src: "${ROOT_DIR}/configs/mazetrix.example.json"
    dst: /etc/mazetrix/mazetrix.example.json
    type: config|noreplace
    file_info:
      mode: 0640
EOF

  case "$kind" in
    deb)
      cat >> "$cfg_path" <<EOF
  - src: "${ROOT_DIR}/packaging/linux/mazetrix.service"
    dst: /lib/systemd/system/mazetrix.service
    file_info:
      mode: 0644
  - src: "${ROOT_DIR}/packaging/linux/ufw-mazetrix"
    dst: /etc/ufw/applications.d/mazetrix
    file_info:
      mode: 0644
EOF
      ;;
    rpm)
      cat >> "$cfg_path" <<EOF
  - src: "${ROOT_DIR}/packaging/linux/mazetrix.service"
    dst: /usr/lib/systemd/system/mazetrix.service
    file_info:
      mode: 0644
  - src: "${ROOT_DIR}/packaging/linux/firewalld-mazetrix.xml"
    dst: /usr/lib/firewalld/services/mazetrix.xml
    file_info:
      mode: 0644
rpm:
  compression: gzip
EOF
      ;;
    apk)
      cat >> "$cfg_path" <<EOF
  - src: "${ROOT_DIR}/packaging/linux/mazetrix.openrc"
    dst: /etc/init.d/mazetrix
    file_info:
      mode: 0755
EOF
      ;;
  esac

  cat >> "$cfg_path" <<EOF
scripts:
  preinstall: "${ROOT_DIR}/packaging/linux/scripts/preinstall.sh"
  postinstall: "${ROOT_DIR}/packaging/linux/scripts/postinstall.sh"
  preremove: "${ROOT_DIR}/packaging/linux/scripts/preremove.sh"
  postremove: "${ROOT_DIR}/packaging/linux/scripts/postremove.sh"
EOF
}

# 1. Debian / Ubuntu (.deb)
write_nfpm_cfg "${STAGE_DIR}/deb-amd64.yaml" "amd64" "${STAGE_DIR}/mazetrix-amd64-v1" "1" "deb"
write_nfpm_cfg "${STAGE_DIR}/deb-arm64.yaml" "arm64" "${STAGE_DIR}/mazetrix-arm64"    "1" "deb"
"$NFPM_BIN" package --config "${STAGE_DIR}/deb-amd64.yaml" --packager deb --target "${OUT_DIR}/${PKG_NAME}_${VER}_linux_amd64.deb"
"$NFPM_BIN" package --config "${STAGE_DIR}/deb-arm64.yaml" --packager deb --target "${OUT_DIR}/${PKG_NAME}_${VER}_linux_arm64.deb"

# 2. RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm with GOAMD64=v2)
write_nfpm_cfg "${STAGE_DIR}/el9-amd64.yaml" "amd64" "${STAGE_DIR}/mazetrix-amd64-v2" "1.el9" "rpm"
write_nfpm_cfg "${STAGE_DIR}/el9-arm64.yaml" "arm64" "${STAGE_DIR}/mazetrix-arm64"    "1.el9" "rpm"
"$NFPM_BIN" package --config "${STAGE_DIR}/el9-amd64.yaml" --packager rpm --target "${OUT_DIR}/${PKG_NAME}-${VER}-1.el9.x86_64.rpm"
"$NFPM_BIN" package --config "${STAGE_DIR}/el9-arm64.yaml" --packager rpm --target "${OUT_DIR}/${PKG_NAME}-${VER}-1.el9.aarch64.rpm"

# 3. RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm with GOAMD64=v1)
write_nfpm_cfg "${STAGE_DIR}/el8-amd64.yaml" "amd64" "${STAGE_DIR}/mazetrix-amd64-v1" "1.el8" "rpm"
write_nfpm_cfg "${STAGE_DIR}/el8-arm64.yaml" "arm64" "${STAGE_DIR}/mazetrix-arm64"    "1.el8" "rpm"
"$NFPM_BIN" package --config "${STAGE_DIR}/el8-amd64.yaml" --packager rpm --target "${OUT_DIR}/${PKG_NAME}-${VER}-1.el8.x86_64.rpm"
"$NFPM_BIN" package --config "${STAGE_DIR}/el8-arm64.yaml" --packager rpm --target "${OUT_DIR}/${PKG_NAME}-${VER}-1.el8.aarch64.rpm"

# 4. Alpine Linux (.apk)
write_nfpm_cfg "${STAGE_DIR}/apk-amd64.yaml" "amd64" "${STAGE_DIR}/mazetrix-amd64-v1" "1" "apk"
write_nfpm_cfg "${STAGE_DIR}/apk-arm64.yaml" "arm64" "${STAGE_DIR}/mazetrix-arm64"    "1" "apk"
"$NFPM_BIN" package --config "${STAGE_DIR}/apk-amd64.yaml" --packager apk --target "${OUT_DIR}/${PKG_NAME}_${VER}_linux_x86_64.apk"
"$NFPM_BIN" package --config "${STAGE_DIR}/apk-arm64.yaml" --packager apk --target "${OUT_DIR}/${PKG_NAME}_${VER}_linux_aarch64.apk"

echo "[OK] Built 8 Linux distro packages in ${OUT_DIR} for ${PKG_NAME} v${VER}."
