#!/usr/bin/env bash
# Multi-distro container verification matrix for Mazetrix native Linux packages (.deb, .el9.rpm, .el8.rpm, .apk).
# Tests install, CLI version, selftest -tells (31/31), user/perms/distro files, live startup + healthcheck + T29,
# upgrade config preservation, and clean uninstall across real Debian, Ubuntu, Rocky/RHEL, Oracle, CentOS, Alpine containers.
set -euo pipefail

DIST_DIR="${1:-dist}"
VER="${2:-$(tr -d '[:space:]' < VERSION 2>/dev/null || echo 1.3.0)}"
PKG_PREFIX="${3:-mazetrix}"
FILTER="${4:-}"

ABS_DIST="$(cd "$DIST_DIR" && pwd)"
PASS=0
FAIL=0

run_container_check() {
  local label="$1"
  local platform="$2"
  local image="$3"
  local pkg_file="$4"
  local kind="$5"

  if [[ -n "$FILTER" && "$label" != *"$FILTER"* ]]; then
    return
  fi

  if [[ ! -f "${ABS_DIST}/${pkg_file}" ]]; then
    echo "[SKIP] ${label}: missing ${ABS_DIST}/${pkg_file}"
    FAIL=$((FAIL + 1))
    return
  fi

  echo ""
  echo "=== [${label}] (${platform}) :: ${image} :: ${pkg_file} ==="
  local t0 t1
  t0="$(date +%s)"

  for _try in 1 2 3; do
    docker pull -q --platform "$platform" "$image" >/dev/null 2>&1 && break
    sleep 2
  done

  if docker run --rm -i --platform "$platform" -v "${ABS_DIST}:/pkg:ro" "$image" sh -eu -s "$pkg_file" "$kind" "$PKG_PREFIX" "$VER" <<'CONTAINER_SH'
PKG="/pkg/$1"
KIND="$2"
PKG_NAME="$3"
VER="$4"

# 1. Install package
case "$KIND" in
  deb) dpkg -i "$PKG" ;;
  rpm) rpm -ivh "$PKG" ;;
  apk) apk add --no-cache --allow-untrusted "$PKG" >/dev/null ;;
esac

# 2. Version check
VER_OUT="$(/usr/bin/mazetrix version)"
echo "[version] $(echo "$VER_OUT" | head -n 1)"
echo "$VER_OUT" | grep -Fq "$VER"

# 3. 33-point CE / 42-point EE stealth selftest
/usr/bin/mazetrix selftest -tells >/tmp/selftest.out
grep -Eq '(28/28|31/31|32/32|33/33|38/38|42/42|checks passed)' /tmp/selftest.out
tail -n 1 /tmp/selftest.out

# 4. System user, directory permissions, config, distro integration files
id mazetrix >/dev/null
test -f /etc/mazetrix/mazetrix.env
test -f /etc/mazetrix/mazetrix.json
test -f /etc/mazetrix/mazetrix.example.json
test -f /usr/lib/sysctl.d/99-mazetrix.conf
PERM_ENV="$(stat -c '%a' /etc/mazetrix/mazetrix.env 2>/dev/null || ls -ld /etc/mazetrix/mazetrix.env | awk '{print $1}')"
echo "[perms] mazetrix.env=$PERM_ENV"

case "$KIND" in
  deb)
    test -f /lib/systemd/system/mazetrix.service
    test -f /etc/ufw/applications.d/mazetrix
    ;;
  rpm)
    test -f /usr/lib/systemd/system/mazetrix.service
    test -f /usr/lib/firewalld/services/mazetrix.xml
    ;;
  apk)
    test -x /etc/init.d/mazetrix
    ;;
esac

# 5. Config check + live daemon start + healthcheck + T29 live check
set -a
. /etc/mazetrix/mazetrix.env
set +a
cd /var/lib/mazetrix
/usr/bin/mazetrix check-config -config /etc/mazetrix/mazetrix.json >/dev/null

# Start under dedicated mazetrix user when available (exec keeps direct child PID)
if command -v runuser >/dev/null 2>&1; then
  runuser -u mazetrix -- /usr/bin/mazetrix run -config /etc/mazetrix/mazetrix.json >/tmp/mz.log 2>&1 &
elif command -v su >/dev/null 2>&1; then
  su -s /bin/sh mazetrix -c 'cd /var/lib/mazetrix && exec /usr/bin/mazetrix run -config /etc/mazetrix/mazetrix.json' >/tmp/mz.log 2>&1 &
else
  /usr/bin/mazetrix run -config /etc/mazetrix/mazetrix.json >/tmp/mz.log 2>&1 &
fi
MZ_PID=$!

READY=0
i=0
while [ $i -lt 30 ]; do
  if /usr/bin/mazetrix healthcheck >/dev/null 2>&1; then
    READY=1
    break
  fi
  i=$((i + 1))
  sleep 0.2
done
test "$READY" -eq 1
echo "[live] mazetrix run + healthcheck OK (pid $MZ_PID)"

# Verify /healthz body omits Version/Mazetrix (T29 live)
HEALTH_BODY=''
if command -v curl >/dev/null 2>&1; then
  HEALTH_BODY="$(curl -fsS http://127.0.0.1:9090/healthz)"
elif command -v wget >/dev/null 2>&1; then
  HEALTH_BODY="$(wget -qO- http://127.0.0.1:9090/healthz)"
elif command -v bash >/dev/null 2>&1; then
  HEALTH_BODY="$(bash -c 'exec 3<>/dev/tcp/127.0.0.1/9090; printf "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" >&3; cat <&3')"
fi
if [ -n "$HEALTH_BODY" ]; then
  if echo "$HEALTH_BODY" | grep -Eiq "($VER|mazetrix)"; then
    echo "[FAIL] T29 leak in /healthz: $HEALTH_BODY" >&2
    exit 1
  fi
  echo "[T29] /healthz clean: OK"
fi

kill "$MZ_PID" >/dev/null 2>&1 || true
wait "$MZ_PID" >/dev/null 2>&1 || true

# 6. Upgrade / reinstall preserves config & secrets
echo '# SENTINEL_UPGRADE_OK' >> /etc/mazetrix/mazetrix.env
case "$KIND" in
  deb) dpkg -i "$PKG" >/dev/null ;;
  rpm) rpm -Uvh --replacepkgs "$PKG" >/dev/null ;;
  apk) apk add --no-cache --allow-untrusted "$PKG" >/dev/null ;;
esac
grep -Fq '# SENTINEL_UPGRADE_OK' /etc/mazetrix/mazetrix.env
echo '[upgrade] config & secrets preserved'

# 7. Clean uninstall removes binary, preserves config
case "$KIND" in
  deb) dpkg -r "$PKG_NAME" >/dev/null ;;
  rpm) rpm -e "$PKG_NAME" >/dev/null ;;
  apk) apk del "$PKG_NAME" >/dev/null ;;
esac
test ! -e /usr/bin/mazetrix
test -f /etc/mazetrix/mazetrix.env
echo '[uninstall] binary removed, /etc/mazetrix preserved'
CONTAINER_SH
  then
    t1="$(date +%s)"
    echo "[PASS] ${label} ($((t1 - t0))s)"
    PASS=$((PASS + 1))
  else
    t1="$(date +%s)"
    echo "[FAIL] ${label} ($((t1 - t0))s)"
    FAIL=$((FAIL + 1))
  fi
}

DEB_ARM="${PKG_PREFIX}_${VER}_linux_arm64.deb"
DEB_AMD="${PKG_PREFIX}_${VER}_linux_amd64.deb"
EL9_ARM="${PKG_PREFIX}-${VER}-1.el9.aarch64.rpm"
EL9_AMD="${PKG_PREFIX}-${VER}-1.el9.x86_64.rpm"
EL8_ARM="${PKG_PREFIX}-${VER}-1.el8.aarch64.rpm"
EL8_AMD="${PKG_PREFIX}-${VER}-1.el8.x86_64.rpm"
APK_ARM="${PKG_PREFIX}_${VER}_linux_aarch64.apk"

run_container_check "Debian 12 Bookworm (arm64)"       "linux/arm64" "debian:bookworm-slim"          "$DEB_ARM" "deb"
run_container_check "Debian 12 Bookworm (amd64-v1)"    "linux/amd64" "debian:bookworm-slim"          "$DEB_AMD" "deb"
run_container_check "Ubuntu 24.04 LTS (arm64)"         "linux/arm64" "ubuntu:24.04"                  "$DEB_ARM" "deb"
run_container_check "Ubuntu 22.04 LTS (arm64)"         "linux/arm64" "ubuntu:22.04"                  "$DEB_ARM" "deb"
run_container_check "Rocky Linux 9 / RHEL9 (arm64)"    "linux/arm64" "rockylinux:9-minimal"          "$EL9_ARM" "rpm"
run_container_check "Rocky Linux 9 / RHEL9 (amd64-v2)" "linux/amd64" "rockylinux:9-minimal"          "$EL9_AMD" "rpm"
run_container_check "Oracle Linux 9 (arm64)"           "linux/arm64" "oraclelinux:9-slim"            "$EL9_ARM" "rpm"
run_container_check "Oracle Linux 9 (amd64-v2)"        "linux/amd64" "oraclelinux:9-slim"            "$EL9_AMD" "rpm"
run_container_check "CentOS Stream 9 (arm64)"          "linux/arm64" "quay.io/centos/centos:stream9" "$EL9_ARM" "rpm"
run_container_check "Oracle Linux 8 / EL8 (arm64)"     "linux/arm64" "oraclelinux:8-slim"            "$EL8_ARM" "rpm"
run_container_check "Oracle Linux 8 / EL8 (amd64-v1)"  "linux/amd64" "oraclelinux:8-slim"            "$EL8_AMD" "rpm"
run_container_check "Alpine Linux 3.21 (arm64)"        "linux/arm64" "alpine:3.21"                   "$APK_ARM" "apk"

echo ""
echo "============================================"
echo "Multi-Distro Package Test Matrix: PASS=${PASS}, FAIL=${FAIL}"
echo "============================================"
test "$FAIL" -eq 0
