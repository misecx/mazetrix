# Changelog

All notable changes to Mazetrix Community Edition (GNU AGPL-3.0) are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-04

### Added
- **Single Source of Truth Versioning & Build Metadata:** Added root `VERSION` file and `-ldflags` injection for `internal/version.Version`, `Commit`, and `BuildDate` across `Dockerfile`, `release.yml`, and package builds.
- **Native Distro-Optimized Linux Packages:** Added `packaging/linux/` and `scripts/build-linux-packages.sh` producing hardened packages with `LimitNOFILE=1048576` and kernel sysctl tuning (`99-mazetrix.conf`):
  - Debian / Ubuntu (`.deb` `amd64` / `arm64`, includes UFW application profile).
  - RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (`.el9.rpm` `x86_64` compiled with `GOAMD64=v2` + `aarch64`, includes Firewalld service XML & SELinux `restorecon` hook).
  - RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (`.el8.rpm` `x86_64` with `GOAMD64=v1` + `aarch64`, SHA-256 payload).
  - Alpine Linux (`.apk` `x86_64` / `aarch64`, includes OpenRC `/etc/init.d/mazetrix`).
- **Apple Cobalt Command Console & Live Telemetry:** Upgraded web Command Console (`:9090`) with live latency & Prometheus telemetry, RBAC username/password + optional 2FA TOTP auth, and first-run onboarding wizard.
- **High-Throughput Core + Go PGO (`cmd/mazetrix/default.pgo`):** 64-shard session store, zero-allocation hot detection paths, and bundled Profile-Guided Optimization in all release artifacts.

### Security
- Maintained strict T29 zero-tell invariant (`mazetrix selftest -tells` 28/28): `/healthz`, `/healthz/live`, and attacker-facing deception/challenge surfaces never emit version or product metadata.

## [1.2.0] - 2026-12-03

### Added
- Initial public Mazetrix Community Edition release (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`).
