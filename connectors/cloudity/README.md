# Misoft Mazetrix 1.2.0 — Cloudity / Cloudrity WAF & CDN Integration Guide

This guide covers deploying **Misoft Mazetrix** (Model 1 Sidecar or Model 2 Gateway) behind **Cloudity / Cloudrity WAF & CDN** so real client IPs, HTTPS schemes, PoW challenges, and deception responses operate cleanly with zero false positives.

## 1. Recommended Mazetrix Profile & Network Settings

Set `"upstream_profile": "cloudity"` in your Mazetrix configuration (globally or per-site). See [`configs/edge/joomla-cloudity.json`](../../configs/edge/joomla-cloudity.json) for a full working example.

Key behaviors enabled by `"upstream_profile": "cloudity"`:
- **Client IP resolution**: Reads `X-Real-IP` with right-to-left fail-closed fallback to `X-Forwarded-For`, only from configured `trusted_proxies` / `edge_proxy_cidrs`.
- **Origin-pull TLS safety (`trust_origin_pull_tls: true`)**: Prevents Mazetrix from scoring Cloudity's origin-pull TLS stack as `tls_ua_mismatch` (fixes P1-1).
- **WAF-safe decoys (`deception.waf_safe_decoy: true`)**: Prevents outbound WAF/DLP inspection from triggering on SQL error strings, PHP source headers, or raw PEM blocks in decoy payloads.
- **CDN asset tolerance (`detection.asset_behavior: false`)**: Avoids `no_assets` false positives when Cloudity CDN caches static `.css`/`.js`/image assets at the edge.
- **Tarpit timeout ceiling (`network.upstream_timeout_sec: 50`)**: Caps tarpit holds below Cloudity's origin read timeout to avoid leaking edge 504 errors.

```json
{
  "upstream_profile": "cloudity",
  "trusted_proxies": [
    "127.0.0.1/32",
    "125.212.138.0/24"
  ],
  "network": {
    "edge_proxy_cidrs": [
      "125.212.138.0/24"
    ],
    "trust_origin_pull_tls": true,
    "upstream_timeout_sec": 50,
    "bypass_healthchecks": true
  }
}
```
*(Replace `125.212.138.0/24` with your assigned Cloudity/Cloudrity egress node CIDR ranges and restrict origin firewall rules to accept HTTP/HTTPS only from those CIDRs.)*

## 2. Cloudity / Cloudrity WAF & CDN Configuration Checklist

1. **Client IP & Protocol Headers**:
   - Ensure the Cloudity reverse proxy forwards `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto` (`https`), and `X-Forwarded-Host` to your origin.
   - If deploying **Nginx Sidecar (`connectors/nginx/`)** behind Cloudity, configure `set_real_ip_from <CLOUDITY_CIDR>;` + `real_ip_header X-Real-IP;` and enable `$mazetrix_forward_real_ip` in `mazetrix_upstream.conf`.
   - If deploying **IIS Sidecar (`connectors/iis/`)**, run `Install-MazetrixIIS.ps1 -TrustedProxies "<CLOUDITY_CIDR>" -ClientIPHeader "X-Real-IP"`.

2. **Cache Bypass (Critical for PoW & Deception)**:
   - Configure Cloudity CDN cache bypass rules (Never Cache) for:
     - `/__mt/*` (PoW JS, `/__mt/pow` verification, Ring-3 beacons)
     - `/kb-archive/*`, `/internal-docs/*`, `/admin-staging/*` (or your configured `traps.prefixes`)
   - Ensure Cloudity honors origin `Cache-Control: private, no-store` and `CDN-Cache-Control: no-store` headers emitted by Mazetrix.

3. **Outbound Inspection & Error-Page Handling**:
   - Keep `"deception": { "waf_safe_decoy": true }` enabled in Mazetrix.
   - Disable custom WAF error-page rewriting for origin `403` / `429` responses (or exempt `/__mt/*`) so challenged browsers receive Mazetrix's PoW verification page intact.
   - Optionally configure a Cloudity WAF pass-through rule on Mazetrix-exclusive honey paths (e.g. `/kb-archive/*`, `/internal-docs/*`) if you want Mazetrix to actively engage and fingerprint automated scanners rather than dropping them at the edge.

4. **Origin Health Checks**:
   - Set Cloudity's origin health check path to `GET /healthz` (default bypass in Mazetrix) and keep `"network": { "bypass_healthchecks": true }`.
