# Misoft Mazetrix 1.2.0 — Imperva WAF (Cloud WAF / Incapsula & SecureSphere) Integration Guide

This guide explains how to deploy **Misoft Mazetrix** (Model 1 Sidecar or Model 2 Gateway) behind **Imperva Cloud WAF (Incapsula)** or **Imperva SecureSphere (On-Premises)** with zero false positives and full deception fidelity.

## 1. Recommended Mazetrix Profile & Network Settings

Set `"upstream_profile": "imperva"` in your Mazetrix config (globally or per-site). See [`configs/edge/iis-aspnet-imperva.json`](../../configs/edge/iis-aspnet-imperva.json) for a full working example.

Key behaviors enabled by `"upstream_profile": "imperva"`:
- **Client IP resolution (`Incap-Client-IP`)**: Prioritizes Imperva's `Incap-Client-IP` header before `X-Forwarded-For`.
- **Origin-pull TLS safety (`trust_origin_pull_tls: true`)**: Prevents Mazetrix from fingerprinting Imperva's origin-pull TLS stack as a non-browser library (fixes P1-1).
- **WAF-safe decoys (`deception.waf_safe_decoy: true`)**: Avoids outbound DLP / data-leakage signatures that would otherwise cause Imperva to block or redact Mazetrix decoys.
- **CDN asset tolerance (`detection.asset_behavior: false`)**: Avoids `no_assets` false positives when Imperva caches `.css`/`.js`/image assets at the edge.
- **Tarpit timeout ceiling (`network.upstream_timeout_sec: 50`)**: Caps tarpit holds below Imperva's origin read timeout so edge 504 errors are never leaked to attackers.

### Locking Down `trusted_proxies` & `edge_proxy_cidrs`
Always restrict `trusted_proxies` (and `network.edge_proxy_cidrs`) to Imperva's published egress IP ranges (Cloud WAF) or your SecureSphere Gateway self-IPs (On-Premises), and enforce firewall / origin ACLs so direct internet traffic cannot bypass Imperva and spoof `Incap-Client-IP`:

```json
{
  "upstream_profile": "imperva",
  "trusted_proxies": [
    "127.0.0.1/32",
    "199.83.128.0/21",
    "198.143.32.0/19",
    "149.126.72.0/21",
    "103.28.248.0/22",
    "45.64.64.0/22",
    "185.11.124.0/22",
    "192.230.64.0/18",
    "107.154.0.0/16",
    "45.60.0.0/16",
    "45.223.0.0/16"
  ],
  "network": {
    "edge_proxy_cidrs": [
      "199.83.128.0/21",
      "198.143.32.0/19",
      "149.126.72.0/21",
      "103.28.248.0/22",
      "45.64.64.0/22",
      "185.11.124.0/22",
      "192.230.64.0/18",
      "107.154.0.0/16",
      "45.60.0.0/16",
      "45.223.0.0/16"
    ]
  }
}
```
*(Verify the latest Imperva Cloud WAF IP list via Imperva's official IP ranges API before production rollout.)*

## 2. Imperva Console Configuration Checklist

1. **Origin-Pull TLS & Scheme Propagation**:
   - In Imperva Cloud WAF (**Website Settings > General > SSL / Origin**), use HTTPS origin-pull (Full/Strict) or ensure Imperva sends `X-Forwarded-Proto: https` when offloading TLS to an HTTP origin.
   - If using **IIS Sidecar (`MazetrixHttpModule.cs`)**, configure `<add key="Mazetrix:ClientIPHeader" value="Incap-Client-IP" />` and `<add key="Mazetrix:TrustedProxies" value="..." />` via `Install-MazetrixIIS.ps1 -ClientIPHeader Incap-Client-IP -TrustedProxies "..."`.

2. **Cache Bypass for Mazetrix PoW & Trap Routes**:
   - In **Performance > Caching > Never Cache Resources**, add URL rules:
     - `/__mt/*` (PoW challenge script, `/__mt/pow`, Ring-3 beacons)
     - `/kb-archive/*`, `/internal-docs/*`, `/admin-staging/*` (or your configured `traps.prefixes`)
   - Mazetrix also emits `Cache-Control: private, no-store`, `CDN-Cache-Control: no-store`, and `Surrogate-Control: no-store` on every decoy, challenge, and backoff response.

3. **DLP / Outbound Inspection & Custom Error Pages**:
   - Keep `"deception": { "waf_safe_decoy": true }` enabled in Mazetrix.
   - In **Imperva SecureSphere** (if Response Filtering / Sensitive Data Protection is active), exempt Mazetrix trap URLs (`/__mt/*`, `/kb-archive/*`, `/internal-docs/*`) so Imperva does not mask Mazetrix honeytokens or replace decoy bodies.
   - Ensure Imperva **Custom Error Pages** are NOT configured to overwrite origin `403` / `429` responses on `/__mt/*` (otherwise challenged human visitors cannot render or submit the PoW challenge).

4. **Origin Health Monitoring**:
   - Point Imperva's origin availability check to `/healthz` (bypassed by default in Mazetrix) and keep `"network": { "bypass_healthchecks": true }` enabled.
