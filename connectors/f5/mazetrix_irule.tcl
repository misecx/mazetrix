# Copyright (c) 2026 PhuongNA (Misoft). All rights reserved.
# Misoft Mazetrix 1.2.0 — F5 BIG-IP LTM / AWAF (ASM) Production iRule
#
# PURPOSE:
#   1. Safely propagates real client IP via trusted X-Forwarded-For + X-Client-IP.
#   2. Preserves original Host (X-Forwarded-Host) and TLS offload scheme (X-Forwarded-Proto).
#   3. Strips any client-spoofed X-Mazetrix-* internal headers before forwarding to Mazetrix.
#   4. Strips internal Mazetrix headers on HTTP_RESPONSE (OPSEC defense-in-depth).
#
# RECOMMENDED MAZETRIX CONFIG:
#   - "upstream_profile": "f5-awaf"
#   - "trusted_proxies": ["<BIG-IP-Self-IP-CIDR>"]
#   - "network": { "edge_proxy_cidrs": ["<BIG-IP-Self-IP-CIDR>"], "trust_origin_pull_tls": true }
#   - "deception": { "waf_safe_decoy": true }
#   See configs/edge/weblogic-f5-awaf.json for a complete reference configuration.
#
# F5 AWAF (ASM) DATAGUARD & BOT DEFENSE INTEGRATION NOTES:
#   - ASM DataGuard: Mazetrix decoys emit synthetic credentials/keys/SQL errors. Enable
#     "deception.waf_safe_decoy": true in Mazetrix AND add URL exceptions in ASM DataGuard
#     (Security > Application Security > Data Guard > Exception Patterns / URLs) for:
#       /__mt/*, /kb-archive/*, /internal-docs/*, /admin-staging/*
#     so DataGuard does not mask honeytokens with "***" or block decoy responses.
#   - ASM Custom Blocking / Error Pages: Ensure F5 HTTP/ASM does NOT intercept origin 403/429
#     responses on /__mt/* (or set Mazetrix deception.challenge_status to 429) so PoW pages
#     reach challenged browsers intact.
#   - F5 Bot Defense / LTM Health Monitor: Configure an HTTP monitor using GET /healthz
#     (or enable Mazetrix network.bypass_healthchecks: true) so BIG-IP health probes never
#     get scored or challenged.
#   - Optional TLS Fingerprint (JA4): If BIG-IP TLS Fingerprinting / iRules LX computes a JA4
#     hash into a variable, inject it as X-JA4-Fingerprint in HTTP_REQUEST and enable
#     "detection": { "trust_connector_ja4": true } in Mazetrix.

when CLIENT_ACCEPTED {
    set mt_is_tls 0
    set mt_client_ip [IP::client_addr]
    # Strip BIG-IP route domain suffix (e.g. 203.0.113.10%1 -> 203.0.113.10)
    if { $mt_client_ip contains "%" } {
        set mt_client_ip [lindex [split $mt_client_ip "%"] 0]
    }
}

when CLIENTSSL_HANDSHAKE {
    set mt_is_tls 1
}

when HTTP_REQUEST {
    # 1. Strip any untrusted client-supplied internal Mazetrix headers
    foreach hdr [HTTP::header names] {
        if { [string tolower $hdr] starts_with "x-mazetrix-" } {
            HTTP::header remove $hdr
        }
    }

    # 2. Propagate verified client IP (append to X-Forwarded-For + overwrite X-Client-IP)
    if { [HTTP::header exists "X-Forwarded-For"] } {
        HTTP::header replace "X-Forwarded-For" "[HTTP::header value X-Forwarded-For], $mt_client_ip"
    } else {
        HTTP::header insert "X-Forwarded-For" $mt_client_ip
    }
    HTTP::header replace "X-Client-IP" $mt_client_ip

    # 3. Propagate verified TLS scheme (prevents P2-2 HTTPS loss behind F5 ServerSSL / HTTP pool)
    if { $mt_is_tls == 1 } {
        HTTP::header replace "X-Forwarded-Proto" "https"
        HTTP::header replace "Front-End-Https" "on"
    } else {
        HTTP::header replace "X-Forwarded-Proto" "http"
        HTTP::header remove "Front-End-Https"
    }

    # 4. Authoritatively set X-Forwarded-Host from BIG-IP Host (never trust client-spoofed X-Forwarded-Host)
    if { [HTTP::host] ne "" } {
        HTTP::header replace "X-Forwarded-Host" [HTTP::host]
    }

    # 5. Prevent F5 HTTP compression profile from buffering Mazetrix streaming/tarpit responses
    #    on internal PoW or trap paths (optional; safe when compression profile is attached).
    set req_path [string tolower [HTTP::path]]
    if { $req_path starts_with "/__mt/" || $req_path starts_with "/kb-archive/" || $req_path starts_with "/internal-docs/" } {
        catch { COMPRESS::disable }
    }
}

when HTTP_RESPONSE {
    # OPSEC defense-in-depth: remove any internal Mazetrix response headers before returning to client
    HTTP::header remove "X-Mazetrix-Cache-Trap"
    HTTP::header remove "X-Mazetrix-Action"
    HTTP::header remove "X-Mazetrix-Decoy"
    HTTP::header remove "X-Mazetrix-Session"
}
