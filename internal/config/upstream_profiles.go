// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package config

import (
	"fmt"
	"sort"
	"strings"
)

// UpstreamProfileInfo describes a built-in Edge/CDN/WAF/Reverse-Proxy preset.
type UpstreamProfileInfo struct {
	Name                   string   `json:"name"`
	Title                  string   `json:"title"`
	Description            string   `json:"description"`
	ClientIPHeaders        []string `json:"client_ip_headers,omitempty"`
	ProtoHeaders           []string `json:"proto_headers,omitempty"`
	StripClientIPPort      bool     `json:"strip_client_ip_port,omitempty"`
	SupportForwardedHeader bool     `json:"support_forwarded_header,omitempty"`
	TrustOriginPullTLS     bool     `json:"trust_origin_pull_tls,omitempty"`
	TLSFingerprintHeader   string   `json:"tls_fingerprint_header,omitempty"`
	TrustConnectorJA4      bool     `json:"trust_connector_ja4,omitempty"`
	WAFSafeDecoy           bool     `json:"waf_safe_decoy,omitempty"`
	IgnoreMissingHeaders   []string `json:"ignore_missing_headers,omitempty"`
	DisableAssetBehavior   bool     `json:"disable_asset_behavior,omitempty"`
	UpstreamTimeoutSec     int      `json:"upstream_timeout_sec,omitempty"`
	BypassHealthchecks     bool     `json:"bypass_healthchecks,omitempty"`
	HealthcheckUserAgents  []string `json:"healthcheck_user_agents,omitempty"`
	CaseInsensitivePath    bool     `json:"case_insensitive_path,omitempty"`
	HostHeader             string   `json:"host_header,omitempty"`
	PrefixHeader           string   `json:"prefix_header,omitempty"`
	CDNCacheControl        bool     `json:"cdn_cache_control,omitempty"`
	PoWChallengeStatus     int      `json:"pow_challenge_status,omitempty"`
}

var upstreamProfiles = map[string]UpstreamProfileInfo{
	"direct": {
		Name:        "direct",
		Title:       "Direct Internet Facing",
		Description: "Default direct deployment with native TLS fingerprinting and standard X-Forwarded-For handling.",
	},
	"cloudflare": {
		Name:                  "cloudflare",
		Title:                 "Cloudflare CDN / WAF",
		Description:           "CF-Connecting-IP/True-Client-IP chain, CF-Visitor HTTPS detection, JA4 header trust, origin-pull TLS bypass, CDN cache-control, and 85s timeout cap (below CF 100s 524).",
		ClientIPHeaders:       []string{"CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For"},
		ProtoHeaders:          []string{"CF-Visitor", "X-Forwarded-Proto"},
		TrustOriginPullTLS:    true,
		TLSFingerprintHeader:  "X-JA4-Fingerprint",
		TrustConnectorJA4:     true,
		DisableAssetBehavior:  true,
		UpstreamTimeoutSec:    85,
		BypassHealthchecks:    true,
		HealthcheckUserAgents: []string{"Cloudflare-Healthchecks", "Cloudflare-Traffic-Manager"},
		CDNCacheControl:       true,
	},
	"f5-awaf": {
		Name:                  "f5-awaf",
		Title:                 "F5 BIG-IP / Advanced WAF",
		Description:           "XFF/X-Client-IP chain, origin-pull TLS bypass, WAF-safe decoys (avoids F5 ASM DataGuard blocks), relaxed WAF-stripped headers, and F5 health monitor bypass.",
		ClientIPHeaders:       []string{"X-Forwarded-For", "X-Client-IP"},
		ProtoHeaders:          []string{"X-Forwarded-Proto", "Front-End-Https"},
		TrustOriginPullTLS:    true,
		TLSFingerprintHeader:  "X-JA4-Fingerprint",
		WAFSafeDecoy:          true,
		IgnoreMissingHeaders:  []string{"Accept-Encoding", "Sec-Ch-Ua"},
		UpstreamTimeoutSec:    50,
		BypassHealthchecks:    true,
		HealthcheckUserAgents: []string{"BIG-IP", "F5-Health"},
		CDNCacheControl:       true,
	},
	"imperva": {
		Name:                  "imperva",
		Title:                 "Imperva Cloud WAF / SecureSphere",
		Description:           "Incap-Client-IP primary chain, origin-pull TLS bypass, WAF-safe decoys (avoids Imperva DLP redaction), CDN asset exemption, and 50s timeout cap.",
		ClientIPHeaders:       []string{"Incap-Client-IP", "X-Forwarded-For"},
		ProtoHeaders:          []string{"X-Forwarded-Proto"},
		TrustOriginPullTLS:    true,
		WAFSafeDecoy:          true,
		IgnoreMissingHeaders:  []string{"Accept-Encoding"},
		DisableAssetBehavior:  true,
		UpstreamTimeoutSec:    50,
		BypassHealthchecks:    true,
		HealthcheckUserAgents: []string{"Incapsula", "Imperva"},
		CDNCacheControl:       true,
	},
	"modsec-crs": {
		Name:                 "modsec-crs",
		Title:                "ModSecurity + OWASP CRS",
		Description:          "WAF-safe decoy mode (suppresses OWASP CRS 950-959 outbound data-leakage triggers), XFF/X-Real-IP chain, and Accept-Encoding strip tolerance.",
		ClientIPHeaders:      []string{"X-Forwarded-For", "X-Real-IP"},
		ProtoHeaders:         []string{"X-Forwarded-Proto"},
		WAFSafeDecoy:         true,
		IgnoreMissingHeaders: []string{"Accept-Encoding"},
		UpstreamTimeoutSec:   55,
		BypassHealthchecks:   true,
	},
	"cloudity": {
		Name:                 "cloudity",
		Title:                "Cloudity / Cloudrity WAF",
		Description:          "X-Real-IP/XFF chain, origin-pull TLS bypass, WAF-safe decoys, CDN asset exemption, cache-control headers, and 50s timeout cap.",
		ClientIPHeaders:      []string{"X-Real-IP", "X-Forwarded-For"},
		ProtoHeaders:         []string{"X-Forwarded-Proto"},
		TrustOriginPullTLS:   true,
		WAFSafeDecoy:         true,
		IgnoreMissingHeaders: []string{"Accept-Encoding", "Sec-Ch-Ua"},
		DisableAssetBehavior: true,
		UpstreamTimeoutSec:   50,
		BypassHealthchecks:   true,
		CDNCacheControl:      true,
	},
	"aws-cloudfront": {
		Name:                  "aws-cloudfront",
		Title:                 "AWS CloudFront CDN",
		Description:           "CloudFront-Viewer-Address with ip:port stripping, CloudFront-Forwarded-Proto, origin-pull TLS bypass, CDN asset exemption, and 25s timeout cap (below 30s default).",
		ClientIPHeaders:       []string{"CloudFront-Viewer-Address", "X-Forwarded-For"},
		ProtoHeaders:          []string{"CloudFront-Forwarded-Proto", "X-Forwarded-Proto"},
		StripClientIPPort:     true,
		TrustOriginPullTLS:    true,
		DisableAssetBehavior:  true,
		UpstreamTimeoutSec:    25,
		BypassHealthchecks:    true,
		HealthcheckUserAgents: []string{"Amazon-Route53-Health-Check-Service", "Amazon CloudFront"},
		HostHeader:            "X-Forwarded-Host",
		CDNCacheControl:       true,
	},
	"aws-alb": {
		Name:                  "aws-alb",
		Title:                 "AWS Application Load Balancer",
		Description:           "XFF with ip:port stripping, X-Forwarded-Proto, origin-pull TLS bypass, ELB-HealthChecker exemption, and 55s timeout cap (below 60s idle timeout).",
		ClientIPHeaders:       []string{"X-Forwarded-For"},
		ProtoHeaders:          []string{"X-Forwarded-Proto"},
		StripClientIPPort:     true,
		TrustOriginPullTLS:    true,
		UpstreamTimeoutSec:    55,
		BypassHealthchecks:    true,
		HealthcheckUserAgents: []string{"ELB-HealthChecker/2.0", "ELB-HealthChecker/1.0"},
	},
	"akamai": {
		Name:                  "akamai",
		Title:                 "Akamai Edge / Kona Site Defender",
		Description:           "True-Client-IP primary chain, origin-pull TLS bypass, CDN asset exemption, Surrogate/CDN-Cache-Control no-store, and 55s timeout cap.",
		ClientIPHeaders:       []string{"True-Client-IP", "X-Forwarded-For"},
		ProtoHeaders:          []string{"X-Forwarded-Proto"},
		TrustOriginPullTLS:    true,
		WAFSafeDecoy:          true,
		DisableAssetBehavior:  true,
		UpstreamTimeoutSec:    55,
		BypassHealthchecks:    true,
		HealthcheckUserAgents: []string{"Akamai-Site-Health", "AkamaiGHost"},
		CDNCacheControl:       true,
	},
	"nginx-proxy": {
		Name:               "nginx-proxy",
		Title:              "Nginx Reverse Proxy",
		Description:        "X-Forwarded-For/X-Real-IP chain, X-Forwarded-Proto/Host, origin-pull TLS bypass, and 55s timeout cap (below 60s proxy_read_timeout).",
		ClientIPHeaders:    []string{"X-Forwarded-For", "X-Real-IP"},
		ProtoHeaders:       []string{"X-Forwarded-Proto"},
		TrustOriginPullTLS: true,
		UpstreamTimeoutSec: 55,
		BypassHealthchecks: true,
		HostHeader:         "X-Forwarded-Host",
	},
	"apache-proxy": {
		Name:               "apache-proxy",
		Title:              "Apache httpd mod_proxy",
		Description:        "X-Forwarded-For chain, X-Forwarded-Proto/X-Forwarded-Ssl/X-Forwarded-Host support, origin-pull TLS bypass, and 55s timeout cap.",
		ClientIPHeaders:    []string{"X-Forwarded-For"},
		ProtoHeaders:       []string{"X-Forwarded-Proto", "X-Forwarded-Ssl"},
		TrustOriginPullTLS: true,
		UpstreamTimeoutSec: 55,
		BypassHealthchecks: true,
		HostHeader:         "X-Forwarded-Host",
	},
	"iis-arr": {
		Name:                 "iis-arr",
		Title:                "Microsoft IIS ARR",
		Description:          "X-ARR-SSL HTTPS detection, ip:port stripping, case-insensitive path matching, Accept-Encoding tolerance, and PoW 429 status to avoid IIS custom-403 interception.",
		ClientIPHeaders:      []string{"X-Forwarded-For"},
		ProtoHeaders:         []string{"X-ARR-SSL", "X-Forwarded-Proto"},
		StripClientIPPort:    true,
		TrustOriginPullTLS:   true,
		IgnoreMissingHeaders: []string{"Accept-Encoding"},
		UpstreamTimeoutSec:   55,
		BypassHealthchecks:   true,
		CaseInsensitivePath:  true,
		PoWChallengeStatus:   429,
	},
	"tomcat-proxy": {
		Name:                   "tomcat-proxy",
		Title:                  "Tomcat / Java Sub-Path Proxy",
		Description:            "RFC 7239 Forwarded + XFF, X-Forwarded-Prefix and X-Forwarded-Host awareness for sub-path mounted Tomcat/Spring apps.",
		ClientIPHeaders:        []string{"X-Forwarded-For"},
		ProtoHeaders:           []string{"X-Forwarded-Proto"},
		SupportForwardedHeader: true,
		TrustOriginPullTLS:     true,
		UpstreamTimeoutSec:     55,
		BypassHealthchecks:     true,
		HostHeader:             "X-Forwarded-Host",
		PrefixHeader:           "X-Forwarded-Prefix",
	},
	"envoy-haproxy": {
		Name:                   "envoy-haproxy",
		Title:                  "Envoy / HAProxy Ingress",
		Description:            "RFC 7239 Forwarded + XFF, X-Forwarded-Proto, origin-pull TLS bypass, health-probe exemption, and 55s timeout cap.",
		ClientIPHeaders:        []string{"X-Forwarded-For"},
		ProtoHeaders:           []string{"X-Forwarded-Proto"},
		SupportForwardedHeader: true,
		TrustOriginPullTLS:     true,
		UpstreamTimeoutSec:     55,
		BypassHealthchecks:     true,
		HealthcheckUserAgents:  []string{"Envoy/HC", "HAProxy", "kube-probe"},
		HostHeader:             "X-Forwarded-Host",
	},
}

// UpstreamProfileNames returns all built-in upstream/WAF/proxy profile names in sorted order.
func UpstreamProfileNames() []string {
	out := make([]string, 0, len(upstreamProfiles))
	for k := range upstreamProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// UpstreamProfileCatalog returns the full metadata catalog of built-in upstream profiles in sorted order.
func UpstreamProfileCatalog() []UpstreamProfileInfo {
	names := UpstreamProfileNames()
	out := make([]UpstreamProfileInfo, 0, len(names))
	for _, n := range names {
		out = append(out, cloneUpstreamProfileInfo(upstreamProfiles[n]))
	}
	return out
}

// GetUpstreamProfileInfo returns metadata for a named upstream profile.
func GetUpstreamProfileInfo(name string) (UpstreamProfileInfo, bool) {
	if name == "" {
		name = "direct"
	}
	info, ok := upstreamProfiles[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return UpstreamProfileInfo{}, false
	}
	return cloneUpstreamProfileInfo(info), true
}

func cloneUpstreamProfileInfo(in UpstreamProfileInfo) UpstreamProfileInfo {
	out := in
	out.ClientIPHeaders = append([]string(nil), in.ClientIPHeaders...)
	out.ProtoHeaders = append([]string(nil), in.ProtoHeaders...)
	out.IgnoreMissingHeaders = append([]string(nil), in.IgnoreMissingHeaders...)
	out.HealthcheckUserAgents = append([]string(nil), in.HealthcheckUserAgents...)
	return out
}

// ApplyUpstreamProfile applies a built-in Edge/CDN/WAF/Proxy preset onto c.
// Applying "" or "direct" preserves direct-facing baseline behavior.
func ApplyUpstreamProfile(c *Config, name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "direct"
	}
	info, ok := upstreamProfiles[name]
	if !ok {
		return fmt.Errorf("upstream_profile %q: want one of %s", name, strings.Join(UpstreamProfileNames(), ", "))
	}
	c.UpstreamProfile = name
	if name == "direct" {
		return nil
	}

	if len(info.ClientIPHeaders) > 0 {
		c.Network.ClientIPHeaders = append([]string(nil), info.ClientIPHeaders...)
		// Populate legacy ClientIPHeader when the primary header is a non-XFF edge header.
		if !strings.EqualFold(info.ClientIPHeaders[0], "X-Forwarded-For") {
			c.Network.ClientIPHeader = info.ClientIPHeaders[0]
		}
	}
	if len(info.ProtoHeaders) > 0 {
		c.Network.ProtoHeaders = append([]string(nil), info.ProtoHeaders...)
	}
	c.Network.StripClientIPPort = info.StripClientIPPort
	c.Network.SupportForwardedHeader = info.SupportForwardedHeader
	c.Network.TrustOriginPullTLS = info.TrustOriginPullTLS
	if info.UpstreamTimeoutSec > 0 {
		c.Network.UpstreamTimeoutSec = info.UpstreamTimeoutSec
	}
	if info.BypassHealthchecks {
		c.Network.BypassHealthchecks = true
	}
	if len(info.HealthcheckUserAgents) > 0 {
		c.Network.HealthcheckUserAgents = appendUniqueStrings(c.Network.HealthcheckUserAgents, info.HealthcheckUserAgents...)
	}
	if info.CaseInsensitivePath {
		c.Network.CaseInsensitivePath = true
	}
	if info.HostHeader != "" {
		c.Network.HostHeader = info.HostHeader
	}
	if info.PrefixHeader != "" {
		c.Network.PrefixHeader = info.PrefixHeader
	}

	if info.TLSFingerprintHeader != "" {
		c.Detection.TLSFingerprintHeader = info.TLSFingerprintHeader
	}
	if info.TrustConnectorJA4 {
		c.Detection.TrustConnectorJA4 = true
	}
	if len(info.IgnoreMissingHeaders) > 0 {
		c.Detection.IgnoreMissingHeaders = appendUniqueStrings(c.Detection.IgnoreMissingHeaders, info.IgnoreMissingHeaders...)
	}
	if info.DisableAssetBehavior {
		c.Detection.AssetBehavior = false
	}

	if info.WAFSafeDecoy {
		c.Deception.WAFSafeDecoy = true
	}
	if info.CDNCacheControl {
		c.Deception.Persona.CDNCacheControl = true
	}
	if info.PoWChallengeStatus != 0 {
		c.Deception.PoWChallengeStatus = info.PoWChallengeStatus
	}
	return nil
}
