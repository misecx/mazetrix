// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/detect"
	"github.com/misecx/mazetrix/internal/fingerprint"
)

// DryRunResult summarizes how Mazetrix would classify a request under a given configuration
// without mutating any session state or contacting an upstream server.
type DryRunResult struct {
	CanonicalPath    string   `json:"canonical_path"`
	Action           string   `json:"action"`
	Reason           string   `json:"reason"`
	MatchedSafeRoute string   `json:"matched_safe_route,omitempty"`
	TrapScore        int      `json:"trap_score,omitempty"`
	Fallback404      bool     `json:"fallback_404,omitempty"`
	Findings         []string `json:"findings,omitempty"`
	WAFSafeDecoy     bool     `json:"waf_safe_decoy"`
	StackProfile     string   `json:"stack_profile,omitempty"`
	UpstreamProfile  string   `json:"upstream_profile,omitempty"`
}

// EvaluateDryRun evaluates r (with optional body) against cfg in a pure, stateless simulation
// for CLI pre-flight diagnostics and Dashboard profile testing.
func EvaluateDryRun(cfg *config.Config, r *http.Request, body string) DryRunResult {
	if cfg == nil {
		cfg = config.Default()
	}
	if r == nil {
		r = &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/"}, Header: make(http.Header)}
	}
	if r.URL == nil {
		r.URL = &url.URL{Path: "/"}
	}
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	cpath := CanonicalPath(r.URL.Path)
	res := DryRunResult{
		CanonicalPath:   cpath,
		Action:          "allow",
		Reason:          "normal_traffic",
		WAFSafeDecoy:    cfg.Deception.WAFSafeDecoy,
		StackProfile:    cfg.StackProfile,
		UpstreamProfile: cfg.UpstreamProfile,
	}

	if code, _ := isDisallowedProxyRequest(r); code != 0 {
		res.Action = "reject"
		res.Reason = "disallowed_proxy_request"
		return res
	}

	trusted := cidrs(cfg.TrustedProxies)
	allowed := cidrs(cfg.AllowCIDRs)
	edgeProxies := cidrs(cfg.Network.EdgeProxyCIDRs)

	if isTrustedHealthcheckWithNets(cfg, r, trusted) {
		res.Action = "allow"
		res.Reason = "healthcheck_bypass"
		return res
	}
	if bypassForConfig(cfg, cpath) {
		res.Action = "allow"
		res.Reason = "bypass_prefix"
		return res
	}
	ip := resolveClientIPWithNets(cfg, r, trusted, edgeProxies)
	if inAny(ip, allowed) {
		res.Action = "allow"
		res.Reason = "allow_cidr"
		return res
	}

	rule := matchRouteRuleForConfig(cfg, cpath, r.Method)
	if rule != nil {
		res.MatchedSafeRoute = rule.Prefix
		if rule.Action == "allow" {
			res.Action = "allow"
			res.Reason = "route_rule_allow"
			return res
		}
	}

	pre := cfg.InternalPrefix()
	if hasPrefixPath(cpath, pre+"/", cfg.Network.CaseInsensitivePath) {
		res.Action = "internal"
		res.Reason = "internal_endpoint"
		return res
	}

	score := 0
	var findings []string
	addFinding := func(name string, pts int) {
		p := cfg.Points(name, pts)
		if p == 0 && pts != 0 {
			return
		}
		findings = append(findings, name)
		score += p
	}

	// Evaluate TLS JA4 header mismatch (if forwarded from trusted proxy) and header consistency.
	fromTrusted := len(trusted) > 0 && inAny(extractRemoteIP(r.RemoteAddr), trusted)
	if cfg.Detection.TLSFingerprint && fromTrusted {
		if hn := strings.TrimSpace(cfg.Detection.TLSFingerprintHeader); hn != "" {
			if ja4, ok := fingerprint.ParseJA4(r.Header.Get(hn)); ok {
				fam := fingerprint.ClassifyJA4(ja4)
				if bad, _ := fingerprint.Mismatch(r.UserAgent(), fam); bad {
					addFinding("tls_ua_mismatch", 35)
				}
			}
		}
	}
	if cfg.Detection.HeaderConsistency {
		isHTTPS := secureWithNets(cfg, r, trusted)
		if issues := fingerprint.HeaderIssuesWithIgnore(r, isHTTPS, cfg.Detection.IgnoreMissingHeaders); len(issues) > 0 {
			addFinding("header_mismatch", 20)
		}
	}

	if rule == nil || !rule.SkipDetect {
		opts := inspectOptionsForRule(rule)
		for _, f := range detect.InspectWithOptions(r, body, cfg.Scoring.GoodBots, opts) {
			if f.Name == "ai_crawler_ua" {
				findings = append(findings, f.Name)
				switch cfg.Scoring.AICrawlerPolicy {
				case "challenge":
					score += cfg.Scoring.ChallengeAt
				case "deceive":
					score += cfg.Scoring.DeceiveAt
				}
				continue
			}
			addFinding(f.Name, f.Points)
		}
	}
	res.Findings = findings

	enforce := cfg.Scoring.Enforce
	if rule != nil {
		switch rule.Action {
		case "monitor":
			if !hasPathTraversalEscape(r) {
				enforce = "log_only"
			}
		case "strict":
			enforce = "full"
		}
	}

	if isTrapPathForConfig(cfg, cpath) {
		res.TrapScore = cfg.Scoring.DeceiveAt + 10
		if enforce == "log_only" {
			res.Action = "allow"
			res.Reason = "trap_prefix_monitor"
		} else {
			res.Action = "deceive"
			res.Reason = "trap_prefix"
		}
		return res
	}

	decoyFallback404 := false
	if pts, ok := decoyPointsForConfig(cfg, cpath); ok {
		res.TrapScore = pts
		if cfg.Deception.DecoyMode == "fallback_404" {
			res.Fallback404 = true
			decoyFallback404 = true
		} else {
			if enforce == "log_only" {
				res.Action = "allow"
				res.Reason = "decoy_path_monitor"
			} else {
				res.Action = "deceive"
				res.Reason = "decoy_path"
			}
			return res
		}
	}

	if isAdminBasePath(cfg, cpath) {
		res.TrapScore = 60
		if enforce == "log_only" {
			res.Action = "allow"
			res.Reason = "decoy_admin_console_monitor"
		} else {
			res.Action = "deceive"
			res.Reason = "decoy_admin_console"
		}
		return res
	}

	if !decoyFallback404 {
		if pts, ok := fallback404PointsForConfig(cfg, cpath); ok {
			res.TrapScore = pts
			res.Fallback404 = true
		} else if decoy.IsLoginForConfig(cfg, cpath) && !pathInList(cfg.Traps.ExcludeDecoyPaths, cpath, cfg.Network.CaseInsensitivePath) {
			if cfg.Deception.DecoyMode == "fallback_404" {
				res.Fallback404 = true
			}
		}
	}

	if score > res.TrapScore {
		res.TrapScore = score
	}

	deceiveAt := cfg.Scoring.DeceiveAt
	challengeAt := cfg.Scoring.ChallengeAt
	if deceiveAt <= 0 {
		deceiveAt = 60
	}
	if challengeAt <= 0 {
		challengeAt = 30
	}

	switch {
	case score >= deceiveAt:
		switch enforce {
		case "log_only":
			res.Action = "allow"
			res.Reason = "monitor_would_deceive"
		case "challenge_only":
			res.Action = "challenge"
			res.Reason = "score_challenge_capped"
		default:
			res.Action = "deceive"
			res.Reason = "score_deceive"
		}
	case score >= challengeAt:
		if enforce == "log_only" {
			res.Action = "allow"
			res.Reason = "monitor_would_challenge"
		} else {
			res.Action = "challenge"
			res.Reason = "score_challenge"
		}
	default:
		res.Action = "allow"
		if decoyFallback404 {
			res.Reason = "decoy_fallback_404"
		} else if res.Fallback404 {
			res.Reason = "fallback_404_probe"
		} else if rule != nil && rule.Action == "monitor" {
			res.Reason = "route_rule_monitor"
		} else {
			res.Reason = "normal_traffic"
		}
	}
	return res
}
