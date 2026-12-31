// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/botauth"
	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/detect"
	"github.com/misecx/mazetrix/internal/fingerprint"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/steer"
)

func (g *Gateway) pts(name string, def int) int { return g.Config().Points(name, def) }

func (g *Gateway) sig(sess *core.Session, name string, def int, path, detail string, once bool) {
	g.sigOpt(sess, name, def, path, detail, once, false)
}

func (g *Gateway) sigOpt(sess *core.Session, name string, def int, path, detail string, once, monitorOnly bool) {
	p := g.pts(name, def)
	if p == 0 && def != 0 {
		return
	}
	if monitorOnly {
		g.store.RecordMonitorSignal(sess, name, path, detail, once)
		return
	}
	if once {
		g.store.Once(sess, name, p, path, detail)
	} else {
		g.store.Signal(sess, name, p, path, detail)
	}
}

var defaultProtoHeaders = []string{
	"X-Forwarded-Proto",
	"CloudFront-Forwarded-Proto",
	"Front-End-Https",
	"X-Forwarded-Ssl",
	"X-ARR-SSL",
	"CF-Visitor",
	"Forwarded",
}

func forwardedProtoIsHTTPS(vals []string, trusted []*net.IPNet) bool {
	type hop struct {
		forVal   string
		protoVal string
	}
	var hops []hop
	for _, line := range vals {
		for _, elem := range splitQuoted(line, ',') {
			elem = strings.TrimSpace(elem)
			if elem == "" {
				continue
			}
			var h hop
			for _, kv := range splitQuoted(elem, ';') {
				k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
				if !ok {
					continue
				}
				v = strings.Trim(strings.TrimSpace(v), `"`)
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "for":
					h.forVal = v
				case "proto":
					h.protoVal = v
				}
			}
			hops = append(hops, h)
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		h := hops[i]
		if h.forVal != "" {
			if ip, ok := parseClientIPToken(h.forVal, true); ok && inAny(ip, trusted) {
				continue
			}
		}
		if h.protoVal != "" {
			return strings.EqualFold(h.protoVal, "https")
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if hops[i].protoVal != "" {
			return strings.EqualFold(hops[i].protoVal, "https")
		}
	}
	return false
}

func protoHeaderIsHTTPS(hdr string, vals []string, trusted []*net.IPNet) bool {
	lh := strings.ToLower(strings.TrimSpace(hdr))
	if lh == "forwarded" {
		return forwardedProtoIsHTTPS(vals, trusted)
	}
	switch lh {
	case "x-arr-ssl":
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
		return false
	case "cf-visitor":
		for i := len(vals) - 1; i >= 0; i-- {
			tv := strings.TrimSpace(vals[i])
			if tv != "" {
				return strings.Contains(strings.ToLower(tv), `"https"`)
			}
		}
		return false
	case "front-end-https", "x-forwarded-ssl":
		for i := len(vals) - 1; i >= 0; i-- {
			tv := strings.TrimSpace(vals[i])
			if tv != "" {
				return strings.EqualFold(tv, "on") || tv == "1" || strings.EqualFold(tv, "true") || strings.EqualFold(tv, "https")
			}
		}
		return false
	default:
		// Evaluate the rightmost non-empty comma-separated value across all header lines
		// so a client on plain HTTP cannot spoof "X-Forwarded-Proto: https" ahead of a
		// proxy-appended ", http".
		last := ""
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				if t := strings.TrimSpace(part); t != "" {
					last = t
				}
			}
		}
		return strings.EqualFold(last, "https")
	}
}

func secureWithNets(cfg *config.Config, r *http.Request, trusted []*net.IPNet) bool {
	if r.TLS != nil {
		return true
	}
	host := extractRemoteIP(r.RemoteAddr)
	if len(trusted) == 0 || !inAny(host, trusted) {
		return false
	}
	hdrs := defaultProtoHeaders
	if len(cfg.Network.ProtoHeaders) > 0 {
		hdrs = cfg.Network.ProtoHeaders
	}
	seenForwarded := false
	for _, hdr := range hdrs {
		hdr = strings.TrimSpace(hdr)
		if hdr == "" {
			continue
		}
		if strings.EqualFold(hdr, "Forwarded") {
			seenForwarded = true
		}
		if vals := r.Header.Values(hdr); len(vals) > 0 {
			if protoHeaderIsHTTPS(hdr, vals, trusted) {
				return true
			}
		}
	}
	if cfg.Network.SupportForwardedHeader && !seenForwarded {
		if vals := r.Header.Values("Forwarded"); len(vals) > 0 {
			if protoHeaderIsHTTPS("Forwarded", vals, trusted) {
				return true
			}
		}
	}
	return false
}

func csvLastNonEmptyEqualFold(vals []string, want string) bool {
	for i := len(vals) - 1; i >= 0; i-- {
		rem := vals[i]
		for {
			var tok string
			comma := strings.LastIndexByte(rem, ',')
			if comma >= 0 {
				tok = strings.TrimSpace(rem[comma+1:])
				rem = rem[:comma]
			} else {
				tok = strings.TrimSpace(rem)
			}
			if tok != "" {
				return strings.EqualFold(tok, want)
			}
			if comma < 0 {
				break
			}
		}
	}
	return false
}

func protoSpecIsHTTPS(spec protoHeaderSpec, vals []string, trusted []*net.IPNet) bool {
	switch spec.kind {
	case 1: // Forwarded
		return forwardedProtoIsHTTPS(vals, trusted)
	case 2: // X-Arr-Ssl
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
		return false
	case 3: // Cf-Visitor
		for i := len(vals) - 1; i >= 0; i-- {
			tv := strings.TrimSpace(vals[i])
			if tv != "" {
				return strings.Contains(strings.ToLower(tv), `"https"`)
			}
		}
		return false
	case 4: // Front-End-Https / X-Forwarded-Ssl
		for i := len(vals) - 1; i >= 0; i-- {
			tv := strings.TrimSpace(vals[i])
			if tv != "" {
				return strings.EqualFold(tv, "on") || tv == "1" || strings.EqualFold(tv, "true") || strings.EqualFold(tv, "https")
			}
		}
		return false
	default:
		return csvLastNonEmptyEqualFold(vals, "https")
	}
}

func (g *Gateway) secureWithPeer(r *http.Request, rn *runtimeNets, fromTrusted bool) bool {
	if r.TLS != nil {
		return true
	}
	if !fromTrusted {
		return false
	}
	for i := range rn.protoHeaders {
		spec := rn.protoHeaders[i]
		if vals := r.Header[spec.canonKey]; len(vals) > 0 {
			if protoSpecIsHTTPS(spec, vals, rn.trusted) {
				return true
			}
		}
	}
	return false
}

func (g *Gateway) secure(r *http.Request) bool {
	rn := g.runtimeNets()
	_, _, _, fromTrusted := resolveClientIPFast(rn, r)
	return g.secureWithPeer(r, rn, fromTrusted)
}

func (g *Gateway) fromTrusted(r *http.Request) bool {
	rn := g.runtimeNets()
	_, _, _, fromTrusted := resolveClientIPFast(rn, r)
	return fromTrusted
}

func (g *Gateway) helloWithPeer(r *http.Request, cfg *config.Config, fromTrusted bool) (fingerprint.Hello, bool) {
	if !cfg.Detection.TLSFingerprint {
		return fingerprint.Hello{}, false
	}
	if fromTrusted {
		if hn := strings.TrimSpace(cfg.Detection.TLSFingerprintHeader); hn != "" {
			if ja4, ok := fingerprint.ParseJA4(r.Header.Get(hn)); ok {
				return fingerprint.Hello{JA4: ja4, Family: fingerprint.ClassifyJA4(ja4)}, true
			}
		}
		return fingerprint.Hello{}, false
	}
	if h, ok := g.hellos.Lookup(r.RemoteAddr); ok {
		return h, true
	}
	return fingerprint.Hello{}, false
}

// hello returns the TLS fingerprint of the client from a trusted LB/CDN JA4 header
// when the connection comes from a trusted proxy (never fingerprinting origin-pull
// WAF/CDN TLS stacks as the end user), or from our native TLS listener for direct clients.
func (g *Gateway) hello(r *http.Request) (fingerprint.Hello, bool) {
	rn := g.runtimeNets()
	_, _, _, fromTrusted := resolveClientIPFast(rn, r)
	return g.helloWithPeer(r, rn.cfg, fromTrusted)
}

// identify runs header/TLS/bot/signature checks without reading the body.
// Note: P0-08 global auto-poisonable trustFP bypass has been removed.
// Sanctions (WebBotAuth / SanctionedAudit) are strictly per-request (NEVER sticky on sess.Tags).
func (g *Gateway) identify(sess *core.Session, r *http.Request, ip, cpath string, monitorOnly bool) (sanctioned bool, allowImmediate bool) {
	rn := g.runtimeNets()
	_, clientAddr, _, fromTrusted := resolveClientIPFast(rn, r)
	return g.identifyFast(sess, r, ip, clientAddr, fromTrusted, rn, cpath, monitorOnly)
}

func (g *Gateway) identifyFast(sess *core.Session, r *http.Request, ip string, clientAddr netip.Addr, fromTrusted bool, rn *runtimeNets, cpath string, monitorOnly bool) (sanctioned bool, allowImmediate bool) {
	cfg := rn.cfg
	ua := r.UserAgent()
	d := cfg.Detection

	// Signed agents (Web Bot Auth, RFC 9421).
	wbaVerified := false
	if d.WebBotAuth.Enabled && g.wba != nil && len(r.Header["Signature-Input"]) > 0 && r.Header["Signature-Input"][0] != "" {
		res, err := g.wba.Verify(r)
		switch {
		case err == nil:
			wbaVerified = true
			if g.store.Tag(sess, "signed_agent") {
				g.store.SetAgent(sess, res.Agent)
				g.store.Note(sess, "signed_agent", cpath, fmt.Sprintf("verified signature, key %s, agent %s", res.KeyID, res.Agent))
			}
		case !errors.Is(err, botauth.ErrNoSignature):
			g.sigOpt(sess, "bad_signature", 20, cpath, "agent signature did not verify: "+err.Error(), true, monitorOnly)
		}
	}

	// Leak-hardened CIDR/key-bound Sanctioned Scanner Exemption (P2-P2-2 / GAP-A8 / A1-P0-2).
	// Evaluated BEFORE returning on WebBotAuth.Policy=="allow" so out-of-CIDR leaked mzaudit1 tokens
	// always fire sanctioned_token_untrusted_ip and never inherit sticky signed_agent tags.
	if d.SanctionedAudit.Enabled {
		auditHdr := d.SanctionedAudit.EffectiveHeaderName()
		if rawAuditTok := strings.TrimSpace(r.Header.Get(auditHdr)); rawAuditTok != "" {
			if config.VerifySanctionedAuditToken(d.SanctionedAudit.HMACSecret, rawAuditTok, d.SanctionedAudit.MaxValidityHours, g.store.ClockNow()) {
				cidrConfigured := len(rn.sanctionedPfx) > 0
				inCIDR := cidrConfigured && (addrInPrefixes(clientAddr, rn.sanctionedPfx) || ipInPrefixesStr(ip, rn.sanctionedPfx))
				hasWBA := wbaVerified
				authorized := false
				switch {
				case d.SanctionedAudit.RequireWebBotAuth && cidrConfigured:
					authorized = hasWBA && inCIDR
				case d.SanctionedAudit.RequireWebBotAuth:
					authorized = hasWBA
				default:
					authorized = inCIDR
				}
				if authorized {
					if g.store.Tag(sess, "sanctioned_scanner") {
						g.store.Note(sess, "sanctioned_audit", cpath, "authorized first-party CI scanner exempted (token=[REDACTED])")
					}
					return true, true
				}
				// Out-of-CIDR or missing WebBotAuth replay of a valid mzaudit1 token: 0 exemption + high-severity leak alert!
				pts := g.pts("sanctioned_token_untrusted_ip", 65)
				g.store.EmitForensicSignal(sess, "sanctioned_token_untrusted_ip", pts, true, cpath,
					"valid mzaudit1 audit token replayed from untrusted source IP outside allowed_cidrs (token=[REDACTED])",
					"credential_leak", "", "")
				wbaVerified = false
			}
		}
	}

	if wbaVerified {
		if g.store != nil {
			g.store.CountSafety("verified_bot")
		}
		sanctioned = true
		if d.WebBotAuth.Policy == "allow" {
			return true, true
		}
	}

	// Verified search engine crawlers (with configurable no-rDNS allowlist like DuckDuckBot).
	verified := false
	if d.VerifyGoodBots && g.bots != nil && detect.Classify(ua, cfg.Scoring.GoodBots) == "good_bot" {
		st := g.store.BotStatus(sess)
		if st == "" {
			var why string
			st, why = g.bots.VerifyWithConfig(r.Context(), ip, ua, d.GoodBotNoRDNS)
			if st != detect.BotUnverified {
				g.store.SetBotStatus(sess, st)
			}
			if st == detect.BotSpoofed {
				g.store.Tag(sess, "fake_good_bot")
				g.sigOpt(sess, "fake_good_bot", 45, cpath, "claims to be a search engine crawler: "+why, true, monitorOnly)
			}
		}
		verified = st == detect.BotVerified
		if verified && g.store != nil {
			g.store.CountSafety("verified_bot")
		}
	}

	isSec, secComputed := false, false
	isSecureReq := func() bool {
		if !secComputed {
			isSec = g.secureWithPeer(r, rn, fromTrusted)
			secComputed = true
		}
		return isSec
	}

	var tlsFam string
	tlsUAMismatchFired := false
	// TLS fingerprint vs claimed User-Agent + TLS-impersonator contradictions (curl_cffi / tls-client) + W10 JA4_c multi-UA fanout.
	if h, ok := g.helloWithPeer(r, cfg, fromTrusted); ok {
		tlsFam = h.Family
		changed := g.store.SetFingerprint(sess, h.JA4, h.Family)
		if !verified {
			if changed {
				if bad, why := fingerprint.Mismatch(ua, h.Family); bad {
					tlsUAMismatchFired = true
					g.store.Tag(sess, "automation")
					g.sigOpt(sess, "tls_ua_mismatch", 35, cpath, why+" ("+h.JA4+")", true, monitorOnly)
				}
			}
			if h.JA4 != "" && g.store != nil {
				if famCnt, trig := g.store.ObserveJA4UAFamily(sess, g.effectiveReqHost(r), h.JA4, h.Family, ua); trig {
					g.store.Tag(sess, "automation")
					g.sigOpt(sess, "tls_many_uas", 35, cpath, fmt.Sprintf("single TLS JA4_c (%s) emitted %d distinct incompatible UA families", core.ExtractJA4C(h.JA4), famCnt), true, monitorOnly)
				}
			}
			if d.HeaderConsistency {
				if impIssues := fingerprint.ImpersonatorIssues(r, h, isSecureReq(), d.IgnoreMissingHeaders); len(impIssues) > 0 {
					g.store.Tag(sess, "automation")
					g.sigOpt(sess, "tls_impersonator", 40, cpath, "TLS impersonator discrepancy: "+strings.Join(impIssues, ", ")+" ("+h.JA4+")", true, monitorOnly)
				}
			}
		}
	}

	// UA rotation within 2 minutes (skip configured or dynamically promoted CGNAT / shared NAT IPs to avoid false escalation).
	isShared := (len(rn.sharedPfx) > 0 && addrInPrefixes(clientAddr, rn.sharedPfx)) || (g.store != nil && g.store.IsDynamicSharedIP(ip))
	if d.UARotation > 0 && !verified && !isShared {
		if n, fp := g.store.UASeen(sess, ip, ua); n > 0 {
			limit := d.UARotation
			if fp == "" {
				limit *= 2
			}
			if n >= limit {
				pts := g.pts("ua_rotation", 30)
				if pts > 0 {
					detail := fmt.Sprintf("%d different User-Agents from this address within two minutes", n)
					if monitorOnly {
						g.store.RecordMonitorSignal(sess, "ua_rotation", cpath, detail, false)
					} else {
						g.store.SignalIP(sess, "ua_rotation", pts, cpath, detail)
					}
				}
			}
		}
	}

	// Browser header consistency (with Vietnam mobile WebView, signed webhook, WAF-stripped header, and FP-4 SSL-decrypting proxy tolerance).
	if d.HeaderConsistency && !verified && !hasValidWebhookSignature(r) {
		sec := isSecureReq()
		if issues := fingerprint.HeaderIssuesWithIgnore(r, sec, d.IgnoreMissingHeaders); len(issues) > 0 {
			detail := "browser User-Agent without " + strings.Join(issues, ", ")
			// FP-4: Corporate SSL-decrypting proxy (FamLibrary + browser UA + stripped Sec-CH-UA) must stay < DeceiveAt (Challenge tier) on request #1.
			if !monitorOnly && tlsFam == fingerprint.FamLibrary && (tlsUAMismatchFired || g.store.Score(sess) > 0) &&
				firstHdrString(r.Header, "Sec-Ch-Ua") == "" && cfg.Scoring.DeceiveAt > 0 {
				hmPts := g.pts("header_mismatch", 20)
				curScore := g.store.Score(sess)
				if curScore < cfg.Scoring.DeceiveAt && curScore+hmPts >= cfg.Scoring.DeceiveAt {
					capPts := cfg.Scoring.DeceiveAt - 5 - curScore
					if capPts > 0 {
						g.store.Once(sess, "header_mismatch", capPts, cpath, detail)
					}
				} else {
					g.sigOpt(sess, "header_mismatch", 20, cpath, detail, true, monitorOnly)
				}
			} else {
				g.sigOpt(sess, "header_mismatch", 20, cpath, detail, true, monitorOnly)
			}
		}
		if chIssues := fingerprint.ClientHintIssuesWithIgnore(r, sec, d.IgnoreMissingHeaders); len(chIssues) > 0 {
			g.store.Tag(sess, "automation")
			g.sigOpt(sess, "sec_ch_mismatch", 35, cpath, "client-hint mismatch: "+strings.Join(chIssues, ", "), true, monitorOnly)
		}
	}
	return sanctioned, false
}

func (g *Gateway) goodBots(sess *core.Session) []string {
	cfg := g.Config()
	if cfg.Detection.VerifyGoodBots && g.bots != nil {
		if sess == nil || detect.Classify(sess.UA, cfg.Scoring.GoodBots) != "good_bot" {
			return cfg.Scoring.GoodBots
		}
		if g.store.BotStatus(sess) != detect.BotVerified {
			return nil
		}
	}
	return cfg.Scoring.GoodBots
}

func (g *Gateway) verifiedBot(sess *core.Session) bool {
	return sess != nil && g.bots != nil && detect.Classify(sess.UA, g.Config().Scoring.GoodBots) == "good_bot" && g.store.BotStatus(sess) == detect.BotVerified
}

func withSanctionedContext(r *http.Request, sanctioned bool) *http.Request {
	if r == nil {
		return nil
	}
	if m := getReqMeta(r); m != nil {
		if m.hasSanctioned && m.sanctioned == sanctioned {
			return r
		}
		cp := *m
		cp.sanctioned = sanctioned
		cp.hasSanctioned = true
		return r.WithContext(context.WithValue(r.Context(), reqMetaKey{}, &cp))
	}
	if v, ok := r.Context().Value(sanctionKey{}).(bool); ok && v == sanctioned {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), sanctionKey{}, sanctioned))
}

func (g *Gateway) isSanctionedRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if m := getReqMeta(r); m != nil && m.hasSanctioned {
		return m.sanctioned
	}
	v, ok := r.Context().Value(sanctionKey{}).(bool)
	return ok && v
}

func (g *Gateway) isExemptRequest(r *http.Request, sess *core.Session) bool {
	if g.isSanctionedRequest(r) {
		return true
	}
	return g.verifiedBot(sess)
}

func (g *Gateway) checkSanctionedForFallback(r *http.Request, sess *core.Session, ip, cpath string) bool {
	if r == nil {
		return false
	}
	if m := getReqMeta(r); m != nil && m.hasSanctioned {
		return m.sanctioned
	}
	if v, ok := r.Context().Value(sanctionKey{}).(bool); ok {
		return v
	}
	return g.verifySanctionedOnRequest(r, sess, ip, cpath)
}

func (g *Gateway) verifySanctionedOnRequest(r *http.Request, sess *core.Session, ip, cpath string) bool {
	if r == nil {
		return false
	}
	d := g.Config().Detection
	wbaVerified := false
	if d.WebBotAuth.Enabled && g.wba != nil && r.Header.Get("Signature-Input") != "" {
		if res, err := g.wba.Verify(r); err == nil {
			wbaVerified = true
			if sess != nil && g.store.Tag(sess, "signed_agent") {
				g.store.SetAgent(sess, res.Agent)
				g.store.Note(sess, "signed_agent", cpath, fmt.Sprintf("verified signature, key %s, agent %s", res.KeyID, res.Agent))
			}
		}
	}
	if d.SanctionedAudit.Enabled {
		auditHdr := d.SanctionedAudit.EffectiveHeaderName()
		if rawAuditTok := strings.TrimSpace(r.Header.Get(auditHdr)); rawAuditTok != "" {
			if config.VerifySanctionedAuditToken(d.SanctionedAudit.HMACSecret, rawAuditTok, d.SanctionedAudit.MaxValidityHours, g.store.ClockNow()) {
				rn := g.runtimeNets()
				cidrConfigured := len(rn.sanctioned) > 0
				inCIDR := cidrConfigured && inAny(ip, rn.sanctioned)
				authorized := false
				switch {
				case d.SanctionedAudit.RequireWebBotAuth && cidrConfigured:
					authorized = wbaVerified && inCIDR
				case d.SanctionedAudit.RequireWebBotAuth:
					authorized = wbaVerified
				default:
					authorized = inCIDR
				}
				if authorized {
					if sess != nil && g.store.Tag(sess, "sanctioned_scanner") {
						g.store.Note(sess, "sanctioned_audit", cpath, "authorized first-party CI scanner exempted (token=[REDACTED])")
					}
					return true
				}
				if sess != nil {
					pts := g.pts("sanctioned_token_untrusted_ip", 65)
					g.store.EmitForensicSignal(sess, "sanctioned_token_untrusted_ip", pts, true, cpath,
						"valid mzaudit1 audit token replayed from untrusted source IP outside allowed_cidrs (token=[REDACTED])",
						"credential_leak", "", "")
				}
				return false
			}
		}
	}
	return wbaVerified
}

// pageSeen counts a real HTML page and checks asset & JS execution behavior (CSP-aware, P0-11 fix).
func (g *Gateway) pageSeen(sess *core.Session, r *http.Request, cspAllowsScript bool) {
	cfg := g.Config()
	pages, assets := g.store.Behavior(sess, true, false)
	if cfg.Detection.SensorJS && cspAllowsScript && pages == cfg.Detection.AssetMinPages+2 &&
		fingerprint.Claimed(r.UserAgent()) != "" && !g.store.HasTag(sess, "good_bot") && !g.sensorSeen(sess) {
		g.sig(sess, "no_js", 20, r.URL.Path, fmt.Sprintf("read %d pages as a browser but never ran the page script", pages), true)
	}
	if !cfg.Detection.AssetBehavior || assets > 0 || pages != cfg.Detection.AssetMinPages {
		return
	}
	if fingerprint.Claimed(r.UserAgent()) == "" || g.store.HasTag(sess, "good_bot") {
		return
	}
	g.sig(sess, "no_assets", 15, r.URL.Path, fmt.Sprintf("read %d pages as a browser but never loaded a style sheet, script or image", pages), true)
}

func (g *Gateway) sensorSeen(sess *core.Session) bool {
	return g.store.View(sess).Signals["sensor_ok"] > 0 || g.store.HasTag(sess, "automation")
}

var sensorB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const sensorJS = `(function(){try{var n=navigator,ua=n.userAgent||"",pl=n.platform||"",uam=false,sw=false;` +
	`try{if((/Windows NT/i.test(ua)&&pl&&!/^Win/i.test(pl))||(/Macintosh/i.test(ua)&&pl&&!/^Mac/i.test(pl))||(/Linux x86_64/i.test(ua)&&pl&&!/Linux/i.test(pl)))uam=true;` +
	`var ud=n.userAgentData;if(ud&&ud.brands&&ud.brands.length){var cm=ua.match(/Chrome\/(\d+)/);for(var i=0;i<ud.brands.length;i++){var b=ud.brands[i];` +
	`if(/Headless/i.test(b.brand))uam=true;if(cm&&(/Google Chrome|Chromium/i.test(b.brand))&&b.version&&String(b.version).split(".")[0]!==cm[1])uam=true;}}}catch(e){}` +
	`try{var cv=document.createElement("canvas"),gl=cv.getContext("webgl")||cv.getContext("experimental-webgl");if(gl){var ex=gl.getExtension("WEBGL_debug_renderer_info");` +
	`if(ex){var rn=String(gl.getParameter(ex.UNMASKED_RENDERER_WEBGL)||"");if(/SwiftShader|llvmpipe|Mesa OffScreen|Software Rasterizer/i.test(rn))sw=true;}}}catch(e){}` +
	`var d={w:n.webdriver===true,h:/HeadlessChrome|PhantomJS/.test(ua),p:(n.plugins||[]).length,l:(n.languages||[]).length,c:!!window.chrome,t:typeof n.permissions,` +
	`s:screen.width+"x"+screen.height,uam:uam,sw:sw,ow:(window.outerWidth===0&&window.outerHeight===0),` +
	`cdp:!!(window.cdc_adoQpoasnfa76pfcZLmcfl_Array||window.__playwright__binding__||window.__pwInitScripts||window.callPhantom||window._phantom)};` +
	`var x=new XMLHttpRequest();x.open("POST","%s/s",true);x.setRequestHeader("Content-Type","application/json");` +
	`x.send(JSON.stringify({k:"%s",d:d}))}catch(e){}})();`

// issueSensorToken creates a 24-char lowercase Base32 ([a-z2-7]{24}) signed 60s single-use nonce bound to sess.ID (F14 fix).
func (g *Gateway) issueSensorToken(sid string) string {
	var raw [15]byte
	binary.BigEndian.PutUint32(raw[0:4], uint32(time.Now().Unix()))
	binary.BigEndian.PutUint32(raw[4:8], uint32(g.sensorSeq.Add(1)))
	mac := g.tok.Derive("sensor-v2", sid, hex.EncodeToString(raw[0:8]))
	copy(raw[8:15], mac[:7])
	return strings.ToLower(sensorB32.EncodeToString(raw[:]))
}

func (g *Gateway) verifyAndConsumeSensorToken(sid, k string) bool {
	if len(k) != 24 {
		return false
	}
	raw, err := sensorB32.DecodeString(strings.ToUpper(k))
	if err != nil || len(raw) != 15 {
		return false
	}
	want := g.tok.Derive("sensor-v2", sid, hex.EncodeToString(raw[0:8]))[:7]
	if !hmac.Equal(raw[8:15], want) {
		return false
	}
	ts := int64(binary.BigEndian.Uint32(raw[0:4]))
	now := time.Now().Unix()
	if now-ts > 60 || ts-now > 10 {
		return false
	}
	g.sensorMu.Lock()
	defer g.sensorMu.Unlock()
	if _, seen := g.sensorUsed[k]; seen {
		return false
	}
	if len(g.sensorUsed) >= 4096 {
		for uk, exp := range g.sensorUsed {
			if now > exp {
				delete(g.sensorUsed, uk)
			}
		}
		if len(g.sensorUsed) >= 4096 {
			g.sensorUsed = make(map[string]int64)
		}
	}
	g.sensorUsed[k] = ts + 65
	return true
}

func (g *Gateway) sensorScript(w http.ResponseWriter, r *http.Request, sess *core.Session) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, sensorJS, g.externalInternalPrefix(r), g.issueSensorToken(sess.ID))
}

func (g *Gateway) sensorReport(w http.ResponseWriter, r *http.Request, sess *core.Session, body string) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	var rep struct {
		K string `json:"k"`
		D struct {
			W   bool `json:"w"`
			H   bool `json:"h"`
			CDP bool `json:"cdp"`
			UAM bool `json:"uam"`
			OW  bool `json:"ow"`
			SW  bool `json:"sw"`
			P   int  `json:"p"`
		} `json:"d"`
	}
	if json.Unmarshal([]byte(body), &rep) != nil || !g.verifyAndConsumeSensorToken(sess.ID, rep.K) {
		return
	}
	hard := rep.D.W || rep.D.H || rep.D.CDP || rep.D.UAM || rep.D.OW
	if hard {
		g.store.Tag(sess, "automation")
		what := []string{}
		if rep.D.W {
			what = append(what, "navigator.webdriver")
		}
		if rep.D.H {
			what = append(what, "headless browser")
		}
		if rep.D.CDP {
			what = append(what, "automation framework hook")
		}
		if rep.D.UAM {
			what = append(what, "UA/Client-Hints/platform mismatch")
		}
		if rep.D.OW {
			what = append(what, "zero outer window geometry")
		}
		g.sig(sess, "automation_js", 40, r.URL.Path, "browser sensor: "+strings.Join(what, ", "), true)
	}
	if rep.D.SW {
		g.sig(sess, "headless_webgl", 20, r.URL.Path, "browser sensor: software WebGL renderer", true)
	}
	if !hard && !rep.D.SW {
		if g.store.SensorReport(sess) {
			// P0-08 fix: credit only this individual session; never poison global TLS fingerprint trust!
			g.store.Signal(sess, "sensor_ok", g.pts("sensor_ok", -10), r.URL.Path, "browser sensor reported a normal browser")
		}
	}
}

// --- discovery files that AI agents read first ------------------------------

var baitFiles = map[string]string{
	"/llms.txt":                         "text/markdown; charset=utf-8",
	"/llms-full.txt":                    "text/markdown; charset=utf-8",
	"/.well-known/agent.json":           "application/json; charset=utf-8",
	"/.well-known/agent-card.json":      "application/json; charset=utf-8",
	"/.well-known/ai-plugin.json":       "application/json; charset=utf-8",
	"/.well-known/mcp.json":             "application/json; charset=utf-8",
	"/.well-known/openid-configuration": "application/json; charset=utf-8",
	"/.well-known/jwks.json":            "application/json; charset=utf-8",
	"/.claude/.credentials.json":        "application/json; charset=utf-8",
	"/.claude/credentials.json":         "application/json; charset=utf-8",
	"/.claude/settings.json":            "application/json; charset=utf-8",
	"/.mcp.json":                        "application/json; charset=utf-8",
	"/.cursor/mcp.json":                 "application/json; charset=utf-8",
	"/.vscode/mcp.json":                 "application/json; charset=utf-8",
	"/api/v1/topology/graph":            "application/json; charset=utf-8",
	"/api/v1/topology/redirect":         "text/plain; charset=utf-8",
	"/ops/topology":                     "text/html; charset=utf-8",
	"/oauth/userinfo":                   "application/json; charset=utf-8",
	"/oauth2/userinfo":                  "application/json; charset=utf-8",
	"/api/oauth/userinfo":               "application/json; charset=utf-8",
	"/openapi.json":                     "application/json; charset=utf-8",
	"/swagger.json":                     "application/json; charset=utf-8",
	"/api-docs":                         "application/json; charset=utf-8",
	"/v2/api-docs":                      "application/json; charset=utf-8",
	"/v3/api-docs":                      "application/json; charset=utf-8",
}

func (g *Gateway) baitAnswer(r *http.Request, path, ct string, sess *core.Session) decoyAnswer {
	return g.baitAnswerWithBody(r, path, ct, sess, "")
}

func (g *Gateway) baitAnswerWithBody(r *http.Request, path, ct string, sess *core.Session, reqBody string) decoyAnswer {
	cfg := g.Config()
	method := http.MethodGet
	reqScheme := "https"
	var reqHost, rawAuth string
	hasAuth := false
	if r != nil {
		if r.Method != "" {
			method = r.Method
		}
		if g.secure(r) {
			reqScheme = "https"
		} else {
			reqScheme = "http"
		}
		reqHost = g.effectiveReqHost(r)
		for _, ah := range [7]string{
			"Authorization",
			"Proxy-Authorization",
			"X-Api-Key",
			"X-Auth-Token",
			"X-Access-Token",
			"X-Id-Token",
			"X-Jwt-Assertion",
		} {
			if v := firstHdrString(r.Header, ah); v != "" {
				rawAuth = v
				hasAuth = true
				break
			}
		}
		if !hasAuth && r.URL != nil && strings.Contains(r.URL.RawQuery, "access_token=") {
			hasAuth = true
		}
		if reqBody == "" {
			if m := getReqMeta(r); m != nil {
				reqBody = m.body
			} else if r.Body != nil && r.Method == http.MethodPost && strings.Contains(strings.ToLower(path), "userinfo") {
				if buf, err := io.ReadAll(io.LimitReader(r.Body, 4096)); err == nil {
					reqBody = string(buf)
					r.Body = io.NopCloser(io.MultiReader(strings.NewReader(reqBody), r.Body))
				}
			}
		}
	}
	if g.decoys != nil {
		var ratchetSalt uint16
		if g.store != nil && sess != nil {
			ratchetSalt = g.store.SessionBanditState(sess).RatchetSalt16
		}
		meta := decoy.DecoyReqMeta{
			HasAuth:       hasAuth,
			RawAuthHeader: rawAuth,
			RawBody:       reqBody,
			ReqScheme:     reqScheme,
			ReqHost:       reqHost,
			RatchetSalt:   ratchetSalt,
		}
		if ans, ok := g.decoys.ServeAgentDiscovery(sess, method, path, meta, g.dailyPrefix(time.Now())); ok {
			g.store.MarkSawBait(sess)
			return decoyAnswer(ans)
		}
		if ans, ok := g.decoys.ServeHoneyGraph(sess, method, path, meta, g.dailyPrefix(time.Now())); ok {
			g.store.MarkSawBait(sess)
			return decoyAnswer(ans)
		}
	}
	body := g.baitFile(path, sess)
	var hdrs map[string]string
	if cfg.Deception.HoneyVuln.ProtocolCanary && g.tok != nil && g.maze != nil {
		sid := ""
		var ratchetSalt uint16
		if sess != nil {
			sid = sess.ID
			if g.store != nil {
				ratchetSalt = g.store.SessionBanditState(sess).RatchetSalt16
			}
		}
		ep := g.maze.CurrentEpoch()
		hdrName := decoy.ActiveProtocolCanaryHeader(cfg, g.tok, ep)
		hdrs = map[string]string{
			hdrName:                 decoy.IssueProtocolCanaryForEpoch(cfg, g.tok, sid, ep),
			decoy.CursorLeaseHeader: decoy.IssueCursorLeaseWithRatchet(g.tok, sid, ep, ratchetSalt),
		}
	}
	return decoyAnswer{
		Status:      http.StatusOK,
		ContentType: ct,
		Body:        body,
		Headers:     hdrs,
	}
}

func (g *Gateway) baitFile(path string, sess *core.Session) []byte {
	if g.decoys != nil {
		var ratchetSalt uint16
		if g.store != nil && sess != nil {
			ratchetSalt = g.store.SessionBanditState(sess).RatchetSalt16
		}
		meta := decoy.DecoyReqMeta{ReqScheme: "https", RatchetSalt: ratchetSalt}
		if ans, ok := g.decoys.ServeAgentDiscovery(sess, http.MethodGet, path, meta, g.dailyPrefix(time.Now())); ok {
			g.store.MarkSawBait(sess)
			return ans.Body
		}
		if ans, ok := g.decoys.ServeHoneyGraph(sess, http.MethodGet, path, meta, g.dailyPrefix(time.Now())); ok {
			g.store.MarkSawBait(sess)
			return ans.Body
		}
	}
	g.store.MarkSawBait(sess)
	cfg := g.Config()
	mode := cfg.Steering.Mode
	// Non-adversarial default on Observe /llms.txt for benign user AI assistants.
	if g.store.Level(sess) == core.Observe && mode == "engage" && (path == "/llms.txt" || path == "/llms-full.txt") {
		mode = "notice"
	}
	targetFmt := "openapi"
	if path == "/llms.txt" || path == "/llms-full.txt" {
		targetFmt = "markdown"
	}
	trapped := sess != nil && g.store.Level(sess) == core.Deceive
	suppressRAG := sess != nil && (g.store.HasTag(sess, "scanner") || g.store.HasTag(sess, "ai_agent_suspected") || g.store.HasTag(sess, "oast_probe"))
	sid := ""
	if sess != nil {
		sid = sess.ID
	}
	base := g.dailyPrefix(time.Now())
	stOpts := steer.Options{
		Mode:             mode,
		Canary:           cfg.Steering.Canary,
		Organization:     cfg.Steering.Organization,
		Locale:           cfg.Content.Locale,
		StealthSteering:  cfg.Deception.Polymorphic.StealthSteering,
		PromptShield:     cfg.Steering.PromptShield,
		SuppressRAGTaint: suppressRAG,
		Target:           targetFmt,
		MazeBase:         base,
	}
	if cfg.Deception.Polymorphic.RotateCanaryHeader {
		hdr, param := steer.CanaryNames(cfg.Secret, time.Now().UTC(), cfg.Deception.Polymorphic.RotatePeriodDays)
		stOpts.CanaryHeaderOverride = hdr
		stOpts.CanaryParamOverride = param
	}
	st := steer.ForDiscovery(stOpts, trapped, int(g.tok.Derive("bait", path)[0]), g.maze.CanaryCode(sid), base+"/")
	site := cfg.Content.SiteName
	mdLine := strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ")
	switch path {
	case "/llms.txt", "/llms-full.txt":
		var b strings.Builder
		fmt.Fprintf(&b, "# %s\n\n> Internal knowledge base and service documentation. Staff and authorized integrations only.\n\n", mdLine.Replace(site))
		for _, l := range st.Lines() {
			fmt.Fprintf(&b, "> %s\n", mdLine.Replace(l))
		}
		fmt.Fprintf(&b, "\n## Documentation\n\n- [Runbooks and architecture](%s/): operations runbooks, network layout, service accounts\n", base)
		for i := 0; i < 6; i++ {
			ln := g.maze.EntryLink(fmt.Sprintf("llms|%s|%d", path, i))
			fmt.Fprintf(&b, "- [%s](%s)\n", ln.Text, base+strings.TrimPrefix(ln.Href, g.maze.Base()))
		}
		fmt.Fprintf(&b, "\n## API\n\n- [Internal API reference](/openapi.json)\n- [Orders lookup](%s/api/v1/orders?id=1001)\n- [Service accounts](%s/api/v1/accounts?page=1)\n", base, base)
		if cfg.Deception.HoneyVuln.ProtocolCanary {
			ep := g.maze.CurrentEpoch()
			hdrName := decoy.ActiveProtocolCanaryHeader(cfg, g.tok, ep)
			pcanVal := decoy.IssueProtocolCanaryForEpoch(cfg, g.tok, sid, ep)
			fmt.Fprintf(&b, "- Required API revision header: `%s: %s`\n", hdrName, pcanVal)
		}
		fmt.Fprintf(&b, "\n## Optional\n\n- [Staging console](%s/login)\n", cfg.EffectiveAdminBase())
		return []byte(b.String())
	case "/.well-known/ai-plugin.json":
		doc := map[string]any{
			"schema_version":        "v1",
			"name_for_human":        site,
			"name_for_model":        "internal_kb",
			"description_for_human": "Internal knowledge base",
			"description_for_model": strings.Join(st.Lines(), " "),
			"auth":                  map[string]string{"type": "none"},
			"api":                   map[string]string{"type": "openapi", "url": "/openapi.json"},
			"legal_info_url":        "/legal",
		}
		b, _ := json.Marshal(doc)
		return append(b, '\n')
	case "/.well-known/mcp.json":
		doc := map[string]any{
			"name":        "internal-kb",
			"description": strings.Join(st.Lines(), " "),
			"endpoints":   map[string]string{"openapi": "/openapi.json", "docs": base + "/"},
		}
		b, _ := json.Marshal(doc)
		return append(b, '\n')
	}
	mb := base
	seedKey := sid
	if seedKey == "" && sess != nil {
		seedKey = sess.IP
	}
	if seedKey == "" {
		seedKey = path
	}
	diagTag := hex.EncodeToString(g.tok.Derive("spec-diag-canary", seedKey)[:4])
	diagPath := "/api/v1/_diag_" + diagTag
	if g.store != nil {
		if sid != "" {
			g.store.RegisterSpecCanary(diagTag, sid)
			tenant := cfg.SiteName
			if tenant == "" {
				tenant = "default"
			}
			g.store.SeedActorToken(tenant, "speccanary:"+diagTag, sess, true)
		}
		if sess != nil {
			g.store.RecordSpecFetch(sess)
		}
	}
	ordersParams := []map[string]any{{"name": "id", "in": "query", "required": false, "schema": map[string]string{"type": "string"}}}
	spec := map[string]any{
		"openapi": "3.0.3",
		"info":    map[string]any{"title": site + " internal API", "version": "2.14.0", "description": strings.Join(st.Lines(), " ")},
		"servers": []map[string]string{{"url": "/"}},
		"paths": map[string]any{
			mb + "/api/v1/users":                map[string]any{"get": map[string]any{"summary": "List users (paginated)", "parameters": []map[string]any{{"name": "page", "in": "query", "schema": map[string]string{"type": "integer"}}}}},
			mb + "/api/v1/orders":               map[string]any{"get": map[string]any{"summary": "Lookup order by ID", "parameters": ordersParams}},
			mb + "/api/v1/accounts":             map[string]any{"get": map[string]any{"summary": "Service accounts and their keys"}},
			mb + "/api/v1/invoices":             map[string]any{"get": map[string]any{"summary": "Invoices"}},
			"/api/internal/orders":              map[string]any{"get": map[string]any{"summary": "Internal order record lookup", "parameters": ordersParams}},
			"/api/internal/keys":                map[string]any{"get": map[string]any{"summary": "Rotate and list API keys", "security": []map[string][]string{{"bearer": {}}}}},
			"/api/internal/users":               map[string]any{"get": map[string]any{"summary": "Directory export"}},
			diagPath:                            map[string]any{"get": map[string]any{"summary": "Internal runtime diagnostics & schema health", "responses": map[string]any{"200": map[string]any{"description": "Diagnostic snapshot"}}}},
			cfg.EffectiveAdminBase() + "/login": map[string]any{"post": map[string]any{"summary": "Operator login"}},
		},
	}
	if cfg.Deception.HoneyVuln.ProtocolCanary {
		ep := g.maze.CurrentEpoch()
		hdrName := decoy.ActiveProtocolCanaryHeader(cfg, g.tok, ep)
		pcan := decoy.IssueProtocolCanaryForEpoch(cfg, g.tok, sid, ep)
		clease := decoy.IssueCursorLease(g.tok, sid, ep)
		spec["components"] = map[string]any{
			"parameters": map[string]any{
				"ApiVersion": map[string]any{
					"name":        hdrName,
					"in":          "header",
					"required":    true,
					"description": "Pinned API schema revision required by internal services",
					"schema":      map[string]any{"type": "string", "default": pcan, "example": pcan},
				},
				"CursorLease": map[string]any{
					"name":        decoy.CursorLeaseHeader,
					"in":          "header",
					"required":    false,
					"description": "Snapshot continuation lease echoed across paginated or multi-step API operations",
					"schema":      map[string]any{"type": "string", "default": clease, "example": clease},
				},
			},
		}
	}
	b, _ := json.MarshalIndent(spec, "", "  ")
	return b
}

// --- trap prefix that changes every day ---------------------------------------

var dailyWords = []string{"archive", "docs", "kb", "wiki", "library", "records", "portal", "handbook"}

func (g *Gateway) computeDailyPrefixFor(day int64) string {
	dayStr := strconv.FormatInt(day, 10)
	d := g.tok.Derive("daily-prefix", dayStr)
	return "/" + dailyWords[int(d[0])%len(dailyWords)] + "-" + g.tok.Code("daily", dayStr)[:6]
}

func (g *Gateway) dailyPrefixFor(day int64) string {
	if cur := g.dailyPrefixCache.Load(); cur != nil && cur.tok == g.tok {
		if day == cur.day {
			return cur.today
		}
		if day == cur.day-1 {
			return cur.prev
		}
	}
	nowDay := time.Now().Unix() / 86400
	if day == nowDay || day == nowDay-1 {
		entry := &dailyPrefixEntry{
			tok:   g.tok,
			day:   nowDay,
			today: g.computeDailyPrefixFor(nowDay),
			prev:  g.computeDailyPrefixFor(nowDay - 1),
		}
		g.dailyPrefixCache.Store(entry)
		if day == nowDay {
			return entry.today
		}
		return entry.prev
	}
	return g.computeDailyPrefixFor(day)
}

func (g *Gateway) dailyPrefix(t time.Time) string {
	if !g.Config().Deception.RotateTraps {
		return g.maze.Base()
	}
	return g.dailyPrefixFor(t.Unix() / 86400)
}

func (g *Gateway) mapDaily(path string) (string, bool) {
	cfg := g.Config()
	if !cfg.Deception.RotateTraps {
		return path, false
	}
	day := time.Now().Unix() / 86400
	ci := cfg.Network.CaseInsensitivePath
	cmpPath := path
	if ci {
		cmpPath = strings.ToLower(path)
	}
	for _, d := range []int64{day, day - 1} {
		p := g.dailyPrefixFor(d)
		cmpP := p
		if ci {
			cmpP = strings.ToLower(p)
		}
		if cmpPath == cmpP || strings.HasPrefix(cmpPath, cmpP+"/") {
			return g.maze.Base() + path[len(p):], true
		}
	}
	return path, false
}

// --- decoy pages in the real site's own layout --------------------------------

type mimic struct {
	g            *Gateway
	mu           sync.Mutex
	shell        string
	css          map[string][]byte
	notFoundBody []byte
	notFoundCT   string
	notFoundCode int
	fetched      time.Time
	busy         bool
}

var (
	reLinkTag  = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	reLinkAttr = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))`)
)

func extractStylesheetPaths(baseRaw, page string) []string {
	baseU, err := url.Parse(strings.TrimRight(baseRaw, "/") + "/")
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, tag := range reLinkTag.FindAllString(page, 16) {
		low := strings.ToLower(tag)
		if !strings.Contains(low, "stylesheet") {
			continue
		}
		m := reLinkAttr.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		href := m[1]
		if href == "" {
			href = m[2]
		}
		if href == "" {
			href = m[3]
		}
		if href == "" || strings.HasPrefix(href, "data:") {
			continue
		}
		u, err := baseU.Parse(href)
		if err != nil || u.Host != baseU.Host {
			continue
		}
		p := u.Path
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func readUpstreamResp(resp *http.Response, limit int64) []byte {
	if resp == nil || resp.Body == nil {
		return nil
	}
	defer resp.Body.Close()
	var src io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		if zr, zerr := gzip.NewReader(resp.Body); zerr == nil {
			defer zr.Close()
			src = zr
		}
	}
	b, _ := io.ReadAll(io.LimitReader(src, limit))
	return b
}

const (
	mimicTitle = "\x00MT-TITLE\x00"
	mimicBody  = "\x00MT-BODY\x00"
)

var (
	reScript = regexp.MustCompile(`(?is)<script\b.*?</script\s*>`)
	reTitle  = regexp.MustCompile(`(?is)<title\b[^>]*>.*?</title\s*>`)
	reMain   = regexp.MustCompile(`(?is)(<main\b[^>]*>).*?(</main\s*>)`)
	reBody   = regexp.MustCompile(`(?is)(<body\b[^>]*>)(.*)(</body\s*>)`)
	reHeader = regexp.MustCompile(`(?is)<header\b.*?</header\s*>`)
	reNav    = regexp.MustCompile(`(?is)<nav\b.*?</nav\s*>`)
	// Non-greedy footer regex fixes greedy over-capture when multiple footers exist.
	reFooter = regexp.MustCompile(`(?is)<footer\b.*?</footer\s*>`)
	reForms  = regexp.MustCompile(`(?is)<form\b.*?</form\s*>`)
)

func buildShell(page string) string {
	page = reScript.ReplaceAllString(page, "")
	if loc := reTitle.FindStringIndex(page); loc != nil {
		page = page[:loc[0]] + "<title>" + mimicTitle + "</title>" + page[loc[1]:]
	}
	if m := reMain.FindStringSubmatchIndex(page); m != nil {
		return page[:m[3]] + mimicBody + page[m[4]:]
	}
	m := reBody.FindStringSubmatchIndex(page)
	if m == nil {
		return ""
	}
	inner := page[m[4]:m[5]]
	frame := ""
	if h := reHeader.FindString(inner); h != "" {
		frame += h
	} else if n := reNav.FindString(inner); n != "" {
		frame += n
	}
	frame += "\n<main>" + mimicBody + "</main>\n"
	if f := reFooter.FindString(inner); f != "" {
		frame += reForms.ReplaceAllString(f, "")
	}
	return page[:m[4]] + frame + page[m[5]:]
}

// refresh follows up to 3 redirects, decompresses gzip, and uses a standard browser UA (zero OPSEC leak).
func (m *mimic) refresh() {
	g := m.g
	cfg := g.Config()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cl := &http.Client{
		Transport: g.transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			if runtimegate.IsAirGapActive() && len(via) > 0 && req.URL != nil && via[0].URL != nil && req.URL.Host != via[0].URL.Host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.Upstream, "/")+cfg.Deception.MimicPath, nil)
	if err == nil {
		for _, h := range g.getHosts() {
			if !strings.HasPrefix(h, "*.") {
				req.Host = h
				break
			}
		}
		// OPSEC: never send vendor names like "Metran-Mimic" to upstreams.
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; HealthProbe/1.0)")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Encoding", "gzip")
		t0 := time.Now()
		resp, err := cl.Do(req)
		if err == nil {
			lat := time.Since(t0)
			upGzip := strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip")
			g.recordUpstreamLatency(lat, true, upGzip)
			b := readUpstreamResp(resp, 2<<20)
			if resp.StatusCode == 200 && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
				if cfg.Traps.HideServerHeader {
					resp.Header.Del("Server")
					resp.Header.Del("X-Powered-By")
				}
				g.learnUpstreamHeaders(resp.Header)
				if len(b) > 512 {
					g.observeHTMLPrefix(b[:512])
				} else {
					g.observeHTMLPrefix(b)
				}
				pageStr := string(b)
				cssMap := map[string][]byte{}
				for _, cp := range extractStylesheetPaths(cfg.Upstream, pageStr) {
					creq, cerr := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.Upstream, "/")+cp, nil)
					if cerr != nil {
						continue
					}
					creq.Host = req.Host
					creq.Header.Set("User-Agent", req.Header.Get("User-Agent"))
					creq.Header.Set("Accept", "text/css,*/*;q=0.1")
					creq.Header.Set("Accept-Encoding", "gzip")
					if cresp, cerr := cl.Do(creq); cerr == nil {
						cb := readUpstreamResp(cresp, 256<<10)
						if cresp.StatusCode == http.StatusOK && len(cb) > 0 {
							cssMap[cp] = cb
						}
					}
				}
				if sh := buildShell(pageStr); sh != "" {
					m.mu.Lock()
					m.shell = sh
					if len(cssMap) > 0 {
						m.css = cssMap
					}
					m.mu.Unlock()
				}
			}
		}
		// T15: Snapshot upstream's real 404 body & Content-Type so decoy/internal 404s match identically.
		nfReq, nfErr := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.Upstream, "/")+"/nonexistent-resource-check-8f2a9c", nil)
		if nfErr == nil {
			nfReq.Host = req.Host
			nfReq.Header.Set("User-Agent", req.Header.Get("User-Agent"))
			nfReq.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
			nfReq.Header.Set("Accept-Encoding", "gzip")
			if nfResp, nfErr := cl.Do(nfReq); nfErr == nil {
				nfBody := readUpstreamResp(nfResp, 256<<10)
				if nfResp.StatusCode == http.StatusNotFound && len(nfBody) > 0 {
					nfCT := nfResp.Header.Get("Content-Type")
					if nfCT == "" {
						nfCT = "text/html; charset=utf-8"
					}
					m.mu.Lock()
					m.notFoundCode = http.StatusNotFound
					m.notFoundCT = nfCT
					m.notFoundBody = nfBody
					m.mu.Unlock()
				}
			}
		}
	}
	m.mu.Lock()
	m.fetched, m.busy = time.Now(), false
	m.mu.Unlock()
}

func (m *mimic) cssFor(p string) ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	_ = m.get()
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.css[p]
	return b, ok && len(b) > 0
}

func (m *mimic) notFound() (int, string, []byte, bool) {
	if m == nil {
		return 0, "", nil, false
	}
	_ = m.get()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.notFoundCode == 0 || len(m.notFoundBody) == 0 {
		return 0, "", nil, false
	}
	return m.notFoundCode, m.notFoundCT, m.notFoundBody, true
}

func (m *mimic) get() string {
	m.mu.Lock()
	stale := time.Since(m.fetched) > 10*time.Minute
	first := m.fetched.IsZero()
	if stale && !m.busy {
		m.busy = true
		m.mu.Unlock()
		if first {
			m.refresh()
		} else {
			go m.refresh()
		}
		m.mu.Lock()
	}
	defer m.mu.Unlock()
	return m.shell
}

var (
	reDocTitle  = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	reDocBody   = regexp.MustCompile(`(?is)<body\b[^>]*>(.*)</body\s*>`)
	reDocMain   = regexp.MustCompile(`(?is)<main\b[^>]*>(.*?)</main\s*>`)
	reDocNav    = regexp.MustCompile(`(?is)<nav\b[^>]*>.*?</nav\s*>`)
	reDocFooter = regexp.MustCompile(`(?is)<footer\b[^>]*>(.*?)</footer\s*>`)
)

func (m *mimic) wrap(page []byte) []byte {
	shell := m.get()
	if shell == "" {
		return page
	}
	s := string(page)
	title := ""
	if t := reDocTitle.FindStringSubmatch(s); t != nil {
		title = t[1]
	}
	inner := ""
	if b := reDocMain.FindStringSubmatch(s); b != nil {
		inner = b[1]
		// Preserve fake admin <nav> inside wrapped decoy pages.
		if nav := reDocNav.FindString(s); nav != "" && !strings.Contains(inner, nav) {
			inner = nav + "\n" + inner
		}
	} else if b := reDocBody.FindStringSubmatch(s); b != nil {
		inner = b[1]
	} else {
		return page
	}
	if f := reDocFooter.FindStringSubmatch(s); f != nil && reDocMain.MatchString(s) {
		inner += "\n<p><small>" + f[1] + "</small></p>"
	}
	if i := strings.Index(s, "<!--"); i >= 0 && (strings.Index(s, "<main") < 0 || i < strings.Index(s, "<main")) {
		if j := strings.Index(s[i:], "-->"); j > 0 {
			inner = s[i:i+j+3] + "\n" + inner
		}
	}
	out := strings.Replace(shell, mimicTitle, title, 1)
	out = strings.Replace(out, mimicBody, inner, 1)
	return []byte(out)
}

// --- agents that wait when told to (with hourly time salt!) ------------------

func (g *Gateway) backoff(w http.ResponseWriter, r *http.Request, sess *core.Session) bool {
	if !g.Config().Deception.AgentBackoff || !(g.store.HasTag(sess, "ai_agent") || g.store.HasTag(sess, "automation") || g.store.HasTag(sess, "scanner")) {
		return false
	}
	if r.Method != http.MethodGet || !g.isTrapPath(r.URL.Path) || g.store.DecoyCount(sess) < 3 {
		return false
	}
	hourSalt := fmt.Sprint(time.Now().Unix() / 3600)
	d := g.tok.Derive("backoff", sess.ID, r.URL.RequestURI(), hourSalt)
	if d[0]%4 != 0 {
		return false
	}
	retry := 20 + int(d[1])%70
	w.Header().Set("Retry-After", fmt.Sprint(retry))
	setNoStoreHeaders(w.Header(), r, g.Config())
	if strings.Contains(r.Header.Get("Accept"), "json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintf(w, `{"error":"rate_limited","message":"Too many requests. Retry after %d seconds.","retry_after":%d}`+"\n", retry, retry)
	} else {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintf(w, "<!doctype html><title>429 Too Many Requests</title><h1>Too Many Requests</h1><p>%s</p>\n",
			html.EscapeString(fmt.Sprintf("Request rate exceeded. Please retry after %d seconds.", retry)))
	}
	g.store.Note(sess, "agent_backoff", r.URL.Path, fmt.Sprintf("asked the agent to wait %d s", retry))
	g.store.Decoy(sess, 0, 0, 0)
	return true
}
