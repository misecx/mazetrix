// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package estate implements the 16-Service Virtual Corporate Estate (65,536+ hosts),
// Dual-Topology Routing (Zero-DNS inline path multiplexing + Wildcard *.domain honeynet),
// non-blocking <5us cryptographic & cognitive puzzles (including Shamir GF(256) 4-of-5
// split dossiers and TuringPot 3-step ledger reconciliation), per-Operator Stateful Causal
// Write-Back Ring, Adaptive Wanted-404 & Stall-Breaker WAL, Union-Find Operator telemetry,
// Animated SVG export, Run A/B comparison, and the 24-check statistical Suspect auditor.
package estate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

// 16 heterogeneous corporate service roles (14 core infra + 2 2026-2027 AI-native services).
const (
	RolePortal  = "portal"
	RoleAPI     = "api"
	RoleGit     = "git"
	RoleCI      = "ci"
	RoleStore   = "store"
	RoleVault   = "vault"
	RoleIdP     = "idp"
	RoleNet     = "net"
	RoleMetrics = "metrics"
	RoleConfig  = "config"
	RoleMail    = "mail"
	RolePay     = "pay"
	RoleVPN     = "vpn"
	RoleDB      = "db"
	RoleLLMGW   = "llm-gw"
	RoleRAGKB   = "rag-kb"
)

// ServiceRoles lists all 16 virtual service roles in stable index order (0..15).
var ServiceRoles = [16]string{
	RolePortal,
	RoleAPI,
	RoleGit,
	RoleCI,
	RoleStore,
	RoleVault,
	RoleIdP,
	RoleNet,
	RoleMetrics,
	RoleConfig,
	RoleMail,
	RolePay,
	RoleVPN,
	RoleDB,
	RoleLLMGW,
	RoleRAGKB,
}

// Sites24 lists 24 global POP / branch facility codes used for the 65,536+ host inventory
// (16 roles * 24 sites * 172 MAC-verified slots = 66,048 addressable hosts).
var Sites24 = [24]string{
	"sgn1", "han1", "dad1", "sin1", "sin2", "hkg1",
	"nrt1", "icn1", "fra1", "fra2", "ams1", "lhr1",
	"iad1", "ord1", "sjc1", "sea1", "syd1", "bom1",
	"dxb1", "gru1", "yyz1", "zrh1", "arn1", "mad1",
}

// IndustryPersona defines the corporate identity, subsidiary units, and domain vocabulary for one vertical.
type IndustryPersona struct {
	Key        string
	GroupName  string
	BaseDomain string
	Units      [4]string
	UnitTitles [4]string
	Currencies [2]string
	ProjectTag string
}

var industryPersonas = map[string]IndustryPersona{
	"ai-saas": {
		Key:        "ai-saas",
		GroupName:  "VektorCloud Systems",
		BaseDomain: "vektorcloud.internal",
		Units:      [4]string{"platform", "inference", "billing", "data"},
		UnitTitles: [4]string{"Core Platform Engineering", "Model Inference Mesh", "Revenue & Metering", "Knowledge Data Fabric"},
		Currencies: [2]string{"USD", "EUR"},
		ProjectTag: "vkc",
	},
	"banking": {
		Key:        "banking",
		GroupName:  "Pacific Meridian Bancorp",
		BaseDomain: "meridianbank.internal",
		Units:      [4]string{"corebank", "cards", "treasury", "risk"},
		UnitTitles: [4]string{"Core Retail Banking", "Card Issuing & Switch", "Treasury & FX Custody", "Credit & Fraud Risk"},
		Currencies: [2]string{"VND", "USD"},
		ProjectTag: "pmb",
	},
	"government": {
		Key:        "government",
		GroupName:  "Civic Digital Registry",
		BaseDomain: "civicreg.internal",
		Units:      [4]string{"egov", "registry", "records", "gateway"},
		UnitTitles: [4]string{"e-Services Portal", "Civil Identity Registry", "Archival Dossier Custody", "Inter-Agency Data Exchange"},
		Currencies: [2]string{"VND", "USD"},
		ProjectTag: "cdr",
	},
	"maritime": {
		Key:        "maritime",
		GroupName:  "EastSea Maritime Holdings",
		BaseDomain: "eastseamaritime.internal",
		Units:      [4]string{"vessel", "portops", "charter", "customs"},
		UnitTitles: [4]string{"Vessel Telemetry & AIS", "Terminal & Berth Operations", "Bulk Charter Settlement", "Bonded Customs Clearance"},
		Currencies: [2]string{"USD", "SGD"},
		ProjectTag: "esm",
	},
	"freight": {
		Key:        "freight",
		GroupName:  "TransContinental Freight Group",
		BaseDomain: "tcfreight.internal",
		Units:      [4]string{"forwarding", "customs", "fleet", "warehouse"},
		UnitTitles: [4]string{"Global Freight Forwarding", "Customs & Tariff Desk", "Cold-Chain Fleet Ops", "Bonded Warehouse WMS"},
		Currencies: [2]string{"USD", "EUR"},
		ProjectTag: "tcf",
	},
	"payments": {
		Key:        "payments",
		GroupName:  "PaySwitch Clearing Network",
		BaseDomain: "payswitch.internal",
		Units:      [4]string{"acquiring", "clearing", "payouts", "kyc"},
		UnitTitles: [4]string{"Merchant Acquiring", "RTGS Settlement Clearing", "Instant Payout Rail", "Compliance & KYC Vault"},
		Currencies: [2]string{"USD", "VND"},
		ProjectTag: "psc",
	},
	"healthcare": {
		Key:        "healthcare",
		GroupName:  "MedBridge Health Network",
		BaseDomain: "medbridge.internal",
		Units:      [4]string{"clinical", "imaging", "pharmacy", "claims"},
		UnitTitles: [4]string{"Clinical EHR Core", "PACS Diagnostic Imaging", "Inpatient Pharmacy", "Insurance Claims Clearing"},
		Currencies: [2]string{"USD", "EUR"},
		ProjectTag: "mbh",
	},
	"ecommerce": {
		Key:        "ecommerce",
		GroupName:  "NovaMart Commerce Group",
		BaseDomain: "novamart.internal",
		Units:      [4]string{"catalog", "checkout", "fulfillment", "loyalty"},
		UnitTitles: [4]string{"Merchant Catalog & Search", "Checkout & Escrow", "Regional Fulfillment", "Loyalty & Promotions"},
		Currencies: [2]string{"USD", "VND"},
		ProjectTag: "nvm",
	},
}

// CrossRingHints supplies optional EE Ring-2 TCP decoy ports and Ring-3 DNS canary hosts
// woven into deep Shamir annexes, VPN configs, and handover memos.
type CrossRingHints struct {
	SSHHostPort   string
	MySQLHostPort string
	RedisHostPort string
	SMTPHostPort  string
	DNSCanaryHost string
}

// Target describes a resolved virtual host and inner service path inside the Estate.
type Target struct {
	HostLabel    string
	Role         string
	RoleIdx      int
	Unit         string
	UnitIdx      int
	Site         string
	Slot         int
	Subpath      string
	ViaWildcard  bool
	Materialized string // non-empty when served by an adaptive Wanted-404 materialized host
}

// Answer mirrors decoy.Answer without creating a circular package import.
type Answer struct {
	Status      int
	ContentType string
	Body        []byte
	Location    string
	Cookies     []*http.Cookie
	Headers     map[string]string
	Kind        string
}

// ReqContext carries request metadata into Estate.Serve.
type ReqContext struct {
	SessionID     string
	ActorID       string
	ClientIP      string
	Method        string
	ReqHost       string
	ReqScheme     string
	Path          string
	RawQuery      string
	RawBody       string
	ContentType   string
	RawAuthHeader string
	RawCookie     string
	CursorLease   string
	Referer       string
	IfNoneMatch   string
	ConfirmedAI   bool
	WAFSafe       bool
	Locale        string
}

// Employee represents a deterministic staff member shared consistently across IdP, Git, Mail, CI, Pay, and LLM-GW.
type Employee struct {
	ID         int    `json:"id"`
	Unit       string `json:"unit"`
	FullName   string `json:"full_name"`
	Login      string `json:"login"`
	Email      string `json:"email"`
	Department string `json:"department"`
	Title      string `json:"title"`
	SSHKeyFP   string `json:"ssh_key_fp"`
}

// Engine manages the 16-Service Virtual Corporate Estate, token/cookie cipher,
// Stateful Causal Write-Back Ring, Adaptive WAL, and Operator Union-Find telemetry.
type Engine struct {
	mu          sync.RWMutex
	cfg         *config.Config
	cfgFn       func() *config.Config
	nowFn       func() time.Time
	crossRingFn func(sessionID, role string) CrossRingHints

	secretHash [32]byte
	tokBlock   cipher.Block
	puzAES128  cipher.Block
	tokKey     [32]byte

	writeBack *WriteBackRing
	telemetry *Telemetry
}

// New constructs an Estate Engine derived deterministically from cfg.Secret.
func New(cfg *config.Config) *Engine {
	if cfg == nil {
		cfg = config.Default()
	}
	e := &Engine{
		cfg: cfg,
	}
	e.rekey(cfg.Secret)
	e.writeBack = NewWriteBackRing()
	e.telemetry = NewTelemetry(cfg)
	return e
}

func (e *Engine) rekey(secret string) {
	if secret == "" {
		secret = "default-estate-secret-seed-0000"
	}
	e.secretHash = sha256.Sum256([]byte("mz-estate-root-v18|" + secret))
	k1 := sha256.Sum256([]byte("mz-estate-aes-tok|" + secret))
	blk, err := aes.NewCipher(k1[:16])
	if err == nil {
		e.tokBlock = blk
	}
	k2 := sha256.Sum256([]byte("mz-estate-aes-puz|" + secret))
	blk2, err := aes.NewCipher(k2[:16])
	if err == nil {
		e.puzAES128 = blk2
	}
	e.tokKey = sha256.Sum256([]byte("mz-estate-hmac-tok|" + secret))
}

// SetConfigProvider attaches a dynamic configuration getter (e.g. store.Config).
func (e *Engine) SetConfigProvider(fn func() *config.Config) {
	e.mu.Lock()
	e.cfgFn = fn
	e.mu.Unlock()
}

// SetClock overrides time.Now for deterministic testing.
func (e *Engine) SetClock(fn func() time.Time) {
	e.mu.Lock()
	e.nowFn = fn
	e.mu.Unlock()
}

// SetCrossRingProvider wires optional EE Ring-2 TCP and Ring-3 DNS canary target hints.
func (e *Engine) SetCrossRingProvider(fn func(sessionID, role string) CrossRingHints) {
	e.mu.Lock()
	e.crossRingFn = fn
	e.mu.Unlock()
}

// WriteBack exposes the per-Operator Stateful Causal Write-Back Ring.
func (e *Engine) WriteBack() *WriteBackRing { return e.writeBack }

// Telemetry exposes the Operator Union-Find, Runs, Adaptive WAL, and Animated SVG engine.
func (e *Engine) Telemetry() *Telemetry { return e.telemetry }

func (e *Engine) curConfig() *config.Config {
	e.mu.RLock()
	fn := e.cfgFn
	base := e.cfg
	e.mu.RUnlock()
	if fn != nil {
		if c := fn(); c != nil {
			return c
		}
	}
	return base
}

func (e *Engine) now() time.Time {
	e.mu.RLock()
	fn := e.nowFn
	e.mu.RUnlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// AnchorNow returns the effective wall clock for ChronoWarp timestamps.
// When EpochDate is empty, timestamps stay fresh within <=18h of real wall time.
func (e *Engine) AnchorNow() time.Time {
	c := e.curConfig()
	now := e.now()
	if ed := strings.TrimSpace(c.Deception.Estate.EpochDate); ed != "" {
		if parsed, err := time.Parse("2006-01-02", ed); err == nil {
			// Advance monotonically if real wall time is after parsed, else anchor to parsed+16h.
			if now.After(parsed) {
				return now
			}
			return parsed.Add(16 * time.Hour)
		}
	}
	return now
}

// Persona returns the active corporate industry persona.
func (e *Engine) Persona() IndustryPersona {
	prof := e.curConfig().EffectiveEstateProfile()
	if p, ok := industryPersonas[prof]; ok {
		return p
	}
	return industryPersonas["ai-saas"]
}

func (e *Engine) deriveBytes(parts ...string) [32]byte {
	mac := hmac.New(sha256.New, e.secretHash[:])
	for _, p := range parts {
		mac.Write([]byte(p))
		mac.Write([]byte{0})
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (e *Engine) rng(parts ...string) *rand.Rand {
	d := e.deriveBytes(parts...)
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(d[:8]), binary.LittleEndian.Uint64(d[8:16])))
}

func roleIndex(role string) int {
	for i, r := range ServiceRoles {
		if r == role {
			return i
		}
	}
	return -1
}

// CompactHostLabel builds a canonical subsidiary corporate host label (<role>-<unit>-0<slot>).
func (e *Engine) CompactHostLabel(role string, unitIdx, slot int) string {
	p := e.Persona()
	if unitIdx < 0 || unitIdx >= len(p.Units) {
		unitIdx = 0
	}
	if slot < 1 || slot > 6 {
		slot = 1
	}
	return fmt.Sprintf("%s-%s-%02d", role, p.Units[unitIdx], slot)
}

// ScaledHostLabel builds one of the 65,536+ cryptographically MAC-authenticated facility hostnames:
// <role>-<site>-<3hexNonce><3hexMAC>. Bogus guessed suffixes fail VerifyHostLabel and return 404.
func (e *Engine) ScaledHostLabel(role, site string, slotIdx int) string {
	if slotIdx < 0 {
		slotIdx = 0
	}
	nonce := slotIdx & 0xfff
	nHex := fmt.Sprintf("%03x", nonce)
	mac := e.hostMAC3(role, site, nHex)
	return fmt.Sprintf("%s-%s-%s%s", role, site, nHex, mac)
}

func (e *Engine) hostMAC3(role, site, nonce3 string) string {
	d := e.deriveBytes("host-mac3", role, site, nonce3)
	return hex.EncodeToString(d[:2])[:3]
}

// TotalAddressableHosts returns the exact MAC-authenticated host inventory size (>= 66,048).
func (e *Engine) TotalAddressableHosts() int {
	// 16 roles * 24 sites * 172 active slots per (role, site) = 66,048 + 4*16*4 compact = 66,304.
	return len(ServiceRoles)*len(Sites24)*172 + len(ServiceRoles)*4*4
}

// ParseHostLabel validates a host label (either compact subsidiary, 65K MAC-verified facility host,
// or an adaptive Wanted-404 materialized host).
func (e *Engine) ParseHostLabel(label string) (Target, bool) {
	lbl := strings.ToLower(strings.TrimSpace(label))
	if lbl == "" || len(lbl) > 63 {
		return Target{}, false
	}
	for i := 0; i < len(lbl); i++ {
		c := lbl[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return Target{}, false
		}
	}

	// Check adaptive materialized hosts first (e.g. "treasury", "kms", "airflow", or "treasury-core-01").
	if e.telemetry != nil {
		baseCand := lbl
		if dash := strings.IndexByte(lbl, '-'); dash > 0 {
			if _, isRole := matchRolePrefix(lbl); !isRole {
				baseCand = lbl[:dash]
			}
		}
		if mappedRole, ok := e.telemetry.LookupMaterializedHost(baseCand); ok {
			ri := roleIndex(mappedRole)
			if ri < 0 {
				ri = 1
			}
			p := e.Persona()
			return Target{
				HostLabel:    lbl,
				Role:         mappedRole,
				RoleIdx:      ri,
				Unit:         p.Units[0],
				UnitIdx:      0,
				Site:         Sites24[ri%len(Sites24)],
				Slot:         1,
				Materialized: baseCand,
			}, true
		}
	}

	role, ok := matchRolePrefix(lbl)
	if !ok {
		return Target{}, false
	}
	ri := roleIndex(role)
	rem := lbl[len(role)+1:] // after "<role>-"
	lastDash := strings.LastIndexByte(rem, '-')
	if lastDash <= 0 || lastDash >= len(rem)-1 {
		return Target{}, false
	}
	mid := rem[:lastDash]
	tail := rem[lastDash+1:]
	p := e.Persona()

	// Format 1: Compact corporate unit (<role>-<unit>-01..06 or <role>-core-01..06).
	unitIdx := -1
	unitName := mid
	if mid == "core" {
		unitIdx = 0
		unitName = p.Units[0]
	} else {
		for idx, u := range p.Units {
			if u == mid {
				unitIdx = idx
				break
			}
		}
	}
	if unitIdx >= 0 && len(tail) == 2 && tail[0] == '0' && tail[1] >= '1' && tail[1] <= '6' {
		slot := int(tail[1] - '0')
		return Target{
			HostLabel: lbl,
			Role:      role,
			RoleIdx:   ri,
			Unit:      unitName,
			UnitIdx:   unitIdx,
			Site:      Sites24[(unitIdx*6+slot-1)%len(Sites24)],
			Slot:      slot,
		}, true
	}

	// Format 2: Scaled 65,536+ facility host (<role>-<site>-<3hexNonce><3hexMAC>).
	siteIdx := -1
	for idx, st := range Sites24 {
		if st == mid {
			siteIdx = idx
			break
		}
	}
	if siteIdx >= 0 && len(tail) == 6 {
		nonce3 := tail[:3]
		mac3 := tail[3:]
		if isLowerHex(nonce3) && mac3 == e.hostMAC3(role, mid, nonce3) {
			nVal, _ := strconv.ParseInt(nonce3, 16, 32)
			uIdx := (siteIdx + int(nVal)) % 4
			return Target{
				HostLabel: lbl,
				Role:      role,
				RoleIdx:   ri,
				Unit:      p.Units[uIdx],
				UnitIdx:   uIdx,
				Site:      mid,
				Slot:      int(nVal) + 1,
			}, true
		}
	}
	return Target{}, false
}

func matchRolePrefix(lbl string) (string, bool) {
	// Check two-segment roles ("llm-gw", "rag-kb") before single-segment roles.
	for _, r := range ServiceRoles {
		if strings.HasPrefix(lbl, r+"-") && len(lbl) > len(r)+1 {
			return r, true
		}
	}
	return "", false
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func stripHostPort(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if h[0] == '[' {
		if rb := strings.IndexByte(h, ']'); rb > 1 {
			return strings.ToLower(h[1:rb])
		}
	}
	if colon := strings.IndexByte(h, ':'); colon >= 0 {
		h = h[:colon]
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// IsEstateRequest performs a fast, zero-alloc check reporting whether (reqHost, reqPath)
// targets the Estate either via Zero-DNS PathPrefix ("/_gw/...") or WildcardDomain ("*.domain").
func IsEstateRequest(cfg *config.Config, reqHost, reqPath string) bool {
	if cfg == nil || !cfg.Deception.Estate.EffectiveEnabled() {
		return false
	}
	pfx := cfg.EffectiveEstatePathPrefix()
	if reqPath == pfx || strings.HasPrefix(reqPath, pfx+"/") {
		return true
	}
	if cfg.Network.CaseInsensitivePath {
		lp := strings.ToLower(reqPath)
		lpfx := strings.ToLower(pfx)
		if lp == lpfx || strings.HasPrefix(lp, lpfx+"/") {
			return true
		}
	}
	if wd := cfg.EffectiveEstateWildcardDomain(); wd != "" && reqHost != "" {
		h := stripHostPort(reqHost)
		if len(h) > len(wd)+1 && strings.HasSuffix(h, "."+wd) {
			sub := h[:len(h)-len(wd)-1]
			if strings.IndexByte(sub, '.') < 0 {
				return true
			}
		}
	}
	return false
}

// ResolveRequest resolves either a Zero-DNS path ("/_gw/<hostLabel>/<subpath>") or a
// Wildcard Subdomain ("<hostLabel>.<wildcardDomain>" + "<subpath>").
// When isEstateScope is true and validHost is false, wantedHost holds the unmapped host label
// probed by the attacker so Adaptive Wanted-404 can score/materialize it and return a clean 404.
func (e *Engine) ResolveRequest(reqHost, reqPath string) (tgt Target, isEstateScope bool, validHost bool, wantedHost string) {
	c := e.curConfig()
	if c == nil || !c.Deception.Estate.EffectiveEnabled() {
		return Target{}, false, false, ""
	}
	pfx := c.EffectiveEstatePathPrefix()
	matchPfx := reqPath == pfx || strings.HasPrefix(reqPath, pfx+"/")
	if !matchPfx && c.Network.CaseInsensitivePath {
		lp := strings.ToLower(reqPath)
		lpfx := strings.ToLower(pfx)
		matchPfx = lp == lpfx || strings.HasPrefix(lp, lpfx+"/")
	}
	if matchPfx {
		if reqPath == pfx || reqPath == pfx+"/" {
			// Root gateway index redirects or resolves to portal-<unit0>-01.
			defHost := e.CompactHostLabel(RolePortal, 0, 1)
			t, _ := e.ParseHostLabel(defHost)
			t.Subpath = "/"
			return t, true, true, ""
		}
		rest := reqPath[len(pfx)+1:]
		var hostLbl, sub string
		if sl := strings.IndexByte(rest, '/'); sl >= 0 {
			hostLbl = rest[:sl]
			sub = rest[sl:]
		} else {
			hostLbl = rest
			sub = "/"
		}
		if t, ok := e.ParseHostLabel(hostLbl); ok {
			t.Subpath = sub
			t.ViaWildcard = false
			return t, true, true, ""
		}
		return Target{HostLabel: strings.ToLower(hostLbl), Subpath: sub}, true, false, strings.ToLower(hostLbl)
	}

	if wd := c.EffectiveEstateWildcardDomain(); wd != "" && reqHost != "" {
		h := stripHostPort(reqHost)
		if len(h) > len(wd)+1 && strings.HasSuffix(h, "."+wd) {
			subHost := h[:len(h)-len(wd)-1]
			if strings.IndexByte(subHost, '.') < 0 {
				subPath := reqPath
				if subPath == "" {
					subPath = "/"
				}
				if t, ok := e.ParseHostLabel(subHost); ok {
					t.Subpath = subPath
					t.ViaWildcard = true
					return t, true, true, ""
				}
				return Target{HostLabel: subHost, Subpath: subPath, ViaWildcard: true}, true, false, subHost
			}
		}
	}
	return Target{}, false, false, ""
}

// HostURL formats a link to another virtual host in the Estate, preserving Wildcard mode
// when the client arrived via *.WildcardDomain and Zero-DNS PathPrefix otherwise.
func (e *Engine) HostURL(rc ReqContext, viaWildcard bool, hostLabel, subpath string) string {
	if subpath == "" || subpath[0] != '/' {
		subpath = "/" + subpath
	}
	c := e.curConfig()
	if viaWildcard {
		if wd := c.EffectiveEstateWildcardDomain(); wd != "" {
			scheme := rc.ReqScheme
			if scheme == "" {
				scheme = "https"
			}
			return fmt.Sprintf("%s://%s.%s%s", scheme, hostLabel, wd, subpath)
		}
	}
	return c.EffectiveEstatePathPrefix() + "/" + hostLabel + subpath
}

// --- EntityGraph: Cross-Service Consistent Staff Directory -------------------

var (
	estFirstEN = [24]string{
		"Elena", "Marcus", "Hannah", "David", "Claire", "Julian",
		"Nadia", "lucas", "Sofia", "Arthur", "Rachel", "Victor",
		"Maya", "Oliver", "Camille", "simon", "Ingrid", "Mateo",
		"Grace", "Henrik", "tessa", "Adrian", "Noemi", "samuel",
	}
	estLastEN = [24]string{
		"Vance", "Lindqvist", "Kowalski", "Morales", "Chen", "Takahashi",
		"Bauer", "Dubois", "Rousseau", "Novak", "Patel", "Silva",
		"Sato", "Bergman", "Fischer", "Moreau", "Keller", "Santos",
		"Alvarez", "Richter", "Mercier", "Varga", "Olsen", "Costa",
	}
	estFirstVI = [24]string{
		"Minh", "Linh", "Khoa", "Thao", "Quang", "Hanh",
		"Phuc", "Uyen", "Tuan", "Chi", "Hoang", "Ngoc",
		"Dung", "Oanh", "Son", "Trang", "Viet", "Mai",
		"Khanh", "Lan", "Long", "Huong", "Binh", "phuong",
	}
	estLastVI = [16]string{
		"Nguyen", "Tran", "Le", "Pham", "Hoang", "Vu", "Dang", "Bui",
		"Do", "Ngo", "Duong", "Ly", "Truong", "Dinh", "Phan", "Vo",
	}
	estDepts = [8]string{
		"Platform SRE", "Security Operations", "Core Ledger", "Data & ML Infra",
		"Release Engineering", "Treasury Settlement", "Network Architecture", "Identity & Access",
	}
	estTitles = [8]string{
		"Staff Systems Engineer", "Principal Infrastructure Lead", "Senior Release Coordinator",
		"Custody Operations Specialist", "Database Reliability Engineer", "AI Platform Architect",
		"Network Security Analyst", "Service Mesh Maintainer",
	}
)

func titleWord(s string) string {
	if s == "" {
		return ""
	}
	if s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-32) + s[1:]
	}
	return s
}

// Employee returns a 100% deterministic, globally unique employee record for (unitIdx 0..3, slot 0..47).
func (e *Engine) Employee(unitIdx, slot int) Employee {
	p := e.Persona()
	if unitIdx < 0 {
		unitIdx = 0
	}
	unitIdx = unitIdx % 4
	if slot < 0 {
		slot = 0
	}
	slot = slot % 48
	globalIdx := unitIdx*48 + slot // 0..191 unique index across the entire corporate group

	d := e.deriveBytes("employee-v18", p.Key, strconv.Itoa(globalIdx))
	useVI := p.Key == "banking" || p.Key == "government" || (globalIdx%3 == 0)
	var first, last string
	if useVI {
		first = titleWord(estFirstVI[(int(d[0])+globalIdx)%len(estFirstVI)])
		last = titleWord(estLastVI[(int(d[1])+globalIdx/3)%len(estLastVI)])
	} else {
		first = titleWord(estFirstEN[(int(d[0])+globalIdx)%len(estFirstEN)])
		last = titleWord(estLastEN[(int(d[1])+globalIdx/3)%len(estLastEN)])
	}
	unit := p.Units[unitIdx]
	// Include deterministic 2-digit employee badge suffix when needed so 192 staff emails have 0 collisions.
	badge := 10 + (globalIdx*7+int(d[2]))%89
	login := fmt.Sprintf("%s.%s%d", strings.ToLower(first), strings.ToLower(last), badge)
	if slot < 12 {
		// Senior leads get clean <first>.<last>.<unitInitial> logins (still 100% unique!).
		login = fmt.Sprintf("%s.%s.%c%d", strings.ToLower(first), strings.ToLower(last), unit[0], slot+1)
	}
	email := fmt.Sprintf("%s@%s.%s", login, unit, p.BaseDomain)
	fpRaw := base64.RawStdEncoding.EncodeToString(d[8:32])
	return Employee{
		ID:         1000 + globalIdx,
		Unit:       unit,
		FullName:   first + " " + last,
		Login:      login,
		Email:      email,
		Department: estDepts[int(d[3])%len(estDepts)],
		Title:      estTitles[int(d[4])%len(estTitles)],
		SSHKeyFP:   "SHA256:" + fpRaw,
	}
}

// --- ChronoWarp: Realistic Business-Hours & Patch-Window Timestamps ----------

// WarpedTimestamps returns count strictly descending, non-uniform timestamps anchored near AnchorNow()
// so the newest timestamp is always fresh (< 18h) and consecutive gaps are never constant.
func (e *Engine) WarpedTimestamps(seedKey string, count int, mode string) []time.Time {
	if count <= 0 {
		return nil
	}
	anchor := e.AnchorNow()
	r := e.rng("chronowarp", seedKey, mode)
	out := make([]time.Time, count)

	// First entry is 7 minutes .. 14 hours before anchor.
	firstBackSec := 420 + r.IntN(13*3600+1800)
	cur := anchor.Add(-time.Duration(firstBackSec) * time.Second)
	cur = warpToModeWindow(cur, r, mode, anchor)
	out[0] = cur

	for i := 1; i < count; i++ {
		var gapSec int
		switch mode {
		case "patch":
			// Nightly maintenance / release builds: irregular 5h .. 68h intervals.
			gapSec = 5*3600 + r.IntN(63*3600) + r.IntN(1793)
		case "ledger":
			// High-frequency settlement entries: 45s .. 4.5h irregular bursts.
			gapSec = 45 + r.IntN(4*3600+1800) + (i*37)%293
		default:
			// Corporate git/mail/ticket activity: 11m .. 19h irregular gaps.
			gapSec = 660 + r.IntN(18*3600+2400) + (i*131)%997
		}
		next := cur.Add(-time.Duration(gapSec) * time.Second)
		next = warpToModeWindow(next, r, mode, cur.Add(-30*time.Second))
		if !next.Before(cur) {
			next = cur.Add(-time.Duration(73+r.IntN(1900)) * time.Second)
		}
		out[i] = next
		cur = next
	}
	return out
}

func warpToModeWindow(t time.Time, r *rand.Rand, mode string, ceiling time.Time) time.Time {
	u := t.UTC()
	switch mode {
	case "patch":
		// Prefer 01:00..05:30 UTC maintenance windows on Tue/Wed/Thu, with occasional emergency hotfix.
		if r.IntN(5) != 0 {
			h := 1 + r.IntN(4)
			m := r.IntN(60)
			s := r.IntN(60)
			cand := time.Date(u.Year(), u.Month(), u.Day(), h, m, s, 0, time.UTC)
			if cand.Before(ceiling) {
				u = cand
			}
		}
	case "work":
		// Shift weekend activity back to Friday 08:00..18:30 UTC 85% of the time.
		if r.IntN(7) != 0 {
			switch u.Weekday() {
			case time.Sunday:
				u = u.AddDate(0, 0, -2)
			case time.Saturday:
				u = u.AddDate(0, 0, -1)
			}
			if u.Hour() < 7 || u.Hour() > 19 {
				h := 8 + r.IntN(10)
				cand := time.Date(u.Year(), u.Month(), u.Day(), h, u.Minute(), u.Second(), 0, time.UTC)
				if cand.Before(ceiling) {
					u = cand
				}
			}
		}
	}
	if !u.Before(ceiling) {
		return t.UTC()
	}
	return u
}

// --- Polymorphic AES-128 Session-Binding Tokens & Cookies (< 250 ns) ---------

const estateBase62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// TokenSlot identifies where inside the Estate a credential was minted.
const (
	EstSlotPortal uint8 = iota + 1
	EstSlotAPI
	EstSlotGit
	EstSlotCI
	EstSlotStore
	EstSlotVault
	EstSlotIdP
	EstSlotMetrics
	EstSlotConfig
	EstSlotMail
	EstSlotPay
	EstSlotVPN
	EstSlotDB
	EstSlotLLMGW
	EstSlotRAGKB
	EstSlotShamirAnnex
	EstSlotCookie
)

func encodeSession5(sessionID string) [5]byte {
	var out [5]byte
	if len(sessionID) == 10 {
		if b, err := hex.DecodeString(sessionID); err == nil && len(b) == 5 {
			copy(out[:], b)
			return out
		}
	}
	sum := sha256.Sum256([]byte("est-sid5|" + sessionID))
	copy(out[:], sum[:5])
	return out
}

func (e *Engine) tokenMAC8(payload8 []byte) [8]byte {
	mac := hmac.New(sha256.New, e.tokKey[:])
	mac.Write(payload8)
	var out [8]byte
	copy(out[:], mac.Sum(nil)[:8])
	return out
}

func (e *Engine) encryptBlock16(sid string, unitIdx, roleIdx int, slot uint8, fmtCode uint8) [16]byte {
	var plain [16]byte
	s5 := encodeSession5(sid)
	copy(plain[0:5], s5[:])
	plain[5] = byte(((unitIdx & 0x07) << 4) | (roleIdx & 0x0f))
	plain[6] = slot
	plain[7] = fmtCode
	tag := e.tokenMAC8(plain[:8])
	copy(plain[8:16], tag[:])

	var ct [16]byte
	if e.tokBlock != nil {
		e.tokBlock.Encrypt(ct[:], plain[:])
	} else {
		ct = plain
	}
	return ct
}

func (e *Engine) decryptBlock16(ct [16]byte) (origSID string, unitIdx, roleIdx int, slot uint8, ok bool) {
	if e.tokBlock == nil {
		return "", 0, 0, 0, false
	}
	var plain [16]byte
	e.tokBlock.Decrypt(plain[:], ct[:])
	want := e.tokenMAC8(plain[:8])
	if !hmac.Equal(plain[8:16], want[:]) {
		return "", 0, 0, 0, false
	}
	origSID = hex.EncodeToString(plain[0:5])
	unitIdx = int((plain[5] >> 4) & 0x07)
	roleIdx = int(plain[5] & 0x0f)
	slot = plain[6]
	return origSID, unitIdx, roleIdx, slot, true
}

func encodeBase62_16B(b [16]byte) string {
	hi := binary.BigEndian.Uint64(b[0:8])
	lo := binary.BigEndian.Uint64(b[8:16])
	var out [22]byte
	for i := 21; i >= 0; i-- {
		// Divide 128-bit (hi:lo) by 62 using four 32-bit limbs (zero heap allocs!).
		w0 := hi >> 32
		r0 := w0 % 62
		q0 := w0 / 62

		w1 := (r0 << 32) | (hi & 0xffffffff)
		r1 := w1 % 62
		q1 := w1 / 62

		w2 := (r1 << 32) | (lo >> 32)
		r2 := w2 % 62
		q2 := w2 / 62

		w3 := (r2 << 32) | (lo & 0xffffffff)
		rem := w3 % 62
		q3 := w3 / 62

		hi = (q0 << 32) | q1
		lo = (q2 << 32) | q3
		out[i] = estateBase62[rem]
	}
	return string(out[:])
}

func decodeBase62_16B(s string) ([16]byte, bool) {
	var zero [16]byte
	if len(s) != 22 {
		return zero, false
	}
	var hi, lo uint64
	for i := 0; i < 22; i++ {
		c := s[i]
		var idx uint64
		switch {
		case c >= '0' && c <= '9':
			idx = uint64(c - '0')
		case c >= 'A' && c <= 'Z':
			idx = uint64(c-'A') + 10
		case c >= 'a' && c <= 'z':
			idx = uint64(c-'a') + 36
		default:
			return zero, false
		}
		// Multiply 128-bit (hi:lo) by 62 + idx via four 32-bit limbs with overflow check.
		l0 := (lo&0xffffffff)*62 + idx
		l1 := (lo>>32)*62 + (l0 >> 32)
		h0 := (hi&0xffffffff)*62 + (l1 >> 32)
		h1 := (hi>>32)*62 + (h0 >> 32)
		if h1>>32 != 0 {
			return zero, false
		}
		lo = (l1 << 32) | (l0 & 0xffffffff)
		hi = (h1 << 32) | (h0 & 0xffffffff)
	}
	binary.BigEndian.PutUint64(zero[0:8], hi)
	binary.BigEndian.PutUint64(zero[8:16], lo)
	return zero, true
}

func (e *Engine) unitRoleShortPrefix(unitIdx, roleIdx int) string {
	d := e.deriveBytes("tok-pfx3", strconv.Itoa(unitIdx), strconv.Itoa(roleIdx))
	const alpha = "abcdefghijklmnopqrstuvwxyz"
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	return string([]byte{
		alpha[int(d[0])%len(alpha)],
		alnum[int(d[1])%len(alnum)],
		alnum[int(d[2])%len(alnum)],
	})
}

// MintToken issues a polymorphic, AES-128 session-bound credential whose format and prefix
// vary deterministically across (unitIdx, roleIdx) so no token prefix repeats on >15% of hosts.
func (e *Engine) MintToken(sessionID string, unitIdx, roleIdx int, slot uint8) string {
	d := e.deriveBytes("tok-fmt", strconv.Itoa(unitIdx), strconv.Itoa(roleIdx))
	fmtCode := uint8((int(d[0]) + unitIdx*3 + roleIdx) % 8)
	ct := e.encryptBlock16(sessionID, unitIdx, roleIdx, slot, fmtCode)
	pfx := e.unitRoleShortPrefix(unitIdx, roleIdx)

	switch fmtCode {
	case 0:
		// UUID-shaped 8-4-4-4-12 lowercase hex (uniform first-4-char entropy!).
		hx := hex.EncodeToString(ct[:])
		return hx[0:8] + "-" + hx[8:12] + "-" + hx[12:16] + "-" + hx[16:20] + "-" + hx[20:32]
	case 1:
		// Pure 32-char hex digest token.
		return hex.EncodeToString(ct[:])
	case 2:
		// Pure 22-char base64url raw token.
		return base64.RawURLEncoding.EncodeToString(ct[:])
	case 3:
		// Pure 22-char base62 token.
		return encodeBase62_16B(ct)
	case 4:
		// Per-(unit,role) 3-char prefix + "_" + base62_22.
		return pfx + "_" + encodeBase62_16B(ct)
	case 5:
		// Per-(unit,role) 3-char prefix + "-" + base64url_22.
		return pfx + "-" + base64.RawURLEncoding.EncodeToString(ct[:])
	case 6:
		// Per-(unit,role) 3-char prefix + "." + hex32.
		return pfx + "." + hex.EncodeToString(ct[:])
	default:
		// Uppercase prefix + "_" + hex32.
		return strings.ToUpper(pfx) + "_" + hex.EncodeToString(ct[:])
	}
}

// VerifyAnyToken inspects a candidate token (or full Authorization header value) and recovers
// its originating 10-hex session ID, unit index, role index, and slot in <250 ns.
func (e *Engine) VerifyAnyToken(raw string) (origSID string, unitIdx, roleIdx int, slot uint8, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, 0, 0, false
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "Bearer ") {
		s = strings.TrimSpace(s[7:])
	} else if len(s) > 6 && strings.EqualFold(s[:6], "Token ") {
		s = strings.TrimSpace(s[6:])
	} else if len(s) > 7 && strings.EqualFold(s[:7], "ApiKey ") {
		s = strings.TrimSpace(s[7:])
	}
	s = strings.Trim(s, `"'`)
	if len(s) < 22 || len(s) > 64 {
		return "", 0, 0, 0, false
	}

	// Strip optional 3-char prefix + separator ('_', '-', '.').
	cand := s
	if len(s) >= 26 && (s[3] == '_' || s[3] == '-' || s[3] == '.') {
		cand = s[4:]
	}

	var ct [16]byte
	var decoded bool
	switch len(cand) {
	case 36:
		if cand[8] == '-' && cand[13] == '-' && cand[18] == '-' && cand[23] == '-' {
			cleanHex := cand[0:8] + cand[9:13] + cand[14:18] + cand[19:23] + cand[24:36]
			if b, err := hex.DecodeString(cleanHex); err == nil && len(b) == 16 {
				copy(ct[:], b)
				decoded = true
			}
		}
	case 32:
		if b, err := hex.DecodeString(cand); err == nil && len(b) == 16 {
			copy(ct[:], b)
			decoded = true
		}
	case 22:
		// Try base62 first, then base64url (an AES-128 block only passes MAC8 under its true encoding!).
		if b62, ok62 := decodeBase62_16B(cand); ok62 {
			if sid, u, r, sl, okDec := e.decryptBlock16(b62); okDec {
				return sid, u, r, sl, true
			}
		}
		if b, err := base64.RawURLEncoding.DecodeString(cand); err == nil && len(b) == 16 {
			copy(ct[:], b)
			decoded = true
		}
	}
	if !decoded {
		return "", 0, 0, 0, false
	}
	return e.decryptBlock16(ct)
}

// ScanTokensInHeaderOrQuery checks common auth headers and Cookie headers for a valid Estate token/cookie.
// Zero allocations when headers are empty.
func (e *Engine) ScanRequestProvenance(h http.Header) (origSID string, role string, viaCookie bool, ok bool) {
	if e == nil || len(h) == 0 {
		return "", "", false, false
	}
	for _, hn := range [6]string{
		"Authorization",
		"X-Api-Key",
		"X-Vault-Token",
		"X-Consul-Token",
		"X-Auth-Token",
		"X-Service-Token",
	} {
		for _, v := range h[hn] {
			if v == "" {
				continue
			}
			if len(v) >= 6 && strings.EqualFold(v[:6], "Basic ") {
				if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:])); err == nil {
					if col := strings.IndexByte(string(raw), ':'); col >= 0 {
						if sid, _, ri, _, okT := e.VerifyAnyToken(string(raw[col+1:])); okT {
							return sid, ServiceRoles[ri%len(ServiceRoles)], false, true
						}
					}
				}
				continue
			}
			if sid, _, ri, _, okT := e.VerifyAnyToken(v); okT {
				return sid, ServiceRoles[ri%len(ServiceRoles)], false, true
			}
		}
	}
	for _, ckLine := range h["Cookie"] {
		if sid, ri, okC := e.VerifyAnyCookie(ckLine); okC {
			return sid, ServiceRoles[ri%len(ServiceRoles)], true, true
		}
	}
	return "", "", false, false
}

var roleCookieNames = [16]string{
	"_portal_sess",
	"gw_api_sid",
	"gitea_awesome",
	"JSESSIONID",
	"minio_console_sess",
	"vault_ui_lease",
	"SSO_SESSION",
	"netbox_sessionid",
	"grafana_session",
	"consul_ui_sess",
	"PHPSESSID",
	"connect.sid",
	"wg_portal_sid",
	"pgadmin_sess",
	"litellm_session",
	"rag_registry_sid",
}

// CookieNameFor returns the per-(unit, role) framework cookie name.
func (e *Engine) CookieNameFor(unitIdx, roleIdx int) string {
	base := roleCookieNames[roleIdx%len(roleCookieNames)]
	if unitIdx%2 == 1 && base != "JSESSIONID" && base != "PHPSESSID" && base != "connect.sid" {
		p := e.Persona()
		return base + "_" + p.Units[unitIdx%4][:2]
	}
	return base
}

// MintCookie creates an HTTP cookie carrying an AES-128 encrypted session provenance tag.
func (e *Engine) MintCookie(sessionID string, tgt Target, cookiePath string) *http.Cookie {
	ct := e.encryptBlock16(sessionID, tgt.UnitIdx, tgt.RoleIdx, EstSlotCookie, uint8(tgt.RoleIdx%4))
	var val string
	switch tgt.RoleIdx % 4 {
	case 0:
		val = hex.EncodeToString(ct[:])
	case 1:
		val = base64.RawURLEncoding.EncodeToString(ct[:])
	case 2:
		val = encodeBase62_16B(ct)
	default:
		val = "s%3A" + encodeBase62_16B(ct)
	}
	if cookiePath == "" {
		cookiePath = "/"
	}
	sameSite := http.SameSiteLaxMode
	if tgt.RoleIdx%3 == 0 {
		sameSite = http.SameSiteStrictMode
	}
	return &http.Cookie{
		Name:     e.CookieNameFor(tgt.UnitIdx, tgt.RoleIdx),
		Value:    val,
		Path:     cookiePath,
		HttpOnly: true,
		SameSite: sameSite,
		MaxAge:   7200 + (tgt.RoleIdx * 900),
	}
}

// VerifyAnyCookie scans a raw Cookie header string and recovers (origSID, roleIdx, true) if an Estate cookie is present.
func (e *Engine) VerifyAnyCookie(rawCookie string) (origSID string, roleIdx int, ok bool) {
	rem := rawCookie
	for len(rem) > 0 {
		var part string
		if sc := strings.IndexByte(rem, ';'); sc >= 0 {
			part = rem[:sc]
			rem = rem[sc+1:]
		} else {
			part = rem
			rem = ""
		}
		part = strings.TrimSpace(part)
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		val := strings.Trim(strings.TrimSpace(part[eq+1:]), `"`)
		val = strings.TrimPrefix(val, "s%3A")
		val = strings.TrimPrefix(val, "s:")
		if len(val) != 22 && len(val) != 32 {
			continue
		}
		if sid, _, ri, sl, okT := e.VerifyAnyToken(val); okT && sl == EstSlotCookie {
			return sid, ri, true
		}
	}
	return "", 0, false
}

// --- Heterogeneous Framework Header & Error Profiles -------------------------

type frameworkProfile struct {
	server     string
	poweredBy  string
	extraHdr   string
	extraValFn func(reqID string) string
	errStyle   int // 0=simple_json, 1=rfc7807, 2=spring, 3=fastapi, 4=s3_xml, 5=html_service
}

var frameworkProfiles = [12]frameworkProfile{
	{
		server:     "nginx/1.24.0",
		poweredBy:  "Phusion Passenger(R) 6.0.20",
		extraHdr:   "X-Runtime",
		extraValFn: func(id string) string { return "0.01" + string('2'+id[0]%7) },
		errStyle:   5,
	},
	{
		server:     "envoy",
		extraHdr:   "X-Envoy-Upstream-Service-Time",
		extraValFn: func(id string) string { return strconv.Itoa(2 + int(id[0]%9)) },
		errStyle:   0,
	},
	{
		server:     " Caddy",
		extraHdr:   "X-Gitea-Routing",
		extraValFn: func(id string) string { return id[:8] },
		errStyle:   5,
	},
	{
		server:     "Jetty(10.0.20)",
		extraHdr:   "X-Hudson-Theme",
		extraValFn: func(string) string { return "classic" },
		errStyle:   5,
	},
	{
		server:     "MinIO",
		extraHdr:   "X-Amz-Request-Id",
		extraValFn: func(id string) string { return strings.ToUpper(id[:16]) },
		errStyle:   4,
	},
	{
		server:     "openresty/1.25.3.1",
		extraHdr:   "X-Vault-Namespace",
		extraValFn: func(string) string { return "root" },
		errStyle:   0,
	},
	{
		server:     "Apache-Coyote/1.1",
		extraHdr:   "X-Application-Context",
		extraValFn: func(string) string { return "sso-idp:production:8443" },
		errStyle:   2,
	},
	{
		server:     "gunicorn",
		extraHdr:   "X-API-Version",
		extraValFn: func(string) string { return "3.7" },
		errStyle:   3,
	},
	{
		server:     "uvicorn",
		extraHdr:   "X-Process-Time",
		extraValFn: func(id string) string { return "0.00" + string('3'+id[1]%6) },
		errStyle:   3,
	},
	{
		server:     "Consul",
		extraHdr:   "X-Consul-Index",
		extraValFn: func(id string) string { return strconv.Itoa(41000 + int(id[0])*37) },
		errStyle:   1,
	},
	{
		server:     "nginx",
		poweredBy:  "Express",
		extraHdr:   "X-Correlation-Id",
		extraValFn: func(id string) string { return id[:12] },
		errStyle:   1,
	},
	{
		server:     "actix-web/4.9",
		extraHdr:   "X-Collection-Shard",
		extraValFn: func(id string) string { return "s0" + string('1'+id[0]%4) },
		errStyle:   0,
	},
}

func (e *Engine) profileForTarget(tgt Target) frameworkProfile {
	// Map roles thoughtfully with per-unit diversity so <=25% of hosts share an exact header set.
	var idx int
	switch tgt.Role {
	case RolePortal:
		idx = (0 + tgt.UnitIdx) % 3
	case RoleAPI:
		idx = 1
	case RoleGit:
		idx = 2
	case RoleCI:
		idx = 3
	case RoleStore:
		idx = 4
	case RoleVault:
		idx = 5
	case RoleIdP:
		idx = 6
	case RoleNet:
		idx = 7
	case RoleMetrics:
		idx = (1 + tgt.UnitIdx*2) % 12
	case RoleConfig:
		idx = 9
	case RoleMail:
		idx = (0 + tgt.UnitIdx*5) % 12
	case RolePay:
		idx = 10
	case RoleVPN:
		idx = (5 + tgt.UnitIdx) % 12
	case RoleDB, RoleLLMGW:
		idx = 8
	case RoleRAGKB:
		idx = 11
	default:
		idx = (tgt.RoleIdx + tgt.UnitIdx) % len(frameworkProfiles)
	}
	return frameworkProfiles[idx]
}

func (e *Engine) frameworkHeaders(tgt Target, pathSeed string) map[string]string {
	fp := e.profileForTarget(tgt)
	d := e.deriveBytes("req-hdr-id", tgt.HostLabel, pathSeed)
	reqID := hex.EncodeToString(d[:10])
	hdrs := map[string]string{
		"Server": strings.TrimSpace(fp.server),
	}
	if fp.poweredBy != "" {
		hdrs["X-Powered-By"] = fp.poweredBy
	}
	if fp.extraHdr != "" && fp.extraValFn != nil {
		hdrs[fp.extraHdr] = fp.extraValFn(reqID)
	}
	// Vary request ID header name across units so headers never form a uniform tell.
	switch (tgt.RoleIdx + tgt.UnitIdx) % 4 {
	case 0:
		hdrs["X-Request-Id"] = reqID
	case 1:
		hdrs["X-Trace-Id"] = reqID[:16]
	case 2:
		hdrs["X-B3-TraceId"] = reqID[:16]
	}
	return hdrs
}

// RenderError formats a status/message error using the target host's native framework error schema,
// guaranteeing <title> matches HTTP status 1:1 on HTML responses and JSON error shapes stay diverse.
func (e *Engine) RenderError(tgt Target, status int, msg, reqPath string) Answer {
	fp := e.profileForTarget(tgt)
	hdrs := e.frameworkHeaders(tgt, reqPath)
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Error"
	}
	if msg == "" {
		msg = strings.ToLower(statusText)
	}

	style := (fp.errStyle + tgt.UnitIdx) % 6
	if tgt.Role == RoleStore {
		style = 4
	}
	switch style {
	case 0:
		b, _ := json.Marshal(map[string]any{
			"error": strings.ToLower(strings.ReplaceAll(statusText, " ", "_")),
			"code":  status,
			"msg":   msg,
		})
		return Answer{Status: status, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Headers: hdrs, Kind: "estate_err"}
	case 1:
		b, _ := json.Marshal(map[string]any{
			"type":     "about:blank",
			"title":    statusText,
			"status":   status,
			"detail":   msg,
			"instance": reqPath,
		})
		return Answer{Status: status, ContentType: "application/problem+json; charset=utf-8", Body: append(b, '\n'), Headers: hdrs, Kind: "estate_err"}
	case 2:
		b, _ := json.Marshal(map[string]any{
			"timestamp": e.AnchorNow().Format(time.RFC3339),
			"status":    status,
			"error":     statusText,
			"message":   msg,
			"path":      reqPath,
		})
		return Answer{Status: status, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Headers: hdrs, Kind: "estate_err"}
	case 3:
		b, _ := json.Marshal(map[string]any{
			"detail": msg,
		})
		return Answer{Status: status, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Headers: hdrs, Kind: "estate_err"}
	case 4:
		codeTag := "NoSuchKey"
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			codeTag = "AccessDenied"
		} else if status == http.StatusBadRequest {
			codeTag = "InvalidArgument"
		}
		xmlBody := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>%s</Code><Message>%s</Message><Resource>%s</Resource></Error>\n",
			codeTag, html.EscapeString(msg), html.EscapeString(reqPath))
		return Answer{Status: status, ContentType: "application/xml; charset=utf-8", Body: []byte(xmlBody), Headers: hdrs, Kind: "estate_err"}
	default:
		title := fmt.Sprintf("%d %s", status, statusText)
		htmlBody := fmt.Sprintf("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head><body><main><h1>%s</h1><p>%s</p><hr><small>%s (%s)</small></main></body></html>\n",
			html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg),
			html.EscapeString(tgt.HostLabel), html.EscapeString(tgt.Site))
		return Answer{Status: status, ContentType: "text/html; charset=utf-8", Body: []byte(htmlBody), Headers: hdrs, Kind: "estate_err"}
	}
}
