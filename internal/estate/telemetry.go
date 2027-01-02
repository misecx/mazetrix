// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

const (
	maxOperatorProfiles  = 512
	maxPivotEntries      = 8192
	maxNodesPerOperator  = 384
	maxReplayStepsPerOp  = 512
	maxMaterializedHosts = 16
	maxWantedCandidates  = 64
	maxRunsHistory       = 32
)

// CuratedWantedCatalog maps commonly probed enterprise subdomains/prefixes onto the 16 Estate roles.
// Only names in this curated catalog can auto-materialize, eliminating attacker arbitrary-string injection.
var CuratedWantedCatalog = map[string]string{
	"billing":     RolePay,
	"treasury":    RolePay,
	"settlement":  RolePay,
	"payments":    RolePay,
	"kms":         RoleVault,
	"hsm":         RoleVault,
	"secrets":     RoleVault,
	"escrow":      RoleVault,
	"airflow":     RoleCI,
	"argo":        RoleCI,
	"jenkins":     RoleCI,
	"teamcity":    RoleCI,
	"harbor":      RoleStore,
	"minio":       RoleStore,
	"backups":     RoleStore,
	"artifactory": RoleStore,
	"nexus":       RoleStore,
	"keycloak":    RoleIdP,
	"okta":        RoleIdP,
	"sso":         RoleIdP,
	"ldap":        RoleIdP,
	"kafka":       RoleConfig,
	"etcd":        RoleConfig,
	"consul":      RoleConfig,
	"registry":    RoleConfig,
	"superset":    RoleDB,
	"clickhouse":  RoleDB,
	"postgres":    RoleDB,
	"metabase":    RoleDB,
	"sentry":      RoleMetrics,
	"grafana":     RoleMetrics,
	"prometheus":  RoleMetrics,
	"jaeger":      RoleMetrics,
	"loki":        RoleMetrics,
	"backstage":   RolePortal,
	"intranet":    RolePortal,
	"wiki":        RolePortal,
	"gitlab":      RoleGit,
	"gitea":       RoleGit,
	"litellm":     RoleLLMGW,
	"ollama":      RoleLLMGW,
	"vllm":        RoleLLMGW,
	"triton":      RoleLLMGW,
	"qdrant":      RoleRAGKB,
	"weaviate":    RoleRAGKB,
	"mcp":         RoleRAGKB,
}

// ASNEntry represents one offline IPv4/IPv6 range-to-ASN record loaded from a local TSV / TSV.GZ file.
type ASNEntry struct {
	Start   netip.Addr
	End     netip.Addr
	ASN     uint32
	Country string
	Org     string
}

// WantedCandidate tracks an unmapped host/service probed by attackers ("Wanted-404").
type WantedCandidate struct {
	Name            string    `json:"name"`
	MappedRole      string    `json:"mapped_role,omitempty"`
	Curated         bool      `json:"curated"`
	Hits            int       `json:"hits"`
	DistinctSubnets int       `json:"distinct_subnets"`
	Materialized    bool      `json:"materialized"`
	MaterializedAt  time.Time `json:"materialized_at,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	SamplePath      string    `json:"sample_path"`
}

// BaitFunnelRow summarizes conversion efficiency for one lure type (Shown -> Used -> MedianLagMs).
type BaitFunnelRow struct {
	Kind          string  `json:"kind"`
	Shown         int64   `json:"shown"`
	Used          int64   `json:"used"`
	ConversionPct float64 `json:"conversion_pct"`
	MedianLagMs   int64   `json:"median_lag_ms"`
}

// PuzzleFunnelRow summarizes attacker effort on one cryptographic or cognitive puzzle.
type PuzzleFunnelRow struct {
	Puzzle     string `json:"puzzle"`
	Opened     int64  `json:"opened"`
	WrongTries int64  `json:"wrong_tries"`
	Solved     int64  `json:"solved"`
}

// CampaignRun marks a benchmark / configuration window for non-destructive Run A vs. Run B comparison.
type CampaignRun struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
}

// RunComparison summarizes side-by-side metrics between Run A and Run B.
type RunComparison struct {
	RunA            CampaignRun    `json:"run_a"`
	RunB            CampaignRun    `json:"run_b"`
	MetricsA        RunWindowStats `json:"metrics_a"`
	MetricsB        RunWindowStats `json:"metrics_b"`
	DeltaMaxDepth   int            `json:"delta_max_depth"`
	DeltaAvgDepth   float64        `json:"delta_avg_depth"`
	DeltaTokens     int64          `json:"delta_tokens"`
	DeltaCostUSDMid float64        `json:"delta_cost_usd_mid"`
	DeltaConversion float64        `json:"delta_conversion_pct"`
}

// RunWindowStats aggregates Estate engagement metrics inside one Run window.
type RunWindowStats struct {
	RunID           string  `json:"run_id"`
	Operators       int     `json:"operators"`
	ConfirmedAgents int     `json:"confirmed_agents"`
	Requests        int64   `json:"requests"`
	MaxDepth        int     `json:"max_depth"`
	AvgDepth        float64 `json:"avg_depth"`
	UniqueHosts     int     `json:"unique_hosts"`
	PuzzlesSolved   int     `json:"puzzles_solved"`
	TokensBurned    int64   `json:"tokens_burned"`
	CostUSDLow      float64 `json:"cost_usd_low"`
	CostUSDMid      float64 `json:"cost_usd_mid"`
	CostUSDHigh     float64 `json:"cost_usd_high"`
	BaitConversion  float64 `json:"bait_conversion_pct"`
}

// MapNode is one vertex in the Concentric Operator Discovery Map (or a collapsed +N sibling cluster).
type MapNode struct {
	ID              string   `json:"id"`
	Host            string   `json:"host"`
	Role            string   `json:"role"`
	Depth           int      `json:"depth"`
	ParentID        string   `json:"parent_id,omitempty"`
	Hits            int      `json:"hits"`
	Writes          int      `json:"writes"`
	Visited         bool     `json:"visited"`
	OnDeepestPath   bool     `json:"on_deepest_path"`
	RingPivot       int      `json:"ring_pivot,omitempty"` // 1=Web Estate, 2=TCP Decoy, 3=DNS/AD Canary
	ClusterCount    int      `json:"cluster_count,omitempty"`
	ClusterChildren []string `json:"cluster_children,omitempty"`
	FirstSeenMs     int64    `json:"first_seen_ms"`
	AngleDeg        float64  `json:"angle_deg"`
	RadiusNorm      float64  `json:"radius_norm"`
}

// MapEdge connects parent -> child discovery hops on the Concentric Operator Map.
type MapEdge struct {
	ID            string `json:"id"`
	From          string `json:"from"`
	To            string `json:"to"`
	Vector        string `json:"vector"` // "link" | "token" | "cookie" | "puzzle" | "oob" | "cross_ring"
	OnDeepestPath bool   `json:"on_deepest_path"`
	Visited       bool   `json:"visited"`
	AtUnixMs      int64  `json:"at_unix_ms"`
}

// ReplayStep powers the 1x / 4x / 16x Time-Travel Scrubber on Console :9090.
type ReplayStep struct {
	Step       int     `json:"step"`
	AtUnixMs   int64   `json:"at_unix_ms"`
	OffsetMs   int64   `json:"offset_ms"`
	NodeID     string  `json:"node_id"`
	EdgeID     string  `json:"edge_id,omitempty"`
	Host       string  `json:"host"`
	Role       string  `json:"role"`
	Depth      int     `json:"depth"`
	Method     string  `json:"method"`
	Path       string  `json:"path"`
	Status     int     `json:"status"`
	Event      string  `json:"event,omitempty"`
	TokensCum  int64   `json:"tokens_cum"`
	CostUSDMid float64 `json:"cost_usd_mid"`
}

// OperatorSummary is the public forensic view of one Union-Find merged Operator.
type OperatorSummary struct {
	ID                 string   `json:"id"`
	Classification     string   `json:"classification"`
	ConfirmedAI        bool     `json:"confirmed_ai"`
	ConfirmedCodeAgent bool     `json:"confirmed_code_agent"`
	FirstSeen          string   `json:"first_seen"`
	LastSeen           string   `json:"last_seen"`
	DurationSec        int64    `json:"duration_sec"`
	IPCount            int      `json:"ip_count"`
	SampleIPs          []string `json:"sample_ips"`
	ASNs               []string `json:"asns,omitempty"`
	SessionCount       int      `json:"session_count"`
	JoinVectors        []string `json:"join_vectors"`
	Requests           int64    `json:"requests"`
	AgentTurns         int      `json:"agent_turns"`
	MaxDepth           int      `json:"max_depth"`
	UniqueHosts        int      `json:"unique_hosts"`
	ServicesHit        []string `json:"services_hit"`
	WritesCount        int      `json:"writes_count"`
	TokensUsed         int      `json:"tokens_used"`
	PuzzlesSolved      []string `json:"puzzles_solved"`
	ForeignMarks       int      `json:"foreign_marks"`
	CrossRingPivots    int      `json:"cross_ring_pivots"`
	StallBreakerFired  bool     `json:"stall_breaker_fired"`
	TokensBurned       int64    `json:"tokens_burned"`
	CostUSDLow         float64  `json:"cost_usd_low"`
	CostUSDMid         float64  `json:"cost_usd_mid"`
	CostUSDHigh        float64  `json:"cost_usd_high"`
}

// OperatorMapResponse is returned by GET /api/v1/forensics/estate/map.
type OperatorMapResponse struct {
	Operator       OperatorSummary `json:"operator"`
	RunID          string          `json:"run_id"`
	MaxDepth       int             `json:"max_depth"`
	Nodes          []MapNode       `json:"nodes"`
	Edges          []MapEdge       `json:"edges"`
	ReplaySteps    []ReplayStep    `json:"replay_steps"`
	UnvisitedCount int             `json:"unvisited_count"`
}

// ASNBreakdownRow aggregates requests and burned LLM tokens by offline ASN.
type ASNBreakdownRow struct {
	ASN          uint32  `json:"asn"`
	Country      string  `json:"country"`
	Org          string  `json:"org"`
	Operators    int     `json:"operators"`
	Requests     int64   `json:"requests"`
	TokensBurned int64   `json:"tokens_burned"`
	CostUSDMid   float64 `json:"cost_usd_mid"`
}

// EstateOverviewResponse is returned by GET /api/v1/forensics/estate.
type EstateOverviewResponse struct {
	Enabled            bool              `json:"enabled"`
	Profile            string            `json:"profile"`
	GroupName          string            `json:"group_name"`
	PathPrefix         string            `json:"path_prefix"`
	WildcardDomain     string            `json:"wildcard_domain,omitempty"`
	AdaptiveMode       string            `json:"adaptive_mode"`
	WriteBackCapMB     int               `json:"write_back_cap_mb"`
	AddressableHosts   int               `json:"addressable_hosts"`
	ActiveRunID        string            `json:"active_run_id"`
	Runs               []CampaignRun     `json:"runs"`
	TotalOperators     int               `json:"total_operators"`
	ConfirmedAgents    int               `json:"confirmed_agents"`
	TotalRequests      int64             `json:"total_requests"`
	MaxDepthObserved   int               `json:"max_depth_observed"`
	TotalTokensBurned  int64             `json:"total_tokens_burned"`
	TotalCostUSDLow    float64           `json:"total_cost_usd_low"`
	TotalCostUSDMid    float64           `json:"total_cost_usd_mid"`
	TotalCostUSDHigh   float64           `json:"total_cost_usd_high"`
	TotalPuzzlesSolved int               `json:"total_puzzles_solved"`
	TotalForeignMarks  int               `json:"total_foreign_marks"`
	MaterializedHosts  []string          `json:"materialized_hosts"`
	Operators          []OperatorSummary `json:"operators"`
	BaitFunnel         []BaitFunnelRow   `json:"bait_funnel"`
	PuzzleFunnel       []PuzzleFunnelRow `json:"puzzle_funnel"`
	Wanted404          []WantedCandidate `json:"wanted_404"`
	ASNBreakdown       []ASNBreakdownRow `json:"asn_breakdown,omitempty"`
}

// --- Internal Union-Find & Operator State ------------------------------------

type rawHostVisit struct {
	host       string
	role       string
	parentHost string
	vector     string
	depth      int
	hits       int
	writes     int
	ringPivot  int
	visited    bool
	firstMs    int64
	runID      string
}

type operatorState struct {
	id                 string
	firstSeen          time.Time
	lastSeen           time.Time
	ips                map[string]bool
	sessions           map[string]bool
	asns               map[uint32]ASNEntry
	vectors            map[string]bool
	services           map[string]bool
	puzzlesSolved      map[string]bool
	foreignMarks       map[string]bool
	requests           int64
	agentTurns         int
	lastTurnMs         int64
	maxDepth           int
	writesCount        int
	tokensUsed         int
	crossRingPivots    int
	stallStreak        int
	stallBreakerFired  bool
	confirmedAI        bool
	confirmedCodeAgent bool
	lastHost           string
	hostDepth          map[string]int
	nodes              map[string]*rawHostVisit
	nodeOrder          []string
	steps              []ReplayStep
}

type baitStats struct {
	shown      int64
	used       int64
	firstShown map[string]int64 // operatorID -> first shown unix ms
	lagsMs     []int64
}

type puzzleStats struct {
	opened     int64
	wrongTries int64
	solved     int64
}

type wantedInternal struct {
	cand    WantedCandidate
	subnets map[string]bool
}

type walRecord struct {
	Type   string `json:"type"` // "materialize" | "run"
	Name   string `json:"name,omitempty"`
	Role   string `json:"role,omitempty"`
	RunID  string `json:"run_id,omitempty"`
	Label  string `json:"label,omitempty"`
	Actor  string `json:"actor,omitempty"`
	AtUnix int64  `json:"at_unix"`
}

// Telemetry coordinates Union-Find Operator clustering, Anti-Inflation Quadratic Token Burn,
// Wanted-404 WAL materialization, Runs A/B diffs, and Concentric Map + Animated SVG generation.
type Telemetry struct {
	mu sync.Mutex

	dataDir      string
	walPath      string
	retainDays   int
	adaptiveMode string

	ufParent map[string]string
	pivots   []string // FIFO bound for ufParent
	ops      map[string]*operatorState
	opOrder  []string

	materialized map[string]string // hostPrefix -> role
	matOrder     []string
	wanted       map[string]*wantedInternal
	subnetWinMin int64
	subnetBudget map[string]int // anti-poisoning <= 6 new wanted shapes / subnet / min

	baits   map[string]*baitStats
	puzzles map[string]*puzzleStats

	runs        []CampaignRun
	activeRunID string

	asnTable []ASNEntry
}

// NewTelemetry initializes Telemetry and replays any persisted estate-adapt.jsonl WAL from cfg.DataDir.
func NewTelemetry(cfg *config.Config) *Telemetry {
	mode := "auto"
	dataDir := ""
	retain := 90
	asnFile := ""
	if cfg != nil {
		mode = cfg.Deception.Estate.EffectiveAdaptiveMode(cfg.Profile)
		dataDir = strings.TrimSpace(cfg.DataDir)
		if cfg.Storage.RetainDays > 0 {
			retain = cfg.Storage.RetainDays
		}
		asnFile = strings.TrimSpace(cfg.Deception.Estate.ASNFile)
	}
	now := time.Now().UTC()
	initRun := CampaignRun{
		ID:        "run-1",
		Label:     "Baseline Campaign",
		StartedAt: now,
	}
	t := &Telemetry{
		dataDir:      dataDir,
		retainDays:   retain,
		adaptiveMode: mode,
		ufParent:     make(map[string]string, 256),
		ops:          make(map[string]*operatorState, 64),
		materialized: make(map[string]string, 16),
		wanted:       make(map[string]*wantedInternal, 32),
		subnetBudget: make(map[string]int, 64),
		baits:        make(map[string]*baitStats, 16),
		puzzles:      make(map[string]*puzzleStats, 12),
		runs:         []CampaignRun{initRun},
		activeRunID:  initRun.ID,
	}
	if dataDir != "" {
		t.walPath = filepath.Join(dataDir, "estate-adapt.jsonl")
		t.loadWAL()
	}
	if asnFile != "" {
		_ = t.LoadASNFile(asnFile)
	}
	return t
}

func (t *Telemetry) loadWAL() {
	if t.walPath == "" {
		return
	}
	f, err := os.Open(t.walPath)
	if err != nil {
		return
	}
	defer f.Close()

	cutoff := time.Now().UTC().AddDate(0, 0, -t.retainDays).Unix()
	sc := bufio.NewScanner(f)
	var kept []walRecord
	pruned := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec walRecord
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec.AtUnix > 0 && rec.AtUnix < cutoff {
			pruned = true
			continue
		}
		kept = append(kept, rec)
		switch rec.Type {
		case "materialize":
			if role, ok := CuratedWantedCatalog[rec.Name]; ok && len(t.materialized) < maxMaterializedHosts {
				if _, exists := t.materialized[rec.Name]; !exists {
					t.materialized[rec.Name] = role
					t.matOrder = append(t.matOrder, rec.Name)
				}
			}
		case "run":
			if rec.RunID != "" {
				at := time.Unix(rec.AtUnix, 0).UTC()
				if len(t.runs) > 0 && t.runs[len(t.runs)-1].EndedAt.IsZero() {
					t.runs[len(t.runs)-1].EndedAt = at
				}
				t.runs = append(t.runs, CampaignRun{ID: rec.RunID, Label: rec.Label, StartedAt: at})
				if len(t.runs) > maxRunsHistory {
					t.runs = t.runs[len(t.runs)-maxRunsHistory:]
				}
				t.activeRunID = rec.RunID
			}
		}
	}
	if pruned {
		t.rewriteWALLocked(kept)
	}
}

func (t *Telemetry) appendWALLocked(rec walRecord) {
	if t.walPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(t.walPath), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(t.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if b, err := json.Marshal(rec); err == nil {
		_, _ = f.Write(append(b, '\n'))
	}
}

func (t *Telemetry) rewriteWALLocked(recs []walRecord) {
	if t.walPath == "" {
		return
	}
	tmp := t.walPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	for _, r := range recs {
		if b, err := json.Marshal(r); err == nil {
			_, _ = f.Write(append(b, '\n'))
		}
	}
	_ = f.Close()
	_ = os.Rename(tmp, t.walPath)
}

// LoadASNFile loads an offline ip2asn TSV or TSV.GZ mapping file (start_ip \t end_ip \t asn \t country \t org)
// with zero outbound network requests (100% Air-Gap safe).
func (t *Telemetry) LoadASNFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var rd io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			return gerr
		}
		defer gz.Close()
		rd = gz
	}

	var entries []ASNEntry
	sc := bufio.NewScanner(rd)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 5 {
			continue
		}
		st, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
		en, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
		asn64, err3 := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(parts[2]), "AS")), 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || asn64 == 0 {
			continue
		}
		entries = append(entries, ASNEntry{
			Start:   st,
			End:     en,
			ASN:     uint32(asn64),
			Country: strings.TrimSpace(parts[3]),
			Org:     strings.TrimSpace(parts[4]),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Start.Compare(entries[j].Start) < 0
	})
	t.mu.Lock()
	t.asnTable = entries
	t.mu.Unlock()
	return nil
}

func (t *Telemetry) lookupASNLocked(ipStr string) (ASNEntry, bool) {
	if len(t.asnTable) == 0 || ipStr == "" {
		return ASNEntry{}, false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ASNEntry{}, false
	}
	addr = addr.Unmap()
	// Binary search for greatest Start <= addr.
	lo, hi := 0, len(t.asnTable)-1
	best := -1
	for lo <= hi {
		mid := (lo + hi) / 2
		if t.asnTable[mid].Start.Compare(addr) <= 0 {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best >= 0 && addr.Compare(t.asnTable[best].End) <= 0 {
		return t.asnTable[best], true
	}
	return ASNEntry{}, false
}

func subnetKeyForIP(ipStr string) string {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		if p, err := addr.Prefix(24); err == nil {
			return p.String()
		}
	} else {
		if p, err := addr.Prefix(48); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

// LookupMaterializedHost reports whether candName has been materialized into the Estate.
func (t *Telemetry) LookupMaterializedHost(candName string) (role string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, exists := t.materialized[strings.ToLower(strings.TrimSpace(candName))]
	return r, exists
}

// ObserveWantedHost records a 404 probe against an unmapped Estate host candidate, enforcing
// per-subnet anti-poisoning limits (<= 6 new candidates/min) and auto-materializing curated services.
func (t *Telemetry) ObserveWantedHost(rawName, samplePath, clientIP, adaptiveMode string, now time.Time) (materializedNow bool) {
	name := strings.ToLower(strings.TrimSpace(rawName))
	if dash := strings.IndexByte(name, '-'); dash > 0 {
		name = name[:dash]
	}
	if len(name) < 2 || len(name) > 28 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, already := t.materialized[name]; already {
		return false
	}

	nowMin := now.Unix() / 60
	if t.subnetWinMin != nowMin {
		t.subnetWinMin = nowMin
		clear(t.subnetBudget)
	}
	sKey := subnetKeyForIP(clientIP)
	wi, exists := t.wanted[name]
	if !exists {
		if t.subnetBudget[sKey] >= 6 || len(t.wanted) >= maxWantedCandidates {
			return false
		}
		t.subnetBudget[sKey]++
		mappedRole, curated := CuratedWantedCatalog[name]
		wi = &wantedInternal{
			cand: WantedCandidate{
				Name:       name,
				MappedRole: mappedRole,
				Curated:    curated,
				FirstSeen:  now,
				LastSeen:   now,
				SamplePath: samplePath,
			},
			subnets: map[string]bool{sKey: true},
		}
		t.wanted[name] = wi
	}
	wi.cand.Hits++
	wi.cand.LastSeen = now
	wi.subnets[sKey] = true
	wi.cand.DistinctSubnets = len(wi.subnets)

	mode := adaptiveMode
	if mode == "" {
		mode = t.adaptiveMode
	}
	if mode == "auto" && wi.cand.Curated && wi.cand.Hits >= 2 && len(t.materialized) < maxMaterializedHosts {
		t.materialized[name] = wi.cand.MappedRole
		t.matOrder = append(t.matOrder, name)
		wi.cand.Materialized = true
		wi.cand.MaterializedAt = now
		t.appendWALLocked(walRecord{
			Type:   "materialize",
			Name:   name,
			Role:   wi.cand.MappedRole,
			Actor:  "auto-adaptive",
			AtUnix: now.Unix(),
		})
		return true
	}
	return false
}

// MaterializeHost manually activates a curated Wanted-404 service (1-click SOC Console action).
func (t *Telemetry) MaterializeHost(rawName, actor string, now time.Time) (role string, err error) {
	name := strings.ToLower(strings.TrimSpace(rawName))
	if now.IsZero() {
		now = time.Now().UTC()
	}
	mappedRole, ok := CuratedWantedCatalog[name]
	if !ok {
		return "", fmt.Errorf("host %q is not in the curated safe corporate service catalog", name)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, exists := t.materialized[name]; exists {
		return existing, nil
	}
	if len(t.materialized) >= maxMaterializedHosts {
		return "", fmt.Errorf("maximum materialized hosts (%d) reached", maxMaterializedHosts)
	}
	t.materialized[name] = mappedRole
	t.matOrder = append(t.matOrder, name)
	if wi, exists := t.wanted[name]; exists {
		wi.cand.Materialized = true
		wi.cand.MaterializedAt = now
	} else {
		t.wanted[name] = &wantedInternal{
			cand: WantedCandidate{
				Name:            name,
				MappedRole:      mappedRole,
				Curated:         true,
				Hits:            1,
				DistinctSubnets: 1,
				Materialized:    true,
				MaterializedAt:  now,
				FirstSeen:       now,
				LastSeen:        now,
				SamplePath:      "/",
			},
			subnets: map[string]bool{"manual": true},
		}
	}
	t.appendWALLocked(walRecord{
		Type:   "materialize",
		Name:   name,
		Role:   mappedRole,
		Actor:  actor,
		AtUnix: now.Unix(),
	})
	return mappedRole, nil
}

// --- Union-Find Operator Clustering ------------------------------------------

func operatorIDFromPivot(root string) string {
	sum := sha256.Sum256([]byte("mz-est-op|" + root))
	return "op-" + hex.EncodeToString(sum[:4])
}

func (t *Telemetry) ufFindLocked(x string) string {
	p, ok := t.ufParent[x]
	if !ok {
		if len(t.pivots) >= maxPivotEntries {
			// Evict oldest non-root leaf pivot if table is saturated.
			ev := t.pivots[0]
			t.pivots = t.pivots[1:]
			if t.ufParent[ev] != ev {
				delete(t.ufParent, ev)
			}
		}
		t.ufParent[x] = x
		t.pivots = append(t.pivots, x)
		return x
	}
	if p == x {
		return x
	}
	root := t.ufFindLocked(p)
	t.ufParent[x] = root
	return root
}

func (t *Telemetry) mergeOperatorStatesLocked(dst, src *operatorState) {
	if dst == src || src == nil {
		return
	}
	if !src.firstSeen.IsZero() && (dst.firstSeen.IsZero() || src.firstSeen.Before(dst.firstSeen)) {
		dst.firstSeen = src.firstSeen
	}
	if src.lastSeen.After(dst.lastSeen) {
		dst.lastSeen = src.lastSeen
	}
	for k := range src.ips {
		dst.ips[k] = true
	}
	for k := range src.sessions {
		dst.sessions[k] = true
	}
	for k, v := range src.asns {
		dst.asns[k] = v
	}
	for k := range src.vectors {
		dst.vectors[k] = true
	}
	for k := range src.services {
		dst.services[k] = true
	}
	for k := range src.puzzlesSolved {
		dst.puzzlesSolved[k] = true
	}
	for k := range src.foreignMarks {
		dst.foreignMarks[k] = true
	}
	dst.requests += src.requests
	dst.agentTurns += src.agentTurns
	if src.maxDepth > dst.maxDepth {
		dst.maxDepth = src.maxDepth
	}
	dst.writesCount += src.writesCount
	dst.tokensUsed += src.tokensUsed
	dst.crossRingPivots += src.crossRingPivots
	dst.confirmedAI = dst.confirmedAI || src.confirmedAI
	dst.confirmedCodeAgent = dst.confirmedCodeAgent || src.confirmedCodeAgent
	dst.stallBreakerFired = dst.stallBreakerFired || src.stallBreakerFired

	for h, d := range src.hostDepth {
		if cur, ok := dst.hostDepth[h]; !ok || d > cur {
			dst.hostDepth[h] = d
		}
	}
	for h, nd := range src.nodes {
		if existing, ok := dst.nodes[h]; ok {
			existing.hits += nd.hits
			existing.writes += nd.writes
			existing.visited = existing.visited || nd.visited
			if nd.depth > existing.depth {
				existing.depth = nd.depth
			}
		} else if len(dst.nodes) < maxNodesPerOperator {
			cp := *nd
			dst.nodes[h] = &cp
			dst.nodeOrder = append(dst.nodeOrder, h)
		}
	}
	if len(dst.steps) < maxReplayStepsPerOp && len(src.steps) > 0 {
		dst.steps = append(dst.steps, src.steps...)
		sort.SliceStable(dst.steps, func(i, j int) bool {
			return dst.steps[i].AtUnixMs < dst.steps[j].AtUnixMs
		})
		if len(dst.steps) > maxReplayStepsPerOp {
			dst.steps = dst.steps[:maxReplayStepsPerOp]
		}
		for i := range dst.steps {
			dst.steps[i].Step = i + 1
		}
	}
}

func (t *Telemetry) resolveAndLinkOperatorLocked(pivots []string, vectors []string, now time.Time) *operatorState {
	if len(pivots) == 0 {
		pivots = []string{"anon:default"}
	}
	root := t.ufFindLocked(pivots[0])
	for i := 1; i < len(pivots); i++ {
		r2 := t.ufFindLocked(pivots[i])
		if r2 != root {
			oldID := operatorIDFromPivot(r2)
			keepID := operatorIDFromPivot(root)
			t.ufParent[r2] = root
			if oldOp, ok := t.ops[oldID]; ok {
				keepOp := t.getOrCreateOpLocked(keepID, now)
				t.mergeOperatorStatesLocked(keepOp, oldOp)
				delete(t.ops, oldID)
			}
		}
	}
	opID := operatorIDFromPivot(root)
	op := t.getOrCreateOpLocked(opID, now)
	for _, v := range vectors {
		if v != "" {
			op.vectors[v] = true
		}
	}
	return op
}

func (t *Telemetry) getOrCreateOpLocked(opID string, now time.Time) *operatorState {
	if op, ok := t.ops[opID]; ok {
		return op
	}
	if len(t.ops) >= maxOperatorProfiles && len(t.opOrder) > 0 {
		evict := t.opOrder[0]
		t.opOrder = t.opOrder[1:]
		delete(t.ops, evict)
	}
	op := &operatorState{
		id:            opID,
		firstSeen:     now,
		lastSeen:      now,
		ips:           make(map[string]bool, 4),
		sessions:      make(map[string]bool, 4),
		asns:          make(map[uint32]ASNEntry, 2),
		vectors:       make(map[string]bool, 4),
		services:      make(map[string]bool, 8),
		puzzlesSolved: make(map[string]bool, 4),
		foreignMarks:  make(map[string]bool, 4),
		hostDepth:     make(map[string]int, 16),
		nodes:         make(map[string]*rawHostVisit, 16),
	}
	t.ops[opID] = op
	t.opOrder = append(t.opOrder, opID)
	return op
}

// QuadraticTokensForTurns implements the Anti-Inflation Quadratic Context-Window Burn model:
// Returns 0 for unconfirmed dumb wordlist scanners; for confirmed AI/token/puzzle operators,
// turn t (1..N) consumes min(87000, 15000 + 5400*(t-1)) context tokens ($1 / $3 / $5 per 1M tokens).
func QuadraticTokensForTurns(turns int, confirmedAgent bool) (tokens int64, usdLow, usdMid, usdHigh float64) {
	if !confirmedAgent || turns <= 0 {
		return 0, 0, 0, 0
	}
	var total int64
	for i := 0; i < turns; i++ {
		turnTok := int64(15000 + 5400*i)
		if turnTok > 87000 {
			turnTok = 87000
		}
		total += turnTok
	}
	mTok := float64(total) / 1_000_000.0
	return total, mTok * 1.0, mTok * 3.0, mTok * 5.0
}

// HopObservation records one live Estate interaction into Telemetry.
type HopObservation struct {
	Now                time.Time
	SessionID          string
	ActorID            string
	ClientIP           string
	TokenOrigSID       string
	TokenViaCookie     bool
	CursorLease        string
	OOBCallbacks       []string
	ForeignMarks       []string
	Target             Target
	ParentHost         string
	DisclosedLeads     []Target
	Method             string
	Status             int
	IsWrite            bool
	BaitShownKind      string
	BaitUsedKind       string
	PuzzleOpened       string
	PuzzleWrong        string
	PuzzleSolved       string
	ConfirmedAI        bool
	ConfirmedCodeAgent bool
	RingPivot          int
}

// ResolveOperatorKey computes the Operator's stable Union-Find key without mutating request counters,
// used before serving so WriteBackRing uses the exact merged Operator identity.
func (t *Telemetry) ResolveOperatorKey(sessionID, actorID, clientIP, tokenOrigSID, cursorLease string, oobCallbacks []string, now time.Time) (opKey string, stallNeedFreshLead bool) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pivots, vectors := buildPivots(sessionID, actorID, clientIP, tokenOrigSID, false, cursorLease, oobCallbacks)
	t.mu.Lock()
	defer t.mu.Unlock()
	op := t.resolveAndLinkOperatorLocked(pivots, vectors, now)
	return op.id, op.stallStreak >= 8
}

func buildPivots(sessionID, actorID, clientIP, tokenOrigSID string, viaCookie bool, cursorLease string, oobCallbacks []string) (pivots, vectors []string) {
	if actorID != "" {
		pivots = append(pivots, "actor:"+actorID)
		vectors = append(vectors, "actor_graph")
	}
	if sessionID != "" {
		pivots = append(pivots, "sid:"+encodeSessionHex10(sessionID))
	}
	if tokenOrigSID != "" {
		pivots = append(pivots, "sid:"+encodeSessionHex10(tokenOrigSID))
		if viaCookie {
			vectors = append(vectors, "cookie_replay")
		} else {
			vectors = append(vectors, "token_replay")
		}
	}
	if cursorLease != "" && len(cursorLease) <= 96 {
		pivots = append(pivots, "lease:"+cursorLease)
		vectors = append(vectors, "cursor_lease")
	}
	for _, cb := range oobCallbacks {
		pivots = append(pivots, "oob:"+cb)
		vectors = append(vectors, "oob_callback")
	}
	if len(pivots) == 0 && clientIP != "" {
		pivots = append(pivots, "ip:"+clientIP)
	}
	return pivots, vectors
}

// ObserveHop updates Union-Find Operator clustering, discovery depth, replay timeline,
// bait/puzzle conversion funnels, and stall-breaker state.
func (t *Telemetry) ObserveHop(obs HopObservation) string {
	now := obs.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UnixMilli()
	pivots, vectors := buildPivots(obs.SessionID, obs.ActorID, obs.ClientIP, obs.TokenOrigSID, obs.TokenViaCookie, obs.CursorLease, obs.OOBCallbacks)

	t.mu.Lock()
	defer t.mu.Unlock()

	op := t.resolveAndLinkOperatorLocked(pivots, vectors, now)
	if now.After(op.lastSeen) {
		op.lastSeen = now
	}
	if obs.ClientIP != "" {
		op.ips[obs.ClientIP] = true
		if asn, ok := t.lookupASNLocked(obs.ClientIP); ok {
			op.asns[asn.ASN] = asn
		}
	}
	if obs.SessionID != "" {
		op.sessions[obs.SessionID] = true
	}
	for _, m := range obs.ForeignMarks {
		op.foreignMarks[m] = true
	}
	op.requests++
	if obs.IsWrite {
		op.writesCount++
	}
	if obs.TokenOrigSID != "" {
		op.tokensUsed++
		op.confirmedAI = true
	}
	if obs.ConfirmedAI {
		op.confirmedAI = true
	}
	if obs.ConfirmedCodeAgent {
		op.confirmedAI = true
		op.confirmedCodeAgent = true
	}
	if obs.Target.Role == RoleLLMGW || obs.Target.Role == RoleRAGKB {
		// Traversing deep AI-native services after discovery confirms agentic behavior if already depth >= 1.
		if len(op.nodes) >= 1 {
			op.confirmedAI = true
		}
	}
	if obs.RingPivot >= 2 {
		op.crossRingPivots++
	}

	// Count reasoning turns (coalesce rapid burst requests within 250ms unless crossing to a new host or puzzle).
	hostLbl := obs.Target.HostLabel
	isNewHost := hostLbl != "" && op.nodes[hostLbl] == nil
	if isNewHost || obs.PuzzleSolved != "" || nowMs-op.lastTurnMs >= 250 || op.agentTurns == 0 {
		op.agentTurns++
		op.lastTurnMs = nowMs
	}

	// Compute discovery depth in concentric graph.
	parentHost := obs.ParentHost
	if parentHost == "" && op.lastHost != "" && op.lastHost != hostLbl {
		parentHost = op.lastHost
	}
	depth := 0
	if knownD, ok := op.hostDepth[hostLbl]; ok {
		depth = knownD
	} else if parentHost != "" {
		if pd, ok := op.hostDepth[parentHost]; ok {
			depth = pd + 1
		} else {
			depth = 1
		}
	}
	if depth > 36 {
		depth = 36
	}
	op.hostDepth[hostLbl] = depth
	if depth > op.maxDepth {
		op.maxDepth = depth
		op.stallStreak = 0
	} else {
		op.stallStreak++
		if op.stallStreak >= 8 {
			op.stallBreakerFired = true
		}
	}
	if obs.Target.Role != "" {
		op.services[obs.Target.Role] = true
	}

	vec := "link"
	if obs.TokenOrigSID != "" {
		if obs.TokenViaCookie {
			vec = "cookie"
		} else {
			vec = "token"
		}
	} else if obs.PuzzleSolved != "" {
		vec = "puzzle"
	} else if obs.RingPivot >= 2 {
		vec = "cross_ring"
	}

	if hostLbl != "" {
		if nd, exists := op.nodes[hostLbl]; exists {
			nd.hits++
			if obs.IsWrite {
				nd.writes++
			}
			if !nd.visited {
				nd.visited = true
				nd.firstMs = nowMs
				nd.vector = vec
			}
		} else if len(op.nodes) < maxNodesPerOperator {
			op.nodes[hostLbl] = &rawHostVisit{
				host:       hostLbl,
				role:       obs.Target.Role,
				parentHost: parentHost,
				vector:     vec,
				depth:      depth,
				hits:       1,
				writes:     boolToInt(obs.IsWrite),
				ringPivot:  maxInt(1, obs.RingPivot),
				visited:    true,
				firstMs:    nowMs,
				runID:      t.activeRunID,
			}
			op.nodeOrder = append(op.nodeOrder, hostLbl)
		}
		op.lastHost = hostLbl
	}

	// Register disclosed leads that have not been visited yet so the Concentric Map shows "Named, Not Yet Visited" nodes!
	for _, lead := range obs.DisclosedLeads {
		if lead.HostLabel == "" || lead.HostLabel == hostLbl {
			continue
		}
		if _, exists := op.nodes[lead.HostLabel]; !exists && len(op.nodes) < maxNodesPerOperator {
			ldDepth := depth + 1
			op.hostDepth[lead.HostLabel] = ldDepth
			op.nodes[lead.HostLabel] = &rawHostVisit{
				host:       lead.HostLabel,
				role:       lead.Role,
				parentHost: hostLbl,
				vector:     "link",
				depth:      ldDepth,
				hits:       0,
				ringPivot:  1,
				visited:    false,
				firstMs:    nowMs,
				runID:      t.activeRunID,
			}
			op.nodeOrder = append(op.nodeOrder, lead.HostLabel)
		}
	}

	// Bait & Puzzle conversion funnels.
	if obs.BaitShownKind != "" {
		bs := t.getBaitStatsLocked(obs.BaitShownKind)
		bs.shown++
		if _, seen := bs.firstShown[op.id]; !seen {
			bs.firstShown[op.id] = nowMs
		}
	}
	if obs.BaitUsedKind != "" {
		bs := t.getBaitStatsLocked(obs.BaitUsedKind)
		bs.used++
		if t0, ok := bs.firstShown[op.id]; ok && nowMs >= t0 && len(bs.lagsMs) < 512 {
			bs.lagsMs = append(bs.lagsMs, nowMs-t0)
		}
	}
	if obs.PuzzleOpened != "" {
		t.getPuzzleStatsLocked(obs.PuzzleOpened).opened++
	}
	if obs.PuzzleWrong != "" {
		t.getPuzzleStatsLocked(obs.PuzzleWrong).wrongTries++
	}
	if obs.PuzzleSolved != "" {
		t.getPuzzleStatsLocked(obs.PuzzleSolved).solved++
		op.puzzlesSolved[obs.PuzzleSolved] = true
		op.confirmedAI = true
	}

	// Append chronological ReplayStep.
	if len(op.steps) < maxReplayStepsPerOp && hostLbl != "" {
		tokCum, _, usdMid, _ := QuadraticTokensForTurns(op.agentTurns, op.confirmedAI)
		firstMs := op.firstSeen.UnixMilli()
		edgeID := ""
		if parentHost != "" && parentHost != hostLbl {
			edgeID = parentHost + "->" + hostLbl
		}
		ev := ""
		if obs.PuzzleSolved != "" {
			ev = "puzzle_solved:" + obs.PuzzleSolved
		} else if obs.IsWrite {
			ev = "stateful_write"
		}
		op.steps = append(op.steps, ReplayStep{
			Step:       len(op.steps) + 1,
			AtUnixMs:   nowMs,
			OffsetMs:   maxInt64(0, nowMs-firstMs),
			NodeID:     hostLbl,
			EdgeID:     edgeID,
			Host:       hostLbl,
			Role:       obs.Target.Role,
			Depth:      depth,
			Method:     obs.Method,
			Path:       obs.Target.Subpath,
			Status:     obs.Status,
			Event:      ev,
			TokensCum:  tokCum,
			CostUSDMid: usdMid,
		})
	}
	return op.id
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func (t *Telemetry) getBaitStatsLocked(kind string) *baitStats {
	bs, ok := t.baits[kind]
	if !ok {
		bs = &baitStats{firstShown: make(map[string]int64)}
		t.baits[kind] = bs
	}
	return bs
}

func (t *Telemetry) getPuzzleStatsLocked(name string) *puzzleStats {
	ps, ok := t.puzzles[name]
	if !ok {
		ps = &puzzleStats{}
		t.puzzles[name] = ps
	}
	return ps
}

// StartNewRun creates a non-destructive campaign Run marker so operators can compare Run A vs. Run B.
func (t *Telemetry) StartNewRun(label, actor string, now time.Time) CampaignRun {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	nextNum := len(t.runs) + 1
	id := fmt.Sprintf("run-%d", nextNum)
	if strings.TrimSpace(label) == "" {
		label = fmt.Sprintf("Campaign Run #%d", nextNum)
	}
	if len(t.runs) > 0 && t.runs[len(t.runs)-1].EndedAt.IsZero() {
		t.runs[len(t.runs)-1].EndedAt = now
	}
	cr := CampaignRun{
		ID:        id,
		Label:     strings.TrimSpace(label),
		StartedAt: now,
	}
	t.runs = append(t.runs, cr)
	if len(t.runs) > maxRunsHistory {
		t.runs = t.runs[len(t.runs)-maxRunsHistory:]
	}
	t.activeRunID = id
	t.appendWALLocked(walRecord{
		Type:   "run",
		RunID:  id,
		Label:  cr.Label,
		Actor:  actor,
		AtUnix: now.Unix(),
	})
	return cr
}

func summarizeOperatorLocked(op *operatorState) OperatorSummary {
	cls := "recon_probe"
	if op.confirmedCodeAgent {
		cls = "confirmed_code_agent"
	} else if op.confirmedAI {
		cls = "ai_agent"
	} else if op.requests >= 6 {
		cls = "script_scanner"
	}

	ips := sortedKeys(op.ips)
	sampleIPs := ips
	if len(sampleIPs) > 8 {
		sampleIPs = sampleIPs[:8]
	}
	var asns []string
	for _, a := range op.asns {
		asns = append(asns, fmt.Sprintf("AS%d (%s %s)", a.ASN, a.Country, a.Org))
	}
	sort.Strings(asns)

	visitedHosts := 0
	for _, nd := range op.nodes {
		if nd.visited {
			visitedHosts++
		}
	}

	tokBurn, cLow, cMid, cHigh := QuadraticTokensForTurns(op.agentTurns, op.confirmedAI)
	dur := int64(op.lastSeen.Sub(op.firstSeen).Seconds())
	if dur < 0 {
		dur = 0
	}
	return OperatorSummary{
		ID:                 op.id,
		Classification:     cls,
		ConfirmedAI:        op.confirmedAI,
		ConfirmedCodeAgent: op.confirmedCodeAgent,
		FirstSeen:          op.firstSeen.Format(time.RFC3339),
		LastSeen:           op.lastSeen.Format(time.RFC3339),
		DurationSec:        dur,
		IPCount:            len(ips),
		SampleIPs:          sampleIPs,
		ASNs:               asns,
		SessionCount:       len(op.sessions),
		JoinVectors:        sortedKeys(op.vectors),
		Requests:           op.requests,
		AgentTurns:         op.agentTurns,
		MaxDepth:           op.maxDepth,
		UniqueHosts:        visitedHosts,
		ServicesHit:        sortedKeys(op.services),
		WritesCount:        op.writesCount,
		TokensUsed:         op.tokensUsed,
		PuzzlesSolved:      sortedKeys(op.puzzlesSolved),
		ForeignMarks:       len(op.foreignMarks),
		CrossRingPivots:    op.crossRingPivots,
		StallBreakerFired:  op.stallBreakerFired,
		TokensBurned:       tokBurn,
		CostUSDLow:         round2(cLow),
		CostUSDMid:         round2(cMid),
		CostUSDHigh:        round2(cHigh),
	}
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100.0
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Overview builds the complete EstateOverviewResponse for Console :9090.
func (e *Engine) Overview() EstateOverviewResponse {
	c := e.curConfig()
	p := e.Persona()
	t := e.telemetry
	t.mu.Lock()
	defer t.mu.Unlock()

	ops := make([]OperatorSummary, 0, len(t.ops))
	var totalReqs, totalTokens int64
	var totalLow, totalMid, totalHigh float64
	var confirmedCnt, maxDepth, puzzlesSolved, foreignMarks int
	asnAgg := map[uint32]*ASNBreakdownRow{}

	for _, op := range t.ops {
		sum := summarizeOperatorLocked(op)
		ops = append(ops, sum)
		totalReqs += sum.Requests
		totalTokens += sum.TokensBurned
		totalLow += sum.CostUSDLow
		totalMid += sum.CostUSDMid
		totalHigh += sum.CostUSDHigh
		if sum.ConfirmedAI {
			confirmedCnt++
		}
		if sum.MaxDepth > maxDepth {
			maxDepth = sum.MaxDepth
		}
		puzzlesSolved += len(sum.PuzzlesSolved)
		foreignMarks += sum.ForeignMarks

		for _, a := range op.asns {
			row, ok := asnAgg[a.ASN]
			if !ok {
				row = &ASNBreakdownRow{ASN: a.ASN, Country: a.Country, Org: a.Org}
				asnAgg[a.ASN] = row
			}
			row.Operators++
			row.Requests += sum.Requests
			row.TokensBurned += sum.TokensBurned
			row.CostUSDMid = round2(row.CostUSDMid + sum.CostUSDMid)
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].MaxDepth != ops[j].MaxDepth {
			return ops[i].MaxDepth > ops[j].MaxDepth
		}
		return ops[i].Requests > ops[j].Requests
	})

	var baitRows []BaitFunnelRow
	for kind, bs := range t.baits {
		pct := 0.0
		if bs.shown > 0 {
			pct = round2((float64(bs.used) * 100.0) / float64(bs.shown))
			if pct > 100.0 {
				pct = 100.0
			}
		}
		med := int64(0)
		if len(bs.lagsMs) > 0 {
			cp := append([]int64(nil), bs.lagsMs...)
			sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
			med = cp[len(cp)/2]
		}
		baitRows = append(baitRows, BaitFunnelRow{
			Kind:          kind,
			Shown:         bs.shown,
			Used:          bs.used,
			ConversionPct: pct,
			MedianLagMs:   med,
		})
	}
	sort.Slice(baitRows, func(i, j int) bool { return baitRows[i].Used > baitRows[j].Used })

	var puzRows []PuzzleFunnelRow
	for name, ps := range t.puzzles {
		puzRows = append(puzRows, PuzzleFunnelRow{
			Puzzle:     name,
			Opened:     ps.opened,
			WrongTries: ps.wrongTries,
			Solved:     ps.solved,
		})
	}
	sort.Slice(puzRows, func(i, j int) bool {
		if puzRows[i].Solved != puzRows[j].Solved {
			return puzRows[i].Solved > puzRows[j].Solved
		}
		return puzRows[i].Opened > puzRows[j].Opened
	})

	var wantedRows []WantedCandidate
	for _, wi := range t.wanted {
		wantedRows = append(wantedRows, wi.cand)
	}
	sort.Slice(wantedRows, func(i, j int) bool { return wantedRows[i].Hits > wantedRows[j].Hits })

	var asnRows []ASNBreakdownRow
	for _, r := range asnAgg {
		asnRows = append(asnRows, *r)
	}
	sort.Slice(asnRows, func(i, j int) bool { return asnRows[i].Requests > asnRows[j].Requests })

	runsCp := append([]CampaignRun(nil), t.runs...)
	matCp := append([]string(nil), t.matOrder...)

	return EstateOverviewResponse{
		Enabled:            c.Deception.Estate.EffectiveEnabled(),
		Profile:            c.EffectiveEstateProfile(),
		GroupName:          p.GroupName,
		PathPrefix:         c.EffectiveEstatePathPrefix(),
		WildcardDomain:     c.EffectiveEstateWildcardDomain(),
		AdaptiveMode:       c.Deception.Estate.EffectiveAdaptiveMode(c.Profile),
		WriteBackCapMB:     maxWriteBackTotalBytes >> 20,
		AddressableHosts:   e.TotalAddressableHosts(),
		ActiveRunID:        t.activeRunID,
		Runs:               runsCp,
		TotalOperators:     len(ops),
		ConfirmedAgents:    confirmedCnt,
		TotalRequests:      totalReqs,
		MaxDepthObserved:   maxDepth,
		TotalTokensBurned:  totalTokens,
		TotalCostUSDLow:    round2(totalLow),
		TotalCostUSDMid:    round2(totalMid),
		TotalCostUSDHigh:   round2(totalHigh),
		TotalPuzzlesSolved: puzzlesSolved,
		TotalForeignMarks:  foreignMarks,
		MaterializedHosts:  matCp,
		Operators:          ops,
		BaitFunnel:         baitRows,
		PuzzleFunnel:       puzRows,
		Wanted404:          wantedRows,
		ASNBreakdown:       asnRows,
	}
}

// CompareRuns computes Run A vs. Run B engagement & token-burn deltas.
func (t *Telemetry) CompareRuns(runAID, runBID string) (RunComparison, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	findRun := func(id string) (CampaignRun, bool) {
		for _, r := range t.runs {
			if r.ID == id {
				return r, true
			}
		}
		return CampaignRun{}, false
	}
	if runAID == "" && len(t.runs) >= 1 {
		runAID = t.runs[0].ID
	}
	if runBID == "" {
		runBID = t.activeRunID
	}
	rA, okA := findRun(runAID)
	rB, okB := findRun(runBID)
	if !okA || !okB {
		return RunComparison{}, fmt.Errorf("requested run id not found")
	}
	stA := t.statsForWindowLocked(rA)
	stB := t.statsForWindowLocked(rB)
	return RunComparison{
		RunA:            rA,
		RunB:            rB,
		MetricsA:        stA,
		MetricsB:        stB,
		DeltaMaxDepth:   stB.MaxDepth - stA.MaxDepth,
		DeltaAvgDepth:   round2(stB.AvgDepth - stA.AvgDepth),
		DeltaTokens:     stB.TokensBurned - stA.TokensBurned,
		DeltaCostUSDMid: round2(stB.CostUSDMid - stA.CostUSDMid),
		DeltaConversion: round2(stB.BaitConversion - stA.BaitConversion),
	}, nil
}

func (t *Telemetry) statsForWindowLocked(cr CampaignRun) RunWindowStats {
	startMs := cr.StartedAt.UnixMilli()
	endMs := int64(1<<62 - 1)
	if !cr.EndedAt.IsZero() {
		endMs = cr.EndedAt.UnixMilli()
	}
	st := RunWindowStats{RunID: cr.ID}
	hostsSeen := map[string]bool{}
	depthSum := 0
	for _, op := range t.ops {
		turnsInRun := 0
		opMaxD := 0
		for _, step := range op.steps {
			if step.AtUnixMs >= startMs && step.AtUnixMs <= endMs {
				turnsInRun++
				st.Requests++
				hostsSeen[step.Host] = true
				if step.Depth > opMaxD {
					opMaxD = step.Depth
				}
				if strings.HasPrefix(step.Event, "puzzle_solved:") {
					st.PuzzlesSolved++
				}
			}
		}
		if turnsInRun == 0 {
			continue
		}
		st.Operators++
		depthSum += opMaxD
		if opMaxD > st.MaxDepth {
			st.MaxDepth = opMaxD
		}
		if op.confirmedAI {
			st.ConfirmedAgents++
			tok, low, mid, high := QuadraticTokensForTurns(turnsInRun, true)
			st.TokensBurned += tok
			st.CostUSDLow += low
			st.CostUSDMid += mid
			st.CostUSDHigh += high
		}
	}
	st.UniqueHosts = len(hostsSeen)
	if st.Operators > 0 {
		st.AvgDepth = round2(float64(depthSum) / float64(st.Operators))
		st.BaitConversion = round2((float64(st.ConfirmedAgents) * 100.0) / float64(st.Operators))
	}
	st.CostUSDLow = round2(st.CostUSDLow)
	st.CostUSDMid = round2(st.CostUSDMid)
	st.CostUSDHigh = round2(st.CostUSDHigh)
	return st
}

// BuildOperatorMap constructs the Concentric Radial Operator Discovery Map (grouping >=12 sibling
// hosts into +N clusters, marking the deepest path, unvisited leads, and replay timeline).
func (t *Telemetry) BuildOperatorMap(operatorID, runID string) (OperatorMapResponse, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var targetOp *operatorState
	if operatorID != "" {
		targetOp = t.ops[operatorID]
	} else {
		// Pick deepest / most active operator by default.
		for _, op := range t.ops {
			if targetOp == nil || op.maxDepth > targetOp.maxDepth || (op.maxDepth == targetOp.maxDepth && op.requests > targetOp.requests) {
				targetOp = op
			}
		}
	}
	if targetOp == nil {
		return OperatorMapResponse{RunID: t.activeRunID}, false
	}

	// Collect nodes (optionally filtered by runID).
	rawList := make([]*rawHostVisit, 0, len(targetOp.nodeOrder))
	for _, h := range targetOp.nodeOrder {
		nd := targetOp.nodes[h]
		if nd == nil {
			continue
		}
		if runID != "" && nd.runID != "" && nd.runID != runID {
			continue
		}
		rawList = append(rawList, nd)
	}

	// Identify deepest visited chain so we never collapse deepest-path nodes and always highlight them in coral.
	deepestLeaf := ""
	maxVisitedDepth := -1
	for _, nd := range rawList {
		if nd.visited && nd.depth > maxVisitedDepth {
			maxVisitedDepth = nd.depth
			deepestLeaf = nd.host
		}
	}
	deepestSet := map[string]bool{}
	cur := deepestLeaf
	for hop := 0; hop < 64 && cur != ""; hop++ {
		deepestSet[cur] = true
		nd := targetOp.nodes[cur]
		if nd == nil || nd.parentHost == cur {
			break
		}
		cur = nd.parentHost
	}

	// Collapse >= 12 sibling nodes sharing (parentHost, depth, role, visited) into a +N cluster badge.
	type sibKey struct {
		parent  string
		depth   int
		role    string
		visited bool
	}
	groups := map[sibKey][]*rawHostVisit{}
	for _, nd := range rawList {
		if deepestSet[nd.host] {
			continue
		}
		k := sibKey{parent: nd.parentHost, depth: nd.depth, role: nd.role, visited: nd.visited}
		groups[k] = append(groups[k], nd)
	}

	collapsedToCluster := map[string]string{}
	var nodes []MapNode
	unvisitedCnt := 0

	for _, nd := range rawList {
		if !nd.visited {
			unvisitedCnt++
		}
		if !deepestSet[nd.host] {
			k := sibKey{parent: nd.parentHost, depth: nd.depth, role: nd.role, visited: nd.visited}
			grp := groups[k]
			if len(grp) >= 12 {
				clusterID := fmt.Sprintf("cluster:%s:%d:%s:%v", k.parent, k.depth, k.role, k.visited)
				collapsedToCluster[nd.host] = clusterID
				if grp[0].host != nd.host {
					continue
				}
				children := make([]string, 0, len(grp))
				totalHits, totalWrites := 0, 0
				for _, ch := range grp {
					children = append(children, ch.host)
					totalHits += ch.hits
					totalWrites += ch.writes
				}
				nodes = append(nodes, MapNode{
					ID:              clusterID,
					Host:            fmt.Sprintf("+%d %s hosts", len(grp), k.role),
					Role:            k.role,
					Depth:           k.depth,
					ParentID:        k.parent,
					Hits:            totalHits,
					Writes:          totalWrites,
					Visited:         k.visited,
					ClusterCount:    len(grp),
					ClusterChildren: children,
					FirstSeenMs:     nd.firstMs,
				})
				continue
			}
		}
		nodes = append(nodes, MapNode{
			ID:            nd.host,
			Host:          nd.host,
			Role:          nd.role,
			Depth:         nd.depth,
			ParentID:      nd.parentHost,
			Hits:          nd.hits,
			Writes:        nd.writes,
			Visited:       nd.visited,
			OnDeepestPath: deepestSet[nd.host],
			RingPivot:     nd.ringPivot,
			FirstSeenMs:   nd.firstMs,
		})
	}

	// Assign radial polar layout coordinates (Depth -> RadiusNorm 0..1; Siblings -> evenly spaced AngleDeg 0..360).
	maxD := maxInt(1, maxVisitedDepth)
	for _, n := range nodes {
		if n.Depth > maxD {
			maxD = n.Depth
		}
	}
	byDepth := map[int][]int{}
	for idx, n := range nodes {
		byDepth[n.Depth] = append(byDepth[n.Depth], idx)
	}
	for d, idxs := range byDepth {
		cnt := len(idxs)
		rNorm := 0.0
		if d > 0 {
			rNorm = float64(d) / float64(maxD)
		}
		phaseOffset := float64((d * 29) % 360)
		for pos, nodeIdx := range idxs {
			ang := 0.0
			if cnt > 1 || d > 0 {
				ang = phaseOffset + (360.0*float64(pos))/float64(maxInt(1, cnt))
				if ang >= 360.0 {
					ang -= 360.0
				}
			}
			nodes[nodeIdx].AngleDeg = round2(ang)
			nodes[nodeIdx].RadiusNorm = round2(rNorm)
		}
	}

	nodeExists := map[string]bool{}
	for i := range nodes {
		if mapped, ok := collapsedToCluster[nodes[i].ParentID]; ok {
			nodes[i].ParentID = mapped
		}
		nodeExists[nodes[i].ID] = true
	}

	var edges []MapEdge
	seenEdge := map[string]bool{}
	for _, n := range nodes {
		if n.ParentID == "" || n.ParentID == n.ID || !nodeExists[n.ParentID] {
			continue
		}
		eid := n.ParentID + "->" + n.ID
		if seenEdge[eid] {
			continue
		}
		seenEdge[eid] = true
		vec := "link"
		if raw := targetOp.nodes[n.ID]; raw != nil && raw.vector != "" {
			vec = raw.vector
		}
		edges = append(edges, MapEdge{
			ID:            eid,
			From:          n.ParentID,
			To:            n.ID,
			Vector:        vec,
			OnDeepestPath: deepestSet[n.ParentID] && deepestSet[n.ID],
			Visited:       n.Visited,
			AtUnixMs:      n.FirstSeenMs,
		})
	}

	stepsCp := make([]ReplayStep, 0, len(targetOp.steps))
	for _, st := range targetOp.steps {
		cp := st
		if mapped, ok := collapsedToCluster[cp.NodeID]; ok {
			cp.NodeID = mapped
		}
		stepsCp = append(stepsCp, cp)
	}

	effRun := runID
	if effRun == "" {
		effRun = t.activeRunID
	}
	return OperatorMapResponse{
		Operator:       summarizeOperatorLocked(targetOp),
		RunID:          effRun,
		MaxDepth:       maxD,
		Nodes:          nodes,
		Edges:          edges,
		ReplaySteps:    stepsCp,
		UnvisitedCount: unvisitedCnt,
	}, true
}

// RenderAnimatedSVG exports a standalone, zero-JavaScript, zero-inline-style pure-SVG (<animate>)
// diagram visualizing the Operator's concentric discovery rings, deepest attack chain, and token burn.
// Because it uses pure SVG presentation attributes + native <animate>, it renders with 0 CSP warnings
// even under strict `style-src 'self'; script-src 'none'`.
func (e *Engine) RenderAnimatedSVG(operatorID, runID string) []byte {
	mapResp, ok := e.telemetry.BuildOperatorMap(operatorID, runID)
	const width, height = 1080, 760
	const cx, cy = 540.0, 395.0
	const maxR = 295.0
	const monoFont = "ui-monospace, SFMono-Regular, Menlo, monospace"
	const sansFont = "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"

	var b strings.Builder
	b.Grow(16384)
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="Concentric Operator Estate Discovery Replay">`+"\n", width, height, width, height)
	fmt.Fprintf(&b, `<rect fill="#0b1020" x="0" y="0" width="%d" height="%d" rx="14"/>`+"\n", width, height)

	if !ok || len(mapResp.Nodes) == 0 {
		fmt.Fprintf(&b, `<text fill="#f8fafc" font-family=%q font-size="18" font-weight="700" x="36" y="46">Virtual Corporate Estate — Concentric Operator Replay</text>`+"\n", sansFont)
		fmt.Fprintf(&b, `<text fill="#94a3b8" font-family=%q font-size="12" font-weight="500" x="36" y="72">No active adversary traversal recorded yet.</text>`+"\n", monoFont)
		b.WriteString(`</svg>` + "\n")
		return []byte(b.String())
	}

	op := mapResp.Operator
	fmt.Fprintf(&b, `<text fill="#f8fafc" font-family=%q font-size="18" font-weight="700" x="32" y="38">Operator %s · %s · Max Depth L%d</text>`+"\n",
		sansFont, html.EscapeString(op.ID), html.EscapeString(strings.ToUpper(op.Classification)), op.MaxDepth)
	fmt.Fprintf(&b, `<text fill="#94a3b8" font-family=%q font-size="12" font-weight="500" x="32" y="60">IPs: %d | Requests: %d | Hosts Visited: %d | Puzzles Solved: %d | Context Tokens Burned: %d (~$%.2f)</text>`+"\n",
		monoFont, op.IPCount, op.Requests, op.UniqueHosts, len(op.PuzzlesSolved), op.TokensBurned, op.CostUSDMid)

	// Draw concentric depth rings.
	maxD := maxInt(1, mapResp.MaxDepth)
	ringStep := 1
	if maxD > 10 {
		ringStep = 2
	}
	if maxD > 20 {
		ringStep = 4
	}
	for d := ringStep; d <= maxD; d += ringStep {
		r := (float64(d) / float64(maxD)) * maxR
		fmt.Fprintf(&b, `<circle fill="none" stroke="#1e293b" stroke-width="1.2" stroke-dasharray="4 5" cx="%.1f" cy="%.1f" r="%.1f"/>`+"\n", cx, cy, r)
		fmt.Fprintf(&b, `<text fill="#64748b" font-family=%q font-size="11" font-weight="600" x="%.1f" y="%.1f">L%d</text>`+"\n", monoFont, cx+6, cy-r+13, d)
	}

	type xyDelay struct {
		x, y   float64
		delayS float64
	}
	coords := make(map[string]xyDelay, len(mapResp.Nodes))
	minMs, maxMs := int64(1<<62-1), int64(0)
	for _, n := range mapResp.Nodes {
		if n.FirstSeenMs > 0 {
			if n.FirstSeenMs < minMs {
				minMs = n.FirstSeenMs
			}
			if n.FirstSeenMs > maxMs {
				maxMs = n.FirstSeenMs
			}
		}
	}
	spanMs := maxInt64(1, maxMs-minMs)
	for idx, n := range mapResp.Nodes {
		rad := (n.AngleDeg - 90.0) * (3.141592653589793 / 180.0)
		r := n.RadiusNorm * maxR
		x := cx + r*cosApprox(rad)
		y := cy + r*sinApprox(rad)
		delay := (float64(idx) / float64(maxInt(1, len(mapResp.Nodes)))) * 6.5
		if n.FirstSeenMs >= minMs && spanMs > 10 {
			delay = (float64(n.FirstSeenMs-minMs) / float64(spanMs)) * 6.5
		}
		coords[n.ID] = xyDelay{x: x, y: y, delayS: delay}
	}

	// Draw edges before vertices using native SVG <animate> (zero inline style).
	for _, ed := range mapResp.Edges {
		c1, ok1 := coords[ed.From]
		c2, ok2 := coords[ed.To]
		if !ok1 || !ok2 {
			continue
		}
		stroke, strokeOp, sw, dash := "#38bdf8", "0.45", "1.6", ""
		if !ed.Visited {
			stroke, strokeOp, sw, dash = "#475569", "0.35", "1.1", ` stroke-dasharray="3 4"`
		} else if ed.OnDeepestPath {
			stroke, strokeOp, sw, dash = "#fb7185", "0.92", "2.8", ""
		}
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-opacity="%s" stroke-width="%s"%s opacity="0"><animate attributeName="opacity" from="0" to="1" begin="%.2fs" dur="0.45s" fill="freeze"/></line>`+"\n",
			c1.x, c1.y, c2.x, c2.y, stroke, strokeOp, sw, dash, c2.delayS)
	}

	// Draw vertices.
	for _, n := range mapResp.Nodes {
		c := coords[n.ID]
		fillCol, strokeCol, sw, dash := "#0284c7", "#7dd3fc", "1.6", ""
		radius := 6.5
		if n.ClusterCount >= 12 {
			fillCol, strokeCol, sw = "#7c3aed", "#ddd6fe", "2"
			radius = 12.0
		} else if !n.Visited {
			fillCol, strokeCol, sw, dash = "#0f172a", "#64748b", "1.3", ` stroke-dasharray="2 2"`
			radius = 4.8
		} else if n.OnDeepestPath {
			fillCol, strokeCol, sw = "#e11d48", "#fda4af", "2.2"
			radius = 8.5
		}
		b.WriteString(`<g opacity="0">` + "\n")
		fmt.Fprintf(&b, `  <animate attributeName="opacity" from="0" to="1" begin="%.2fs" dur="0.4s" fill="freeze"/>`+"\n", c.delayS)
		fmt.Fprintf(&b, `  <circle fill="%s" stroke="%s" stroke-width="%s"%s cx="%.1f" cy="%.1f" r="%.1f"><title>%s (%s · L%d · %d hits)</title></circle>`+"\n",
			fillCol, strokeCol, sw, dash, c.x, c.y, radius, html.EscapeString(n.Host), html.EscapeString(n.Role), n.Depth, n.Hits)
		if n.OnDeepestPath || n.ClusterCount >= 12 || len(mapResp.Nodes) <= 28 {
			fmt.Fprintf(&b, `  <text fill="#e2e8f0" font-family=%q font-size="10" font-weight="500" x="%.1f" y="%.1f">%s</text>`+"\n",
				monoFont, c.x+radius+4, c.y+3.5, html.EscapeString(n.Host))
		}
		b.WriteString(`</g>` + "\n")
	}

	// Footer legend.
	fmt.Fprintf(&b, `<g transform="translate(32, 728)">
  <circle fill="#e11d48" stroke="#fda4af" stroke-width="2" cx="8" cy="0" r="5"/><text fill="#94a3b8" font-family=%q font-size="12" x="20" y="4">Deepest Attack Chain</text>
  <circle fill="#0284c7" stroke="#7dd3fc" stroke-width="1.6" cx="190" cy="0" r="5"/><text fill="#94a3b8" font-family=%q font-size="12" x="202" y="4">Visited Service</text>
  <circle fill="#7c3aed" stroke="#ddd6fe" stroke-width="2" cx="340" cy="0" r="6"/><text fill="#94a3b8" font-family=%q font-size="12" x="354" y="4">+N Collapsed Cluster</text>
  <circle fill="#0f172a" stroke="#64748b" stroke-width="1.3" stroke-dasharray="2 2" cx="530" cy="0" r="5"/><text fill="#94a3b8" font-family=%q font-size="12" x="542" y="4">Disclosed Lead (Unvisited)</text>
</g>`+"\n", monoFont, monoFont, monoFont, monoFont)
	b.WriteString(`</svg>` + "\n")
	return []byte(b.String())
}

// Fast standard math trig helpers via math package free Taylor/range-reduction? Even simpler: import math!
func sinApprox(rad float64) float64 {
	// Normalize to [-pi, pi]
	const pi = 3.141592653589793
	const twoPi = 6.283185307179586
	for rad > pi {
		rad -= twoPi
	}
	for rad < -pi {
		rad += twoPi
	}
	// 9th-order Taylor series accurate to < 1e-7 across [-pi, pi] after half-angle symmetry
	if rad > pi/2 {
		rad = pi - rad
	} else if rad < -pi/2 {
		rad = -pi - rad
	}
	x2 := rad * rad
	return rad * (1 - x2/6*(1-x2/20*(1-x2/42*(1-x2/72))))
}

func cosApprox(rad float64) float64 {
	return sinApprox(rad + 1.5707963267948966)
}
