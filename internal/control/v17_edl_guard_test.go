package control

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/token"
)

func TestV17IsSafeExternalBlockIPAndNodeEDLEvictionResistance(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Mode = "gateway"
	cfg.DataDir = dir
	cfg.Secret = "v17-edl-guard-secret-0123456789"
	cfg.Admin.Token = "v17-edl-admin-token-0123456789"
	cfg.Upstream = "http://203.0.113.200:8080"
	cfg.Sites = []config.Site{{Name: "api", Hosts: []string{"api.example.com"}, Upstream: "https://198.51.100.200:8443"}}
	cfg.AllowCIDRs = []string{"203.0.113.10/32"}
	cfg.SharedIPCIDRs = []string{"203.0.113.11/32"}
	cfg.TrustedProxies = []string{"203.0.113.12/32"}
	cfg.Network.EdgeProxyCIDRs = []string{"203.0.113.13/32"}
	cfg.Internal.DNSResolverCIDRs = []string{"203.0.113.14/32"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.AllowIPTTL("203.0.113.15", 30*time.Minute, "partner", "admin"); err != nil {
		t.Fatal(err)
	}

	// Promote 198.51.100.177 to DynamicSharedIP via 5 verified healthy browsers.
	dynSharedIP := "198.51.100.177"
	for i := 0; i < 5; i++ {
		bs := store.Get(dynSharedIP, fmt.Sprintf("Mozilla/5.0 Chrome/131.0.0.%d", i))
		store.SetFingerprint(bs, "t13d1516h2_8daaf6152771_b186095e22b6", "grease-browser")
		store.Behavior(bs, false, true)
		store.Behavior(bs, false, true)
	}
	if !store.IsDynamicSharedIP(dynSharedIP) {
		t.Fatal("expected 198.51.100.177 to be promoted to DynamicSharedIP")
	}

	for _, forbidden := range []string{
		"",
		"not-an-ip",
		"0.0.0.0",
		"::",
		"127.0.0.1",
		"::1",
		"10.1.2.3",
		"172.16.10.5",
		"192.168.1.50",
		"169.254.169.254",
		"fe80::1",
		"224.0.0.1",
		"100.64.5.9",
		"100.127.255.254",
		"fd00::1234",
		"fc00::1",
		"64:ff9b::0808:0808",
		"8.8.8.8",
		"8.8.4.4",
		"1.1.1.1",
		"1.0.0.1",
		"9.9.9.9",
		"149.112.112.112",
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
		"203.0.113.10",   // AllowCIDRs
		"203.0.113.11",   // SharedIPCIDRs
		"203.0.113.12",   // TrustedProxies
		"203.0.113.13",   // EdgeProxyCIDRs
		"203.0.113.14",   // DNSResolverCIDRs
		"203.0.113.15",   // DynamicAllowed
		"203.0.113.200",  // Upstream literal IP
		"198.51.100.200", // Site Upstream literal IP
		dynSharedIP,      // DynamicSharedIP
	} {
		if IsSafeExternalBlockIP(forbidden, cfg, store) {
			t.Fatalf("IsSafeExternalBlockIP(%q) = true, want false", forbidden)
		}
	}

	for _, safe := range []string{"203.0.113.50", "198.51.100.77", "2001:db8:cafe::99"} {
		if !IsSafeExternalBlockIP(safe, cfg, store) {
			t.Fatalf("IsSafeExternalBlockIP(%q) = false, want true", safe)
		}
	}

	// ValidateQuarantineTarget must reject public DNS IPs and prefixes overlapping public DNS!
	for _, dnsBad := range []string{"8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.8.0/24", "1.1.1.0/24"} {
		if got, err := ValidateQuarantineTarget(dnsBad, nil, nil); err == nil {
			t.Fatalf("ValidateQuarantineTarget(%q) unexpectedly succeeded: %s", dnsBad, got)
		}
	}

	// Standalone Node /api/hub/edl: trap attacker FIRST, then flood 620 Observe sessions + unsafe IPs.
	attackerIP := "203.0.113.88"
	attSess := store.Get(attackerIP, "sqlmap/1.8")
	store.Signal(attSess, "decoy_path", 80, "/.env", "trapped attacker")
	store.Signal(attSess, "honeytoken_used", 100, "/api/keys", "used honeytoken")

	// Attempt to poison store with 8.8.8.8, CGNAT, and DynamicSharedIP.
	for _, poisonIP := range []string{"8.8.8.8", "100.64.10.20", dynSharedIP, "203.0.113.200"} {
		ps := store.Get(poisonIP, "curl/8.0")
		store.Signal(ps, "honeytoken_used", 100, "/api/keys", "spoof attempt")
	}

	// Create 620 benign Observe sessions newer than attSess (> old 500 cap!).
	for i := 0; i < 620; i++ {
		benignIP := fmt.Sprintf("192.0.2.%d", 1+(i%250))
		store.Get(benignIP, fmt.Sprintf("Mozilla/5.0 Clean/%d", i))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	node, err := Start(ctx, cfg, store, token.New(cfg.Secret), nil)
	if err != nil {
		t.Fatal(err)
	}
	if node.SIEM != nil {
		defer node.SIEM.Close()
	}
	srv := httptest.NewServer(node.Wrap(http.NotFoundHandler()))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/hub/edl", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rawEDL, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	edlBody := string(rawEDL)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/hub/edl status = %d, body = %s", resp.StatusCode, edlBody)
	}
	if !strings.Contains(edlBody, attackerIP) {
		t.Fatalf("trapped attacker %s was evicted by 620 Observe sessions! EDL=%q", attackerIP, edlBody)
	}
	for _, mustExclude := range []string{"8.8.8.8", "100.64.10.20", dynSharedIP, "203.0.113.200"} {
		if strings.Contains(edlBody, mustExclude) {
			t.Fatalf("EDL leaked protected IP %s: %q", mustExclude, edlBody)
		}
	}
}
