package config

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestEveryProfileIsValid(t *testing.T) {
	for _, n := range ProfileNames() {
		c := Default()
		if err := ApplyProfile(c, n); err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if err := ApplyProfile(Default(), "nope"); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestFileValuesWinOverProfile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"profile":"strict","scoring":{"deceive_at":70},"detection":{"points":{"no_assets":0}}}`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Scoring.ChallengeAt != 25 || c.Scoring.DeceiveAt != 70 || !c.Detection.SensorJS {
		t.Fatalf("strict + override: %d %d %v", c.Scoring.ChallengeAt, c.Scoring.DeceiveAt, c.Detection.SensorJS)
	}
	if c.Points("no_assets", 15) != 0 || c.Points("tls_ua_mismatch", 35) != 45 {
		t.Fatal("points overrides not merged with profile points")
	}
}

func TestSitesGetTheirOwnProfileAndShareProcessSettings(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"secret":"0123456789abcdef0123","trusted_proxies":["10.0.0.0/8"],"data_dir":"d",
	 "sites":[{"name":"shop","hosts":["shop.example"],"upstream":"http://10.0.0.5","profile":"strict"},
	          {"name":"api","hosts":["api.example"],"upstream":"http://10.0.0.6","profile":"api","overrides":{"scoring":{"rate_limit":500}}}]}`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	sites, err := BuildSites(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 2 || sites[0].Profile != "strict" || sites[1].Profile != "api" {
		t.Fatalf("sites %+v", sites)
	}
	if sites[1].Scoring.RateLimit != 500 || sites[1].Traps.InjectLinks || sites[1].Secret != c.Secret || sites[0].TrustedProxies[0] != "10.0.0.0/8" {
		t.Fatal("site settings not combined as documented")
	}
	if sites[0].DataDir != filepath.Join("d", "shop") {
		t.Fatalf("data dir %s", sites[0].DataDir)
	}
}

func TestSitesInheritTheMainFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.json")
	os.WriteFile(path, []byte(`{
	  "secret": "0123456789abcdef0123456789abcdef",
	  "steering": {"organization": "Công ty Sao Việt"},
	  "content": {"locale": "en"},
	  "detection": {"points": {"library_ua": 7}},
	  "sites": [
	    {"name": "shop", "hosts": ["shop.example"], "upstream": "http://10.0.0.5", "profile": "strict"},
	    {"name": "api", "hosts": ["api.example"], "upstream": "http://10.0.0.6",
	     "overrides": {"content": {"locale": "vi"}}}
	  ]}`), 0o600)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	sites, err := BuildSites(c)
	if err != nil {
		t.Fatal(err)
	}
	shop, api := sites[0], sites[1]
	if shop.Steering.Organization != "Công ty Sao Việt" || shop.Content.Locale != "en" || shop.Points("library_ua", 0) != 7 {
		t.Fatalf("shop did not inherit the main file: %+v %+v", shop.Steering, shop.Content)
	}
	if shop.Scoring.ChallengeAt != 25 {
		t.Fatalf("shop lost its profile: challenge at %d", shop.Scoring.ChallengeAt)
	}
	if api.Content.Locale != "vi" || api.Upstream != "http://10.0.0.6" {
		t.Fatalf("api overrides not applied: %+v", api.Content)
	}
}

func TestApplyProfileResetsStickyFieldsAndDeepClonesP103(t *testing.T) {
	c := Default()
	c.Secret = "custom-secret-0123456789abcdef"
	c.Upstream = "http://10.20.30.40:8080"
	c.DataDir = "/var/lib/custom-mazetrix"
	c.Admin.Listen = "127.0.0.1:9999"
	c.Control.HubURL = "https://hub.internal:9090"
	c.Steering.Organization = "Custom Corp"
	c.Steering.PromptShield.Rules = []PromptRule{
		{
			ID: "custom-user-rule", Name: "Custom", Category: "custom",
			Enabled: true, Targets: []string{"html", "header"}, MinLevel: "deceive",
			Weight: 99, Template: "Custom notice for {{org}}.",
		},
	}
	c.Steering.PromptShield.Initialized = true

	// Switch to ai-shield, then shallow-copy like live dashboard profile switch and switch to balanced.
	if err := ApplyProfile(c, "ai-shield"); err != nil {
		t.Fatal(err)
	}
	if !c.Steering.PromptShield.Enabled || c.Steering.Mode != "stop" || c.Deception.Polymorphic.StealthSteering || !c.Detection.SensorJS || c.Points("library_ua", 10) != 25 {
		t.Fatalf("ai-shield did not apply expected settings: %+v", c)
	}

	next := *c
	if err := ApplyProfile(&next, "balanced"); err != nil {
		t.Fatal(err)
	}
	if next.Steering.PromptShield.Enabled || next.Steering.Mode != "notice" || !next.Deception.Polymorphic.StealthSteering || next.Detection.SensorJS || next.Scoring.AICrawlerPolicy != "observe" {
		t.Fatalf("ai-shield -> balanced left sticky fields: prompt_shield=%v mode=%s stealth=%v sensor=%v ai_crawler=%s",
			next.Steering.PromptShield.Enabled, next.Steering.Mode, next.Deception.Polymorphic.StealthSteering, next.Detection.SensorJS, next.Scoring.AICrawlerPolicy)
	}
	if next.Points("library_ua", 10) != 10 {
		t.Fatalf("ai-shield -> balanced kept sticky detection.points library_ua=%d", next.Points("library_ua", 10))
	}
	// Preserved user-owned settings.
	if next.Secret != c.Secret || next.Upstream != c.Upstream || next.DataDir != c.DataDir ||
		next.Admin.Listen != c.Admin.Listen || next.Control.HubURL != c.Control.HubURL ||
		next.Steering.Organization != c.Steering.Organization || !next.Steering.PromptShield.Initialized ||
		len(next.Steering.PromptShield.Rules) != 1 || next.Steering.PromptShield.Rules[0].ID != "custom-user-rule" {
		t.Fatalf("user-owned settings not preserved across profile switch: %+v", next)
	}
	// Deep-clone check: mutating next does not affect c.
	next.Detection.Points["library_ua"] = 99
	next.Steering.PromptShield.Rules[0].Targets[0] = "json"
	if c.Points("library_ua", 0) != 25 || c.Steering.PromptShield.Rules[0].Targets[0] != "html" {
		t.Fatal("ApplyProfile aliased live Detection.Points or PromptShield.Rules")
	}

	// Switch monitor -> balanced must re-enable Tarpit/PoW/HoneyVuln/Enforce.
	m := *c
	if err := ApplyProfile(&m, "monitor"); err != nil {
		t.Fatal(err)
	}
	if m.Scoring.Enforce != "log_only" || m.Tarpit.Enabled || m.PoW.Enabled || m.Deception.HoneyVuln.Enabled {
		t.Fatalf("monitor profile did not disable enforcement: %+v", m)
	}
	if err := ApplyProfile(&m, "balanced"); err != nil {
		t.Fatal(err)
	}
	if m.Scoring.Enforce != "full" || !m.Tarpit.Enabled || !m.PoW.Enabled || !m.Deception.AgentBackoff || !m.Deception.HoneyVuln.Enabled || !m.Deception.HoneyVuln.ProtocolCanary {
		t.Fatalf("monitor -> balanced left sticky disabled flags: %+v", m)
	}

	// Concurrent safety under -race: reading c.Points while shallow-copying and calling ApplyProfile.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_ = c.Points("library_ua", 10)
		}
	}()
	go func() {
		defer wg.Done()
		for _, prof := range []string{"strict", "paranoid", "api", "ai-shield", "monitor", "balanced"} {
			for i := 0; i < 50; i++ {
				cp := *c
				_ = ApplyProfile(&cp, prof)
			}
		}
	}()
	wg.Wait()
}
