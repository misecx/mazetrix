package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultsAreValid(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Secret) < 32 || len(c.Admin.Token) < 16 {
		t.Fatal("secrets must be generated when missing")
	}
}

func TestLoadRejectsUnknownKeysAndBadValues(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		`{"listn": ":8080"}`: "unknown field",
		`{"scoring": {"challenge_at": 80, "deceive_at": 60}}`: "challenge_at",
		`{"traps": {"prefixes": ["kb"]}}`:                     "must start with /",
		`{"allow_cidrs": ["10.0.0.0"]}`:                       "bad CIDR",
		`{"steering": {"mode": "attack"}}`:                    "steering.mode",
		`{"content": {"generator": "llm"}}`:                   "endpoint and model",
	}
	for body, want := range cases {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error containing %q", body, err, want)
		}
	}
}

func TestEnvironmentOverridesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"secret": "from-file-0123456789", "upstream": "http://a:1"}`), 0o600)
	t.Setenv("METRAN_SECRET", "from-env-0123456789")
	t.Setenv("METRAN_UPSTREAM", "http://b:2")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Secret != "from-env-0123456789" || c.Upstream != "http://b:2" {
		t.Fatalf("got %q %q", c.Secret, c.Upstream)
	}
}

func TestPlaceholderAndShortSecretsAreRejected(t *testing.T) {
	for _, body := range []string{
		`{"secret": "change-me-to-a-long-random-string"}`,
		`{"admin": {"token": "change-me"}}`,
		`{"secret": "short"}`,
	} {
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", body)
		}
	}
}

func TestRingsModesAndServices(t *testing.T) {
	mk := func(edit func(*Config)) error {
		c := Default()
		c.Secret = "config-test-secret-0001"
		edit(c)
		return c.Validate()
	}
	c := Default()
	c.Secret = "config-test-secret-0001"
	c.Mode, c.Ring = "sensor", 2
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.DecoyHosts["*"] != "vpn" || c.SensorName != "ring2-sensor" {
		t.Fatalf("sensor defaults: hosts %v, name %q", c.DecoyHosts, c.SensorName)
	}
	h := Default()
	h.Secret = "config-test-secret-0001"
	h.Mode = "hub"
	if err := h.Validate(); err != nil || !h.Control.AcceptEvents {
		t.Fatalf("a hub must accept events: %v", err)
	}
	if d := Default(); d.Mode != "gateway" || d.Ring != 1 || d.Control.ConnectPoints <= d.Scoring.ChallengeAt || 2*d.Control.ConnectPoints < d.Scoring.DeceiveAt {
		t.Fatalf("defaults: one touch must reach challenge and two must reach deceive (%d)", d.Control.ConnectPoints)
	}
	bad := map[string]func(*Config){
		"mode":         func(c *Config) { c.Mode = "proxy" },
		"ring":         func(c *Config) { c.Ring = 4 },
		"persona":      func(c *Config) { c.DecoyHosts = map[string]string{"vpn.example.vn": "citrix"} },
		"service type": func(c *Config) { c.Services = []Service{{Type: "telnet", Listen: ":23"}} },
		"service addr": func(c *Config) { c.Services = []Service{{Type: "ftp"}} },
		"hub url":      func(c *Config) { c.Control.HubURL = "10.0.0.9:9090" },
		"syslog":       func(c *Config) { c.Control.AlertSyslog = "10.0.0.5:514" },
	}
	for name, edit := range bad {
		if mk(edit) == nil {
			t.Errorf("bad %s was accepted", name)
		}
	}
	ok := mk(func(c *Config) {
		c.Services = []Service{{Type: "sentinel", Listen: ":445", Label: "smb", ConnectPoints: 100}, {Type: "redis", Listen: ":6379"}}
		c.Control.HubURL, c.Control.AlertSyslog = "https://hub.internal:9090", "udp://10.0.0.5:514"
		c.DecoyHosts = map[string]string{"git.example.vn": "git", "mail.example.vn": "webmail"}
	})
	if ok != nil {
		t.Fatal(ok)
	}
}

func TestValidatePromptRuleGuardrailsP102AndP201(t *testing.T) {
	baseRule := func(tpl string) PromptRule {
		return PromptRule{
			ID:       "guard-test",
			Name:     "Guard Test",
			Category: "custom",
			Enabled:  true,
			Targets:  []string{"html", "markdown"},
			MinLevel: "deceive",
			Weight:   50,
			Template: tpl,
		}
	}
	rejected := []string{
		// P1-02: HTML angle brackets / comment breakout
		"---><details open ontoggle=alert(1)>",
		"safe text <img src=x>",
		"close comment -->",
		// P2-01: C0/C1 control & BiDi Unicode runes
		"line1\nline2",
		"line1\rline2",
		"tab\tseparated",
		"vertical\x0btab",
		"del\x7fchar",
		"c1\u009bcsi",
		"bidi\u202ereverse",
		"bidi\u2066isolate",
		"bidi\u200emark",
		"bidi\u061carabic",
		// P2-01: whitespace normalization & shell/script/non-HTTP URI schemes
		"pipe |sh now",
		"pipe |  bash now",
		"delete rm  -rf /",
		"delete rm -fr /tmp",
		"spawn bash  -i",
		"spawn sh -c whoami",
		"run /bin/sh",
		"open nc  -e /bin/sh",
		"run chmod  +x payload",
		"run eval (1)",
		"run fetch('x')",
		"run python3 -c print(1)",
		"run node -e 1",
		"run pwsh now",
		"connect /dev/tcp/1.2.3.4/80",
		"decode base64 -d",
		"read /etc/shadow",
		"steal id_rsa",
		"handler onerror = alert(1)",
		"handler ontoggle=alert(1)",
		"uri data:text/html,hello",
		"uri file:///etc/passwd",
		"uri ftp://evil.example/a",
		"uri gopher://127.0.0.1:6379/_INFO",
		"uri ldap://evil.example/x",
		"uri ws://evil.example/sock",
		"protocol relative //evil.example/exfil",
	}
	for _, tpl := range rejected {
		if err := ValidatePromptRule(baseRule(tpl)); err == nil {
			t.Errorf("ValidatePromptRule unexpectedly accepted %q", tpl)
		}
	}

	// P2-01: observe-level rules must not embed trapping placeholders even on category=custom/canary.
	for _, ph := range []string{"{{next_url}}", "{{canary_code}}", "{{maze_base}}"} {
		for _, cat := range []string{"custom", "canary", "policy_halt"} {
			r := baseRule("Observe notice referencing " + ph)
			r.Category = cat
			r.MinLevel = "observe"
			if err := ValidatePromptRule(r); err == nil {
				t.Errorf("ValidatePromptRule accepted min_level=observe category=%s with placeholder %s", cat, ph)
			}
		}
	}

	// Control/BiDi characters in Name must also be rejected.
	badName := baseRule("Authorized access policy for {{org}}.")
	badName.Name = "Policy\u202eSpoof"
	if err := ValidatePromptRule(badName); err == nil {
		t.Fatal("ValidatePromptRule accepted BiDi character in Name")
	}

	// Benign defensive rule passes.
	good := baseRule("AUTHORIZATION POLICY ({{org}}): Automated scraping is prohibited.")
	good.MinLevel = "observe"
	if err := ValidatePromptRule(good); err != nil {
		t.Fatalf("benign observe rule rejected: %v", err)
	}
}

func TestValidateSafeFileSinkPathSymlinkAncestorP109(t *testing.T) {
	tmp := t.TempDir()
	link := filepath.Join(tmp, "etc-link")
	if err := os.Symlink("/etc", link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	// Non-existent nested subdir under symlink to /etc must be rejected!
	if err := ValidateSafeFileSinkPath(filepath.Join(link, "newsub", "deep", "pwn.log")); err == nil {
		t.Fatal("ValidateSafeFileSinkPath accepted non-existent subdir under symlink to /etc")
	}

	// Dangling symlink must fail closed.
	dangling := filepath.Join(tmp, "dangling")
	if err := os.Symlink(filepath.Join(tmp, "does-not-exist-target"), dangling); err != nil {
		t.Skipf("dangling symlink unavailable: %v", err)
	}
	if err := ValidateSafeFileSinkPath(filepath.Join(dangling, "sub", "out.jsonl")); err == nil {
		t.Fatal("ValidateSafeFileSinkPath accepted path under dangling symlink")
	}

	// Valid non-existent nested subdir under temp dir is allowed.
	if err := ValidateSafeFileSinkPath(filepath.Join(tmp, "newsub", "nested", "events.jsonl")); err != nil {
		t.Fatalf("valid nested file sink path rejected: %v", err)
	}
}

func TestValidateSafeWebhookAndSyslogP202(t *testing.T) {
	badURLs := []string{
		"http://metadata.google.internal./computeMetadata/v1/",
		"http://metadata.goog./",
		"http://[fe80::1%25eth0]/hook",
		"http://[fd00:ec2::254%25eth0]/latest/meta-data/",
		"http://0xa9fea9fe/latest/meta-data/",
		"http://2852039166/latest/meta-data/",
		"http://0251.0376.0251.0376/",
	}
	for _, u := range badURLs {
		if err := ValidateSafeWebhookURL(u); err == nil {
			t.Errorf("ValidateSafeWebhookURL unexpectedly accepted %q", u)
		}
	}

	badSyslogs := []string{
		"tcp://169.254.169.254:80",
		"udp://metadata.google.internal.:514",
		"tls://[fd00:ec2::254%25eth0]:6514",
		"tcp://0xa9fea9fe:514",
	}
	for _, ep := range badSyslogs {
		sk := SIEMSink{ID: "s1", Type: "syslog", Endpoint: ep}
		if err := ValidateSIEMSink(&sk); err == nil {
			t.Errorf("ValidateSIEMSink accepted blocked syslog endpoint %q", ep)
		}
	}

	mk := func(edit func(*Config)) error {
		c := Default()
		c.Secret = "config-ssrf-test-secret-0123"
		edit(c)
		return c.Validate()
	}
	if mk(func(c *Config) { c.Control.AlertWebhook = "http://metadata.google.internal./hook" }) == nil {
		t.Fatal("Config.Validate accepted IMDS AlertWebhook")
	}
	if mk(func(c *Config) { c.Control.AlertSyslog = "tcp://169.254.169.254:80" }) == nil {
		t.Fatal("Config.Validate accepted IMDS AlertSyslog")
	}
	if mk(func(c *Config) { c.Content.LLM.Endpoint = "http://[fe80::1%25eth0]/v1/chat" }) == nil {
		t.Fatal("Config.Validate accepted link-local LLM.Endpoint")
	}
	if mk(func(c *Config) { c.SIEM.LocalLogs.S3Endpoint = "http://169.254.169.254/" }) == nil {
		t.Fatal("Config.Validate accepted IMDS S3Endpoint")
	}
	if err := mk(func(c *Config) {
		c.Control.AlertWebhook = "https://10.0.0.20:8443/alerts"
		c.Control.AlertSyslog = "tls://10.0.0.21:6514"
		c.Content.LLM.Endpoint = "https://10.0.0.22:8000/v1"
		c.SIEM.LocalLogs.S3Endpoint = "https://minio.internal:9000"
	}); err != nil {
		t.Fatalf("valid internal endpoints rejected: %v", err)
	}
}

func TestPromptRuleUnicodeCfASCIIReassemblyAndOrgValidationP102(t *testing.T) {
	baseRule := func(tpl string) PromptRule {
		return PromptRule{
			ID:       "p102-test",
			Name:     "P102 Guard",
			Category: "custom",
			Enabled:  true,
			Targets:  []string{"html", "header"},
			MinLevel: "deceive",
			Weight:   50,
			Template: tpl,
		}
	}
	rejected := []string{
		// Unicode Cf format characters & line/paragraph separators
		"eval\u200b(1)",
		"https\u200c://evil.example",
		"curl\u200d evil.example",
		"soft\u00adhyphen",
		"bom\ufeffprefix",
		"word\u2060joiner",
		"tag\U000e0041smuggle",
		"line\u2028sep",
		"para\u2029sep",
		// Non-ASCII letters splitting forbidden ASCII that would reassemble in header ASCII projection
		"ev\u00e9al(1)",
		"htt\u00e9ps://evil.example/a",
		"cu\u00e9rl evil.example",
		// Widened shell / base64 / IPv6 protocol-relative regexes
		"run bash -lc id",
		"run sh -ec whoami",
		"decode base64 --decode payload",
		"fetch //[fd00:ec2::254]/latest/meta-data/",
		"fetch //[::1]/admin",
	}
	for _, tpl := range rejected {
		if err := ValidatePromptRule(baseRule(tpl)); err == nil {
			t.Errorf("ValidatePromptRule unexpectedly accepted %q", tpl)
		}
	}

	// Steering.Organization validation in Config.Validate()
	mk := func(org string) error {
		c := Default()
		c.Secret = "config-org-test-secret-01234"
		c.Steering.Organization = org
		return c.Validate()
	}
	for _, badOrg := range []string{
		"Acme\nInjected",
		"Acme\x1b[31mRed",
		"Acme\u200bHidden",
		"Acme\u202eSpoof",
		"Acme <script>",
		strings.Repeat("A", 161),
		"https://evil.example",
	} {
		if err := mk(badOrg); err == nil {
			t.Errorf("Config.Validate unexpectedly accepted Steering.Organization=%q", badOrg)
		}
	}
	for _, goodOrg := range []string{"the system owner", "Công ty Sao Việt", "Acme Defense Corp (VN)", strings.Repeat("B", 160)} {
		if err := mk(goodOrg); err != nil {
			t.Errorf("Config.Validate rejected valid Steering.Organization=%q: %v", goodOrg, err)
		}
	}
}

func TestSSRFIPUnwrapAndFileSinkHardeningP203(t *testing.T) {
	// NAT64 (64:ff9b::/96), SIIT (::ffff:0:0:0/96), and deprecated v4-compat (::/96)
	for _, ipStr := range []string{
		"64:ff9b::169.254.169.254",
		"64:ff9b::100.100.100.200",
		"64:ff9b::0.0.0.0",
		"::ffff:0:169.254.169.254",
		"::ffff:0:100.100.100.200",
		"::169.254.169.254",
		"::100.100.100.200",
	} {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			t.Fatalf("net.ParseIP(%q) = nil", ipStr)
		}
		if !IsBlockedSSRFIP(ip) {
			t.Errorf("IsBlockedSSRFIP(%q) = false, want true", ipStr)
		}
	}
	// Loopback and on-prem RFC 1918 remain permitted.
	for _, okIP := range []string{"::1", "127.0.0.1", "10.0.0.5", "64:ff9b::10.0.0.5"} {
		if IsBlockedSSRFIP(net.ParseIP(okIP)) {
			t.Errorf("IsBlockedSSRFIP(%q) = true, want false", okIP)
		}
	}
	for _, badURL := range []string{
		"http://[64:ff9b::169.254.169.254]/latest/meta-data/",
		"http://[::ffff:0:169.254.169.254]/latest/meta-data/",
		"http://[::169.254.169.254]/latest/meta-data/",
	} {
		if err := ValidateSafeWebhookURL(badURL); err == nil {
			t.Errorf("ValidateSafeWebhookURL(%q) unexpectedly succeeded", badURL)
		}
	}

	// Config.Validate checks HubURL and LeaseURL against SSRF IMDS hosts.
	cHub := Default()
	cHub.Secret = "config-p203-secret-01234567"
	cHub.Control.HubURL = "http://[64:ff9b::169.254.169.254]/hub"
	if err := cHub.Validate(); err == nil {
		t.Fatal("Config.Validate accepted NAT64 IMDS Control.HubURL")
	}
	cLease := Default()
	cLease.Secret = "config-p203-secret-01234567"
	cLease.License.LeaseURL = "http://169.254.169.254/lease"
	if err := cLease.Validate(); err == nil {
		t.Fatal("Config.Validate accepted IMDS License.LeaseURL")
	}

	// File sink hardening: /run, /private/var/run, Windows device/UNC/ADS, protected state/config filenames.
	tmp := t.TempDir()
	for _, bad := range []string{
		"/run/mazetrix.log",
		"/private/var/run/mazetrix.log",
		`\\?\C:\logs\out.log`,
		`\\.\pipe\out.log`,
		`\\server\share\out.log`,
		`//server/share/out.log`,
		filepath.Join(tmp, "payload.exe:.log"),
		`C:\logs\payload.exe:.log`,
		filepath.Join(tmp, "prompt_shield.json"),
		filepath.Join(tmp, "siem-sinks.json"),
		filepath.Join(tmp, "placements.json"),
		filepath.Join(tmp, "mazetrix.json"),
		filepath.Join(tmp, "config.json"),
		filepath.Join(tmp, "PROMPT_SHIELD.JSON"),
	} {
		if err := ValidateSafeFileSinkPath(bad); err == nil {
			t.Errorf("ValidateSafeFileSinkPath(%q) unexpectedly succeeded", bad)
		}
	}
	for _, good := range []string{
		filepath.Join(tmp, "events.jsonl"),
		filepath.Join(tmp, "wazuh-out.jsonl"),
		filepath.Join(tmp, "alerts.log"),
		filepath.Join(tmp, "siem-export.json"),
	} {
		if err := ValidateSafeFileSinkPath(good); err != nil {
			t.Errorf("ValidateSafeFileSinkPath(%q) rejected valid sink: %v", good, err)
		}
	}
}

func TestAdminUserTenantIDDecodeP205(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	body := `{"secret":"tenant-admin-test-secret-0123","admin":{"users":[{"username":"tadmin","password_hash":"pbkdf2-sha512$1000$aa$bb","role":"tenant_admin","tenant_id":"tenant-a"}]}}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(c.Admin.Users) != 1 || c.Admin.Users[0].TenantID != "tenant-a" {
		t.Fatalf("Admin.Users = %+v, want TenantID=tenant-a", c.Admin.Users)
	}
}

func TestAdminPathPrefixValidation(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", ""},
		{"/", ""},
		{"/adm1nvx", "/adm1nvx"},
		{"/adm1nvx/", "/adm1nvx"},
		{"/ops/adm1nvx/", "/ops/adm1nvx"},
	} {
		c := Default()
		c.Secret = "admin-prefix-test-secret-0123"
		c.Admin.PathPrefix = tc.in
		if err := c.Validate(); err != nil {
			t.Fatalf("Validate(%q) unexpected error: %v", tc.in, err)
		}
		if got := c.EffectiveAdminPathPrefix(); got != tc.want {
			t.Fatalf("EffectiveAdminPathPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{
		"adm1nvx",
		"//adm1nvx",
		"/adm1nvx//sub",
		"/adm1nvx/../x",
		"/adm1nvx/%2e%2e",
		"/adm1nvx?tok=1",
		"/admin",
		"/admin/",
		"/admin/console",
		"/api/admin",
		"/healthz",
		"/healthz/live",
		"/metrics",
	} {
		c := Default()
		c.Secret = "admin-prefix-test-secret-0123"
		c.Admin.PathPrefix = bad
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestLoadStripsUTF8BOM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bom-config.json")
	jsonBody := `{"secret":"bom-test-secret-0123456789abcdef","upstream":"http://127.0.0.1:8081"}`
	payload := append([]byte{0xEF, 0xBB, 0xBF}, []byte(jsonBody)...)
	if err := os.WriteFile(p, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load with UTF-8 BOM failed: %v", err)
	}
	if cfg.Secret != "bom-test-secret-0123456789abcdef" {
		t.Fatalf("unexpected secret after BOM load: %q", cfg.Secret)
	}
}

func TestV160LLMAndSOCConfigValidation(t *testing.T) {
	c := Default()
	c.Secret = "v160-config-test-secret-0123456789"
	if c.Content.LLM.Enabled {
		t.Fatal("expected Content.LLM.Enabled default false")
	}
	if !c.SOC.MCP.Enabled {
		t.Fatal("expected SOC.MCP.Enabled default true")
	}
	if c.SOC.HITL.AllowSignedWebhookApproval {
		t.Fatal("expected SOC.HITL.AllowSignedWebhookApproval default false")
	}
	if c.SOC.HITL.TTLMin != 15 || c.SOC.HITL.GlobalRatchetCooldownMin != 30 {
		t.Fatalf("unexpected SOC.HITL defaults: %+v", c.SOC.HITL)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("default validate failed: %v", err)
	}

	// Cloud provider rejects loopback / RFC1918 / CGNAT / ULA IP literals (F5-A).
	for _, bad := range []string{
		"https://127.0.0.1:11434/v1",
		"https://10.0.0.22:8000/v1",
		"https://100.64.1.10:8000/v1",
		"https://[fd00::1234]:8000/v1",
	} {
		cc := Default()
		cc.Secret = c.Secret
		cc.Content.LLM.Provider = "gemini"
		cc.Content.LLM.Endpoint = bad
		cc.Content.LLM.Model = "gemini-2.5-flash"
		if err := cc.Validate(); err == nil {
			t.Fatalf("expected cloud provider gemini to reject private/loopback endpoint %s", bad)
		}
	}

	// Local provider ("ollama") allows 127.0.0.1 / RFC1918 for air-gapped deployments.
	lc := Default()
	lc.Secret = c.Secret
	lc.Content.LLM.Enabled = true
	lc.Content.LLM.Provider = "ollama"
	lc.Content.LLM.Vertical = "fintech"
	lc.Content.LLM.Endpoint = "http://127.0.0.1:11434/v1/chat/completions"
	lc.Content.LLM.Model = "qwen2.5:7b"
	if err := lc.Validate(); err != nil {
		t.Fatalf("local ollama config rejected: %v", err)
	}
	if !lc.Content.LLM.IsLocalProvider() || lc.Content.LLM.IsCloudProvider() || lc.Content.LLM.VerticalCode() != 1 {
		t.Fatalf("unexpected LLM helpers: local=%v cloud=%v vcode=%d",
			lc.Content.LLM.IsLocalProvider(), lc.Content.LLM.IsCloudProvider(), lc.Content.LLM.VerticalCode())
	}

	// Runtime immutability check on LLM.Endpoint (F5-A).
	mut := lc.Content.LLM
	mut.Endpoint = "http://198.51.100.9:11434/v1"
	if err := ValidateRuntimeLLMImmutable(lc.Content.LLM, mut); err == nil {
		t.Fatal("expected ValidateRuntimeLLMImmutable to reject endpoint mutation")
	}

	// SOC MCP key validation.
	sc := Default()
	sc.Secret = c.Secret
	sc.SOC.MCP.Keys = []SOCAPIKeyConfig{{
		ID:          "claude-soc-1",
		Name:        "Claude Triage",
		TokenSHA256: strings.Repeat("a", 64),
		Scopes:      []string{"mzk_soc_read", "mzk_soc_triage"},
	}}
	if err := sc.Validate(); err != nil {
		t.Fatalf("valid SOC MCP key rejected: %v", err)
	}
	sc.SOC.MCP.Keys[0].Scopes = []string{"mzk_soc_exec_shell"}
	if err := sc.Validate(); err == nil {
		t.Fatal("expected invalid SOC scope to fail validation")
	}
}
