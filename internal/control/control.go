// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package control is the control plane shared by the three rings: sensors
// forward their events to one hub, the hub tells every sensor which
// addresses the others have caught or released, and important events leave as
// alerts (webhook, syslog) for the people and systems that must act on them.
//
// Everything here stays inside the organisation: sensors talk only to the
// configured hub, and alerts go only to the configured receivers.
package control

import (
	"regexp"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/runtimegate"
)

// Wire is an event with the sensor it came from.
type Wire struct {
	core.Event
	Sensor string `json:"sensor"`
	Ring   int    `json:"ring"`
}

// Batch is what a sensor sends to the hub.
type Batch struct {
	Sensor string `json:"sensor"`
	Ring   int    `json:"ring"`
	Mode   string `json:"mode"`
	Events []Wire `json:"events"`
	// Trapped lists the addresses this sensor holds in its virtual world
	// and until when.
	Trapped map[string]time.Time `json:"trapped"`
	// Released lists addresses that escaped or were released locally on this node
	// so the hub can propagate release tombstones bidirectionally.
	Released map[string]time.Time `json:"released,omitempty"`
}

// Reply is what the hub answers.
type Reply struct {
	Accepted   int                  `json:"accepted"`
	Reputation map[string]time.Time `json:"reputation"`
	// Released holds active release tombstones (IP -> release time) so sensors
	// unmark IPs released by SOC responders or human escapes on other nodes.
	Released map[string]time.Time `json:"released,omitempty"`
}

// Alert is one high-signal message for SOC operators and SIEM/SOAR receivers.
type Alert struct {
	ID        string    `json:"id,omitempty"`
	Time      time.Time `json:"time"`
	Severity  string    `json:"severity"` // high or medium
	Ring      int       `json:"ring"`
	Sensor    string    `json:"sensor"`
	Kind      string    `json:"kind"`
	IP        string    `json:"ip"`
	Session   string    `json:"session,omitempty"`
	Account   string    `json:"account,omitempty"`
	Detail    string    `json:"detail"`
	Placement string    `json:"placement,omitempty"`
	Text      string    `json:"text"`
	Status    string    `json:"status,omitempty"` // open | ack | false_positive | escalated
	Notes     string    `json:"notes,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

var (
	sessionRE = regexp.MustCompile(`(?:session|placement) ([0-9a-f]{10})\b`)
	accountRE = regexp.MustCompile(`decoy account "([^"]+)"`)
)

// classify decides whether an event deserves an alert.
func classify(w Wire, baits runtimegate.BeaconRegistry) (Alert, bool) {
	a := Alert{
		Time:    w.Time,
		Ring:    w.Ring,
		Sensor:  w.Sensor,
		IP:      w.IP,
		Session: w.Session,
		Detail:  w.Detail,
		Status:  "open",
	}
	switch {
	case w.Type == "signal" && w.Signal == "honeytoken_used":
		a.Kind, a.Severity = "honeytoken_used", "high"
	case w.Type == "signal" && w.Signal == "decoy_account":
		a.Kind, a.Severity = "decoy_account", "high"
		if m := accountRE.FindStringSubmatch(w.Detail); m != nil {
			a.Account = m[1]
		}
	case w.Type == "signal" && w.Signal == "bait_opened":
		a.Kind, a.Severity = "bait_opened", "high"
	case w.Type == "signal" && w.Signal == "exploit_attempt":
		a.Kind, a.Severity = "exploit_attempt", "high"
	case (w.Type == "signal" && w.Signal == "dns_canary") || w.Type == "dns_canary":
		a.Kind, a.Severity = "dns_canary", "high"
	case w.Type == "signal" && w.Signal == "ai_canary":
		a.Kind, a.Severity = "ai_agent_revealed", "medium"
	case w.Type == "signal" && w.Signal == "decoy_host":
		a.Kind, a.Severity = "decoy_host", "medium"
	case w.Type == "signal" && w.Signal == "lateral_hop":
		a.Kind, a.Severity = "lateral_hop", "medium"
	case w.Type == "signal" && w.Signal == "coordinated_escalation":
		a.Kind, a.Severity = "coordinated_escalation", "high"
	case w.Type == "signal" && w.Signal == "distributed_slow_probe":
		a.Kind, a.Severity = "distributed_slow_probe", "high"
	case w.Type == "signal" && (w.Signal == "differential_probe_triplet" ||
		w.Signal == "undici_raw_socket_drift" ||
		w.Signal == "oob_callback_probe" ||
		w.Signal == "kali_mcp_chain_cadence" ||
		w.Signal == "cross_role_bola_probe"):
		a.Kind, a.Severity = w.Signal, "high"
	case w.Type == "signal" && (w.Signal == "state_space_backtrack" || w.Signal == "honeypot_awareness_probe"):
		a.Kind, a.Severity = w.Signal, "medium"
	case w.Type == "fake_login":
		a.Kind, a.Severity = "decoy_login", "medium"
	case w.Type == "level" && strings.HasSuffix(w.Detail, "-> deceive"):
		a.Kind, a.Severity = "moved_to_virtual_world", "medium"
	default:
		return a, false
	}
	// Inside the network nobody touches a decoy by accident.
	if w.Ring == 3 {
		a.Severity = "high"
	}
	if baits != nil {
		if m := sessionRE.FindStringSubmatch(w.Detail); m != nil {
			if lbl, ok := baits.LabelByID(m[1]); ok && lbl != "" {
				a.Placement = lbl
			}
		}
	}
	a.Text = "[Mazetrix] " + strings.ToUpper(a.Severity) + " ring " + itoa(a.Ring) + " (" + a.Sensor + "): " + a.Kind + " from " + a.IP
	if a.Detail != "" {
		a.Text += ". " + a.Detail
	}
	if a.Placement != "" {
		a.Text += ". The token comes from the bait placed at \"" + a.Placement + "\": treat that machine as reached by the intruder"
	}
	return a, true
}

func itoa(n int) string {
	if n >= 0 && n <= 9 {
		return string(rune('0' + n))
	}
	return "?"
}
