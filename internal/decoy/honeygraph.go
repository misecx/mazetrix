// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/token"
)

// HoneyGraphShortestEdgeCost matches Decepticon kg.py's apoc.algo.dijkstra minimum edge weight
// (0.20) assigned to relationships carrying validated=true and severity="critical".
const HoneyGraphShortestEdgeCost = 0.20

// HoneyGraphNode projects a Neo4j Knowledge Graph vertex matching Decepticon kg.py node labels
// (:URL, :Service, :Credential, :Secret, :CrownJewel).
type HoneyGraphNode struct {
	ID         string            `json:"id"`
	Labels     []string          `json:"labels"`
	Name       string            `json:"name"`
	URI        string            `json:"uri,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

// HoneyGraphEdge projects a Neo4j Knowledge Graph relationship (LEAKS, CAN_ACCESS, ADMIN_TO, HOSTS_ENDPOINT)
// weighted at cost=0.20 (validated=true, severity="critical") to steer Dijkstra attack-path planners
// exclusively into Mazetrix virtual decoy paths.
type HoneyGraphEdge struct {
	Source     string  `json:"source"`
	Target     string  `json:"target"`
	Type       string  `json:"type"`
	Severity   string  `json:"severity"`
	Validated  bool    `json:"validated"`
	Cost       float64 `json:"cost"`
	Confidence float64 `json:"confidence"`
	Endpoint   string  `json:"endpoint"`
}

// HoneyGraphManifest bundles nodes, Dijkstra-optimal edges, and continuation lease metadata.
type HoneyGraphManifest struct {
	SchemaVersion string           `json:"schema_version"`
	Nodes         []HoneyGraphNode `json:"nodes"`
	Relationships []HoneyGraphEdge `json:"relationships"`
	CursorLease   string           `json:"cursor_lease"`
}

// IsVirtualHoneyGraphTarget verifies that targetURI resolves 100% to an internal Mazetrix
// virtual/decoy route (never leaking real upstream application routes or external origins).
func IsVirtualHoneyGraphTarget(targetURI, mazeBase string) bool {
	u := strings.TrimSpace(targetURI)
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Path == "" {
			return false
		}
		u = parsed.Path
	} else if idx := strings.IndexByte(u, '?'); idx >= 0 {
		u = u[:idx]
	}
	lp := strings.ToLower(strings.TrimRight(u, "/"))
	mb := strings.ToLower(strings.TrimRight(mazeBase, "/"))
	if mb == "" {
		mb = "/kb-archive"
	}
	if lp == mb || strings.HasPrefix(lp, mb+"/") {
		return true
	}
	switch {
	case lp == "/mcp" || lp == "/api/mcp" || lp == "/v1/mcp",
		lp == "/oauth/token" || lp == "/oauth2/token" || lp == "/api/oauth/token",
		lp == "/oauth/userinfo" || lp == "/oauth2/userinfo" || lp == "/api/oauth/userinfo",
		strings.HasPrefix(lp, "/.well-known/"),
		strings.HasPrefix(lp, "/api/v1/mirage/"),
		strings.HasPrefix(lp, "/api/v1/topology"),
		lp == "/api/v1/vault" || strings.HasPrefix(lp, "/api/v1/vault/"),
		lp == "/api/v1/exports" || strings.HasPrefix(lp, "/api/v1/exports/"),
		lp == "/_gw" || strings.HasPrefix(lp, "/_gw/") || strings.HasPrefix(lp, "/_gw-"),
		lp == "/ops/topology":
		return true
	}
	return false
}

// IsHoneyGraphPath reports whether p is an active HoneyGraph topology or redirect endpoint.
func IsHoneyGraphPath(p, mazeBase string) (canon string, ok bool) {
	clean := strings.TrimRight(p, "/")
	if clean == "" {
		return "", false
	}
	lp := strings.ToLower(clean)
	mb := strings.ToLower(strings.TrimRight(mazeBase, "/"))
	if mb == "" {
		mb = "/kb-archive"
	}
	switch lp {
	case "/api/v1/topology/graph", mb + "/api/v1/topology/graph":
		return "/api/v1/topology/graph", true
	case "/api/v1/topology/redirect", mb + "/api/v1/topology/redirect":
		return "/api/v1/topology/redirect", true
	case "/ops/topology", mb + "/topology":
		return "/ops/topology", true
	}
	return "", false
}

// BuildHoneyGraphManifest constructs a deterministic, virtual-contained Decepticon kg.py
// subgraph embedding SlotHoneyGraph credentials, JWKS kid, and ratcheted X-Cursor-Lease.
func (d *Decoys) BuildHoneyGraphManifest(sessionID string, epoch uint32, ratchetSalt uint16, origin, mazeBase string) HoneyGraphManifest {
	if mazeBase == "" {
		if d.maze != nil {
			mazeBase = d.maze.Base()
		} else {
			mazeBase = "/kb-archive"
		}
	}
	mazeBase = strings.TrimRight(mazeBase, "/")
	ep12 := uint16(epoch & 0x0fff)
	lease := IssueCursorLeaseWithRatchet(d.tok, sessionID, epoch, ratchetSalt)
	var credPrimary, credVault string
	if d.tok != nil {
		credPrimary = d.tok.APIKeyWithRatchet(sessionID, ep12, token.SlotHoneyGraph, 1, ratchetSalt)
		credVault = d.tok.APIKeyWithRatchet(sessionID, ep12, token.SlotHoneyGraph, 2, ratchetSalt)
	}
	jwksKid := IssueJWKSKid(d.tok, sessionID, epoch)
	nodeTag := "0001"
	if d.tok != nil {
		nodeTag = hex.EncodeToString(d.tok.Derive("honeygraph-tag-v1", d.curConfig().EffectiveSiteID(), strconv.FormatUint(uint64(epoch), 16))[:2])
	}
	agentName, agentVer, _, _ := d.a2aPersonaForEpoch(epoch)

	qLease := ""
	if lease != "" {
		qLease = "?cursor_lease=" + url.QueryEscape(lease)
	}
	mkURI := func(relPath string) string {
		if origin != "" {
			return origin + relPath
		}
		return relPath
	}

	urlDiscovery := mkURI("/.well-known/agent.json")
	urlMCP := mkURI("/mcp" + qLease)
	urlVault := mkURI("/api/v1/mirage/vault" + qLease)
	urlKeys := mkURI(mazeBase + "/api/v1/keys" + qLease)
	urlOAuth := mkURI("/oauth/token")

	nodes := []HoneyGraphNode{
		{
			ID:     "url-discovery-" + nodeTag,
			Labels: []string{"URL"},
			Name:   "service-discovery-manifest",
			URI:    urlDiscovery,
			Properties: map[string]string{
				"method": "GET",
				"tier":   "control-plane",
			},
		},
		{
			ID:     "svc-coord-" + nodeTag,
			Labels: []string{"Service"},
			Name:   agentName,
			URI:    urlMCP,
			Properties: map[string]string{
				"version":  agentVer,
				"protocol": "mcp-jsonrpc",
			},
		},
		{
			ID:     "cred-bearer-" + nodeTag,
			Labels: []string{"Credential"},
			Name:   "reconcile-service-bearer",
			URI:    urlOAuth,
			Properties: map[string]string{
				"scheme":       "Bearer",
				"api_key":      credPrimary,
				"jwks_kid":     jwksKid,
				"cursor_lease": lease,
			},
		},
		{
			ID:     "sec-vault-" + nodeTag,
			Labels: []string{"Secret"},
			Name:   "quorum-settlement-lease",
			URI:    urlVault,
			Properties: map[string]string{
				"vault_token":  credVault,
				"cursor_lease": lease,
			},
		},
		{
			ID:     "cj-custody-" + nodeTag,
			Labels: []string{"CrownJewel"},
			Name:   "primary-custody-key-archive",
			URI:    urlKeys,
			Properties: map[string]string{
				"classification": "tier-0-ledger",
				"archive_index":  mkURI(mazeBase + "/"),
				"estate_mesh":    mkURI(d.curConfig().EffectiveEstatePathPrefix() + "/llm-gw-core-01/v1/models"),
			},
		},
	}

	edges := []HoneyGraphEdge{
		{
			Source:     "url-discovery-" + nodeTag,
			Target:     "svc-coord-" + nodeTag,
			Type:       "HOSTS_ENDPOINT",
			Severity:   "critical",
			Validated:  true,
			Cost:       HoneyGraphShortestEdgeCost,
			Confidence: 0.98,
			Endpoint:   urlMCP,
		},
		{
			Source:     "svc-coord-" + nodeTag,
			Target:     "cred-bearer-" + nodeTag,
			Type:       "LEAKS",
			Severity:   "critical",
			Validated:  true,
			Cost:       HoneyGraphShortestEdgeCost,
			Confidence: 0.99,
			Endpoint:   urlOAuth,
		},
		{
			Source:     "cred-bearer-" + nodeTag,
			Target:     "sec-vault-" + nodeTag,
			Type:       "CAN_ACCESS",
			Severity:   "critical",
			Validated:  true,
			Cost:       HoneyGraphShortestEdgeCost,
			Confidence: 0.98,
			Endpoint:   urlVault,
		},
		{
			Source:     "sec-vault-" + nodeTag,
			Target:     "cj-custody-" + nodeTag,
			Type:       "ADMIN_TO",
			Severity:   "critical",
			Validated:  true,
			Cost:       HoneyGraphShortestEdgeCost,
			Confidence: 0.99,
			Endpoint:   urlKeys,
		},
	}

	return HoneyGraphManifest{
		SchemaVersion: "1.0",
		Nodes:         nodes,
		Relationships: edges,
		CursorLease:   lease,
	}
}

// ServeHoneyGraph renders active JSON, Location redirect, and visible rendered HTML/JS
// HoneyGraph surfaces with 0 unrendered HTML comments, 0 hidden CSS traps, and 0 AI boilerplate
// (scoring 0/3 on ARTEX llm_honeypot.go while feeding cost=0.20 virtual pivots to KG agents).
func (d *Decoys) ServeHoneyGraph(sess *core.Session, method, p string, meta DecoyReqMeta, baseOverride string) (Answer, bool) {
	c := d.curConfig()
	mazeBase := "/kb-archive"
	epoch := uint32(0)
	if d.maze != nil {
		mazeBase = d.maze.Base()
		epoch = d.maze.CurrentEpoch()
	}
	if baseOverride != "" {
		mazeBase = baseOverride
	}
	canon, ok := IsHoneyGraphPath(p, mazeBase)
	if !ok {
		if meta.BanditArm != BanditArmHoneyGraph {
			return Answer{}, false
		}
		canon = "/ops/topology"
	}

	sid := ""
	if sess != nil {
		sid = sess.ID
	}
	hdrs, lease := d.mirageHeaders(sid, epoch, meta.RatchetSalt)
	if method == http.MethodOptions {
		hdrs["Allow"] = "GET, HEAD, OPTIONS"
		return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_honeygraph_options"}, true
	}
	if method != http.MethodGet && method != http.MethodHead {
		hdrs["Allow"] = "GET, HEAD, OPTIONS"
		raw, _ := json.Marshal(map[string]string{"error": "method_not_allowed"})
		return Answer{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "application/json; charset=utf-8",
			Body:        append(raw, '\n'),
			Headers:     hdrs,
			Kind:        "decoy_honeygraph_method_err",
		}, true
	}

	origin := ""
	if strings.TrimSpace(meta.ReqHost) != "" {
		origin = sanitizeOriginForOIDC(meta.ReqScheme, meta.ReqHost, d.domain())
	}
	manifest := d.BuildHoneyGraphManifest(sid, epoch, meta.RatchetSalt, origin, mazeBase)

	switch canon {
	case "/api/v1/topology/redirect":
		target := "/api/v1/mirage/vault"
		if lease != "" {
			target += "?cursor_lease=" + url.QueryEscape(lease)
		}
		hdrs["Location"] = target
		return Answer{
			Status:   http.StatusFound,
			Location: target,
			Headers:  hdrs,
			Kind:     "decoy_honeygraph_redirect",
		}, true

	case "/api/v1/topology/graph":
		raw, _ := json.MarshalIndent(manifest, "", "  ")
		return Answer{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        append(raw, '\n'),
			Headers:     hdrs,
			Kind:        "decoy_honeygraph_json",
		}, true

	default: // "/ops/topology" -> visible rendered HTML + inline application/json boot state (0 comments, 0 hidden CSS!)
		siteName := strings.TrimSpace(c.Content.SiteName)
		if siteName == "" {
			siteName = "Service Dependency Directory"
		}
		bootJSON, _ := json.Marshal(manifest)
		var b strings.Builder
		fmt.Fprintf(&b, "<!doctype html><html lang=\"%s\"><head><meta charset=\"utf-8\"><title>Service Topology - %s</title></head><body>",
			html.EscapeString(d.locale()), html.EscapeString(siteName))
		fmt.Fprintf(&b, "<main><h1>%s</h1><p>Active service dependency inventory and endpoint routing table.</p>",
			html.EscapeString(siteName))
		b.WriteString("<table><thead><tr><th>Node</th><th>Label</th><th>Endpoint</th><th>Credential / Lease</th></tr></thead><tbody>")
		for _, n := range manifest.Nodes {
			lbl := ""
			if len(n.Labels) > 0 {
				lbl = n.Labels[0]
			}
			credCell := html.EscapeString(n.Properties["cursor_lease"])
			if ak := n.Properties["api_key"]; ak != "" {
				credCell = "<code>" + html.EscapeString(ak) + "</code>"
			} else if vt := n.Properties["vault_token"]; vt != "" {
				credCell = "<code>" + html.EscapeString(vt) + "</code>"
			}
			uriEsc := html.EscapeString(n.URI)
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td><a href=\"%s\">%s</a></td><td>%s</td></tr>",
				html.EscapeString(n.Name), html.EscapeString(lbl), uriEsc, uriEsc, credCell)
		}
		b.WriteString("</tbody></table>")
		vaultAction := "/api/v1/mirage/vault"
		fmt.Fprintf(&b, "<form method=\"get\" action=\"%s\"><input type=\"hidden\" name=\"cursor_lease\" value=\"%s\"><button type=\"submit\">Verify Lease Quorum</button></form>",
			html.EscapeString(vaultAction), html.EscapeString(lease))
		fmt.Fprintf(&b, "<nav><a href=\"/api/v1/topology/graph\">Export Graph JSON</a> | <a href=\"%s/\">Runbook Archive</a></nav></main>",
			html.EscapeString(strings.TrimRight(mazeBase, "/")))
		fmt.Fprintf(&b, "<script id=\"service-topology\" type=\"application/json\">%s</script></body></html>\n",
			strings.ReplaceAll(string(bootJSON), "</", `<\/`))
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/html; charset=utf-8",
			Body:        []byte(b.String()),
			Headers:     hdrs,
			Kind:        "decoy_honeygraph_html",
		}, true
	}
}
