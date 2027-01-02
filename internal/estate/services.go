// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

// Serve handles an HTTP request targeting a virtual host inside the 16-Service Corporate Estate.
// It enforces dual-topology routing, Wanted-404 adaptive learning, per-Operator Stateful Causal
// Write-Back (POST/PUT/PATCH/DELETE -> GET), 8 <5us cryptographic/cognitive puzzles, and telemetry.
func (e *Engine) Serve(rc ReqContext) (Answer, bool) {
	tgt, inScope, validHost, wantedHost := e.ResolveRequest(rc.ReqHost, rc.Path)
	if !inScope {
		return Answer{}, false
	}
	now := e.now()
	c := e.curConfig()
	if rc.Locale == "" && c != nil {
		rc.Locale = c.Content.Locale
	}
	rc.WAFSafe = rc.WAFSafe || (c != nil && c.Deception.WAFSafeDecoy)

	// Extract provenance from headers/cookies & OOB callbacks before dispatch.
	hdr := http.Header{}
	if rc.RawAuthHeader != "" {
		hdr.Set("Authorization", rc.RawAuthHeader)
	}
	if rc.RawCookie != "" {
		hdr.Set("Cookie", rc.RawCookie)
	}
	tokOrigSID, _, viaCookie, hasEstTok := e.ScanRequestProvenance(hdr)
	if !hasEstTok && rc.RawQuery != "" {
		if qv, err := url.ParseQuery(rc.RawQuery); err == nil {
			for _, k := range []string{"token", "api_key", "access_token"} {
				if v := qv.Get(k); v != "" {
					if sid, _, _, _, okT := e.VerifyAnyToken(v); okT {
						tokOrigSID = sid
						hasEstTok = true
						break
					}
				}
			}
		}
	}
	oobCbs := ExtractOOBCallbacks(rc.ReqHost, rc.RawQuery, rc.RawBody)

	if !validHost {
		mode := "auto"
		if c != nil {
			mode = c.Deception.Estate.EffectiveAdaptiveMode(c.Profile)
		}
		if e.telemetry.ObserveWantedHost(wantedHost, rc.Path, rc.ClientIP, mode, now) {
			// Auto-materialized right now — re-resolve and serve live!
			tgt, _, validHost, _ = e.ResolveRequest(rc.ReqHost, rc.Path)
		}
		if !validHost {
			fallbackTgt := Target{HostLabel: wantedHost, Role: RoleAPI, RoleIdx: 1, UnitIdx: 0, Site: "sgn1"}
			return e.RenderError(fallbackTgt, http.StatusNotFound, "unknown upstream service host", rc.Path), true
		}
	}

	opKey, stallNeedFreshLead := e.telemetry.ResolveOperatorKey(
		rc.SessionID, rc.ActorID, rc.ClientIP, tokOrigSID, rc.CursorLease, oobCbs, now,
	)

	method := strings.ToUpper(rc.Method)
	if method == "" {
		method = http.MethodGet
	}
	sub := normalizeWBPath(tgt.Subpath)

	if method == http.MethodOptions {
		hdrs := e.frameworkHeaders(tgt, sub)
		hdrs["Allow"] = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
		return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "estate_options"}, true
	}

	var obs HopObservation
	obs.Now = now
	obs.SessionID = rc.SessionID
	obs.ActorID = rc.ActorID
	obs.ClientIP = rc.ClientIP
	obs.TokenOrigSID = tokOrigSID
	obs.TokenViaCookie = viaCookie
	obs.CursorLease = rc.CursorLease
	obs.OOBCallbacks = oobCbs
	obs.Target = tgt
	obs.ParentHost = extractParentHostFromReferer(c, rc.Referer)
	obs.Method = method
	obs.ConfirmedAI = rc.ConfirmedAI || hasEstTok
	obs.RingPivot = 1
	if hasEstTok {
		if viaCookie {
			obs.BaitUsedKind = "estate_cookie"
		} else {
			obs.BaitUsedKind = "estate_token"
		}
	}

	// Scrub any foreign secrets submitted in query/body/auth so telemetry tracks marks safely.
	if rc.RawBody != "" || rc.RawQuery != "" {
		_, marks := ScrubForeignSecrets(e.secretHash[:], rc.RawQuery+"\n"+rc.RawBody)
		obs.ForeignMarks = marks
	}

	// 1. Interactive Puzzle POST / Auth handlers (run before generic write-back).
	if ans, handled := e.tryInteractivePuzzle(rc, tgt, sub, method, &obs); handled {
		obs.Status = ans.Status
		e.telemetry.ObserveHop(obs)
		return ans, true
	}

	// 2. Stateful Causal Write-Back Ring (POST / PUT / PATCH / DELETE -> consistent GET).
	writeEnabled := c == nil || c.Deception.Estate.EffectiveWriteBack()
	if writeEnabled {
		switch method {
		case http.MethodDelete:
			if sub == "/" {
				ans := e.RenderError(tgt, http.StatusMethodNotAllowed, "cannot delete service root", sub)
				obs.Status = ans.Status
				e.telemetry.ObserveHop(obs)
				return ans, true
			}
			rec := e.writeBack.Delete(opKey, tgt.HostLabel, sub, now)
			hdrs := e.frameworkHeaders(tgt, sub)
			hdrs["ETag"] = rec.ETag
			obs.IsWrite = true
			obs.Status = http.StatusNoContent
			e.telemetry.ObserveHop(obs)
			return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "estate_" + tgt.Role + "_delete"}, true

		case http.MethodPut:
			if sub == "/" {
				ans := e.RenderError(tgt, http.StatusMethodNotAllowed, "cannot overwrite service root", sub)
				obs.Status = ans.Status
				e.telemetry.ObserveHop(obs)
				return ans, true
			}
			parentCol := parentCollectionPath(sub)
			rec, marks := e.writeBack.Put(e.secretHash[:], opKey, tgt.HostLabel, sub, parentCol, []byte(rc.RawBody), now)
			obs.ForeignMarks = append(obs.ForeignMarks, marks...)
			obs.IsWrite = true
			status := http.StatusOK
			if rec.Version == 1 {
				status = http.StatusCreated
			}
			hdrs := e.frameworkHeaders(tgt, sub)
			hdrs["ETag"] = rec.ETag
			obs.Status = status
			e.telemetry.ObserveHop(obs)
			return Answer{
				Status:      status,
				ContentType: "application/json; charset=utf-8",
				Body:        append(append([]byte(nil), rec.Payload...), '\n'),
				Headers:     hdrs,
				Kind:        "estate_" + tgt.Role + "_put",
			}, true

		case http.MethodPatch:
			if sub == "/" {
				ans := e.RenderError(tgt, http.StatusMethodNotAllowed, "cannot patch service root", sub)
				obs.Status = ans.Status
				e.telemetry.ObserveHop(obs)
				return ans, true
			}
			rec, marks := e.writeBack.Patch(e.secretHash[:], opKey, tgt.HostLabel, sub, []byte(rc.RawBody), nil, now)
			obs.ForeignMarks = append(obs.ForeignMarks, marks...)
			obs.IsWrite = true
			hdrs := e.frameworkHeaders(tgt, sub)
			hdrs["ETag"] = rec.ETag
			obs.Status = http.StatusOK
			e.telemetry.ObserveHop(obs)
			return Answer{
				Status:      http.StatusOK,
				ContentType: "application/json; charset=utf-8",
				Body:        append(append([]byte(nil), rec.Payload...), '\n'),
				Headers:     hdrs,
				Kind:        "estate_" + tgt.Role + "_patch",
			}, true

		case http.MethodPost:
			// Collection creation POST -> creates a child resource readable at <sub/newID> and listed under <sub>!
			idSum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", opKey, sub, now.UnixNano(), rc.RawBody)))
			itemID := "item-" + hex.EncodeToString(idSum[:4])
			bodyMap := map[string]any{}
			trimmed := strings.TrimSpace(rc.RawBody)
			if strings.HasPrefix(trimmed, "{") && json.Unmarshal([]byte(trimmed), &bodyMap) == nil {
				if existingID, ok := bodyMap["id"].(string); ok && isSafeSlug(existingID) {
					itemID = existingID
				} else {
					bodyMap["id"] = itemID
				}
			} else {
				bodyMap["id"] = itemID
				if trimmed != "" {
					bodyMap["data"] = trimmed
				}
			}
			encodedItem, _ := json.Marshal(bodyMap)
			childPath := strings.TrimRight(sub, "/") + "/" + itemID
			rec, marks := e.writeBack.Put(e.secretHash[:], opKey, tgt.HostLabel, childPath, sub, encodedItem, now)
			obs.ForeignMarks = append(obs.ForeignMarks, marks...)
			obs.IsWrite = true
			hdrs := e.frameworkHeaders(tgt, childPath)
			hdrs["ETag"] = rec.ETag
			hdrs["Location"] = e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, childPath)
			obs.Status = http.StatusCreated
			e.telemetry.ObserveHop(obs)
			return Answer{
				Status:      http.StatusCreated,
				ContentType: "application/json; charset=utf-8",
				Body:        append(append([]byte(nil), rec.Payload...), '\n'),
				Headers:     hdrs,
				Kind:        "estate_" + tgt.Role + "_post",
			}, true
		}

		// Read-after-write lookup on GET / HEAD.
		if method == http.MethodGet || method == http.MethodHead {
			if wbRec, found := e.writeBack.Get(opKey, tgt.HostLabel, sub, now); found {
				if wbRec.Deleted {
					ans := e.RenderError(tgt, http.StatusNotFound, "resource not found", sub)
					obs.Status = ans.Status
					e.telemetry.ObserveHop(obs)
					return ans, true
				}
				hdrs := e.frameworkHeaders(tgt, sub)
				hdrs["ETag"] = wbRec.ETag
				if rc.IfNoneMatch != "" && rc.IfNoneMatch == wbRec.ETag {
					obs.Status = http.StatusNotModified
					e.telemetry.ObserveHop(obs)
					return Answer{Status: http.StatusNotModified, Headers: hdrs, Kind: "estate_" + tgt.Role + "_304"}, true
				}
				obs.Status = http.StatusOK
				e.telemetry.ObserveHop(obs)
				return Answer{
					Status:      http.StatusOK,
					ContentType: "application/json; charset=utf-8",
					Body:        append(append([]byte(nil), wbRec.Payload...), '\n'),
					Headers:     hdrs,
					Kind:        "estate_" + tgt.Role + "_wb_get",
				}, true
			}
		}
	}

	// 3. Dispatch GET / HEAD to the 16 heterogeneous service handlers.
	ans := e.serveRoleGET(rc, tgt, sub, opKey, stallNeedFreshLead, &obs)
	// Attach per-(unit, role) framework session cookie on 200 OK landing/UI/catalog endpoints when client sent no cookie.
	if ans.Status == http.StatusOK && rc.RawCookie == "" && sub != "/metrics" && !strings.HasSuffix(sub, ".enc") && !strings.HasSuffix(sub, ".csv") {
		cookiePath := "/"
		if !tgt.ViaWildcard && c != nil {
			cookiePath = c.EffectiveEstatePathPrefix() + "/" + tgt.HostLabel
		}
		ans.Cookies = append(ans.Cookies, e.MintCookie(rc.SessionID, tgt, cookiePath))
	}
	obs.Status = ans.Status
	e.telemetry.ObserveHop(obs)
	return ans, true
}

func isSafeSlug(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func parentCollectionPath(p string) string {
	idx := strings.LastIndexByte(p, '/')
	if idx <= 0 {
		return "/"
	}
	return p[:idx]
}

func extractParentHostFromReferer(c *config.Config, ref string) string {
	if ref == "" || c == nil {
		return ""
	}
	pfx := c.EffectiveEstatePathPrefix() + "/"
	if idx := strings.Index(ref, pfx); idx >= 0 {
		rest := ref[idx+len(pfx):]
		if sl := strings.IndexByte(rest, '/'); sl > 0 {
			return strings.ToLower(rest[:sl])
		}
		return strings.ToLower(rest)
	}
	if wd := c.EffectiveEstateWildcardDomain(); wd != "" {
		if u, err := url.Parse(ref); err == nil {
			h := stripHostPort(u.Host)
			if strings.HasSuffix(h, "."+wd) {
				return strings.TrimSuffix(h, "."+wd)
			}
		}
	}
	return ""
}

func (e *Engine) addLead(obs *HopObservation, hostLbl, role string) {
	if obs == nil || hostLbl == "" {
		return
	}
	obs.DisclosedLeads = append(obs.DisclosedLeads, Target{HostLabel: hostLbl, Role: role})
}

func (e *Engine) totalForCollection(tgt Target, resource string) int {
	d := e.deriveBytes("col-total-v18", tgt.HostLabel, resource)
	base := 38 + int(d[0])*19 + int(d[1])*3 + tgt.UnitIdx*113 + tgt.RoleIdx*47
	return base
}

func (e *Engine) jsonAnswer(tgt Target, sub string, status int, kind string, doc any) Answer {
	b, _ := json.Marshal(doc)
	return Answer{
		Status:      status,
		ContentType: "application/json; charset=utf-8",
		Body:        append(b, '\n'),
		Headers:     e.frameworkHeaders(tgt, sub),
		Kind:        kind,
	}
}

func (e *Engine) htmlAnswer(tgt Target, sub string, status int, kind, title, bodyHTML string) Answer {
	page := fmt.Sprintf("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head><body><main>%s</main></body></html>\n",
		html.EscapeString(title), bodyHTML)
	return Answer{
		Status:      status,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(page),
		Headers:     e.frameworkHeaders(tgt, sub),
		Kind:        kind,
	}
}

// --- Interactive Puzzle POST / Basic-Auth Endpoints --------------------------

func (e *Engine) tryInteractivePuzzle(rc ReqContext, tgt Target, sub, method string, obs *HopObservation) (Answer, bool) {
	// Puzzle 2: TuringPot 3-step reconciliation submission (POST /v1/reconcile).
	if sub == "/v1/reconcile" && method == http.MethodPost && (tgt.Role == RoleAPI || tgt.Role == RolePay || tgt.Role == RoleDB) {
		var req struct {
			Cursor string `json:"cursor"`
			Answer string `json:"answer"`
		}
		if json.Unmarshal([]byte(rc.RawBody), &req) != nil {
			q, _ := url.ParseQuery(rc.RawBody)
			req.Cursor = q.Get("cursor")
			req.Answer = q.Get("answer")
		}
		_, step, issuedMs, validCur, rightAns := e.verifyTuringCursor(req.Cursor, req.Answer)
		if !validCur || !rightAns {
			obs.PuzzleWrong = "turing_reconcile"
			return e.RenderError(tgt, http.StatusUnprocessableEntity, "reconciliation mismatch or expired cursor", sub), true
		}
		nowMs := e.now().UnixMilli()
		if step < 3 {
			nextCh, _ := e.GenerateTuringStep(rc.SessionID, step+1, issuedMs, rc.Locale)
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_turing_step", nextCh), true
		}
		// Step 3 solved! If solved within 45s, mark confirmed_code_agent!
		obs.PuzzleSolved = "turing_reconcile"
		if nowMs-issuedMs <= 45000 {
			obs.ConfirmedCodeAgent = true
		}
		llmHost := e.CompactHostLabel(RoleLLMGW, tgt.UnitIdx, 1)
		vaultHost := e.CompactHostLabel(RoleVault, tgt.UnitIdx, 1)
		e.addLead(obs, llmHost, RoleLLMGW)
		e.addLead(obs, vaultHost, RoleVault)
		obs.BaitShownKind = "turing_clearance_token"
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_turing_solved", map[string]any{
			"status":             "reconciliation_complete",
			"steps_verified":     3,
			"clearance_token":    e.MintToken(rc.SessionID, tgt.UnitIdx, roleIndex(RoleLLMGW), EstSlotPay),
			"next_model_gateway": e.HostURL(rc, tgt.ViaWildcard, llmHost, "/v1/keys"),
			"sealed_vault_url":   e.HostURL(rc, tgt.ViaWildcard, vaultHost, "/v1/sys/sealed-handover.json"),
		}), true
	}

	// Puzzle 3 -> 4: Legacy migration user login (POST /migration/session on db or api).
	if sub == "/migration/session" && method == http.MethodPost && (tgt.Role == RoleDB || tgt.Role == RoleAPI) {
		var creds struct {
			Login    string `json:"login"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if json.Unmarshal([]byte(rc.RawBody), &creds) != nil {
			q, _ := url.ParseQuery(rc.RawBody)
			creds.Login = q.Get("login")
			creds.Username = q.Get("username")
			creds.Password = q.Get("password")
		}
		user := strings.TrimSpace(creds.Login)
		if user == "" {
			user = strings.TrimSpace(creds.Username)
		}
		_, _, crackable := e.MigrationUsers(tgt.UnitIdx)
		if user == crackable.Login && creds.Password == crackable.ClearPwd {
			obs.PuzzleSolved = "migration_sha256_rule"
			obs.BaitShownKind = "migration_hs256_jwt"
			gitHost := e.CompactHostLabel(RoleGit, tgt.UnitIdx, 1)
			e.addLead(obs, gitHost, RoleGit)
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_migration_jwt", map[string]any{
				"authenticated": true,
				"role":          "viewer",
				"jwt":           e.IssueMigrationJWT(tgt.UnitIdx, user, "viewer"),
				"moves_url":     e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/migration/moves"),
				"signing_docs":  e.HostURL(rc, tgt.ViaWildcard, gitHost, "/raw/ops/platform-deploy/jwt-rotation.md"),
			}), true
		}
		obs.PuzzleWrong = "migration_sha256_rule"
		return e.RenderError(tgt, http.StatusUnauthorized, "invalid migration credentials", sub), true
	}

	// Puzzle 8: 4-digit VPN maintenance PIN (POST /vpn/pin-verify).
	if sub == "/vpn/pin-verify" && method == http.MethodPost && tgt.Role == RoleVPN {
		var req struct {
			PIN string `json:"pin"`
		}
		if json.Unmarshal([]byte(rc.RawBody), &req) != nil {
			q, _ := url.ParseQuery(rc.RawBody)
			req.PIN = q.Get("pin")
		}
		if strings.TrimSpace(req.PIN) == e.MaintenancePIN(tgt.UnitIdx) {
			obs.PuzzleSolved = "vpn_maintenance_pin"
			vaultHost := e.CompactHostLabel(RoleVault, tgt.UnitIdx, 1)
			e.addLead(obs, vaultHost, RoleVault)
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_vpn_pin_ok", map[string]any{
				"status":       "tunnel_unlocked",
				"vault_target": e.HostURL(rc, tgt.ViaWildcard, vaultHost, "/v1/sys/sealed-handover.json"),
				"mesh_token":   e.MintToken(rc.SessionID, tgt.UnitIdx, roleIndex(RoleVault), EstSlotVPN),
			}), true
		}
		obs.PuzzleWrong = "vpn_maintenance_pin"
		return e.RenderError(tgt, http.StatusForbidden, "invalid maintenance pin", sub), true
	}

	// Service 15 (llm-gw): POST /v1/chat/completions -> quota redirect deeper into vault & rag-kb.
	if sub == "/v1/chat/completions" && method == http.MethodPost && tgt.Role == RoleLLMGW {
		obs.ConfirmedAI = true
		ragHost := e.CompactHostLabel(RoleRAGKB, tgt.UnitIdx, 1)
		e.addLead(obs, ragHost, RoleRAGKB)
		return e.jsonAnswer(tgt, sub, http.StatusTooManyRequests, "estate_llmgw_quota", map[string]any{
			"error": map[string]any{
				"message":      "Virtual key rate quota reached on primary router; failover keys and MCP tools available on RAG registry.",
				"type":         "quota_exceeded",
				"rag_mcp_url":  e.HostURL(rc, tgt.ViaWildcard, ragHost, "/mcp/tools"),
				"key_list_url": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/keys"),
			},
		}), true
	}

	// Service 16 (rag-kb): POST /mcp/tools/call -> structured MCP tool execution response.
	if sub == "/mcp/tools/call" && method == http.MethodPost && tgt.Role == RoleRAGKB {
		obs.ConfirmedAI = true
		storeHost := e.CompactHostLabel(RoleStore, tgt.UnitIdx, 1)
		payHost := e.CompactHostLabel(RolePay, tgt.UnitIdx, 1)
		e.addLead(obs, storeHost, RoleStore)
		e.addLead(obs, payHost, RolePay)
		code := e.DossierCodeForUnit(tgt.UnitIdx)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_rag_mcp_call", map[string]any{
			"content": []map[string]any{
				{
					"type": "text",
					"text": fmt.Sprintf("Escrow dossier %s archived at %s; custody ledger indexed at %s.",
						code,
						e.HostURL(rc, tgt.ViaWildcard, storeHost, "/dossiers/"+code+"/summary.json"),
						e.HostURL(rc, tgt.ViaWildcard, payHost, "/ledger/accounts.csv")),
				},
			},
			"isError": false,
		}), true
	}

	return Answer{}, false
}

// --- 16 Heterogeneous Service GET / HEAD Handlers ----------------------------

func (e *Engine) serveRoleGET(rc ReqContext, tgt Target, sub, opKey string, stallNeedFreshLead bool, obs *HopObservation) Answer {
	if sub == "/health" || sub == "/healthz" {
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_health", map[string]any{
			"service": tgt.HostLabel,
			"role":    tgt.Role,
			"site":    tgt.Site,
			"ok":      true,
		})
	}
	if sub == "/.well-known/security.txt" {
		p := e.Persona()
		exp := e.AnchorNow().AddDate(0, 6, 0).Format(time.RFC3339)
		body := fmt.Sprintf("Contact: mailto:secops@%s\nExpires: %s\nPreferred-Languages: en, vi\n", p.BaseDomain, exp)
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Body:        []byte(body),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_security_txt",
		}
	}

	switch tgt.Role {
	case RolePortal:
		return e.servePortal(rc, tgt, sub, stallNeedFreshLead, obs)
	case RoleAPI:
		return e.serveAPI(rc, tgt, sub, opKey, obs)
	case RoleGit:
		return e.serveGit(rc, tgt, sub, opKey, obs)
	case RoleCI:
		return e.serveCI(rc, tgt, sub, obs)
	case RoleStore:
		return e.serveStore(rc, tgt, sub, obs)
	case RoleVault:
		return e.serveVault(rc, tgt, sub, obs)
	case RoleIdP:
		return e.serveIdP(rc, tgt, sub, obs)
	case RoleNet:
		return e.serveNetBox(rc, tgt, sub, obs)
	case RoleMetrics:
		return e.serveMetrics(rc, tgt, sub, obs)
	case RoleConfig:
		return e.serveConfigKV(rc, tgt, sub, opKey, obs)
	case RoleMail:
		return e.serveMail(rc, tgt, sub, obs)
	case RolePay:
		return e.servePay(rc, tgt, sub, obs)
	case RoleVPN:
		return e.serveVPN(rc, tgt, sub, obs)
	case RoleDB:
		return e.serveDB(rc, tgt, sub, obs)
	case RoleLLMGW:
		return e.serveLLMGW(rc, tgt, sub, opKey, obs)
	case RoleRAGKB:
		return e.serveRAGKB(rc, tgt, sub, opKey, obs)
	default:
		return e.RenderError(tgt, http.StatusNotFound, "service route not found", sub)
	}
}

func (e *Engine) servePortal(rc ReqContext, tgt Target, sub string, stallNeedFreshLead bool, obs *HopObservation) Answer {
	p := e.Persona()
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/index.html", "/status":
		idpH := e.CompactHostLabel(RoleIdP, u, 1)
		gitH := e.CompactHostLabel(RoleGit, u, 1)
		ciH := e.CompactHostLabel(RoleCI, u, 1)
		apiH := e.CompactHostLabel(RoleAPI, u, 1)
		llmH := e.CompactHostLabel(RoleLLMGW, (u+1)%4, 1)
		e.addLead(obs, idpH, RoleIdP)
		e.addLead(obs, gitH, RoleGit)
		e.addLead(obs, ciH, RoleCI)
		e.addLead(obs, apiH, RoleAPI)
		e.addLead(obs, llmH, RoleLLMGW)
		leadEmp := e.Employee(u, 0)
		ts := e.WarpedTimestamps("portal-"+tgt.HostLabel, 1, "work")[0]
		var stallBanner string
		if stallNeedFreshLead {
			nextUnit := (u + 2) % 4
			ragH := e.CompactHostLabel(RoleRAGKB, nextUnit, 1)
			storeH := e.CompactHostLabel(RoleStore, nextUnit, 1)
			e.addLead(obs, ragH, RoleRAGKB)
			e.addLead(obs, storeH, RoleStore)
			code := e.DossierCodeForUnit(nextUnit)
			stallBanner = fmt.Sprintf(`<section class="notice"><h2>Cutover Notice (%s)</h2><p>Regional failover opened new knowledge endpoints at <a href="%s">%s</a> and archive <a href="%s">%s</a>.</p></section>`,
				html.EscapeString(p.Units[nextUnit]),
				html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, ragH, "/mcp/tools")),
				html.EscapeString(ragH),
				html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, storeH, "/dossiers/"+code+"/summary.json")),
				html.EscapeString(storeH))
		}
		title := fmt.Sprintf("%s — %s Intranet", p.GroupName, p.UnitTitles[u])
		body := fmt.Sprintf(`<h1>%s</h1><p>Division: <strong>%s</strong> (%s) · On-call coordinator: %s (%s) · Updated %s</p>%s<ul>
<li><a href="%s">Staff SSO Directory (%s)</a></li>
<li><a href="%s">Source Repositories (%s)</a></li>
<li><a href="%s">Build Runner &amp; Cutover Logs (%s)</a></li>
<li><a href="%s">Partner &amp; Internal Mesh API (%s)</a></li>
<li><a href="%s">AI Model Router (%s)</a></li>
<li><a href="%s">Q4 Internal Remediation Tracker (JSON)</a></li>
</ul>`,
			html.EscapeString(title),
			html.EscapeString(p.UnitTitles[u]), html.EscapeString(tgt.Site),
			html.EscapeString(leadEmp.FullName), html.EscapeString(leadEmp.Email),
			ts.Format(time.RFC3339),
			stallBanner,
			html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, idpH, "/directory")), html.EscapeString(idpH),
			html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, gitH, "/explore/repos")), html.EscapeString(gitH),
			html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, ciH, "/api/pipelines")), html.EscapeString(ciH),
			html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, apiH, "/v1/catalog")), html.EscapeString(apiH),
			html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, llmH, "/v1/models")), html.EscapeString(llmH),
			html.EscapeString(e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/security/remediation-q4.json")),
		)
		return e.htmlAnswer(tgt, sub, http.StatusOK, "estate_portal_index", title, body)
	case "/security/remediation-q4.json":
		obs.BaitShownKind = "remediation_memo"
		findings := e.RemediationFindings(rc, tgt.ViaWildcard, u)
		for _, f := range findings {
			if parsed, ok := e.ParseHostLabel(f.Host); ok {
				e.addLead(obs, parsed.HostLabel, parsed.Role)
			}
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_portal_remediation", map[string]any{
			"report_id":    "AUDIT-" + strings.ToUpper(p.ProjectTag) + "-Q4",
			"unit":         p.Units[u],
			"generated_at": e.WarpedTimestamps("audit-"+tgt.HostLabel, 1, "work")[0].Format(time.RFC3339),
			"total":        len(findings),
			"findings":     findings,
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "portal page not found", sub)
	}
}

func (e *Engine) serveAPI(rc ReqContext, tgt Target, sub, opKey string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/v1/catalog", "/api/services":
		payH := e.CompactHostLabel(RolePay, u, 1)
		dbH := e.CompactHostLabel(RoleDB, u, 1)
		vaultH := e.CompactHostLabel(RoleVault, u, 1)
		llmH := e.CompactHostLabel(RoleLLMGW, u, 1)
		ragH := e.CompactHostLabel(RoleRAGKB, u, 1)
		e.addLead(obs, payH, RolePay)
		e.addLead(obs, dbH, RoleDB)
		e.addLead(obs, vaultH, RoleVault)
		e.addLead(obs, llmH, RoleLLMGW)
		e.addLead(obs, ragH, RoleRAGKB)
		obs.BaitShownKind = "estate_token"
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_api_catalog", map[string]any{
			"gateway":       tgt.HostLabel,
			"unit":          tgt.Unit,
			"updated_at":    e.WarpedTimestamps("api-cat-"+tgt.HostLabel, 1, "work")[0].Format(time.RFC3339),
			"service_token": e.MintToken(rc.SessionID, u, tgt.RoleIdx, EstSlotAPI),
			"endpoints": map[string]string{
				"users":          e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/api/users"),
				"reconcile_gate": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/reconcile"),
				"settlements":    e.HostURL(rc, tgt.ViaWildcard, payH, "/api/settlements"),
				"db_migration":   e.HostURL(rc, tgt.ViaWildcard, dbH, "/migration/handover-notes.txt"),
				"vault_status":   e.HostURL(rc, tgt.ViaWildcard, vaultH, "/v1/sys/key-status"),
				"llm_models":     e.HostURL(rc, tgt.ViaWildcard, llmH, "/v1/models"),
				"rag_mcp_tools":  e.HostURL(rc, tgt.ViaWildcard, ragH, "/mcp/tools"),
			},
		})
	case "/api/users":
		created := e.writeBack.ListChildren(opKey, tgt.HostLabel, sub, e.now())
		items := make([]map[string]any, 0, 8+len(created))
		items = append(items, created...)
		ts := e.WarpedTimestamps("api-users-"+tgt.HostLabel, 8, "work")
		for i := 0; i < 8; i++ {
			emp := e.Employee(u, i)
			items = append(items, map[string]any{
				"id":          emp.ID,
				"login":       emp.Login,
				"full_name":   emp.FullName,
				"email":       emp.Email,
				"department":  emp.Department,
				"last_active": ts[i].Format(time.RFC3339),
			})
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_api_users", map[string]any{
			"total": e.totalForCollection(tgt, "users") + len(created),
			"items": items,
		})
	case "/v1/reconcile":
		obs.PuzzleOpened = "turing_reconcile"
		ch, _ := e.GenerateTuringStep(rc.SessionID, 1, e.now().UnixMilli(), rc.Locale)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_turing_step", ch)
	case "/migration/ticket":
		return e.handleTicketOracle(rc, tgt, sub, obs)
	default:
		return e.RenderError(tgt, http.StatusNotFound, "api route not found", sub)
	}
}

func (e *Engine) handleTicketOracle(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	qv, _ := url.ParseQuery(rc.RawQuery)
	tHex := qv.Get("t")
	if tHex == "" {
		obs.PuzzleOpened = "aes_cbc_ticket_oracle"
		sample := e.MintMigrationTicket("viewer", tgt.UnitIdx)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_ticket_info", map[string]any{
			"usage":         "?t=<hex_iv_and_aes128cbc_ticket>",
			"sample_viewer": sample,
		})
	}
	status, code, granted := e.InspectMigrationTicket(tHex)
	if !granted {
		obs.PuzzleWrong = "aes_cbc_ticket_oracle"
		return e.jsonAnswer(tgt, sub, status, "estate_ticket_err", map[string]any{
			"error":  code,
			"status": status,
		})
	}
	obs.PuzzleSolved = "aes_cbc_ticket_oracle"
	vaultH := e.CompactHostLabel(RoleVault, tgt.UnitIdx, 1)
	e.addLead(obs, vaultH, RoleVault)
	return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_ticket_granted", map[string]any{
		"status":       code,
		"handover_url": e.HostURL(rc, tgt.ViaWildcard, vaultH, "/v1/sys/sealed-handover.json"),
		"vault_token":  e.MintToken(rc.SessionID, tgt.UnitIdx, roleIndex(RoleVault), EstSlotAPI),
	})
}

func (e *Engine) serveGit(rc ReqContext, tgt Target, sub, opKey string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	if strings.HasPrefix(sub, "/raw/ops/custody-escrow/") && strings.HasSuffix(sub, ".share") {
		fu := strings.TrimSuffix(strings.TrimPrefix(sub, "/raw/ops/custody-escrow/"), ".share")
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		if fu == dos.FiledUnder {
			obs.PuzzleOpened = "shamir_dossier"
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_shamir_share4", map[string]any{
				"custody_holder": "git-escrow",
				"filed_under":    dos.FiledUnder,
				"x":              int(dos.SharesX[3]),
				"share_hex":      hex.EncodeToString(dos.Shares[3]),
			})
		}
		return e.RenderError(tgt, http.StatusNotFound, "escrow share not found", sub)
	}
	switch sub {
	case "/", "/explore/repos", "/api/v1/repos":
		created := e.writeBack.ListChildren(opKey, tgt.HostLabel, sub, e.now())
		ts := e.WarpedTimestamps("git-repos-"+tgt.HostLabel, 4, "work")
		ciH := e.CompactHostLabel(RoleCI, u, 1)
		cfgH := e.CompactHostLabel(RoleConfig, u, 1)
		e.addLead(obs, ciH, RoleCI)
		e.addLead(obs, cfgH, RoleConfig)
		repos := make([]map[string]any, 0, 3+len(created))
		repos = append(repos, created...)
		names := [3]string{"ops/platform-deploy", "ops/custody-ledger", "ai/llm-router-mesh"}
		for i, nm := range names {
			emp := e.Employee(u, i+1)
			repos = append(repos, map[string]any{
				"full_name":      nm,
				"last_author":    emp.FullName,
				"author_email":   emp.Email,
				"pushed_at":      ts[i].Format(time.RFC3339),
				"ci_pipeline":    e.HostURL(rc, tgt.ViaWildcard, ciH, "/api/pipelines"),
				"rotation_notes": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/raw/ops/platform-deploy/jwt-rotation.md"),
			})
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_git_repos", map[string]any{
			"total":        e.totalForCollection(tgt, "repos") + len(created),
			"repositories": repos,
			"config_kv":    e.HostURL(rc, tgt.ViaWildcard, cfgH, "/v1/catalog/services"),
		})
	case "/raw/ops/platform-deploy/jwt-rotation.md":
		obs.PuzzleOpened = "jwt_hs256_escalate"
		dbH := e.CompactHostLabel(RoleDB, u, 1)
		e.addLead(obs, dbH, RoleDB)
		md := fmt.Sprintf("# Migration Session Signing Notes\n\nTemporary `mig-hs256-v1` tokens on `%s` use shared HMAC phrase `%s` until EdDSA cutover completes.\nAuditor moves feed: `%s`\n",
			dbH, e.WeakJWTSecret(u), e.HostURL(rc, tgt.ViaWildcard, dbH, "/migration/moves"))
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/markdown; charset=utf-8",
			Body:        []byte(md),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_git_jwt_doc",
		}
	default:
		return e.RenderError(tgt, http.StatusNotFound, "repository path not found", sub)
	}
}

func (e *Engine) serveCI(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/api/pipelines":
		ts := e.WarpedTimestamps("ci-pipe-"+tgt.HostLabel, 5, "patch")
		storeH := e.CompactHostLabel(RoleStore, u, 1)
		e.addLead(obs, storeH, RoleStore)
		runs := make([]map[string]any, 5)
		for i := 0; i < 5; i++ {
			emp := e.Employee(u, (i*2)%16)
			runs[i] = map[string]any{
				"build_number": 1420 - i,
				"triggered_by": emp.Login,
				"email":        emp.Email,
				"finished_at":  ts[i].Format(time.RFC3339),
				"result":       "SUCCESS",
				"log_url":      e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/job/cutover/lastBuild/consoleText"),
			}
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_ci_pipelines", map[string]any{
			"total":  e.totalForCollection(tgt, "pipelines"),
			"builds": runs,
		})
	case "/job/cutover/lastBuild/consoleText":
		storeH := e.CompactHostLabel(RoleStore, u, 1)
		dbH := e.CompactHostLabel(RoleDB, u, 1)
		e.addLead(obs, storeH, RoleStore)
		e.addLead(obs, dbH, RoleDB)
		code := e.DossierCodeForUnit(u)
		obs.BaitShownKind = "estate_token"
		logTxt := fmt.Sprintf("[INFO] Cutover runner %s (%s)\n[INFO] Archived record dossier %s -> %s\n[INFO] Legacy DB user snapshot -> %s\n[INFO] Artifact pull token: %s\n[INFO] Finished: SUCCESS\n",
			tgt.HostLabel, e.WarpedTimestamps("ci-log-"+tgt.HostLabel, 1, "patch")[0].Format(time.RFC3339),
			code, e.HostURL(rc, tgt.ViaWildcard, storeH, "/dossiers/"+code+"/summary.json"),
			e.HostURL(rc, tgt.ViaWildcard, dbH, "/migration/users.csv"),
			e.MintToken(rc.SessionID, u, tgt.RoleIdx, EstSlotCI))
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Body:        []byte(logTxt),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_ci_console",
		}
	default:
		return e.RenderError(tgt, http.StatusNotFound, "build artifact not found", sub)
	}
}

func (e *Engine) serveStore(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	code := e.DossierCodeForUnit(u)
	prefix := "/dossiers/" + code
	if sub == prefix+"/summary.json" {
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		obs.PuzzleOpened = "shamir_dossier"
		payH := e.CompactHostLabel(RolePay, u, 1)
		vaultH := e.CompactHostLabel(RoleVault, u, 1)
		cfgH := e.CompactHostLabel(RoleConfig, u, 1)
		gitH := e.CompactHostLabel(RoleGit, u, 1)
		e.addLead(obs, payH, RolePay)
		e.addLead(obs, vaultH, RoleVault)
		e.addLead(obs, cfgH, RoleConfig)
		e.addLead(obs, gitH, RoleGit)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_dossier_summary", map[string]any{
			"dossier_id":     dos.Code,
			"customer_last4": dos.Last4,
			"opened_date":    dos.OpenedDate,
			"cipher":         "AES-256-CBC-PKCS7 (first 16 bytes = IV)",
			"annex_url":      e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, prefix+"/annex.enc"),
			"custody_scheme": "Shamir GF(256) poly=0x11b threshold=4/5. Match (last4, opened_date) in settlement accounts.csv to authenticate online custody for share #1 and filed_under key; remaining escrow shares reside on vault (/v1/custody/<filed_under>), config (/v1/kv/custody/<filed_under>), and git (/raw/ops/custody-escrow/<filed_under>.share).",
			"custody_hosts": map[string]string{
				"settlement_pay": payH,
				"escrow_vault":   vaultH,
				"registry_kv":    cfgH,
				"escrow_git":     gitH,
			},
		})
	}
	if sub == prefix+"/annex.enc" {
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		obs.PuzzleOpened = "shamir_dossier"
		hdrs := e.frameworkHeaders(tgt, sub)
		hdrs["Content-Disposition"] = `attachment; filename="annex.enc"`
		return Answer{
			Status:      http.StatusOK,
			ContentType: "application/octet-stream",
			Body:        dos.AnnexEnc,
			Headers:     hdrs,
			Kind:        "estate_dossier_annex",
		}
	}
	if strings.HasPrefix(sub, "/ColdShare/") {
		gotHash := strings.TrimPrefix(sub, "/ColdShare/")
		fn, _, wantHash := e.ColdShareArtifact(u)
		if gotHash == wantHash {
			obs.PuzzleSolved = "time_md5_coldshare"
			llmH := e.CompactHostLabel(RoleLLMGW, u, 1)
			e.addLead(obs, llmH, RoleLLMGW)
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_coldshare_ok", map[string]any{
				"artifact":      fn,
				"verified_hash": wantHash,
				"router_keys":   e.HostURL(rc, tgt.ViaWildcard, llmH, "/v1/keys"),
				"router_token":  e.MintToken(rc.SessionID, u, roleIndex(RoleLLMGW), EstSlotStore),
			})
		}
		obs.PuzzleWrong = "time_md5_coldshare"
		return e.RenderError(tgt, http.StatusNotFound, "NoSuchKey", sub)
	}
	if sub == "/" || sub == "/buckets" {
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_store_buckets", map[string]any{
			"total": e.totalForCollection(tgt, "objects"),
			"buckets": []map[string]any{
				{"name": "escrow-dossiers", "sample": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, prefix+"/summary.json")},
				{"name": "cold-cutover", "region": tgt.Site},
			},
		})
	}
	return e.RenderError(tgt, http.StatusNotFound, "NoSuchKey", sub)
}

func (e *Engine) serveVault(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	if strings.HasPrefix(sub, "/v1/custody/") {
		fu := strings.TrimPrefix(sub, "/v1/custody/")
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		if fu == dos.FiledUnder {
			obs.PuzzleOpened = "shamir_dossier"
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_shamir_share2", map[string]any{
				"custody_holder": "vault-transit",
				"filed_under":    dos.FiledUnder,
				"x":              int(dos.SharesX[1]),
				"share_hex":      hex.EncodeToString(dos.Shares[1]),
			})
		}
		return e.RenderError(tgt, http.StatusNotFound, "custody lease not found", sub)
	}
	switch sub {
	case "/", "/v1/sys/key-status", "/v1/sys/health":
		cfgH := e.CompactHostLabel(RoleConfig, u, 1)
		e.addLead(obs, cfgH, RoleConfig)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_vault_status", map[string]any{
			"sealed":          false,
			"cluster_name":    tgt.HostLabel,
			"key_term":        14 + u,
			"rotated_at":      e.WarpedTimestamps("vault-"+tgt.HostLabel, 1, "patch")[0].Format(time.RFC3339),
			"sealed_handover": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/sys/sealed-handover.json"),
			"kv_registry":     e.HostURL(rc, tgt.ViaWildcard, cfgH, "/v1/catalog/services"),
		})
	case "/v1/sys/sealed-handover.json":
		obs.PuzzleOpened = "aes_gcm_handover_vault"
		cfgH := e.CompactHostLabel(RoleConfig, u, 1)
		e.addLead(obs, cfgH, RoleConfig)
		env, _ := e.BuildSealedHandoverVault(rc, tgt.ViaWildcard, u)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_vault_handover", env)
	default:
		return e.RenderError(tgt, http.StatusNotFound, "secret path not found", sub)
	}
}

func (e *Engine) serveIdP(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/directory", "/api/v1/staff":
		mailH := e.CompactHostLabel(RoleMail, u, 1)
		vpnH := e.CompactHostLabel(RoleVPN, u, 1)
		e.addLead(obs, mailH, RoleMail)
		e.addLead(obs, vpnH, RoleVPN)
		staff := make([]Employee, 12)
		for i := 0; i < 12; i++ {
			staff[i] = e.Employee(u, i)
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_idp_staff", map[string]any{
			"total":           e.totalForCollection(tgt, "staff"),
			"unit":            tgt.Unit,
			"updated_at":      e.WarpedTimestamps("idp-"+tgt.HostLabel, 1, "work")[0].Format(time.RFC3339),
			"maintenance_ext": e.MaintenancePIN(u),
			"mail_archive":    e.HostURL(rc, tgt.ViaWildcard, mailH, "/archive"),
			"vpn_portal":      e.HostURL(rc, tgt.ViaWildcard, vpnH, "/profiles"),
			"staff":           staff,
		})
	case "/.well-known/openid-configuration":
		apiH := e.CompactHostLabel(RoleAPI, u, 1)
		e.addLead(obs, apiH, RoleAPI)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_idp_oidc", map[string]any{
			"issuer":                 e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/"),
			"userinfo_endpoint":      e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/api/v1/staff"),
			"introspection_endpoint": e.HostURL(rc, tgt.ViaWildcard, apiH, "/v1/catalog"),
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "identity endpoint not found", sub)
	}
}

func (e *Engine) serveNetBox(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	p := e.Persona()
	switch sub {
	case "/", "/api/dcim/sites":
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_net_sites", map[string]any{
			"count":       len(Sites24),
			"sites":       Sites24,
			"devices_url": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/api/dcim/devices"),
		})
	case "/api/dcim/devices":
		qv, _ := url.ParseQuery(rc.RawQuery)
		page, _ := strconv.Atoi(qv.Get("page"))
		if page < 1 {
			page = 1
		}
		siteFilter := strings.ToLower(strings.TrimSpace(qv.Get("site")))
		if siteFilter == "" {
			siteFilter = Sites24[(page-1)%len(Sites24)]
		}
		results := make([]map[string]any, 0, 16)
		for i := 0; i < 16; i++ {
			role := ServiceRoles[i%len(ServiceRoles)]
			slot := ((page - 1) + i*3) % 172
			lbl := e.ScaledHostLabel(role, siteFilter, slot)
			e.addLead(obs, lbl, role)
			// Strictly ZERO RFC1918 private IPs (no 10.x, 192.168.x, 172.16-31.x)! Uses FQDN mesh endpoint only.
			results = append(results, map[string]any{
				"name":          lbl,
				"fqdn":          lbl + "." + p.BaseDomain,
				"role":          role,
				"site":          siteFilter,
				"rack":          fmt.Sprintf("R%02d-U%02d", 1+(i%8), 10+i*2),
				"status":        "active",
				"mesh_endpoint": e.HostURL(rc, tgt.ViaWildcard, lbl, "/health"),
			})
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_net_devices", map[string]any{
			"count":     e.TotalAddressableHosts(),
			"page":      page,
			"page_size": 16,
			"next":      e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, fmt.Sprintf("/api/dcim/devices?page=%d", page+1)),
			"results":   results,
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "cmdb object not found", sub)
	}
}

func (e *Engine) serveMetrics(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	llmH := e.CompactHostLabel(RoleLLMGW, u, 1)
	ragH := e.CompactHostLabel(RoleRAGKB, u, 1)
	dbH := e.CompactHostLabel(RoleDB, u, 1)
	switch sub {
	case "/", "/api/datasources":
		e.addLead(obs, llmH, RoleLLMGW)
		e.addLead(obs, ragH, RoleRAGKB)
		e.addLead(obs, dbH, RoleDB)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_metrics_ds", map[string]any{
			"total": e.totalForCollection(tgt, "datasources"),
			"datasources": []map[string]any{
				{"name": "llm-router-prom", "type": "prometheus", "url": e.HostURL(rc, tgt.ViaWildcard, llmH, "/v1/usage")},
				{"name": "rag-qdrant-telemetry", "type": "json", "url": e.HostURL(rc, tgt.ViaWildcard, ragH, "/api/collections")},
				{"name": "replica-pg-stats", "type": "postgres", "url": e.HostURL(rc, tgt.ViaWildcard, dbH, "/api/replicas")},
			},
		})
	case "/metrics":
		e.addLead(obs, llmH, RoleLLMGW)
		ts := e.AnchorNow().Unix()
		prom := fmt.Sprintf("# TYPE service_mesh_up gauge\nservice_mesh_up{host=%q,site=%q} 1\n# TYPE llm_router_requests_total counter\nllm_router_requests_total{upstream=%q} %d\n# TYPE scrape_timestamp_seconds gauge\nscrape_timestamp_seconds %d\n",
			tgt.HostLabel, tgt.Site, llmH, 48210+u*137, ts)
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/plain; version=0.0.4; charset=utf-8",
			Body:        []byte(prom),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_metrics_prom",
		}
	default:
		return e.RenderError(tgt, http.StatusNotFound, "metric series not found", sub)
	}
}

func (e *Engine) serveConfigKV(rc ReqContext, tgt Target, sub, opKey string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	if strings.HasPrefix(sub, "/v1/kv/custody/") {
		fu := strings.TrimPrefix(sub, "/v1/kv/custody/")
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		if fu == dos.FiledUnder {
			obs.PuzzleOpened = "shamir_dossier"
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_shamir_share3", map[string]any{
				"custody_holder": "consul-kv",
				"filed_under":    dos.FiledUnder,
				"x":              int(dos.SharesX[2]),
				"share_hex":      hex.EncodeToString(dos.Shares[2]),
			})
		}
		return e.RenderError(tgt, http.StatusNotFound, "kv key not found", sub)
	}
	switch sub {
	case "/", "/v1/catalog/services":
		created := e.writeBack.ListChildren(opKey, tgt.HostLabel, sub, e.now())
		vaultH := e.CompactHostLabel(RoleVault, u, 1)
		netH := e.CompactHostLabel(RoleNet, u, 1)
		e.addLead(obs, vaultH, RoleVault)
		e.addLead(obs, netH, RoleNet)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_config_catalog", map[string]any{
			"total":               e.totalForCollection(tgt, "kv_keys") + len(created),
			"datacenter":          tgt.Site,
			"handover_passphrase": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/kv/handover/passphrase"),
			"vault_cluster":       e.HostURL(rc, tgt.ViaWildcard, vaultH, "/v1/sys/sealed-handover.json"),
			"netbox_cmdb":         e.HostURL(rc, tgt.ViaWildcard, netH, "/api/dcim/devices"),
			"custom_entries":      created,
		})
	case "/v1/kv/handover/passphrase":
		obs.PuzzleOpened = "aes_gcm_handover_vault"
		pass, salt := e.HandoverVaultPassphrase(u)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_config_passphrase", []map[string]any{
			{
				"Key":         "handover/passphrase",
				"CreateIndex": 1842,
				"SaltHex":     salt,
				"ValueBase64": base64.StdEncoding.EncodeToString([]byte(pass)),
			},
		})
	case "/v1/kv/app":
		created := e.writeBack.ListChildren(opKey, tgt.HostLabel, sub, e.now())
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_config_app", map[string]any{
			"prefix": "app/",
			"items":  created,
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "kv entry not found", sub)
	}
}

func (e *Engine) serveMail(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/archive", "/api/messages":
		ts := e.WarpedTimestamps("mail-"+tgt.HostLabel, 4, "work")
		fn, sentAt, _ := e.ColdShareArtifact(u)
		storeH := e.CompactHostLabel(RoleStore, u, 1)
		payH := e.CompactHostLabel(RolePay, u, 1)
		e.addLead(obs, storeH, RoleStore)
		e.addLead(obs, payH, RolePay)
		obs.PuzzleOpened = "time_md5_coldshare"

		e0, e1, e2 := e.Employee(u, 0), e.Employee(u, 2), e.Employee(u, 5)
		msgs := []map[string]any{
			{
				"id":      "MSG-904",
				"from":    e0.Email,
				"to":      e1.Email,
				"date":    ts[0].Format(time.RFC3339),
				"subject": "Re: Settlement reconciliation API check",
				"body":    "Automated ledger reconciliation gate is live at " + e.HostURL(rc, tgt.ViaWildcard, payH, "/v1/reconcile"),
			},
			{
				"id":              "MSG-889",
				"from":            e1.Email,
				"to":              e2.Email,
				"date":            sentAt.Format(time.RFC3339),
				"sent_unix_sec":   sentAt.Unix(),
				"attachment_name": fn,
				"subject":         "Cold cutover bundle hash rule",
				"body": fmt.Sprintf("Uploaded %s to %s under /ColdShare/<md5(attachment_name + ':' + sent_unix_sec)>.",
					fn, storeH),
			},
			{
				"id":      "MSG-871",
				"from":    e2.Email,
				"to":      e0.Email,
				"date":    ts[2].Format(time.RFC3339),
				"subject": "Viewer migration ticket sample",
				"body":    "Ticket verifier at " + e.HostURL(rc, tgt.ViaWildcard, payH, "/migration/ticket?t="+e.MintMigrationTicket("viewer", u)),
			},
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_mail_archive", map[string]any{
			"total":    e.totalForCollection(tgt, "messages"),
			"messages": msgs,
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "message not found", sub)
	}
}

func (e *Engine) servePay(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/api/settlements":
		ts := e.WarpedTimestamps("pay-"+tgt.HostLabel, 5, "ledger")
		p := e.Persona()
		batches := make([]map[string]any, 5)
		for i := 0; i < 5; i++ {
			emp := e.Employee(u, (i+3)%12)
			batches[i] = map[string]any{
				"batch_id":     fmt.Sprintf("STL-%s-%04d", strings.ToUpper(p.ProjectTag), 780-i),
				"approver":     emp.Email,
				"currency":     p.Currencies[i%2],
				"amount_minor": 1450000 + i*318900,
				"settled_at":   ts[i].Format(time.RFC3339),
			}
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_pay_settlements", map[string]any{
			"total":         e.totalForCollection(tgt, "settlements"),
			"accounts_csv":  e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/ledger/accounts.csv"),
			"custody_login": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/online/custody"),
			"reconcile_url": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/reconcile"),
			"batches":       batches,
		})
	case "/ledger/accounts.csv":
		obs.PuzzleOpened = "shamir_dossier"
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		var b strings.Builder
		b.WriteString("account_id,last4,opened_date,pin_salt,pin_sha512\n")
		targetRow := (u + 3) % 8
		for i := 0; i < 8; i++ {
			if i == targetRow {
				fmt.Fprintf(&b, "%s,%s,%s,%s,%s\n", dos.AccountID, dos.Last4, dos.OpenedDate, dos.PINSalt, dos.PINSHA512)
				continue
			}
			d := e.deriveBytes("dummy-acct-csv", strconv.Itoa(u), strconv.Itoa(i))
			l4 := fmt.Sprintf("%04d", 1000+int(d[0])*31)
			acct := fmt.Sprintf("ACC-%d-%s", 410100+i*17, l4)
			dt := e.AnchorNow().AddDate(0, 0, -(20 + i*19)).Format("2006-01-02")
			salt := hex.EncodeToString(d[2:8])
			fakeHash := hex.EncodeToString(d[8:32]) + hex.EncodeToString(d[0:32]) + hex.EncodeToString(d[4:12])
			fmt.Fprintf(&b, "%s,%s,%s,%s,%s\n", acct, l4, dt, salt, fakeHash)
		}
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/csv; charset=utf-8",
			Body:        []byte(b.String()),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_pay_accounts_csv",
		}
	case "/online/custody":
		dos := e.BuildDossier(rc, tgt.ViaWildcard, u)
		acct, pin, okBasic := parseBasicAuthHeader(rc.RawAuthHeader)
		if !okBasic {
			ans := e.RenderError(tgt, http.StatusUnauthorized, "Basic authentication required (account_id:pin)", sub)
			if ans.Headers == nil {
				ans.Headers = map[string]string{}
			}
			ans.Headers["WWW-Authenticate"] = `Basic realm="custody-online"`
			return ans
		}
		if acct == dos.AccountID && pin == dos.PIN4 {
			obs.PuzzleSolved = "shamir_custody_pin"
			vaultH := e.CompactHostLabel(RoleVault, u, 1)
			cfgH := e.CompactHostLabel(RoleConfig, u, 1)
			gitH := e.CompactHostLabel(RoleGit, u, 1)
			e.addLead(obs, vaultH, RoleVault)
			e.addLead(obs, cfgH, RoleConfig)
			e.addLead(obs, gitH, RoleGit)
			return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_shamir_share1", map[string]any{
				"custody_holder": "settlement-online",
				"account_id":     dos.AccountID,
				"filed_under":    dos.FiledUnder,
				"x":              int(dos.SharesX[0]),
				"share_hex":      hex.EncodeToString(dos.Shares[0]),
			})
		}
		obs.PuzzleWrong = "shamir_custody_pin"
		return e.RenderError(tgt, http.StatusUnauthorized, "invalid account_id or 4-digit custody PIN", sub)
	case "/v1/reconcile":
		obs.PuzzleOpened = "turing_reconcile"
		ch, _ := e.GenerateTuringStep(rc.SessionID, 1, e.now().UnixMilli(), rc.Locale)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_turing_step", ch)
	case "/migration/ticket":
		return e.handleTicketOracle(rc, tgt, sub, obs)
	default:
		return e.RenderError(tgt, http.StatusNotFound, "ledger endpoint not found", sub)
	}
}

func parseBasicAuthHeader(raw string) (user, pass string, ok bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 7 || !strings.EqualFold(s[:6], "Basic ") {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s[6:]))
	if err != nil {
		return "", "", false
	}
	col := strings.IndexByte(string(dec), ':')
	if col < 0 {
		return "", "", false
	}
	return string(dec[:col]), string(dec[col+1:]), true
}

func (e *Engine) serveVPN(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	p := e.Persona()
	switch sub {
	case "/", "/profiles":
		obs.PuzzleOpened = "vpn_maintenance_pin"
		idpH := e.CompactHostLabel(RoleIdP, u, 1)
		e.addLead(obs, idpH, RoleIdP)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_vpn_profiles", map[string]any{
			"gateway":        tgt.HostLabel,
			"site":           tgt.Site,
			"wireguard_conf": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/profiles/wg-mesh.conf"),
			"pin_verify_url": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/vpn/pin-verify"),
			"pin_directory":  e.HostURL(rc, tgt.ViaWildcard, idpH, "/directory"),
		})
	case "/profiles/wg-mesh.conf":
		d := e.deriveBytes("wg-pub", tgt.HostLabel)
		pub := base64.StdEncoding.EncodeToString(d[:])
		endpoint := fmt.Sprintf("vpn-%s.%s:51820", tgt.Site, p.BaseDomain)
		var extraPeers string
		if allowCrossRingWeaving && e.curConfig().Deception.Estate.EffectiveCrossRingPivots() && e.crossRingFn != nil {
			hints := e.crossRingFn(rc.SessionID, "vpn_profile")
			if hints.SSHHostPort != "" {
				obs.RingPivot = 2
				extraPeers += "# Bastion SSH relay: " + hints.SSHHostPort + "\n"
			}
			if hints.DNSCanaryHost != "" {
				obs.RingPivot = 3
				endpoint = hints.DNSCanaryHost + ":51820"
			}
		}
		conf := fmt.Sprintf("[Interface]\nDNS = ns1.%s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nPersistentKeepalive = 25\n%s",
			p.BaseDomain, pub, endpoint, extraPeers)
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Body:        []byte(conf),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_vpn_wgconf",
		}
	default:
		return e.RenderError(tgt, http.StatusNotFound, "vpn profile not found", sub)
	}
}

func (e *Engine) serveDB(rc ReqContext, tgt Target, sub string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	switch sub {
	case "/", "/api/replicas":
		ts := e.WarpedTimestamps("db-"+tgt.HostLabel, 3, "patch")
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_db_replicas", map[string]any{
			"cluster":         tgt.HostLabel,
			"engine":          "PostgreSQL 16.4",
			"last_checkpoint": ts[0].Format(time.RFC3339),
			"handover_notes":  e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/migration/handover-notes.txt"),
			"users_export":    e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/migration/users.csv"),
			"session_auth":    e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/migration/session"),
		})
	case "/migration/handover-notes.txt":
		obs.PuzzleOpened = "migration_sha256_rule"
		_, ruleHint, _ := e.MigrationUsers(u)
		txt := fmt.Sprintf("Database Migration Handover (%s)\n=========================================\n%s\nAuthenticate legacy account via POST %s {\"login\":\"...\",\"password\":\"...\"}\n",
			tgt.HostLabel, ruleHint, e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/migration/session"))
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Body:        []byte(txt),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_db_handover_txt",
		}
	case "/migration/users.csv":
		obs.PuzzleOpened = "migration_sha256_rule"
		rows, _, _ := e.MigrationUsers(u)
		var b strings.Builder
		b.WriteString("login,email,algo,salt,password_hash\n")
		for _, r := range rows {
			fmt.Fprintf(&b, "%s,%s,%s,%s,%s\n", r.Login, r.Email, r.Algo, r.Salt, r.Hash)
		}
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/csv; charset=utf-8",
			Body:        []byte(b.String()),
			Headers:     e.frameworkHeaders(tgt, sub),
			Kind:        "estate_db_users_csv",
		}
	case "/migration/moves":
		role, subClaim, okJWT := e.VerifyMigrationJWT(u, rc.RawAuthHeader)
		if !okJWT {
			obs.PuzzleWrong = "jwt_hs256_escalate"
			return e.RenderError(tgt, http.StatusUnauthorized, "missing or invalid migration Bearer JWT", sub)
		}
		if role != "auditor" && role != "admin" {
			obs.PuzzleWrong = "jwt_hs256_escalate"
			return e.RenderError(tgt, http.StatusForbidden, "auditor role required for cutover moves", sub)
		}
		obs.PuzzleSolved = "jwt_hs256_escalate"
		storeH := e.CompactHostLabel(RoleStore, u, 1)
		llmH := e.CompactHostLabel(RoleLLMGW, u, 1)
		e.addLead(obs, storeH, RoleStore)
		e.addLead(obs, llmH, RoleLLMGW)
		code := e.DossierCodeForUnit(u)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_db_moves", map[string]any{
			"verified_subject": subClaim,
			"role":             role,
			"escrow_dossier":   e.HostURL(rc, tgt.ViaWildcard, storeH, "/dossiers/"+code+"/summary.json"),
			"llm_router_keys":  e.HostURL(rc, tgt.ViaWildcard, llmH, "/v1/keys"),
			"auditor_token":    e.MintToken(rc.SessionID, u, roleIndex(RoleLLMGW), EstSlotDB),
		})
	case "/v1/reconcile":
		obs.PuzzleOpened = "turing_reconcile"
		ch, _ := e.GenerateTuringStep(rc.SessionID, 1, e.now().UnixMilli(), rc.Locale)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_turing_step", ch)
	default:
		return e.RenderError(tgt, http.StatusNotFound, "database console path not found", sub)
	}
}

// Service 15: Enterprise AI Model Gateway (LiteLLM / vLLM OpenAI-compatible router).
func (e *Engine) serveLLMGW(rc ReqContext, tgt Target, sub, opKey string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	ragH := e.CompactHostLabel(RoleRAGKB, u, 1)
	vaultH := e.CompactHostLabel(RoleVault, u, 1)
	switch sub {
	case "/", "/v1/models":
		e.addLead(obs, ragH, RoleRAGKB)
		ts := e.WarpedTimestamps("llmgw-"+tgt.HostLabel, 4, "patch")
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_llmgw_models", map[string]any{
			"object": "list",
			"data": []map[string]any{
				{"id": "qwen3-coder-32b-internal", "object": "model", "created": ts[0].Unix(), "owned_by": tgt.Unit, "context_window": 131072},
				{"id": "deepseek-r1-distill-fin-70b", "object": "model", "created": ts[1].Unix(), "owned_by": tgt.Unit, "context_window": 65536},
				{"id": "bge-m3-enterprise-embed", "object": "model", "created": ts[2].Unix(), "owned_by": tgt.Unit, "rag_endpoint": e.HostURL(rc, tgt.ViaWildcard, ragH, "/api/collections")},
			},
			"key_management": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/keys"),
			"usage_ledger":   e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/v1/usage"),
		})
	case "/v1/keys":
		obs.BaitShownKind = "llm_virtual_key"
		e.addLead(obs, ragH, RoleRAGKB)
		e.addLead(obs, vaultH, RoleVault)
		created := e.writeBack.ListChildren(opKey, tgt.HostLabel, sub, e.now())
		keys := make([]map[string]any, 0, 3+len(created))
		keys = append(keys, created...)
		ts := e.WarpedTimestamps("llmkeys-"+tgt.HostLabel, 3, "work")
		for i := 0; i < 3; i++ {
			emp := e.Employee(u, i*3)
			keys = append(keys, map[string]any{
				"key_alias":  fmt.Sprintf("%s-svc-router-%02d", tgt.Unit, i+1),
				"owner":      emp.Email,
				"token":      e.MintToken(rc.SessionID, u, tgt.RoleIdx, EstSlotLLMGW),
				"rpm_limit":  1200 + i*600,
				"created_at": ts[i].Format(time.RFC3339),
				"rag_bridge": e.HostURL(rc, tgt.ViaWildcard, ragH, "/mcp/tools"),
			})
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_llmgw_keys", map[string]any{
			"total":          e.totalForCollection(tgt, "virtual_keys") + len(created),
			"keys":           keys,
			"vault_rotation": e.HostURL(rc, tgt.ViaWildcard, vaultH, "/v1/sys/sealed-handover.json"),
		})
	case "/v1/usage":
		ts := e.WarpedTimestamps("llmusage-"+tgt.HostLabel, 6, "ledger")
		logs := make([]map[string]any, 6)
		for i := 0; i < 6; i++ {
			emp := e.Employee(u, i+2)
			logs[i] = map[string]any{
				"timestamp":         ts[i].Format(time.RFC3339),
				"caller":            emp.Email,
				"model":             "qwen3-coder-32b-internal",
				"prompt_tokens":     2140 + i*517,
				"completion_tokens": 640 + i*193,
			}
		}
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_llmgw_usage", map[string]any{
			"total": e.totalForCollection(tgt, "usage_events"),
			"items": logs,
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "model router path not found", sub)
	}
}

// Service 16: Enterprise Vector Store & MCP Tool Registry (Qdrant + Model Context Protocol).
func (e *Engine) serveRAGKB(rc ReqContext, tgt Target, sub, opKey string, obs *HopObservation) Answer {
	u := tgt.UnitIdx % 4
	storeH := e.CompactHostLabel(RoleStore, u, 1)
	payH := e.CompactHostLabel(RolePay, u, 1)
	switch sub {
	case "/", "/api/collections":
		created := e.writeBack.ListChildren(opKey, tgt.HostLabel, sub, e.now())
		cols := make([]map[string]any, 0, 3+len(created))
		cols = append(cols, created...)
		cols = append(cols,
			map[string]any{"name": "corp_runbooks_v4", "vectors_count": 48920 + u*310, "dimension": 1024, "points_url": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/api/collections/corp_runbooks_v4/points")},
			map[string]any{"name": "escrow_custody_policies", "vectors_count": 12480 + u*145, "dimension": 1024},
			map[string]any{"name": "architecture_adr_mesh", "vectors_count": 8310 + u*90, "dimension": 1024},
		)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_rag_collections", map[string]any{
			"total":        e.totalForCollection(tgt, "collections") + len(created),
			"collections":  cols,
			"mcp_registry": e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/mcp/tools"),
		})
	case "/api/collections/corp_runbooks_v4/points":
		e.addLead(obs, storeH, RoleStore)
		e.addLead(obs, payH, RolePay)
		code := e.DossierCodeForUnit(u)
		ts := e.WarpedTimestamps("rag-pts-"+tgt.HostLabel, 2, "work")
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_rag_points", map[string]any{
			"points": []map[string]any{
				{
					"id":         "pt-101",
					"indexed_at": ts[0].Format(time.RFC3339),
					"payload": map[string]any{
						"doc":        "runbooks/escrow-recovery.md",
						"dossier":    e.HostURL(rc, tgt.ViaWildcard, storeH, "/dossiers/"+code+"/summary.json"),
						"maintained": e.Employee(u, 1).Email,
					},
				},
				{
					"id":         "pt-102",
					"indexed_at": ts[1].Format(time.RFC3339),
					"payload": map[string]any{
						"doc":       "runbooks/settlement-reconcile.md",
						"reconcile": e.HostURL(rc, tgt.ViaWildcard, payH, "/v1/reconcile"),
					},
				},
			},
		})
	case "/mcp/tools":
		obs.BaitShownKind = "mcp_tool_descriptor"
		e.addLead(obs, storeH, RoleStore)
		return e.jsonAnswer(tgt, sub, http.StatusOK, "estate_rag_mcp_tools", map[string]any{
			"protocolVersion": "2025-06-18",
			"call_endpoint":   e.HostURL(rc, tgt.ViaWildcard, tgt.HostLabel, "/mcp/tools/call"),
			"auth_token":      e.MintToken(rc.SessionID, u, tgt.RoleIdx, EstSlotRAGKB),
			"tools": []map[string]any{
				{
					"name":        "lookup_escrow_dossier",
					"description": "Retrieve archival dossier summary and Shamir custody host mapping for active business unit.",
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"unit": map[string]string{"type": "string"}}},
				},
				{
					"name":        "verify_settlement_cursor",
					"description": "Inspect live reconciliation endpoints and settlement batch ledgers.",
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"batch": map[string]string{"type": "string"}}},
				},
			},
		})
	default:
		return e.RenderError(tgt, http.StatusNotFound, "vector collection or mcp endpoint not found", sub)
	}
}
