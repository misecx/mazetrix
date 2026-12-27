// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/misecx/mazetrix/internal/core"
)

func mirageExtraWAFTells() []string {
	return nil
}

func (d *Decoys) mirageStoreCreatedRecord(
	sess *core.Session,
	res, collPath string,
	fields map[string]any,
	epoch uint32,
	meta DecoyReqMeta,
	vortexKey, corrUUID, lease string,
) (uint64, map[string]any) {
	scope := d.mirageCampaignScope(sess, meta)
	rawFields, _ := json.Marshal(fields)
	newID := d.IssueStatelessMirageID(res, scope, string(rawFields))
	item := map[string]any{
		"id":             newID,
		"resource":       res,
		"status":         "active",
		"api_token":      vortexKey,
		"correlation_id": corrUUID,
		"self":           fmt.Sprintf("%s/%d", collPath, newID),
	}
	for k, v := range fields {
		item[k] = v
	}
	item["id"] = newID
	doc := map[string]any{
		"id":             newID,
		"status":         "active",
		"api_token":      vortexKey,
		"correlation_id": corrUUID,
		"cursor_lease":   lease,
		"data":           item,
		"meta": map[string]any{
			"resource":       res,
			"revision":       strconv.FormatUint(uint64(epoch&0x0fff), 16),
			"correlation_id": corrUUID,
		},
	}
	return newID, doc
}

func (d *Decoys) mirageLookupCreatedRecord(
	sess *core.Session,
	res, collPath string,
	idVal uint64,
	epoch uint32,
	meta DecoyReqMeta,
	vortexKey, corrUUID, lease string,
) (map[string]any, bool) {
	scope := d.mirageCampaignScope(sess, meta)
	sidScope := ""
	if sess != nil && sess.ID != "" {
		sidScope = "sid:" + sess.ID
	}
	provScope := ""
	if ps := d.mirageProvenanceSID(sess, meta); ps != "" {
		provScope = "sid:" + ps
	}
	if !d.VerifyStatelessMirageID(idVal, res, scope, provScope, sidScope) {
		return nil, false
	}
	item := map[string]any{
		"id":             idVal,
		"resource":       res,
		"status":         "active",
		"api_token":      vortexKey,
		"correlation_id": corrUUID,
		"self":           fmt.Sprintf("%s/%d", collPath, idVal),
	}
	doc := map[string]any{
		"id":             idVal,
		"status":         "active",
		"api_token":      vortexKey,
		"correlation_id": corrUUID,
		"cursor_lease":   lease,
		"data":           item,
		"meta": map[string]any{
			"resource":       res,
			"revision":       strconv.FormatUint(uint64(epoch&0x0fff), 16),
			"correlation_id": corrUUID,
		},
	}
	return doc, true
}

func (d *Decoys) mirageUpdateCreatedRecord(
	_ *core.Session,
	_ string,
	idVal uint64,
	updates map[string]any,
	curDoc map[string]any,
	_ DecoyReqMeta,
) map[string]any {
	if dataMap, ok := curDoc["data"].(map[string]any); ok {
		for k, v := range updates {
			dataMap[k] = v
		}
		dataMap["id"] = idVal
	}
	for k, v := range updates {
		curDoc[k] = v
	}
	curDoc["id"] = idVal
	return curDoc
}

func (d *Decoys) mirageDeleteCreatedRecord(_ *core.Session, _ string, _ uint64, _ DecoyReqMeta) {}

// serveCommunityInteractive provides stateless Differential Mirage and HMAC-encoded
// synthetic REST CRUD (POST -> 201 {"id": X} -> GET <collection>/X -> 200) in Community Edition
// while preserving Maze fallback for plain collection GETs without Mirage probes.
func (d *Decoys) serveCommunityInteractive(_ context.Context, sess *core.Session, method, p string, query, form url.Values, meta DecoyReqMeta, _ bool) (Answer, bool) {
	mazeBase := "/kb-archive"
	if d.maze != nil {
		mazeBase = d.maze.Base()
	}
	_, _, _, hasItem, ok := parseMirageRoute(p, mazeBase)
	if !ok {
		return Answer{}, false
	}
	if hasItem || method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete || method == http.MethodOptions {
		return d.ServeDifferentialMirage(sess, method, p, query, form, meta)
	}
	rawQ := meta.RawQuery
	if rawQ == "" && len(query) > 0 {
		rawQ = query.Encode()
	}
	cls := ClassifyMirageProbe(query, form, rawQ, meta.RawBody, meta.ProbeClass)
	if cls.Class != MirageProbeBaseline || (query != nil && query.Get("id") != "") {
		return d.ServeDifferentialMirage(sess, method, p, query, form, meta)
	}
	return Answer{}, false
}
