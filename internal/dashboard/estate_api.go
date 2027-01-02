// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/estate"
)

func (d *Dashboard) estateForRequest(r *http.Request) (*estate.Engine, *config.Config) {
	store, _, cfg := d.pick(r)
	if cfg == nil {
		cfg = d.cfg
	}
	if store != nil {
		if est, ok := store.EstateEngine().(*estate.Engine); ok && est != nil {
			return est, cfg
		}
		est := estate.New(cfg)
		est.SetConfigProvider(store.Config)
		store.SetEstateEngine(est)
		return est, cfg
	}
	return estate.New(cfg), cfg
}

func (d *Dashboard) handleEstateOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	est, _ := d.estateForRequest(r)
	writeJSON(w, est.Overview())
}

func (d *Dashboard) handleEstateMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	est, _ := d.estateForRequest(r)
	opID := strings.TrimSpace(r.URL.Query().Get("operator"))
	runID := strings.TrimSpace(r.URL.Query().Get("run"))
	resp, ok := est.Telemetry().BuildOperatorMap(opID, runID)
	if !ok {
		writeJSON(w, map[string]any{
			"operator":        nil,
			"run_id":          resp.RunID,
			"max_depth":       0,
			"nodes":           []estate.MapNode{},
			"edges":           []estate.MapEdge{},
			"replay_steps":    []estate.ReplayStep{},
			"unvisited_count": 0,
		})
		return
	}
	writeJSON(w, resp)
}

func (d *Dashboard) handleEstateAnimatedSVG(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	est, _ := d.estateForRequest(r)
	opID := strings.TrimSpace(r.URL.Query().Get("operator"))
	runID := strings.TrimSpace(r.URL.Query().Get("run"))
	svg := est.RenderAnimatedSVG(opID, runID)
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		fn := "estate-operator-replay.svg"
		if opID != "" {
			safeOp := strings.Map(func(c rune) rune {
				if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
					return c
				}
				return -1
			}, strings.ToLower(opID))
			if safeOp != "" {
				fn = "estate-" + safeOp + "-replay.svg"
			}
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fn))
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(svg)
	}
}

func (d *Dashboard) handleEstateNewRun(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}
	var body struct {
		Label string `json:"label"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
	if len(body.Label) > 64 {
		body.Label = body.Label[:64]
	}
	est, _ := d.estateForRequest(r)
	cr := est.Telemetry().StartNewRun(body.Label, p.Username, time.Now().UTC())
	d.recordAudit(p, "estate_new_run", cr.ID, "started campaign run marker: "+cr.Label)
	writeJSON(w, cr)
}

func (d *Dashboard) handleEstateCompareRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	est, _ := d.estateForRequest(r)
	runA := strings.TrimSpace(r.URL.Query().Get("run_a"))
	runB := strings.TrimSpace(r.URL.Query().Get("run_b"))
	cmp, err := est.Telemetry().CompareRuns(runA, runB)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, cmp)
}

func (d *Dashboard) handleEstateMaterialize(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	est, _ := d.estateForRequest(r)
	role, err := est.Telemetry().MaterializeHost(body.Name, p.Username, time.Now().UTC())
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	d.recordAudit(p, "estate_materialize_host", strings.ToLower(strings.TrimSpace(body.Name)), "materialized wanted-404 service as role="+role)
	writeJSON(w, map[string]any{
		"ok":   true,
		"name": strings.ToLower(strings.TrimSpace(body.Name)),
		"role": role,
	})
}

func (d *Dashboard) handleSelftestSuspect(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}
	d.scorecardMu.Lock()
	nowNano := time.Now().UnixNano()
	lastNano := d.lastScorecardRunNano.Load()
	if lastNano > 0 {
		elapsed := time.Duration(nowNano - lastNano)
		if elapsed < scorecardMinInterval {
			d.scorecardMu.Unlock()
			remSec := int(math.Ceil((scorecardMinInterval - elapsed).Seconds()))
			if remSec < 1 {
				remSec = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(remSec))
			w.WriteHeader(http.StatusTooManyRequests)
			writeJSON(w, map[string]any{"error": "rate_limited", "retry_after_sec": remSec})
			return
		}
	}
	d.lastScorecardRunNano.Store(nowNano)
	d.scorecardMu.Unlock()

	_, cfg := d.estateForRequest(r)
	rep, err := estate.RunSuspectAudit(cfg)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	d.recordAudit(p, "selftest_suspect_run", "estate_24check",
		fmt.Sprintf("passed=%v checks=%d/%d median_us=%d", rep.Passed, rep.PassedChecks, rep.TotalChecks, rep.MedianGenUs))
	writeJSON(w, rep)
}
