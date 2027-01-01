// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Alerts on metrics. A rule names a metric and a limit, for all devices
// or for those of a group. When a sample of a device is beyond the limit
// the device gets an alert; it is cleared by the first sample that is
// within the limit again, or by somebody. Rules are looked at when a
// sample arrives: a device that sends nothing raises and clears nothing.

const maxMetricRules = 100

func (s *Server) registerAlerts(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/alert-rules", s.mgmt(s.listAlertRules))
	mux.HandleFunc("POST "+t+"/alert-rules", s.mgmt(s.createAlertRule))
	mux.HandleFunc("DELETE "+t+"/alert-rules/{rule}", s.mgmt(s.deleteAlertRule))
	mux.HandleFunc("GET "+t+"/alerts", s.mgmt(s.listAlerts))
	mux.HandleFunc("POST "+t+"/alerts/{alert}/clear", s.limited(s.clearAlert))
}

func (s *Server) listAlertRules(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT r.id, r.metric, r.op, r.threshold, coalesce(g.name, ''),
		r.created_by, r.created_at,
		(SELECT count(*) FROM metric_alerts a WHERE a.rule_id = r.id AND a.cleared_at IS NULL)
		FROM metric_rules r LEFT JOIN device_groups g ON g.id = r.group_id ORDER BY r.metric, r.id`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var metric, op, group, by string
		var threshold float64
		var created time.Time
		var open int
		if err := rows.Scan(&id, &metric, &op, &threshold, &group, &by, &created, &open); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"id": id, "metric": metric, "op": op, "threshold": threshold,
			"group": group, "created_by": by, "created_at": created, "open_alerts": open})
	}
	return http.StatusOK, out, rows.Err()
}

func (s *Server) createAlertRule(m *mgmtCtx) (int, any, error) {
	var in struct {
		Metric    string   `json:"metric"`
		Op        string   `json:"op"`
		Threshold *float64 `json:"threshold"`
		Group     string   `json:"group"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if !metricNameRE.MatchString(in.Metric) {
		return 0, nil, errf(http.StatusBadRequest,
			"metric is the name of a value: 1 to 40 characters of a-z 0-9 _ . starting with a letter")
	}
	if in.Op != "above" && in.Op != "below" {
		return 0, nil, errf(http.StatusBadRequest, "op is above or below")
	}
	if in.Threshold == nil || math.IsNaN(*in.Threshold) || math.IsInf(*in.Threshold, 0) {
		return 0, nil, errf(http.StatusBadRequest, "threshold must be a number")
	}
	ctx := m.ctx()
	var groupID *int64
	if in.Group != "" {
		err := m.tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE name = $1`, in.Group).Scan(&groupID)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, errf(http.StatusBadRequest, "no such group")
		}
		if err != nil {
			return 0, nil, err
		}
	}
	var n int
	var same bool
	if err := m.tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(metric = $1 AND op = $2 AND threshold = $3
		AND group_id IS NOT DISTINCT FROM $4), false) FROM metric_rules`,
		in.Metric, in.Op, *in.Threshold, groupID).Scan(&n, &same); err != nil {
		return 0, nil, err
	}
	if same {
		return 0, nil, errf(http.StatusConflict, "there is such a rule already")
	}
	if n >= maxMetricRules {
		return 0, nil, errf(http.StatusConflict, "a tenant has at most "+strconv.Itoa(maxMetricRules)+" rules")
	}
	var id int64
	if err := m.tx.QueryRow(ctx, `INSERT INTO metric_rules (tenant_id, metric, op, threshold, group_id, created_by)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, m.tenant.ID, in.Metric, in.Op, *in.Threshold, groupID,
		m.caller.actor()).Scan(&id); err != nil {
		return 0, nil, err
	}
	out := map[string]any{"id": id, "metric": in.Metric, "op": in.Op, "threshold": *in.Threshold, "group": in.Group}
	return http.StatusCreated, out, m.audit("alert_rule.created", out)
}

func (s *Server) deleteAlertRule(m *mgmtCtx) (int, any, error) {
	id, err := strconv.ParseInt(m.r.PathValue("rule"), 10, 64)
	if err != nil {
		return 0, nil, store.ErrNotFound
	}
	var metric, op string
	var threshold float64
	err = m.tx.QueryRow(m.ctx(), `DELETE FROM metric_rules WHERE id = $1 RETURNING metric, op, threshold`, id).
		Scan(&metric, &op, &threshold)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("alert_rule.deleted",
		map[string]any{"id": id, "metric": metric, "op": op, "threshold": threshold})
}

// listAlerts gives the open alerts, newest first; with ?state=all also
// those that were cleared, at most 500. ?device= for one device.
func (s *Server) listAlerts(m *mgmtCtx) (int, any, error) {
	q := m.r.URL.Query()
	state := q.Get("state")
	if state != "" && state != "open" && state != "all" {
		return 0, nil, errf(http.StatusBadRequest, "state is open or all")
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT a.id, d.controller_id, d.name, r.id, r.metric, r.op, r.threshold,
		coalesce(g.name, ''), a.value, a.raised_at, a.updated_at, a.cleared_at, a.cleared_by
		FROM metric_alerts a JOIN metric_rules r ON r.id = a.rule_id JOIN devices d ON d.id = a.device_id
		LEFT JOIN device_groups g ON g.id = r.group_id
		WHERE ($1 OR a.cleared_at IS NULL) AND ($2 = '' OR d.controller_id = $2)
		ORDER BY a.cleared_at IS NOT NULL, a.raised_at DESC, a.id DESC LIMIT 500`,
		state == "all", q.Get("device"))
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, ruleID int64
		var cid, name, metric, op, group, clearedBy string
		var threshold, value float64
		var raised, updated time.Time
		var cleared *time.Time
		if err := rows.Scan(&id, &cid, &name, &ruleID, &metric, &op, &threshold, &group, &value, &raised,
			&updated, &cleared, &clearedBy); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"id": id, "controller_id": cid, "device_name": name, "rule_id": ruleID,
			"metric": metric, "op": op, "threshold": threshold, "group": group, "value": value,
			"raised_at": raised, "updated_at": updated, "cleared_at": cleared, "cleared_by": clearedBy})
	}
	return http.StatusOK, out, rows.Err()
}

// clearAlert closes an alert by hand: for a device that no longer sends
// the metric, or that is gone for good. If the next sample is beyond the
// limit again, there is a new alert.
func (s *Server) clearAlert(m *mgmtCtx) (int, any, error) {
	id, err := strconv.ParseInt(m.r.PathValue("alert"), 10, 64)
	if err != nil {
		return 0, nil, store.ErrNotFound
	}
	var cid, metric, op string
	var threshold, value float64
	err = m.tx.QueryRow(m.ctx(), `UPDATE metric_alerts a SET cleared_at = now(), cleared_by = $2
		FROM devices d, metric_rules r WHERE a.id = $1 AND a.cleared_at IS NULL AND d.id = a.device_id
		AND r.id = a.rule_id RETURNING d.controller_id, r.metric, r.op, r.threshold, a.value`, id, m.caller.actor()).
		Scan(&cid, &metric, &op, &threshold, &value)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, errf(http.StatusNotFound, "no such open alert")
	}
	if err != nil {
		return 0, nil, err
	}
	if err := queueWebhook(m.ctx(), m.tx, m.tenant, "alert.cleared", map[string]any{"device": cid, "metric": metric,
		"op": op, "threshold": threshold, "value": value, "cleared_by": m.caller.actor()}); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"id": id, "cleared": true},
		m.audit("alert.cleared", map[string]any{"device": cid, "metric": metric, "alert": id})
}

// checkAlerts holds a sample of a device against the tenant's rules.
func checkAlerts(ctx context.Context, tx pgx.Tx, tenant store.Tenant, deviceID int64, values map[string]float64,
	names []string) error {
	tenantID := tenant.ID
	rows, err := tx.Query(ctx, `SELECT r.id, r.metric, r.op, r.threshold, g.filter FROM metric_rules r
		LEFT JOIN device_groups g ON g.id = r.group_id WHERE r.metric = ANY($1) ORDER BY r.id`, names)
	if err != nil {
		return err
	}
	type rule struct {
		ID        int64
		Metric    string
		Op        string
		Threshold float64
		Filter    []byte
	}
	rules, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rule])
	if err != nil || len(rules) == 0 {
		return err
	}
	var cid string
	if err := tx.QueryRow(ctx, `SELECT controller_id FROM devices WHERE id = $1`, deviceID).Scan(&cid); err != nil {
		return err
	}
	for _, r := range rules {
		v := values[r.Metric]
		beyond := (r.Op == "above" && v > r.Threshold) || (r.Op == "below" && v < r.Threshold)
		if beyond && r.Filter != nil {
			// Only for the devices of the rule's group.
			var f deviceFilter
			if err := json.Unmarshal(r.Filter, &f); err != nil {
				return err
			}
			cond, args := `devices.id = $1`, []any{deviceID}
			if err := f.conditions(&cond, &args); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE `+cond+`)`, args...).
				Scan(&beyond); err != nil {
				return err
			}
		}
		detail := map[string]any{"device": cid, "metric": r.Metric, "op": r.Op, "threshold": r.Threshold, "value": v}
		if beyond {
			var raised bool
			if err := tx.QueryRow(ctx, `INSERT INTO metric_alerts (tenant_id, rule_id, device_id, value)
				VALUES ($1, $2, $3, $4)
				ON CONFLICT (rule_id, device_id) WHERE cleared_at IS NULL
				DO UPDATE SET value = excluded.value, updated_at = now()
				RETURNING (xmax = 0)`, tenantID, r.ID, deviceID, v).Scan(&raised); err != nil {
				return err
			}
			if raised {
				if err := store.Audit(ctx, tx, tenantID, "device:"+cid, "alert.raised", detail); err != nil {
					return err
				}
				if err := queueWebhook(ctx, tx, tenant, "alert.raised", detail); err != nil {
					return err
				}
			}
			continue
		}
		tag, err := tx.Exec(ctx, `UPDATE metric_alerts SET cleared_at = now(), cleared_by = 'sample'
			WHERE rule_id = $1 AND device_id = $2 AND cleared_at IS NULL`, r.ID, deviceID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			if err := store.Audit(ctx, tx, tenantID, "device:"+cid, "alert.cleared", detail); err != nil {
				return err
			}
			detail["cleared_by"] = "sample"
			if err := queueWebhook(ctx, tx, tenant, "alert.cleared", detail); err != nil {
				return err
			}
		}
	}
	return nil
}
