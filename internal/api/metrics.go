// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Figures about the fleet: per tenant as JSON for the dashboard, and for
// all tenants in the Prometheus text format for the provider.

func (s *Server) registerMetrics(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/metrics", s.mgmt(s.tenantMetrics))
	mux.HandleFunc("GET /metrics", s.prometheus)
}

// onlineWindow: a device counts as online when it polled within twice the
// tenant's polling interval; one that polled before but not since is
// overdue.
const onlineWindow = `make_interval(secs => 2 * $1)`

func (s *Server) tenantMetrics(m *mgmtCtx) (int, any, error) {
	ctx := m.ctx()
	var total, online, overdue, never, disabled int
	if err := m.tx.QueryRow(ctx, `SELECT count(*),
		count(*) FILTER (WHERE last_poll >= now() - `+onlineWindow+`),
		count(*) FILTER (WHERE last_poll < now() - `+onlineWindow+`),
		count(*) FILTER (WHERE last_poll IS NULL),
		count(*) FILTER (WHERE disabled) FROM devices`, m.tenant.PollingSeconds).
		Scan(&total, &online, &overdue, &never, &disabled); err != nil {
		return 0, nil, err
	}

	rows, err := m.tx.Query(ctx, `SELECT r.id, r.name, r.version, count(*) FROM devices d
		LEFT JOIN releases r ON r.id = d.installed_release_id
		GROUP BY r.id ORDER BY count(*) DESC, r.id`)
	if err != nil {
		return 0, nil, err
	}
	installed := []map[string]any{}
	for rows.Next() {
		var id *int64
		var name, version *string
		var n int
		if err := rows.Scan(&id, &name, &version, &n); err != nil {
			rows.Close()
			return 0, nil, err
		}
		entry := map[string]any{"release": nil, "devices": n}
		if id != nil {
			entry["release"] = map[string]any{"id": *id, "name": *name, "version": *version}
		}
		installed = append(installed, entry)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}

	// Deployments per release: how each release fared.
	rows, err = m.tx.Query(ctx, `SELECT r.id, r.name, r.version,
		count(*) FILTER (WHERE a.status = 'finished'),
		count(*) FILTER (WHERE a.status = 'error'),
		count(*) FILTER (WHERE a.status = 'canceled'),
		count(*) FILTER (WHERE a.status IN ('pending', 'retrieved', 'running', 'canceling'))
		FROM actions a JOIN releases r ON r.id = a.release_id
		GROUP BY r.id ORDER BY r.id DESC LIMIT 50`)
	if err != nil {
		return 0, nil, err
	}
	releases := []map[string]any{}
	deployments := map[string]int{"finished": 0, "error": 0, "canceled": 0, "open": 0}
	for rows.Next() {
		var id int64
		var name, version string
		var finished, failed, canceled, open int
		if err := rows.Scan(&id, &name, &version, &finished, &failed, &canceled, &open); err != nil {
			rows.Close()
			return 0, nil, err
		}
		releases = append(releases, map[string]any{
			"release":  map[string]any{"id": id, "name": name, "version": version},
			"finished": finished, "error": failed, "canceled": canceled, "open": open})
		deployments["finished"] += finished
		deployments["error"] += failed
		deployments["canceled"] += canceled
		deployments["open"] += open
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}

	var storage int64
	if err := m.tx.QueryRow(ctx, `SELECT coalesce(sum(size), 0) FROM
		(SELECT DISTINCT sha256, size FROM artifacts) a`).Scan(&storage); err != nil {
		return 0, nil, err
	}
	var activeRollouts int
	if err := m.tx.QueryRow(ctx, `SELECT count(*) FROM rollouts
		WHERE status IN ('scheduled', 'running', 'paused')`).Scan(&activeRollouts); err != nil {
		return 0, nil, err
	}
	// What wants somebody's attention: deployments that failed in the
	// last day, and device keys that wait to be accepted.
	var failedDay, keysPending int
	if err := m.tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM actions WHERE status = 'error' AND updated_at >= now() - interval '24 hours'),
		(SELECT count(*) FROM enrolments WHERE status = 'pending')`).Scan(&failedDay, &keysPending); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{
		"devices": map[string]int{"total": total, "online": online, "overdue": overdue,
			"never_seen": never, "disabled": disabled},
		"failed_24h":      failedDay,
		"keys_pending":    keysPending,
		"installed":       installed,
		"deployments":     deployments,
		"releases":        releases,
		"active_rollouts": activeRollouts,
		"storage_bytes":   storage,
	}, nil
}

// prometheus answers with figures of all tenants. It needs a provider
// token: Authorization: Bearer <token>.
func (s *Server) prometheus(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticateCaller(r)
	if err == nil && !c.isProvider() {
		err = errf(http.StatusForbidden, "only the provider may read this")
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	var b strings.Builder
	series := func(name, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	label := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace
	ctx := r.Context()
	err = s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t.name, count(d.id),
			count(d.id) FILTER (WHERE d.last_poll >= now() - make_interval(secs => 2 * t.polling_seconds)),
			(SELECT coalesce(sum(size), 0) FROM (SELECT DISTINCT sha256, size FROM artifacts a
				WHERE a.tenant_id = t.id) x)
			FROM tenants t LEFT JOIN devices d ON d.tenant_id = t.id GROUP BY t.id ORDER BY t.name`)
		if err != nil {
			return err
		}
		type tenantRow struct {
			Name            string
			Devices, Online int64
			Storage         int64
		}
		tenants, err := pgx.CollectRows(rows, pgx.RowToStructByPos[tenantRow])
		if err != nil {
			return err
		}
		series("bitstort_devices", "Devices known to the server.")
		for _, t := range tenants {
			fmt.Fprintf(&b, "bitstort_devices{tenant=\"%s\"} %d\n", label(t.Name), t.Devices)
		}
		series("bitstort_devices_online", "Devices that polled within twice the polling interval.")
		for _, t := range tenants {
			fmt.Fprintf(&b, "bitstort_devices_online{tenant=\"%s\"} %d\n", label(t.Name), t.Online)
		}
		series("bitstort_storage_bytes", "Size of the stored artifacts.")
		for _, t := range tenants {
			fmt.Fprintf(&b, "bitstort_storage_bytes{tenant=\"%s\"} %d\n", label(t.Name), t.Storage)
		}

		rows, err = tx.Query(ctx, `SELECT t.name, a.status, count(*) FROM actions a
			JOIN tenants t ON t.id = a.tenant_id GROUP BY t.name, a.status ORDER BY t.name, a.status`)
		if err != nil {
			return err
		}
		defer rows.Close()
		series("bitstort_deployments", "Deployments by state.")
		for rows.Next() {
			var tenant, status string
			var n int64
			if err := rows.Scan(&tenant, &status, &n); err != nil {
				return err
			}
			fmt.Fprintf(&b, "bitstort_deployments{tenant=\"%s\",status=\"%s\"} %d\n", label(tenant), status, n)
		}
		return rows.Err()
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write([]byte(b.String()))
}
