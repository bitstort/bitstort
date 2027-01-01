// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// What each tenant uses of the server, for whoever runs it: devices,
// stored files, and what its devices downloaded. Devices and files are
// counted where they are; downloads are counted here as they happen,
// held in memory and written to tenant_usage by the engine, so that a
// download costs no write of its own. What was counted in the seconds
// before the server is killed is lost.

type usageDelta struct{ bytes, requests int64 }

type usageCounter struct {
	mu      sync.Mutex
	pending map[int64]usageDelta
}

// usageMonths is how many months of downloads the provider is shown, and
// usageKeepMonths how long the days are kept.
const (
	usageMonths     = 12
	usageKeepMonths = 24
)

// countDownload notes what was sent to a device of the tenant.
func (s *Server) countDownload(tenantID, bytes int64) {
	if bytes <= 0 {
		return
	}
	u := &s.usage
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending == nil {
		u.pending = map[int64]usageDelta{}
	}
	d := u.pending[tenantID]
	u.pending[tenantID] = usageDelta{d.bytes + bytes, d.requests + 1}
}

// usageTick writes what was counted since the last time.
func (s *Server) usageTick(ctx context.Context) error {
	u := &s.usage
	u.mu.Lock()
	pending := u.pending
	u.pending = nil
	u.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		for tenant, d := range pending {
			// Through tenants: one that was deleted meanwhile has nothing to count.
			if _, err := tx.Exec(ctx, `INSERT INTO tenant_usage (tenant_id, day, download_bytes, requests)
				SELECT id, (now() AT TIME ZONE 'UTC')::date, $2, $3 FROM tenants WHERE id = $1
				ON CONFLICT (tenant_id, day) DO UPDATE SET
					download_bytes = tenant_usage.download_bytes + EXCLUDED.download_bytes,
					requests = tenant_usage.requests + EXCLUDED.requests`, tenant, d.bytes, d.requests); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// Not written: counted again next time.
		u.mu.Lock()
		if u.pending == nil {
			u.pending = map[int64]usageDelta{}
		}
		for tenant, d := range pending {
			have := u.pending[tenant]
			u.pending[tenant] = usageDelta{have.bytes + d.bytes, have.requests + d.requests}
		}
		u.mu.Unlock()
	}
	return err
}

// serverUsage is the provider's table: a row for each tenant.
func (s *Server) serverUsage(ctx context.Context) (map[string]any, error) {
	if err := s.usageTick(ctx); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	months := make([]string, usageMonths)
	for i := range months {
		months[i] = first.AddDate(0, -i, 0).Format("2006-01")
	}
	type row struct {
		out       map[string]any
		downloads map[string]usageDelta
	}
	rows := map[int64]*row{}
	order := []int64{}
	total := map[string]int64{}
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		tenants, err := tx.Query(ctx, `SELECT t.id, t.name, t.display_name, t.status, t.max_devices, t.max_storage_bytes,
			(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id),
			(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id AND d.last_poll > now() - interval '30 days'),
			(SELECT count(*) FROM releases r WHERE r.tenant_id = t.id),
			(SELECT coalesce(sum(size), 0) FROM (SELECT DISTINCT sha256, size FROM artifacts a WHERE a.tenant_id = t.id) f),
			(SELECT count(*) FROM actions a WHERE a.tenant_id = t.id AND a.status = 'finished' AND a.updated_at >= $1)
			FROM tenants t ORDER BY t.name`, first)
		if err != nil {
			return err
		}
		defer tenants.Close()
		for tenants.Next() {
			var id, devices, seen, releases, storage, installed int64
			var name, display, status string
			var maxDevices, maxStorage *int64
			if err := tenants.Scan(&id, &name, &display, &status, &maxDevices, &maxStorage, &devices, &seen, &releases,
				&storage, &installed); err != nil {
				return err
			}
			rows[id] = &row{downloads: map[string]usageDelta{}, out: map[string]any{
				"tenant": name, "display_name": display, "status": status,
				// Devices, and those that were seen in the last 30 days.
				"devices": devices, "devices_seen_30_days": seen, "max_devices": maxDevices,
				// The uploaded files, each counted once.
				"releases": releases, "storage_bytes": storage, "max_storage_bytes": maxStorage,
				// Deployments that installed, this month.
				"installed_this_month": installed,
			}}
			order = append(order, id)
			total["devices"] += devices
			total["devices_seen_30_days"] += seen
			total["storage_bytes"] += storage
			total["installed_this_month"] += installed
		}
		if err := tenants.Err(); err != nil {
			return err
		}
		tenants.Close()
		used, err := tx.Query(ctx, `SELECT tenant_id, to_char(date_trunc('month', day), 'YYYY-MM'),
			sum(download_bytes)::bigint, sum(requests)::bigint FROM tenant_usage WHERE day >= $1 GROUP BY 1, 2`,
			first.AddDate(0, 1-usageMonths, 0))
		if err != nil {
			return err
		}
		defer used.Close()
		for used.Next() {
			var id int64
			var month string
			var d usageDelta
			if err := used.Scan(&id, &month, &d.bytes, &d.requests); err != nil {
				return err
			}
			if r := rows[id]; r != nil {
				r.downloads[month] = d
			}
		}
		return used.Err()
	})
	if err != nil {
		return nil, err
	}
	list := make([]map[string]any, 0, len(order))
	for _, id := range order {
		r := rows[id]
		// Newest month first, every month of the year, also the empty ones.
		perMonth := make([]map[string]any, len(months))
		for i, m := range months {
			d := r.downloads[m]
			perMonth[i] = map[string]any{"month": m, "download_bytes": d.bytes, "requests": d.requests}
		}
		r.out["download_bytes_this_month"] = r.downloads[months[0]].bytes
		r.out["download_bytes_last_month"] = r.downloads[months[1]].bytes
		r.out["downloads"] = perMonth
		total["download_bytes_this_month"] += r.downloads[months[0]].bytes
		total["download_bytes_last_month"] += r.downloads[months[1]].bytes
		list = append(list, r.out)
	}
	return map[string]any{"month": months[0], "last_month": months[1], "tenants": list, "total": total}, nil
}

// getServerUsage answers the provider with what each tenant uses.
func (s *Server) getServerUsage(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticateCaller(r)
	if err == nil && !c.isProvider() {
		err = errf(http.StatusForbidden, "only the provider may read this")
	}
	var out map[string]any
	if err == nil {
		out, err = s.serverUsage(r.Context())
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
