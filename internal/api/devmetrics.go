// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Metrics of devices: numbers a device reports about itself, such as its
// load, free memory or a temperature. A device sends a sample over the
// native protocol or posts it to the server; both end in storeMetrics.
//
// Every sample is kept for metricsRawDays, in one partition per day. Per
// hour the smallest, the largest and the mean value are kept for as long
// as the tenant says. The latest sample is on the device itself.

const (
	metricsRawDays   = 7
	metricsMaxValues = 32
	// A chart of single samples has at most this many of them; a longer
	// time is shown by its hours.
	metricsMaxPoints = 2000
)

var metricNameRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,39}$`)

func (s *Server) registerDeviceMetrics(mux *http.ServeMux) {
	mux.HandleFunc("POST /{tenant}/controller/v1/{cid}/metrics", s.ddi(s.ddiMetrics))
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/devices/{cid}/metrics", s.mgmt(s.getDeviceMetrics))
}

// ddiMetrics takes a sample from a device, or from a program on it that
// has the device's login: {"values": {"load1": 0.4, "mem_free_mb": 212}}.
// The answer says how long to wait before the next one.
func (s *Server) ddiMetrics(c *ddiCtx) (int, any, error) {
	var in struct {
		Values map[string]float64 `json:"values"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(c.w, c.r.Body, 16<<10))
	if err := dec.Decode(&in); err != nil {
		return 0, nil, errf(http.StatusBadRequest, "the body must be {\"values\": {NAME: NUMBER, ...}}")
	}
	if err := s.storeMetrics(c.ctx(), c.tx, c.tenant, c.dev.ID, in.Values); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"interval": c.tenant.MetricsSeconds}, nil
}

// storeMetrics keeps one sample of a device. The time of a sample is
// when it arrived: the clock of a device is not relied on.
func (s *Server) storeMetrics(ctx context.Context, tx pgx.Tx, tenant store.Tenant, deviceID int64,
	values map[string]float64) error {
	if tenant.MetricsSeconds == 0 {
		return errf(http.StatusForbidden, "metrics are switched off for this tenant")
	}
	if len(values) == 0 || len(values) > metricsMaxValues {
		return errf(http.StatusBadRequest, fmt.Sprintf("a sample has 1 to %d values", metricsMaxValues))
	}
	names := make([]string, 0, len(values))
	for name, v := range values {
		if !metricNameRE.MatchString(name) {
			return errf(http.StatusBadRequest,
				"the name of a value is 1 to 40 characters of a-z 0-9 _ . and starts with a letter")
		}
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return errf(http.StatusBadRequest, "a value must be a number")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	numbers := make([]float64, len(names))
	for i, name := range names {
		numbers[i] = values[name]
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return err
	}
	if err := s.metricsPartitions(ctx, false); err != nil {
		return err
	}
	// A device that sends more often than asked is not listened to: the
	// first sample of half an interval counts.
	tag, err := tx.Exec(ctx, `UPDATE devices SET metrics = $2, metrics_at = now() WHERE id = $1
		AND (metrics_at IS NULL OR metrics_at <= now() - make_interval(secs => $3::float8 / 2))`,
		deviceID, raw, tenant.MetricsSeconds)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errf(http.StatusTooManyRequests, "too soon after the last sample")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_metrics (tenant_id, device_id, "values") VALUES ($1, $2, $3)`,
		tenant.ID, deviceID, raw); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO device_metrics_hourly (tenant_id, device_id, hour, name, min, max, sum, n)
		SELECT $1, $2, date_trunc('hour', now(), 'UTC'), u.name, u.v, u.v, u.v, 1
		FROM unnest($3::text[], $4::float8[]) AS u(name, v)
		ON CONFLICT (device_id, hour, name) DO UPDATE SET
			min = least(device_metrics_hourly.min, excluded.min),
			max = greatest(device_metrics_hourly.max, excluded.max),
			sum = device_metrics_hourly.sum + excluded.sum, n = device_metrics_hourly.n + 1`,
		tenant.ID, deviceID, names, numbers)
	if err != nil {
		return err
	}
	return checkAlerts(ctx, tx, tenant, deviceID, values, names)
}

func metricsPartition(day time.Time) string { return "device_metrics_" + day.Format("20060102") }

// metricsPartitions makes the partitions for today and the two days after
// it, and with clean also removes what is too old: the partitions of
// samples, and the hourly figures each tenant no longer wants. It does
// its work once a day, or when clean asks for it.
func (s *Server) metricsPartitions(ctx context.Context, clean bool) error {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	if !clean && s.metricsDay.Load() == today.Unix() {
		return nil
	}
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		// One server at a time.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(726013)`); err != nil {
			return err
		}
		for i := 0; i < 3; i++ {
			day := today.AddDate(0, 0, i)
			name := metricsPartition(day)
			if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF device_metrics
				FOR VALUES FROM ('%s') TO ('%s')`, name, day.Format(time.RFC3339),
				day.AddDate(0, 0, 1).Format(time.RFC3339))); err != nil {
				return err
			}
			// Nobody reads a partition by itself; should somebody try,
			// no row is shown.
			if _, err := tx.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s ENABLE ROW LEVEL SECURITY`, name)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s FORCE ROW LEVEL SECURITY`, name)); err != nil {
				return err
			}
		}
		if !clean {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
			WHERE i.inhparent = 'device_metrics'::regclass`)
		if err != nil {
			return err
		}
		parts, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		oldest := metricsPartition(today.AddDate(0, 0, -metricsRawDays))
		for _, name := range parts {
			if regexp.MustCompile(`^device_metrics_[0-9]{8}$`).MatchString(name) && name < oldest {
				if _, err := tx.Exec(ctx, `DROP TABLE `+name); err != nil {
					return err
				}
			}
		}
		if _, err = tx.Exec(ctx, `DELETE FROM device_metrics_hourly h USING tenants t
			WHERE t.id = h.tenant_id AND h.hour < now() - make_interval(days => t.metrics_keep_days)`); err != nil {
			return err
		}
		// Messages of the alert webhook that were dealt with a week ago.
		if _, err = tx.Exec(ctx, `DELETE FROM webhook_deliveries WHERE done_at < now() - interval '7 days'`); err != nil {
			return err
		}
		// What tenants downloaded, day by day, two years back.
		_, err = tx.Exec(ctx, `DELETE FROM tenant_usage WHERE day < now() - make_interval(months => $1)`, usageKeepMonths)
		return err
	})
	if err == nil {
		s.metricsDay.Store(today.Unix())
	}
	return err
}

// metricsTick does the cleaning once an hour; RolloutTick calls it.
func (s *Server) metricsTick(ctx context.Context) error {
	hour := time.Now().Unix() / 3600
	if s.metricsCleaned.Load() == hour {
		return nil
	}
	if err := s.metricsPartitions(ctx, true); err != nil {
		return err
	}
	s.metricsCleaned.Store(hour)
	return nil
}

// metricPoint is one point of a series: a sample, or an hour with the
// smallest, the mean and the largest value of its samples.
type metricPoint struct {
	At    time.Time `json:"at"`
	Value float64   `json:"value"`
	Min   *float64  `json:"min,omitempty"`
	Max   *float64  `json:"max,omitempty"`
}

type deviceMetrics struct {
	Interval   int                      `json:"interval"`
	Latest     json.RawMessage          `json:"latest"`
	LatestAt   *time.Time               `json:"latest_at"`
	Hours      int                      `json:"hours"`
	From       time.Time                `json:"from"`
	To         time.Time                `json:"to"`
	Resolution string                   `json:"resolution"`
	Series     map[string][]metricPoint `json:"series"`
}

// getDeviceMetrics gives the metrics of a device over the last ?hours=
// (24 if not said, at most a year), all of them or the one of ?name=.
// A short time is given by its samples, a long one by its hours.
func (s *Server) getDeviceMetrics(m *mgmtCtx) (int, any, error) {
	out, err := s.deviceMetrics(m)
	return http.StatusOK, out, err
}

func (s *Server) deviceMetrics(m *mgmtCtx) (*deviceMetrics, error) {
	ctx, q := m.ctx(), m.r.URL.Query()
	hours := 24
	if v := q.Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 8760 {
			return nil, errf(http.StatusBadRequest, "hours is 1 to 8760")
		}
		hours = n
	}
	only := q.Get("name")
	if only != "" && !metricNameRE.MatchString(only) {
		return nil, errf(http.StatusBadRequest, "no such name")
	}
	out := &deviceMetrics{Interval: m.tenant.MetricsSeconds, Hours: hours, Series: map[string][]metricPoint{}}
	var id int64
	var latest []byte
	err := m.tx.QueryRow(ctx, `SELECT id, metrics, metrics_at, now() FROM devices WHERE controller_id = $1`,
		m.r.PathValue("cid")).Scan(&id, &latest, &out.LatestAt, &out.To)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	out.Latest = latest
	out.From = out.To.Add(-time.Duration(hours) * time.Hour)

	step := m.tenant.MetricsSeconds
	if step == 0 {
		step = 60
	}
	if hours <= 24*(metricsRawDays-1) && hours*3600/step <= metricsMaxPoints {
		out.Resolution = "sample"
		rows, err := m.tx.Query(ctx, `SELECT at, "values" FROM device_metrics
			WHERE device_id = $1 AND at >= $2 ORDER BY at`, id, out.From)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var at time.Time
			var raw []byte
			if err := rows.Scan(&at, &raw); err != nil {
				return nil, err
			}
			var values map[string]float64
			if err := json.Unmarshal(raw, &values); err != nil {
				return nil, err
			}
			for name, v := range values {
				if only == "" || only == name {
					out.Series[name] = append(out.Series[name], metricPoint{At: at, Value: v})
				}
			}
		}
		return out, rows.Err()
	}
	out.Resolution = "hour"
	rows, err := m.tx.Query(ctx, `SELECT hour, name, min, max, sum / n FROM device_metrics_hourly
		WHERE device_id = $1 AND hour >= date_trunc('hour', $2::timestamptz, 'UTC') AND ($3 = '' OR name = $3)
		ORDER BY hour`, id, out.From, only)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p metricPoint
		var name string
		var lo, hi float64
		if err := rows.Scan(&p.At, &name, &lo, &hi, &p.Value); err != nil {
			return nil, err
		}
		p.Min, p.Max = &lo, &hi
		out.Series[name] = append(out.Series[name], p)
	}
	return out, rows.Err()
}
