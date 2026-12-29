// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
)

func TestDeviceMetrics(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	other := e.tenant("other")
	base := "/api/v1/tenants/acme"
	tok := e.device("acme", api, "gw1")
	e.device("other", other, "gw1")
	post := "/acme/controller/v1/gw1/metrics"
	sample := map[string]any{"values": map[string]any{"load1": 0.5, "temp_c": 41}}

	// Off unless the tenant asks for metrics.
	e.want(403, "POST", post, tok, sample)
	e.want(400, "PATCH", base, api, map[string]any{"metrics_seconds": 5})
	e.want(400, "PATCH", base, api, map[string]any{"metrics_keep_days": 0})
	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 60, "metrics_keep_days": 30})
	if s := e.want(200, "GET", base, api, nil).json(t); s["metrics_seconds"] != float64(60) || s["metrics_keep_days"] != float64(30) {
		t.Fatalf("settings: %v", s)
	}

	// What is not a sample is refused.
	e.want(400, "POST", post, tok, map[string]any{"values": map[string]any{}})
	e.want(400, "POST", post, tok, map[string]any{"values": map[string]any{"Load 1": 1}})
	e.want(400, "POST", post, tok, map[string]any{"values": map[string]any{"load1": "high"}})
	many := map[string]any{}
	for i := 0; i < 33; i++ {
		many["v"+strings.Repeat("x", i)] = i
	}
	e.want(400, "POST", post, tok, map[string]any{"values": many})
	e.want(401, "POST", post, "TargetToken wrong", sample)

	if r := e.want(200, "POST", post, tok, sample).json(t); r["interval"] != float64(60) {
		t.Fatalf("answer to a sample: %v", r)
	}
	// A second one right away is too soon.
	e.want(429, "POST", post, tok, sample)

	d := e.want(200, "GET", base+"/devices/gw1", api, nil).json(t)
	if m, _ := d["metrics"].(map[string]any); m["load1"] != 0.5 || m["temp_c"] != float64(41) || d["metrics_at"] == nil {
		t.Fatalf("latest metrics on the device: %v at %v", d["metrics"], d["metrics_at"])
	}

	// Earlier samples, put where the server would have put them.
	e.sql(`UPDATE devices SET metrics_at = now() - interval '1 hour' WHERE controller_id = 'gw1'
		AND tenant_id = (SELECT id FROM tenants WHERE name = 'acme')`)
	e.want(200, "POST", post, tok, map[string]any{"values": map[string]any{"load1": 1.5}})
	m := e.want(200, "GET", base+"/devices/gw1/metrics", api, nil).json(t)
	series, _ := m["series"].(map[string]any)
	if m["resolution"] != "sample" || m["interval"] != float64(60) || len(series["load1"].([]any)) != 2 ||
		len(series["temp_c"].([]any)) != 1 {
		t.Fatalf("metrics of a day: %v", m)
	}
	if p := series["load1"].([]any)[1].(map[string]any); p["value"] != 1.5 || p["min"] != nil {
		t.Fatalf("a sample: %v", p)
	}
	m = e.want(200, "GET", base+"/devices/gw1/metrics?name=temp_c", api, nil).json(t)
	if s, _ := m["series"].(map[string]any); len(s) != 1 || s["temp_c"] == nil {
		t.Fatalf("one metric: %v", m["series"])
	}

	// A long time is given by its hours: smallest, mean, largest.
	m = e.want(200, "GET", base+"/devices/gw1/metrics?hours=720", api, nil).json(t)
	series, _ = m["series"].(map[string]any)
	if m["resolution"] != "hour" || len(series["load1"].([]any)) != 1 {
		t.Fatalf("metrics of a month: %v", m)
	}
	if p := series["load1"].([]any)[0].(map[string]any); p["value"] != 1.0 || p["min"] != 0.5 || p["max"] != 1.5 {
		t.Fatalf("an hour: %v", p)
	}
	m = e.want(200, "GET", base+"/devices/gw1/metrics?hours=720&name=temp_c", api, nil).json(t)
	if s, _ := m["series"].(map[string]any); len(s) != 1 || s["temp_c"] == nil {
		t.Fatalf("one metric by its hours: %v", m["series"])
	}
	e.want(400, "GET", base+"/devices/gw1/metrics?hours=0", api, nil)
	e.want(404, "GET", base+"/devices/nosuch/metrics", api, nil)

	// Another tenant sees nothing of it.
	m = e.want(200, "GET", "/api/v1/tenants/other/devices/gw1/metrics?hours=720", other, nil).json(t)
	if s, _ := m["series"].(map[string]any); len(s) != 0 || m["latest_at"] != nil {
		t.Fatalf("the other tenant's device has metrics: %v", m)
	}
	e.want(404, "GET", base+"/devices/gw1/metrics", other, nil)

	// Old samples go with their day, old hours when the tenant's time is over.
	old := time.Now().UTC().AddDate(0, 0, -10).Truncate(24 * time.Hour)
	e.sql(`CREATE TABLE ` + metricsPartition(old) + ` PARTITION OF device_metrics FOR VALUES FROM ('` +
		old.Format(time.RFC3339) + `') TO ('` + old.AddDate(0, 0, 1).Format(time.RFC3339) + `')`)
	e.sql(`INSERT INTO device_metrics (tenant_id, device_id, at, "values")
		SELECT tenant_id, id, $1, '{"load1": 9}' FROM devices WHERE controller_id = 'gw1'`, old.Add(time.Hour))
	e.sql(`INSERT INTO device_metrics_hourly (tenant_id, device_id, hour, name, min, max, sum, n)
		SELECT d.tenant_id, d.id, h, 'load1', 9, 9, 9, 1 FROM devices d JOIN tenants t ON t.id = d.tenant_id,
		(VALUES (now() - interval '20 days'), (now() - interval '40 days')) AS v(h)
		WHERE d.controller_id = 'gw1' AND t.name = 'acme'`)
	count := func(query string) (n int) {
		e.sqlRow(query, &n)
		return n
	}
	if n := count(`SELECT count(*) FROM device_metrics`); n != 4 {
		t.Fatalf("%d samples before the cleaning", n)
	}
	e.api.metricsCleaned.Store(0)
	e.tick()
	if n, fresh := count(`SELECT count(*) FROM device_metrics`),
		count(`SELECT count(*) FROM device_metrics WHERE at > now() - interval '1 day'`); n != 2 || fresh != 2 {
		t.Fatalf("%d samples after the cleaning, %d of them of today; want the 2 of today", n, fresh)
	}
	if n := count(`SELECT count(*) FROM device_metrics_hourly WHERE name = 'load1'`); n != 2 {
		t.Fatalf("%d hours of load1 after the cleaning, want 2: this hour and the one of 20 days ago", n)
	}

	// The samples of a deleted device are not shown as those of another.
	e.want(204, "DELETE", base+"/devices/gw1", api, nil)
	e.device("acme", api, "gw1")
	m = e.want(200, "GET", base+"/devices/gw1/metrics", api, nil).json(t)
	if s, _ := m["series"].(map[string]any); len(s) != 0 {
		t.Fatalf("a new device with the name of a deleted one has its metrics: %v", s)
	}
}

func TestDeviceMetricsNative(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	tok := e.device("acme", api, "gw1")
	d, welcome := e.connect("acme", "gw1", tok, nil)
	if _, has := welcome["metrics"]; has {
		t.Fatalf("metrics are off, but the welcome asks for them: %v", welcome)
	}
	// Not wanted: dropped, and the connection stays.
	d.send(map[string]any{"type": "metrics", "values": map[string]any{"load1": 1}})
	d.send(map[string]any{"type": "attributes", "attributes": map[string]string{"site": "a"}})
	e.eventually(func() bool {
		dev := e.want(200, "GET", base+"/devices/gw1", api, nil).json(t)
		a, _ := dev["attributes"].(map[string]any)
		return a["site"] == "a" && dev["metrics_at"] == nil
	})
	d.ws.CloseNow()

	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 30})
	d, welcome = e.connect("acme", "gw1", tok, nil)
	if welcome["metrics"] != float64(30) {
		t.Fatalf("welcome: %v", welcome)
	}
	d.send(map[string]any{"type": "metrics", "values": map[string]any{"load1": 0.25, "mem_free_mb": 212}})
	// Too soon: dropped as well.
	d.send(map[string]any{"type": "metrics", "values": map[string]any{"load1": 7}})
	d.send(map[string]any{"type": "attributes", "attributes": map[string]string{"site": "b"}})
	e.eventually(func() bool {
		dev := e.want(200, "GET", base+"/devices/gw1", api, nil).json(t)
		a, _ := dev["attributes"].(map[string]any)
		return a["site"] == "b"
	})
	m := e.want(200, "GET", base+"/devices/gw1/metrics", api, nil).json(t)
	series, _ := m["series"].(map[string]any)
	latest, _ := m["latest"].(map[string]any)
	if len(series["load1"].([]any)) != 1 || latest["load1"] != 0.25 || latest["mem_free_mb"] != float64(212) {
		t.Fatalf("metrics over the native protocol: %v", m)
	}
}

func TestMetricCharts(t *testing.T) {
	from := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	at := func(min int) time.Time { return from.Add(time.Duration(min) * time.Minute) }
	dm := &deviceMetrics{Interval: 60, Resolution: "sample", From: from, To: at(60), Latest: []byte(`{"load1": 2}`),
		Series: map[string][]metricPoint{"load1": {{At: at(1), Value: 1}, {At: at(2), Value: 3}, {At: at(30), Value: 2}}}}
	c := metricCharts(dm)
	if len(c) != 1 || c[0].Name != "load1" || c[0].Latest != "2" || c[0].Min != "1" || c[0].Avg != "2" || c[0].Max != "3" {
		t.Fatalf("chart: %+v", c)
	}
	svg := string(c[0].SVG)
	// Two samples a minute apart are joined; the one after a silence stands alone.
	if strings.Count(svg, "<polyline") != 1 || strings.Count(svg, "<circle") != 1 || strings.Contains(svg, "<polygon") {
		t.Fatalf("chart of samples with a gap:\n%s", svg)
	}
	lo, hi := 0.5, 4.0
	dm = &deviceMetrics{Resolution: "hour", From: from, To: at(180),
		Series: map[string][]metricPoint{"t": {{At: at(0), Value: 1, Min: &lo, Max: &hi}, {At: at(60), Value: 2, Min: &lo, Max: &hi}}}}
	c = metricCharts(dm)
	if svg := string(c[0].SVG); !strings.Contains(svg, "<polygon") || c[0].Min != "0.5" || c[0].Max != "4" || c[0].Latest != "—" {
		t.Fatalf("chart of hours: %+v", c)
	}
	for v, want := range map[float64]string{0: "0", 0.256: "0.26", 41: "41", 1234.5: "1234", -3.10: "-3.1", 2.5e10: "2.5e+10"} {
		if got := metricNumber(v); got != want {
			t.Errorf("metricNumber(%v) = %q, want %q", v, got, want)
		}
	}
}

// sqlRow reads one row as the provider.
func (e *env) sqlRow(query string, dest ...any) {
	e.t.Helper()
	err := e.st.InProvider(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), query).Scan(dest...)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// eventually waits until ok says yes.
func (e *env) eventually(ok func() bool) {
	e.t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	e.t.Fatal("it did not happen")
}

// A connected device was told the interval of its metrics when it
// connected: a change of it closes the tenant's connections, so that the
// devices come again and hear the new one.
func TestMetricsIntervalChangeReconnects(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	other := e.tenant("other")
	tok := e.device("acme", api, "gw1")
	otherTok := e.device("other", other, "gw1")

	d, welcome := e.connect("acme", "gw1", tok, nil)
	if _, on := welcome["metrics"]; on {
		t.Fatalf("metrics are off, the welcome says %v", welcome)
	}
	od, _ := e.connect("other", "gw1", otherTok, nil)

	// How many devices of a tenant the server holds a connection of, a
	// moment later: a signal needs that long to arrive.
	connected := func(tenant string) int {
		time.Sleep(300 * time.Millisecond)
		e.api.hub.mu.Lock()
		defer e.api.hub.mu.Unlock()
		n := 0
		for _, c := range e.api.hub.conns {
			if c.tenant.Name == tenant {
				n++
			}
		}
		return n
	}
	// It keeps reading, as a device does: a close is answered at once.
	go od.ws.Read(context.Background())

	// A change of something else leaves the connections alone.
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"display_name": "Acme"})
	if connected("acme") != 1 {
		t.Fatal("closed after a change of the name")
	}

	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"metrics_seconds": 60})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := d.ws.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusServiceRestart {
		t.Fatalf("after the change the connection should be closed for a restart, got %v", err)
	}
	if connected("acme") != 0 || connected("other") != 1 {
		t.Fatalf("connections after the change: acme %d, other %d, want 0 and 1", connected("acme"), connected("other"))
	}

	// The device comes again and hears the interval.
	d, welcome = e.connect("acme", "gw1", tok, nil)
	if welcome["metrics"] != float64(60) {
		t.Fatalf("welcome after the change: %v", welcome)
	}
	// It keeps reading, as a device does: a close is answered at once.
	go d.ws.Read(context.Background())

	// The same value again is no change.
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"metrics_seconds": 60})
	if connected("acme") != 1 {
		t.Fatal("closed though the interval did not change")
	}

	// Switching the metrics off reaches the devices as well.
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"metrics_seconds": 0})
	if connected("acme") != 0 {
		t.Fatal("still connected after the metrics were switched off")
	}
}
