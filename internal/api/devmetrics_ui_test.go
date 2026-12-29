// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUIMetrics(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "ada@example.com", "role": "admin"})
	tok := e.device("acme", api, "gw1")
	b := e.browser()

	page := b.mustGet("/ui/t/acme/devices/gw1?tab=metrics", "Metrics are switched off for this tenant")
	if !strings.Contains(page, "This device has sent no metrics yet.") {
		t.Fatalf("metrics tab without metrics:\n%s", page)
	}
	// An administrator switches them on in the settings.
	page = b.mustGet("/ui/t/acme/settings", `name="metrics_seconds"`)
	csrf := b.csrf("/ui/t/acme/settings")
	_, body := b.post("/ui/t/acme/do/tenant-edit", url.Values{"csrf": {csrf}, "back": {"/ui/t/acme/settings"},
		"polling_seconds": {"300"}, "metrics_seconds": {"60"}, "metrics_keep_days": {"30"}, "auth_target_token": {"on"}})
	if !strings.Contains(body, `name="metrics_seconds" type="number" min="0" max="86400" value="60"`) {
		t.Fatalf("settings after switching metrics on:\n%s", body)
	}

	// Samples of the last hours, one a minute, put where the server puts them.
	e.want(200, "POST", "/acme/controller/v1/gw1/metrics", tok, map[string]any{"values": map[string]any{"load1": 0.5, "temp_c": 41.5}})
	if os.Getenv("SHOT_DIR") != "" {
		y := time.Now().UTC().AddDate(0, 0, -1).Truncate(24 * time.Hour)
		e.sql(`CREATE TABLE IF NOT EXISTS ` + metricsPartition(y) + ` PARTITION OF device_metrics FOR VALUES FROM ('` +
			y.Format(time.RFC3339) + `') TO ('` + y.AddDate(0, 0, 1).Format(time.RFC3339) + `')`)
		e.sql(`INSERT INTO device_metrics (tenant_id, device_id, at, "values")
			SELECT d.tenant_id, d.id, now() - make_interval(mins => i),
			jsonb_build_object('load1', round((0.6 + 0.4 * sin(i / 40.0) + 0.3 * random())::numeric, 2),
				'temp_c', round((44 + 6 * sin(i / 200.0) + random())::numeric, 1),
				'mem_free_mb', round(210 - i / 20.0 + 8 * random()))
			FROM devices d, generate_series(1, 1380) AS i WHERE d.controller_id = 'gw1' AND (i < 400 OR i > 520)`)
	}
	page = b.mustGet("/ui/t/acme/devices/gw1?tab=metrics", `<svg class="chart"`)
	for _, want := range []string{`<h2>load1 <span class="now">0.5</span></h2>`, `<h2>temp_c <span class="now">41.5</span></h2>`,
		`Each point is one sample.`, `aria-current="true">24 hours</a>`, `Latest sample `} {
		if !strings.Contains(page, want) {
			t.Fatalf("metrics tab: %q not in the page:\n%s", want, page)
		}
	}
	// The one script of every page is the one for the times.
	if strings.Contains(page, "style=") || strings.Count(page, "<script") != 1 {
		t.Fatal("the charts need a style attribute or a script of their own, which the page's policy does not allow")
	}
	// A month is shown by its hours; a time the page does not offer is a day.
	b.mustGet("/ui/t/acme/devices/gw1?tab=metrics&hours=720", `Each point is the mean of an hour`)
	b.mustGet("/ui/t/acme/devices/gw1?tab=metrics&hours=5", `aria-current="true">24 hours</a>`)

	// A rollout with its own conditions on metrics, made with the form.
	e.release("acme", api, "1.0")
	csrf = b.csrf("/ui/t/acme/rollouts")
	rollout := url.Values{"csrf": {csrf}, "name": {"watched"}, "release_id": {"1"}, "steps": {"100"},
		"success_percent": {"100"}, "error_percent": {"10"}, "retries": {"0"}, "type": {"forced"},
		"metric_conditions": {"temp_c above 80, mem_mb below 49.5"}, "metric_fail_percent": {"25"}, "metric_wait_minutes": {"30"}}
	_, body = b.post("/ui/t/acme/do/rollout-create", rollout)
	for _, want := range []string{"watched for 30 minutes", "more than 25 % of the devices that reported have",
		"<code>temp_c above 80</code> or <code>mem_mb below 49.5</code>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("rollout page: %q not in the page:\n%s", want, body)
		}
	}
	if strings.Contains(body, "is being watched") {
		t.Fatal("a rollout that has not started says that a step is watched")
	}
	rollout.Set("metric_conditions", "temp_c too high")
	if _, body = b.post("/ui/t/acme/do/rollout-create", rollout); !strings.Contains(body, "Conditions on metrics are written as") {
		t.Fatalf("a condition that cannot be read:\n%s", body)
	}
	// Without conditions the page says so.
	rollout.Del("metric_conditions")
	if _, body = b.post("/ui/t/acme/do/rollout-create", rollout); !strings.Contains(body, "<dd>not watched</dd>") {
		t.Fatalf("a rollout without conditions:\n%s", body)
	}

	if dir := os.Getenv("SHOT_DIR"); dir != "" {
		css, _ := uiFS.ReadFile("ui/app.css")
		body := strings.Replace(page, `<link rel="stylesheet" href="/ui/static/app.css">`, "<style>"+string(css)+"</style>", 1)
		body = strings.ReplaceAll(body, "/ui/static/logo", dir+"/logo")
		if err := os.WriteFile(dir+"/metrics.html", []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		for name, path := range map[string]string{"rollouts": "/ui/t/acme/rollouts", "rollout": "/ui/t/acme/rollouts/1",
			"settings": "/ui/t/acme/settings"} {
			_, body := b.get(path)
			body = strings.Replace(body, `<link rel="stylesheet" href="/ui/static/app.css">`, "<style>"+string(css)+"</style>", 1)
			body = strings.ReplaceAll(body, "/ui/static/logo", dir+"/logo")
			if err := os.WriteFile(dir+"/"+name+".html", []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}
