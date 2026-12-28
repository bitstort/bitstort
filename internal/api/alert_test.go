// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"bitstort/internal/version"
)

func TestAlerts(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	other := e.tenant("other")
	base := "/api/v1/tenants/acme"
	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 60})
	gw, hmi := e.device("acme", api, "gw1"), e.device("acme", api, "hmi1")
	e.want(200, "PATCH", base+"/devices/gw1", api, map[string]any{"hardware": "gateway"})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "gateways", "hardware": "gateway"})
	// send posts a sample as if the last one was long ago.
	send := func(cid, tok string, values map[string]any) {
		t.Helper()
		e.sql(`UPDATE devices SET metrics_at = NULL WHERE controller_id = $1`, cid)
		e.want(200, "POST", "/acme/controller/v1/"+cid+"/metrics", tok, map[string]any{"values": values})
	}
	open := func(query string) []map[string]any { return e.list(base+"/alerts"+query, api) }

	// What is not a rule is refused.
	for _, bad := range []map[string]any{
		{"metric": "Temp C", "op": "above", "threshold": 80},
		{"metric": "temp_c", "op": "over", "threshold": 80},
		{"metric": "temp_c", "op": "above"},
		{"metric": "temp_c", "op": "above", "threshold": 80, "group": "nosuch"},
	} {
		e.want(400, "POST", base+"/alert-rules", api, bad)
	}
	hot := e.want(201, "POST", base+"/alert-rules", api, map[string]any{"metric": "temp_c", "op": "above", "threshold": 80}).json(t)
	e.want(409, "POST", base+"/alert-rules", api, map[string]any{"metric": "temp_c", "op": "above", "threshold": 80})
	e.want(201, "POST", base+"/alert-rules", api, map[string]any{"metric": "mem_free_mb", "op": "below", "threshold": 50,
		"group": "gateways"})

	// Within the limit, and at the limit: no alert.
	send("gw1", gw, map[string]any{"temp_c": 80, "mem_free_mb": 50})
	if a := open(""); len(a) != 0 {
		t.Fatalf("alerts for values at the limit: %v", a)
	}
	// Beyond it: one alert per rule and device, however many samples.
	send("gw1", gw, map[string]any{"temp_c": 85.5, "mem_free_mb": 20})
	send("gw1", gw, map[string]any{"temp_c": 91, "mem_free_mb": 20})
	// The rule for memory is for gateways only; hmi1 is none.
	send("hmi1", hmi, map[string]any{"temp_c": 20, "mem_free_mb": 5})
	a := open("")
	if len(a) != 2 {
		t.Fatalf("%d open alerts, want 2: %v", len(a), a)
	}
	var temp map[string]any
	for _, x := range a {
		if x["controller_id"] != "gw1" {
			t.Fatalf("an alert for %v", x["controller_id"])
		}
		if x["metric"] == "temp_c" {
			temp = x
		}
	}
	if temp == nil || temp["value"] != float64(91) || temp["op"] != "above" || temp["threshold"] != float64(80) ||
		temp["cleared_at"] != nil || temp["rule_id"] != hot["id"] {
		t.Fatalf("the alert for the temperature: %v", temp)
	}
	if len(open("?device=hmi1")) != 0 || len(open("?device=gw1")) != 2 {
		t.Fatal("alerts by device")
	}
	if m := e.want(200, "GET", base+"/metrics", api, nil).json(t); m["alerts_open"] != float64(2) {
		t.Fatalf("figures: alerts_open %v", m["alerts_open"])
	}
	rules := e.list(base+"/alert-rules", api)
	if len(rules) != 2 || rules[0]["metric"] != "mem_free_mb" || rules[0]["group"] != "gateways" || rules[0]["open_alerts"] != float64(1) {
		t.Fatalf("rules: %v", rules)
	}
	events := func(event string) (n int) {
		for _, ev := range e.list(base+"/audit", api) {
			if ev["event"] == event {
				n++
			}
		}
		return n
	}
	if events("alert.raised") != 2 || events("alert.cleared") != 0 {
		t.Fatalf("audit: %d raised, %d cleared", events("alert.raised"), events("alert.cleared"))
	}

	// Another tenant sees none of it, and its devices are not held against these rules.
	if len(e.list("/api/v1/tenants/other/alerts", other)) != 0 || len(e.list("/api/v1/tenants/other/alert-rules", other)) != 0 {
		t.Fatal("the other tenant sees alerts or rules")
	}
	e.want(404, "POST", "/api/v1/tenants/other/alerts/"+jsonNumber(temp["id"].(float64))+"/clear", other, nil)

	// A sample within the limit clears the alert; one without the metric does not.
	send("gw1", gw, map[string]any{"load1": 1})
	if len(open("")) != 2 {
		t.Fatal("a sample without the metric cleared an alert")
	}
	send("gw1", gw, map[string]any{"temp_c": 60, "mem_free_mb": 20})
	a = open("")
	if len(a) != 1 || a[0]["metric"] != "mem_free_mb" {
		t.Fatalf("after the temperature fell: %v", a)
	}
	all := open("?state=all")
	if len(all) != 2 || all[1]["metric"] != "temp_c" || all[1]["cleared_at"] == nil || all[1]["cleared_by"] != "sample" {
		t.Fatalf("all alerts: %v", all)
	}
	if events("alert.cleared") != 1 {
		t.Fatalf("audit: %d cleared", events("alert.cleared"))
	}
	// Beyond the limit once more: a new alert.
	send("gw1", gw, map[string]any{"temp_c": 99})
	if len(open("")) != 2 || len(open("?state=all")) != 3 {
		t.Fatal("no new alert after a cleared one")
	}

	// Somebody clears an alert; the next sample beyond the limit raises a new one.
	mem := a[0]
	e.want(200, "POST", base+"/alerts/"+jsonNumber(mem["id"].(float64))+"/clear", api, nil)
	e.want(404, "POST", base+"/alerts/"+jsonNumber(mem["id"].(float64))+"/clear", api, nil)
	if len(open("")) != 1 {
		t.Fatal("the alert was not cleared")
	}
	// A device that leaves the group has its alert of the group's rule cleared by its next sample.
	send("gw1", gw, map[string]any{"mem_free_mb": 20})
	if len(open("")) != 2 {
		t.Fatal("no alert for the memory again")
	}
	e.want(200, "PATCH", base+"/devices/gw1", api, map[string]any{"hardware": "other"})
	send("gw1", gw, map[string]any{"mem_free_mb": 20})
	if a := open(""); len(a) != 1 || a[0]["metric"] != "temp_c" {
		t.Fatalf("after the device left the group: %v", a)
	}

	// The Prometheus export counts the open alerts, and names the values when asked.
	prom := string(e.want(200, "GET", "/metrics", "Bearer "+e.provider, nil).body)
	if !strings.Contains(prom, `bitstort_alerts_open{tenant="acme"} 1`) || !strings.Contains(prom, `bitstort_alerts_open{tenant="other"} 0`) ||
		!strings.Contains(prom, `bitstort_devices_reporting{tenant="acme"} 2`) || strings.Contains(prom, "bitstort_device_metric") {
		t.Fatalf("Prometheus export:\n%s", prom)
	}
	prom = string(e.want(200, "GET", "/metrics?device_metrics=1", "Bearer "+e.provider, nil).body)
	if !strings.Contains(prom, `bitstort_device_metric{tenant="acme",device="gw1",name="mem_free_mb"} 20`) ||
		!strings.Contains(prom, `bitstort_device_metric{tenant="acme",device="hmi1",name="temp_c"} 20`) {
		t.Fatalf("Prometheus export with the values of devices:\n%s", prom)
	}
	// A device that stopped reporting is not exported with its old values.
	e.sql(`UPDATE devices SET metrics_at = now() - interval '1 hour' WHERE controller_id = 'hmi1'`)
	prom = string(e.want(200, "GET", "/metrics?device_metrics=1", "Bearer "+e.provider, nil).body)
	if strings.Contains(prom, `device="hmi1"`) || !strings.Contains(prom, `bitstort_devices_reporting{tenant="acme"} 1`) {
		t.Fatalf("Prometheus export with a silent device:\n%s", prom)
	}

	// A rule takes its alerts with it; so does a group its rules.
	e.want(204, "DELETE", base+"/alert-rules/"+jsonNumber(hot["id"].(float64)), api, nil)
	e.want(404, "DELETE", base+"/alert-rules/"+jsonNumber(hot["id"].(float64)), api, nil)
	if len(open("?state=all")) != 2 || len(open("")) != 0 {
		t.Fatalf("alerts after deleting the rule: %v", open("?state=all"))
	}
	e.want(204, "DELETE", base+"/groups/gateways", api, nil)
	if len(e.list(base+"/alert-rules", api)) != 0 {
		t.Fatal("the rule outlived its group")
	}
}

func TestUIAlerts(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "ada@example.com", "role": "admin"})
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"metrics_seconds": 60})
	tok := e.device("acme", api, "gw1")
	b := e.browser()

	page := b.mustGet("/ui/t/acme/alerts", "No rule yet.")
	// Every page says which Bitstort this is; a visitor who is not logged in is not told.
	if want := `<span class="version">Bitstort ` + version.String() + `</span>`; !strings.Contains(page, want) {
		t.Fatalf("%q not in the page:\n%s", want, page)
	}
	resp, err := http.Get(e.srv.URL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	landing, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(landing), "Bitstort") || strings.Contains(string(landing), version.String()) {
		t.Fatalf("the landing page tells a visitor the version, or is not the landing page:\n%s", landing)
	}
	if !strings.Contains(page, "No open alert.") || !strings.Contains(page, `href="/ui/t/acme/alerts" aria-current="page">Alerts</a>`) {
		t.Fatalf("alerts page without rules:\n%s", page)
	}
	csrf := b.csrf("/ui/t/acme/alerts")
	form := func(action string, v url.Values) string {
		v.Set("csrf", csrf)
		v.Set("back", "/ui/t/acme/alerts")
		_, body := b.post("/ui/t/acme/do/"+action, v)
		return body
	}
	if body := form("alert-rule-create", url.Values{"metric": {"temp_c"}, "op": {"above"}, "threshold": {"hot"}}); !strings.Contains(body, "The limit must be a number.") {
		t.Fatalf("a rule without a number:\n%s", body)
	}
	if body := form("alert-rule-create", url.Values{"metric": {"temp_c"}, "op": {"above"}, "threshold": {"80"}}); !strings.Contains(body, "Rule created.") ||
		!strings.Contains(body, "<td>above 80</td>") {
		t.Fatalf("creating a rule:\n%s", body)
	}
	e.want(200, "POST", "/acme/controller/v1/gw1/metrics", tok, map[string]any{"values": map[string]any{"temp_c": 92.5}})

	page = b.mustGet("/ui/t/acme/alerts", `<td class="num bad">92.5</td>`)
	if dir := os.Getenv("SHOT_DIR"); dir != "" {
		css, _ := uiFS.ReadFile("ui/app.css")
		for name, path := range map[string]string{"alerts": "/ui/t/acme/alerts", "overview-alerts": "/ui/t/acme/"} {
			_, body := b.get(path)
			body = strings.Replace(body, `<link rel="stylesheet" href="/ui/static/app.css">`, "<style>"+string(css)+"</style>", 1)
			body = strings.ReplaceAll(body, "/ui/static/logo", dir+"/logo")
			if err := os.WriteFile(dir+"/"+name+".html", []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	b.mustGet("/ui/t/acme/", `<b>1</b><span>open alerts</span>`)
	b.mustGet("/ui/t/acme/", `<h2>Open alerts`)
	page = b.mustGet("/ui/t/acme/devices/gw1", `>1 alert</a>`)
	b.mustGet("/ui/t/acme/devices/gw1?tab=metrics", `<td>temp_c above 80</td><td class="num bad">92.5</td>`)

	id := jsonNumber(e.list("/api/v1/tenants/acme/alerts", api)[0]["id"].(float64))
	if body := form("alert-clear", url.Values{"alert": {id}}); !strings.Contains(body, "Alert cleared.") || !strings.Contains(body, "No open alert.") ||
		!strings.Contains(body, "<h2>Cleared lately</h2>") || !strings.Contains(body, "ada@example.com") {
		t.Fatalf("clearing an alert:\n%s", body)
	}
	if page := b.mustGet("/ui/t/acme/devices/gw1", `<h1>gw1`); strings.Contains(page, "alert</a>") {
		t.Fatal("the device still shows an alert")
	}
	rule := jsonNumber(e.list("/api/v1/tenants/acme/alert-rules", api)[0]["id"].(float64))
	if body := form("alert-rule-delete", url.Values{"rule": {rule}}); !strings.Contains(body, "Rule deleted.") || !strings.Contains(body, "No rule yet.") {
		t.Fatalf("deleting a rule:\n%s", body)
	}
	_ = page
}
