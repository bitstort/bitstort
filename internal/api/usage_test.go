// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"
)

func TestServerUsage(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	admin := e.tenant("acme")
	other := e.tenant("other")
	provider := "Bearer " + e.provider
	rel, swu := e.release("acme", admin, "1.0")
	token := e.device("acme", admin, "dev1")
	e.device("acme", admin, "dev2")
	e.device("other", other, "elsewhere")
	e.want(200, "PATCH", "/api/v1/tenants/acme", provider, map[string]any{"max_devices": 10, "max_storage_bytes": 1 << 30})
	e.deploy("acme", admin, "dev1", rel)

	// The device downloads the file, then a part of it again.
	e.want(200, "GET", "/acme/controller/v1/dev1", token, nil)
	l := links(t, e.want(200, "GET", "/acme/controller/v1/dev1", token, nil).json(t))
	dep := e.want(200, "GET", l["deploymentBase"], token, nil).json(t)
	artifact := dep["deployment"].(map[string]any)["chunks"].([]any)[0].(map[string]any)["artifacts"].([]any)[0].(map[string]any)
	href := artifact["_links"].(map[string]any)["download-http"].(map[string]any)["href"].(string)
	e.want(200, "GET", href, "", nil)
	if got := e.want(206, "GET", href, "", nil, "Range", "bytes=0-99"); len(got.body) != 100 {
		t.Fatalf("a part of the file: %d bytes", len(got.body))
	}
	e.complete("acme", "dev1", token, "success")

	// Only the provider reads the figures.
	e.want(401, "GET", "/api/v1/usage", "", nil)
	e.want(403, "GET", "/api/v1/usage", admin, nil)
	usage := e.want(200, "GET", "/api/v1/usage", provider, nil).json(t)
	month := time.Now().UTC().Format("2006-01")
	tenants := usage["tenants"].([]any)
	if usage["month"] != month || len(tenants) != 2 {
		t.Fatalf("usage: %v", usage)
	}
	acme, elsewhere := tenants[0].(map[string]any), tenants[1].(map[string]any)
	sent := float64(len(swu) + 100)
	if acme["tenant"] != "acme" || acme["devices"] != float64(2) || acme["devices_seen_30_days"] != float64(1) ||
		acme["max_devices"] != float64(10) || acme["max_storage_bytes"] != float64(1<<30) ||
		acme["releases"] != float64(1) || acme["storage_bytes"] != float64(len(swu)) ||
		acme["installed_this_month"] != float64(1) || acme["download_bytes_this_month"] != sent ||
		acme["download_bytes_last_month"] != float64(0) {
		t.Fatalf("acme: %v", acme)
	}
	months := acme["downloads"].([]any)
	if first := months[0].(map[string]any); len(months) != 12 || first["month"] != month || first["download_bytes"] != sent ||
		first["requests"] != float64(2) {
		t.Fatalf("the months of acme: %v", months)
	}
	if elsewhere["tenant"] != "other" || elsewhere["devices"] != float64(1) || elsewhere["max_devices"] != nil ||
		elsewhere["download_bytes_this_month"] != float64(0) || elsewhere["storage_bytes"] != float64(0) {
		t.Fatalf("other: %v", elsewhere)
	}
	if total := usage["total"].(map[string]any); total["devices"] != float64(3) || total["download_bytes_this_month"] != sent ||
		total["storage_bytes"] != float64(len(swu)) {
		t.Fatalf("total: %v", total)
	}

	// It is kept by day, and a month that is over shows as the last one.
	var days int
	if e.sqlRow(`SELECT count(*) FROM tenant_usage`, &days); days != 1 {
		t.Fatalf("%d rows of usage, want 1", days)
	}
	e.sql(`UPDATE tenant_usage SET day = (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 day')::date`)
	usage = e.want(200, "GET", "/api/v1/usage", provider, nil).json(t)
	if acme = usage["tenants"].([]any)[0].(map[string]any); acme["download_bytes_this_month"] != float64(0) ||
		acme["download_bytes_last_month"] != sent {
		t.Fatalf("after the month: %v", acme)
	}

	// The web UI: for a person of the provider, and for nobody else.
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'viewer')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	root := e.browser()
	root.mustGet("/ui/", `<a href="/ui/usage">Usage</a>`)
	page := root.mustGet("/ui/usage", "Only people of the provider see this page")
	for _, want := range []string{`<a href="/ui/t/acme/">acme</a>`, "<td>2 of 10</td>", "of 1.0 GiB", "Downloads by month",
		"<th>" + month + "</th>", `<a href="/ui/usage" aria-current="page">Usage</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "%!") {
		t.Errorf("the page has a value that was not formatted:\n%s", page)
	}
	e.want(201, "POST", "/api/v1/tenants/acme/users", admin, map[string]any{"email": "ada@example.com", "role": "admin"})
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	ada := e.browser()
	if code, body := ada.get("/ui/usage"); code != 404 || strings.Contains(body, "Downloads by month") {
		t.Fatalf("the page for an admin of a tenant: %d", code)
	}
}
