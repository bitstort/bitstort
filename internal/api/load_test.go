// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
)

// The load of the server is counted and shown to the provider, and to
// nobody of a tenant.
func TestServerLoad(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	admin := e.tenant("acme")
	rel, swu := e.release("acme", admin, "1.0")
	token := e.device("acme", admin, "dev1")
	e.deploy("acme", admin, "dev1", rel)

	// A device polls, fetches its deployment and downloads the file.
	for i := 0; i < 5; i++ {
		e.want(200, "GET", "/acme/controller/v1/dev1", token, nil)
	}
	l := links(t, e.want(200, "GET", "/acme/controller/v1/dev1", token, nil).json(t))
	dep := e.want(200, "GET", l["deploymentBase"], token, nil).json(t)
	artifact := dep["deployment"].(map[string]any)["chunks"].([]any)[0].(map[string]any)["artifacts"].([]any)[0].(map[string]any)
	href := artifact["_links"].(map[string]any)["download-http"].(map[string]any)["href"].(string)
	if got := e.want(200, "GET", href, "", nil); len(got.body) != len(swu) {
		t.Fatalf("download: %d bytes, want %d", len(got.body), len(swu))
	}

	// Only the provider reads the figures.
	e.want(401, "GET", "/api/v1/server", "", nil)
	e.want(403, "GET", "/api/v1/server", admin, nil)
	load := e.want(200, "GET", "/api/v1/server", "Bearer "+e.provider, nil).json(t)
	five := load["requests"].(map[string]any)["last_5_minutes"].(map[string]any)
	kinds := five["by_kind"].(map[string]any)
	if kinds["device"].(float64) < 7 || kinds["download"] != float64(1) || kinds["api"].(float64) < 4 ||
		five["download_bytes"] != float64(len(swu)) || five["failed"] != float64(0) ||
		five["requests_per_second"].(float64) <= 0 {
		t.Fatalf("requests of the last five minutes: %v", five)
	}
	devices, updates := load["devices"].(map[string]any), load["updates"].(map[string]any)
	if devices["total"] != float64(1) || devices["online"] != float64(1) || devices["tenants"] != float64(1) ||
		devices["connected"] != float64(0) || updates["under_way"] != float64(1) || updates["limit"] != float64(0) {
		t.Fatalf("devices %v, updates %v", devices, updates)
	}
	database, storage := load["database"].(map[string]any), load["storage"].(map[string]any)
	if database["connections_max"].(float64) < 1 || database["size_bytes"].(float64) <= 0 ||
		storage["artifact_bytes"] != float64(len(swu)) {
		t.Fatalf("database %v, storage %v", database, storage)
	}
	if host := load["host"].(map[string]any); host["cpus"].(float64) < 1 {
		t.Fatalf("host: %v", host)
	}
	if w, ok := load["warnings"].([]any); !ok {
		t.Fatalf("warnings: %v", load["warnings"])
	} else {
		for _, text := range w {
			// The machine that runs the test may be busy; the server
			// itself has nothing to complain about.
			if !strings.HasPrefix(text.(string), "The machine is busy") && !strings.HasPrefix(text.(string), "Memory is short") &&
				!strings.HasPrefix(text.(string), "The disk") {
				t.Errorf("warning: %s", text)
			}
		}
	}

	// The export for a monitoring system has them too, for the provider.
	e.want(403, "GET", "/metrics", admin, nil)
	metrics := string(e.want(200, "GET", "/metrics", "Bearer "+e.provider, nil).body)
	for _, want := range []string{`bitstort_requests_total{kind="device"} `, `bitstort_requests_total{kind="download"} 1`,
		"bitstort_download_bytes_total ", "bitstort_database_connections_max ", "bitstort_host_cpus ",
		"bitstort_requests_slow 0", "bitstort_devices_connected 0"} {
		if !strings.Contains(metrics, want) {
			t.Errorf("the export lacks %q", want)
		}
	}

	// The web UI: a person of the provider has the page and the way to
	// it; an admin of a tenant has neither.
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'viewer')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	root := e.browser()
	root.mustGet("/ui/", `<a href="/ui/server">Server</a>`)
	page := root.mustGet("/ui/server", "Only people of the provider see this page")
	for _, want := range []string{"Devices that poll or report (DDI)", "updates under way", "database connections in use",
		"devices in 1 tenants", `<a href="/ui/server" aria-current="page">Server</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the server's page lacks %q", want)
		}
	}
	if strings.Contains(page, "%!") {
		t.Errorf("the server's page has a value that was not formatted:\n%s", page)
	}

	e.want(201, "POST", "/api/v1/tenants/acme/users", admin, map[string]any{"email": "ada@example.com", "role": "admin"})
	e.want(201, "POST", "/api/v1/tenants", "Bearer "+e.provider, map[string]any{"name": "other"})
	e.want(201, "POST", "/api/v1/tenants/other/users", "Bearer "+e.provider, map[string]any{"email": "ada@example.com", "role": "admin"})
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	ada := e.browser()
	if home := ada.mustGet("/ui/", "Tenants"); strings.Contains(home, "/ui/server") {
		t.Fatal("an admin of tenants is shown the way to the server's page")
	}
	if code, body := ada.get("/ui/server"); code != 404 || strings.Contains(body, "database") {
		t.Fatalf("the server's page for an admin of tenants: %d", code)
	}
}
