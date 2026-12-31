// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// page reads a list and the number of entries the server says it has.
func (e *env) page(path, auth string) ([]map[string]any, string) {
	e.t.Helper()
	r := e.want(200, "GET", path, auth, nil)
	var out []map[string]any
	if err := json.Unmarshal(r.body, &out); err != nil {
		e.t.Fatalf("%s: not a list: %s", path, r.body)
	}
	return out, r.header.Get("X-Total-Count")
}

// The long lists come in pages, say how many entries they have, and can
// be searched.
func TestListPages(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	admin := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	rel, _ := e.release("acme", admin, "1.0")
	const devices = 230
	var token string
	for i := 0; i < devices; i++ {
		cid := fmt.Sprintf("unit-%03d", i)
		tok := e.device("acme", admin, cid)
		if i == 7 {
			token = tok
		}
		if i < 25 {
			e.deploy("acme", admin, cid, rel)
		}
	}
	e.want(200, "PATCH", base+"/devices/unit-003", admin, map[string]any{"name": "Pump house", "location": "Hall 100%"})
	e.want(200, "PUT", "/acme/controller/v1/unit-007/configData", token,
		map[string]any{"mode": "merge", "data": map[string]string{"SERIAL_NUMBER": "SN-4711-x"}})

	// Devices: pages in the order of their ids, with the total.
	all, total := e.page(base+"/devices", admin)
	if len(all) != devices || total != "230" {
		t.Fatalf("all devices: %d entries, total %q", len(all), total)
	}
	first, total := e.page(base+"/devices?limit=100", admin)
	if len(first) != 100 || total != "230" || first[0]["controller_id"] != "unit-000" {
		t.Fatalf("first page: %d entries from %v, total %q", len(first), first[0]["controller_id"], total)
	}
	last, total := e.page(base+"/devices?limit=100&offset=200", admin)
	if len(last) != 30 || total != "230" || last[0]["controller_id"] != "unit-200" {
		t.Fatalf("last page: %d entries from %v, total %q", len(last), last[0]["controller_id"], total)
	}
	if beyond, total := e.page(base+"/devices?offset=500", admin); len(beyond) != 0 || total != "230" {
		t.Fatalf("beyond the end: %d entries, total %q", len(beyond), total)
	}
	for _, bad := range []string{"limit=0", "limit=1001", "limit=x", "offset=-1"} {
		e.want(400, "GET", base+"/devices?"+bad, admin, nil)
	}

	// The search: in the id, in what an operator wrote and in what the
	// device reports; a filter still applies; % and _ are text.
	for q, want := range map[string]string{
		"q=UNIT-01":             "10", // unit-010 to unit-019
		"q=pump":                "1",
		"q=4711":                "1",
		"q=100%25":              "1",
		"q=%25":                 "1",
		"q=unit_00":             "0",
		"q=nothing-like-this":   "0",
		"q=unit-0&limit=5":      "100",
		"q=unit&overdue=true":   "0",
		"q=unit-2&offset=10":    "30",
		"q=+unit-229+":          "1",
		"q=unit-22&overdue=tru": "",
	} {
		if want == "" {
			e.want(400, "GET", base+"/devices?"+q, admin, nil)
			continue
		}
		if _, total := e.page(base+"/devices?"+q, admin); total != want {
			t.Errorf("devices?%s: total %q, want %s", q, total, want)
		}
	}
	if found, _ := e.page(base+"/devices?q=4711", admin); len(found) != 1 || found[0]["controller_id"] != "unit-007" {
		t.Fatalf("search by an attribute: %v", found)
	}

	// Deployments: newest first, by state.
	dep, total := e.page(base+"/deployments?limit=10&offset=20", admin)
	if len(dep) != 5 || total != "25" {
		t.Fatalf("deployments, third page: %d entries, total %q", len(dep), total)
	}
	if _, total := e.page(base+"/deployments?status=finished", admin); total != "0" {
		t.Fatalf("finished deployments: total %q", total)
	}
	if _, total := e.page(base+"/deployments?status=pending&device=unit-001", admin); total != "1" {
		t.Fatalf("pending deployments of one device: total %q", total)
	}

	// The audit log: every device and deployment left an event.
	events, total := e.page(base+"/audit?limit=50", admin)
	if len(events) != 50 || total == "" || total == "50" {
		t.Fatalf("audit log: %d entries, total %q", len(events), total)
	}
	if found, total := e.page(base+"/audit?q=unit-229", admin); total != "1" || len(found) != 1 {
		t.Fatalf("audit log, search: %d entries, total %q", len(found), total)
	}

	// The web UI shows a hundred at a time and leads to the rest.
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	e.want(201, "POST", base+"/users", admin, map[string]any{"email": "ada@example.com", "role": "viewer"})
	b := e.browser()
	page := b.mustGet("/ui/t/acme/devices", "1 to 100 of 230")
	if !strings.Contains(page, `<a href="/ui/t/acme/devices?offset=100">Next</a>`) ||
		!strings.Contains(page, `<a href="/ui/t/acme/devices?offset=200">Last</a>`) ||
		strings.Contains(page, "unit-100<") || !strings.Contains(page, "unit-099<") {
		t.Fatalf("first page of devices:\n%s", page)
	}
	page = b.mustGet("/ui/t/acme/devices?offset=200", "201 to 230 of 230")
	if !strings.Contains(page, `<a href="/ui/t/acme/devices?offset=100">Previous</a>`) ||
		!strings.Contains(page, `<a href="/ui/t/acme/devices">First</a>`) || strings.Contains(page, ">Next</a>") {
		t.Fatalf("last page of devices:\n%s", page)
	}
	// A search keeps its text on the other pages, and a short list has
	// no pages to go to.
	page = b.mustGet("/ui/t/acme/devices?q=unit-0", "1 to 100 of 100")
	if strings.Contains(page, ">Next</a>") || !strings.Contains(page, `value="unit-0"`) {
		t.Fatalf("a search with one page:\n%s", page)
	}
	page = b.mustGet("/ui/t/acme/devices?q=unit", "1 to 100 of 230")
	if !strings.Contains(page, `<a href="/ui/t/acme/devices?offset=100&amp;q=unit">Next</a>`) {
		t.Fatalf("a search with several pages:\n%s", page)
	}
	b.mustGet("/ui/t/acme/devices?q=nothing-like-this", "No device matches")
	page = b.mustGet("/ui/t/acme/audit", "1 to 100 of ")
	if !strings.Contains(page, `<a href="/ui/t/acme/audit?offset=100">Next</a>`) {
		t.Fatalf("audit log:\n%s", page)
	}
	b.mustGet("/ui/t/acme/audit?q=unit-229", "1 to 1 of 1")
	b.mustGet("/ui/t/acme/enrolments", "No device key yet")
}
