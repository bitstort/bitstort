// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAuditExport(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	other := e.tenant("other")
	base := "/api/v1/tenants/acme"
	e.device("acme", api, "dev1")
	e.device("acme", api, "dev2")
	e.device("other", other, "elsewhere")
	e.want(200, "PATCH", base+"/devices/dev1", api, map[string]any{"name": "first, \"quoted\""})

	// CSV: a header, then the events, oldest first, of this tenant only.
	r := e.want(200, "GET", base+"/audit/export", api, nil)
	if got := r.header.Get("Content-Disposition"); !strings.HasPrefix(got, `attachment; filename="audit-acme-`) || !strings.HasSuffix(got, `.csv"`) {
		t.Fatalf("file name: %s", got)
	}
	table, err := csv.NewReader(bytes.NewReader(r.body)).ReadAll()
	if err != nil {
		t.Fatalf("%v\n%s", err, r.body)
	}
	if strings.Join(table[0], ",") != "id,at,tenant,actor,event,detail" || len(table) < 4 {
		t.Fatalf("table:\n%s", r.body)
	}
	events, before := []string{}, 0
	for i, row := range table[1:] {
		if row[2] != "acme" || strings.Contains(row[5], "elsewhere") {
			t.Fatalf("row of another tenant: %v", row)
		}
		id, _ := strconv.Atoi(row[0])
		if _, err := time.Parse(time.RFC3339, row[1]); err != nil || id <= before {
			t.Fatalf("row %d: %v", i, row)
		}
		before = id
		var detail map[string]any
		if err := json.Unmarshal([]byte(row[5]), &detail); err != nil {
			t.Fatalf("details %q: %v", row[5], err)
		}
		events = append(events, row[4])
	}
	if got := strings.Join(events, " "); !strings.HasSuffix(got, "device.created device.created device.changed") {
		t.Fatalf("events: %s", got)
	}

	// JSON Lines: the same events, one a line; the export before is among them.
	r = e.want(200, "GET", base+"/audit/export?format=jsonl", api, nil)
	if r.header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("type: %s", r.header.Get("Content-Type"))
	}
	lines := 0
	var last map[string]any
	for sc := bufio.NewScanner(bytes.NewReader(r.body)); sc.Scan(); lines++ {
		last = nil
		if err := json.Unmarshal(sc.Bytes(), &last); err != nil || last["tenant"] != "acme" || last["id"] == nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
	}
	detail, _ := last["detail"].(map[string]any)
	if lines != len(table) || last["event"] != "audit.exported" || last["actor"] != "token:ci" ||
		detail["format"] != "csv" || detail["events"] != float64(len(table)-1) {
		t.Fatalf("%d lines after %d rows; the last: %v", lines, len(table)-1, last)
	}

	// The search, and the time range: a day is all of it.
	count := func(query string) int {
		t.Helper()
		return bytes.Count(e.want(200, "GET", base+"/audit/export?format=jsonl&"+query, api, nil).body, []byte("\n"))
	}
	today, tomorrow := time.Now().UTC().Format("2006-01-02"), time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	if n := count("q=dev1"); n != 2 {
		t.Fatalf("%d events with dev1, want 2", n)
	}
	if a, b, c := count("from="+today+"&to="+today), count("from="+tomorrow), count("to=2000-01-01T00:00:00Z"); a < 4 || b != 0 || c != 0 {
		t.Fatalf("today %d, from tomorrow %d, before 2000 %d", a, b, c)
	}
	e.want(400, "GET", base+"/audit/export?from=yesterday", api, nil)
	e.want(400, "GET", base+"/audit/export?format=xml", api, nil)

	// A viewer may; another tenant's token may not.
	viewer := "Bearer " + e.want(201, "POST", base+"/tokens", api, map[string]any{"name": "v", "role": "viewer"}).json(t)["token"].(string)
	e.want(200, "GET", base+"/audit/export", viewer, nil)
	e.want(404, "GET", base+"/audit/export", other, nil)
}
