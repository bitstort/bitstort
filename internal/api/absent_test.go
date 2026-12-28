// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// sql runs a statement as the provider, to move a clock back in a test.
func (e *env) sql(statement string, args ...any) {
	e.t.Helper()
	err := e.st.InProvider(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), statement, args...)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// A step of a rollout with a time limit does not wait for ever for a
// device that stays away.
func TestRolloutStepTimeout(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	tokens := map[string]string{}
	for _, cid := range []string{"d1", "d2", "d3", "d4"} {
		tokens[cid] = e.device("acme", api, cid)
	}
	rel, _ := e.release("acme", api, "1.0")
	create := func(body map[string]any) string {
		t.Helper()
		body["release_id"], body["steps"] = rel, []int{50, 100}
		return jsonNumber(e.want(201, "POST", base+"/rollouts", api, body).json(t)["id"].(float64))
	}
	// waiting are the devices with an open deployment.
	waiting := func() []string {
		t.Helper()
		var ids []string
		for cid := range tokens {
			for _, d := range e.list(base+"/deployments?device="+cid, api) {
				if d["status"] == "pending" || d["status"] == "retrieved" || d["status"] == "running" {
					ids = append(ids, cid)
				}
			}
		}
		sort.Strings(ids)
		return ids
	}
	step := func(id string, n int) map[string]any {
		t.Helper()
		return e.rollout(api, id)["steps"].([]any)[n-1].(map[string]any)
	}
	// later lets the time of the running step pass.
	later := func(id, interval string) {
		t.Helper()
		e.sql(`UPDATE rollout_groups SET clock_at = clock_at - $2::interval
			WHERE rollout_id = $1 AND status = 'running'`, id, interval)
		e.tick()
	}

	e.want(400, "POST", base+"/rollouts", api, map[string]any{"name": "x", "release_id": rel, "step_timeout_seconds": 10})

	id := create(map[string]any{"name": "with a limit", "step_timeout_seconds": 3600, "error_percent": 100})
	if got := e.rollout(api, id)["step_timeout_seconds"]; got != float64(3600) {
		t.Fatalf("time limit of the rollout: %v", got)
	}
	e.want(200, "POST", base+"/rollouts/"+id+"/start", api, nil)
	e.tick()
	first := waiting()
	if len(first) != 2 {
		t.Fatalf("first step: deployments for %v", first)
	}
	// One device installs, the other stays away.
	here, away := first[0], first[1]
	e.complete("acme", here, tokens[here], "success")
	later(id, "59 minutes")
	if r := e.rollout(api, id); r["status"] != "running" || step(id, 1)["status"] != "running" {
		t.Fatalf("before the limit: rollout %v, step %v", r["status"], step(id, 1)["status"])
	}
	later(id, "2 minutes")
	s1 := step(id, 1)
	if s1["status"] != "finished" || s1["timed_out"] != true || s1["open"] != float64(1) || s1["installed"] != float64(1) {
		t.Fatalf("first step after the limit: %v", s1)
	}
	if r := e.rollout(api, id); r["status"] != "running" || step(id, 2)["status"] != "running" {
		t.Fatalf("after the limit: rollout %v (%v), second step %v", r["status"], r["note"], step(id, 2)["status"])
	}
	found := false
	for _, a := range e.list(base+"/audit", api) {
		if a["event"] == "rollout.step.timeout" {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit entry for the step closed by the limit")
	}
	// The device left behind still gets the release when it comes back.
	if !e.complete("acme", away, tokens[away], "success") {
		t.Fatalf("%s came back and was offered nothing", away)
	}

	// Second step: nobody answers. That is nothing to go on with.
	second := waiting()
	if len(second) != 2 {
		t.Fatalf("second step: deployments for %v", second)
	}
	later(id, "61 minutes")
	if r := e.rollout(api, id); r["status"] != "paused" || !strings.Contains(r["note"].(string), "none of its 2 devices answered within 1h0m0s") {
		t.Fatalf("a step nobody answered: %v, %q", r["status"], r["note"])
	}
	// Resuming gives the step its time again.
	e.want(200, "POST", base+"/rollouts/"+id+"/resume", api, nil)
	e.tick()
	if r := e.rollout(api, id); r["status"] != "running" {
		t.Fatalf("after resume: %v, %q", r["status"], r["note"])
	}
	// One answers with a failure: of those that answered, too few installed.
	e.complete("acme", second[0], tokens[second[0]], "failure")
	later(id, "61 minutes")
	if r := e.rollout(api, id); r["status"] != "paused" ||
		!strings.Contains(r["note"].(string), "0 of the 1 devices that answered have installed, below 100 %; 1 have not answered") {
		t.Fatalf("a step where the one that answered failed: %v, %q", r["status"], r["note"])
	}
	e.want(200, "POST", base+"/rollouts/"+id+"/stop", api, nil)

	// Without a limit a step waits, however long it takes.
	for cid := range tokens {
		e.sql(`UPDATE devices SET installed_release_id = NULL WHERE controller_id = $1`, cid)
	}
	plain := create(map[string]any{"name": "without a limit"})
	e.want(200, "POST", base+"/rollouts/"+plain+"/start", api, nil)
	e.tick()
	later(plain, "300 days")
	if r := e.rollout(api, plain); r["status"] != "running" || step(plain, 1)["status"] != "running" || r["step_timeout_seconds"] != nil {
		t.Fatalf("without a limit: rollout %v, first step %v", r["status"], step(plain, 1)["status"])
	}
}

// The list of devices can be limited to those that stay away.
func TestDevicesNotSeen(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	tokens := map[string]string{}
	for _, cid := range []string{"fresh", "week", "year", "never", "old-never"} {
		tokens[cid] = e.device("acme", api, cid)
	}
	for _, cid := range []string{"fresh", "week", "year"} {
		e.want(200, "GET", "/acme/controller/v1/"+cid, tokens[cid], nil)
	}
	e.sql(`UPDATE devices SET last_poll = now() - interval '8 days' WHERE controller_id = 'week'`)
	e.sql(`UPDATE devices SET last_poll = now() - interval '400 days' WHERE controller_id = 'year'`)
	e.sql(`UPDATE devices SET created_at = now() - interval '40 days' WHERE controller_id = 'old-never'`)
	shown := func(query string) string {
		t.Helper()
		var ids []string
		for _, d := range e.list(base+"/devices?"+query, api) {
			ids = append(ids, d["controller_id"].(string))
		}
		sort.Strings(ids)
		return strings.Join(ids, " ")
	}
	for query, want := range map[string]string{
		"overdue=true":                  "week year",
		"overdue=false":                 "fresh never old-never",
		"not_seen_days=7":               "old-never week year",
		"not_seen_days=30":              "old-never year",
		"not_seen_days=365":             "year",
		"not_seen_days=30&overdue=true": "year",
	} {
		if got := shown(query); got != want {
			t.Errorf("devices?%s: %q, want %q", query, got, want)
		}
	}
	for cid, want := range map[string]bool{"fresh": false, "week": true, "never": false} {
		if got := e.want(200, "GET", base+"/devices/"+cid, api, nil).json(t)["overdue"]; got != want {
			t.Errorf("%s: overdue %v, want %v", cid, got, want)
		}
	}
	for _, bad := range []string{"not_seen_days=0", "not_seen_days=x", "not_seen_days=99999", "overdue=maybe"} {
		e.want(400, "GET", base+"/devices?"+bad, api, nil)
	}
}
