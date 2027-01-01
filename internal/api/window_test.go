// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"testing"
	"time"
)

// closedWindow is closed now and opens in two hours; openWindow is open
// now and for two hours more.
// The windows of these tests are worked out once, from the time the tests
// start: a test that asks twice must get the same text, also when the
// minute changes in between.
var testStart = time.Now().UTC()

// closedWindow opens two hours after the tests began, for 15 minutes.
func closedWindow() string {
	return fmt.Sprintf("daily %s 15m UTC", testStart.Add(2*time.Hour).Format("15:04"))
}

// openWindow opened an hour before the tests began, for three hours.
func openWindow() string {
	return fmt.Sprintf("daily %s 3h UTC", testStart.Add(-time.Hour).Format("15:04"))
}

// setWindow gives all deployments that have a window another one, as if
// time had passed.
func (e *env) setWindow(text string) {
	e.t.Helper()
	e.sql(`UPDATE actions SET maintenance_window = jsonb_build_object('days', '[]'::jsonb,
		'start', split_part($1, ' ', 2), 'duration_minutes',
		CASE split_part($1, ' ', 3) WHEN '15m' THEN 15 ELSE 180 END, 'timezone', 'UTC')
		WHERE maintenance_window IS NOT NULL`, text)
}

func TestMaintenanceWindow(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	const ddi = "/acme/controller/v1/"
	tokens := map[string]string{}
	for _, cid := range []string{"dev1", "dev2", "dev3", "dev4"} {
		tokens[cid] = e.device("acme", api, cid)
	}
	rel, _ := e.release("acme", api, "1.0")
	offered := func(cid string) bool {
		t.Helper()
		return links(t, e.want(200, "GET", ddi+cid, tokens[cid], nil).json(t))["deploymentBase"] != ""
	}
	deploy := func(cid string, window any) map[string]any {
		t.Helper()
		body := map[string]any{"controller_id": cid, "release_id": rel}
		if window != "left out" {
			body["maintenance_window"] = window
		}
		return e.want(201, "POST", base+"/deployments", api, body).json(t)
	}
	last := func(cid string) map[string]any {
		t.Helper()
		l := e.deployments(cid, api)
		if len(l) == 0 {
			t.Fatalf("%s has no deployment", cid)
		}
		return l[len(l)-1]
	}

	// What is not a window.
	for _, bad := range []any{"sometimes", "daily 22:00 1m", 7, map[string]any{"start": "22:00"},
		map[string]any{"start": "22:00", "duration_minutes": 60, "timezone": "Nowhere/None"}} {
		e.want(400, "POST", base+"/deployments", api, map[string]any{"controller_id": "dev1", "release_id": rel,
			"maintenance_window": bad})
	}
	e.want(400, "PATCH", base, api, map[string]any{"maintenance_window": "tenant"})

	// A deployment whose window is closed is not offered to the device.
	d := deploy("dev1", closedWindow())
	id := jsonNumber(d["id"].(float64))
	if d["status"] != "pending" || d["waits_for_window"] != true || d["maintenance_window"] == nil {
		t.Fatalf("deployment with a closed window: %v", d)
	}
	opens, err := time.Parse(time.RFC3339Nano, d["window_opens_at"].(string))
	// Counted from when the tests began, not from now: the tests before
	// this one take their time, more on a slow machine.
	if want := testStart.Add(2 * time.Hour).Truncate(time.Minute); err != nil || !opens.Equal(want) {
		t.Fatalf("the window opens at %v (%v), not at %v", d["window_opens_at"], err, want)
	}
	e.tick()
	if offered("dev1") {
		t.Fatal("a deployment was offered while its window is closed")
	}
	// Not by its address either.
	e.want(404, "GET", ddi+"dev1/deploymentBase/"+id, tokens["dev1"], nil)
	if e.deploymentStatus("acme", api, id) != "pending" {
		t.Fatal("a deployment that waits for its window changed its state")
	}
	// The window opens.
	e.setWindow(openWindow())
	if d = last("dev1"); d["waits_for_window"] != false || d["window_opens_at"] != nil || !offered("dev1") {
		t.Fatalf("after the window opened: %v", d)
	}
	// An update that has begun goes on when the window closes.
	e.want(200, "GET", ddi+"dev1/deploymentBase/"+id, tokens["dev1"], nil)
	e.setWindow(closedWindow())
	if d = last("dev1"); d["waits_for_window"] != false || !offered("dev1") {
		t.Fatalf("an update that has begun is held by the window: %v", d)
	}
	e.want(200, "GET", ddi+"dev1/deploymentBase/"+id, tokens["dev1"], nil)
	if !e.complete("acme", "dev1", tokens["dev1"], "success") || e.deploymentStatus("acme", api, id) != "finished" {
		t.Fatal("an update that had begun did not finish after the window closed")
	}

	// The tenant's window.
	tenant := e.want(200, "PATCH", base, api, map[string]any{"maintenance_window": closedWindow()}).json(t)
	if w, _ := tenant["maintenance_window"].(map[string]any); w == nil || w["text"] != closedWindow() || w["timezone"] != "UTC" {
		t.Fatalf("tenant with a window: %v", tenant["maintenance_window"])
	}
	// A change of something else leaves it.
	if tenant = e.want(200, "PATCH", base, api, map[string]any{"polling_seconds": 30}).json(t); tenant["maintenance_window"] == nil {
		t.Fatal("the tenant's window went away with another change")
	}
	// A deployment by hand waits for no window, unless it says so.
	if d = deploy("dev2", "left out"); d["maintenance_window"] != nil || !offered("dev2") {
		t.Fatalf("a deployment by hand took the tenant's window: %v", d)
	}
	if d = deploy("dev2", "tenant"); d["waits_for_window"] != true || offered("dev2") {
		t.Fatalf("a deployment that asked for the tenant's window: %v", d)
	}
	// A new deployment replaces the one that waits.
	held := jsonNumber(d["id"].(float64))
	deploy("dev2", nil)
	if e.deploymentStatus("acme", api, held) != "canceled" || !offered("dev2") {
		t.Fatal("a new deployment did not replace the one that waited for its window")
	}
	e.complete("acme", "dev2", tokens["dev2"], "success")

	// A retry waits for the window of the deployment it repeats.
	rel2, _ := e.release("acme", api, "2.0")
	e.want(201, "POST", base+"/deployments", api, map[string]any{"controller_id": "dev1", "release_id": rel2,
		"maintenance_window": openWindow(), "retries": 1})
	e.complete("acme", "dev1", tokens["dev1"], "failure")
	e.setWindow(closedWindow())
	e.due()
	if d = last("dev1"); d["attempt"] != float64(2) || d["waits_for_window"] != true || offered("dev1") {
		t.Fatalf("the retry does not wait for the window: %v", d)
	}
	e.want(200, "POST", base+"/deployments/"+jsonNumber(d["id"].(float64))+"/cancel", api, nil)

	// A rollout takes the tenant's window, unless it says otherwise.
	rollout := func(body map[string]any) map[string]any {
		t.Helper()
		body["release_id"], body["steps"] = rel2, []int{100}
		r := e.want(201, "POST", base+"/rollouts", api, body).json(t)
		e.want(200, "POST", base+"/rollouts/"+jsonNumber(r["id"].(float64))+"/start", api, nil)
		e.tick()
		return r
	}
	r := rollout(map[string]any{"name": "windowed", "filter": map[string]any{"controller_ids": []string{"dev3"}}})
	if w, _ := r["maintenance_window"].(map[string]any); w == nil || w["text"] != closedWindow() {
		t.Fatalf("rollout without a word about windows: %v", r["maintenance_window"])
	}
	if d = last("dev3"); d["waits_for_window"] != true || offered("dev3") {
		t.Fatalf("the rollout's deployment does not wait: %v", d)
	}
	// The tenant's window changes: the rollout keeps the one it was made with.
	e.want(200, "PATCH", base, api, map[string]any{"maintenance_window": nil})
	if tenant = e.want(200, "GET", base, api, nil).json(t); tenant["maintenance_window"] != nil {
		t.Fatalf("the tenant's window was not taken away: %v", tenant["maintenance_window"])
	}
	if offered("dev3") {
		t.Fatal("a rollout lost its window when the tenant's one changed")
	}
	e.want(200, "PATCH", base, api, map[string]any{"maintenance_window": closedWindow()})
	r = rollout(map[string]any{"name": "at once", "maintenance_window": nil,
		"filter": map[string]any{"controller_ids": []string{"dev4"}}})
	if r["maintenance_window"] != nil || !offered("dev4") {
		t.Fatalf("a rollout that wants no window: %v", r["maintenance_window"])
	}
	e.complete("acme", "dev4", tokens["dev4"], "success")

	// A channel uses the tenant's window as it is when it deploys.
	rel3, _ := e.release("acme", api, "3.0")
	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "urgent"})
	e.want(200, "PATCH", base+"/devices/dev4", api, map[string]any{"channel": "stable"})
	e.want(200, "PATCH", base+"/devices/dev2", api, map[string]any{"channel": "urgent"})
	c := e.want(200, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": rel3}).json(t)
	if c["window_from"] != "tenant" || c["maintenance_window"] == nil || offered("dev4") {
		t.Fatalf("a channel without a word about windows: %v", c)
	}
	c = e.want(200, "POST", base+"/channels/urgent/publish", api,
		map[string]any{"release_id": rel3, "maintenance_window": nil}).json(t)
	if c["window_from"] != "none" || c["maintenance_window"] != nil || !offered("dev2") {
		t.Fatalf("a channel that wants no window: %v", c)
	}
	// Publishing again without a word keeps what the channel has.
	c = e.want(200, "POST", base+"/channels/urgent/publish", api, map[string]any{"release_id": rel3}).json(t)
	if c["window_from"] != "none" {
		t.Fatalf("the channel changed its window by itself: %v", c)
	}
	c = e.want(200, "POST", base+"/channels/urgent/publish", api,
		map[string]any{"release_id": rel3, "maintenance_window": "mon-fri 01:00 2h Europe/Berlin"}).json(t)
	if w, _ := c["maintenance_window"].(map[string]any); c["window_from"] != "own" || w == nil ||
		w["text"] != "mon,tue,wed,thu,fri 01:00 2h Europe/Berlin" {
		t.Fatalf("a channel with its own window: %v", c)
	}
}

// A connected device is sent a deployment when its window opens.
func TestMaintenanceWindowNative(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	token := e.device("acme", api, "dev1")
	rel, _ := e.release("acme", api, "1.0")
	first := e.want(201, "POST", "/api/v1/tenants/acme/deployments", api, map[string]any{
		"controller_id": "dev1", "release_id": rel, "maintenance_window": closedWindow()}).json(t)
	d, welcome := e.connect("acme", "dev1", token, map[string]any{"swupdate": "2026.05"})
	if welcome["open"] != nil {
		t.Fatalf("a device was told of a deployment whose window is closed: %v", welcome)
	}
	e.tick()
	e.setWindow(openWindow())
	e.tick()
	if got := d.recv("deploy"); got["deployment"] != first["id"] {
		t.Fatalf("deploy: %v", got)
	}
}
