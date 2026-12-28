// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"
)

// deployments are the deployments of a device, oldest first.
func (e *env) deployments(cid, api string) []map[string]any {
	e.t.Helper()
	l := e.list("/api/v1/tenants/acme/deployments?device="+cid, api)
	for i, j := 0, len(l)-1; i < j; i, j = i+1, j-1 {
		l[i], l[j] = l[j], l[i]
	}
	return l
}

// due makes the retries that wait due now, and tells the devices.
func (e *env) due() {
	e.t.Helper()
	e.sql(`UPDATE actions SET not_before = now() - interval '1 second' WHERE not_before IS NOT NULL`)
	e.tick()
}

// A deployment that fails is made again, as often as its rule says, and
// the device gets each retry only after the wait.
func TestRetry(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	dev := e.device("acme", api, "dev1")
	rel, _ := e.release("acme", api, "1.0")
	deploy := func(body map[string]any) map[string]any {
		t.Helper()
		body["controller_id"], body["release_id"] = "dev1", rel
		return e.want(201, "POST", base+"/deployments", api, body).json(t)
	}
	offered := func() bool {
		t.Helper()
		return links(t, e.want(200, "GET", "/acme/controller/v1/dev1", dev, nil).json(t))["deploymentBase"] != ""
	}
	wait := func(d map[string]any) time.Duration {
		t.Helper()
		at, err := time.Parse(time.RFC3339Nano, d["not_before"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return time.Until(at)
	}

	e.want(400, "POST", base+"/deployments", api, map[string]any{"controller_id": "dev1", "release_id": rel, "retries": 11})
	e.want(400, "POST", base+"/deployments", api, map[string]any{"controller_id": "dev1", "release_id": rel,
		"retries": 1, "retry_wait_seconds": 1})

	// Without a rule a failure is final.
	first := deploy(map[string]any{})
	if first["attempt"] != float64(1) || first["retries_left"] != float64(0) || first["retry_of"] != nil {
		t.Fatalf("deployment without retries: %v", first)
	}
	if !e.complete("acme", "dev1", dev, "failure") {
		t.Fatal("no deployment offered")
	}
	if l := e.deployments("dev1", api); len(l) != 1 || l[0]["status"] != "error" || offered() {
		t.Fatalf("a failure without retries: %v", l)
	}

	// Two retries, the first after a minute.
	d := deploy(map[string]any{"retries": 2, "retry_wait_seconds": 60})
	if d["retries_left"] != float64(2) {
		t.Fatalf("deployment with retries: %v", d)
	}
	e.complete("acme", "dev1", dev, "failure")
	l := e.deployments("dev1", api)
	if len(l) != 3 || l[1]["status"] != "error" || l[2]["status"] != "pending" || l[2]["attempt"] != float64(2) ||
		l[2]["retry_of"] != l[1]["id"] || l[2]["retries_left"] != float64(1) {
		t.Fatalf("after the first failure: %v", l)
	}
	if w := wait(l[2]); w < 50*time.Second || w > 61*time.Second {
		t.Fatalf("first retry waits %v", w)
	}
	// The device is not offered it before its time, also not by a tick.
	e.tick()
	if offered() {
		t.Fatal("a retry was offered before its time")
	}
	e.due()
	if !offered() {
		t.Fatal("a retry that is due is not offered")
	}
	// It fails again: the last retry waits twice as long.
	e.complete("acme", "dev1", dev, "failure")
	l = e.deployments("dev1", api)
	if len(l) != 4 || l[3]["attempt"] != float64(3) || l[3]["retries_left"] != float64(0) {
		t.Fatalf("after the second failure: %v", l)
	}
	if w := wait(l[3]); w < 110*time.Second || w > 121*time.Second {
		t.Fatalf("second retry waits %v", w)
	}
	e.due()
	e.complete("acme", "dev1", dev, "failure")
	e.due()
	if l = e.deployments("dev1", api); len(l) != 4 || l[3]["status"] != "error" || offered() {
		t.Fatalf("after the last failure: %v", l)
	}
	history := e.want(200, "GET", base+"/deployments/"+jsonNumber(l[2]["id"].(float64)), api, nil)
	if !strings.Contains(string(history.body), "tries again") {
		t.Fatalf("the history does not say that it was retried: %s", history.body)
	}

	// A retry that succeeds ends it.
	deploy(map[string]any{"retries": 3, "retry_wait_seconds": 10})
	e.complete("acme", "dev1", dev, "failure")
	e.due()
	e.complete("acme", "dev1", dev, "success")
	e.due()
	l = e.deployments("dev1", api)
	if len(l) != 6 || l[5]["status"] != "finished" || offered() {
		t.Fatalf("after a retry that succeeded: %v", l)
	}
	if got := e.want(200, "GET", base+"/devices/dev1", api, nil).json(t)["installed"]; got == nil {
		t.Fatal("the release of the retry does not count as installed")
	}

	// A retry that waits can be cancelled, and a new deployment replaces it.
	deploy(map[string]any{"retries": 3})
	e.complete("acme", "dev1", dev, "failure")
	l = e.deployments("dev1", api)
	waiting := jsonNumber(l[len(l)-1]["id"].(float64))
	e.want(200, "POST", base+"/deployments/"+waiting+"/cancel", api, nil)
	e.due()
	if e.deploymentStatus("acme", api, waiting) != "canceled" || offered() {
		t.Fatal("a cancelled retry is still there")
	}
	deploy(map[string]any{"retries": 3})
	e.complete("acme", "dev1", dev, "failure")
	l = e.deployments("dev1", api)
	waiting = jsonNumber(l[len(l)-1]["id"].(float64))
	fresh := deploy(map[string]any{})
	if e.deploymentStatus("acme", api, waiting) != "canceled" {
		t.Fatal("a new deployment did not replace the waiting retry")
	}
	l2 := links(t, e.want(200, "GET", "/acme/controller/v1/dev1", dev, nil).json(t))
	if want := "/deploymentBase/" + jsonNumber(fresh["id"].(float64)); !strings.Contains(l2["deploymentBase"], want) {
		t.Fatalf("offered %q, want %s", l2["deploymentBase"], want)
	}

	// A cancel the device confirms is not a failure: no retry.
	e.complete("acme", "dev1", dev, "success")
	d = deploy(map[string]any{"retries": 3})
	id := jsonNumber(d["id"].(float64))
	e.want(200, "GET", "/acme/controller/v1/dev1/deploymentBase/"+id, dev, nil)
	e.want(200, "POST", base+"/deployments/"+id+"/cancel", api, nil)
	e.want(200, "POST", "/acme/controller/v1/dev1/cancelAction/"+id+"/feedback", dev, feedbackBody("closed", "success"))
	n := len(e.deployments("dev1", api))
	e.due()
	if len(e.deployments("dev1", api)) != n || offered() {
		t.Fatal("a cancelled deployment was retried")
	}
}

// In a rollout a device that is being retried is still open, and fails
// the step only when its retries are used up.
func TestRetryInRollout(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	d1, d2 := e.device("acme", api, "d1"), e.device("acme", api, "d2")
	rel, _ := e.release("acme", api, "1.0")
	id := jsonNumber(e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "r", "release_id": rel,
		"steps": []int{100}, "error_percent": 40, "retries": 1, "retry_wait_seconds": 30}).json(t)["id"].(float64))
	if r := e.rollout(api, id); r["retries"] != float64(1) || r["retry_wait_seconds"] != float64(30) {
		t.Fatalf("rollout: %v", r)
	}
	e.want(200, "POST", base+"/rollouts/"+id+"/start", api, nil)
	e.tick()
	step := func() map[string]any {
		t.Helper()
		e.tick()
		return e.rollout(api, id)["steps"].([]any)[0].(map[string]any)
	}

	e.complete("acme", "d1", d1, "failure")
	if s := step(); s["failed"] != float64(0) || s["open"] != float64(2) || e.rollout(api, id)["status"] != "running" {
		t.Fatalf("step while d1 is retried: %v", s)
	}
	e.due()
	e.complete("acme", "d1", d1, "failure")
	// Half of the devices failed for good: over the threshold.
	if s := step(); s["failed"] != float64(1) || s["open"] != float64(1) || e.rollout(api, id)["status"] != "paused" {
		t.Fatalf("step after d1's retry failed: %v, rollout %v", s, e.rollout(api, id)["status"])
	}
	if l := e.deployments("d1", api); len(l) != 2 {
		t.Fatalf("d1 has %d deployments, want 2", len(l))
	}

	// A rollout that was stopped retries nothing.
	e.want(200, "POST", base+"/rollouts/"+id+"/stop", api, nil)
	id = jsonNumber(e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "r2", "release_id": rel,
		"steps": []int{100}, "error_percent": 100, "retries": 5}).json(t)["id"].(float64))
	e.want(200, "POST", base+"/rollouts/"+id+"/start", api, nil)
	e.tick()
	e.want(200, "GET", "/acme/controller/v1/d2", d2, nil)
	l := links(t, e.want(200, "GET", "/acme/controller/v1/d2", d2, nil).json(t))
	e.want(200, "GET", l["deploymentBase"], d2, nil)
	e.want(200, "POST", base+"/rollouts/"+id+"/stop", api, nil)
	n := len(e.deployments("d2", api))
	e.want(200, "POST", l["deploymentBase"]+"/feedback", d2, feedbackBody("closed", "failure"))
	if len(e.deployments("d2", api)) != n {
		t.Fatal("a stopped rollout made a retry")
	}
}

// A channel hands its rule to the deployments it makes.
func TestRetryInChannel(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	dev := e.device("acme", api, "dev1")
	rel, _ := e.release("acme", api, "1.0")
	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	e.want(200, "PATCH", base+"/devices/dev1", api, map[string]any{"channel": "stable"})
	c := e.want(200, "POST", base+"/channels/stable/publish", api,
		map[string]any{"release_id": rel, "retries": 1, "retry_wait_seconds": 20}).json(t)
	if c["retries"] != float64(1) || c["retry_wait_seconds"] != float64(20) {
		t.Fatalf("channel: %v", c)
	}
	// Publishing again without a rule keeps the one the channel has.
	c = e.want(200, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": rel}).json(t)
	if c["retries"] != float64(1) || c["retry_wait_seconds"] != float64(20) {
		t.Fatalf("channel after a publish without a rule: %v", c)
	}
	e.want(400, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": rel, "retries": -1})
	e.complete("acme", "dev1", dev, "failure")
	e.due()
	if !e.complete("acme", "dev1", dev, "failure") {
		t.Fatal("the channel's deployment was not retried")
	}
	e.due()
	if l := e.deployments("dev1", api); len(l) != 2 || e.complete("acme", "dev1", dev, "failure") {
		t.Fatalf("the channel's deployment was retried more than once: %d deployments", len(l))
	}
}

// A connected device gets a retry when it is due, without asking.
func TestRetryNative(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	token := e.device("acme", api, "dev1")
	rel, _ := e.release("acme", api, "1.0")
	d, _ := e.connect("acme", "dev1", token, map[string]any{"swupdate": "2026.05"})
	first := e.want(201, "POST", "/api/v1/tenants/acme/deployments", api, map[string]any{
		"controller_id": "dev1", "release_id": rel, "retries": 1}).json(t)
	got := d.recv("deploy")
	if got["deployment"] != first["id"] {
		t.Fatalf("deploy: %v", got)
	}
	d.status(first["id"], "failure")
	d.recv("ack")
	l := e.deployments("dev1", api)
	if len(l) != 2 || l[1]["status"] != "pending" {
		t.Fatalf("after the failure: %v", l)
	}
	e.due()
	if got = d.recv("deploy"); got["deployment"] != l[1]["id"] {
		t.Fatalf("the retry: %v, want deployment %v", got, l[1]["id"])
	}
}
