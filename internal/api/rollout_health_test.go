// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
)

func TestRolloutMetricConditions(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	rel, _ := e.release("acme", api, "1.0")
	rel2, _ := e.release("acme", api, "2.0")
	tokens := map[string]string{}
	devices := []string{"d1", "d2", "d3", "d4"}
	for _, cid := range devices {
		tokens[cid] = e.device("acme", api, cid)
	}
	hot := map[string]any{"metric": "temp_c", "op": "above", "threshold": 80}
	body := func(release float64, extra map[string]any) map[string]any {
		b := map[string]any{"name": "watched", "release_id": release, "steps": []int{50, 100}}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}

	// Metrics are off: a rollout cannot watch them.
	e.want(400, "POST", base+"/rollouts", api, body(rel, map[string]any{"metric_conditions": []any{hot}}))
	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 60})
	for _, bad := range []map[string]any{
		{"metric_conditions": []any{map[string]any{"metric": "temp_c", "op": "over", "threshold": 80}}},
		{"metric_conditions": []any{map[string]any{"metric": "temp_c", "op": "above"}}},
		{"metric_conditions": []any{map[string]any{"metric": "Temp", "op": "above", "threshold": 1}}},
		{"metric_conditions": []any{hot}, "metric_fail_percent": 101},
		{"metric_conditions": []any{hot}, "metric_wait_seconds": 5},
		{"metric_fail_percent": 20},
		{"metric_conditions": []any{hot, hot, hot, hot, hot, hot, hot, hot, hot}},
	} {
		e.want(400, "POST", base+"/rollouts", api, body(rel, bad))
	}
	// A rollout without conditions is as before.
	plain := e.want(201, "POST", base+"/rollouts", api, body(rel, nil)).json(t)
	if c, _ := plain["metric_conditions"].([]any); c == nil || len(c) != 0 || plain["watching_step"] != nil {
		t.Fatalf("a rollout without conditions: %v", plain)
	}
	e.want(204, "DELETE", base+"/rollouts/"+jsonNumber(plain["id"].(float64)), api, nil)

	r := e.want(201, "POST", base+"/rollouts", api, body(rel, map[string]any{"metric_conditions": []any{hot,
		map[string]any{"metric": "mem_mb", "op": "below", "threshold": 50}}})).json(t)
	// Without a wait: twice the interval of the metrics.
	if r["metric_wait_seconds"] != float64(120) || r["metric_fail_percent"] != float64(10) || len(r["metric_conditions"].([]any)) != 2 {
		t.Fatalf("the rollout's conditions: %v", r)
	}
	path := base + "/rollouts/" + jsonNumber(r["id"].(float64))
	show := func() map[string]any { return e.want(200, "GET", path, api, nil).json(t) }
	steps := func() string {
		var s []string
		for _, st := range show()["steps"].([]any) {
			s = append(s, st.(map[string]any)["status"].(string))
		}
		return strings.Join(s, " ")
	}
	// install lets the devices that have a deployment install it.
	install := func() (done []string) {
		t.Helper()
		for _, cid := range devices {
			if e.complete("acme", cid, tokens[cid], "success") {
				done = append(done, cid)
			}
		}
		return done
	}
	report := func(cid string, values map[string]any) {
		t.Helper()
		e.sql(`UPDATE devices SET metrics_at = NULL WHERE controller_id = $1`, cid)
		e.want(200, "POST", "/acme/controller/v1/"+cid+"/metrics", tokens[cid], map[string]any{"values": values})
	}
	// later lets the time of the watch pass.
	later := func() { e.sql(`UPDATE rollout_groups SET watch_from = watch_from - interval '1 hour'`) }

	// A hot device before the update says nothing about the update.
	report("d1", map[string]any{"temp_c": 95})
	report("d2", map[string]any{"temp_c": 95})
	report("d3", map[string]any{"temp_c": 95})
	report("d4", map[string]any{"temp_c": 95})
	e.want(200, "POST", path+"/start", api, nil)
	e.tick()
	first := install()
	if len(first) != 2 {
		t.Fatalf("the first step has %v", first)
	}
	// Installed: the step is not closed, it is watched, and the next one waits.
	e.tick()
	if s := show(); steps() != "running scheduled" || s["watching_step"] != float64(1) || s["watching_since"] == nil || s["status"] != "running" {
		t.Fatalf("after the first step installed: steps %q, %v", steps(), s)
	}
	e.tick()
	if len(install()) != 0 {
		t.Fatal("the second step began while the first is watched")
	}
	// The time is over and nobody reported since: that is not "well".
	later()
	e.tick()
	if s := show(); s["status"] != "paused" || !strings.Contains(s["note"].(string), "none of the 2 devices that installed sent metrics") {
		t.Fatalf("no device reported: %v, %v", s["status"], s["note"])
	}
	// Resumed, the step is watched anew; one of the two is too hot: more than 10 %.
	e.want(200, "POST", path+"/resume", api, nil)
	report(first[0], map[string]any{"temp_c": 91, "mem_mb": 200})
	report(first[1], map[string]any{"temp_c": 60, "mem_mb": 200})
	e.tick()
	if s := show(); s["status"] != "running" || s["watching_step"] != float64(1) {
		t.Fatalf("after the resume the step is not watched again: %v, %v", s["status"], s["watching_step"])
	}
	later()
	e.tick()
	s := show()
	if s["status"] != "paused" || !strings.Contains(s["note"].(string), "Step 1: 1 of the 2 devices that sent metrics after the update are beyond a limit") ||
		!strings.Contains(s["note"].(string), "temp_c above 80, mem_mb below 50") || !strings.Contains(s["note"].(string), "more than 10 %") {
		t.Fatalf("one device too hot: %v, %v", s["status"], s["note"])
	}
	if len(e.list(base+"/alerts", api)) != 0 {
		t.Fatal("the rollout's conditions raised an alert")
	}
	// It cooled down: the step is closed and the next one begins.
	report(first[0], map[string]any{"temp_c": 70, "mem_mb": 200})
	e.want(200, "POST", path+"/resume", api, nil)
	later()
	e.tick()
	if steps() != "finished running" || show()["watching_step"] != nil {
		t.Fatalf("after the first step was found well: %q", steps())
	}
	second := install()
	if len(second) != 2 {
		t.Fatalf("the second step has %v", second)
	}
	// The other condition, at its limit: within it.
	report(second[0], map[string]any{"temp_c": 80, "mem_mb": 50})
	report(second[1], map[string]any{"mem_mb": 300})
	e.tick()
	if show()["watching_step"] != float64(2) {
		t.Fatal("the second step is not watched")
	}
	later()
	e.tick()
	if s := show(); s["status"] != "finished" || steps() != "finished finished" {
		t.Fatalf("the rollout: %v, steps %q, %v", s["status"], steps(), s["note"])
	}

	// A share that is allowed: one of four beyond the limit, with 30 %.
	r = e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "tolerant", "release_id": rel2, "steps": []int{100},
		"metric_conditions":   []any{map[string]any{"metric": "mem_mb", "op": "below", "threshold": 50}},
		"metric_fail_percent": 30, "metric_wait_seconds": 30}).json(t)
	path = base + "/rollouts/" + jsonNumber(r["id"].(float64))
	e.want(200, "POST", path+"/start", api, nil)
	e.tick()
	if len(install()) != 4 {
		t.Fatal("not all four devices installed")
	}
	for i, cid := range devices {
		report(cid, map[string]any{"mem_mb": []int{10, 300, 300, 300}[i]})
	}
	e.tick()
	later()
	e.tick()
	if s := show(); s["status"] != "finished" {
		t.Fatalf("one of four below the limit with 30 %% allowed: %v, %v", s["status"], s["note"])
	}

	// Devices that run the release already: nothing to watch.
	r = e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "again", "release_id": rel2, "steps": []int{100},
		"metric_conditions": []any{hot}}).json(t)
	path = base + "/rollouts/" + jsonNumber(r["id"].(float64))
	e.want(200, "POST", path+"/start", api, nil)
	e.tick()
	later()
	e.tick()
	if s := show(); s["status"] != "finished" {
		t.Fatalf("a rollout of what the devices run already: %v, %v", s["status"], s["note"])
	}
}

// A step that its time limit closed is watched like any other, and after
// a resume it is judged by the watch alone: the time limit does not run
// once more first.
func TestRolloutMetricConditionsAfterTimeLimit(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	rel, _ := e.release("acme", api, "1.0")
	here, away := e.device("acme", api, "here"), e.device("acme", api, "away")
	_ = away
	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 60})
	r := e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "limited", "release_id": rel,
		"steps": []int{100}, "success_percent": 50, "step_timeout_seconds": 3600,
		"metric_conditions": []any{map[string]any{"metric": "temp_c", "op": "above", "threshold": 80}}}).json(t)
	path := base + "/rollouts/" + jsonNumber(r["id"].(float64))
	show := func() map[string]any { return e.want(200, "GET", path, api, nil).json(t) }
	report := func(temp int) {
		t.Helper()
		e.sql(`UPDATE devices SET metrics_at = NULL WHERE controller_id = 'here'`)
		e.want(200, "POST", "/acme/controller/v1/here/metrics", here, map[string]any{"values": map[string]any{"temp_c": temp}})
	}
	timeouts := func() (n int) {
		for _, a := range e.list(base+"/audit", api) {
			if a["event"] == "rollout.step.timeout" {
				n++
			}
		}
		return n
	}
	e.want(200, "POST", path+"/start", api, nil)
	e.tick()
	// One device installs, the other stays away. With a threshold of
	// 100 % installed the step would wait; make it wait for the limit.
	e.sql(`UPDATE rollouts SET success_percent = 100 WHERE name = 'limited'`)
	if !e.complete("acme", "here", here, "success") {
		t.Fatal("the device had nothing to install")
	}
	e.tick()
	if show()["watching_step"] != nil {
		t.Fatal("the step is watched before its devices have installed or its time is over")
	}
	e.sql(`UPDATE rollout_groups SET clock_at = clock_at - interval '2 hours'`)
	e.tick()
	s := show()
	if s["status"] != "running" || s["watching_step"] != float64(1) || s["steps"].([]any)[0].(map[string]any)["timed_out"] != true {
		t.Fatalf("after the time limit the step is not watched: %v", s)
	}
	report(95)
	e.tick()
	e.sql(`UPDATE rollout_groups SET watch_from = watch_from - interval '1 hour'`)
	e.tick()
	if s := show(); s["status"] != "paused" || !strings.Contains(s["note"].(string), "1 of the 1 devices that sent metrics") {
		t.Fatalf("the device that installed is too hot: %v, %v", s["status"], s["note"])
	}
	// Resumed: the limit counts anew, but the watch does not wait for it.
	report(40)
	e.want(200, "POST", path+"/resume", api, nil)
	e.tick()
	e.sql(`UPDATE rollout_groups SET watch_from = watch_from - interval '1 hour'`)
	e.tick()
	if s := show(); s["status"] != "finished" {
		t.Fatalf("after the resume the step waits for its time limit again: %v, %v", s["status"], s["note"])
	}
	if n := timeouts(); n != 1 {
		t.Fatalf("the time limit of the step is in the audit log %d times", n)
	}
}

func TestParseMetricConditions(t *testing.T) {
	c, err := parseMetricConditions(" temp_c above 80 ,mem_mb below 49.5, ")
	if err != nil || len(c) != 2 || c[0].String() != "temp_c above 80" || c[1].String() != "mem_mb below 49.5" {
		t.Fatalf("%v, %v", c, err)
	}
	for _, bad := range []string{"temp_c above", "temp_c above hot", "temp_c 80", "a b c d"} {
		if _, err := parseMetricConditions(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
