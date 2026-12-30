// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"
)

// With the tenant's approval on, the start of a rollout is asked for, and an
// admin approves or denies it.
func TestRolloutApproval(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	admin := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	operator := "Bearer " + e.want(201, "POST", base+"/tokens", admin, map[string]any{"name": "work", "role": "operator"}).
		json(t)["token"].(string)
	token := e.device("acme", admin, "dev1")
	rel, _ := e.release("acme", admin, "1.0")

	create := func(name string) string {
		t.Helper()
		r := e.want(201, "POST", base+"/rollouts", operator, map[string]any{"name": name, "release_id": rel}).json(t)
		return jsonNumber(r["id"].(float64))
	}
	get := func(id string) map[string]any {
		t.Helper()
		return e.want(200, "GET", base+"/rollouts/"+id, operator, nil).json(t)
	}
	deployments := func() int {
		t.Helper()
		e.tick()
		return len(e.list(base+"/deployments", admin))
	}

	// Off by default: a rollout starts as it always did, and nobody is asked.
	if s := e.want(200, "GET", base, admin, nil).json(t); s["rollout_approval"] != false {
		t.Fatalf("a new tenant: rollout_approval = %v", s["rollout_approval"])
	}
	plain := create("plain")
	if r := get(plain); r["approval_needed"] != false || r["approval"] != nil {
		t.Fatalf("a rollout without the approval: %v", r)
	}
	e.want(409, "POST", base+"/rollouts/"+plain+"/approve", admin, nil)
	if r := e.want(200, "POST", base+"/rollouts/"+plain+"/start", operator, nil).json(t); r["status"] != "running" || r["approval"] != nil {
		t.Fatalf("started without the approval: %v", r)
	}
	e.want(200, "POST", base+"/rollouts/"+plain+"/stop", operator, nil)

	// The setting is the admin's.
	e.want(403, "PATCH", base, operator, map[string]any{"rollout_approval": true})
	if s := e.want(200, "PATCH", base, admin, map[string]any{"rollout_approval": true}).json(t); s["rollout_approval"] != true {
		t.Fatalf("after switching it on: %v", s["rollout_approval"])
	}

	// The operator asks for the start; nothing is deployed.
	first := create("first")
	if r := get(first); r["approval_needed"] != true {
		t.Fatalf("approval_needed: %v", r["approval_needed"])
	}
	r := e.want(200, "POST", base+"/rollouts/"+first+"/start", operator, nil).json(t)
	approval, _ := r["approval"].(map[string]any)
	if r["status"] != "waiting_approval" || approval == nil || approval["requested_by"] != "token:work" ||
		approval["decision"] != nil {
		t.Fatalf("after asking for the start: %v", r)
	}
	if n := deployments(); n != 0 {
		t.Fatalf("a rollout that waits for its approval made %d deployments", n)
	}
	// Asking again changes nothing, and an operator cannot decide.
	e.want(409, "POST", base+"/rollouts/"+first+"/start", operator, nil)
	e.want(403, "POST", base+"/rollouts/"+first+"/approve", operator, nil)
	e.want(403, "POST", base+"/rollouts/"+first+"/deny", operator, nil)
	e.want(409, "POST", base+"/rollouts/"+first+"/pause", operator, nil)

	// The admin denies it, with a remark. The start can be asked for again.
	r = e.want(200, "POST", base+"/rollouts/"+first+"/deny", admin, map[string]any{"remark": "not before the audit"}).json(t)
	approval = r["approval"].(map[string]any)
	if r["status"] != "denied" || approval["decision"] != "denied" || approval["decided_by"] != "token:ci" ||
		approval["remark"] != "not before the audit" || !strings.Contains(r["note"].(string), "not before the audit") {
		t.Fatalf("after the denial: %v", r)
	}
	e.want(409, "POST", base+"/rollouts/"+first+"/approve", admin, nil)
	if n := deployments(); n != 0 {
		t.Fatalf("a denied rollout made %d deployments", n)
	}
	r = e.want(200, "POST", base+"/rollouts/"+first+"/start", operator, nil).json(t)
	if approval = r["approval"].(map[string]any); r["status"] != "waiting_approval" || approval["decision"] != nil || approval["remark"] != "" {
		t.Fatalf("asked for again: %v", r)
	}

	// The admin approves: the rollout runs, and the decision stays with it.
	r = e.want(200, "POST", base+"/rollouts/"+first+"/approve", admin, map[string]any{"remark": "go"}).json(t)
	approval = r["approval"].(map[string]any)
	if r["status"] != "running" || approval["decision"] != "approved" || approval["decided_by"] != "token:ci" || approval["remark"] != "go" {
		t.Fatalf("after the approval: %v", r)
	}
	if n := deployments(); n != 1 {
		t.Fatalf("an approved rollout made %d deployments, want 1", n)
	}
	e.complete("acme", "dev1", token, "success")
	second := create("second")
	e.want(200, "POST", base+"/rollouts/"+second+"/start", operator, map[string]any{"start_at": time.Now().Add(time.Hour)})

	// A start at a later time is asked for with its time, and is scheduled
	// when it is approved. An admin may approve what they asked for.
	if r = get(second); r["status"] != "waiting_approval" || r["start_at"] == nil {
		t.Fatalf("a later start that was asked for: %v", r)
	}
	if r = e.want(200, "POST", base+"/rollouts/"+second+"/approve", admin, nil).json(t); r["status"] != "scheduled" {
		t.Fatalf("a later start that was approved: %v", r["status"])
	}
	// It has its approval: a new time, or a start now, is not asked for again.
	if r = get(second); r["approval_needed"] != false {
		t.Fatalf("approval_needed of a scheduled rollout: %v", r["approval_needed"])
	}
	// Pausing, resuming and stopping need no approval.
	e.want(200, "POST", base+"/rollouts/"+second+"/pause", operator, nil)
	e.want(200, "POST", base+"/rollouts/"+second+"/resume", operator, nil)
	e.want(200, "POST", base+"/rollouts/"+second+"/stop", operator, nil)

	own := e.want(201, "POST", base+"/rollouts", admin, map[string]any{"name": "own", "release_id": rel}).json(t)
	ownID := jsonNumber(own["id"].(float64))
	if r = e.want(200, "POST", base+"/rollouts/"+ownID+"/start", admin, nil).json(t); r["status"] != "waiting_approval" {
		t.Fatalf("an admin's own rollout started without the second step: %v", r["status"])
	}
	if r = e.want(200, "POST", base+"/rollouts/"+ownID+"/approve", admin, nil).json(t); r["status"] != "running" {
		t.Fatalf("an admin's own rollout after the approval: %v", r["status"])
	}
	e.want(200, "POST", base+"/rollouts/"+ownID+"/stop", admin, nil)

	// A rollout that waits can be deleted, and one that waits when the
	// approval is switched off can be started.
	gone := create("gone")
	e.want(200, "POST", base+"/rollouts/"+gone+"/start", operator, nil)
	e.want(204, "DELETE", base+"/rollouts/"+gone, operator, nil)
	left := create("left")
	e.want(200, "POST", base+"/rollouts/"+left+"/start", operator, nil)
	e.want(200, "PATCH", base, admin, map[string]any{"rollout_approval": false})
	if r = e.want(200, "POST", base+"/rollouts/"+left+"/start", operator, nil).json(t); r["status"] != "running" {
		t.Fatalf("a waiting rollout after the approval was switched off: %v", r["status"])
	}
	e.want(200, "POST", base+"/rollouts/"+left+"/stop", operator, nil)

	// The audit log has who asked and who decided, with the remark.
	var events []string
	for _, a := range e.list(base+"/audit", admin) {
		event, _ := a["event"].(string)
		if strings.HasPrefix(event, "rollout.approv") || event == "rollout.denied" {
			detail, _ := a["detail"].(map[string]any)
			remark, _ := detail["remark"].(string)
			events = append(events, event+" "+a["actor"].(string)+" "+remark)
		}
	}
	for _, want := range []string{"rollout.approval_requested token:work ", "rollout.denied token:ci not before the audit",
		"rollout.approved token:ci go"} {
		found := false
		for _, got := range events {
			found = found || got == want
		}
		if !found {
			t.Fatalf("the audit log lacks %q: %v", want, events)
		}
	}

	// The web UI: the box in the settings, and on the rollout's page the
	// request and the two buttons for an admin.
	e.want(200, "PATCH", base, admin, map[string]any{"rollout_approval": true})
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	b := e.browser()
	b.mustGet("/ui/t/acme/settings", `name="rollout_approval" checked>`)
	ui := create("ui")
	page := b.mustGet("/ui/t/acme/rollouts/"+ui, `<button>Ask for the start</button>`)
	if strings.Contains(page, ">Approve<") {
		t.Fatalf("a rollout whose start was not asked for offers to approve it:\n%s", page)
	}
	csrf := b.csrf("/ui/t/acme/rollouts/" + ui)
	form := func(action, remark string) {
		t.Helper()
		b.post("/ui/t/acme/do/"+action, map[string][]string{"csrf": {csrf}, "rollout": {ui}, "remark": {remark},
			"back": {"/ui/t/acme/rollouts/" + ui}})
	}
	form("rollout-start", "")
	page = b.mustGet("/ui/t/acme/rollouts/"+ui, `<span class="state waiting_approval">waiting approval</span>`)
	for _, want := range []string{`<button>Approve</button>`, `formaction="/ui/t/acme/do/rollout-deny">Deny</button>`,
		`<dt>Approval</dt><dd>start asked for by user:root@example.com`, `no decision yet`} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page of a rollout that waits lacks %s:\n%s", want, page)
		}
	}
	b.mustGet("/ui/t/acme/rollouts", `<span class="state waiting_approval">waiting approval</span>`)
	b.mustGet("/ui/t/acme/", `<b>1</b><span>rollouts waiting for approval</span>`)
	form("rollout-deny", "wrong release")
	page = b.mustGet("/ui/t/acme/rollouts/"+ui, `<span class="state denied">denied</span>`)
	if !strings.Contains(page, "denied by user:root@example.com") || !strings.Contains(page, "wrong release") ||
		!strings.Contains(page, `<button>Ask for the start</button>`) {
		t.Fatalf("the page of a denied rollout:\n%s", page)
	}
	form("rollout-start", "")
	form("rollout-approve", "fine")
	page = b.mustGet("/ui/t/acme/rollouts/"+ui, `<span class="state running">running</span>`)
	if !strings.Contains(page, "approved by user:root@example.com") || !strings.Contains(page, ": fine") {
		t.Fatalf("the page of an approved rollout:\n%s", page)
	}
}
