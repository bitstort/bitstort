// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// person is somebody logged in, who reads the API with the session.
type person struct {
	*browser
}

func (e *env) person(idp *fakeIDP, email string) person {
	e.t.Helper()
	idp.email, idp.subject = email, "sub-"+email
	p := person{e.browser()}
	if code, _ := p.get("/ui/t/acme/"); code != 200 {
		e.t.Fatalf("%s cannot log in: %d", email, code)
	}
	return p
}

// read gets a list of the API and returns one field of each entry.
func (p person) read(path, field string) string {
	p.t.Helper()
	code, body := p.open("/api/v1/tenants/acme/" + path)
	if code != 200 {
		p.t.Fatalf("GET %s: %d %s", path, code, body)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		p.t.Fatalf("GET %s: %v in %s", path, err, body)
	}
	out := []string{}
	for _, item := range list {
		switch v := item[field].(type) {
		case string:
			out = append(out, v)
		case float64:
			out = append(out, jsonNumber(v))
		}
	}
	return strings.Join(out, " ")
}

func (p person) status(path string) int {
	p.t.Helper()
	code, _ := p.open("/api/v1/tenants/acme/" + path)
	return code
}

// do sends a form of the UI and returns the page that follows.
func (p person) do(op string, form url.Values) string {
	p.t.Helper()
	form.Set("csrf", p.csrf("/ui/t/acme/"))
	_, body := p.post("/ui/t/acme/do/"+op, form)
	return body
}

// A person limited to groups of devices sees and changes what belongs to
// the devices of those groups, by every way in.
func TestLimitedToGroups(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	tokens := map[string]string{}
	for cid, location := range map[string]string{"n1": "north", "n2": "north", "s1": "south"} {
		tokens[cid] = e.device("acme", api, cid)
		e.want(200, "PATCH", base+"/devices/"+cid, api, map[string]any{"location": location})
	}
	e.want(200, "PATCH", base+"/devices/n2", api, map[string]any{"tags": []string{"lab"}, "hardware": "box-b"})
	e.sql(`UPDATE devices SET attributes = '{"line": "7"}' WHERE controller_id = 'n2'`)
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "north", "location": "north"})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "south", "location": "south"})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "line7", "tags": []string{"lab"}, "hardware": "box-b",
		"attributes": map[string]string{"line": "7"}})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "line8", "tags": []string{"lab"}, "hardware": "box-b",
		"attributes": map[string]string{"line": "8"}})
	rel, _ := e.release("acme", api, "1.0")
	release := jsonNumber(rel)

	// Who is limited to what.
	users := base + "/users"
	e.want(400, "POST", users, api, map[string]any{"email": "boss@example.com", "role": "admin", "groups": []string{"north"}})
	e.want(400, "POST", users, api, map[string]any{"email": "nora@example.com", "role": "operator", "groups": []string{"west"}})
	u := e.want(201, "POST", users, api, map[string]any{"email": "nora@example.com", "role": "operator",
		"groups": []string{"north", "north"}}).json(t)
	if len(u["groups"].([]any)) != 1 {
		t.Fatalf("a limited person: %v", u)
	}
	e.want(201, "POST", users, api, map[string]any{"email": "vic@example.com", "role": "viewer", "groups": []string{}})
	e.want(201, "POST", users, api, map[string]any{"email": "lina@example.com", "role": "viewer", "groups": []string{"line7"}})
	e.want(201, "POST", users, api, map[string]any{"email": "otto@example.com", "role": "viewer", "groups": []string{"line8", "south"}})
	e.want(201, "POST", users, api, map[string]any{"email": "ada@example.com", "role": "operator"})
	for _, p := range e.list(users, api) {
		switch p["email"] {
		case "nora@example.com":
			if g := p["groups"].([]any); len(g) != 1 || g[0] != "north" {
				t.Fatalf("nora: %v", p)
			}
		case "vic@example.com":
			if g, limited := p["groups"].([]any); !limited || len(g) != 0 {
				t.Fatalf("vic: %v", p)
			}
		case "ada@example.com":
			if p["groups"] != nil {
				t.Fatalf("ada: %v", p)
			}
		}
	}

	// What was there before: a deployment and a rollout in each part.
	south := e.deploy("acme", api, "s1", rel)
	north := e.deploy("acme", api, "n2", rel)
	rollout := func(name, group string) string {
		filter := map[string]any{}
		if group != "" {
			filter["group"] = group
		}
		return jsonNumber(e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": name, "release_id": rel,
			"filter": filter, "steps": []int{100}}).json(t)["id"].(float64))
	}
	forSouth, forNorth, forAll := rollout("to-south", "south"), rollout("to-north", "north"), rollout("to-all", "")

	nora := e.person(idp, "nora@example.com")
	// Devices, groups, deployments and rollouts: the own ones.
	if got := nora.read("devices", "controller_id"); got != "n1 n2" {
		t.Fatalf("nora's devices: %q", got)
	}
	if got := nora.read("groups", "name"); got != "north" {
		t.Fatalf("nora's groups: %q", got)
	}
	if got := nora.read("deployments", "id"); got != north {
		t.Fatalf("nora's deployments: %q, not %s", got, north)
	}
	if got := nora.read("rollouts", "id"); got != forNorth {
		t.Fatalf("nora's rollouts: %q, not %s", got, forNorth)
	}
	for path, want := range map[string]int{"devices/n1": 200, "devices/s1": 404, "deployments/" + north: 200, "deployments/" + south: 404,
		"rollouts/" + forNorth: 200, "rollouts/" + forSouth: 404, "rollouts/" + forAll: 404, "groups/north": 200, "groups/south": 404,
		"devices?group=south": 400, "audit": 403, "audit/export": 403, "users": 403, "releases": 200, "channels": 200} {
		if got := nora.status(path); got != want {
			t.Errorf("nora, %s: %d, not %d", path, got, want)
		}
	}
	if got := nora.read("enrolments", "id"); got != "" {
		t.Fatalf("nora sees keys that wait: %q", got)
	}
	// The pages say so, and leave out what is not for her.
	page := nora.mustGet("/ui/t/acme/devices", `You see the devices of the group <a href="/ui/t/acme/groups/north">north</a>`)
	for _, gone := range []string{"/ui/t/acme/audit", "/ui/t/acme/enrolments", "New device", ">s1<"} {
		if strings.Contains(page, gone) {
			t.Errorf("nora's page of devices has %q", gone)
		}
	}
	if !strings.Contains(nora.mustGet("/ui/t/acme/devices/n1?tab=deployments", "Deploy a release"), ">Deploy<") {
		t.Error("nora has no form to deploy to her device")
	}
	if code, _ := nora.get("/ui/t/acme/devices/s1"); code != 404 {
		t.Errorf("nora opens the page of another device: %d", code)
	}
	if strings.Contains(nora.mustGet("/ui/t/acme/releases", "image"), "New release") {
		t.Error("nora is given the form for a release")
	}

	// She deploys to her devices, and to no other.
	if body := nora.do("deploy", url.Values{"controller_id": {"n1"}, "release_id": {release}}); !strings.Contains(body, "Deployment created.") {
		t.Fatalf("nora deploys to her device:\n%s", body)
	}
	if body := nora.do("deploy", url.Values{"controller_id": {"s1"}, "release_id": {release}}); strings.Contains(body, "Deployment created.") {
		t.Fatal("nora deployed to another device")
	}
	if got := len(e.list(base+"/deployments?device=s1", api)); got != 1 {
		t.Fatalf("s1 has %d deployments", got)
	}
	if body := nora.do("deployment-cancel", url.Values{"action": {south}}); strings.Contains(body, "Cancel requested.") ||
		e.deploymentStatus("acme", api, south) != "pending" {
		t.Fatal("nora cancelled a deployment of another device")
	}
	if body := nora.do("deployment-cancel", url.Values{"action": {north}}); !strings.Contains(body, "Cancel requested.") {
		t.Fatalf("nora cancels a deployment of her device:\n%s", body)
	}
	// A rollout for her group; for another group or for none it is refused.
	ro := func(name, group string) string {
		return nora.do("rollout-create", url.Values{"name": {name}, "release_id": {release}, "group": {group}, "steps": {"100"},
			"success_percent": {"100"}, "error_percent": {"10"}})
	}
	if body := ro("nora-north", "north"); strings.Contains(body, "banner err") {
		t.Fatalf("nora makes a rollout for her group:\n%s", body)
	}
	if body := ro("nora-south", "south"); !strings.Contains(body, "banner err") {
		t.Fatal("nora made a rollout for another group")
	}
	if body := ro("nora-all", ""); !strings.Contains(body, "Name the group the rollout is for") {
		t.Fatalf("nora made a rollout for all devices:\n%s", body)
	}
	names := []string{}
	for _, r := range e.list(base+"/rollouts", api) {
		names = append(names, r["name"].(string))
	}
	if got := strings.Join(names, " "); strings.Contains(got, "nora-south") || strings.Contains(got, "nora-all") || !strings.Contains(got, "nora-north") {
		t.Fatalf("rollouts after nora's tries: %s", got)
	}
	if body := nora.do("rollout-stop", url.Values{"rollout": {forSouth}}); !strings.Contains(body, "banner err") {
		t.Fatal("nora stopped a rollout of another group")
	}
	// What is about all devices of the tenant is not hers to change.
	for op, form := range map[string]url.Values{
		"release-create":    {"name": {"image"}, "version": {"9"}},
		"release-delete":    {"release": {release}},
		"device-edit":       {"cid": {"n1"}, "location": {"south"}},
		"device-create":     {"controller_id": {"n9"}},
		"device-delete":     {"cid": {"n1"}},
		"group-create":      {"name": {"mine"}, "location": {"south"}},
		"group-delete":      {"group": {"north"}},
		"channel-create":    {"name": {"beta"}},
		"cve-decide":        {"decision": {"accepted"}, "reason": {"so"}, "finding": {"CVE-1 x"}},
		"alert-rule-create": {"metric": {"temp"}, "op": {"above"}, "threshold": {"1"}},
	} {
		if body := nora.do(op, form); !strings.Contains(body, "not for somebody who is limited to groups of devices") {
			t.Errorf("%s by nora is not refused:\n%.300s", op, body[max(0, strings.Index(body, "<main>")):])
		}
	}
	if got := len(e.list(base+"/releases", api)) + len(e.list(base+"/groups", api)) + len(e.list(base+"/devices", api)); got != 1+4+3 {
		t.Fatalf("something changed: %d releases, groups and devices", got)
	}
	// What she did is in the audit log, with her name, for those who see it.
	if logged := e.list(base+"/audit?q=nora", api); len(logged) < 3 {
		t.Fatalf("%d entries of nora in the audit log", len(logged))
	}

	// The conditions of a group, as the database reads them: tags, a
	// hardware type and an attribute together.
	if got := e.person(idp, "lina@example.com").read("devices", "controller_id"); got != "n2" {
		t.Fatalf("lina's devices: %q", got)
	}
	// Two groups: the devices of either.
	if got := e.person(idp, "otto@example.com").read("devices", "controller_id"); got != "s1" {
		t.Fatalf("otto's devices: %q", got)
	}
	// Limited to no group: no device, and not all of them.
	vic := e.person(idp, "vic@example.com")
	if got := vic.read("devices", "controller_id") + vic.read("deployments", "id") + vic.read("rollouts", "id") + vic.read("groups", "name"); got != "" {
		t.Fatalf("vic sees %q", got)
	}
	vic.mustGet("/ui/t/acme/devices", "You see the devices of no group")
	// Not limited: everything, as before.
	ada := e.person(idp, "ada@example.com")
	if got := ada.read("devices", "controller_id"); got != "n1 n2 s1" || ada.status("audit") != 200 {
		t.Fatalf("ada's devices: %q", got)
	}
	if strings.Contains(ada.mustGet("/ui/t/acme/devices", "New device"), "You see the devices of") {
		t.Fatal("ada is told she is limited")
	}

	// A device that leaves the group leaves her sight, with what it has.
	e.want(200, "PATCH", base+"/devices/n2", api, map[string]any{"location": "south"})
	if got := nora.read("devices", "controller_id"); got != "n1" || nora.status("deployments/"+north) != 404 {
		t.Fatalf("after n2 moved: %q", got)
	}
	// The devices themselves are not limited by anything of this.
	for cid, token := range tokens {
		e.want(200, "GET", "/acme/controller/v1/"+cid, token, nil)
	}
	e.tick()
	// The group is deleted: she sees nothing, and not everything.
	e.want(204, "DELETE", base+"/rollouts/"+forNorth, api, nil)
	for _, r := range e.list(base+"/rollouts", api) {
		if r["name"] == "nora-north" {
			e.want(204, "DELETE", base+"/rollouts/"+jsonNumber(r["id"].(float64)), api, nil)
		}
	}
	e.want(204, "DELETE", base+"/groups/north", api, nil)
	if got := nora.read("devices", "controller_id") + nora.read("groups", "name"); got != "" {
		t.Fatalf("after her group was deleted nora sees %q", got)
	}
	// The limit is taken away.
	e.want(201, "POST", users, api, map[string]any{"email": "nora@example.com", "role": "operator"})
	if got := nora.read("devices", "controller_id"); got != "n1 n2 s1" {
		t.Fatalf("nora without a limit: %q", got)
	}
}
