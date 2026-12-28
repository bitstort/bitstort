// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/url"
	"sort"
	"strings"
	"testing"
)

func TestGroups(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	otherAPI := e.tenant("other")
	const base = "/api/v1/tenants/acme"
	tokens := map[string]string{}
	for _, cid := range []string{"gw1", "gw2", "gw3", "hmi1", "hmi2"} {
		tokens[cid] = e.device("acme", api, cid)
	}
	e.device("other", otherAPI, "gw1")
	rel, _ := e.release("acme", api, "1.0")
	set := func(cid string, body map[string]any) map[string]any {
		t.Helper()
		return e.want(200, "PATCH", base+"/devices/"+cid, api, body).json(t)
	}
	// members are the devices a list shows for a query.
	members := func(query string) string {
		t.Helper()
		ids := []string{}
		for _, d := range e.list(base+"/devices?"+query, api) {
			ids = append(ids, d["controller_id"].(string))
		}
		sort.Strings(ids)
		return strings.Join(ids, " ")
	}
	count := func(group string) float64 {
		t.Helper()
		return e.want(200, "GET", base+"/groups/"+group, api, nil).json(t)["devices"].(float64)
	}

	// Hardware type and location are set on a device; the hardware type
	// can also come from the device.
	set("gw1", map[string]any{"hardware": "gateway", "location": "Plant A", "tags": []string{"prod"}})
	set("gw2", map[string]any{"hardware": "gateway", "location": "Plant B", "tags": []string{"prod"}})
	set("hmi1", map[string]any{"hardware": "hmi", "location": "Plant A"})
	set("hmi2", map[string]any{"location": "Plant A"})
	e.want(200, "PUT", "/acme/controller/v1/gw3/configData", tokens["gw3"],
		map[string]any{"mode": "replace", "data": map[string]string{"hardware": "gateway"}})
	e.want(200, "PUT", "/acme/controller/v1/hmi2/configData", tokens["hmi2"],
		map[string]any{"mode": "replace", "data": map[string]string{"hardware": "hmi"}})
	if d := e.want(200, "GET", base+"/devices/gw3", api, nil).json(t); d["hardware"] != "gateway" || d["hardware_set"] != "" {
		t.Fatalf("hardware type reported by the device: %v / %v", d["hardware"], d["hardware_set"])
	}
	// What an operator sets wins over what the device says.
	if d := set("hmi2", map[string]any{"hardware": "hmi-v2"}); d["hardware"] != "hmi-v2" || d["location"] != "Plant A" {
		t.Fatalf("hardware type set over the reported one: %v", d)
	}
	if d := set("hmi2", map[string]any{"hardware": ""}); d["hardware"] != "hmi" {
		t.Fatalf("hardware type back to the reported one: %v", d["hardware"])
	}
	e.want(400, "PATCH", base+"/devices/gw1", api, map[string]any{"location": " Plant A"})
	e.want(400, "PATCH", base+"/devices/gw1", api, map[string]any{"hardware": strings.Repeat("x", 129)})
	if got := members("hardware=gateway"); got != "gw1 gw2 gw3" {
		t.Fatalf("devices by hardware type: %q", got)
	}
	if got := members("location=" + url.QueryEscape("Plant A")); got != "gw1 hmi1 hmi2" {
		t.Fatalf("devices by location: %q", got)
	}

	// Groups: by hardware type, by location, by a tag, and by several.
	e.want(400, "POST", base+"/groups", api, map[string]any{"name": "everything"})
	e.want(400, "POST", base+"/groups", api, map[string]any{"name": "bad name", "hardware": "gateway"})
	e.want(400, "POST", base+"/groups", api, map[string]any{"name": "g", "tags": []string{"not a tag"}})
	g := e.want(201, "POST", base+"/groups", api, map[string]any{"name": "gateways", "hardware": "gateway"}).json(t)
	if g["devices"] != float64(3) || g["hardware"] != "gateway" {
		t.Fatalf("group by hardware type: %v", g)
	}
	e.want(409, "POST", base+"/groups", api, map[string]any{"name": "gateways", "location": "Plant A"})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "plant-a", "location": "Plant A"})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "prod", "tags": []string{"prod"}})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "plant-a-gateways", "hardware": "gateway",
		"location": "Plant A"})
	if got := members("group=plant-a"); got != "gw1 hmi1 hmi2" {
		t.Fatalf("group by location: %q", got)
	}
	if got := members("group=prod"); got != "gw1 gw2" {
		t.Fatalf("group by tag: %q", got)
	}
	if got := members("group=plant-a-gateways"); got != "gw1" {
		t.Fatalf("group by hardware type and location: %q", got)
	}
	e.want(400, "GET", base+"/devices?group=nosuch", api, nil)
	// One group says how its devices are doing; the list does not.
	e.want(200, "GET", "/acme/controller/v1/gw1", tokens["gw1"], nil)
	e.sql(`UPDATE devices SET last_poll = now() - interval '30 days' WHERE controller_id = 'hmi1'`)
	e.want(200, "PATCH", base+"/devices/hmi2", api, map[string]any{"disabled": true})
	grp := e.want(200, "GET", base+"/groups/plant-a", api, nil).json(t)
	status, _ := grp["status"].(map[string]any)
	if status["total"] != float64(3) || status["online"] != float64(2) || status["overdue"] != float64(1) ||
		status["never_seen"] != float64(0) || status["disabled"] != float64(1) || grp["devices"] != float64(2) {
		t.Fatalf("status of group plant-a: %v, devices %v", grp["status"], grp["devices"])
	}
	if in, _ := grp["installed"].([]any); len(in) != 1 || in[0].(map[string]any)["devices"] != float64(3) {
		t.Fatalf("installed releases of group plant-a: %v", grp["installed"])
	}
	if e.list(base+"/groups", api)[0]["status"] != nil {
		t.Fatal("the list of groups counts the state of every group's devices")
	}
	e.want(200, "PATCH", base+"/devices/hmi2", api, map[string]any{"disabled": false})
	e.want(404, "GET", base+"/groups/nosuch", api, nil)
	if got := len(e.list(base+"/groups", api)); got != 4 {
		t.Fatalf("%d groups listed", got)
	}

	// Nobody puts a device into a group: it is in it while it matches.
	set("gw3", map[string]any{"location": "Plant A"})
	if got := members("group=plant-a-gateways"); got != "gw1 gw3" {
		t.Fatalf("after a device moved to the location: %q", got)
	}
	// A disabled device is listed, and no rollout reaches it.
	set("gw3", map[string]any{"disabled": true})
	if got, n := members("group=plant-a-gateways"), count("plant-a-gateways"); got != "gw1 gw3" || n != 1 {
		t.Fatalf("with a disabled device: listed %q, counted %v", got, n)
	}
	set("gw3", map[string]any{"disabled": false})

	// A rollout for a group gets the group's devices, and no others.
	e.want(400, "POST", base+"/rollouts", api, map[string]any{"name": "r", "release_id": rel,
		"filter": map[string]any{"group": "nosuch"}, "steps": []int{100}})
	ro := e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "gateways at plant A", "release_id": rel,
		"filter": map[string]any{"group": "plant-a-gateways"}, "steps": []int{100}}).json(t)
	if ro["devices"] != float64(2) {
		t.Fatalf("rollout for a group: %v devices", ro["devices"])
	}
	id := jsonNumber(ro["id"].(float64))
	e.want(200, "POST", base+"/rollouts/"+id+"/start", api, nil)
	e.tick()
	for cid, want := range map[string]int{"gw1": 1, "gw3": 1, "gw2": 0, "hmi1": 0, "hmi2": 0} {
		if got := len(e.list(base+"/deployments?device="+cid, api)); got != want {
			t.Fatalf("%s has %d deployments after the group's rollout, want %d", cid, got, want)
		}
	}
	// A group and another condition: both must hold.
	ro = e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "prod at plant A", "release_id": rel,
		"filter": map[string]any{"group": "plant-a", "tags": []string{"prod"}}, "steps": []int{100}}).json(t)
	if ro["devices"] != float64(1) {
		t.Fatalf("rollout for a group and a tag: %v devices", ro["devices"])
	}
	// The rollout's devices were fixed when it was made: a device that
	// comes into the group later is not in it, and the group can go.
	set("gw2", map[string]any{"location": "Plant A"})
	e.want(204, "DELETE", base+"/groups/plant-a-gateways", api, nil)
	e.want(404, "DELETE", base+"/groups/plant-a-gateways", api, nil)
	if got := e.want(200, "GET", base+"/rollouts/"+id, api, nil).json(t)["devices"]; got != float64(2) {
		t.Fatalf("rollout after its group changed and went: %v devices", got)
	}
	if got := len(e.list(base+"/deployments?device=gw2", api)); got != 0 {
		t.Fatalf("gw2 got %d deployments by joining the group", got)
	}

	// Another tenant sees none of it, and its device of the same name and
	// hardware type is in no group here.
	if got := len(e.list("/api/v1/tenants/other/groups", otherAPI)); got != 0 {
		t.Fatalf("the other tenant sees %d groups", got)
	}
	e.want(404, "GET", "/api/v1/tenants/other/groups/gateways", otherAPI, nil)
	e.want(200, "PATCH", "/api/v1/tenants/other/devices/gw1", otherAPI, map[string]any{"hardware": "gateway"})
	if n := count("gateways"); n != 3 {
		t.Fatalf("group counts %v devices with another tenant's device of the same hardware type", n)
	}
	e.want(201, "POST", "/api/v1/tenants/other/groups", otherAPI, map[string]any{"name": "gateways", "hardware": "gateway"})
	if got := e.want(200, "GET", "/api/v1/tenants/other/groups/gateways", otherAPI, nil).json(t)["devices"]; got != float64(1) {
		t.Fatalf("the other tenant's group of the same name: %v devices", got)
	}
}
