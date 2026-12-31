// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"bitstort/internal/config"

	"github.com/jackc/pgx/v5"
)

// offered polls as the device and returns the address of the deployment
// it is offered, or "".
func (e *env) offered(tenant, cid, auth string) string {
	e.t.Helper()
	return links(e.t, e.want(200, "GET", "/"+tenant+"/controller/v1/"+cid, auth, nil).json(e.t))["deploymentBase"]
}

// With a limit on the tenant, a device is offered its deployment only
// while fewer than that many are under way.
func TestTenantUpdateLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	rel, _ := e.release("acme", admin, "1.0")
	tokens, ids := map[string]string{}, map[string]string{}
	for _, cid := range []string{"dev1", "dev2", "dev3"} {
		tokens[cid] = e.device("acme", admin, cid)
		ids[cid] = e.deploy("acme", admin, cid, rel)
	}
	offered := func(cid string) string { t.Helper(); return e.offered("acme", cid, tokens[cid]) }

	// The setting: a number from 1, or null.
	if s := e.want(200, "GET", base, admin, nil).json(t); s["max_concurrent_updates"] != nil {
		t.Fatalf("a new tenant: max_concurrent_updates = %v", s["max_concurrent_updates"])
	}
	e.want(400, "PATCH", base, admin, map[string]any{"max_concurrent_updates": 0})
	e.want(400, "PATCH", base, admin, map[string]any{"max_concurrent_updates": "many"})
	if s := e.want(200, "PATCH", base, admin, map[string]any{"max_concurrent_updates": 1}).json(t); s["max_concurrent_updates"] != float64(1) {
		t.Fatalf("after setting the limit: %v", s["max_concurrent_updates"])
	}
	// Another change leaves it alone.
	if s := e.want(200, "PATCH", base, admin, map[string]any{"polling_seconds": 60}).json(t); s["max_concurrent_updates"] != float64(1) {
		t.Fatalf("after another change: %v", s["max_concurrent_updates"])
	}

	// The first device that asks gets the place; the others wait, and
	// cannot fetch what they were not offered.
	first := offered("dev1")
	if first == "" {
		t.Fatal("the first device was not offered its deployment")
	}
	if offered("dev2") != "" || offered("dev3") != "" {
		t.Fatal("a second device was offered its deployment beyond the limit")
	}
	e.want(404, "GET", "/acme/controller/v1/dev2/deploymentBase/"+ids["dev2"], tokens["dev2"], nil)
	// The deployment says why it does not start; one whose device has
	// the place, or has not asked, does not.
	waits := func(cid string) (bool, any) {
		t.Helper()
		d := e.want(200, "GET", base+"/deployments/"+ids[cid], admin, nil).json(t)
		return d["waits_for_place"] == true, d["waiting_since"]
	}
	if w, since := waits("dev2"); !w || since == nil {
		t.Fatalf("a deployment that is held back: waits_for_place %v, waiting_since %v", w, since)
	}
	if w, since := waits("dev1"); w || since != nil {
		t.Fatalf("the deployment with the place: waits_for_place %v, waiting_since %v", w, since)
	}
	if offered("dev1") != first {
		t.Fatal("the device with the place lost its deployment")
	}
	e.want(200, "GET", first, tokens["dev1"], nil)
	e.want(200, "POST", first+"/feedback", tokens["dev1"], feedbackBody("proceeding", "none"))
	if offered("dev2") != "" {
		t.Fatal("a second device was offered its deployment while the first installs")
	}

	// The end of the first frees the place, whatever the result.
	e.want(200, "POST", first+"/feedback", tokens["dev1"], feedbackBody("closed", "failure"))
	second := offered("dev2")
	if second == "" {
		t.Fatal("the place was not passed on")
	}
	if w, since := waits("dev2"); w || since != nil {
		t.Fatalf("after it got the place: waits_for_place %v, waiting_since %v", w, since)
	}
	if offered("dev3") != "" {
		t.Fatal("two devices have the one place")
	}

	// A device that took the place and is not heard of again does not
	// hold it for ever.
	if err := e.api.Store.InProvider(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE actions SET admitted_at = now() - interval '2 hours',
			updated_at = now() - interval '2 hours' WHERE id = $1`, ids["dev2"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if offered("dev3") == "" {
		t.Fatal("a silent device holds the place for ever")
	}
	// It may still go on when it comes back.
	if offered("dev2") != second {
		t.Fatal("the silent device lost its deployment")
	}

	// A cancelled deployment gives its place back, and null takes the
	// limit away.
	for _, cid := range []string{"dev2", "dev3"} {
		e.want(200, "POST", base+"/deployments/"+ids[cid]+"/cancel", admin, nil)
	}
	for _, cid := range []string{"dev1", "dev2", "dev3"} {
		ids[cid] = e.deploy("acme", admin, cid, rel)
	}
	if offered("dev1") == "" || offered("dev2") != "" {
		t.Fatal("after cancelling: the limit is not kept")
	}
	if s := e.want(200, "PATCH", base, admin, map[string]any{"max_concurrent_updates": nil}).json(t); s["max_concurrent_updates"] != nil {
		t.Fatalf("after taking the limit away: %v", s["max_concurrent_updates"])
	}
	if offered("dev2") == "" || offered("dev3") == "" {
		t.Fatal("without a limit a device still waits")
	}
}

// Devices that ask at the same moment do not get more places than there
// are.
func TestUpdateLimitRace(t *testing.T) {
	e := newEnv(t)
	admin := e.tenant("acme")
	rel, _ := e.release("acme", admin, "1.0")
	const devices, limit = 12, 3
	tokens := make([]string, devices)
	for i := range tokens {
		cid := fmt.Sprintf("dev%d", i)
		tokens[i] = e.device("acme", admin, cid)
		e.deploy("acme", admin, cid, rel)
	}
	e.want(200, "PATCH", "/api/v1/tenants/acme", admin, map[string]any{"max_concurrent_updates": limit})

	var wg sync.WaitGroup
	var mu sync.Mutex
	got, failed := 0, 0
	for i := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.do("GET", fmt.Sprintf("/acme/controller/v1/dev%d", i), tokens[i], nil)
			mu.Lock()
			defer mu.Unlock()
			if r.code != 200 {
				failed++
			} else if links(t, r.json(t))["deploymentBase"] != "" {
				got++
			}
		}()
	}
	wg.Wait()
	if failed != 0 || got != limit {
		t.Fatalf("%d devices asked at once with a limit of %d: %d were offered a deployment, %d polls failed",
			devices, limit, got, failed)
	}
}

// A rollout's own limit counts the rollout's devices only.
func TestRolloutUpdateLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	rel, _ := e.release("acme", admin, "1.0")
	tokens := map[string]string{}
	for _, cid := range []string{"dev1", "dev2", "dev3", "other"} {
		tokens[cid] = e.device("acme", admin, cid)
	}
	offered := func(cid string) string { t.Helper(); return e.offered("acme", cid, tokens[cid]) }

	e.want(400, "POST", base+"/rollouts", admin, map[string]any{"name": "bad", "release_id": rel, "max_concurrent": 0})
	r := e.want(201, "POST", base+"/rollouts", admin, map[string]any{"name": "slow", "release_id": rel,
		"max_concurrent": 1, "steps": []int{100},
		"filter": map[string]any{"controller_ids": []string{"dev1", "dev2", "dev3"}}}).json(t)
	id := jsonNumber(r["id"].(float64))
	if r["max_concurrent"] != float64(1) || r["under_way"] != float64(0) {
		t.Fatalf("the new rollout: max_concurrent %v, under_way %v", r["max_concurrent"], r["under_way"])
	}
	e.want(200, "POST", base+"/rollouts/"+id+"/start", admin, nil)
	e.tick()

	if offered("dev1") == "" {
		t.Fatal("the first device of the rollout was not offered its deployment")
	}
	if offered("dev2") != "" {
		t.Fatal("a second device of the rollout was offered its deployment beyond the limit")
	}
	if r := e.rollout(admin, id); r["under_way"] != float64(1) || r["waiting"] != float64(1) {
		t.Fatalf("under_way = %v, want 1; waiting = %v, want 1 (dev3 has not asked)", r["under_way"], r["waiting"])
	}
	// A deployment outside the rollout is not held back by it.
	e.deploy("acme", admin, "other", rel)
	if offered("other") == "" {
		t.Fatal("the rollout's limit holds back a deployment that is not its own")
	}
	// One after the other, the rollout gets through.
	for _, cid := range []string{"dev1", "dev2", "dev3"} {
		if !e.complete("acme", cid, tokens[cid], "success") {
			t.Fatalf("%s was not offered its deployment in its turn", cid)
		}
	}
	e.tick()
	if got := e.rollout(admin, id); got["status"] != "finished" || got["under_way"] != float64(0) {
		t.Fatalf("after all devices: status %v, under_way %v", got["status"], got["under_way"])
	}
}

// The server's limit counts the deployments of all tenants.
func TestServerUpdateLimit(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MaxConcurrentUpdates = 1 })
	acme, other := e.tenant("acme"), e.tenant("other")
	relA, _ := e.release("acme", acme, "1.0")
	relO, _ := e.release("other", other, "1.0")
	a := e.device("acme", acme, "dev1")
	o := e.device("other", other, "dev1")
	e.deploy("acme", acme, "dev1", relA)
	e.deploy("other", other, "dev1", relO)

	if e.offered("acme", "dev1", a) == "" {
		t.Fatal("the first device was not offered its deployment")
	}
	if e.offered("other", "dev1", o) != "" {
		t.Fatal("a device of another tenant was offered its deployment beyond the server's limit")
	}
	// Looking at the other tenants' count does not show their rows.
	if l := e.list("/api/v1/tenants/other/deployments", other); len(l) != 1 {
		t.Fatalf("the other tenant sees %d deployments", len(l))
	}
	if !e.complete("acme", "dev1", a, "success") {
		t.Fatal("the device with the place lost its deployment")
	}
	if e.offered("other", "dev1", o) == "" {
		t.Fatal("the place was not passed on to the other tenant")
	}
}

// A connected device that waits for a place is sent its deployment when
// one comes free.
func TestNativeUpdateLimit(t *testing.T) {
	e := newEnv(t)
	e.hub()
	admin := e.tenant("acme")
	rel, _ := e.release("acme", admin, "1.0")
	polling := e.device("acme", admin, "polling")
	connected := e.device("acme", admin, "connected")
	e.want(200, "PATCH", "/api/v1/tenants/acme", admin, map[string]any{"max_concurrent_updates": 1})
	e.deploy("acme", admin, "polling", rel)
	if e.offered("acme", "polling", polling) == "" {
		t.Fatal("the first device was not offered its deployment")
	}

	waiting := e.deploy("acme", admin, "connected", rel)
	d, welcome := e.connect("acme", "connected", connected, nil)
	if welcome["open"] != nil {
		t.Fatalf("a deployment without a place is named in the welcome: %v", welcome["open"])
	}
	// Nothing comes while the place is taken.
	e.tick()
	d.send(map[string]any{"type": "attributes", "attributes": map[string]string{"a": "b"}})

	if !e.complete("acme", "polling", polling, "success") {
		t.Fatal("the device with the place lost its deployment")
	}
	e.tick()
	if m := d.recv("deploy"); jsonNumber(m["deployment"].(float64)) != waiting {
		t.Fatalf("deploy for %v, want %s", m["deployment"], waiting)
	}
}
