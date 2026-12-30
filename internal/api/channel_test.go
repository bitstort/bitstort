// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
)

func TestChannels(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	otherAPI := e.tenant("other")
	const base = "/api/v1/tenants/acme"
	tokens := map[string]string{}
	for _, cid := range []string{"dev1", "dev2", "dev3", "dev4"} {
		tokens[cid] = e.device("acme", api, cid)
	}
	r1, _ := e.release("acme", api, "1.0")
	r2, _ := e.release("acme", api, "2.0")

	// open is the state of a device's open deployment, "" if it has none,
	// with the version of its release.
	open := func(cid string) string {
		t.Helper()
		for _, d := range e.list(base+"/deployments?device="+cid, api) {
			switch d["status"] {
			case "pending", "retrieved", "running", "canceling":
				return d["status"].(string) + " " + d["release"].(map[string]any)["version"].(string)
			}
		}
		return ""
	}
	join := func(cid, channel string) {
		t.Helper()
		e.want(200, "PATCH", base+"/devices/"+cid, api, map[string]any{"channel": channel})
	}
	publish := func(release any) float64 {
		t.Helper()
		return e.want(200, "POST", base+"/channels/stable/publish", api,
			map[string]any{"release_id": release}).json(t)["deployed_devices"].(float64)
	}

	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	e.want(409, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	e.want(400, "POST", base+"/channels", api, map[string]any{"name": "not a name"})
	e.want(400, "PATCH", base+"/devices/dev1", api, map[string]any{"channel": "nosuch"})
	// A channel of one tenant is nothing to another.
	e.want(404, "GET", "/api/v1/tenants/other/channels/stable", otherAPI, nil)

	// Joining a channel without a release deploys nothing.
	join("dev1", "stable")
	join("dev2", "stable")
	if open("dev1") != "" {
		t.Fatalf("deployment from a channel without a release: %s", open("dev1"))
	}

	// Publishing deploys to the devices on the channel, and only there.
	if n := publish(r1); n != 2 {
		t.Fatalf("published to %v devices, want 2", n)
	}
	if open("dev1") != "pending 1.0" || open("dev2") != "pending 1.0" || open("dev3") != "" {
		t.Fatalf("after publish: %q %q %q", open("dev1"), open("dev2"), open("dev3"))
	}
	// The channel says how many of its devices are at it, and its page
	// marks that part: the script keeps it up to date until they are through.
	if c := e.want(200, "GET", base+"/channels/stable", api, nil).json(t); c["updating"] != float64(2) || c["up_to_date"] != float64(0) {
		t.Fatalf("channel with two devices updating: %v", c)
	}
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	b := e.browser()
	page := b.mustGet("/ui/t/acme/channels", `<td id="channel-stable" data-live>`)
	for _, want := range []string{`<span class="muted">(2 updating)</span>`, `<script src="/ui/static/live.js" defer></script>`} {
		if !strings.Contains(page, want) {
			t.Fatalf("channels page while devices update: %q not in the page:\n%s", want, page)
		}
	}
	// Publishing again changes nothing for devices with an open deployment.
	if n := publish(r1); n != 0 {
		t.Fatalf("published again to %v devices, want 0", n)
	}

	// dev1 installs, dev2 fails. A failed device is not retried by itself,
	// for example when it changes otherwise.
	e.complete("acme", "dev1", tokens["dev1"], "success")
	e.complete("acme", "dev2", tokens["dev2"], "failure")
	e.want(200, "PATCH", base+"/devices/dev2", api, map[string]any{"disabled": true})
	e.want(200, "PATCH", base+"/devices/dev2", api, map[string]any{"disabled": false})
	if open("dev2") != "" {
		t.Fatalf("a failed device was retried without a new publish: %s", open("dev2"))
	}
	c := e.want(200, "GET", base+"/channels/stable", api, nil).json(t)
	if c["devices"] != float64(2) || c["up_to_date"] != float64(1) || c["updating"] != float64(0) ||
		c["release"].(map[string]any)["version"] != "1.0" {
		t.Fatalf("channel: %v", c)
	}
	if page := b.mustGet("/ui/t/acme/channels", `<td id="channel-stable">`); strings.Contains(page, "updating") || strings.Contains(page, "data-live") {
		t.Fatalf("channels page with nothing under way still asks to be refreshed:\n%s", page)
	}
	// Publishing the same release again retries it, and leaves the device
	// that runs the release alone.
	if n := publish(r1); n != 1 || open("dev2") != "pending 1.0" || open("dev1") != "" {
		t.Fatalf("republish: %v devices, dev2 %q, dev1 %q", n, open("dev2"), open("dev1"))
	}

	// A device that joins later gets the release when it joins.
	join("dev3", "stable")
	if open("dev3") != "pending 1.0" {
		t.Fatalf("a device that joined later: %q", open("dev3"))
	}
	// A disabled device gets it when it is enabled.
	e.want(200, "PATCH", base+"/devices/dev4", api, map[string]any{"disabled": true, "channel": "stable"})
	if open("dev4") != "" {
		t.Fatalf("a disabled device got a deployment: %q", open("dev4"))
	}
	e.want(200, "PATCH", base+"/devices/dev4", api, map[string]any{"disabled": false})
	if open("dev4") != "pending 1.0" {
		t.Fatalf("an enabled device: %q", open("dev4"))
	}

	// The devices of a channel can be listed, and a rollout can be limited
	// to a channel.
	if l := e.list(base+"/devices?channel=stable", api); len(l) != 4 || l[0]["channel"] != "stable" {
		t.Fatalf("devices of the channel: %v", l)
	}
	e.device("acme", api, "dev5")
	ro := e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "r", "release_id": r2,
		"filter": map[string]any{"channel": "stable"}, "steps": []int{100}}).json(t)
	if ro["devices"] != float64(4) {
		t.Fatalf("rollout for the channel: %v devices", ro["devices"])
	}

	// A new release replaces the open deployments of the old one.
	if n := publish(r2); n != 4 {
		t.Fatalf("published 2.0 to %v devices, want 4", n)
	}
	for _, cid := range []string{"dev1", "dev2", "dev3", "dev4"} {
		if open(cid) != "pending 2.0" {
			t.Fatalf("%s after publishing 2.0: %q", cid, open(cid))
		}
	}
	// A published release is kept.
	e.complete("acme", "dev1", tokens["dev1"], "success")
	e.want(409, "DELETE", e.releasePath("acme", r2), api, nil)

	// Without a release nothing is deployed to a device that joins.
	e.want(200, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": nil})
	join("dev5", "stable")
	if open("dev5") != "" {
		t.Fatalf("deployment from a channel whose release was taken away: %q", open("dev5"))
	}
	// A release without a .swu cannot be published.
	empty := e.want(201, "POST", base+"/releases", api, map[string]any{"name": "image", "version": "3.0"}).json(t)["id"]
	e.want(409, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": empty})
	e.want(400, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": 99999})

	// A viewer reads channels and changes nothing.
	viewer := "Bearer " + e.want(201, "POST", base+"/tokens", api,
		map[string]any{"name": "v", "role": "viewer"}).json(t)["token"].(string)
	e.want(200, "GET", base+"/channels", viewer, nil)
	e.want(403, "POST", base+"/channels/stable/publish", viewer, map[string]any{"release_id": r1})
	e.want(403, "PATCH", base+"/devices/dev5", viewer, map[string]any{"channel": ""})

	// Leaving a channel, and deleting it: the devices stay.
	join("dev5", "")
	e.want(204, "DELETE", base+"/channels/stable", api, nil)
	e.want(404, "GET", base+"/channels/stable", api, nil)
	if d := e.want(200, "GET", base+"/devices/dev1", api, nil).json(t); d["channel"] != "" {
		t.Fatalf("device after its channel was deleted: %v", d["channel"])
	}
}

// A release is published while a device of the channel is installing another
// one: the device still counts as running the published release, and must
// get it all the same, or it ends on the other one with nothing open.
func TestChannelPublishWhileUpdating(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	token := e.device("acme", api, "dev1")
	r1, _ := e.release("acme", api, "1.0")
	r2, _ := e.release("acme", api, "2.0")
	open := func() []string {
		t.Helper()
		var list []string
		for _, d := range e.list(base+"/deployments?device=dev1", api) {
			switch d["status"] {
			case "pending", "retrieved", "running", "canceling":
				list = append(list, d["status"].(string)+" "+d["release"].(map[string]any)["version"].(string))
			}
		}
		return list
	}
	publish := func(release any) float64 {
		t.Helper()
		return e.want(200, "POST", base+"/channels/stable/publish", api,
			map[string]any{"release_id": release}).json(t)["deployed_devices"].(float64)
	}
	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	e.want(200, "PATCH", base+"/devices/dev1", api, map[string]any{"channel": "stable"})
	if n := publish(r1); n != 1 {
		t.Fatalf("published 1.0 to %v devices, want 1", n)
	}
	e.complete("acme", "dev1", token, "success")
	if n := publish(r2); n != 1 {
		t.Fatalf("published 2.0 to %v devices, want 1", n)
	}
	// Back to 1.0 while 2.0 is open: the device runs 1.0, but not for long.
	if n := publish(r1); n != 1 {
		t.Fatalf("published 1.0 again to %v devices, want 1", n)
	}
	if got := open(); len(got) != 1 || got[0] != "pending 1.0" {
		t.Fatalf("open deployments after going back: %v", got)
	}
	// Once more: nothing new for a device with the release open.
	if n := publish(r1); n != 0 {
		t.Fatalf("published 1.0 a third time to %v devices, want 0", n)
	}
}
