// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// swuFor makes a .swu whose sw-description is the text given.
func swuFor(description string) []byte {
	var b bytes.Buffer
	entry := func(name string, data []byte) {
		fmt.Fprintf(&b, "070702%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name + "\x00")
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(data)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	entry("sw-description", []byte(description))
	entry("rootfs.ext4", bytes.Repeat([]byte("x"), 2000))
	return b.Bytes()
}

// A release is deployed only to devices its .swu is made for, as far as
// the .swu and the device say.
func TestHardwareCompatibility(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	release := func(version, description string) float64 {
		id := e.want(201, "POST", base+"/releases", api, map[string]any{"name": "image", "version": version}).json(t)["id"].(float64)
		e.want(201, "PUT", e.releasePath("acme", id)+"/artifacts/image.swu", api, swuFor(description))
		return id
	}
	// One .swu for two boards, each with its revisions, and one list
	// for every other board.
	both := release("1.0", `software = {
	version = "1.0";
	hardware-compatibility = [ "common" ];
	boardA = { hardware-compatibility = [ "1.0", "#RE:^1\.[2-4]$" ]; images: ( { filename = "rootfs.ext4"; } ); };
	boardB = { hardware-compatibility = [ "2.0" ]; images: ( { filename = "rootfs.ext4"; } ); };
}`)
	hw := e.want(200, "GET", e.releasePath("acme", both), api, nil).json(t)["hardware"].(map[string]any)
	if want := `board boardA revision #RE:^1\.[2-4]$, 1.0; board boardB revision 2.0; other boards revision common`; hw["text"] != want {
		t.Fatalf("the release is made for %q, not %q", hw["text"], want)
	}
	// A .swu that says nothing: nothing is known, nothing is checked.
	silent, _ := e.release("acme", api, "0.1")
	if r := e.want(200, "GET", e.releasePath("acme", silent), api, nil).json(t); r["hardware"] != nil {
		t.Fatalf("a .swu without a description is made for %v", r["hardware"])
	}

	// Devices say what they are with the attributes hardware, the
	// board, and hwrevision. One that does not say both is not judged.
	devices := map[string]string{"a10": "boardA 1.0", "a13": "boardA 1.3", "a20": "boardA 2.0", "b20": "boardB 2.0",
		"b10": "boardB 1.0", "c": "boardC common", "c10": "boardC 1.0", "quiet": "", "half": "boardB"}
	fits := map[string]bool{"a10": true, "a13": true, "a20": false, "b20": true, "b10": false, "c": true, "c10": false,
		"quiet": true, "half": true}
	tokens := map[string]string{}
	for cid, rev := range devices {
		token := e.device("acme", api, cid)
		tokens[cid] = token
		attrs := map[string]string{"line": "7"}
		if board, revision, _ := strings.Cut(rev, " "); board != "" {
			attrs["hardware"] = board
			if revision != "" {
				attrs["hwrevision"] = revision
			}
		}
		e.want(200, "PUT", "/acme/controller/v1/"+cid+"/configData", token, map[string]any{"mode": "replace", "data": attrs})
		e.want(200, "PATCH", base+"/devices/"+cid, api, map[string]any{"tags": []string{"all"}})
	}

	// By hand: refused with the reason, and accepted where it fits.
	for cid, ok := range fits {
		code := 201
		if !ok {
			code = 409
		}
		r := e.want(code, "POST", base+"/deployments", api, map[string]any{"controller_id": cid, "release_id": both})
		if !ok && !strings.Contains(string(r.body), "not made for this device") {
			t.Fatalf("%s: %s", cid, r.body)
		}
		// Anything goes where the .swu says nothing.
		e.want(201, "POST", base+"/deployments", api, map[string]any{"controller_id": cid, "release_id": silent})
	}
	if r := e.want(409, "POST", base+"/deployments", api, map[string]any{"controller_id": "b10", "release_id": both}); !strings.Contains(
		string(r.body), `the device is board boardB revision 1.0, and the .swu accepts board boardA`) {
		t.Fatalf("the reason: %s", r.body)
	}

	// A rollout leaves out the devices the release is not made for, and
	// says how many.
	ro := e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "all", "release_id": both,
		"filter": map[string]any{"tags": []string{"all"}}, "steps": []int{100}}).json(t)
	if ro["devices"].(float64) != 6 || ro["left_out"].(float64) != 3 {
		t.Fatalf("rollout: %v devices, %v left out", ro["devices"], ro["left_out"])
	}
	// The hardware type an operator sets is for groups: the device is
	// still what it says it is.
	e.want(200, "PATCH", base+"/devices/b10", api, map[string]any{"hardware": "boardA"})
	e.want(409, "POST", base+"/deployments", api, map[string]any{"controller_id": "b10", "release_id": both})
	e.want(201, "POST", base+"/groups", api, map[string]any{"name": "wrong", "attributes": map[string]string{"hwrevision": "1.0", "hardware": "boardB"}})
	if r := e.want(400, "POST", base+"/rollouts", api, map[string]any{"name": "none", "release_id": both,
		"filter": map[string]any{"group": "wrong"}, "steps": []int{100}}); !strings.Contains(string(r.body), "not made for the hardware") {
		t.Fatalf("a rollout for devices that do not fit: %s", r.body)
	}

	// A channel gives its release to the devices it is made for.
	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	for cid := range devices {
		e.want(200, "PATCH", base+"/devices/"+cid, api, map[string]any{"channel": "stable"})
	}
	ch := e.want(200, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": both}).json(t)
	if ch["deployed_devices"].(float64) != 6 || ch["left_out"].(float64) != 3 {
		t.Fatalf("channel: %v deployed, %v left out", ch["deployed_devices"], ch["left_out"])
	}
	open := map[string]bool{}
	for _, d := range e.list(base+"/deployments?status=pending", api) {
		if d["release"].(map[string]any)["id"] == both {
			open[d["controller_id"].(string)] = true
		}
	}
	for cid, ok := range fits {
		if open[cid] != ok {
			t.Errorf("%s: deployment of the release: %v, fits: %v", cid, open[cid], ok)
		}
	}
	// A device that turns out to be of a fitting revision gets it then.
	e.want(200, "PUT", "/acme/controller/v1/a20/configData", tokens["a20"],
		map[string]any{"mode": "replace", "data": map[string]string{"hardware": "boardA", "hwrevision": "1.4"}})
	e.want(200, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": both})
	if ch := e.want(200, "GET", base+"/channels/stable", api, nil).json(t); ch["left_out"].(float64) != 2 {
		t.Fatalf("after a20 changed: %v left out", ch["left_out"])
	}

	// A file from before the server read this is read when it starts.
	e.sql(`UPDATE artifacts SET hardware = NULL, hardware_read = false`)
	if err := e.api.ReadStoredHardware(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.want(409, "POST", base+"/deployments", api, map[string]any{"controller_id": "b10", "release_id": both})
	if r := e.want(200, "GET", e.releasePath("acme", silent), api, nil).json(t); r["hardware"] != nil {
		t.Fatalf("read again, the silent one is made for %v", r["hardware"])
	}
}

// The revision SWUpdate sends is shown with the device, in the line of its
// hardware type; the system information has the integrator's own one
// only when that is not there, so that one line says "Hardware revision".
func TestSystemInfoRevision(t *testing.T) {
	show := func(attrs map[string]any) string {
		parts := []string{}
		for _, p := range uiSystemInfo(attrs) {
			parts = append(parts, p.Label+"="+p.Value)
		}
		return strings.Join(parts, "; ")
	}
	for want, attrs := range map[string]map[string]any{
		"":                    {"hardware": "nablabox-400", "hwrevision": "1.0", "VENDOR": "x"},
		"Serial number=7":     {"hardware": "gw", "hwrevision": "1.0", "hw_revision": "C", "serial": "7"},
		"Hardware revision=C": {"hardware": "gw", "hw_revision": "C"},
	} {
		if got := show(attrs); got != want {
			t.Errorf("shown: %q, not %q", got, want)
		}
	}
	if uiAttribute(map[string]any{"hwrevision": "1.0"}, "hwrevision") != "1.0" || uiAttribute(nil, "hwrevision") != "" {
		t.Error("the revision of a device is not read from its attributes")
	}
}

// The page of a device has hardware and revision in one line, and says
// when an operator set another hardware type than the device reports.
func TestHardwareTypeLine(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	e.want(201, "POST", base+"/users", api, map[string]any{"email": "ada@example.com", "role": "operator"})
	token := e.device("acme", api, "d1")
	e.device("acme", api, "d2")
	e.want(200, "PUT", "/acme/controller/v1/d1/configData", token, map[string]any{"mode": "replace",
		"data": map[string]string{"hardware": "nablabox-400", "hwrevision": "1.0"}})
	ada := e.person(idp, "ada@example.com")
	ada.mustGet("/ui/t/acme/devices/d1", `<tr><th>Hardware type</th><td>nablabox-400 revision 1.0</td></tr>`)
	ada.mustGet("/ui/t/acme/devices/d2", `<tr><th>Hardware type</th><td>—</td></tr>`)
	e.want(200, "PATCH", base+"/devices/d1", api, map[string]any{"hardware": "prototype"})
	ada.mustGet("/ui/t/acme/devices/d1", `<tr><th>Hardware type</th><td>prototype <span class="muted">(set here; the device reports nablabox-400 revision 1.0)</span></td></tr>`)
	// Set to what the device says anyway: nothing to remark.
	e.want(200, "PATCH", base+"/devices/d1", api, map[string]any{"hardware": "nablabox-400"})
	ada.mustGet("/ui/t/acme/devices/d1", `<tr><th>Hardware type</th><td>nablabox-400 revision 1.0</td></tr>`)
}
