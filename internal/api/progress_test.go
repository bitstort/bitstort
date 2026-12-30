// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"
)

// A device says how far a deployment is, and sends the log of a good
// installation only when the deployment asks for it.
func TestDeploymentProgressAndLog(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	e.hub()
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	tok := e.device("acme", api, "dev1")
	otherTok := e.device("acme", api, "dev2")
	rel, _ := e.release("acme", api, "1")
	d, _ := e.connect("acme", "dev1", tok, nil)
	other, _ := e.connect("acme", "dev2", otherTok, nil)

	get := func(id string) map[string]any {
		t.Helper()
		return e.want(200, "GET", base+"/deployments/"+id, api, nil).json(t)
	}
	// What the device said arrives a moment later.
	progress := func(id string, want map[string]any) {
		t.Helper()
		var got map[string]any
		e.eventually(func() bool {
			got, _ = get(id)["progress"].(map[string]any)
			if len(got) != len(want) {
				return false
			}
			for k, v := range want {
				if got[k] != v {
					return false
				}
			}
			return true
		})
	}

	// By default the log of a good installation is not asked for.
	plain := e.deploy("acme", api, "dev2", rel)
	if msg := other.recv("deploy"); msg["log"] != nil {
		t.Fatalf("a plain deployment asks for the log: %v", msg)
	}
	if dep := get(plain); dep["log_wanted"] != false || dep["progress"] != nil {
		t.Fatalf("a new deployment: %v", dep)
	}

	r := e.want(201, "POST", base+"/deployments", api,
		map[string]any{"controller_id": "dev1", "release_id": rel, "log": true}).json(t)
	id := jsonNumber(r["id"].(float64))
	number := r["id"]
	if msg := d.recv("deploy"); msg["log"] != true {
		t.Fatalf("the deployment should ask for the log: %v", msg)
	}
	if dep := get(id); dep["log_wanted"] != true {
		t.Fatalf("log_wanted: %v", dep)
	}

	// Progress: the latest values, and no line in the history.
	d.status(number, "received")
	d.send(map[string]any{"type": "status", "deployment": number, "state": "downloading", "progress": 40})
	// Until the device says more, the download is taken from the history.
	progress(id, map[string]any{"download": float64(40)})
	lines := len(get(id)["history"].([]any))
	changed := get(id)["updated_at"]
	time.Sleep(20 * time.Millisecond)
	d.send(map[string]any{"type": "progress", "deployment": number, "download": 45, "install": 12,
		"step": 1, "steps": 3, "image": "rootfs.ext4.gz"})
	progress(id, map[string]any{"download": float64(45), "install": float64(12), "step": float64(1),
		"steps": float64(3), "image": "rootfs.ext4.gz"})
	if dep := get(id); len(dep["history"].([]any)) != lines || dep["updated_at"] != changed {
		t.Fatal("progress should add no line to the history and not count as a change")
	}
	// Values out of range are brought into it; steps that make no sense are dropped.
	d.send(map[string]any{"type": "progress", "deployment": number, "download": 250, "install": -3, "step": 9, "steps": 3})
	progress(id, map[string]any{"download": float64(100), "install": float64(0)})
	// The progress of another device's deployment is not taken.
	d.send(map[string]any{"type": "progress", "deployment": get(plain)["id"], "download": 77, "install": 77})
	d.send(map[string]any{"type": "progress", "deployment": number, "download": 100, "install": 90, "step": 3, "steps": 3})
	progress(id, map[string]any{"download": float64(100), "install": float64(90), "step": float64(3), "steps": float64(3)})
	if dep := get(plain); dep["progress"] != nil {
		t.Fatalf("progress written by another device: %v", dep["progress"])
	}

	// The page shows two bars and the step, keeps itself up to date while
	// the deployment runs, and says the share in the details of each line of the history.
	b := e.browser()
	page := b.mustGet("/ui/t/acme/deployments/"+id, `<div id="live" data-live>`)
	for _, want := range []string{
		`<tr><th>Download</th><td><progress max="100" value="100"></progress></td><td class="num">100 %</td>`,
		`<tr><th>Installation</th><td><progress max="100" value="90"></progress></td><td class="num">90 %</td><td>step 3 of 3</td></tr>`,
		`<script src="/ui/static/live.js" defer></script>`, `<td>downloading</td>`, `<td><div class="log">40 %</div></td>`,
		`the device sends the log of the installation`} {
		if !strings.Contains(page, want) {
			t.Fatalf("the deployment page lacks %s:\n%s", want, page)
		}
	}
	// A device that says nothing about the installation gets one bar.
	other.status(get(plain)["id"], "received")
	other.send(map[string]any{"type": "status", "deployment": get(plain)["id"], "state": "downloading", "progress": 0})
	progress(plain, map[string]any{"download": float64(0)})
	page = b.mustGet("/ui/t/acme/deployments/"+plain, `<td><div class="log">0 %</div></td>`)
	if !strings.Contains(page, `<progress max="100" value="0">`) || strings.Contains(page, "<th>Installation</th>") ||
		!strings.Contains(page, "only if the installation fails") {
		t.Fatalf("the page of the plain deployment:\n%s", page)
	}
	b.mustGet("/ui/t/acme/devices/dev1?tab=deployments", `<input type="checkbox" name="log" value="true"> Send the log of the installation`)

	// The log comes before "installed", which also completes the bars.
	d.send(map[string]any{"type": "log", "deployment": number, "seq": 0, "last": true, "text": "Installing rootfs\nDone\n"})
	d.status(number, "installed")
	progress(id, map[string]any{"download": float64(100), "install": float64(100), "step": float64(3), "steps": float64(3)})
	if dep := get(id); dep["log"] != "Installing rootfs\nDone\n" {
		t.Fatalf("log: %v", dep["log"])
	}
	d.status(number, "success")
	d.recv("ack")
	// Ended: the page stays as it is, and later progress is not taken.
	d.send(map[string]any{"type": "progress", "deployment": number, "download": 1, "install": 1})
	d.status(number, "success")
	d.recv("ack")
	page = b.mustGet("/ui/t/acme/deployments/"+id, `<div id="live">`)
	if !strings.Contains(page, `<progress max="100" value="100"></progress></td><td class="num">100 %</td><td>step 3 of 3</td>`) ||
		!strings.Contains(page, "Installing rootfs") {
		t.Fatalf("the page of the ended deployment:\n%s", page)
	}

	// The form of the device page asks for the log.
	csrf := b.csrf("/ui/t/acme/devices/dev1?tab=deployments")
	b.post("/ui/t/acme/do/deploy", map[string][]string{"csrf": {csrf}, "controller_id": {"dev1"},
		"release_id": {jsonNumber(rel)}, "type": {"forced"}, "retries": {"0"}, "log": {"true"},
		"back": {"/ui/t/acme/devices/dev1"}})
	msg := d.recv("deploy")
	if msg["log"] != true {
		t.Fatalf("a deployment from the form with the box ticked: %v", msg)
	}

	// An open deployment can be cancelled from the tables of the device
	// page; one that is being cancelled or has ended has no button.
	last := jsonNumber(msg["deployment"].(float64))
	button := `<input type="hidden" name="action" value="` + last + `"><button class="link danger">Cancel</button>`
	for _, path := range []string{"/ui/t/acme/devices/dev1", "/ui/t/acme/devices/dev1?tab=deployments"} {
		page := b.mustGet(path, button)
		if strings.Count(page, `<button class="link danger">Cancel</button>`) != 1 {
			t.Fatalf("%s should offer to cancel the open deployment only:\n%s", path, page)
		}
	}
	d.status(msg["deployment"], "received")
	b.post("/ui/t/acme/do/deployment-cancel", map[string][]string{"csrf": {csrf}, "action": {last},
		"back": {"/ui/t/acme/devices/dev1?tab=deployments"}})
	d.recv("cancel")
	if page := b.mustGet("/ui/t/acme/devices/dev1?tab=deployments", `<span class="state canceling">`); strings.Contains(page, `class="link danger">Cancel<`) {
		t.Fatalf("a deployment that is being cancelled still has the button:\n%s", page)
	}

	// A device that restarts at once says success without having said
	// installed: the bars are complete all the same.
	plainNumber := get(plain)["id"]
	other.send(map[string]any{"type": "progress", "deployment": plainNumber, "download": 100, "install": 99, "step": 1, "steps": 1})
	progress(plain, map[string]any{"download": float64(100), "install": float64(99), "step": float64(1), "steps": float64(1)})
	other.status(plainNumber, "success")
	other.recv("ack")
	progress(plain, map[string]any{"download": float64(100), "install": float64(100), "step": float64(1), "steps": float64(1)})
}
