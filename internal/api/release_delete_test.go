// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/url"
	"strings"
	"testing"
)

// A release that was deployed can be deleted when nothing needs it any
// more: its files go, its deployments stay.
func TestDeleteDeployedRelease(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	tok := e.device("acme", api, "gw1")
	lostTok := e.device("acme", api, "lost")
	var tenantID int64
	e.sqlRow(`SELECT id FROM tenants WHERE name = 'acme'`, &tenantID)

	stored := func(sha string) bool {
		f, err := e.api.Artifacts.Open(tenantID, sha)
		if err != nil {
			return false
		}
		f.Close()
		return true
	}
	sha := func(rel float64) string {
		r := e.want(200, "GET", e.releasePath("acme", rel), api, nil).json(t)
		return r["artifacts"].([]any)[0].(map[string]any)["sha256"].(string)
	}
	refused := func(rel float64, query, want string) {
		t.Helper()
		r := e.want(409, "DELETE", e.releasePath("acme", rel)+query, api, nil).json(t)
		if msg, _ := r["error"].(string); !strings.Contains(msg, want) {
			t.Fatalf("refusal %q does not say %q", msg, want)
		}
	}

	one, _ := e.release("acme", api, "1")
	two, _ := e.release("acme", api, "2")
	shaOne := sha(one)

	// An open deployment keeps the release, forced or not.
	first := e.deploy("acme", api, "gw1", one)
	refused(one, "", "1 deployments of the release are still open")
	refused(one, "?force=true", "still open")
	if !e.complete("acme", "gw1", tok, "success") {
		t.Fatal("the device was offered nothing")
	}
	e.deploy("acme", api, "lost", one)
	e.complete("acme", "lost", lostTok, "success")

	// Two devices run it.
	refused(one, "", "2 devices run this release")
	if !stored(shaOne) {
		t.Fatal("a refused delete removed the file")
	}

	// One goes on to the next release; the other is lost.
	e.deploy("acme", api, "gw1", two)
	e.complete("acme", "gw1", tok, "success")
	refused(one, "", "1 devices run this release")

	// A channel keeps it as well, also against force.
	e.want(201, "POST", base+"/channels", api, map[string]any{"name": "stable"})
	e.sql(`UPDATE channels SET release_id = $1 WHERE name = 'stable'`, int64(one))
	refused(one, "?force=true", `published in channel "stable"`)
	e.sql(`UPDATE channels SET release_id = NULL WHERE name = 'stable'`)

	// So does a rollout that is not through.
	e.sql(`INSERT INTO rollouts (tenant_id, name, release_id, status) VALUES ($1, 'r', $2, 'paused')`, tenantID, int64(one))
	refused(one, "?force=true", "1 rollouts of the release are not through")
	e.sql(`UPDATE rollouts SET status = 'stopped'`)

	// With force it goes although the lost device still has it.
	refused(one, "?force=false", "1 devices run this release")
	e.want(204, "DELETE", e.releasePath("acme", one)+"?force=true", api, nil)
	if stored(shaOne) {
		t.Fatal("the file of the deleted release is still stored")
	}
	if !stored(sha(two)) {
		t.Fatal("the file of another release went with it")
	}

	// It is out of the list, and what is left says so.
	for _, r := range e.list(base+"/releases", api) {
		if r["id"] == one {
			t.Fatal("the deleted release is still listed")
		}
	}
	r := e.want(200, "GET", e.releasePath("acme", one), api, nil).json(t)
	if r["deleted_at"] == nil || r["deployable"] != false || len(r["artifacts"].([]any)) != 0 {
		t.Fatalf("the deleted release: %v", r)
	}
	// Its deployments are kept and still name it.
	d := e.want(200, "GET", base+"/deployments/"+first, api, nil).json(t)
	if rel, _ := d["release"].(map[string]any); rel["version"] != "1" || d["status"] != "finished" {
		t.Fatalf("the deployment of the deleted release: %v", d)
	}

	// Nothing can be done with it any more.
	e.want(404, "DELETE", e.releasePath("acme", one), api, nil)
	e.want(404, "PUT", e.releasePath("acme", one)+"/artifacts/image.swu", api, []byte("again"))
	e.want(400, "POST", base+"/deployments", api, map[string]any{"controller_id": "gw1", "release_id": one})
	e.want(409, "POST", base+"/channels/stable/publish", api, map[string]any{"release_id": one})
	// The device that went on cannot go back to it.
	back := e.want(409, "POST", base+"/devices/gw1/rollback", api, nil).json(t)
	if msg, _ := back["error"].(string); !strings.Contains(msg, "was deleted") {
		t.Fatalf("rollback to a deleted release: %v", back)
	}

	// Its name and version are free again.
	again := e.want(201, "POST", base+"/releases", api, map[string]any{"name": "image", "version": "1"}).json(t)
	// A release that was never deployed goes entirely, as before.
	e.want(204, "DELETE", e.releasePath("acme", again["id"].(float64)), api, nil)
	e.want(404, "GET", e.releasePath("acme", again["id"].(float64)), api, nil)

	// The last device moves on: the second release goes without force.
	three, _ := e.release("acme", api, "3")
	e.deploy("acme", api, "gw1", three)
	e.complete("acme", "gw1", tok, "success")
	e.want(204, "DELETE", e.releasePath("acme", two), api, nil)

	var kept, forced bool
	e.sqlRow(`SELECT (detail->>'history_kept')::boolean, (detail->>'forced')::boolean FROM audit_log
		WHERE event = 'release.deleted' ORDER BY id LIMIT 1`, &kept, &forced)
	if !kept || !forced {
		t.Fatalf("audit of the forced delete: kept %v, forced %v", kept, forced)
	}
}

// The same from the web UI: the page says why a delete is refused, the
// box overrules a device that still runs the release, and what is left
// of the release says that it was deleted.
func TestUIDeleteDeployedRelease(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	tok := e.device("acme", api, "gw1")
	rel, _ := e.release("acme", api, "1")
	e.deploy("acme", api, "gw1", rel)
	e.complete("acme", "gw1", tok, "success")

	b := e.browser()
	page := "/ui/t/acme/releases/" + jsonNumber(rel)
	b.mustGet(page, `<input type="checkbox" name="force" value="true"> Also if devices still run it`)
	form := url.Values{"csrf": {b.csrf(page)}, "release": {jsonNumber(rel)},
		"back": {"/ui/t/acme/releases"}, "onerror": {page}}
	if _, body := b.post("/ui/t/acme/do/release-delete", form); !strings.Contains(body, "1 devices run this release") ||
		!strings.Contains(body, "Upload a file") {
		t.Fatalf("a refused delete should come back to the release and say why:\n%s", body)
	}
	form.Set("force", "true")
	if _, body := b.post("/ui/t/acme/do/release-delete", form); !strings.Contains(body, "Release deleted.") ||
		strings.Contains(body, "image 1</a>") {
		t.Fatalf("after the forced delete:\n%s", body)
	}
	body := b.mustGet(page, `<span class="state error">deleted</span>`)
	for _, gone := range []string{"Upload a file", "Delete release", "upload.js"} {
		if strings.Contains(body, gone) {
			t.Fatalf("the page of a deleted release still offers %q", gone)
		}
	}
}
