// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/artifact"
	"bitstort/internal/config"
	"bitstort/internal/store"
)

// These tests need a Postgres database they may wipe, named in
// BITSTORT_TEST_DATABASE_URL. The role must be an ordinary one (no superuser)
// that owns the database, so that row-level security is in effect.

type env struct {
	t        *testing.T
	srv      *httptest.Server
	st       *store.Store
	api      *Server
	provider string // provider API token
}

func newEnv(t *testing.T, opts ...func(*config.Config)) *env {
	t.Helper()
	dbURL := os.Getenv("BITSTORT_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("BITSTORT_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := st.Pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if bypass, err := st.RoleBypassesIsolation(ctx); err != nil || bypass {
		t.Fatalf("test role must not bypass row-level security (bypass=%v, err=%v)", bypass, err)
	}
	art, err := artifact.NewStorage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{MaxArtifactBytes: 8 << 20, DownloadURLTTL: time.Hour}
	for _, opt := range opts {
		opt(&cfg)
	}
	log := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	api := New(st, art, cfg, log, []byte("test-url-key"))
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	token, _ := NewToken()
	if _, err := st.Pool.Exec(ctx, `INSERT INTO api_tokens (name, token_hash) VALUES ('provider', $1)`,
		HashToken(token)); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, srv: srv, st: st, api: api, provider: token}
}

// testWriter sends the server's log to the test's output.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

type response struct {
	code   int
	header http.Header
	body   []byte
}

func (r response) json(t *testing.T) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatalf("not a JSON object: %v: %s", err, r.body)
	}
	return v
}

// do sends a request. target is a path or a full URL; auth is the whole
// Authorization header or empty; body is nil, []byte or a value sent as
// JSON.
func (e *env) do(method, target, auth string, body any, headers ...string) response {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	if !strings.HasPrefix(target, "http") {
		target = e.srv.URL + target
	}
	req, err := http.NewRequest(method, target, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return response{res.StatusCode, res.Header, raw}
}

// want sends a request and fails the test unless the status code matches.
func (e *env) want(code int, method, target, auth string, body any, headers ...string) response {
	e.t.Helper()
	r := e.do(method, target, auth, body, headers...)
	if r.code != code {
		e.t.Fatalf("%s %s: got %d, want %d: %s", method, target, r.code, code, r.body)
	}
	return r
}

// tenant creates a tenant and returns a tenant API token for it.
func (e *env) tenant(name string) string {
	e.t.Helper()
	e.want(201, "POST", "/api/v1/tenants", "Bearer "+e.provider, map[string]any{"name": name})
	r := e.want(201, "POST", "/api/v1/tenants/"+name+"/tokens", "Bearer "+e.provider,
		map[string]any{"name": "ci"})
	return "Bearer " + r.json(e.t)["token"].(string)
}

func (e *env) device(tenant, api, cid string) string {
	e.t.Helper()
	r := e.want(201, "POST", "/api/v1/tenants/"+tenant+"/devices", api, map[string]any{"controller_id": cid})
	return "TargetToken " + r.json(e.t)["target_token"].(string)
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// release creates a release with a .swu and returns its id and the .swu
// content.
func (e *env) release(tenant, api, version string) (float64, []byte) {
	e.t.Helper()
	r := e.want(201, "POST", "/api/v1/tenants/"+tenant+"/releases", api,
		map[string]any{"name": "image", "version": version})
	id := r.json(e.t)["id"].(float64)
	swu := randomBytes(e.t, 300<<10)
	e.want(201, "PUT", e.releasePath(tenant, id)+"/artifacts/image.swu", api, swu)
	return id, swu
}

func (e *env) releasePath(tenant string, id float64) string {
	return "/api/v1/tenants/" + tenant + "/releases/" + jsonNumber(id)
}

func jsonNumber(f float64) string {
	raw, _ := json.Marshal(int64(f))
	return string(raw)
}

func (e *env) deploy(tenant, api, cid string, release float64) string {
	e.t.Helper()
	r := e.want(201, "POST", "/api/v1/tenants/"+tenant+"/deployments", api,
		map[string]any{"controller_id": cid, "release_id": release})
	return jsonNumber(r.json(e.t)["id"].(float64))
}

func (e *env) deploymentStatus(tenant, api, id string) string {
	e.t.Helper()
	r := e.want(200, "GET", "/api/v1/tenants/"+tenant+"/deployments/"+id, api, nil)
	return r.json(e.t)["status"].(string)
}

func links(t *testing.T, poll map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	l, _ := poll["_links"].(map[string]any)
	for k, v := range l {
		out[k] = v.(map[string]any)["href"].(string)
	}
	return out
}

func feedbackBody(execution, finished string, details ...string) map[string]any {
	return map[string]any{"id": 1, "time": "20260101T000000", "status": map[string]any{
		"execution": execution,
		"result":    map[string]any{"finished": finished, "progress": map[string]any{"cnt": 1, "of": 2}},
		"details":   details,
	}}
}

func TestUpdateOverDDI(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	dev := e.device("acme", api, "dev1")
	base := "/acme/controller/v1/dev1"

	// Authentication.
	e.want(401, "GET", base, "", nil)
	e.want(401, "GET", base, "TargetToken wrong", nil)
	e.want(401, "GET", "/nosuch/controller/v1/dev1", dev, nil)
	e.want(401, "GET", "/acme/controller/v1/unknown", dev, nil)

	// First poll: polling time and a request for the attributes.
	poll := e.want(200, "GET", base, dev, nil).json(t)
	if got := poll["config"].(map[string]any)["polling"].(map[string]any)["sleep"]; got != "00:05:00" {
		t.Fatalf("polling sleep %v", got)
	}
	l := links(t, poll)
	if l["configData"] == "" || l["deploymentBase"] != "" {
		t.Fatalf("first poll links: %v", l)
	}
	e.want(200, "PUT", l["configData"], dev, map[string]any{"mode": "replace",
		"data": map[string]string{"hw_revision": "1.0", "sw_version": "0.9"}})
	if l = links(t, e.want(200, "GET", base, dev, nil).json(t)); len(l) != 0 {
		t.Fatalf("poll after configData still has links: %v", l)
	}
	d := e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t)
	if d["attributes"].(map[string]any)["sw_version"] != "0.9" || d["last_poll"] == nil {
		t.Fatalf("device after configData: %v", d)
	}

	// A release with a .swu and a .zck, deployed.
	rel, swu := e.release("acme", api, "1.0")
	zck := randomBytes(t, 100<<10)
	e.want(201, "PUT", e.releasePath("acme", rel)+"/artifacts/rootfs.zck", api, zck)
	e.want(400, "PUT", e.releasePath("acme", rel)+"/artifacts/notes.txt", api, []byte("x"))
	e.want(409, "PUT", e.releasePath("acme", rel)+"/artifacts/second.swu", api, []byte("x"))
	action := e.deploy("acme", api, "dev1", rel)

	l = links(t, e.want(200, "GET", base, dev, nil).json(t))
	if !strings.HasSuffix(l["deploymentBase"], "/deploymentBase/"+action) {
		t.Fatalf("poll links with a deployment: %v", l)
	}
	dep := e.want(200, "GET", l["deploymentBase"], dev, nil).json(t)
	if dep["id"] != action {
		t.Fatalf("deployment id %v, want %q", dep["id"], action)
	}
	deployment := dep["deployment"].(map[string]any)
	if deployment["update"] != "forced" || deployment["download"] != "forced" {
		t.Fatalf("handling: %v", deployment)
	}
	chunk := deployment["chunks"].([]any)[0].(map[string]any)
	if chunk["name"] != "image" || chunk["version"] != "1.0" || chunk["part"] == "" {
		t.Fatalf("chunk: %v", chunk)
	}
	artifacts := chunk["artifacts"].([]any)
	if len(artifacts) != 2 {
		t.Fatalf("got %d artifacts, want 2", len(artifacts))
	}
	hrefs := map[string]string{}
	for _, a := range artifacts {
		a := a.(map[string]any)
		name := a["filename"].(string)
		hrefs[name] = a["_links"].(map[string]any)["download-http"].(map[string]any)["href"].(string)
		hrefs[name+".MD5SUM"] = a["_links"].(map[string]any)["md5sum-http"].(map[string]any)["href"].(string)
		if name == "image.swu" {
			sum := sha1.Sum(swu)
			if a["hashes"].(map[string]any)["sha1"] != hex.EncodeToString(sum[:]) || a["size"] != float64(len(swu)) {
				t.Fatalf("swu artifact: %v", a)
			}
		}
		if len(hrefs[name]) >= 1024 {
			t.Fatalf("download address too long for SWUpdate: %d", len(hrefs[name]))
		}
	}
	if e.deploymentStatus("acme", api, action) != "retrieved" {
		t.Fatal("deployment not marked retrieved")
	}

	// Downloads: the signed address needs no token; without signature the
	// token is needed.
	if got := e.want(200, "GET", hrefs["image.swu"], "", nil); !bytes.Equal(got.body, swu) {
		t.Fatal("downloaded .swu differs")
	}
	plain, _, _ := strings.Cut(hrefs["image.swu"], "?")
	e.want(401, "GET", plain, "", nil)
	e.want(200, "GET", plain, dev, nil)
	e.want(401, "GET", hrefs["image.swu"]+"x", "", nil)
	e.want(401, "GET", strings.Replace(hrefs["image.swu"], "image.swu", "rootfs.zck", 1), "", nil)
	if got := e.want(200, "GET", hrefs["image.swu.MD5SUM"], "", nil); !strings.HasSuffix(string(got.body), "  image.swu\n") {
		t.Fatalf("MD5SUM: %q", got.body)
	}
	// Resume.
	got := e.want(206, "GET", hrefs["image.swu"], "", nil, "Range", "bytes=1000-")
	if !bytes.Equal(got.body, swu[1000:]) {
		t.Fatal("resumed download differs")
	}
	// Delta update asks for several ranges at once.
	got = e.want(206, "GET", hrefs["rootfs.zck"], "", nil, "Range", "bytes=0-99,5000-5099")
	_, params, err := mime.ParseMediaType(got.header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		t.Fatalf("multi-range answer is not multipart: %q", got.header.Get("Content-Type"))
	}
	mr := multipart.NewReader(bytes.NewReader(got.body), params["boundary"])
	for _, want := range [][]byte{zck[0:100], zck[5000:5100]} {
		part, err := mr.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		if data, _ := io.ReadAll(part); !bytes.Equal(data, want) {
			t.Fatal("range part differs")
		}
	}

	// Feedback: progress, then success.
	fb := l["deploymentBase"] + "/feedback"
	e.want(400, "POST", fb, dev, map[string]any{"status": map[string]any{"execution": "bogus"}})
	e.want(200, "POST", fb, dev, feedbackBody("proceeding", "none", "Installing\x00 rootfs"))
	if e.deploymentStatus("acme", api, action) != "running" {
		t.Fatal("deployment not running after progress")
	}
	e.want(200, "POST", fb, dev, feedbackBody("closed", "success", "done"))
	if e.deploymentStatus("acme", api, action) != "finished" {
		t.Fatal("deployment not finished")
	}
	e.want(410, "POST", fb, dev, feedbackBody("closed", "success"))
	e.want(404, "GET", l["deploymentBase"], dev, nil)
	e.want(404, "GET", hrefs["image.swu"], "", nil) // access ends with the deployment

	// The device is asked for its attributes again and shows the release.
	if l = links(t, e.want(200, "GET", base, dev, nil).json(t)); l["configData"] == "" || l["deploymentBase"] != "" {
		t.Fatalf("poll after the update: %v", l)
	}
	d = e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t)
	if d["installed"].(map[string]any)["version"] != "1.0" {
		t.Fatalf("installed release: %v", d["installed"])
	}
	history := e.want(200, "GET", "/api/v1/tenants/acme/deployments/"+action, api, nil).json(t)["history"].([]any)
	if len(history) != 4 {
		t.Fatalf("history has %d entries, want 4", len(history))
	}
	// A deployed release is frozen and kept.
	e.want(409, "PUT", e.releasePath("acme", rel)+"/artifacts/late.zck", api, []byte("x"))
	e.want(409, "DELETE", e.releasePath("acme", rel), api, nil)
}

func TestFailureAndCancel(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	dev := e.device("acme", api, "dev1")
	base := "/acme/controller/v1/dev1"
	rel, _ := e.release("acme", api, "1.0")

	// A failed update.
	action := e.deploy("acme", api, "dev1", rel)
	e.want(200, "GET", base+"/deploymentBase/"+action, dev, nil)
	e.want(200, "POST", base+"/deploymentBase/"+action+"/feedback", dev, feedbackBody("closed", "failure", "no space"))
	if e.deploymentStatus("acme", api, action) != "error" {
		t.Fatal("deployment not in error")
	}
	d := e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t)
	if d["installed"] != nil {
		t.Fatalf("a failed update must not count as installed: %v", d["installed"])
	}

	// Cancel of a deployment the device never fetched: closed at once.
	action = e.deploy("acme", api, "dev1", rel)
	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+action+"/cancel", api, nil)
	if e.deploymentStatus("acme", api, action) != "canceled" {
		t.Fatal("pending deployment not canceled at once")
	}
	e.want(409, "POST", "/api/v1/tenants/acme/deployments/"+action+"/cancel", api, nil)

	// Cancel of a deployment the device has: the device is asked.
	action = e.deploy("acme", api, "dev1", rel)
	e.want(200, "GET", base+"/deploymentBase/"+action, dev, nil)
	e.want(404, "GET", base+"/cancelAction/"+action, dev, nil)
	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+action+"/cancel", api, nil)
	l := links(t, e.want(200, "GET", base, dev, nil).json(t))
	if l["cancelAction"] == "" || l["deploymentBase"] != "" {
		t.Fatalf("poll during cancel: %v", l)
	}
	c := e.want(200, "GET", l["cancelAction"], dev, nil).json(t)
	if c["cancelAction"].(map[string]any)["stopId"] != action {
		t.Fatalf("cancel action: %v", c)
	}
	// The device refuses first, then accepts a second request.
	e.want(200, "POST", l["cancelAction"]+"/feedback", dev, feedbackBody("rejected", "none"))
	if e.deploymentStatus("acme", api, action) != "running" {
		t.Fatal("rejected cancel must leave the deployment running")
	}
	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+action+"/cancel", api, nil)
	e.want(200, "POST", l["cancelAction"]+"/feedback", dev, feedbackBody("closed", "success", "cancellation acknowledged."))
	if e.deploymentStatus("acme", api, action) != "canceled" {
		t.Fatal("deployment not canceled")
	}

	// A new deployment replaces an open one: the device cancels the old
	// one first, then gets the new one.
	rel2, _ := e.release("acme", api, "2.0")
	first := e.deploy("acme", api, "dev1", rel)
	e.want(200, "GET", base+"/deploymentBase/"+first, dev, nil)
	second := e.deploy("acme", api, "dev1", rel2)
	l = links(t, e.want(200, "GET", base, dev, nil).json(t))
	if !strings.HasSuffix(l["cancelAction"], "/"+first) {
		t.Fatalf("poll after replacement: %v", l)
	}
	e.want(200, "POST", l["cancelAction"]+"/feedback", dev, feedbackBody("closed", "success"))
	l = links(t, e.want(200, "GET", base, dev, nil).json(t))
	if !strings.HasSuffix(l["deploymentBase"], "/"+second) {
		t.Fatalf("poll after cancel of the replaced deployment: %v", l)
	}
}

func TestGatewayToken(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	gw := "GatewayToken " + e.want(200, "POST", "/api/v1/tenants/acme/gateway-token", api, nil).
		json(t)["gateway_token"].(string)

	// Off until the tenant enables it.
	e.want(401, "GET", "/acme/controller/v1/new1", gw, nil)
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"auth_gateway_token": true, "polling_seconds": 60})
	poll := e.want(200, "GET", "/acme/controller/v1/new1", gw, nil).json(t)
	if poll["config"].(map[string]any)["polling"].(map[string]any)["sleep"] != "00:01:00" {
		t.Fatalf("polling time: %v", poll)
	}
	e.want(200, "GET", "/api/v1/tenants/acme/devices/new1", api, nil) // registered by its first poll
	e.want(400, "GET", "/acme/controller/v1/bad%20id", gw, nil)

	// Quota on devices; only the provider sets it.
	e.want(403, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"max_devices": 1})
	e.want(200, "PATCH", "/api/v1/tenants/acme", "Bearer "+e.provider, map[string]any{"max_devices": 1})
	e.want(403, "GET", "/acme/controller/v1/new2", gw, nil)
	e.want(403, "POST", "/api/v1/tenants/acme/devices", api, map[string]any{"controller_id": "new3"})

	// A suspended tenant's devices are refused.
	e.want(200, "PATCH", "/api/v1/tenants/acme", "Bearer "+e.provider, map[string]any{"status": "suspended"})
	e.want(403, "GET", "/acme/controller/v1/new1", gw, nil)
}

func TestTenantIsolation(t *testing.T) {
	e := newEnv(t)
	acme, other := e.tenant("acme"), e.tenant("other")
	devAcme := e.device("acme", acme, "dev1")
	devOther := e.device("other", other, "dev1") // same controller id in both
	rel, _ := e.release("acme", acme, "1.0")
	action := e.deploy("acme", acme, "dev1", rel)

	// A tenant token works only in its own tenant, and cannot list or
	// create tenants.
	for _, path := range []string{"", "/devices", "/devices/dev1", "/releases", "/releases/" + jsonNumber(rel),
		"/deployments", "/deployments/" + action, "/audit"} {
		e.want(404, "GET", "/api/v1/tenants/acme"+path, other, nil)
	}
	e.want(404, "POST", "/api/v1/tenants/acme/deployments", other, map[string]any{"controller_id": "dev1", "release_id": rel})
	e.want(404, "PUT", e.releasePath("acme", rel)+"/artifacts/x.zck", other, []byte("x"))
	e.want(403, "GET", "/api/v1/tenants", other, nil)
	e.want(403, "POST", "/api/v1/tenants", other, map[string]any{"name": "third"})
	e.want(401, "GET", "/api/v1/tenants/acme/devices", "", nil)

	// Inside its own tenant, the other tenant sees nothing of acme's.
	e.want(404, "GET", "/api/v1/tenants/other/releases/"+jsonNumber(rel), other, nil)
	e.want(404, "GET", "/api/v1/tenants/other/deployments/"+action, other, nil)
	e.want(400, "POST", "/api/v1/tenants/other/deployments", other, map[string]any{"controller_id": "dev1", "release_id": rel})
	for _, path := range []string{"/releases", "/deployments"} {
		r := e.want(200, "GET", "/api/v1/tenants/other"+path, other, nil)
		if strings.TrimSpace(string(r.body)) != "[]" {
			t.Fatalf("other tenant sees %s of acme: %s", path, r.body)
		}
	}

	// Device tokens do not cross tenants; the other tenant's device has no
	// deployment and cannot reach acme's.
	e.want(401, "GET", "/acme/controller/v1/dev1", devOther, nil)
	e.want(401, "GET", "/other/controller/v1/dev1", devAcme, nil)
	if l := links(t, e.want(200, "GET", "/other/controller/v1/dev1", devOther, nil).json(t)); l["deploymentBase"] != "" {
		t.Fatalf("other tenant's device is offered a deployment: %v", l)
	}
	e.want(404, "GET", "/other/controller/v1/dev1/deploymentBase/"+action, devOther, nil)
	e.want(404, "POST", "/other/controller/v1/dev1/deploymentBase/"+action+"/feedback", devOther, feedbackBody("closed", "success"))

	// A signed download address of acme does not work under the other
	// tenant's path.
	dep := e.want(200, "GET", "/acme/controller/v1/dev1/deploymentBase/"+action, devAcme, nil).json(t)
	href := dep["deployment"].(map[string]any)["chunks"].([]any)[0].(map[string]any)["artifacts"].([]any)[0].(map[string]any)["_links"].(map[string]any)["download-http"].(map[string]any)["href"].(string)
	e.want(200, "GET", href, "", nil)
	e.want(401, "GET", strings.Replace(href, "/acme/", "/other/", 1), "", nil)

	// The database itself: a tenant's transaction sees only its rows, and
	// cannot write rows of another tenant; without a tenant nothing shows.
	ctx := context.Background()
	acmeTenant, _ := e.st.TenantByName(ctx, "acme")
	otherTenant, _ := e.st.TenantByName(ctx, "other")
	count := func(tx pgx.Tx, table string) (n int) {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	err := e.st.InTenant(ctx, otherTenant.ID, func(tx pgx.Tx) error {
		if d, r, a := count(tx, "devices"), count(tx, "releases"), count(tx, "actions"); d != 1 || r != 0 || a != 0 {
			t.Errorf("other tenant's transaction sees devices=%d releases=%d actions=%d", d, r, a)
		}
		tag, err := tx.Exec(ctx, `UPDATE devices SET name = 'taken' WHERE tenant_id = $1`, acmeTenant.ID)
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("update across tenants: rows=%d err=%v", tag.RowsAffected(), err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO devices (tenant_id, controller_id) VALUES ($1, 'planted')`, acmeTenant.ID)
		if err == nil {
			t.Error("insert into another tenant was accepted")
		}
		return nil // the failed insert aborted the transaction; nothing to commit
	})
	if err == nil {
		t.Error("commit after a refused insert should fail")
	}
	tx, err := e.st.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if n := count(tx, "devices"); n != 0 {
		t.Errorf("a transaction without a tenant sees %d devices", n)
	}
	if err := e.st.InProvider(ctx, func(tx pgx.Tx) error {
		if n := count(tx, "devices"); n != 2 {
			t.Errorf("provider transaction sees %d devices, want 2", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
