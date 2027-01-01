// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakeIDP is a minimal OpenID Connect identity provider: whoever asks is
// logged in as the person set in its fields.
type fakeIDP struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	nonce    string
	email    string
	subject  string
	verified bool
	logins   int // times somebody was sent here to log in

	// endSession makes it offer a logout; set before the first login.
	endSession bool
	token      string // the last ID token issued
	hint       string // id_token_hint of the last logout
	logoutID   string // client_id of the last logout
	prompt     string // prompt of the last login
	client     string // client of the last login, the token's audience

	// claims replaces email and email_verified in the token, to be an
	// identity provider that names people another way.
	claims map[string]any
}

func newFakeIDP(t *testing.T) *fakeIDP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeIDP{key: key, verified: true}
	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		meta := map[string]any{"issuer": idp.srv.URL,
			"authorization_endpoint": idp.srv.URL + "/authorize", "token_endpoint": idp.srv.URL + "/token",
			"jwks_uri": idp.srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
		if idp.endSession {
			meta["end_session_endpoint"] = idp.srv.URL + "/logout"
		}
		json.NewEncoder(w).Encode(meta)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		idp.hint, idp.logoutID = q.Get("id_token_hint"), q.Get("client_id")
		to := q.Get("post_logout_redirect_uri")
		if state := q.Get("state"); state != "" {
			to += "?state=" + url.QueryEscape(state)
		}
		http.Redirect(w, r, to, http.StatusFound)
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256",
			"use": "sig", "kid": "k1", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		idp.nonce = q.Get("nonce")
		idp.logins++
		idp.prompt = q.Get("prompt")
		idp.client = q.Get("client_id")
		if q.Get("code_challenge") == "" {
			http.Error(w, "no PKCE challenge", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c0de&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		header := b64([]byte(`{"alg":"RS256","kid":"k1"}`))
		token := map[string]any{"iss": idp.srv.URL, "aud": idp.client, "sub": idp.subject,
			"name": "Test Person", "nonce": idp.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		if idp.claims == nil {
			token["email"], token["email_verified"] = idp.email, idp.verified
		}
		for k, v := range idp.claims {
			token[k] = v
		}
		claims, _ := json.Marshal(token)
		signed := header + "." + b64(claims)
		sum := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		idp.token = signed + "." + b64(sig)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "x", "token_type": "Bearer",
			"id_token": idp.token})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

// browser is a person's browser: it keeps cookies and follows redirects.
type browser struct {
	t      *testing.T
	e      *env
	client *http.Client
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: e.t, e: e, client: &http.Client{Jar: jar}}
}

func (b *browser) send(req *http.Request) (int, string) {
	b.t.Helper()
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// open gets a page as it comes.
func (b *browser) open(path string) (int, string) {
	b.t.Helper()
	req, _ := http.NewRequest("GET", b.e.srv.URL+path, nil)
	return b.send(req)
}

var landingRE = regexp.MustCompile(`<a class="button" id="login" href="([^"]+)">Log in</a>`)

// get gets a page as a person does who wants to see it: on the landing
// page, which somebody without a session gets, it presses "Log in".
func (b *browser) get(path string) (int, string) {
	b.t.Helper()
	code, body := b.open(path)
	if m := landingRE.FindStringSubmatch(body); code == 401 && m != nil {
		return b.open(html.UnescapeString(m[1]))
	}
	return code, body
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

// csrf reads the CSRF token from a page of the UI.
func (b *browser) csrf(path string) string {
	b.t.Helper()
	_, body := b.get(path)
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		b.t.Fatalf("no CSRF token in %s", path)
	}
	return m[1]
}

func (b *browser) post(path string, form url.Values) (int, string) {
	b.t.Helper()
	req, _ := http.NewRequest("POST", b.e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.send(req)
}

func (b *browser) mustGet(path, want string) string {
	b.t.Helper()
	code, body := b.get(path)
	if code != 200 || !strings.Contains(body, want) {
		b.t.Fatalf("GET %s: status %d, %q not in the page:\n%s", path, code, want, body)
	}
	return body
}

func TestLoginAndUI(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	e.tenant("other")
	idp.email, idp.subject = "Ada@Example.com", "sub-ada"

	// A visitor without a session gets the landing page, with the logo
	// and a way to the login, and is not sent anywhere unasked. It is the
	// same page whether the tenant in the address exists or not.
	v := e.browser()
	for path, login := range map[string]string{
		"/ui/":                          `href="/auth/login?next=%2Fui%2F"`,
		"/ui/t/acme/devices?group=east": `href="/auth/login?next=%2Fui%2Ft%2Facme%2Fdevices%3Fgroup%3Deast&amp;tenant=acme"`,
		"/ui/t/nosuch/":                 `href="/auth/login?next=%2Fui%2Ft%2Fnosuch%2F&amp;tenant=nosuch"`,
	} {
		code, body := v.open(path)
		if code != 401 || !strings.Contains(body, login) || !strings.Contains(body, `<img src="/ui/static/logo.svg" alt="" width="220"`) ||
			!strings.Contains(body, "Software updates for fleets of devices") || strings.Contains(body, "Acme") {
			t.Fatalf("landing page for %s: %d, want 401 with %s\n%s", path, code, login, body)
		}
	}
	// A form sent without a session leads to the page it was on, without
	// the complaint that there was no session.
	if code, body := v.post("/ui/t/acme/do/device-create", url.Values{"controller_id": {"x"}}); code != 401 ||
		!strings.Contains(body, `href="/auth/login?next=%2Fui%2Ft%2Facme%2Fdevices&amp;tenant=acme"`) {
		t.Fatalf("form without a session: %d\n%s", code, body)
	}
	if idp.logins != 0 {
		t.Fatalf("the landing page sent the visitor to the identity provider %d times", idp.logins)
	}

	// A person nobody entered is logged in at the identity provider but
	// has no access.
	b := e.browser()
	if code, body := b.get("/ui/"); code != 403 || !strings.Contains(body, "no access") {
		t.Fatalf("unknown person: %d\n%s", code, body)
	}
	// Entered as operator in acme: the login leads into the tenant.
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "ada@example.com", "role": "operator"})
	e.want(400, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "nonsense", "role": "viewer"})
	b = e.browser()
	b.mustGet("/ui/", "Overview")
	b.mustGet("/ui/t/acme/devices", "No device yet")
	if code, _ := b.get("/ui/t/other/"); code != 404 {
		t.Fatalf("another tenant's page: %d", code)
	}
	if code, body := b.get("/ui/t/acme/settings"); code != 403 || !strings.Contains(body, "admin") {
		t.Fatalf("settings as operator: %d", code)
	}

	// Forms need the CSRF token of the session.
	if _, body := b.post("/ui/t/acme/do/device-create", url.Values{"controller_id": {"dev1"}}); !strings.Contains(body, "CSRF token") {
		t.Fatalf("form without CSRF token:\n%s", body)
	}
	b.mustGet("/ui/t/acme/devices", "No device yet") // and nothing was created
	csrf := b.csrf("/ui/t/acme/devices")
	code, body := b.post("/ui/t/acme/do/device-create", url.Values{"csrf": {csrf}, "controller_id": {"dev1"}, "name": {"Lab unit"}})
	token := regexp.MustCompile(`<pre class="secret">([0-9a-f]{64})</pre>`).FindStringSubmatch(body)
	if code != 200 || token == nil {
		t.Fatalf("create device: %d\n%s", code, body)
	}
	e.want(200, "GET", "/acme/controller/v1/dev1", "TargetToken "+token[1], nil) // the shown token works
	b.post("/ui/t/acme/do/device-edit", url.Values{"csrf": {csrf}, "cid": {"dev1"}, "name": {"Lab unit"}, "tags": {"lab, eu"},
		"back": {"/ui/t/acme/devices/dev1"}})
	b.mustGet("/ui/t/acme/devices/dev1", `<span class="tag">eu</span>`)
	// A value that tries to be markup stays text.
	b.post("/ui/t/acme/do/device-edit", url.Values{"csrf": {csrf}, "cid": {"dev1"}, "name": {`<script>alert(1)</script>`}, "tags": {"lab"}})
	if page := b.mustGet("/ui/t/acme/devices/dev1", "&lt;script&gt;"); strings.Contains(page, "<script>") {
		t.Fatal("a device name reached the page as markup")
	}

	// A release with an uploaded file, a deployment, a rollout.
	_, body = b.post("/ui/t/acme/do/release-create", url.Values{"csrf": {csrf}, "name": {"image"}, "version": {"1.0"}})
	if !strings.Contains(body, "image 1.0") || !strings.Contains(body, "Upload a file") {
		t.Fatalf("release page after create:\n%s", body)
	}
	var upload bytes.Buffer
	mw := multipart.NewWriter(&upload)
	mw.WriteField("csrf", csrf)
	fw, _ := mw.CreateFormFile("file", "image.swu")
	fw.Write(randomBytes(t, 70<<10))
	mw.Close()
	req, _ := http.NewRequest("POST", e.srv.URL+"/ui/t/acme/releases/1/upload", &upload)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if _, body = b.send(req); !strings.Contains(body, "File uploaded") || !strings.Contains(body, "image.swu") {
		t.Fatalf("upload:\n%s", body)
	}

	// The upload form says how far it is, with the one script the pages
	// have: the page names it, the policy lets it run and send the file,
	// and nothing else is let in.
	_, body = b.get("/ui/t/acme/releases/1")
	for _, want := range []string{`data-upload="upload-progress">`, `<p id="upload-progress" class="upload" role="status" hidden>`,
		`<script src="/ui/static/upload.js" defer></script>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("the release page lacks %s", want)
		}
	}
	// Next to the script of every page, which shows the times.
	if strings.Count(body, "<script") != 2 {
		t.Fatal("the release page should have its one script, and the one of every page")
	}
	res, err := http.Get(e.srv.URL + "/ui/static/upload.js")
	if err != nil {
		t.Fatal(err)
	}
	js, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") ||
		res.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(string(js), "form[data-upload]") {
		t.Fatalf("upload.js: %d %v", res.StatusCode, res.Header)
	}
	res, err = b.client.Get(e.srv.URL + "/ui/t/acme/releases/1")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	policy := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self'"} {
		if !strings.Contains(policy, want) {
			t.Fatalf("policy %q lacks %s", policy, want)
		}
	}
	if strings.Contains(policy, "unsafe") {
		t.Fatalf("policy %q", policy)
	}
	// Other pages bring only the script for the times: a time is written
	// in UTC and marked, so that it can be shown in the browser's zone.
	if _, page := b.get("/ui/t/acme/settings"); strings.Count(page, "<script") != 1 ||
		!strings.Contains(page, `<script src="/ui/static/time.js" defer></script>`) {
		t.Fatal("the settings page should have the script for the times and no other")
	}
	// Pages whose state changes by itself mark the part that does, and
	// bring the script that keeps it up to date: at once while something
	// is under way, less often otherwise. Their forms are outside it.
	live := `<script src="/ui/static/live.js" defer></script>`
	for path, mark := range map[string]string{
		"/ui/t/acme/":                             `<div id="live" data-live="idle">`,
		"/ui/t/acme/devices":                      `<div id="live" data-live="idle">`,
		"/ui/t/acme/devices/dev1":                 `<div id="live" data-live="idle">`,
		"/ui/t/acme/devices/dev1?tab=deployments": `<div id="live" data-live="idle">`,
		"/ui/t/acme/devices/dev1?tab=attributes":  `<div id="live" data-live="idle">`,
		"/ui/t/acme/rollouts":                     `<div id="live" data-live="idle">`,
	} {
		page := b.mustGet(path, mark)
		if strings.Count(page, live) != 1 || strings.Count(page, `id="live"`) != 1 {
			t.Fatalf("%s: one part to keep up to date and one script for it:\n%s", path, page)
		}
		at, end := strings.Index(page, mark), strings.Index(page, live)
		if strings.Contains(page[at:end], "<form") && path != "/ui/t/acme/" {
			t.Fatalf("%s: a form is in the part that is replaced:\n%s", path, page[at:end])
		}
	}
	if _, page := b.get("/ui/t/acme/devices/dev1?tab=settings"); strings.Contains(page, "live.js") || strings.Contains(page, "data-live") {
		t.Fatal("the settings of a device are not replaced under the hands of who edits them")
	}
	if !regexp.MustCompile(`<time datetime="20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ">20\d\d-\d\d-\d\d \d\d:\d\d:\d\d UTC</time>`).MatchString(body) {
		t.Fatalf("the times of the release page are not marked:\n%s", body)
	}
	if res, err := http.Get(e.srv.URL + "/ui/static/time.js"); err != nil || res.StatusCode != 200 ||
		!strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") {
		t.Fatalf("time.js: %v %v", res, err)
	}
	_, body = b.post("/ui/t/acme/do/deploy", url.Values{"csrf": {csrf}, "controller_id": {"dev1"}, "release_id": {"1"},
		"type": {"forced"}, "back": {"/ui/t/acme/devices/dev1"}})
	if !strings.Contains(body, "Deployment created") || !strings.Contains(body, "pending") {
		t.Fatalf("deploy:\n%s", body)
	}
	b.mustGet("/ui/t/acme/deployments/1", "Deployment created by user:ada@example.com")
	_, body = b.post("/ui/t/acme/do/rollout-create", url.Values{"csrf": {csrf}, "name": {"to the lab"}, "release_id": {"1"},
		"tags": {"lab"}, "steps": {"100"}, "success_percent": {"100"}, "error_percent": {"10"}, "type": {"forced"}})
	if !strings.Contains(body, "to the lab") || !strings.Contains(body, "ready") {
		t.Fatalf("rollout page after create:\n%s", body)
	}
	// A start time is UTC as it stands. A browser that runs the script
	// gives it in its own zone and says how far that is from UTC: here
	// one hour ahead, so the same moment is an hour earlier in UTC.
	if !strings.Contains(body, `Start time in <span data-zone>UTC</span>`) || !strings.Contains(body, `<input type="hidden" name="tz_offset">`) {
		t.Fatalf("the start form of the rollout page:\n%s", body)
	}
	at := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Minute)
	startAt := func() time.Time {
		t.Helper()
		r := e.want(200, "GET", "/api/v1/tenants/acme/rollouts/1", api, nil).json(t)
		got, err := time.Parse(time.RFC3339, r["start_at"].(string))
		if err != nil || r["status"] != "scheduled" {
			t.Fatalf("rollout after scheduling: %v", r)
		}
		return got
	}
	_, body = b.post("/ui/t/acme/do/rollout-start", url.Values{"csrf": {csrf}, "rollout": {"1"}, "back": {"/ui/t/acme/rollouts/1"},
		"start_at": {at.Add(time.Hour).Format("2006-01-02T15:04")}, "tz_offset": {"-60"}})
	// A rollout that waits or runs keeps its page up to date.
	if !strings.Contains(body, `<div id="live" data-live>`) || !strings.Contains(body, `/ui/static/live.js`) {
		t.Fatalf("the page of a scheduled rollout is not kept up to date:\n%s", body)
	}
	b.mustGet("/ui/t/acme/rollouts", `<div id="live" data-live="busy">`)
	if !strings.Contains(body, "Rollout scheduled: it starts in 3 hours.") || strings.Contains(body, "Rollout started") {
		t.Fatalf("a rollout with a start time ahead:\n%s", body)
	}
	if got := startAt(); !got.Equal(at) {
		t.Fatalf("start time entered an hour ahead of UTC: got %v, want %v", got, at)
	}
	_, body = b.post("/ui/t/acme/do/rollout-start", url.Values{"csrf": {csrf}, "rollout": {"1"}, "back": {"/ui/t/acme/rollouts/1"},
		"start_at": {at.Format("2006-01-02T15:04")}, "tz_offset": {""}})
	if got := startAt(); !got.Equal(at) || !strings.Contains(body, "it starts in 3 hours") {
		t.Fatalf("start time without a zone is UTC: got %v, want %v", got, at)
	}
	if _, body = b.post("/ui/t/acme/do/rollout-start", url.Values{"csrf": {csrf}, "rollout": {"1"}, "back": {"/ui/t/acme/rollouts/1"},
		"start_at": {at.Format("2006-01-02T15:04")}, "tz_offset": {"9000"}}); !strings.Contains(body, "time zone of the start time is not understood") {
		t.Fatalf("a time zone that cannot be:\n%s", body)
	}
	_, body = b.post("/ui/t/acme/do/rollout-start", url.Values{"csrf": {csrf}, "rollout": {"1"}, "back": {"/ui/t/acme/rollouts/1"}})
	if !strings.Contains(body, "Rollout started") {
		t.Fatalf("rollout start:\n%s", body)
	}
	// An error of the API comes back as a message on the page.
	_, body = b.post("/ui/t/acme/do/rollout-create", url.Values{"csrf": {csrf}, "name": {"x"}, "release_id": {"1"},
		"tags": {"nosuch"}, "steps": {"100"}, "success_percent": {"100"}, "error_percent": {"10"}})
	if !strings.Contains(body, "The filter matches no device") {
		t.Fatalf("rollout error:\n%s", body)
	}
	for path, want := range map[string]string{"/ui/t/acme/": "Installed releases", "/ui/t/acme/releases": "image 1.0",
		"/ui/t/acme/rollouts": "to the lab", "/ui/t/acme/audit": "rollout.started",
		"/ui/t/acme/channels": "No channel yet", "/ui/t/acme/enrolments": "No device key yet",
		"/ui/static/logo.svg": "#115e59", "/ui/static/logo-dark.svg": "#2dd4bf",
		"/ui/": `<source srcset="/ui/static/logo-dark.svg" media="(prefers-color-scheme: dark)"><img src="/ui/static/logo.svg"`} {
		b.mustGet(path, want)
	}

	// Channels: create, put the device on it, publish.
	b.post("/ui/t/acme/do/channel-create", url.Values{"csrf": {csrf}, "name": {"stable"}, "back": {"/ui/t/acme/channels"}})
	b.post("/ui/t/acme/do/device-edit", url.Values{"csrf": {csrf}, "cid": {"dev1"}, "name": {"Lab unit"}, "tags": {"lab"},
		"channel": {"stable"}})
	_, body = b.post("/ui/t/acme/do/channel-publish", url.Values{"csrf": {csrf}, "channel": {"stable"}, "release_id": {"1"},
		"back": {"/ui/t/acme/channels"}})
	if !strings.Contains(body, "Published: ") || !strings.Contains(body, "image 1.0") {
		t.Fatalf("channel page after publish:\n%s", body)
	}
	b.mustGet("/ui/t/acme/devices?channel=stable", "dev1")
	b.mustGet("/ui/t/acme/devices/dev1?tab=settings", `<option value="stable" selected>`)

	// Groups: hardware type and location on the device, a group by them,
	// and a rollout for the group.
	b.mustGet("/ui/t/acme/groups", "No group yet")
	b.post("/ui/t/acme/do/device-edit", url.Values{"csrf": {csrf}, "cid": {"dev1"}, "name": {"Lab unit"}, "tags": {"lab"},
		"channel": {"stable"}, "hardware": {"gateway"}, "location": {" Plant A "}})
	b.mustGet("/ui/t/acme/devices/dev1?tab=settings", `name="location" maxlength="128" value="Plant A"`)

	// The device page: a menu on the left, tabs, and panels.
	page := b.mustGet("/ui/t/acme/devices/dev1", `<aside class="side">`)
	for _, want := range []string{
		`<a href="/ui/t/acme/devices" aria-current="page">Devices</a>`, // the menu shows where one is
		`<a href="/ui/t/acme/devices/dev1" aria-current="page">Overview</a>`,
		`<a href="/ui/t/acme/devices/dev1?tab=deployments">Deployments</a>`,
		`<h2>Device info</h2>`, `<th>Hardware type</th><td>gateway</td>`, `No description.`,
		`The device has sent none of the attributes shown here.`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("device overview: %q not in the page:\n%s", want, page)
		}
	}
	if strings.Contains(page, `name="location"`) || strings.Contains(page, "Deploy a release") {
		t.Fatalf("the overview shows the forms of other tabs:\n%s", page)
	}
	// What the device sends as identify: some of it is system information.
	e.want(200, "PUT", "/acme/controller/v1/dev1/configData", "TargetToken "+token[1], map[string]any{
		"mode": "merge", "data": map[string]string{"kernel": "6.12.3", "serial": "SN-<1>", "custom": "x"}})
	page = b.mustGet("/ui/t/acme/devices/dev1", `<th>Kernel</th><td>6.12.3</td>`)
	if !strings.Contains(page, `<th>Serial number</th><td>SN-&lt;1&gt;</td>`) || strings.Contains(page, "custom") {
		t.Fatalf("system info on the overview:\n%s", page)
	}
	b.mustGet("/ui/t/acme/devices/dev1?tab=attributes", `<th>custom</th><td>x</td>`)
	b.mustGet("/ui/t/acme/devices/dev1?tab=deployments", "Deploy a release")
	b.mustGet("/ui/t/acme/devices/dev1?tab=nonsense", `<h2>Device info</h2>`)
	// A description, and the form brings one back to the tab it was sent from.
	_, body = b.post("/ui/t/acme/do/device-edit", url.Values{"csrf": {csrf}, "cid": {"dev1"}, "name": {"Lab unit"}, "tags": {"lab"},
		"channel": {"stable"}, "hardware": {"gateway"}, "location": {"Plant A"},
		"description": {"In the rack\nnext to <the> door"}, "back": {"/ui/t/acme/devices/dev1?tab=settings"}})
	if !strings.Contains(body, "Device saved.") || !strings.Contains(body, `maxlength="2000">In the rack`) {
		t.Fatalf("settings tab after saving:\n%s", body)
	}
	b.mustGet("/ui/t/acme/devices/dev1", `<p class="prose">In the rack
next to &lt;the&gt; door</p>`)
	if code, _ := b.post("/ui/t/acme/do/device-edit", url.Values{"csrf": {csrf}, "cid": {"dev1"},
		"description": {strings.Repeat("x", 2001)}, "back": {"/ui/t/acme/devices/dev1?tab=settings"}}); code != 200 {
		t.Fatalf("too long a description: %d", code)
	}
	b.mustGet("/ui/t/acme/devices/dev1", "In the rack") // and it was not stored
	_, body = b.post("/ui/t/acme/do/group-create", url.Values{"csrf": {csrf}, "name": {"plant-a-gateways"},
		"hardware": {"gateway"}, "location": {"Plant A"}, "back": {"/ui/t/acme/groups"}})
	if !strings.Contains(body, "Group created.") || !strings.Contains(body, `<a href="/ui/t/acme/devices?group=plant-a-gateways">`) {
		t.Fatalf("groups page after creating one:\n%s", body)
	}
	b.mustGet("/ui/t/acme/devices?group=plant-a-gateways", "Showing group plant-a-gateways")
	b.mustGet("/ui/t/acme/devices?location=Nowhere", "No device matches")
	b.mustGet("/ui/t/acme/rollouts", `<option value="plant-a-gateways">plant-a-gateways (1)</option>`)
	_, body = b.post("/ui/t/acme/do/rollout-create", url.Values{"csrf": {csrf}, "name": {"for the group"}, "release_id": {"1"},
		"group": {"plant-a-gateways"}, "steps": {"100"}, "success_percent": {"100"}, "error_percent": {"10"}, "type": {"forced"}})
	if !strings.Contains(body, "Rollout created.") {
		t.Fatalf("rollout for a group:\n%s", body)
	}
	// The page of the group: its devices, and the rollouts made for it.
	page = b.mustGet("/ui/t/acme/groups/plant-a-gateways", `<h1>plant-a-gateways</h1>`)
	for _, want := range []string{`<tr><th>Online</th><td class="num">1</td></tr>`, `<tr><th>Total</th><td class="num"><b>1</b></td></tr>`,
		`<tr><th>Hardware type</th><td>gateway</td></tr>`, `<tr><th>Location</th><td>Plant A</td></tr>`,
		`>for the group</a>`, `<a href="/ui/t/acme/devices?group=plant-a-gateways">View all</a>`} {
		if !strings.Contains(page, want) {
			t.Fatalf("page of the group: %q not in the page:\n%s", want, page)
		}
	}
	if code, _ := b.get("/ui/t/acme/groups/nosuch"); code != 404 {
		t.Fatalf("page of a group that does not exist: %d", code)
	}
	// The overview: tiles, what is in progress, and the latest events.
	page = b.mustGet("/ui/t/acme/", `<span>keys waiting</span>`)
	for _, want := range []string{`<b>0</b><span>failed in 24 hours</span>`, `<h2>Latest events`, `<b>rollout.created</b>`,
		`<h2>Rollouts in progress`} {
		if !strings.Contains(page, want) {
			t.Fatalf("overview: %q not in the page:\n%s", want, page)
		}
	}
	if n := strings.Count(page, `<li><span class="muted">`); n < 1 || n > 8 {
		t.Fatalf("the overview shows %d events, want 1 to 8", n)
	}
	_, body = b.post("/ui/t/acme/do/group-delete", url.Values{"csrf": {csrf}, "group": {"plant-a-gateways"},
		"back": {"/ui/t/acme/groups"}})
	if !strings.Contains(body, "No group yet") {
		t.Fatalf("groups page after deleting the group:\n%s", body)
	}

	// Device keys: make one known beforehand, accept it, forget it.
	devKey := newTestKey(t)
	_, body = b.post("/ui/t/acme/do/enrolment-preauthorize", url.Values{"csrf": {csrf}, "controller_id": {"keydev"},
		"public_key": {devKey.pem()}, "back": {"/ui/t/acme/enrolments"}})
	if !strings.Contains(body, "Key added.") || !strings.Contains(body, "preauthorized") {
		t.Fatalf("device keys after adding one:\n%s", body)
	}
	_, body = b.post("/ui/t/acme/do/enrolment-accept", url.Values{"csrf": {csrf}, "enrolment": {"1"},
		"back": {"/ui/t/acme/enrolments"}})
	if !strings.Contains(body, "Key accepted.") || !strings.Contains(body, `href="/ui/t/acme/devices/keydev"`) {
		t.Fatalf("device keys after accepting one:\n%s", body)
	}
	b.mustGet("/ui/t/acme/devices/keydev", "Device key")
	_, body = b.post("/ui/t/acme/do/enrolment-reject", url.Values{"csrf": {csrf}, "enrolment": {"1"},
		"back": {"/ui/t/acme/enrolments"}})
	if !strings.Contains(body, "Key rejected.") {
		t.Fatalf("device keys after rejecting one:\n%s", body)
	}
	_, body = b.post("/ui/t/acme/do/enrolment-delete", url.Values{"csrf": {csrf}, "enrolment": {"1"},
		"back": {"/ui/t/acme/enrolments"}})
	if !strings.Contains(body, "No device key yet") {
		t.Fatalf("device keys after forgetting the only one:\n%s", body)
	}

	// The session also works on the API, for reading; changing needs the
	// CSRF token in a header.
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/tenants/acme/devices", nil)
	if code, _ := b.send(req); code != 200 {
		t.Fatalf("API with the session cookie: %d", code)
	}
	req, _ = http.NewRequest("POST", e.srv.URL+"/api/v1/tenants/acme/devices", strings.NewReader(`{"controller_id":"dev2"}`))
	if code, _ := b.send(req); code != 403 {
		t.Fatalf("API change with the cookie alone: %d", code)
	}
	req, _ = http.NewRequest("POST", e.srv.URL+"/api/v1/tenants/acme/devices", strings.NewReader(`{"controller_id":"dev2"}`))
	req.Header.Set("X-CSRF-Token", csrf)
	if code, _ := b.send(req); code != 201 {
		t.Fatalf("API change with cookie and CSRF token: %d", code)
	}

	// The entry is bound to the first subject: the same address from
	// another account of the identity provider gets nothing.
	idp.subject = "sub-impostor"
	if code, _ := e.browser().get("/ui/"); code != 403 {
		t.Fatalf("same address, other subject: %d", code)
	}
	// An address the identity provider did not verify is refused.
	idp.email, idp.subject, idp.verified = "bob@example.com", "sub-bob", false
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "bob@example.com", "role": "admin"})
	if code, body := e.browser().get("/ui/"); code != 403 || !strings.Contains(body, "not verified") {
		t.Fatalf("unverified address: %d", code)
	}
	// Verified, as admin: the settings.
	idp.verified = true
	admin := e.browser()
	admin.mustGet("/ui/t/acme/settings", "ada@example.com")
	csrf = admin.csrf("/ui/t/acme/settings")
	_, body = admin.post("/ui/t/acme/do/token-create", url.Values{"csrf": {csrf}, "name": {"ci"}, "role": {"viewer"}})
	if token = regexp.MustCompile(`<pre class="secret">([0-9a-f]{64})</pre>`).FindStringSubmatch(body); token == nil {
		t.Fatalf("token page:\n%s", body)
	}
	e.want(200, "GET", "/api/v1/tenants/acme/devices", "Bearer "+token[1], nil)
	e.want(403, "POST", "/api/v1/tenants/acme/devices", "Bearer "+token[1], map[string]any{"controller_id": "dev3"})
	// The settings list the token, and deleting it there ends it.
	_, body = admin.get("/ui/t/acme/settings")
	listed := regexp.MustCompile(`<td>ci</td><td>viewer</td>[\s\S]*?name="token" value="(\d+)"`).FindStringSubmatch(body)
	if listed == nil || strings.Contains(body, token[1]) {
		t.Fatalf("the token in the settings:\n%s", body)
	}
	if _, body = admin.post("/ui/t/acme/do/token-delete", url.Values{"csrf": {csrf}, "token": {listed[1]},
		"back": {"/ui/t/acme/settings"}}); !strings.Contains(body, "The token is deleted") || strings.Contains(body, "<td>ci</td><td>viewer</td>") {
		t.Fatalf("after deleting the token:\n%s", body)
	}
	e.want(401, "GET", "/api/v1/tenants/acme/devices", "Bearer "+token[1], nil)
	// What the webhook tells of is ticked in the settings: alerts at
	// first, then what the form sends.
	if !strings.Contains(body, `name="events" value="alerts" checked>`) || strings.Contains(body, `value="rollouts" checked>`) {
		t.Fatalf("the boxes of the webhook:\n%s", body)
	}
	if _, body = admin.post("/ui/t/acme/do/webhook-set", url.Values{"csrf": {csrf}, "url": {"https://hooks.example.com/x"},
		"events": {"rollouts", "devices"}, "back": {"/ui/t/acme/settings"}}); !strings.Contains(body, `value="rollouts" checked>`) ||
		!strings.Contains(body, `value="devices" checked>`) || strings.Contains(body, `value="alerts" checked>`) ||
		!strings.Contains(body, "<code>https://hooks.example.com/x</code>") {
		t.Fatalf("the settings after the choice for the webhook:\n%s", body)
	}
	// The page of the audit log offers it as a file, which a logged-in person gets.
	admin.mustGet("/ui/t/acme/audit", `action="/api/v1/tenants/acme/audit/export"`)
	if code, file := admin.get("/api/v1/tenants/acme/audit/export?format=csv&from=&to="); code != 200 ||
		!strings.HasPrefix(file, "id,at,tenant,actor,event,detail\n") || !strings.Contains(file, ",token.deleted,") {
		t.Fatalf("the audit log as a file: %d\n%s", code, file)
	}
	// The page of a rollout offers its record, which a logged-in person gets.
	admin.mustGet("/ui/t/acme/rollouts/1", `href="/api/v1/tenants/acme/rollouts/1/record?format=csv"`)
	if code, record := admin.get("/api/v1/tenants/acme/rollouts/1/record"); code != 200 || !strings.Contains(record, `"record": "rollout"`) ||
		!strings.Contains(record, `"generated_by": "user:`) {
		t.Fatalf("the record for a person: %d\n%s", code, record)
	}
	admin.post("/ui/t/acme/do/tenant-edit", url.Values{"csrf": {csrf}, "polling_seconds": {"120"}, "auth_target_token": {"on"},
		"back": {"/ui/t/acme/settings"}})
	if s := e.want(200, "GET", "/api/v1/tenants/acme", api, nil).json(t); s["polling_seconds"] != float64(120) || s["auth_gateway_token"] != false {
		t.Fatalf("settings after the form: %v", s)
	}
	// Removing a person ends their access at once.
	admin.post("/ui/t/acme/do/user-delete", url.Values{"csrf": {csrf}, "email": {"ada@example.com"}})
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/tenants/acme/devices", nil)
	if code, _ := b.send(req); code != 401 {
		t.Fatalf("a removed person's session: %d", code)
	}

	// Logout ends the session. This identity provider offers no logout,
	// and the page says that the person may still be logged in there.
	code, body = admin.post("/auth/logout", url.Values{"csrf": {csrf}})
	if code != 200 || !strings.Contains(body, "Logged out") || !strings.Contains(body, "may still be logged in there") ||
		!strings.Contains(body, `<a class="button" href="/ui/">Log in</a>`) {
		t.Fatalf("page after logout: %d\n%s", code, body)
	}
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/tenants/acme/devices", nil)
	if code, _ := admin.send(req); code != 401 {
		t.Fatalf("API after logout: %d", code)
	}
}

// With an identity provider that offers a logout, logging out here ends
// the login there as well.
func TestLogoutAtIdentityProvider(t *testing.T) {
	global, customer := newFakeIDP(t), newFakeIDP(t)
	global.endSession, customer.endSession = true, true
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = global.srv.URL, "bitstort", e.srv.URL
	acme := e.tenant("acme")
	globex := e.tenant("globex")
	e.want(201, "POST", "/api/v1/tenants/acme/users", acme, map[string]any{"email": "ada@example.com", "role": "viewer"})
	e.want(201, "POST", "/api/v1/tenants/globex/users", globex, map[string]any{"email": "dave@example.com", "role": "viewer"})
	e.want(200, "PATCH", "/api/v1/tenants/globex", "Bearer "+e.provider,
		map[string]any{"oidc_issuer": customer.srv.URL, "oidc_client_id": "globex-client"})

	// At the server's identity provider.
	global.email, global.subject = "ada@example.com", "g-ada"
	b := e.browser()
	b.mustGet("/ui/", "Overview")
	token := global.token
	code, body := b.post("/auth/logout", url.Values{"csrf": {b.csrf("/ui/t/acme/devices")}})
	if code != 200 || !strings.Contains(body, "here and at the identity provider") ||
		!strings.Contains(body, `<a class="button" href="/ui/">Log in</a>`) {
		t.Fatalf("page after logout: %d\n%s", code, body)
	}
	if global.hint != token || token == "" || global.logoutID != "bitstort" {
		t.Fatalf("logout at the identity provider: hint is the login's token: %v, client %q", global.hint == token, global.logoutID)
	}
	if strings.Contains(body, token) {
		t.Fatal("the ID token is in the page")
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/tenants/acme/devices", nil)
	if code, _ := b.send(req); code != 401 {
		t.Fatalf("API after logout: %d", code)
	}

	// At a tenant's own identity provider: that one is asked, with the
	// tenant's client, and the page leads back to the tenant's address.
	customer.email, customer.subject = "dave@example.com", "c-dave"
	d := e.browser()
	d.mustGet("/ui/t/globex/devices", "No device yet")
	global.hint = ""
	code, body = d.post("/auth/logout", url.Values{"csrf": {d.csrf("/ui/t/globex/devices")}})
	if code != 200 || !strings.Contains(body, `<a class="button" href="/ui/t/globex/">Log in</a>`) {
		t.Fatalf("page after logout of a tenant's person: %d\n%s", code, body)
	}
	if customer.hint != customer.token || customer.logoutID != "globex-client" || global.hint != "" {
		t.Fatalf("logout of a tenant's person: client %q, the server's identity provider asked: %v",
			customer.logoutID, global.hint != "")
	}
	// What the page links to is a tenant's address or the start, nothing else.
	if _, body := e.browser().get("/auth/logged-out?state=" + url.QueryEscape("x/../../evil")); !strings.Contains(body, `href="/ui/">Log in`) {
		t.Fatalf("logged-out page with a made-up state:\n%s", body)
	}

	// Somebody without access is offered to log in as somebody else, and
	// the identity provider is then told to ask again.
	global.email, global.subject = "nobody@example.com", "g-nobody"
	n := e.browser()
	code, body = n.get("/ui/")
	if code != 403 || !strings.Contains(body, `href="/auth/login?switch=1">Log in with another account</a>`) {
		t.Fatalf("no access: %d\n%s", code, body)
	}
	if global.prompt != "" {
		t.Fatalf("an ordinary login asked with prompt=%q", global.prompt)
	}
	global.email, global.subject = "ada@example.com", "g-ada"
	n.mustGet("/auth/login?switch=1", "Overview")
	if global.prompt != "login" {
		t.Fatalf("login with another account: prompt=%q", global.prompt)
	}
	customer.email, customer.subject = "stranger@example.com", "c-stranger"
	if _, body := e.browser().get("/ui/t/globex/"); !strings.Contains(body, `href="/auth/login?switch=1&amp;tenant=globex"`) {
		t.Fatalf("no access at a tenant's identity provider:\n%s", body)
	}
}

// A person of the provider sees all tenants and creates them.
func TestProviderUI(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	e.tenant("acme")
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	idp.email, idp.subject = "root@example.com", "sub-root"
	b := e.browser()
	b.mustGet("/ui/", "New tenant")
	csrf := b.csrf("/ui/")
	if _, body := b.post("/ui/tenants", url.Values{"csrf": {csrf}, "name": {"globex"}}); !strings.Contains(body, "globex") {
		t.Fatalf("after creating a tenant:\n%s", body)
	}
	b.mustGet("/ui/t/globex/settings", "Polling interval")
	b.mustGet("/ui/t/acme/", "Overview")

	// A tenant is handed to a customer: created with its first admin.
	if code, body := b.post("/ui/tenants", url.Values{"csrf": {csrf}, "name": {"bad"}, "admin_email": {"not an address"}}); code != 200 ||
		!strings.Contains(body, "not an e-mail address") || strings.Contains(body, `href="/ui/t/bad/"`) {
		t.Fatalf("tenant with a bad address for its admin: %d", code)
	}
	b.post("/ui/tenants", url.Values{"csrf": {csrf}, "name": {"initech"}, "admin_email": {"Carol@Example.com"}})
	api := "Bearer " + e.provider
	e.device("initech", api, "carols-device")
	e.device("acme", api, "acme-device")

	// The customer logs in and lands in their tenant, and only there.
	idp.email, idp.subject = "carol@example.com", "sub-carol"
	carol := e.browser()
	body := carol.mustGet("/ui/", "Overview")
	if !strings.Contains(body, `aria-label="Tenant initech"`) || strings.Contains(body, "New tenant") {
		t.Fatalf("the customer's first page:\n%s", body)
	}
	carol.mustGet("/ui/t/initech/devices", "carols-device")
	carol.mustGet("/ui/t/initech/settings", "carol@example.com")
	for _, path := range []string{"/ui/t/acme/", "/ui/t/acme/devices", "/ui/t/acme/devices/acme-device", "/ui/t/acme/settings"} {
		if code, body := carol.get(path); code != 404 || strings.Contains(body, "acme-device") {
			t.Fatalf("the customer at %s of another tenant: %d", path, code)
		}
	}
	ccsrf := carol.csrf("/ui/t/initech/settings")
	// The customer adds a colleague, and cannot create tenants.
	carol.post("/ui/t/initech/do/user-set", url.Values{"csrf": {ccsrf}, "email": {"dave@example.com"}, "role": {"operator"},
		"back": {"/ui/t/initech/settings"}})
	carol.mustGet("/ui/t/initech/settings", "dave@example.com")
	carol.post("/ui/tenants", url.Values{"csrf": {ccsrf}, "name": {"mine"}})
	e.want(404, "GET", "/api/v1/tenants/mine", api, nil)
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/tenants", nil)
	if code, body := carol.send(req); code != 403 || strings.Contains(body, "acme") {
		t.Fatalf("the customer asking the API for all tenants: %d %s", code, body)
	}
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/tenants/acme/devices", nil)
	if code, _ := carol.send(req); code != 404 {
		t.Fatalf("the customer at the API of another tenant: %d", code)
	}
}

// Without an identity provider the UI says so and the API is unaffected.
func TestNoLoginConfigured(t *testing.T) {
	e := newEnv(t)
	if r := e.do("GET", "/ui/", "", nil); r.code != 404 || !strings.Contains(string(r.body), "No identity provider") {
		t.Fatalf("UI without login: %d", r.code)
	}
	e.want(404, "GET", "/auth/login", "", nil)
}
