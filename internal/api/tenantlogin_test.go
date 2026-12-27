// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A tenant with an identity provider of its own: its people get in
// through it, and it gives access to nothing but the tenant.
func TestTenantIdentityProvider(t *testing.T) {
	global, customer := newFakeIDP(t), newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = global.srv.URL, "bitstort", e.srv.URL
	acme := e.tenant("acme")
	other := e.tenant("other")
	provider := "Bearer " + e.provider
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	e.want(201, "POST", "/api/v1/tenants/acme/users", acme, map[string]any{"email": "carol@example.com", "role": "admin"})
	e.want(201, "POST", "/api/v1/tenants/other/users", other, map[string]any{"email": "bob@example.com", "role": "admin"})
	e.device("acme", acme, "acme-device")
	e.device("other", other, "other-device")

	// Only the provider sets it, and the secret is never shown.
	login := map[string]any{"oidc_issuer": customer.srv.URL + "/", "oidc_client_id": "bitstort", "oidc_client_secret": "s3cret"}
	e.want(403, "PATCH", "/api/v1/tenants/acme", acme, login)
	e.want(400, "PATCH", "/api/v1/tenants/acme", provider, map[string]any{"oidc_issuer": "ftp://login.example"})
	e.want(400, "PATCH", "/api/v1/tenants/acme", provider, map[string]any{"oidc_issuer": customer.srv.URL})
	r := e.want(200, "PATCH", "/api/v1/tenants/acme", provider, login)
	if s := r.json(t); s["oidc_issuer"] != customer.srv.URL || s["oidc_client_secret_set"] != true || strings.Contains(string(r.body), "s3cret") {
		t.Fatalf("settings after setting the identity provider: %s", r.body)
	}
	if r := e.want(200, "GET", "/api/v1/tenants/acme", acme, nil); strings.Contains(string(r.body), "s3cret") {
		t.Fatalf("the secret is shown: %s", r.body)
	}

	// The tenant's page leads to the tenant's identity provider, and the
	// person lands in the tenant.
	customer.email, customer.subject = "carol@example.com", "c-carol"
	global.email, global.subject = "nobody@example.com", "g-nobody"
	carol := e.browser()
	carol.mustGet("/ui/t/acme/devices", "acme-device")
	if customer.logins != 1 || global.logins != 0 {
		t.Fatalf("logins: %d at the tenant's identity provider, %d at the server's", customer.logins, global.logins)
	}
	if body := carol.mustGet("/ui/", "Overview"); !strings.Contains(body, `aria-label="Tenant acme"`) {
		t.Fatalf("the start page of the tenant's person:\n%s", body)
	}
	if body := carol.mustGet("/ui/t/acme/settings", "set by the provider"); strings.Contains(body, "Save login settings") ||
		strings.Contains(body, "s3cret") {
		t.Fatalf("the settings page of the tenant's admin:\n%s", body)
	}
	// That session is good for the tenant only.
	if code, _ := carol.get("/ui/t/other/devices"); code != 404 {
		t.Fatalf("the tenant's person at another tenant: %d", code)
	}

	// The tenant's identity provider can say what it likes about who
	// somebody is: it reaches nobody outside the tenant. Here it claims to
	// be an admin of the provider, who never logged in so far, and a
	// person of another tenant.
	for _, email := range []string{"root@example.com", "bob@example.com"} {
		customer.email, customer.subject = email, "c-forged"
		b := e.browser()
		if code, body := b.get("/ui/t/acme/"); code != 403 || !strings.Contains(body, "no access") {
			t.Fatalf("the tenant's identity provider speaking for %s: %d\n%s", email, code, body)
		}
		for _, path := range []string{"/ui/", "/ui/t/other/", "/api/v1/tenants"} {
			req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
			if code, body := b.send(req); code == 200 && !strings.Contains(body, "no access") {
				t.Fatalf("after a login as %s at the tenant's identity provider, %s answers %d:\n%s", email, path, code, body)
			}
		}
	}
	// The same address in the tenant as well gets in there, and only
	// there: the provider's entry stays out of reach.
	e.want(201, "POST", "/api/v1/tenants/acme/users", acme, map[string]any{"email": "root@example.com", "role": "viewer"})
	customer.email, customer.subject = "root@example.com", "c-forged"
	forged := e.browser()
	forged.mustGet("/ui/t/acme/devices", "acme-device")
	if body := forged.mustGet("/ui/", "Overview"); strings.Contains(body, "New tenant") {
		t.Fatalf("a forged provider admin got the provider's page:\n%s", body)
	}
	if code, _ := forged.get("/ui/t/other/devices"); code != 404 {
		t.Fatalf("a forged provider admin at another tenant: %d", code)
	}
	if code, _ := forged.get("/ui/t/acme/settings"); code != 403 {
		t.Fatalf("a forged provider admin, viewer in the tenant, at the tenant's settings: %d", code)
	}
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/tenants", strings.NewReader(`{"name":"mine"}`))
	req.Header.Set("X-CSRF-Token", forged.csrf("/ui/t/acme/devices"))
	if code, _ := forged.send(req); code != 403 {
		t.Fatalf("a forged provider admin creating a tenant: %d", code)
	}

	// The real admin of the provider logs in at the server's identity
	// provider, and works in every tenant.
	global.email, global.subject = "root@example.com", "g-root"
	root := e.browser()
	root.mustGet("/ui/", "New tenant")
	root.mustGet("/ui/t/other/devices", "other-device")
	if body := root.mustGet("/ui/t/acme/settings", "Save login settings"); strings.Contains(body, "s3cret") {
		t.Fatalf("the secret is on the settings page:\n%s", body)
	}

	// The tenant's people do not get in through the server's identity
	// provider, whoever has their address there.
	global.email, global.subject = "carol@example.com", "g-carol"
	if code, body := e.browser().get("/ui/"); code != 403 || !strings.Contains(body, "no access") {
		t.Fatalf("the tenant's person at the server's identity provider: %d\n%s", code, body)
	}
	// A tenant without an identity provider of its own uses the server's.
	global.email, global.subject = "bob@example.com", "g-bob"
	before := customer.logins
	e.browser().mustGet("/ui/t/other/devices", "other-device")
	if customer.logins != before {
		t.Fatal("a tenant without an identity provider was sent to another tenant's")
	}

	// Saving other settings keeps the login; the form of the UI keeps the
	// stored secret when its field is empty.
	csrf := root.csrf("/ui/t/acme/settings")
	root.post("/ui/t/acme/do/tenant-login", map[string][]string{"csrf": {csrf}, "oidc_issuer": {customer.srv.URL},
		"oidc_client_id": {"bitstort"}, "back": {"/ui/t/acme/settings"}})
	var secret string
	if err := e.st.Pool.QueryRow(t.Context(), `SELECT login_settings->>'client_secret' FROM tenants WHERE name = 'acme'`).Scan(&secret); err != nil || secret != "s3cret" {
		t.Fatalf("the stored secret after saving without one: %q %v", secret, err)
	}
	if code, _ := carol.get("/ui/t/acme/devices"); code != 200 {
		t.Fatalf("the tenant's person after the settings were saved unchanged: %d", code)
	}

	// The provider takes the identity provider away: the tenant's people
	// are logged out, and come back through the server's one.
	e.want(200, "PATCH", "/api/v1/tenants/acme", provider, map[string]any{"oidc_issuer": ""})
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/tenants/acme/devices", nil)
	if code, _ := carol.send(req); code != 401 {
		t.Fatalf("a session of the old identity provider: %d", code)
	}
	global.email, global.subject = "carol@example.com", "g-carol"
	before = customer.logins
	e.browser().mustGet("/ui/t/acme/devices", "acme-device")
	if customer.logins != before {
		t.Fatal("the identity provider that was taken away is still asked")
	}
}

// A server without an identity provider of its own still lets a tenant's
// people in through the tenant's.
func TestTenantIdentityProviderAlone(t *testing.T) {
	customer := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.PublicURL = e.srv.URL
	acme := e.tenant("acme")
	e.tenant("other")
	e.want(201, "POST", "/api/v1/tenants/acme/users", acme, map[string]any{"email": "carol@example.com", "role": "viewer"})
	e.want(200, "PATCH", "/api/v1/tenants/acme", "Bearer "+e.provider,
		map[string]any{"oidc_issuer": customer.srv.URL, "oidc_client_id": "bitstort"})
	customer.email, customer.subject = "carol@example.com", "c-carol"
	b := e.browser()
	b.mustGet("/ui/t/acme/devices", "No device yet")
	for _, path := range []string{"/ui/", "/ui/t/other/"} {
		if code, body := e.browser().get(path); code != 404 || !strings.Contains(body, "No identity provider") {
			t.Fatalf("%s on a server without an identity provider: %d", path, code)
		}
	}
}

// Microsoft Entra ID does not say email_verified. Its xms_edov counts, and
// an identity provider can be trusted without such a mark: each on its
// own, the server's by configuration and a tenant's by its setting.
func TestIdentityProviderWithoutEmailVerified(t *testing.T) {
	global, customer := newFakeIDP(t), newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = global.srv.URL, "bitstort", e.srv.URL
	acme := e.tenant("acme")
	globex := e.tenant("globex")
	provider := "Bearer " + e.provider
	e.want(201, "POST", "/api/v1/tenants/acme/users", acme, map[string]any{"email": "ada@example.com", "role": "viewer"})
	e.want(201, "POST", "/api/v1/tenants/globex/users", globex, map[string]any{"email": "dave@example.com", "role": "viewer"})

	// The setting is the provider's, and belongs to a tenant's own
	// identity provider.
	e.want(403, "PATCH", "/api/v1/tenants/globex", globex, map[string]any{"oidc_allow_unverified_email": true})
	e.want(400, "PATCH", "/api/v1/tenants/globex", provider, map[string]any{"oidc_allow_unverified_email": true})
	out := e.want(200, "PATCH", "/api/v1/tenants/globex", provider,
		map[string]any{"oidc_issuer": customer.srv.URL, "oidc_client_id": "globex-client"}).json(t)
	if out["oidc_allow_unverified_email"] != false {
		t.Fatalf("a tenant's identity provider is trusted without being told: %v", out)
	}

	customer.subject = "c-dave"
	login := func(claims map[string]any) (int, string) {
		t.Helper()
		customer.claims = claims
		return e.browser().get("/ui/t/globex/devices")
	}
	refused := func(what, reason string, claims map[string]any) {
		t.Helper()
		if code, body := login(claims); code != 403 || !strings.Contains(body, reason) {
			t.Fatalf("%s: %d, want 403 with %q\n%s", what, code, reason, body)
		}
	}
	in := func(what string, claims map[string]any) {
		t.Helper()
		if code, body := login(claims); code != 200 || !strings.Contains(body, "No device yet") {
			t.Fatalf("%s: %d\n%s", what, code, body)
		}
	}

	// As Entra ID sends it: an address, and nothing about it.
	refused("address without a mark", "not verified", map[string]any{"email": "dave@example.com"})
	refused("domain owner not verified", "not verified", map[string]any{"email": "dave@example.com", "xms_edov": false})
	refused("email_verified false wins over xms_edov", "not verified",
		map[string]any{"email": "dave@example.com", "email_verified": false, "xms_edov": true})
	refused("no address, only the login name", "no e-mail address", map[string]any{"preferred_username": "dave@example.com"})
	in("xms_edov true", map[string]any{"email": "dave@example.com", "xms_edov": true})
	in("email_verified as text", map[string]any{"email": "dave@example.com", "email_verified": "true"})

	// What is configured for the server's identity provider says
	// nothing about a tenant's.
	e.api.Cfg.OIDCAllowUnverifiedEmail = true
	refused("server-wide setting and a tenant's identity provider", "not verified", map[string]any{"email": "dave@example.com"})
	e.api.Cfg.OIDCAllowUnverifiedEmail = false

	out = e.want(200, "PATCH", "/api/v1/tenants/globex", provider, map[string]any{"oidc_allow_unverified_email": true}).json(t)
	if out["oidc_allow_unverified_email"] != true {
		t.Fatalf("setting not stored: %v", out)
	}
	in("address without a mark, tenant's identity provider trusted", map[string]any{"email": "Dave@Example.com"})
	in("login name for an account without mailbox", map[string]any{"preferred_username": "Dave@example.com"})
	refused("login name that is no address", "no e-mail address", map[string]any{"preferred_username": "dave"})
	refused("somebody nobody entered", "no access", map[string]any{"email": "mallory@example.com"})

	// And the tenant's setting says nothing about the server's.
	global.email, global.subject, global.verified = "ada@example.com", "g-ada", false
	if code, body := e.browser().get("/ui/"); code != 403 || !strings.Contains(body, "not verified") {
		t.Fatalf("server's identity provider, unverified address: %d\n%s", code, body)
	}

	// The settings page offers it to the provider's admin.
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	global.email, global.subject, global.verified = "root@example.com", "g-root", true
	root := e.browser()
	root.mustGet("/ui/", "New tenant")
	root.mustGet("/ui/t/globex/settings", `name="oidc_allow_unverified_email" value="1" checked`)
	root.post("/ui/t/globex/do/tenant-login", url.Values{"csrf": {root.csrf("/ui/t/globex/settings")},
		"oidc_issuer": {customer.srv.URL}, "oidc_client_id": {"globex-client"}})
	refused("after the box was cleared", "not verified", map[string]any{"email": "dave@example.com"})

	// Back to the server's identity provider: nothing is left of it.
	e.want(200, "PATCH", "/api/v1/tenants/globex", provider, map[string]any{"oidc_allow_unverified_email": true})
	out = e.want(200, "PATCH", "/api/v1/tenants/globex", provider, map[string]any{"oidc_issuer": ""}).json(t)
	if out["oidc_allow_unverified_email"] != false {
		t.Fatalf("setting outlives the tenant's identity provider: %v", out)
	}
}
