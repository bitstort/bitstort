// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"bitstort/internal/config"
)

// fakeNVD answers like the NVD's CVE interface, with what the test put
// there for a product.
type fakeNVD struct {
	srv *httptest.Server
	mu  sync.Mutex
	// all is the answer about a product, changed the answer to what
	// changed since a date.
	all, changed map[string]string
	asked        []url.Values
	fail         bool
}

func nvdEntry(id, severity string, score float64, status, criteria, limits string) string {
	if limits != "" {
		limits = ", " + limits
	}
	return fmt.Sprintf(`{"cve": {"id": %q, "vulnStatus": %q, "published": "2026-05-01T10:00:00.000",
		"descriptions": [{"lang": "en", "value": "About %s."}],
		"metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": %v, "baseSeverity": %q}}]},
		"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": %q%s}]}]}]}}`,
		id, status, id, score, severity, criteria, limits)
}

func newFakeNVD(t *testing.T) *fakeNVD {
	f := &fakeNVD{all: map[string]string{}, changed: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		q := r.URL.Query()
		f.asked = append(f.asked, q)
		if f.fail {
			w.Header().Set("message", "Busy.")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fields := strings.Split(q.Get("virtualMatchString"), ":")
		product := fields[len(fields)-1]
		entries := f.all[product]
		if q.Get("lastModStartDate") != "" {
			if q.Get("lastModEndDate") == "" {
				t.Errorf("a start without an end: %v", q)
			}
			entries = f.changed[product]
		}
		n := 0
		if entries != "" {
			n = strings.Count(entries, `{"cve":`)
		}
		fmt.Fprintf(w, `{"resultsPerPage": %d, "startIndex": 0, "totalResults": %d, "vulnerabilities": [%s]}`, n, n, entries)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeNVD) queries() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.asked
	f.asked = nil
	return out
}

func TestCVECheck(t *testing.T) {
	nvd := newFakeNVD(t)
	e := newEnv(t, func(c *config.Config) {
		c.CVECheck, c.NVDURL, c.NVDAPIKey, c.WebhookAllowPrivate = "nvd", nvd.srv.URL, "key-of-the-test", true
	})
	e.api.cveNoPause = true
	api := e.tenant("acme")
	other := e.tenant("other")
	base := "/api/v1/tenants/acme"
	rc := newReceiver(t)
	e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"url": rc.srv.URL, "events": []string{"vulnerabilities"}})

	const ssl, bb = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"
	nvd.all["openssl"] = strings.Join([]string{
		nvdEntry("CVE-2026-1001", "CRITICAL", 9.8, "Analyzed", ssl, `"versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.7"`),
		nvdEntry("CVE-2026-1002", "HIGH", 7.5, "Analyzed", ssl, `"versionEndExcluding": "3.0.1"`),
		nvdEntry("CVE-2026-1003", "HIGH", 8.0, "Rejected", ssl, ""),
		nvdEntry("CVE-2026-1004", "HIGH", 8.1, "Analyzed", "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", ""),
		nvdEntry("CVE-2026-1005", "MEDIUM", 5.3, "Analyzed", ssl, `"versionEndIncluding": "3.0.1"`),
	}, ",")
	nvd.all["busybox"] = nvdEntry("CVE-2026-2001", "HIGH", 7.8, "Analyzed", bb, "")

	rel, _ := e.release("acme", api, "1.0")
	p := base + "/releases/" + jsonNumber(rel)
	token := e.device("acme", api, "dev1")
	e.deploy("acme", api, "dev1", rel)
	e.complete("acme", "dev1", token, "success")
	cdx := []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
		{"type": "library", "name": "openssl", "version": "3.0.1-r0", "cpe": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"},
		{"type": "application", "name": "busybox", "version": "1.36.1", "cpe": "cpe:2.3:*:*:busybox:1.36.1:*:*:*:*:*:*:*"},
		{"type": "library", "name": "zlib", "version": "1.3.1"}]}`)
	e.want(201, "PUT", p+"/sbom", api, cdx)
	// The build fixed one of them, says the SBOM.
	e.sql(`INSERT INTO sbom_vulnerabilities (tenant_id, release_id, id, component, version, status)
		SELECT tenant_id, id, 'CVE-2026-1005', 'openssl', '3.0.1', 'fixed' FROM releases WHERE id = $1`, int64(rel))

	steps := func() {
		t.Helper()
		for i := 0; ; i++ {
			worked, err := e.api.CVECheckStep(t.Context())
			if err != nil || i > 20 {
				t.Fatalf("step %d: %v", i, err)
			}
			if !worked {
				return
			}
		}
	}
	open := func(path, auth string) string {
		t.Helper()
		ids := []string{}
		for _, c := range e.list(path, auth) {
			ids = append(ids, c["id"].(string))
		}
		return strings.Join(ids, " ")
	}

	// Nothing is asked while the tenant did not choose the check.
	steps()
	if asked := nvd.queries(); len(asked) != 0 {
		t.Fatalf("asked without the tenant's choice: %v", asked)
	}
	if r := e.want(200, "GET", p, api, nil).json(t); r["cve_check"] != nil {
		t.Fatalf("a release of a tenant without the check: %v", r["cve_check"])
	}

	// Chosen: each product is asked about once, by its name, without a version.
	if s := e.want(200, "PATCH", base, api, map[string]any{"cve_check": true}).json(t); s["cve_check"] != true {
		t.Fatalf("settings: %v", s)
	}
	if r := e.want(200, "GET", p, api, nil).json(t)["cve_check"].(map[string]any); r["checked_at"] != nil {
		t.Fatalf("before the check: %v", r)
	}
	steps()
	asked := nvd.queries()
	if len(asked) != 2 || asked[0].Get("virtualMatchString") != "cpe:2.3:*:*:busybox" ||
		asked[1].Get("virtualMatchString") != "cpe:2.3:*:openssl:openssl" || asked[0].Get("lastModStartDate") != "" {
		t.Fatalf("asked: %v", asked)
	}
	sum := e.want(200, "GET", p, api, nil).json(t)["cve_check"].(map[string]any)
	if sum["checked_at"] == nil || sum["open"] != float64(2) || sum["critical"] != float64(1) || sum["high"] != float64(1) ||
		sum["handled"] != float64(1) || sum["components_not_checked"] != float64(1) {
		t.Fatalf("summary: %v", sum)
	}
	// The worst first; what the build fixed is not open.
	if got := open(p+"/cves", api); got != "CVE-2026-1001 CVE-2026-2001" {
		t.Fatalf("open: %s", got)
	}
	if got := open(p+"/cves?state=all", api); got != "CVE-2026-1001 CVE-2026-2001 CVE-2026-1005" {
		t.Fatalf("all: %s", got)
	}
	if got := open(p+"/cves?state=fixed", api); got != "CVE-2026-1005" {
		t.Fatalf("fixed: %s", got)
	}
	if got := open(p+"/cves?q=busybox", api); got != "CVE-2026-2001" {
		t.Fatalf("search: %s", got)
	}
	// Left out, and several words.
	if got := open(p+"/cves?q="+url.QueryEscape("!openssl"), api); got != "CVE-2026-2001" {
		t.Fatalf("without openssl: %s", got)
	}
	if got := open(p+"/cves?state=all&q="+url.QueryEscape("openssl !CVE-2026-1001"), api); got != "CVE-2026-1005" {
		t.Fatalf("openssl without one: %s", got)
	}
	if got := open(p+"/cves?q="+url.QueryEscape("!openssl !busybox"), api); got != "" {
		t.Fatalf("without both: %s", got)
	}
	if got := open(base+"/cves?q="+url.QueryEscape("! !BUSY"), api); got != "CVE-2026-1001" {
		t.Fatalf("the tenant's without busybox: %s", got)
	}
	e.want(400, "GET", p+"/cves?state=unknown", api, nil)
	first := e.list(p+"/cves", api)[0]
	if first["component"] != "openssl" || first["version"] != "3.0.1" || first["severity"] != "CRITICAL" || first["score"] != 9.8 ||
		first["summary"] != "About CVE-2026-1001." || first["state"] != "open" {
		t.Fatalf("first finding: %v", first)
	}
	// Over all releases, with the devices that run them; not for another tenant.
	fleet := e.list(base+"/cves?installed=true", api)
	if len(fleet) != 2 || fleet[0]["id"] != "CVE-2026-1001" || fleet[0]["devices"] != float64(1) ||
		fleet[0]["releases"].([]any)[0].(map[string]any)["version"] != "1.0" {
		t.Fatalf("the tenant's vulnerabilities: %v", fleet)
	}
	if n := len(e.list("/api/v1/tenants/other/cves", other)); n != 0 {
		t.Fatalf("another tenant sees %d", n)
	}
	// The event, in the audit log and at the webhook.
	e.tick()
	// A release that is new to the check is one event, whatever it has.
	if got := strings.Join(rc.events(), " "); got != "vulnerability.found" {
		t.Fatalf("webhook calls: %q", got)
	}
	rc.mu.Lock()
	m := rc.got[0]
	rc.mu.Unlock()
	if m["version"] != "1.0" || m["devices"] != float64(1) || m["by"] != "server" || m["new"] != float64(2) ||
		m["critical"] != float64(1) || m["high"] != float64(1) || fmt.Sprint(m["ids"]) != "[CVE-2026-1001 CVE-2026-2001]" {
		t.Fatalf("message: %v", m)
	}

	// The pages: the release, with its list, and the settings.
	idp := newFakeIDP(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	e.want(201, "POST", base+"/users", api, map[string]any{"email": "ada@example.com", "role": "admin"})
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	b := e.browser()
	page := "/ui/t/acme/releases/" + jsonNumber(rel)
	b.mustGet(page, `<span class="state error">2 open</span>`)
	for _, want := range []string{"1 critical, 1 high", "1 more are fixed or do not affect it", "1 pieces of software cannot be checked",
		`href="` + page + `?show=cves"`} {
		b.mustGet(page, want)
	}
	body := b.mustGet(page+"?show=cves", `<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-1001"`)
	for _, want := range []string{`<span class="state error">CRITICAL</span> 9.8`, "<td>openssl</td><td>3.0.1</td><td>open</td><td>About CVE-2026-1001.</td>",
		"not endorsed or certified by the NVD"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the list lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "CVE-2026-1005") || !strings.Contains(b.mustGet(page+"?show=cves&state=fixed", "CVE-2026-1005"), "<td>fixed</td>") {
		t.Fatal("what the build fixed is listed as open, or not as fixed")
	}
	settings := b.mustGet("/ui/t/acme/settings", `name="cve_check" checked`)
	if !strings.Contains(settings, `name="events" value="vulnerabilities" checked`) {
		t.Fatal("the settings lack the box of the webhook")
	}
	// Saving the settings keeps the check; without the box ticked it goes.
	form := url.Values{"csrf": {b.csrf("/ui/t/acme/settings")}, "display_name": {"Acme"}, "polling_seconds": {"60"},
		"auth_target_token": {"on"}, "cve_check_shown": {"1"}, "cve_check": {"on"}}
	if _, body := b.post("/ui/t/acme/do/tenant-edit", form); strings.Contains(body, "banner err") {
		t.Fatalf("saving the settings:\n%s", body)
	}
	if s := e.want(200, "GET", base, api, nil).json(t); s["cve_check"] != true || s["cve_check_available"] != true {
		t.Fatalf("settings after the form: %v", s)
	}

	// Nothing is asked again before a day is over.
	steps()
	if asked := nvd.queries(); len(asked) != 0 {
		t.Fatalf("asked again at once: %v", asked)
	}

	// The next day: only what changed is asked for. One is new, one was withdrawn.
	nvd.changed["openssl"] = strings.Join([]string{
		nvdEntry("CVE-2026-1001", "CRITICAL", 9.8, "Rejected", ssl, ""),
		nvdEntry("CVE-2026-1009", "HIGH", 8.8, "Analyzed", ssl, `"versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.5"`),
	}, ",")
	e.sql(`UPDATE cve_products SET next_try = now()`)
	steps()
	asked = nvd.queries()
	if len(asked) != 2 || asked[0].Get("lastModStartDate") == "" || asked[1].Get("lastModEndDate") == "" {
		t.Fatalf("asked the next day: %v", asked)
	}
	if got := open(p+"/cves", api); got != "CVE-2026-1009 CVE-2026-2001" {
		t.Fatalf("open the next day: %s", got)
	}
	e.tick()
	rc.mu.Lock()
	last := rc.got[len(rc.got)-1]
	rc.mu.Unlock()
	if len(rc.events()) != 2 || last["new"] != float64(1) || last["high"] != float64(1) || fmt.Sprint(last["ids"]) != "[CVE-2026-1009]" {
		t.Fatalf("message the next day: %v", last)
	}

	// The database does not answer: said to the provider, nothing is lost.
	nvd.mu.Lock()
	nvd.fail = true
	nvd.mu.Unlock()
	e.sql(`UPDATE cve_products SET next_try = now()`)
	steps()
	if got := open(p+"/cves", api); got != "CVE-2026-1009 CVE-2026-2001" {
		t.Fatalf("open after a failure: %s", got)
	}
	e.want(403, "GET", "/api/v1/server", api, nil)
	state := e.want(200, "GET", "/api/v1/server", "Bearer "+e.provider, nil).json(t)["cve_check"].(map[string]any)
	if state["source"] != "nvd" || state["products"] != float64(2) || state["products_failing"] != float64(2) ||
		state["tenants"] != float64(1) || !strings.Contains(state["error"].(string), "503: Busy.") {
		t.Fatalf("state for the provider: %v", state)
	}
	nvd.mu.Lock()
	nvd.fail = false
	nvd.mu.Unlock()

	// A new SBOM is compared with what is known, without asking again.
	nvd.queries()
	rel2, _ := e.release("acme", api, "2.0")
	p2 := base + "/releases/" + jsonNumber(rel2)
	e.want(201, "PUT", p2+"/sbom", api, []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
		{"type": "library", "name": "openssl", "version": "3.0.6", "cpe": "cpe:2.3:a:openssl:openssl:3.0.6:*:*:*:*:*:*:*"}]}`))
	steps()
	if asked := nvd.queries(); len(asked) != 0 {
		t.Fatalf("asked for a product that is known: %v", asked)
	}
	if got := open(p2+"/cves", api); got != "" {
		t.Fatalf("open in 2.0: %s", got)
	}
	if sum := e.want(200, "GET", p2, api, nil).json(t)["cve_check"].(map[string]any); sum["checked_at"] == nil || sum["open"] != float64(0) {
		t.Fatalf("summary of 2.0: %v", sum)
	}

	// Switched off: what was found goes, and nothing is asked.
	e.want(200, "PATCH", base, api, map[string]any{"cve_check": false})
	if n := len(e.list(p+"/cves?state=all", api)); n != 0 {
		t.Fatalf("%d findings after the check was switched off", n)
	}
	e.sql(`UPDATE cve_products SET next_try = now()`)
	steps()
	var products int
	if e.sqlRow(`SELECT count(*) FROM cve_products`, &products); len(nvd.queries()) != 0 || products != 0 {
		t.Fatalf("after the check was switched off: %d products", products)
	}
}

// A server that does not check lets no tenant choose the check.
func TestCVECheckOff(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	e.want(409, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"cve_check": true})
	if worked, err := e.api.CVECheckStep(t.Context()); worked || err != nil {
		t.Fatalf("a step without the check: %v, %v", worked, err)
	}
	state := e.want(200, "GET", "/api/v1/server", "Bearer "+e.provider, nil).json(t)["cve_check"].(map[string]any)
	if state["source"] != "" {
		t.Fatalf("state: %v", state)
	}
	if s := e.want(200, "GET", "/api/v1/tenants/acme", api, nil).json(t); s["cve_check"] != false || s["cve_check_available"] != false {
		t.Fatalf("settings: %v", s)
	}
}
