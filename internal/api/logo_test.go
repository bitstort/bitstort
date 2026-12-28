// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"testing"
)

// testPNG is a picture of this size, with a mark in it so that two of
// them differ.
func testPNG(t *testing.T, w, h int, mark uint8) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for x := 0; x < w; x++ {
		for y := h / 3; y < 2*h/3; y++ {
			img.Set(x, y, color.NRGBA{R: 200, G: mark, B: 40, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestTenantLogo(t *testing.T) {
	e := newEnv(t)
	api, other := e.tenant("acme"), e.tenant("other")
	base := "/api/v1/tenants/acme"
	viewer := "Bearer " + e.want(201, "POST", base+"/tokens", api, map[string]any{"name": "look", "role": "viewer"}).
		json(t)["token"].(string)
	operator := "Bearer " + e.want(201, "POST", base+"/tokens", api, map[string]any{"name": "work", "role": "operator"}).
		json(t)["token"].(string)

	// Without a logo.
	if e.want(200, "GET", base, api, nil).json(t)["logo_at"] != nil {
		t.Fatal("a new tenant has a logo")
	}
	e.want(404, "GET", base+"/logo", api, nil)
	e.want(204, "DELETE", base+"/logo", api, nil)

	// What is not taken.
	var jpg bytes.Buffer
	jpeg.Encode(&jpg, image.NewNRGBA(image.Rect(0, 0, 64, 64)), nil)
	noise := image.NewNRGBA(image.Rect(0, 0, 512, 512))
	seed := uint32(1)
	for i := range noise.Pix {
		seed = seed*1664525 + 1013904223
		noise.Pix[i] = uint8(seed >> 24)
	}
	var big bytes.Buffer
	png.Encode(&big, noise)
	if big.Len() <= maxLogoBytes {
		t.Fatalf("the test's large picture has only %d bytes", big.Len())
	}
	good := testPNG(t, 368, 112, 1)
	for name, raw := range map[string][]byte{
		"empty": {}, "text": []byte("<svg xmlns='http://www.w3.org/2000/svg'/>"), "jpeg": jpg.Bytes(),
		"too narrow": testPNG(t, 31, 64, 0), "too low": testPNG(t, 64, 31, 0), "too wide": testPNG(t, 513, 64, 0), "too high": testPNG(t, 64, 513, 0),
		"too many bytes": big.Bytes(), "cut off": good[:len(good)-20],
	} {
		if r := e.do("PUT", base+"/logo", api, raw); r.code != 400 && r.code != 413 {
			t.Errorf("%s: taken with %d", name, r.code)
		}
	}
	if r := e.do("PUT", base+"/logo", api, testPNG(t, 513, 64, 0)); !strings.Contains(string(r.body), "513 × 64 pixels") ||
		!strings.Contains(string(r.body), "32 to 512 pixels") {
		t.Fatalf("the refusal does not say what is wanted: %s", r.body)
	}
	e.want(404, "GET", base+"/logo", api, nil)

	// Only an admin sets it; everybody of the tenant sees it.
	e.want(403, "PUT", base+"/logo", operator, good)
	e.want(403, "PUT", base+"/logo", viewer, good)
	e.want(204, "PUT", base+"/logo", api, good)
	r := e.want(200, "GET", base+"/logo", viewer, nil)
	if !bytes.Equal(r.body, good) || r.header.Get("Content-Type") != "image/png" ||
		r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("the logo comes back as %d bytes, %v", len(r.body), r.header)
	}
	if e.want(200, "GET", base, api, nil).json(t)["logo_at"] == nil {
		t.Fatal("the tenant does not say that it has a logo")
	}
	// The limits themselves are taken.
	e.want(204, "PUT", base+"/logo", api, testPNG(t, 32, 512, 2))
	e.want(204, "PUT", base+"/logo", api, testPNG(t, 512, 32, 2))

	// Another tenant has none, and does not reach this one.
	e.want(404, "GET", "/api/v1/tenants/other/logo", other, nil)
	e.want(404, "GET", base+"/logo", other, nil)
	e.want(404, "PUT", base+"/logo", other, good)
	e.want(401, "GET", base+"/logo", "", nil)

	e.want(403, "DELETE", base+"/logo", operator, nil)
	e.want(204, "DELETE", base+"/logo", api, nil)
	e.want(404, "GET", base+"/logo", api, nil)
	events := map[string]int{}
	for _, a := range e.list(base+"/audit", api) {
		events[a["event"].(string)]++
	}
	if events["tenant.logo.set"] != 3 || events["tenant.logo.removed"] != 1 {
		t.Fatalf("audit log: %v", events)
	}
}

// postFile sends a form with a file, as a browser does.
func (b *browser) postFile(path string, fields map[string]string, field, name string, file []byte) (int, string) {
	b.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	if file != nil {
		part, _ := mw.CreateFormFile(field, name)
		part.Write(file)
	}
	mw.Close()
	req, _ := http.NewRequest("POST", b.e.srv.URL+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return b.send(req)
}

func TestUITenantLogo(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	e.tenant("other")
	if _, err := e.st.Pool.Exec(t.Context(), `INSERT INTO users (email, role) VALUES ('root@example.com', 'admin')`); err != nil {
		t.Fatal(err)
	}
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "vic@example.com", "role": "viewer"})
	idp.email, idp.subject = "root@example.com", "sub-root"
	b := e.browser()
	const bitstort = `<img src="/ui/static/logo.svg"`
	const own = `<a class="brand own" href="/ui/t/acme/"><img src="/ui/t/acme/logo.png?v=`

	// Without a logo of its own, Bitstort's.
	page := b.mustGet("/ui/t/acme/", bitstort)
	if strings.Contains(page, "brand own") {
		t.Fatal("a tenant without a logo shows one")
	}
	page = b.mustGet("/ui/t/acme/settings", "This tenant has no logo of its own")
	for _, want := range []string{`enctype="multipart/form-data"`, `accept="image/png"`, "A PNG file of at most 256 KiB, 32 to 512 pixels wide and high"} {
		if !strings.Contains(page, want) {
			t.Fatalf("settings: %q not in the page:\n%s", want, page)
		}
	}
	csrf := b.csrf("/ui/t/acme/settings")
	good := testPNG(t, 368, 112, 1)

	// Not without the token of the session, not without a file, not a wrong file.
	if _, body := b.postFile("/ui/t/acme/logo", map[string]string{"csrf": "wrong"}, "logo", "logo.png", good); !strings.Contains(body, "CSRF token") || strings.Contains(body, "brand own") {
		t.Fatalf("a logo without the session's token:\n%s", body)
	}
	if _, body := b.postFile("/ui/t/acme/logo", map[string]string{"csrf": csrf}, "", "", nil); !strings.Contains(body, "Choose a file first") {
		t.Fatalf("a form without a file:\n%s", body)
	}
	if _, body := b.postFile("/ui/t/acme/logo", map[string]string{"csrf": csrf}, "logo", "logo.png", []byte("not a picture")); !strings.Contains(body, "The logo must be a PNG file") {
		t.Fatalf("a file that is no picture:\n%s", body)
	}
	b.mustGet("/ui/t/acme/", bitstort)

	_, body := b.postFile("/ui/t/acme/logo", map[string]string{"csrf": csrf}, "logo", "logo.png", good)
	for _, want := range []string{"The logo is set.", own, "Replace the logo", "Remove the logo"} {
		if !strings.Contains(body, want) {
			t.Fatalf("after the upload: %q not in the page:\n%s", want, body)
		}
	}
	if strings.Contains(body, bitstort) {
		t.Fatal("Bitstort's logo is shown beside the tenant's")
	}
	// Every page of the tenant has it; the picture comes with the session.
	page = b.mustGet("/ui/t/acme/devices", own)
	src := page[strings.Index(page, "/ui/t/acme/logo.png?v="):]
	src = src[:strings.Index(src, `"`)]
	if code, got := b.get(src); code != 200 || got != string(good) {
		t.Fatalf("the logo of the page: %d, %d bytes", code, len(got))
	}
	// The other tenant and the list of tenants keep Bitstort's.
	if page := b.mustGet("/ui/t/other/", bitstort); strings.Contains(page, "brand own") {
		t.Fatal("the logo shows in another tenant")
	}
	b.mustGet("/ui/", bitstort)
	if code, _ := b.get("/ui/t/other/logo.png"); code != 404 {
		t.Fatalf("the logo of a tenant without one: %d", code)
	}
	if dir := os.Getenv("SHOT_DIR"); dir != "" {
		css, _ := uiFS.ReadFile("ui/app.css")
		os.WriteFile(dir+"/tenant-logo.png", good, 0o644)
		_, body := b.get("/ui/t/acme/settings")
		body = strings.Replace(body, `<link rel="stylesheet" href="/ui/static/app.css">`, "<style>"+string(css)+"</style>", 1)
		body = strings.ReplaceAll(body, "/ui/t/acme/logo.png", dir+"/tenant-logo.png")
		if err := os.WriteFile(dir+"/logo-settings.html", []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Somebody who is not logged in does not get it; a viewer sees it and cannot change it.
	if r := e.do("GET", src, "", nil); r.code == 200 {
		t.Fatal("the logo is given to somebody who is not logged in")
	}
	idp.email, idp.subject = "vic@example.com", "sub-vic"
	vic := e.browser()
	vic.mustGet("/ui/t/acme/", own)
	vcsrf := vic.csrf("/ui/t/acme/")
	vic.postFile("/ui/t/acme/logo", map[string]string{"csrf": vcsrf}, "logo", "logo.png", testPNG(t, 64, 64, 9))
	vic.post("/ui/t/acme/do/logo-delete", map[string][]string{"csrf": {vcsrf}})
	if code, got := b.get(src); code != 200 || got != string(good) {
		t.Fatalf("a viewer changed or removed the logo: %d, %d bytes", code, len(got))
	}

	_, body = b.post("/ui/t/acme/do/logo-delete", map[string][]string{"csrf": {csrf}, "back": {"/ui/t/acme/settings"}})
	if !strings.Contains(body, "The logo is removed") || !strings.Contains(body, bitstort) || strings.Contains(body, "brand own") {
		t.Fatalf("after the removal:\n%s", body)
	}

	// A new tenant with its logo, in one form; a wrong picture makes no tenant.
	csrf = b.csrf("/ui/")
	if page := b.mustGet("/ui/", `name="logo" accept="image/png"`); !strings.Contains(page, "32 to 512 pixels wide and high") {
		t.Fatal("the form for a new tenant does not say what a logo is")
	}
	if _, body := b.postFile("/ui/tenants", map[string]string{"csrf": csrf, "name": "nologo"}, "logo", "x.png", []byte("GIF89a")); !strings.Contains(body, "The logo must be a PNG file") || strings.Contains(body, "/ui/t/nologo/") {
		t.Fatalf("a new tenant with a wrong logo:\n%s", body)
	}
	if _, body := b.postFile("/ui/tenants", map[string]string{"csrf": csrf, "name": "globex", "display_name": "Globex"}, "logo", "g.png", good); !strings.Contains(body, "Tenant created.") {
		t.Fatalf("a new tenant with a logo:\n%s", body)
	}
	b.mustGet("/ui/t/globex/", `<a class="brand own" href="/ui/t/globex/"><img src="/ui/t/globex/logo.png?v=`)
	// And without one, the form as a browser sends it with an empty file field.
	if _, body := b.postFile("/ui/tenants", map[string]string{"csrf": csrf, "name": "plain"}, "logo", "", []byte{}); !strings.Contains(body, "Tenant created.") {
		t.Fatalf("a new tenant without a logo:\n%s", body)
	}
	b.mustGet("/ui/t/plain/", bitstort)
}
