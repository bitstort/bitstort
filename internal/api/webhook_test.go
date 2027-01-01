// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"bitstort/internal/config"
)

// receiver is where a webhook posts to.
type receiver struct {
	srv    *httptest.Server
	mu     sync.Mutex
	got    []map[string]any
	sigs   []string
	bodies [][]byte
	answer int
	// redirect, when set, is where the receiver sends the caller on.
	redirect string
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{answer: 204}
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(body, &m)
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if m["event"] != r.Header.Get("X-Bitstort-Event") || r.Method != "POST" {
			t.Errorf("webhook call: %s, header %q, body %s", r.Method, r.Header.Get("X-Bitstort-Event"), body)
		}
		rc.got, rc.sigs, rc.bodies = append(rc.got, m), append(rc.sigs, r.Header.Get("X-Bitstort-Signature")), append(rc.bodies, body)
		if rc.redirect != "" {
			w.Header().Set("Location", rc.redirect)
		}
		w.WriteHeader(rc.answer)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *receiver) events() []string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := []string{}
	for _, m := range rc.got {
		out = append(out, m["event"].(string))
	}
	return out
}

func TestAlertWebhook(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.WebhookAllowPrivate = true })
	api := e.tenant("acme")
	other := e.tenant("other")
	base := "/api/v1/tenants/acme"
	rc := newReceiver(t)
	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 60})
	tok := e.device("acme", api, "gw1")
	e.device("other", other, "gw1")
	e.want(201, "POST", base+"/alert-rules", api, map[string]any{"metric": "temp_c", "op": "above", "threshold": 80})
	send := func(v float64) {
		t.Helper()
		e.sql(`UPDATE devices SET metrics_at = NULL`)
		e.want(200, "POST", "/acme/controller/v1/gw1/metrics", tok, map[string]any{"values": map[string]any{"temp_c": v}})
	}
	due := func() { e.sql(`UPDATE webhook_deliveries SET next_try = now() WHERE done_at IS NULL`) }

	// Without a webhook nothing is queued.
	send(90)
	send(70)
	e.want(409, "POST", base+"/alert-webhook/test", api, nil)
	var n int
	if e.sqlRow(`SELECT count(*) FROM webhook_deliveries`, &n); n != 0 {
		t.Fatalf("%d messages queued without a webhook", n)
	}

	// Only an admin sets it, and not to anything.
	viewer := "Bearer " + e.want(201, "POST", base+"/tokens", api, map[string]any{"name": "v", "role": "viewer"}).json(t)["token"].(string)
	e.want(403, "PUT", base+"/alert-webhook", viewer, map[string]any{"url": rc.srv.URL})
	for _, bad := range []string{"ftp://example.com/x", "https://user:pw@example.com/x", "/just/a/path", "https://"} {
		e.want(400, "PUT", base+"/alert-webhook", api, map[string]any{"url": bad})
	}
	e.want(400, "PUT", base+"/alert-webhook", api, map[string]any{"url": rc.srv.URL, "secret": "short"})
	secret := "0123456789abcdef-secret"
	out := e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"url": rc.srv.URL + "/hook", "secret": secret}).json(t)
	if out["alert_webhook_signed"] != true {
		t.Fatalf("answer: %v", out)
	}
	settings := e.want(200, "GET", base, api, nil).json(t)
	if settings["alert_webhook_url"] != rc.srv.URL+"/hook" || settings["alert_webhook_signed"] != true ||
		strings.Contains(string(e.want(200, "GET", base, api, nil).body), secret) {
		t.Fatalf("settings: %v", settings)
	}

	// Raised, and cleared: one message each, signed, after the alert is stored.
	send(91.5)
	send(95)
	if len(rc.events()) != 0 {
		t.Fatal("the webhook was called while the sample was taken")
	}
	e.tick()
	send(60)
	e.tick()
	if got := strings.Join(rc.events(), " "); got != "alert.raised alert.cleared" {
		t.Fatalf("webhook calls: %q", got)
	}
	m := rc.got[0]
	if m["tenant"] != "acme" || m["device"] != "gw1" || m["metric"] != "temp_c" || m["op"] != "above" ||
		m["threshold"] != float64(80) || m["value"] != 91.5 || m["at"] == nil || m["id"] == nil {
		t.Fatalf("message of a raised alert: %v", m)
	}
	if rc.got[1]["cleared_by"] != "sample" || rc.got[1]["value"] != float64(60) {
		t.Fatalf("message of a cleared alert: %v", rc.got[1])
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rc.bodies[0])
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); rc.sigs[0] != want {
		t.Fatalf("signature %q, want %q", rc.sigs[0], want)
	}
	// Delivered once only.
	due()
	e.tick()
	if len(rc.events()) != 2 {
		t.Fatalf("delivered again: %v", rc.events())
	}

	// Cleared by hand, and a test message; without "secret" the stored one is kept.
	e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"url": rc.srv.URL + "/hook"})
	send(99)
	id := jsonNumber(e.list(base+"/alerts", api)[0]["id"].(float64))
	e.want(200, "POST", base+"/alerts/"+id+"/clear", api, nil)
	e.want(202, "POST", base+"/alert-webhook/test", api, nil)
	e.tick()
	if got := strings.Join(rc.events()[2:], " "); got != "alert.raised alert.cleared test" || rc.got[3]["cleared_by"] != "token:ci" || rc.sigs[4] == "" {
		t.Fatalf("webhook calls: %q, cleared by %v, signature %q", got, rc.got[3]["cleared_by"], rc.sigs[4])
	}

	// The other tenant has no webhook: its alerts go nowhere.
	if e.sqlRow(`SELECT count(*) FROM webhook_deliveries w JOIN tenants t ON t.id = w.tenant_id WHERE t.name = 'other'`, &n); n != 0 {
		t.Fatal("a message for a tenant without a webhook")
	}

	// A receiver that fails is tried three times, then the audit log says so.
	rc.answer = 500
	send(99)
	before := len(rc.events())
	for i := 0; i < 5; i++ {
		e.tick()
		due()
	}
	if got := len(rc.events()) - before; got != 3 {
		t.Fatalf("%d tries, want 3", got)
	}
	failed := 0
	for _, ev := range e.list(base+"/audit", api) {
		if ev["event"] == "alert_webhook.failed" {
			failed++
			if d := ev["detail"].(map[string]any); d["error"] != "the receiver answered 500" || d["event"] != "alert.raised" {
				t.Fatalf("audit of a failed webhook: %v", d)
			}
		}
	}
	if failed != 1 {
		t.Fatalf("%d audit entries for the failed webhook", failed)
	}
	rc.answer = 204

	// The server goes where the tenant said, and nowhere a receiver sends it on to.
	elsewhere := newReceiver(t)
	rc.answer, rc.redirect = 307, elsewhere.srv.URL
	e.want(202, "POST", base+"/alert-webhook/test", api, nil)
	e.tick()
	if len(elsewhere.events()) != 0 {
		t.Fatal("the server followed a redirect")
	}
	rc.answer, rc.redirect = 204, ""
	e.sql(`UPDATE webhook_deliveries SET done_at = now() WHERE done_at IS NULL`)

	// Switched off: the secret is forgotten, and what waits is not sent.
	send(70)
	e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"url": ""})
	before = len(rc.events())
	due()
	e.tick()
	if len(rc.events()) != before {
		t.Fatal("a message was sent after the webhook was switched off")
	}
	if e.sqlRow(`SELECT count(*) FROM tenants WHERE alert_webhook_secret <> ''`, &n); n != 0 {
		t.Fatal("the secret outlived the webhook")
	}
}

// A hosted server does not call addresses inside its own network.
func TestAlertWebhookAddresses(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	rc := newReceiver(t)
	for _, bad := range []string{rc.srv.URL, "http://example.com/x", "https://127.0.0.1/x", "https://localhost/x",
		"https://10.1.2.3/x", "https://192.168.1.1:8443/x", "https://169.254.169.254/latest", "https://[::1]/x",
		"https://[fd00::1]/x", "https://[::ffff:10.0.0.1]/x", "https://100.64.0.1/x", "https://0.0.0.0/x"} {
		e.want(400, "PUT", base+"/alert-webhook", api, map[string]any{"url": bad})
	}
	e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"url": "https://hooks.example.com/bitstort"})

	// A name can lead anywhere: the address is looked at when the call is made.
	e.sql(`UPDATE tenants SET alert_webhook_url = $1`, rc.srv.URL)
	e.want(202, "POST", base+"/alert-webhook/test", api, nil)
	for i := 0; i < 4; i++ {
		e.tick()
		e.sql(`UPDATE webhook_deliveries SET next_try = now() WHERE done_at IS NULL`)
	}
	if len(rc.events()) != 0 {
		t.Fatal("the server called an address inside its own network")
	}
	var problem string
	e.sqlRow(`SELECT last_error FROM webhook_deliveries WHERE done_at IS NOT NULL`, &problem)
	if !strings.Contains(problem, "inside the server's network") {
		t.Fatalf("why it was not sent: %q", problem)
	}

	for addr, public := range map[string]bool{"8.8.8.8": true, "2001:4860:4860::8888": true, "127.0.0.1": false,
		"10.0.0.1": false, "172.16.5.4": false, "192.168.0.1": false, "169.254.169.254": false, "::1": false,
		"fe80::1": false, "fc00::1": false, "::ffff:192.168.0.1": false, "100.100.100.100": false, "224.0.0.1": false,
		"0.0.0.0": false, "198.18.0.1": false, "64:ff9b::a00:1": false} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != public {
			t.Errorf("publicAddr(%s) = %v", addr, got)
		}
	}
}

// The webhook tells of what the tenant chose, and of nothing else.
func TestWebhookEvents(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.WebhookAllowPrivate = true })
	api := e.tenant("acme")
	base := "/api/v1/tenants/acme"
	rc := newReceiver(t)
	tokens := map[string]string{"d0": e.device("acme", api, "d0"), "d1": e.device("acme", api, "d1")}
	rel, _ := e.release("acme", api, "1.0")

	// A new webhook tells of alerts only, as it did before there was a choice.
	out := e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"url": rc.srv.URL}).json(t)
	if got := fmt.Sprint(out["alert_webhook_events"]); got != "[alerts]" {
		t.Fatalf("events of a new webhook: %s", got)
	}
	e.want(400, "PUT", base+"/alert-webhook", api, map[string]any{"events": []string{"rollouts", "everything"}})
	// Without "url" the address stays.
	out = e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"events": []string{"deployment_failures", "rollouts"}}).json(t)
	if got := fmt.Sprint(out["alert_webhook_events"]); got != "[rollouts deployment_failures]" || out["alert_webhook_url"] != rc.srv.URL {
		t.Fatalf("after the choice: %v", out)
	}
	if got := fmt.Sprint(e.want(200, "GET", base, api, nil).json(t)["alert_webhook_events"]); got != "[rollouts deployment_failures]" {
		t.Fatalf("settings: %s", got)
	}

	// An alert is not told of now.
	e.want(200, "PATCH", base, api, map[string]any{"metrics_seconds": 60})
	e.want(201, "POST", base+"/alert-rules", api, map[string]any{"metric": "temp_c", "op": "above", "threshold": 80})
	e.want(200, "POST", "/acme/controller/v1/d0/metrics", tokens["d0"], map[string]any{"values": map[string]any{"temp_c": 99}})

	// A rollout: one device installs, one fails.
	r := e.want(201, "POST", base+"/rollouts", api, map[string]any{"name": "spring", "release_id": rel}).json(t)
	id := jsonNumber(r["id"].(float64))
	e.want(200, "POST", base+"/rollouts/"+id+"/start", api, nil)
	e.tick()
	if !e.complete("acme", "d0", tokens["d0"], "success") || !e.complete("acme", "d1", tokens["d1"], "failure") {
		t.Fatal("a device of the rollout got no deployment")
	}
	e.tick()
	e.tick()
	got := strings.Join(rc.events(), " ")
	if !strings.HasPrefix(got, "rollout.created rollout.started deployment.error rollout.") ||
		strings.Contains(got, "alert.") || strings.Contains(got, "deployment.finished") {
		t.Fatalf("webhook calls: %q", got)
	}
	rc.mu.Lock()
	created, started, failed, last := rc.got[0], rc.got[1], rc.got[2], rc.got[len(rc.got)-1]
	rc.mu.Unlock()
	if created["name"] != "spring" || created["tenant"] != "acme" || created["by"] != "token:ci" ||
		jsonNumber(started["rollout"].(float64)) != id {
		t.Fatalf("messages of the rollout: %v, %v", created, started)
	}
	if failed["device"] != "d1" || failed["by"] != "device:d1" || failed["deployment"] == nil || failed["release"] != rel {
		t.Fatalf("message of the failed deployment: %v", failed)
	}
	if status := e.rollout(api, id)["status"]; last["event"] != "rollout."+status.(string) {
		t.Fatalf("the rollout is %v, the last message %v", status, last)
	}

	// Every deployment that ended, and a key that waits.
	e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"events": []string{"deployments", "devices"}})
	n := len(rc.events())
	e.deploy("acme", api, "d1", rel)
	e.complete("acme", "d1", tokens["d1"], "success")
	e.want(200, "PATCH", base, api, map[string]any{"auth_device_key": true})
	e.hub()
	ws, _ := e.enrol("acme", "box1", newTestKey(t))
	ws.closed()
	e.tick()
	if got := strings.Join(rc.events()[n:], " "); got != "deployment.finished enrolment.requested" {
		t.Fatalf("webhook calls: %q", got)
	}
	if m := rc.got[len(rc.got)-1]; m["fingerprint"] == nil || m["by"] != "device:box1" {
		t.Fatalf("message of the key: %v", m)
	}

	// Nothing chosen: nothing told, but a test message gets through.
	e.want(200, "PUT", base+"/alert-webhook", api, map[string]any{"events": []string{}})
	n = len(rc.events())
	e.deploy("acme", api, "d0", rel)
	e.want(202, "POST", base+"/alert-webhook/test", api, nil)
	e.tick()
	if got := strings.Join(rc.events()[n:], " "); got != "test" {
		t.Fatalf("webhook calls: %q", got)
	}
}
