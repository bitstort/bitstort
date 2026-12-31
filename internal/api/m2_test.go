// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/config"
)

func (e *env) tick() {
	e.t.Helper()
	if err := e.api.RolloutTick(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// complete lets a device fetch its current deployment and report the
// result. It returns false when the device has none.
func (e *env) complete(tenant, cid, auth, finished string) bool {
	e.t.Helper()
	base := "/" + tenant + "/controller/v1/" + cid
	l := links(e.t, e.want(200, "GET", base, auth, nil).json(e.t))
	if l["deploymentBase"] == "" {
		return false
	}
	e.want(200, "GET", l["deploymentBase"], auth, nil)
	e.want(200, "POST", l["deploymentBase"]+"/feedback", auth, feedbackBody("closed", finished))
	return true
}

func (e *env) list(path, auth string) []map[string]any {
	e.t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(e.want(200, "GET", path, auth, nil).body, &out); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) rollout(api, id string) map[string]any {
	e.t.Helper()
	return e.want(200, "GET", "/api/v1/tenants/acme/rollouts/"+id, api, nil).json(e.t)
}

func TestRollout(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	tokens := map[string]string{}
	for i := 0; i < 10; i++ {
		cid := fmt.Sprintf("d%d", i)
		tokens[cid] = e.device("acme", api, cid)
		e.want(200, "PATCH", "/api/v1/tenants/acme/devices/"+cid, api, map[string]any{"tags": []string{"prod"}})
	}
	tokens["lab"] = e.device("acme", api, "lab") // no tag: not part of any rollout below
	e.want(400, "PATCH", "/api/v1/tenants/acme/devices/lab", api, map[string]any{"tags": []string{"bad tag"}})
	if n := len(e.list("/api/v1/tenants/acme/devices?tag=prod", api)); n != 10 {
		t.Fatalf("%d devices with the tag, want 10", n)
	}
	rel1, _ := e.release("acme", api, "1.0")
	rel2, _ := e.release("acme", api, "2.0")
	prod := map[string]any{"tags": []string{"prod"}}

	// Validation.
	e.want(400, "POST", "/api/v1/tenants/acme/rollouts", api, map[string]any{"name": "x", "release_id": rel1, "steps": []int{50}})
	e.want(400, "POST", "/api/v1/tenants/acme/rollouts", api, map[string]any{"name": "x", "release_id": rel1, "steps": []int{50, 20, 100}})
	e.want(400, "POST", "/api/v1/tenants/acme/rollouts", api, map[string]any{"name": "x", "release_id": rel1,
		"filter": map[string]any{"tags": []string{"nosuch"}}})

	// One group for everything: brings 1.0 to all tagged devices.
	r := e.want(201, "POST", "/api/v1/tenants/acme/rollouts", api, map[string]any{
		"name": "base", "release_id": rel1, "filter": prod}).json(t)
	first := jsonNumber(r["id"].(float64))
	if r["status"] != "ready" || r["devices"] != float64(10) {
		t.Fatalf("new rollout: %v", r)
	}
	e.tick()
	if n := len(e.list("/api/v1/tenants/acme/deployments", api)); n != 0 {
		t.Fatalf("a rollout that was not started made %d deployments", n)
	}
	e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+first+"/start", api, nil)
	e.tick()
	for cid, auth := range tokens {
		if got := e.complete("acme", cid, auth, "success"); got != (cid != "lab") {
			t.Fatalf("device %s: deployment offered = %v", cid, got)
		}
	}
	e.tick()
	if r = e.rollout(api, first); r["status"] != "finished" || r["installed"] != float64(10) {
		t.Fatalf("first rollout: %v", r)
	}

	// Two groups: 20 % first, the rest after. It pauses when more than
	// 20 % of a group fail.
	r = e.want(201, "POST", "/api/v1/tenants/acme/rollouts", api, map[string]any{
		"name": "two", "release_id": rel2, "filter": prod, "steps": []int{20, 100}, "error_percent": 20}).json(t)
	second := jsonNumber(r["id"].(float64))
	groups := r["steps"].([]any)
	if len(groups) != 2 || groups[0].(map[string]any)["devices"] != float64(2) || groups[1].(map[string]any)["devices"] != float64(8) {
		t.Fatalf("groups: %v", groups)
	}
	e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+second+"/start", api, nil)
	e.tick()
	done := 0
	for cid, auth := range tokens {
		if e.complete("acme", cid, auth, "success") {
			done++
		}
		if done == 1 {
			// Half of the first group: the second must not start yet.
			e.tick()
			if r = e.rollout(api, second); r["open"] != float64(1) || r["installed"] != float64(1) {
				t.Fatalf("after one device of the first group: %v", r)
			}
		}
	}
	if done != 2 {
		t.Fatalf("first group offered a deployment to %d devices, want 2", done)
	}
	e.tick()
	r = e.rollout(api, second)
	if r["status"] != "running" || r["open"] != float64(8) || r["steps"].([]any)[0].(map[string]any)["status"] != "finished" {
		t.Fatalf("after the first group: %v", r)
	}
	// Two of the eight fail: 25 %.
	failed := 0
	for cid, auth := range tokens {
		if failed < 2 && e.complete("acme", cid, auth, "failure") {
			failed++
		}
	}
	e.tick()
	if r = e.rollout(api, second); r["status"] != "paused" || r["failed"] != float64(2) || r["note"] == "" {
		t.Fatalf("after two failures: %v", r)
	}

	// Rollback: the two devices that installed 2.0 get 1.0 again, the six
	// open deployments are cancelled, the rollout is over.
	r = e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+second+"/rollback", api, nil).json(t)
	if r["status"] != "stopped" || r["rolled_back_devices"] != float64(2) || r["open"] != float64(0) || r["canceled"] != float64(6) {
		t.Fatalf("after rollback: %v", r)
	}
	back := 0
	for cid, auth := range tokens {
		base := "/acme/controller/v1/" + cid
		l := links(t, e.want(200, "GET", base, auth, nil).json(t))
		if l["deploymentBase"] == "" {
			continue
		}
		dep := e.want(200, "GET", l["deploymentBase"], auth, nil).json(t)
		if v := dep["deployment"].(map[string]any)["chunks"].([]any)[0].(map[string]any)["version"]; v != "1.0" {
			t.Fatalf("device %s is offered %v after the rollback", cid, v)
		}
		e.want(200, "POST", l["deploymentBase"]+"/feedback", auth, feedbackBody("closed", "success"))
		back++
	}
	if back != 2 {
		t.Fatalf("%d devices were offered their previous release, want 2", back)
	}
	e.want(409, "POST", "/api/v1/tenants/acme/rollouts/"+second+"/resume", api, nil)
	e.want(204, "DELETE", "/api/v1/tenants/acme/rollouts/"+second, api, nil)

	// A start time in the future; pause, resume and stop.
	r = e.want(201, "POST", "/api/v1/tenants/acme/rollouts", api, map[string]any{
		"name": "later", "release_id": rel2, "filter": map[string]any{"controller_ids": []string{"lab"}}}).json(t)
	third := jsonNumber(r["id"].(float64))
	r = e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+third+"/start", api,
		map[string]any{"start_at": time.Now().Add(time.Hour)}).json(t)
	if r["status"] != "scheduled" {
		t.Fatalf("scheduled rollout: %v", r)
	}
	e.tick()
	if e.complete("acme", "lab", tokens["lab"], "success") {
		t.Fatal("a rollout scheduled for later deployed already")
	}
	// The start time passes. (Row-level security: this needs the
	// provider's transaction; without it the update finds no row.)
	if err := e.st.InProvider(context.Background(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(context.Background(), `UPDATE rollouts SET start_at = now() - interval '1 second'
			WHERE id = $1::text::bigint`, third)
		if err == nil && tag.RowsAffected() != 1 {
			err = fmt.Errorf("%d rows", tag.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.tick()
	if r = e.rollout(api, third); r["status"] != "running" || r["open"] != float64(1) {
		t.Fatalf("rollout after its start time: %v", r)
	}
	e.want(409, "DELETE", "/api/v1/tenants/acme/rollouts/"+third, api, nil)
	e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+third+"/pause", api, nil)
	e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+third+"/resume", api, nil)
	r = e.want(200, "POST", "/api/v1/tenants/acme/rollouts/"+third+"/stop", api, nil).json(t)
	if r["status"] != "stopped" || r["canceled"] != float64(1) {
		t.Fatalf("stopped rollout: %v", r)
	}
	e.want(409, "POST", "/api/v1/tenants/acme/rollouts/"+third+"/start", api, nil)

	// Rollback of one device.
	e.want(409, "POST", "/api/v1/tenants/acme/devices/lab/rollback", api, nil) // it never installed anything
	e.deploy("acme", api, "lab", rel1)
	e.complete("acme", "lab", tokens["lab"], "success")
	e.deploy("acme", api, "lab", rel2)
	e.complete("acme", "lab", tokens["lab"], "success")
	d := e.want(201, "POST", "/api/v1/tenants/acme/devices/lab/rollback", api, nil).json(t)
	if d["release"].(map[string]any)["version"] != "1.0" {
		t.Fatalf("device rollback deploys %v", d["release"])
	}

	// The other tenant sees no rollout.
	other := e.tenant("other")
	e.want(404, "GET", "/api/v1/tenants/acme/rollouts/"+third, other, nil)
	e.want(404, "GET", "/api/v1/tenants/other/rollouts/"+third, other, nil)
}

func TestRoles(t *testing.T) {
	e := newEnv(t)
	admin := e.tenant("acme")
	token := func(role string) string {
		r := e.want(201, "POST", "/api/v1/tenants/acme/tokens", admin, map[string]any{"name": role, "role": role})
		return "Bearer " + r.json(t)["token"].(string)
	}
	viewer, operator := token("viewer"), token("operator")
	e.want(400, "POST", "/api/v1/tenants/acme/tokens", admin, map[string]any{"name": "x", "role": "root"})

	// The tokens are listed, without the tokens themselves, and one
	// that is deleted is refused at once. Another tenant does not see
	// them and cannot delete them.
	leaked := e.want(201, "POST", "/api/v1/tenants/acme/tokens", admin, map[string]any{"name": "leaked", "role": "operator"}).json(t)["token"].(string)
	e.want(200, "GET", "/api/v1/tenants/acme/devices", "Bearer "+leaked, nil)
	var listed []map[string]any
	if err := json.Unmarshal(e.want(200, "GET", "/api/v1/tenants/acme/tokens", admin, nil).body, &listed); err != nil {
		t.Fatal(err)
	}
	var leakedID string
	for _, k := range listed {
		if k["token"] != nil || k["token_hash"] != nil {
			t.Fatalf("a listed token shows its secret: %v", k)
		}
		if k["name"] == "leaked" {
			if k["role"] != "operator" || k["last_used"] == nil || k["created_at"] == nil {
				t.Fatalf("the listed token: %v", k)
			}
			leakedID = fmt.Sprintf("%d", int64(k["id"].(float64)))
		}
	}
	if leakedID == "" || len(listed) < 3 {
		t.Fatalf("listed tokens: %v", listed)
	}
	e.want(403, "GET", "/api/v1/tenants/acme/tokens", operator, nil)
	e.want(403, "DELETE", "/api/v1/tenants/acme/tokens/"+leakedID, operator, nil)
	other := e.tenant("globex")
	e.want(404, "DELETE", "/api/v1/tenants/globex/tokens/"+leakedID, other, nil)
	if string(e.want(200, "GET", "/api/v1/tenants/globex/tokens", other, nil).body) == string(e.want(200, "GET", "/api/v1/tenants/acme/tokens", admin, nil).body) {
		t.Fatal("a tenant sees the tokens of another")
	}
	e.want(200, "GET", "/api/v1/tenants/acme/devices", "Bearer "+leaked, nil)
	e.want(204, "DELETE", "/api/v1/tenants/acme/tokens/"+leakedID, admin, nil)
	e.want(401, "GET", "/api/v1/tenants/acme/devices", "Bearer "+leaked, nil)
	e.want(404, "DELETE", "/api/v1/tenants/acme/tokens/"+leakedID, admin, nil)
	e.want(404, "DELETE", "/api/v1/tenants/acme/tokens/x", admin, nil)

	// A viewer reads.
	e.want(200, "GET", "/api/v1/tenants/acme/devices", viewer, nil)
	e.want(200, "GET", "/api/v1/tenants/acme/audit", viewer, nil)
	e.want(403, "POST", "/api/v1/tenants/acme/devices", viewer, map[string]any{"controller_id": "d1"})
	e.want(403, "POST", "/api/v1/tenants/acme/releases", viewer, map[string]any{"name": "image", "version": "1"})

	// An operator works with devices, releases and deployments.
	e.want(201, "POST", "/api/v1/tenants/acme/devices", operator, map[string]any{"controller_id": "d1"})
	rel := e.want(201, "POST", "/api/v1/tenants/acme/releases", operator, map[string]any{"name": "image", "version": "1"}).json(t)["id"].(float64)
	// Spaces around a name or a version are dropped: with them it is the
	// release that exists, and spaces alone are no name.
	e.want(409, "POST", "/api/v1/tenants/acme/releases", operator, map[string]any{"name": "  image ", "version": " 1\t"})
	e.want(400, "POST", "/api/v1/tenants/acme/releases", operator, map[string]any{"name": "   ", "version": "1"})
	e.want(400, "POST", "/api/v1/tenants/acme/releases", operator, map[string]any{"name": "image", "version": " "})
	if r := e.want(201, "POST", "/api/v1/tenants/acme/releases", operator, map[string]any{"name": " spaced image ", "version": " 2.0 "}).json(t); r["name"] != "spaced image" || r["version"] != "2.0" {
		t.Fatalf("release with spaces around: %v", r)
	} else {
		e.want(204, "DELETE", fmt.Sprintf("/api/v1/tenants/acme/releases/%d", int64(r["id"].(float64))), operator, nil)
	}
	e.want(403, "PUT", e.releasePath("acme", rel)+"/artifacts/image.swu", viewer, []byte("x"))
	e.want(201, "PUT", e.releasePath("acme", rel)+"/artifacts/image.swu", operator, []byte("x"))

	// Settings, tokens and certificate authorities are the admin's.
	for _, auth := range []string{viewer, operator} {
		e.want(403, "PATCH", "/api/v1/tenants/acme", auth, map[string]any{"polling_seconds": 60})
		e.want(403, "POST", "/api/v1/tenants/acme/tokens", auth, map[string]any{"name": "more"})
		e.want(403, "POST", "/api/v1/tenants/acme/gateway-token", auth, nil)
		e.want(403, "POST", "/api/v1/tenants/acme/cas", auth, map[string]any{"pem": "x"})
		e.want(403, "GET", "/api/v1/tenants", auth, nil)
	}
	e.want(200, "PATCH", "/api/v1/tenants/acme", admin, map[string]any{"polling_seconds": 60})
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testCA{cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// issue makes a device certificate and returns it as a reverse proxy
// would pass it on.
func (ca testCA) issue(t *testing.T, cn string, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

func TestDeviceCertificate(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.TrustProxy = true })
	api := e.tenant("acme")
	other := e.tenant("other")
	ca, foreign := newTestCA(t, "Acme Device CA"), newTestCA(t, "Someone Else")
	in := time.Now().Add(time.Hour)
	good := ca.issue(t, "unit1", in)
	poll := func(tenant, cid, cert string) int {
		return e.do("GET", "/"+tenant+"/controller/v1/"+cid, "", nil, "X-Client-Cert", cert).code
	}

	// Off until the tenant turns it on and trusts an authority.
	if code := poll("acme", "unit1", good); code != 401 {
		t.Fatalf("certificate accepted while the tenant has it off: %d", code)
	}
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"auth_certificate": true})
	if code := poll("acme", "unit1", good); code != 401 {
		t.Fatalf("certificate accepted without a trusted authority: %d", code)
	}
	e.want(400, "POST", "/api/v1/tenants/acme/cas", api, map[string]any{"pem": "not a certificate"})
	caID := jsonNumber(e.want(201, "POST", "/api/v1/tenants/acme/cas", api, map[string]any{"pem": ca.pem}).json(t)["id"].(float64))
	e.want(409, "POST", "/api/v1/tenants/acme/cas", api, map[string]any{"pem": ca.pem})

	// A valid certificate registers the device.
	if code := poll("acme", "unit1", good); code != 200 {
		t.Fatalf("valid certificate refused: %d", code)
	}
	e.want(200, "GET", "/api/v1/tenants/acme/devices/unit1", api, nil)

	for name, c := range map[string]struct {
		tenant, cid, cert string
	}{
		"another device's id":         {"acme", "unit2", good},
		"foreign authority":           {"acme", "unit1", foreign.issue(t, "unit1", in)},
		"expired":                     {"acme", "unit1", ca.issue(t, "unit1", time.Now().Add(-time.Minute))},
		"another tenant":              {"other", "unit1", good},
		"not a certificate":           {"acme", "unit1", "garbage"},
		"no certificate and no token": {"acme", "unit1", ""},
	} {
		if code := poll(c.tenant, c.cid, c.cert); code != 401 {
			t.Errorf("%s: got %d, want 401", name, code)
		}
	}
	// The other tenant trusting its own authority does not open acme's.
	e.want(200, "PATCH", "/api/v1/tenants/other", other, map[string]any{"auth_certificate": true})
	e.want(201, "POST", "/api/v1/tenants/other/cas", other, map[string]any{"pem": foreign.pem})
	if code := poll("acme", "unit1", foreign.issue(t, "unit1", in)); code != 401 {
		t.Fatalf("acme accepted a certificate of the other tenant's authority: %d", code)
	}

	// Revoking one device: disable it.
	e.want(200, "PATCH", "/api/v1/tenants/acme/devices/unit1", api, map[string]any{"disabled": true})
	if code := poll("acme", "unit1", good); code != 403 {
		t.Fatalf("disabled device: got %d, want 403", code)
	}
	e.want(200, "PATCH", "/api/v1/tenants/acme/devices/unit1", api, map[string]any{"disabled": false})

	// Removing the authority ends the access of all its devices.
	e.want(204, "DELETE", "/api/v1/tenants/acme/cas/"+caID, api, nil)
	if code := poll("acme", "unit1", good); code != 401 {
		t.Fatalf("certificate accepted after its authority was removed: %d", code)
	}
}

// Without BITSTORT_TRUST_PROXY the header is not believed.
func TestCertificateHeaderNeedsTrustedProxy(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	ca := newTestCA(t, "Acme Device CA")
	e.want(200, "PATCH", "/api/v1/tenants/acme", api, map[string]any{"auth_certificate": true})
	e.want(201, "POST", "/api/v1/tenants/acme/cas", api, map[string]any{"pem": ca.pem})
	cert := ca.issue(t, "unit1", time.Now().Add(time.Hour))
	if code := e.do("GET", "/acme/controller/v1/unit1", "", nil, "X-Client-Cert", cert).code; code != 401 {
		t.Fatalf("certificate header believed without a trusted proxy: %d", code)
	}
}

// A rollout that has ended is run again for the devices it missed.
func TestRolloutAgain(t *testing.T) {
	e := newEnv(t)
	admin := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	rel, _ := e.release("acme", admin, "1.0")
	tokens := map[string]string{}
	for _, cid := range []string{"good", "bad", "away", "elsewhere"} {
		tokens[cid] = e.device("acme", admin, cid)
		if cid != "elsewhere" {
			e.want(200, "PATCH", base+"/devices/"+cid, admin, map[string]any{"tags": []string{"line1"}})
		}
	}
	e.want(200, "PATCH", base, admin, map[string]any{"maintenance_window": "daily 00:00 24h UTC"})
	r := e.want(201, "POST", base+"/rollouts", admin, map[string]any{"name": "spring", "release_id": rel,
		"steps": []int{50, 100}, "success_percent": 30, "error_percent": 90, "step_timeout_seconds": 3600,
		"max_concurrent": 2, "retries": 1, "retry_wait_seconds": 60, "type": "soft",
		"filter": map[string]any{"tags": []string{"line1"}}}).json(t)
	first := jsonNumber(r["id"].(float64))

	// Only a rollout that has ended is run again.
	e.want(409, "POST", base+"/rollouts/"+first+"/again", admin, nil)
	e.want(200, "POST", base+"/rollouts/"+first+"/start", admin, nil)
	e.tick()
	e.want(409, "POST", base+"/rollouts/"+first+"/again", admin, nil)
	e.want(404, "POST", base+"/rollouts/999/again", admin, nil)

	// One device installs, one fails for good, one never comes; then the
	// rollout is stopped.
	for i := 0; i < 6; i++ {
		e.complete("acme", "good", tokens["good"], "success")
		if e.complete("acme", "bad", tokens["bad"], "failure") {
			// Let the retry come at once.
			if err := e.api.Store.InProvider(context.Background(), func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `UPDATE actions SET not_before = now() WHERE not_before IS NOT NULL`)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		e.tick()
	}
	e.want(200, "POST", base+"/rollouts/"+first+"/stop", admin, nil)

	// A device that comes to match the filter afterwards is no part of
	// what the rollout missed.
	tokens["late"] = e.device("acme", admin, "late")
	e.want(200, "PATCH", base+"/devices/late", admin, map[string]any{"tags": []string{"line1"}})

	a := e.want(201, "POST", base+"/rollouts/"+first+"/again", admin, nil).json(t)
	second := jsonNumber(a["id"].(float64))
	window, _ := a["maintenance_window"].(map[string]any)
	if second == first || a["name"] != "spring (again)" || a["status"] != "ready" || a["type"] != "soft" ||
		a["success_percent"] != float64(30) || a["error_percent"] != float64(90) ||
		a["step_timeout_seconds"] != float64(3600) || a["max_concurrent"] != float64(2) ||
		a["retries"] != float64(1) || a["retry_wait_seconds"] != float64(60) || a["devices"] != float64(2) ||
		a["filter"].(map[string]any)["rest_of_rollout"] != r["id"] ||
		len(a["steps"].([]any)) != 2 || window == nil || window["text"] != "daily 00:00 24h UTC" {
		t.Fatalf("the new rollout: %v", a)
	}
	// The old one stays as it was.
	if got := e.rollout(admin, first); got["status"] != "stopped" || got["name"] != "spring" {
		t.Fatalf("the old rollout: %v %v", got["status"], got["name"])
	}

	// Started, it deploys to the two devices the first one missed, and
	// not to the one that installed. One of them installs now.
	// Whichever is in the first step; the rollout is stopped before the
	// other one installs.
	e.want(200, "POST", base+"/rollouts/"+second+"/start", admin, nil)
	done, left := "", ""
	for i := 0; i < 4 && done == ""; i++ {
		e.tick()
		for _, pair := range [][2]string{{"bad", "away"}, {"away", "bad"}} {
			if e.complete("acme", pair[0], tokens[pair[0]], "success") {
				done, left = pair[0], pair[1]
				break
			}
		}
	}
	if done == "" {
		t.Fatal("no device of the second rollout got a deployment")
	}
	e.want(200, "POST", base+"/rollouts/"+second+"/stop", admin, nil)
	got := e.rollout(admin, second)
	if got["status"] != "stopped" || got["installed"] != float64(1) || got["failed"] != float64(0) {
		t.Fatalf("the new rollout after its devices: status %v, installed %v, failed %v, note %v",
			got["status"], got["installed"], got["failed"], got["note"])
	}
	var made int
	for _, d := range e.list(base+"/deployments", admin) {
		if d["controller_id"] == "good" {
			made++
		}
		if d["controller_id"] == "elsewhere" || d["controller_id"] == "late" {
			t.Fatalf("%v, no device of the first rollout, got a deployment", d["controller_id"])
		}
	}
	if made != 1 {
		t.Fatalf("the device that had the release got %d deployments, want the one of the first rollout", made)
	}

	// Run again once more: for the one device that is still left, and
	// the name says "again" once.
	third := e.want(201, "POST", base+"/rollouts/"+second+"/again", admin, nil).json(t)
	if third["name"] != "spring (again)" || third["devices"] != float64(1) {
		t.Fatalf("the third rollout: %v, %v devices", third["name"], third["devices"])
	}
	last := jsonNumber(third["id"].(float64))
	e.want(200, "POST", base+"/rollouts/"+last+"/start", admin, nil)
	for i := 0; i < 4; i++ {
		e.tick()
		e.complete("acme", left, tokens[left], "success")
	}
	e.tick()
	if got := e.rollout(admin, last); got["status"] != "finished" || got["installed"] != float64(1) {
		t.Fatalf("the third rollout: status %v, installed %v", got["status"], got["installed"])
	}
	// The record of the first rollout: what was deployed, on whose word,
	// and how it ended on each device.
	viewer := "Bearer " + e.want(201, "POST", base+"/tokens", admin, map[string]any{"name": "look", "role": "viewer"}).json(t)["token"].(string)
	rr := e.want(200, "GET", base+"/rollouts/"+first+"/record", viewer, nil)
	if cd := rr.header.Get("Content-Disposition"); cd != `attachment; filename="rollout-`+first+`-record.json"` {
		t.Fatalf("name of the record: %q", cd)
	}
	rec := rr.json(t)
	results := map[string]string{}
	for _, raw := range rec["devices"].([]any) {
		d := raw.(map[string]any)
		results[d["controller_id"].(string)] = d["result"].(string)
		if d["controller_id"] == "bad" && (d["deployments"] != float64(2) || d["ended_at"] == nil) {
			t.Fatalf("the device that failed, in the record: %v", d)
		}
	}
	if len(results) != 3 || results["good"] != "installed" || results["bad"] != "failed" ||
		(results["away"] != "cancelled" && results["away"] != "not reached") {
		t.Fatalf("results in the record: %v", results)
	}
	sum := rec["summary"].(map[string]any)
	if sum["devices"] != float64(3) || sum["installed"] != float64(1) || sum["failed"] != float64(1) ||
		sum["cancelled"].(float64)+sum["not_reached"].(float64) != 1 {
		t.Fatalf("summary of the record: %v", sum)
	}
	files := rec["release"].(map[string]any)["artifacts"].([]any)
	if rec["record"] != "rollout" || rec["generated_by"] != "token:look" || rec["tenant"].(map[string]any)["name"] != "acme" ||
		rec["rollout"].(map[string]any)["name"] != "spring" || len(files) != 1 || len(files[0].(map[string]any)["sha256"].(string)) != 64 {
		t.Fatalf("the record: %v", rec["rollout"])
	}
	events := []string{}
	for _, raw := range rec["events"].([]any) {
		events = append(events, raw.(map[string]any)["event"].(string))
	}
	if got := strings.Join(events, " "); got != "rollout.created rollout.started rollout.stopped rollout.again" {
		t.Fatalf("events in the record: %s", got)
	}
	// Its devices as a table.
	table := e.want(200, "GET", base+"/rollouts/"+first+"/record?format=csv", viewer, nil)
	lines := strings.Split(strings.TrimSpace(string(table.body)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "device,name,hardware,step,result,") ||
		!strings.Contains(string(table.body), "\ngood,") || !strings.HasPrefix(table.header.Get("Content-Type"), "text/csv") {
		t.Fatalf("the table of the record:\n%s", table.body)
	}
	e.want(400, "GET", base+"/rollouts/"+first+"/record?format=pdf", viewer, nil)
	e.want(404, "GET", base+"/rollouts/999/record", viewer, nil)
	if got := csvCell("=1+1") + csvCell("-x") + csvCell("plain") + csvCell(""); got != "'=1+1'-xplain" {
		t.Fatalf("cells of a table: %q", got)
	}

	// With nothing left there is nothing to run again.
	if r := e.want(409, "POST", base+"/rollouts/"+last+"/again", admin, nil); !strings.Contains(string(r.body), "nothing is left") {
		t.Fatalf("again with nothing left: %s", r.body)
	}
	// The same choice of devices can be asked for directly.
	e.want(400, "POST", base+"/rollouts", admin, map[string]any{"name": "x", "release_id": rel, "steps": []int{100},
		"filter": map[string]any{"rest_of_rollout": 999}})
}
