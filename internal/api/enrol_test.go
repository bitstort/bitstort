// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

// testKey is a device's key.
type testKey struct {
	priv *ecdsa.PrivateKey
	b64  string
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	return newTestKeyOn(t, elliptic.P256())
}

func newTestKeyOn(t *testing.T, curve elliptic.Curve) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv, base64.StdEncoding.EncodeToString(der)}
}

func (k testKey) pem() string {
	der, _ := base64.StdEncoding.DecodeString(k.b64)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func (k testKey) sign(t *testing.T, lines ...string) string {
	t.Helper()
	signed := []byte(strings.Join(lines, "\n"))
	sum := sha256.Sum256(signed)
	digest := sum[:]
	if k.priv.Curve == elliptic.P384() {
		sum := sha512.Sum384(signed)
		digest = sum[:]
	}
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// enrol connects with a key and proves it. It returns the connection
// after the proof and the value that was signed.
func (e *env) enrol(tenant, cid string, key testKey) (*wsDevice, string) {
	e.t.Helper()
	ws, _, err := e.dial(tenant, cid, "DeviceKey")
	if err != nil {
		e.t.Fatalf("connect with a key: %v", err)
	}
	e.t.Cleanup(func() { ws.CloseNow() })
	d := &wsDevice{t: e.t, ws: ws}
	d.send(map[string]any{"type": "hello", "key": key.b64, "ustate": "ok"})
	nonce := d.recv("challenge")["nonce"].(string)
	d.send(map[string]any{"type": "proof", "signature": key.sign(e.t, "bitstort-enrol-v1", tenant, cid, nonce)})
	return d, nonce
}

func TestEnrolment(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	const base = "/api/v1/tenants/acme"
	key := newTestKey(t)

	enrolments := func(status string) []map[string]any {
		t.Helper()
		return e.list(base+"/enrolments?status="+status, api)
	}

	// Off by default: no WebSocket at all.
	if _, res, err := e.dial("acme", "dev1", "DeviceKey"); err == nil || res == nil || res.StatusCode != 401 {
		t.Fatalf("device key while the tenant does not accept keys: %v %v", res, err)
	}
	e.want(200, "PATCH", base, api, map[string]any{"auth_device_key": true})

	// Without a key, with a key of another kind, with a wrong proof.
	bad := func(what string, hello, proof map[string]any) {
		t.Helper()
		ws, _, err := e.dial("acme", "dev1", "DeviceKey")
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		defer ws.CloseNow()
		d := &wsDevice{t: t, ws: ws}
		d.send(hello)
		if proof != nil {
			nonce := d.recv("challenge")["nonce"].(string)
			if proof["signature"] == "" {
				// Signed for another device.
				proof["signature"] = key.sign(t, "bitstort-enrol-v1", "acme", "dev2", nonce)
			}
			d.send(proof)
		}
		if code := d.closed(); code != closeProtocol {
			t.Fatalf("%s: closed with %d, want %d", what, code, closeProtocol)
		}
	}
	bad("hello without key", map[string]any{"type": "hello"}, nil)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	bad("RSA key", map[string]any{"type": "hello", "key": base64.StdEncoding.EncodeToString(rsaDER)}, nil)
	bad("no proof", map[string]any{"type": "hello", "key": key.b64}, map[string]any{"type": "status"})
	bad("proof for another device", map[string]any{"type": "hello", "key": key.b64},
		map[string]any{"type": "proof", "signature": ""})
	if n := len(enrolments("")); n != 0 {
		t.Fatalf("%d keys known after refused proofs", n)
	}

	// An unknown key waits; coming again does not add a second entry, and
	// no device exists yet.
	for range 2 {
		d, _ := e.enrol("acme", "dev1", key)
		if code := d.closed(); code != closePending {
			t.Fatalf("unknown key: closed with %d, want %d", code, closePending)
		}
	}
	pending := enrolments("pending")
	if len(pending) != 1 || pending[0]["controller_id"] != "dev1" || pending[0]["device_known"] != false ||
		len(pending[0]["fingerprint"].(string)) != 64 || !strings.Contains(pending[0]["public_key"].(string), "BEGIN PUBLIC KEY") {
		t.Fatalf("pending: %v", pending)
	}
	e.want(404, "GET", base+"/devices/dev1", api, nil)
	id := jsonNumber(pending[0]["id"].(float64))

	// Rejected: the device is told so.
	e.want(200, "POST", base+"/enrolments/"+id+"/reject", api, nil)
	d, _ := e.enrol("acme", "dev1", key)
	if code := d.closed(); code != closeRejected {
		t.Fatalf("rejected key: closed with %d, want %d", code, closeRejected)
	}

	// Accepted: the device exists before it connects, and then it is
	// welcome and gets its deployments.
	e.want(200, "POST", base+"/enrolments/"+id+"/accept", api, nil)
	dev := e.want(200, "GET", base+"/devices/dev1", api, nil).json(t)
	if dev["key_fingerprint"] != pending[0]["fingerprint"] {
		t.Fatalf("device after accept: %v", dev)
	}
	release, _ := e.release("acme", api, "1.0")
	action := e.deploy("acme", api, "dev1", release)
	d, nonce := e.enrol("acme", "dev1", key)
	if w := d.recv("welcome"); w["open"] != nil {
		t.Fatalf("welcome names a deployment the device never got: %v", w)
	}
	if dep := d.recv("deploy"); len(dep["artifacts"].([]any)) != 1 || jsonNumber(dep["deployment"].(float64)) != action {
		t.Fatalf("deploy: %v", dep)
	}
	if dev := e.want(200, "GET", base+"/devices/dev1", api, nil).json(t); dev["protocol"] != "native" || dev["ustate"] != "ok" {
		t.Fatalf("device after hello: %v", dev)
	}

	// Another key for the same device waits, and does not disturb the
	// device that is connected.
	other := newTestKeyOn(t, elliptic.P384())
	d2, _ := e.enrol("acme", "dev1", other)
	if code := d2.closed(); code != closePending {
		t.Fatalf("second key: closed with %d, want %d", code, closePending)
	}
	if p := enrolments("pending"); len(p) != 1 || p[0]["device_known"] != true {
		t.Fatalf("second key: %v", p)
	}

	// Key rotation: the new key signs this connection's value. A wrong
	// signature ends the connection and changes nothing.
	fresh := newTestKey(t)
	d.send(map[string]any{"type": "rekey", "key": fresh.b64,
		"signature": fresh.sign(t, "bitstort-rekey-v1", "acme", "dev1", nonce)})
	if r := d.recv("rekeyed"); len(r["fingerprint"].(string)) != 64 {
		t.Fatalf("rekeyed: %v", r)
	}
	if a := enrolments("accepted"); len(a) != 1 || a[0]["fingerprint"] == pending[0]["fingerprint"] ||
		a[0]["decided_by"] != "device:dev1" {
		t.Fatalf("accepted after rotation: %v", a)
	}
	d.ws.CloseNow()
	old, _ := e.enrol("acme", "dev1", key)
	if code := old.closed(); code != closeRejected {
		t.Fatalf("old key after rotation: closed with %d, want %d", code, closeRejected)
	}
	d, nonce = e.enrol("acme", "dev1", fresh)
	d.recv("welcome")
	d.recv("deploy")
	d.send(map[string]any{"type": "rekey", "key": other.b64,
		"signature": fresh.sign(t, "bitstort-rekey-v1", "acme", "dev1", nonce)})
	if code := d.closed(); code != closeProtocol {
		t.Fatalf("rekey with a wrong signature: closed with %d, want %d", code, closeProtocol)
	}
	// A device that came with a token cannot set a key.
	token := e.device("acme", api, "tok1")
	td, _ := e.connect("acme", "tok1", token, nil)
	td.send(map[string]any{"type": "rekey", "key": other.b64,
		"signature": other.sign(t, "bitstort-rekey-v1", "acme", "tok1", "")})
	if code := td.closed(); code != closeProtocol {
		t.Fatalf("rekey on a token connection: closed with %d, want %d", code, closeProtocol)
	}

	// Rejecting the accepted key ends the connection at once.
	d, _ = e.enrol("acme", "dev1", fresh)
	d.recv("welcome")
	d.recv("deploy")
	accepted := enrolments("accepted")
	e.want(200, "POST", base+"/enrolments/"+jsonNumber(accepted[0]["id"].(float64))+"/reject", api, nil)
	if code := d.closed(); code != closeRevoked {
		t.Fatalf("after the key was rejected: closed with %d, want %d", code, closeRevoked)
	}

	// A key made known beforehand: accepted at the first connection.
	pre := newTestKey(t)
	e.want(400, "POST", base+"/enrolments", api, map[string]any{"controller_id": "dev9", "public_key": "nonsense"})
	e.want(201, "POST", base+"/enrolments", api, map[string]any{"controller_id": "dev9", "public_key": pre.pem()})
	e.want(409, "POST", base+"/enrolments", api, map[string]any{"controller_id": "dev9", "public_key": pre.b64})
	e.want(404, "GET", base+"/devices/dev9", api, nil)
	d9, _ := e.enrol("acme", "dev9", pre)
	d9.recv("welcome")
	if a := enrolments("accepted"); len(a) != 1 || a[0]["controller_id"] != "dev9" || a[0]["decided_by"] != "preauthorized" {
		t.Fatalf("after the first connection of a key known beforehand: %v", a)
	}

	// A disabled device is refused; a deleted one does not come back.
	e.want(200, "PATCH", base+"/devices/dev9", api, map[string]any{"disabled": true})
	if code := d9.closed(); code != closeRevoked {
		t.Fatalf("disabled: closed with %d, want %d", code, closeRevoked)
	}
	d9, _ = e.enrol("acme", "dev9", pre)
	if code := d9.closed(); code != closeRevoked {
		t.Fatalf("disabled device connecting: closed with %d, want %d", code, closeRevoked)
	}
	e.want(204, "DELETE", base+"/devices/dev9", api, nil)
	d9, _ = e.enrol("acme", "dev9", pre)
	if code := d9.closed(); code != closePending {
		t.Fatalf("deleted device connecting: closed with %d, want %d", code, closePending)
	}
	e.want(404, "GET", base+"/devices/dev9", api, nil)

	// The device quota holds when a key is accepted.
	provider := "Bearer " + e.provider
	e.want(200, "PATCH", base, provider, map[string]any{"max_devices": 2})
	p9 := enrolments("pending")
	var id9 string
	for _, p := range p9 {
		if p["controller_id"] == "dev9" {
			id9 = jsonNumber(p["id"].(float64))
		}
	}
	e.want(403, "POST", base+"/enrolments/"+id9+"/accept", api, nil)
	e.want(204, "DELETE", base+"/enrolments/"+id9, api, nil)
	e.want(404, "POST", base+"/enrolments/"+id9+"/accept", api, nil)

	// Another tenant sees none of this, and a viewer decides nothing.
	other2 := e.tenant("other")
	if l := e.list("/api/v1/tenants/other/enrolments", other2); len(l) != 0 {
		t.Fatalf("keys of another tenant: %v", l)
	}
	viewer := "Bearer " + e.want(201, "POST", base+"/tokens", api,
		map[string]any{"name": "v", "role": "viewer"}).json(t)["token"].(string)
	e.want(200, "GET", base+"/enrolments", viewer, nil)
	e.want(403, "POST", base+"/enrolments/"+id+"/accept", viewer, nil)

	// A key that was rejected can be accepted again; when the tenant
	// stops accepting keys, no device gets in with one.
	e.want(200, "POST", base+"/enrolments/"+jsonNumber(accepted[0]["id"].(float64))+"/accept", api, nil)
	d, _ = e.enrol("acme", "dev1", fresh)
	d.recv("welcome")
	d.recv("deploy")
	e.want(200, "PATCH", base, api, map[string]any{"auth_device_key": false})
	if _, res, err := e.dial("acme", "dev1", "DeviceKey"); err == nil || res == nil || res.StatusCode != 401 {
		t.Fatalf("device key after the tenant stopped accepting keys: %v %v", res, err)
	}
}

// The curves a device key may be on, and the hash that goes with each.
func TestDeviceKeyCurves(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		key := newTestKeyOn(t, curve)
		for _, text := range []string{key.b64, key.pem()} {
			parsed, err := parseDeviceKey(text)
			if err != nil {
				t.Fatalf("%s: %v", curve.Params().Name, err)
			}
			if !parsed.proves(key.sign(t, "a", "b"), "a", "b") || parsed.proves(key.sign(t, "a", "b"), "a", "c") {
				t.Fatalf("%s: the signature is not checked as it should", curve.Params().Name)
			}
		}
	}
	// A P-384 key that signs with the hash of P-256 proves nothing.
	key := newTestKeyOn(t, elliptic.P384())
	parsed, err := parseDeviceKey(key.b64)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("a"))
	sig, err := ecdsa.SignASN1(rand.Reader, key.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.proves(base64.StdEncoding.EncodeToString(sig), "a") {
		t.Fatal("a P-384 key was taken with a SHA-256 signature")
	}
	// Other curves are refused.
	if _, err := parseDeviceKey(newTestKeyOn(t, elliptic.P521()).b64); err == nil {
		t.Fatal("a P-521 key was taken")
	}
}
