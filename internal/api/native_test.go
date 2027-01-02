// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// hub runs the device hub for the test.
func (e *env) hub() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.api.RunDeviceHub(ctx); close(done) }()
	e.t.Cleanup(func() { cancel(); <-done })
	time.Sleep(100 * time.Millisecond) // let it listen
}

// wsDevice is a device speaking the native protocol.
type wsDevice struct {
	t  *testing.T
	ws *websocket.Conn
}

func (e *env) dial(tenant, cid, auth string, protocols ...string) (*websocket.Conn, *http.Response, error) {
	if protocols == nil {
		protocols = []string{nativeSubprotocol}
	}
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.srv.URL, "http")+"/"+tenant+"/device/v1/"+cid,
		&websocket.DialOptions{Subprotocols: protocols, HTTPHeader: http.Header{"Authorization": {auth}}})
}

// connect opens a connection and says hello; it returns the welcome.
func (e *env) connect(tenant, cid, token string, hello map[string]any) (*wsDevice, map[string]any) {
	e.t.Helper()
	ws, _, err := e.dial(tenant, cid, token)
	if err != nil {
		e.t.Fatalf("connect: %v", err)
	}
	e.t.Cleanup(func() { ws.CloseNow() })
	d := &wsDevice{t: e.t, ws: ws}
	if hello == nil {
		hello = map[string]any{}
	}
	hello["type"] = "hello"
	d.send(hello)
	return d, d.recv("welcome")
}

// wsWait is how long a test waits for the server on the WebSocket. What
// it waits for comes in a fraction of a second; on a machine that is
// busy with something else, with the race detector, 5 seconds were not
// always enough.
const wsWait = 20 * time.Second

func (d *wsDevice) send(m map[string]any) {
	d.t.Helper()
	raw, _ := json.Marshal(m)
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	if err := d.ws.Write(ctx, websocket.MessageText, raw); err != nil {
		d.t.Fatalf("send %v: %v", m["type"], err)
	}
}

// recv reads the next message and checks its type.
func (d *wsDevice) recv(want string) map[string]any {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	_, raw, err := d.ws.Read(ctx)
	if err != nil {
		d.t.Fatalf("waiting for %s: %v", want, err)
	}
	var m map[string]any
	json.Unmarshal(raw, &m)
	if m["type"] != want {
		d.t.Fatalf("got %s, want %s", raw, want)
	}
	return m
}

// closed waits for the server to close the connection and returns the
// close code.
func (d *wsDevice) closed() websocket.StatusCode {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	_, raw, err := d.ws.Read(ctx)
	if err == nil {
		d.t.Fatalf("got %s, want the connection closed", raw)
	}
	return websocket.CloseStatus(err)
}

func (d *wsDevice) status(deployment any, state string, extra ...any) {
	m := map[string]any{"type": "status", "deployment": deployment, "state": state}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i].(string)] = extra[i+1]
	}
	d.send(m)
}

func TestNativeUpdate(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	token := e.device("acme", api, "dev1")
	release, image := e.release("acme", api, "1.0")

	// Refused before any WebSocket: wrong token, wrong sub-protocol.
	if _, res, err := e.dial("acme", "dev1", "TargetToken wrong"); err == nil || res == nil || res.StatusCode != 401 {
		t.Fatalf("wrong token: %v %v", res, err)
	}
	if _, res, err := e.dial("acme", "dev1", token, "other.v9"); err == nil || res == nil || res.StatusCode != 400 {
		t.Fatalf("wrong sub-protocol: %v %v", res, err)
	}

	d, welcome := e.connect("acme", "dev1", token, map[string]any{"swupdate": "2026.05", "ustate": "ok",
		"slot": "A", "bootcount": 0, "attributes": map[string]string{"board": "imx8"}})
	if welcome["heartbeat"] != float64(60) || welcome["open"] != nil {
		t.Fatalf("welcome: %v", welcome)
	}
	dev := e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t)
	if dev["protocol"] != "native" || dev["ustate"] != "ok" || dev["slot"] != "A" || dev["swupdate"] != "2026.05" ||
		dev["attributes"].(map[string]any)["board"] != "imx8" || dev["last_poll"] == nil {
		t.Fatalf("device after hello: %v", dev)
	}

	// A deployment reaches the connected device at once.
	id := e.deploy("acme", api, "dev1", release)
	deploy := d.recv("deploy")
	artifacts := deploy["artifacts"].([]any)
	if len(artifacts) != 1 || deploy["kind"] != "forced" || deploy["release"].(map[string]any)["version"] != "1.0" {
		t.Fatalf("deploy: %v", deploy)
	}
	art := artifacts[0].(map[string]any)
	if art["kind"] != "swu" || art["size"] != float64(len(image)) || len(art["sha1"].(string)) != 40 {
		t.Fatalf("artifact: %v", art)
	}
	// The address works as it is, without a token.
	res, err := http.Get(art["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !bytes.Equal(got, image) {
		t.Fatalf("download: %d, %d bytes", res.StatusCode, len(got))
	}

	number := deploy["deployment"]
	d.status(number, "received")
	d.status(number, "downloading", "progress", 50)
	d.status(number, "installing", "progress", 100, "messages", []string{"Installing rootfs"})
	d.status(number, "installed")
	d.send(map[string]any{"type": "something new"}) // unknown types are ignored
	// Still open; the device restarts.
	d.ws.Close(websocket.StatusNormalClosure, "")
	if s := e.deploymentStatus("acme", api, id); s != "running" {
		t.Fatalf("status before the restart: %s", s)
	}
	if dev = e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t); dev["ustate"] != "installed" {
		t.Fatalf("update state after the installation: %v", dev["ustate"])
	}

	// After the restart the server names the open deployment and sends it
	// again; the device reports the result and gets an ack.
	d, welcome = e.connect("acme", "dev1", token, map[string]any{"ustate": "testing", "slot": "B"})
	if welcome["open"] != number {
		t.Fatalf("welcome after the restart: %v", welcome)
	}
	d.recv("deploy")
	d.status(number, "success")
	if ack := d.recv("ack"); ack["deployment"] != number || ack["state"] != "success" {
		t.Fatalf("ack: %v", ack)
	}
	if s := e.deploymentStatus("acme", api, id); s != "finished" {
		t.Fatalf("status after success: %s", s)
	}
	dev = e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t)
	// The device resets its update state when it gets the ack.
	if dev["installed"].(map[string]any)["version"] != "1.0" || dev["slot"] != "B" || dev["ustate"] != "ok" {
		t.Fatalf("device after the update: %v", dev)
	}
	// A repeat of the end, as after a lost ack, is acknowledged again.
	d.status(number, "success")
	d.recv("ack")
	history := e.want(200, "GET", "/api/v1/tenants/acme/deployments/"+id, api, nil).json(t)["history"].([]any)
	if last := history[len(history)-1].(map[string]any); last["execution"] != "success" || last["finished"] != "success" {
		t.Fatalf("history: %v", history)
	}

	// Cancel: sent at once; the device confirms.
	id = e.deploy("acme", api, "dev1", release)
	number = d.recv("deploy")["deployment"]
	d.status(number, "received")
	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+id+"/cancel", api, nil)
	if c := d.recv("cancel"); c["deployment"] != number {
		t.Fatalf("cancel: %v", c)
	}
	d.status(number, "canceled")
	d.recv("ack")
	if s := e.deploymentStatus("acme", api, id); s != "canceled" {
		t.Fatalf("status after cancel: %s", s)
	}

	// A cancel the device rejects: the update goes on.
	id = e.deploy("acme", api, "dev1", release)
	number = d.recv("deploy")["deployment"]
	d.status(number, "installing")
	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+id+"/cancel", api, nil)
	d.recv("cancel")
	d.status(number, "rejected")
	d.recv("ack")
	if s := e.deploymentStatus("acme", api, id); s != "running" {
		t.Fatalf("status after a rejected cancel: %s", s)
	}

	// A failure, with the device's log.
	d.send(map[string]any{"type": "log", "deployment": number, "seq": 0, "text": "ERROR: no space left\n"})
	d.send(map[string]any{"type": "log", "deployment": number, "seq": 1, "last": true, "text": "update failed\n"})
	d.status(number, "failure", "messages", []string{"Installation failed"})
	d.recv("ack")
	dep := e.want(200, "GET", "/api/v1/tenants/acme/deployments/"+id, api, nil).json(t)
	if dep["status"] != "error" || dep["log"] != "ERROR: no space left\nupdate failed\n" {
		t.Fatalf("failed deployment: %v %q", dep["status"], dep["log"])
	}

	// The end of a deployment of another device changes nothing. It is
	// answered like the end of one that does not exist, see
	// TestNativeCancelDuringRestart; anything else about it ends the
	// connection.
	other := e.device("acme", api, "dev2")
	otherID := e.deploy("acme", api, "dev2", release)
	d.status(json.Number(otherID), "success")
	d.recv("ack")
	if s := e.deploymentStatus("acme", api, otherID); s != "pending" {
		t.Fatalf("another device's deployment: %s", s)
	}
	d.status(json.Number(otherID), "installing")
	if code := d.closed(); code != closeProtocol {
		t.Fatalf("status for another device's deployment: close code %d", code)
	}
	if s := e.deploymentStatus("acme", api, otherID); s != "pending" {
		t.Fatalf("another device's deployment: %s", s)
	}

	// A deployment made while the device was away is sent after welcome,
	// and not named in it: the device has not begun it.
	d2, welcome := e.connect("acme", "dev2", other, nil)
	if welcome["open"] != nil {
		t.Fatalf("welcome names a deployment the device never got: %v", welcome)
	}
	d2.recv("deploy")

	// A second connection of a device replaces the first.
	d2b, _ := e.connect("acme", "dev2", other, nil)
	if code := d2.closed(); code != closeReplaced {
		t.Fatalf("replaced connection: close code %d", code)
	}
	d2b.recv("deploy")
	// A disabled device loses its connection at once.
	e.want(200, "PATCH", "/api/v1/tenants/acme/devices/dev2", api, map[string]any{"disabled": true})
	if code := d2b.closed(); code != closeRevoked {
		t.Fatalf("disabled device: close code %d", code)
	}
	if _, res, err := e.dial("acme", "dev2", other); err == nil || res == nil || res.StatusCode != 403 {
		t.Fatalf("disabled device connects: %v %v", res, err)
	}
}

func TestNativeProtocolErrors(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	token := e.device("acme", api, "dev1")

	// Something else than hello first.
	ws, _, err := e.dial("acme", "dev1", token)
	if err != nil {
		t.Fatal(err)
	}
	d := &wsDevice{t: t, ws: ws}
	d.status(1, "success")
	if code := d.closed(); code != closeProtocol {
		t.Fatalf("status before hello: close code %d", code)
	}
	// An unknown update state.
	ws, _, err = e.dial("acme", "dev1", token)
	if err != nil {
		t.Fatal(err)
	}
	d = &wsDevice{t: t, ws: ws}
	d.send(map[string]any{"type": "hello", "ustate": "sideways"})
	if code := d.closed(); code != closeProtocol {
		t.Fatalf("unknown ustate: close code %d", code)
	}
	// Not JSON, after a good hello.
	d, _ = e.connect("acme", "dev1", token, nil)
	d.ws.Write(context.Background(), websocket.MessageText, []byte("hello?"))
	if code := d.closed(); code != closeProtocol {
		t.Fatalf("not JSON: close code %d", code)
	}
	// Without the hub a deployment still arrives, at the heartbeat; here
	// the device finds it at connect.
	release, _ := e.release("acme", api, "1.0")
	e.deploy("acme", api, "dev1", release)
	d, _ = e.connect("acme", "dev1", token, nil)
	d.recv("deploy")

	// A device over DDI is marked as such again.
	e.want(200, "GET", "/acme/controller/v1/dev1", token, nil)
	if dev := e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t); dev["protocol"] != "ddi" {
		t.Fatalf("protocol after a DDI poll: %v", dev["protocol"])
	}
}

// A deployment is cancelled while the device restarts into what it
// installed, and another one is made before the device is back. What the
// device says after the restart is about the first one.
func TestNativeCancelDuringRestart(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	token := e.device("acme", api, "dev1")
	one, _ := e.release("acme", api, "1.0")
	two, _ := e.release("acme", api, "2.0")

	d, _ := e.connect("acme", "dev1", token, nil)
	first := e.deploy("acme", api, "dev1", one)
	number := d.recv("deploy")["deployment"]
	d.status(number, "installed")
	d.ws.Close(websocket.StatusNormalClosure, "restart")

	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+first+"/cancel", api, nil)
	second := e.deploy("acme", api, "dev1", two)
	if s := e.deploymentStatus("acme", api, first); s != "canceling" {
		t.Fatalf("the cancelled deployment while the device is away: %s", s)
	}

	// The oldest open one is named in welcome, and its cancel follows.
	d, welcome := e.connect("acme", "dev1", token, map[string]any{"ustate": "testing"})
	if welcome["open"] != number {
		t.Fatalf("welcome names %v, want %v", welcome["open"], number)
	}
	if c := d.recv("cancel"); c["deployment"] != number {
		t.Fatalf("cancel: %v", c)
	}
	d.status(number, "success")
	if a := d.recv("ack"); a["deployment"] != number {
		t.Fatalf("ack: %v", a)
	}
	if s := e.deploymentStatus("acme", api, first); s != "finished" {
		t.Fatalf("the deployment that was installed before its cancel: %s", s)
	}
	dev := e.want(200, "GET", "/api/v1/tenants/acme/devices/dev1", api, nil).json(t)
	if dev["installed"].(map[string]any)["version"] != "1.0" {
		t.Fatalf("installed: %v", dev["installed"])
	}
	if s := e.deploymentStatus("acme", api, second); s != "pending" {
		t.Fatalf("the second deployment took the result of the first: %s", s)
	}

	// The second one comes now. The device answers the cancel with the
	// end it has said already: acknowledged, and nothing changes.
	next := d.recv("deploy")["deployment"]
	if jsonNumber(next.(float64)) != second {
		t.Fatalf("deploy %v, want %s", next, second)
	}
	d.status(number, "success")
	d.recv("ack")
	if s := e.deploymentStatus("acme", api, second); s != "pending" {
		t.Fatalf("the second deployment after a repeated end of the first: %s", s)
	}

	// The end of a deployment that the server does not have is
	// acknowledged too, so that the device stops saying it. Anything
	// else about such a deployment is an error.
	d.status(987654321, "success")
	if a := d.recv("ack"); a["deployment"] != float64(987654321) {
		t.Fatalf("ack for a deployment that is gone: %v", a)
	}
	d.status(987654321, "installing")
	if code := d.closed(); code != closeProtocol {
		t.Fatalf("progress of a deployment that is gone: close code %d", code)
	}
}

// A device that restarted into a tested software and kept no number
// reports the result for the deployment welcome names. One that was made
// while it was away, or that it has not begun, is not that deployment.
func TestNativeWelcomeNamesOnlyWhatWasBegun(t *testing.T) {
	e := newEnv(t)
	e.hub()
	api := e.tenant("acme")
	token := e.device("acme", api, "dev1")
	release, _ := e.release("acme", api, "1.0")

	// Made while the device is away: pending.
	id := e.deploy("acme", api, "dev1", release)
	d, welcome := e.connect("acme", "dev1", token, map[string]any{"ustate": "testing"})
	if welcome["open"] != nil {
		t.Fatalf("welcome names a deployment that was never sent: %v", welcome)
	}
	number := d.recv("deploy")["deployment"]
	if s := e.deploymentStatus("acme", api, id); s != "pending" {
		t.Fatalf("the deployment after the welcome: %s", s)
	}

	// Received, and the device restarts before it begins: still not named.
	d.status(number, "received")
	d.ws.Close(websocket.StatusNormalClosure, "restart")
	d, welcome = e.connect("acme", "dev1", token, map[string]any{"ustate": "testing"})
	if welcome["open"] != nil {
		t.Fatalf("welcome names a deployment the device did not begin: %v", welcome)
	}
	d.recv("deploy")

	// Begun: now it is what the device restarts into.
	d.status(number, "downloading", "progress", 10)
	d.ws.Close(websocket.StatusNormalClosure, "restart")
	d, welcome = e.connect("acme", "dev1", token, map[string]any{"ustate": "testing"})
	if welcome["open"] != number {
		t.Fatalf("welcome after the device began: %v, want %v", welcome, number)
	}
	d.recv("deploy")
	d.status(number, "success")
	d.recv("ack")
	if s := e.deploymentStatus("acme", api, id); s != "finished" {
		t.Fatalf("the deployment at the end: %s", s)
	}

	// Cancelled before the device began: the cancel comes, no name.
	id = e.deploy("acme", api, "dev1", release)
	number = d.recv("deploy")["deployment"]
	d.status(number, "received")
	d.ws.Close(websocket.StatusNormalClosure, "restart")
	e.want(200, "POST", "/api/v1/tenants/acme/deployments/"+id+"/cancel", api, nil)
	d, welcome = e.connect("acme", "dev1", token, map[string]any{"ustate": "testing"})
	if welcome["open"] != nil {
		t.Fatalf("welcome names a cancelled deployment the device did not begin: %v", welcome)
	}
	if c := d.recv("cancel"); c["deployment"] != number {
		t.Fatalf("cancel: %v", c)
	}
}
