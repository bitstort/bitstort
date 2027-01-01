// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// The native protocol: a device keeps one WebSocket open and the server
// sends deployments and cancels at once. docs/native-protocol.rst is the
// contract. Files are still downloaded from the DDI download addresses.

const (
	nativeSubprotocol = "bitstort.v1"
	nativeMaxMessage  = 64 << 10
	nativeMaxLog      = 1 << 20
	nativeHelloWait   = 10 * time.Second
	nativeWriteWait   = 10 * time.Second
	nativeHeartbeat   = 60 // seconds, at most

	closeReplaced = websocket.StatusCode(4000)
	closeRevoked  = websocket.StatusCode(4001)
	closeProtocol = websocket.StatusCode(4002)
)

// endStates are the states of a status message that the server answers
// with ack.
var endStates = map[string]bool{"success": true, "failure": true, "canceled": true, "rejected": true}

// ustateAfter is the update state a device has after a status message, for
// the states that change it.
var ustateAfter = map[string]string{"installed": "installed", "success": "ok", "failure": "ok", "canceled": "ok"}

var ustates = map[string]bool{"ok": true, "installed": true, "testing": true, "failed": true,
	"not_available": true, "error": true, "wait": true, "in_progress": true}

// deviceHub knows the devices connected to this server.
type deviceHub struct {
	mu    sync.Mutex
	conns map[int64]*nativeConn
}

// nativeConn is one device's connection.
type nativeConn struct {
	s      *Server
	ws     *websocket.Conn
	tenant store.Tenant
	dev    ddiDevice
	base   string // the server's address as the device wrote it

	// For a device that came with its key: the key's enrolment, the
	// tenant as the device wrote it, and the value it signed.
	enrolment  int64
	tenantPath string
	nonce      string
	wake       chan struct{}

	// What was last sent, so that a device is not told the same twice on
	// one connection.
	sentDeploy, sentCancel int64
}

// msgIn is any message of a device.
type msgIn struct {
	Type       string             `json:"type"`
	SWUpdate   string             `json:"swupdate"`
	Ustate     string             `json:"ustate"`
	Slot       string             `json:"slot"`
	Bootcount  *int               `json:"bootcount"`
	Attributes map[string]string  `json:"attributes"`
	Deployment int64              `json:"deployment"`
	State      string             `json:"state"`
	Progress   *int               `json:"progress"`
	Messages   []string           `json:"messages"`
	Text       string             `json:"text"`
	Key        string             `json:"key"`
	Signature  string             `json:"signature"`
	Values     map[string]float64 `json:"values"`
	Download   *int               `json:"download"`
	Install    *int               `json:"install"`
	Step       int                `json:"step"`
	Steps      int                `json:"steps"`
	Image      string             `json:"image"`
}

// errDropped ends the transaction of a message that is not kept.
var errDropped = errors.New("message dropped")

func (s *Server) registerNative(mux *http.ServeMux) {
	mux.HandleFunc("GET /{tenant}/device/v1/{cid}", s.nativeConnect)
}

// RunDeviceHub passes the database's signals about devices to their
// connections, until ctx ends. Without it a connected device still learns
// of a deployment, but only at its next heartbeat.
func (s *Server) RunDeviceHub(ctx context.Context) {
	for ctx.Err() == nil {
		err := s.listenDevices(ctx)
		if ctx.Err() != nil {
			break
		}
		s.Log.Error("device signals: listening failed, retrying", "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	// The server stops: let the devices reconnect elsewhere.
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	for _, c := range s.hub.conns {
		go c.ws.Close(websocket.StatusGoingAway, "server stops")
	}
}

// tenantSignal comes before a tenant's id in a signal that is about all
// of the tenant's connected devices and not about one device.
const tenantSignal = "tenant:"

// closeTenantDevices closes the connections of a tenant's devices. A
// device connects again by itself and is then told the settings anew.
func (s *Server) closeTenantDevices(tenant int64) {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	for _, c := range s.hub.conns {
		if c.tenant.ID == tenant {
			go c.ws.Close(websocket.StatusServiceRestart, "settings changed")
		}
	}
}

func (s *Server) listenDevices(ctx context.Context) error {
	pooled, err := s.Store.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// A listening connection does not go back to the pool.
	conn := pooled.Hijack()
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, `LISTEN bitstort_device`); err != nil {
		return err
	}
	// Signals sent while nobody listened are lost: look at everyone once.
	s.hub.mu.Lock()
	for _, c := range s.hub.conns {
		c.poke()
	}
	s.hub.mu.Unlock()
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		// A tenant's settings changed: its devices were told the old
		// ones when they connected. Closing makes them come again.
		if rest, ok := strings.CutPrefix(n.Payload, tenantSignal); ok {
			if id, err := strconv.ParseInt(rest, 10, 64); err == nil {
				s.closeTenantDevices(id)
			}
			continue
		}
		id, err := strconv.ParseInt(n.Payload, 10, 64)
		if err != nil {
			continue
		}
		s.hub.mu.Lock()
		if c := s.hub.conns[id]; c != nil {
			c.poke()
		}
		s.hub.mu.Unlock()
	}
}

func (c *nativeConn) poke() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (s *Server) nativeConnect(w http.ResponseWriter, r *http.Request) {
	offered := false
	for _, p := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		offered = offered || strings.TrimSpace(p) == nativeSubprotocol
	}
	if !offered {
		s.writeError(w, r, errf(http.StatusBadRequest, "WebSocket with sub-protocol "+nativeSubprotocol+" expected"))
		return
	}
	tenant, err := s.ddiTenant(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if scheme, _ := authorization(r); scheme == "DeviceKey" {
		s.nativeEnrol(w, r, tenant)
		return
	}
	var dev ddiDevice
	err = s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error {
		dev, err = s.authenticateDevice(r, tx, tenant, true)
		return err
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{nativeSubprotocol}})
	if err != nil {
		return // Accept has answered
	}
	defer ws.CloseNow()
	ws.SetReadLimit(nativeMaxMessage)

	c := &nativeConn{s: s, ws: ws, tenant: tenant, dev: dev, wake: make(chan struct{}, 1),
		base: s.baseURL(r) + "/" + url.PathEscape(r.PathValue("tenant")) +
			"/controller/v1/" + url.PathEscape(r.PathValue("cid"))}
	// The request's context does not end with a hijacked connection.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code, reason := c.run(ctx, nil)
	ws.Close(code, reason)
}

// run talks to the device until the connection ends, and returns how to
// close it. first is the device's hello if it was read already.
func (c *nativeConn) run(ctx context.Context, first *msgIn) (websocket.StatusCode, string) {
	s := c.s
	heartbeat := min(nativeHeartbeat, c.tenant.PollingSeconds)

	// hello must come first.
	var hello msgIn
	if first != nil {
		hello = *first
	} else {
		helloCtx, cancel := context.WithTimeout(ctx, nativeHelloWait)
		var err error
		hello, err = c.read(helloCtx)
		cancel()
		if err != nil || hello.Type != "hello" {
			return closeProtocol, "hello expected first"
		}
	}
	var open *int64
	err := s.Store.InTenant(ctx, c.tenant.ID, func(tx pgx.Tx) error {
		if err := c.storeHello(ctx, tx, hello); err != nil {
			return err
		}
		act, ok, err := c.s.currentAction(ctx, tx, c.tenant.ID, c.dev.ID)
		if err != nil || !ok {
			return err
		}
		worked, err := workedOn(ctx, tx, act)
		if worked {
			open = &act.ID
		}
		return err
	})
	if err != nil {
		return c.failed("hello", err)
	}

	// From here on signals reach this connection; an older one of the
	// same device is replaced.
	s.hub.mu.Lock()
	if old := s.hub.conns[c.dev.ID]; old != nil {
		go old.ws.Close(closeReplaced, "replaced by a new connection")
	}
	s.hub.conns[c.dev.ID] = c
	s.hub.mu.Unlock()
	defer func() {
		s.hub.mu.Lock()
		if s.hub.conns[c.dev.ID] == c {
			delete(s.hub.conns, c.dev.ID)
		}
		s.hub.mu.Unlock()
	}()

	welcome := map[string]any{"type": "welcome", "heartbeat": heartbeat}
	// How often the device is asked to send metrics; without it, not at all.
	if c.tenant.MetricsSeconds > 0 {
		welcome["metrics"] = c.tenant.MetricsSeconds
	}
	if open != nil {
		welcome["open"] = *open
	}
	if err := c.write(ctx, welcome); err != nil {
		return websocket.StatusGoingAway, ""
	}

	// The device's messages are handled by a reader of their own, so that
	// a slow answer of the database never holds up pings.
	type result struct {
		code   websocket.StatusCode
		reason string
	}
	done := make(chan result, 1)
	go func() {
		for {
			m, err := c.read(ctx)
			if err != nil {
				var he *httpError
				if errors.As(err, &he) {
					done <- result{closeProtocol, he.msg}
				} else {
					done <- result{websocket.StatusNormalClosure, ""}
				}
				return
			}
			if err := c.handle(ctx, m); err != nil {
				code, reason := c.failed(m.Type, err)
				done <- result{code, reason}
				return
			}
		}
	}()

	ticker := time.NewTicker(time.Duration(heartbeat) * time.Second)
	defer ticker.Stop()
	for {
		// Tell the device what is open for it.
		if err := c.sync(ctx); err != nil {
			return c.failed("sync", err)
		}
		select {
		case r := <-done:
			return r.code, r.reason
		case <-c.wake:
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, nativeWriteWait)
			err := c.ws.Ping(pingCtx)
			cancel()
			if err != nil {
				return websocket.StatusGoingAway, ""
			}
		}
		// The device is there. Is it still welcome?
		if err := c.alive(ctx); err != nil {
			return c.failed("alive", err)
		}
	}
}

// failed turns an error into the way the connection is closed.
func (c *nativeConn) failed(what string, err error) (websocket.StatusCode, string) {
	var he *httpError
	switch {
	case errors.As(err, &he) && he.code == http.StatusForbidden:
		return closeRevoked, he.msg
	case errors.As(err, &he):
		return closeProtocol, he.msg
	case errors.Is(err, context.Canceled):
		return websocket.StatusGoingAway, ""
	}
	c.s.Log.Error("device connection failed", "device", c.dev.ControllerID, "at", what, "err", err)
	return websocket.StatusInternalError, "internal error"
}

func (c *nativeConn) read(ctx context.Context) (msgIn, error) {
	var m msgIn
	typ, data, err := c.ws.Read(ctx)
	if err != nil {
		return m, err
	}
	if typ != websocket.MessageText || json.Unmarshal(data, &m) != nil || m.Type == "" {
		return m, errf(http.StatusBadRequest, "messages are JSON objects with a type")
	}
	return m, nil
}

func (c *nativeConn) write(ctx context.Context, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, nativeWriteWait)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageText, data)
}

// alive notes that the device is connected, and fails with 403 if the
// device or its tenant is no longer allowed.
func (c *nativeConn) alive(ctx context.Context) error {
	tenant, err := c.s.Store.TenantByName(ctx, c.tenant.Name)
	if errors.Is(err, store.ErrNotFound) || err == nil && tenant.Status != "active" {
		return errf(http.StatusForbidden, "tenant is suspended")
	}
	if err != nil {
		return err
	}
	return c.s.Store.InTenant(ctx, c.tenant.ID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET last_poll = now() WHERE id = $1 AND NOT disabled`, c.dev.ID)
		if err == nil && tag.RowsAffected() == 0 {
			return errf(http.StatusForbidden, "device is disabled or deleted")
		}
		if err != nil || c.enrolment == 0 {
			return err
		}
		// The key the device came with must still be the accepted one.
		tag, err = tx.Exec(ctx, `UPDATE enrolments SET last_seen = now() WHERE id = $1 AND status = 'accepted'`,
			c.enrolment)
		if err == nil && (tag.RowsAffected() == 0 || !tenant.AuthDeviceKey) {
			return errf(http.StatusForbidden, "the device's key is no longer accepted")
		}
		return err
	})
}

func cleanAttributes(in map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range in {
		if k == "" || len(k) > maxAttrKeyBytes || len(v) > maxAttrValueBytes {
			return nil, errf(http.StatusBadRequest, "attribute names are 1 to 128 bytes, values at most 512 bytes")
		}
		out[cleanText(k, maxAttrKeyBytes)] = cleanText(v, maxAttrValueBytes)
	}
	if len(out) > maxAttributes {
		return nil, errf(http.StatusBadRequest, "too many attributes")
	}
	return out, nil
}

func (c *nativeConn) storeHello(ctx context.Context, tx pgx.Tx, m msgIn) error {
	if m.Ustate != "" && !ustates[m.Ustate] {
		return errf(http.StatusBadRequest, "unknown ustate")
	}
	attrs, err := cleanAttributes(m.Attributes)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE devices SET protocol = 'native', ustate = $2, slot = $3, bootcount = $4,
		swupdate = $5, attributes = $6, request_attributes = false WHERE id = $1`,
		c.dev.ID, m.Ustate, cleanText(m.Slot, 64), m.Bootcount, cleanText(m.SWUpdate, 64), raw)
	return err
}

// workedOn says whether the device began a deployment: it said that it
// downloads, installs or has installed it. Only such a deployment is named
// in welcome, because a device that restarted into a new software and
// kept no number reports its result for the one that is named. One that
// was made but never sent, or sent and not begun, is not what the device
// restarted into: named, it would end as installed without a download.
func workedOn(ctx context.Context, tx pgx.Tx, act ddiAction) (bool, error) {
	switch act.Status {
	case "running":
		return true, nil
	case "canceling":
		// Being cancelled, from whatever it was before: the history says.
		var began bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM action_status WHERE action_id = $1
			AND source = 'device' AND execution IN ('downloading', 'installing', 'installed'))`, act.ID).Scan(&began)
		return began, err
	}
	return false, nil
}

// sync sends the device the deployment or the cancel that is open for it,
// if it was not sent on this connection already.
func (c *nativeConn) sync(ctx context.Context) error {
	var out map[string]any
	err := c.s.Store.InTenant(ctx, c.tenant.ID, func(tx pgx.Tx) error {
		act, ok, err := c.s.currentAction(ctx, tx, c.tenant.ID, c.dev.ID)
		if err != nil || !ok {
			return err
		}
		if act.Status == "canceling" {
			if c.sentCancel != act.ID {
				c.sentCancel = act.ID
				out = map[string]any{"type": "cancel", "deployment": act.ID}
			}
			return nil
		}
		if c.sentDeploy == act.ID {
			return nil
		}
		c.sentDeploy = act.ID
		out, err = c.deployMessage(ctx, tx, act)
		return err
	})
	if err != nil || out == nil {
		return err
	}
	if err := c.write(ctx, out); err != nil {
		return context.Canceled // the connection is gone
	}
	return nil
}

func (c *nativeConn) deployMessage(ctx context.Context, tx pgx.Tx, act ddiAction) (map[string]any, error) {
	var name, version string
	if err := tx.QueryRow(ctx, `SELECT name, version FROM releases WHERE id = $1`,
		act.ReleaseID).Scan(&name, &version); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT filename, kind, size, sha1, sha256 FROM artifacts
		WHERE release_id = $1 ORDER BY kind, filename`, act.ReleaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	expires := time.Now().Add(c.s.Cfg.DownloadURLTTL).Unix()
	artifacts := []map[string]any{}
	for rows.Next() {
		var filename, kind, sha1, sha256 string
		var size int64
		if err := rows.Scan(&filename, &kind, &size, &sha1, &sha256); err != nil {
			return nil, err
		}
		artifacts = append(artifacts, map[string]any{"filename": filename, "kind": kind, "size": size, "sha1": sha1, "sha256": sha256,
			"url": c.base + "/softwaremodules/" + strconv.FormatInt(act.ReleaseID, 10) + "/artifacts/" +
				url.PathEscape(filename) + "?e=" + strconv.FormatInt(expires, 10) + "&s=" +
				c.s.signDownload(c.tenant.ID, c.dev.ControllerID, act.ReleaseID, filename, expires)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	out := map[string]any{"type": "deploy", "deployment": act.ID, "kind": act.Kind,
		"release": map[string]string{"name": name, "version": version}, "artifacts": artifacts}
	// Somebody follows this deployment: the log of a good installation
	// is wanted as well.
	var wantLog bool
	if err := tx.QueryRow(ctx, `SELECT want_log FROM actions WHERE id = $1`, act.ID).Scan(&wantLog); err != nil {
		return nil, err
	}
	if wantLog {
		out["log"] = true
	}
	return out, nil
}

// handle deals with one message of the device after hello.
func (c *nativeConn) handle(ctx context.Context, m msgIn) error {
	var ack map[string]any
	err := c.s.Store.InTenant(ctx, c.tenant.ID, func(tx pgx.Tx) error {
		switch m.Type {
		case "status":
			ended, err := c.status(ctx, tx, m)
			if ended {
				ack = map[string]any{"type": "ack", "deployment": m.Deployment, "state": m.State}
			}
			return err
		case "log":
			return c.log(ctx, tx, m)
		case "progress":
			return c.progress(ctx, tx, m)
		case "attributes":
			attrs, err := cleanAttributes(m.Attributes)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(attrs)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE devices SET attributes = $2 WHERE id = $1`, c.dev.ID, raw)
			return err
		case "metrics":
			// A sample that comes too soon, or that is not wanted, is
			// dropped; the connection stays.
			err := c.s.storeMetrics(ctx, tx, c.tenant, c.dev.ID, m.Values)
			var he *httpError
			if errors.As(err, &he) && (he.code == http.StatusTooManyRequests || he.code == http.StatusForbidden) {
				return errDropped
			}
			return err
		case "rekey":
			fingerprint, err := c.rekey(ctx, tx, m)
			if err == nil {
				ack = map[string]any{"type": "rekeyed", "fingerprint": fingerprint}
			}
			return err
		case "hello":
			return errf(http.StatusBadRequest, "hello is sent once")
		}
		return nil // unknown types are ignored
	})
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil || ack == nil {
		return err
	}
	if c.write(ctx, ack) != nil {
		return context.Canceled
	}
	return nil
}

// nativeAction loads a deployment of the device, open or closed.
func (c *nativeConn) nativeAction(ctx context.Context, tx pgx.Tx, id int64) (ddiAction, error) {
	var a ddiAction
	err := tx.QueryRow(ctx, `SELECT id, status, kind, release_id FROM actions
		WHERE id = $1 AND device_id = $2 FOR UPDATE`, id, c.dev.ID).Scan(&a.ID, &a.Status, &a.Kind, &a.ReleaseID)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, errf(http.StatusBadRequest, "no such deployment")
	}
	return a, err
}

// status applies a status message. ended says that the state ends the
// deployment and is to be acknowledged, also when it is a repeat.
func (c *nativeConn) status(ctx context.Context, tx pgx.Tx, m msgIn) (ended bool, err error) {
	// The update state is said in hello only, and the device changes it
	// without a new hello: it is installed after an installation, and
	// the device resets it when the end of a deployment is acknowledged.
	if us := ustateAfter[m.State]; us != "" {
		if _, err := tx.Exec(ctx, `UPDATE devices SET ustate = $2 WHERE id = $1 AND ustate <> ''`,
			c.dev.ID, us); err != nil {
			return false, err
		}
	}
	act, err := c.nativeAction(ctx, tx, m.Deployment)
	if err != nil {
		// A device says after its restart how the deployment ended
		// whose number it kept. If that one is not there, or not
		// this device's, nothing changes; the device is told that it
		// was heard, or it would say it for ever.
		var he *httpError
		if errors.As(err, &he) && endStates[m.State] {
			return true, nil
		}
		return false, err
	}
	details := m.Messages
	if len(details) > maxDetails {
		details = details[:maxDetails]
	}
	for i := range details {
		details[i] = cleanText(details[i], maxDetailBytes)
	}
	var cnt, of *int
	if m.Progress != nil && *m.Progress >= 0 && *m.Progress <= 100 {
		hundred := 100
		cnt, of = m.Progress, &hundred
	}

	status, finished := act.Status, "none"
	switch m.State {
	case "received":
		if status == "pending" {
			status = "retrieved"
		}
	case "downloading", "installing", "installed":
		if status != "canceling" {
			status = "running"
		}
	case "success":
		ended, status, finished = true, "finished", "success"
	case "failure":
		ended, status, finished = true, "error", "failure"
	case "canceled":
		ended, status = true, "canceled"
	case "rejected":
		// The device goes on with the update; this ends the cancel, not
		// the deployment, but it is acknowledged like an end.
		ended = true
		if status == "canceling" {
			status = "running"
			details = append(details, "Device rejected the cancel request.")
		}
	default:
		return false, errf(http.StatusBadRequest, "unknown state")
	}
	if !isActive(act.Status) {
		// Closed already: a repeat after a lost ack, or too late.
		return ended, nil
	}

	if isActive(status) {
		// Keep the history of a chatty device bounded.
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM action_status WHERE action_id = $1`, act.ID).Scan(&n); err != nil {
			return false, err
		}
		if n >= maxStatusPerAct {
			_, err := tx.Exec(ctx, `UPDATE actions SET status = $2, updated_at = now() WHERE id = $1`, act.ID, status)
			return ended, err
		}
	}
	if err := store.SetActionStatus(ctx, tx, c.tenant.ID, act.ID, status, "device",
		m.State, finished, cnt, of, details); err != nil {
		return false, err
	}
	// The last steps of the progress can be lost between the installer
	// and this message: installed is all of it. So is success, which a
	// device that restarted at once sends without having said installed.
	if m.State == "installed" || m.State == "success" {
		if _, err := tx.Exec(ctx, `UPDATE actions SET progress = progress || '{"download": 100, "install": 100}'
			WHERE id = $1 AND progress IS NOT NULL`, act.ID); err != nil {
			return false, err
		}
	}
	if isActive(status) {
		return ended, nil
	}
	return true, actionClosed(ctx, tx, c.tenant.ID, c.dev, act, status)
}

// progress keeps how far the device is with a deployment that is open:
// the latest values only, and no entry in the history.
func (c *nativeConn) progress(ctx context.Context, tx pgx.Tx, m msgIn) error {
	percent := func(p *int) int {
		if p == nil {
			return 0
		}
		return min(max(*p, 0), 100)
	}
	p := map[string]any{"download": percent(m.Download), "install": percent(m.Install)}
	if m.Steps > 0 && m.Steps <= 10000 && m.Step >= 0 && m.Step <= m.Steps {
		p["step"], p["steps"] = m.Step, m.Steps
		if image := cleanText(m.Image, 256); image != "" {
			p["image"] = image
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	// It does not count as a change of the deployment: the times that
	// rollouts and time limits go by stay as they are.
	_, err = tx.Exec(ctx, `UPDATE actions SET progress = $3::jsonb WHERE id = $1 AND device_id = $2
		AND status IN `+store.ActiveStatuses, m.Deployment, c.dev.ID, string(raw))
	return err
}

// log adds a piece of the device's log to a deployment.
func (c *nativeConn) log(ctx context.Context, tx pgx.Tx, m msgIn) error {
	if _, err := c.nativeAction(ctx, tx, m.Deployment); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO action_logs (action_id, tenant_id, log) VALUES ($1, $2, left($3, $4))
		ON CONFLICT (action_id) DO UPDATE SET log = left(action_logs.log || EXCLUDED.log, $4)`,
		m.Deployment, c.tenant.ID, cleanText(m.Text, nativeMaxMessage), nativeMaxLog)
	return err
}
