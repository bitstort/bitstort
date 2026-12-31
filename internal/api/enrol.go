// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Enrolment with a device key, over the native protocol only. The device
// holds an ECDSA key, on P-256 or P-384, and proves it by signing a value the server
// chose. A key the tenant does not know waits as pending until somebody
// accepts or rejects it; a key can also be made known before the device
// connects. docs/native-protocol.rst is the contract.

const (
	enrolProofPrefix = "bitstort-enrol-v1"
	rekeyProofPrefix = "bitstort-rekey-v1"
	// Pending keys a tenant keeps. Anybody who reaches the server can
	// ask, so the number is bounded.
	maxPendingEnrolments = 1000
	// A pending key that was not seen for so long is forgotten.
	pendingEnrolmentAge = 30 * 24 * time.Hour

	closePending  = websocket.StatusCode(4003)
	closeRejected = websocket.StatusCode(4004)
)

// deviceKey is a device's public key.
type deviceKey struct {
	pub         *ecdsa.PublicKey
	der         []byte
	fingerprint string
}

// parseDeviceKey reads a public key: PEM, or DER in base64. ECDSA on P-256
// and on P-384 is taken; the key says itself which one it is.
func parseDeviceKey(text string) (deviceKey, error) {
	var k deviceKey
	bad := errf(http.StatusBadRequest, "the key must be an ECDSA public key on P-256 or P-384, PEM or DER in base64")
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "-----") {
		block, _ := pem.Decode([]byte(text))
		if block == nil || block.Type != "PUBLIC KEY" {
			return k, bad
		}
		k.der = block.Bytes
	} else {
		der, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return k, bad
		}
		k.der = der
	}
	parsed, err := x509.ParsePKIXPublicKey(k.der)
	if err != nil {
		return k, bad
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || (pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384()) {
		return k, bad
	}
	// The stored form is the canonical one, whatever was sent.
	if k.der, err = x509.MarshalPKIXPublicKey(pub); err != nil {
		return k, bad
	}
	sum := sha256.Sum256(k.der)
	k.pub, k.fingerprint = pub, hex.EncodeToString(sum[:])
	return k, nil
}

// proves checks a signature, ASN.1 DER in base64, over the lines given.
// The hash goes with the curve: SHA-256 for P-256, SHA-384 for P-384.
func (k deviceKey) proves(signature string, lines ...string) bool {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	signed := []byte(strings.Join(lines, "\n"))
	if k.pub.Curve == elliptic.P384() {
		sum := sha512.Sum384(signed)
		return ecdsa.VerifyASN1(k.pub, sum[:], sig)
	}
	sum := sha256.Sum256(signed)
	return ecdsa.VerifyASN1(k.pub, sum[:], sig)
}

// ensureDevice finds the device of a controller id, or registers it.
func (s *Server) ensureDevice(ctx context.Context, tx pgx.Tx, tenant store.Tenant, cid string) (ddiDevice, bool, error) {
	dev := ddiDevice{ControllerID: cid}
	var disabled bool
	err := tx.QueryRow(ctx, `SELECT id, request_attributes, disabled FROM devices WHERE controller_id = $1`,
		cid).Scan(&dev.ID, &dev.RequestAttributes, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return dev, false, s.registerDevice(ctx, tx, tenant, &dev)
	}
	return dev, disabled, err
}

// acceptEnrolment makes a key the accepted one of its controller id; a key
// accepted before is rejected. The device is registered if it is new.
func (s *Server) acceptEnrolment(ctx context.Context, tx pgx.Tx, tenant store.Tenant, id int64, cid, actor string) (ddiDevice, bool, error) {
	if _, err := tx.Exec(ctx, `UPDATE enrolments SET status = 'rejected', decided_at = now(), decided_by = $3
		WHERE controller_id = $1 AND status = 'accepted' AND id <> $2`, cid, id, actor); err != nil {
		return ddiDevice{}, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE enrolments SET status = 'accepted', decided_at = now(), decided_by = $2
		WHERE id = $1`, id, actor); err != nil {
		return ddiDevice{}, false, err
	}
	return s.ensureDevice(ctx, tx, tenant, cid)
}

// enrolDecision is what a proven key gets.
type enrolDecision struct {
	dev       ddiDevice
	enrolment int64
	code      websocket.StatusCode // not 0: close with it
	reason    string
}

// decideEnrolment looks up a proven key of a controller id.
func (s *Server) decideEnrolment(ctx context.Context, tx pgx.Tx, tenant store.Tenant, cid string, key deviceKey,
	address string) (enrolDecision, error) {
	var d enrolDecision
	var status string
	err := tx.QueryRow(ctx, `SELECT id, status FROM enrolments WHERE controller_id = $1 AND fingerprint = $2
		FOR UPDATE`, cid, key.fingerprint).Scan(&d.enrolment, &status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		d.code, d.reason = closePending, "the key waits to be accepted"
		var pending int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM enrolments WHERE status = 'pending'`).Scan(&pending); err != nil {
			return d, err
		}
		if pending >= maxPendingEnrolments {
			return d, nil
		}
		tag, err := tx.Exec(ctx, `INSERT INTO enrolments (tenant_id, controller_id, public_key, fingerprint, status,
			last_seen, address) VALUES ($1, $2, $3, $4, 'pending', now(), $5)
			ON CONFLICT (tenant_id, controller_id, fingerprint) DO NOTHING`,
			tenant.ID, cid, key.der, key.fingerprint, address)
		if err != nil || tag.RowsAffected() == 0 {
			return d, err
		}
		return d, store.Audit(ctx, tx, tenant.ID, "device:"+cid, "enrolment.requested",
			map[string]any{"fingerprint": key.fingerprint, "address": address})
	case err != nil:
		return d, err
	}
	if _, err := tx.Exec(ctx, `UPDATE enrolments SET last_seen = now(), address = $2 WHERE id = $1`,
		d.enrolment, address); err != nil {
		return d, err
	}
	var disabled bool
	switch status {
	case "pending":
		d.code, d.reason = closePending, "the key waits to be accepted"
		return d, nil
	case "rejected":
		d.code, d.reason = closeRejected, "the key was rejected"
		return d, nil
	case "preauthorized":
		if d.dev, disabled, err = s.acceptEnrolment(ctx, tx, tenant, d.enrolment, cid, "preauthorized"); err != nil {
			return d, err
		}
		if err := store.Audit(ctx, tx, tenant.ID, "device:"+cid, "enrolment.accepted",
			map[string]any{"fingerprint": key.fingerprint, "preauthorized": true}); err != nil {
			return d, err
		}
	default: // accepted
		if d.dev, disabled, err = s.ensureDevice(ctx, tx, tenant, cid); err != nil {
			return d, err
		}
	}
	if disabled {
		d.code, d.reason = closeRevoked, "device is disabled"
		return d, nil
	}
	_, err = tx.Exec(ctx, `UPDATE devices SET last_poll = now(), address = $2 WHERE id = $1`, d.dev.ID, address)
	return d, err
}

// nativeEnrol serves a connection of a device that authenticates with its
// key: hello with the key, challenge, proof, and then the decision.
func (s *Server) nativeEnrol(w http.ResponseWriter, r *http.Request, tenant store.Tenant) {
	cid := r.PathValue("cid")
	if !tenant.AuthDeviceKey {
		s.writeError(w, r, errf(http.StatusUnauthorized, "not authorized"))
		return
	}
	if !controllerIDRE.MatchString(cid) {
		s.writeError(w, r, errf(http.StatusBadRequest, "invalid controller id"))
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{nativeSubprotocol}})
	if err != nil {
		return // Accept has answered
	}
	defer ws.CloseNow()
	ws.SetReadLimit(nativeMaxMessage)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := &nativeConn{s: s, ws: ws, tenant: tenant, wake: make(chan struct{}, 1), tenantPath: r.PathValue("tenant"),
		base: s.baseURL(r) + "/" + url.PathEscape(r.PathValue("tenant")) + "/controller/v1/" + url.PathEscape(cid)}

	// Nobody is known yet: the whole exchange has one short time limit.
	stepCtx, stop := context.WithTimeout(ctx, nativeHelloWait)
	defer stop()
	hello, err := c.read(stepCtx)
	if err != nil || hello.Type != "hello" {
		ws.Close(closeProtocol, "hello expected first")
		return
	}
	key, err := parseDeviceKey(hello.Key)
	if err != nil || hello.Key == "" {
		ws.Close(closeProtocol, "hello without a usable key")
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		ws.Close(websocket.StatusInternalError, "internal error")
		return
	}
	c.nonce = base64.StdEncoding.EncodeToString(raw)
	if c.write(stepCtx, map[string]any{"type": "challenge", "nonce": c.nonce}) != nil {
		return
	}
	proof, err := c.read(stepCtx)
	if err != nil || proof.Type != "proof" ||
		!key.proves(proof.Signature, enrolProofPrefix, c.tenantPath, cid, c.nonce) {
		ws.Close(closeProtocol, "no proof for the key")
		return
	}

	var d enrolDecision
	err = s.Store.InTenant(ctx, tenant.ID, func(tx pgx.Tx) error {
		d, err = s.decideEnrolment(ctx, tx, tenant, cid, key, s.clientAddress(r))
		return err
	})
	if err != nil {
		code, reason := c.failed("enrolment", err)
		ws.Close(code, reason)
		return
	}
	if d.code != 0 {
		ws.Close(d.code, d.reason)
		return
	}
	c.dev, c.enrolment = d.dev, d.enrolment
	code, reason := c.run(ctx, &hello)
	ws.Close(code, reason)
}

// rekey replaces the key of a device that is connected with its key. The
// new key signs the value of this connection's challenge.
func (c *nativeConn) rekey(ctx context.Context, tx pgx.Tx, m msgIn) (string, error) {
	if c.enrolment == 0 {
		return "", errf(http.StatusBadRequest, "rekey needs a connection made with a device key")
	}
	key, err := parseDeviceKey(m.Key)
	if err != nil || m.Key == "" {
		return "", errf(http.StatusBadRequest, "rekey without a usable key")
	}
	cid := c.dev.ControllerID
	if !key.proves(m.Signature, rekeyProofPrefix, c.tenantPath, cid, c.nonce) {
		return "", errf(http.StatusBadRequest, "no proof for the new key")
	}
	var id int64
	var status string
	err = tx.QueryRow(ctx, `SELECT id, status FROM enrolments WHERE controller_id = $1 AND fingerprint = $2
		FOR UPDATE`, cid, key.fingerprint).Scan(&id, &status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if err := tx.QueryRow(ctx, `INSERT INTO enrolments (tenant_id, controller_id, public_key, fingerprint,
			status, last_seen) VALUES ($1, $2, $3, $4, 'pending', now()) RETURNING id`,
			c.tenant.ID, cid, key.der, key.fingerprint).Scan(&id); err != nil {
			return "", err
		}
	case err != nil:
		return "", err
	case id == c.enrolment:
		return key.fingerprint, nil // a repeat
	case status == "rejected":
		return "", errf(http.StatusBadRequest, "the new key was rejected before")
	}
	actor := "device:" + cid
	if _, _, err := c.s.acceptEnrolment(ctx, tx, c.tenant, id, cid, actor); err != nil {
		return "", err
	}
	c.enrolment = id
	return key.fingerprint, store.Audit(ctx, tx, c.tenant.ID, actor, "enrolment.rotated",
		map[string]any{"fingerprint": key.fingerprint})
}

// Management

func (s *Server) registerEnrolments(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/enrolments", s.mgmt(s.listEnrolments))
	mux.HandleFunc("POST "+t+"/enrolments", s.mgmt(s.preauthorizeEnrolment))
	mux.HandleFunc("POST "+t+"/enrolments/{enrolment}/accept", s.mgmt(s.acceptEnrolmentByUser))
	mux.HandleFunc("POST "+t+"/enrolments/{enrolment}/reject", s.mgmt(s.rejectEnrolmentByUser))
	mux.HandleFunc("DELETE "+t+"/enrolments/{enrolment}", s.mgmt(s.deleteEnrolment))
}

const enrolmentSelect = `SELECT e.id, e.controller_id, e.public_key, e.fingerprint, e.status, e.created_at,
	e.last_seen, e.address, e.decided_at, e.decided_by,
	EXISTS (SELECT 1 FROM devices d WHERE d.controller_id = e.controller_id) FROM enrolments e`

func scanEnrolment(row pgx.Row) (map[string]any, error) {
	var id int64
	var cid, fingerprint, status, address, decidedBy string
	var der []byte
	var created time.Time
	var lastSeen, decidedAt *time.Time
	var known bool
	if err := row.Scan(&id, &cid, &der, &fingerprint, &status, &created, &lastSeen, &address, &decidedAt,
		&decidedBy, &known); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return map[string]any{"id": id, "controller_id": cid, "fingerprint": fingerprint, "status": status,
		"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"created_at": created, "last_seen": lastSeen, "address": address, "decided_at": decidedAt,
		"decided_by":   decidedBy,
		"device_known": known}, nil
}

// listEnrolments lists the keys, all or those with the status in ?status=.
func (s *Server) listEnrolments(m *mgmtCtx) (int, any, error) {
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	query, args := enrolmentSelect+` WHERE true`, []any{}
	if status := m.r.URL.Query().Get("status"); status != "" {
		args = append(args, status)
		query += fmt.Sprintf(` AND e.status = $%d`, len(args))
	}
	// ?q= leaves the keys with that text in the device's id or in the
	// fingerprint.
	if text := strings.TrimSpace(m.r.URL.Query().Get("q")); text != "" {
		args = append(args, likePattern(text))
		query += fmt.Sprintf(` AND (e.controller_id ILIKE $%[1]d OR e.fingerprint ILIKE $%[1]d)`, len(args))
	}
	if err := m.count(query, args...); err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), query+fmt.Sprintf(` ORDER BY (e.status = 'pending') DESC, e.controller_id, e.id
		LIMIT %d OFFSET %d`, limit, offset), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		e, err := scanEnrolment(rows)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, e)
	}
	return http.StatusOK, out, rows.Err()
}

// preauthorizeEnrolment makes a key known before its device connects: the
// device is accepted at its first connection.
func (s *Server) preauthorizeEnrolment(m *mgmtCtx) (int, any, error) {
	var in struct {
		ControllerID string `json:"controller_id"`
		PublicKey    string `json:"public_key"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if !controllerIDRE.MatchString(in.ControllerID) {
		return 0, nil, errf(http.StatusBadRequest,
			"controller_id must be 1 to 128 characters of A-Z a-z 0-9 _ . : @ -")
	}
	key, err := parseDeviceKey(in.PublicKey)
	if err != nil {
		return 0, nil, err
	}
	var id int64
	err = m.tx.QueryRow(m.ctx(), `INSERT INTO enrolments (tenant_id, controller_id, public_key, fingerprint,
		status, decided_at, decided_by) VALUES ($1, $2, $3, $4, 'preauthorized', now(), $5)
		ON CONFLICT (tenant_id, controller_id, fingerprint) DO NOTHING RETURNING id`,
		m.tenant.ID, in.ControllerID, key.der, key.fingerprint, m.caller.actor()).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, errf(http.StatusConflict, "this key is known for the device already")
	}
	if err != nil {
		return 0, nil, err
	}
	if err := m.audit("enrolment.preauthorized", map[string]any{"device": in.ControllerID,
		"fingerprint": key.fingerprint}); err != nil {
		return 0, nil, err
	}
	e, err := scanEnrolment(m.tx.QueryRow(m.ctx(), enrolmentSelect+` WHERE e.id = $1`, id))
	return http.StatusCreated, e, err
}

// lockEnrolment loads the key named in the URL.
func (m *mgmtCtx) lockEnrolment() (id int64, cid, fingerprint, status string, err error) {
	id, err = strconv.ParseInt(m.r.PathValue("enrolment"), 10, 64)
	if err != nil {
		return 0, "", "", "", store.ErrNotFound
	}
	err = m.tx.QueryRow(m.ctx(), `SELECT controller_id, fingerprint, status FROM enrolments WHERE id = $1
		FOR UPDATE`, id).Scan(&cid, &fingerprint, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		err = store.ErrNotFound
	}
	return
}

// kickDevice makes the connection of a device look whether the device is
// still welcome.
func kickDevice(ctx context.Context, tx pgx.Tx, cid string) error {
	_, err := tx.Exec(ctx, `SELECT pg_notify('bitstort_device', id::text) FROM devices WHERE controller_id = $1`, cid)
	return err
}

func (s *Server) acceptEnrolmentByUser(m *mgmtCtx) (int, any, error) {
	return s.decideEnrolmentByUser(m, true)
}

func (s *Server) rejectEnrolmentByUser(m *mgmtCtx) (int, any, error) {
	return s.decideEnrolmentByUser(m, false)
}

// decideEnrolmentByUser accepts or rejects a key. Accepting registers the
// device if it is new and rejects a key the device had before; rejecting
// an accepted key ends the device's connection.
func (s *Server) decideEnrolmentByUser(m *mgmtCtx, accept bool) (int, any, error) {
	id, cid, fingerprint, status, err := m.lockEnrolment()
	if err != nil {
		return 0, nil, err
	}
	switch {
	case accept && status != "accepted":
		if _, _, err := s.acceptEnrolment(m.ctx(), m.tx, m.tenant, id, cid, m.caller.actor()); err != nil {
			return 0, nil, err
		}
		if err := m.audit("enrolment.accepted", map[string]any{"device": cid, "fingerprint": fingerprint}); err != nil {
			return 0, nil, err
		}
	case !accept && status != "rejected":
		if _, err := m.tx.Exec(m.ctx(), `UPDATE enrolments SET status = 'rejected', decided_at = now(),
			decided_by = $2 WHERE id = $1`, id, m.caller.actor()); err != nil {
			return 0, nil, err
		}
		if err := m.audit("enrolment.rejected", map[string]any{"device": cid, "fingerprint": fingerprint}); err != nil {
			return 0, nil, err
		}
	}
	// Another key of the device may have lost its place, or this one.
	if err := kickDevice(m.ctx(), m.tx, cid); err != nil {
		return 0, nil, err
	}
	e, err := scanEnrolment(m.tx.QueryRow(m.ctx(), enrolmentSelect+` WHERE e.id = $1`, id))
	return http.StatusOK, e, err
}

// deleteEnrolment forgets a key. A device that comes with it again waits
// as pending again.
func (s *Server) deleteEnrolment(m *mgmtCtx) (int, any, error) {
	id, cid, fingerprint, _, err := m.lockEnrolment()
	if err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `DELETE FROM enrolments WHERE id = $1`, id); err != nil {
		return 0, nil, err
	}
	if err := kickDevice(m.ctx(), m.tx, cid); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("enrolment.deleted", map[string]any{"device": cid,
		"fingerprint": fingerprint})
}
