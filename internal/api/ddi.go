// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// The device API. It follows the hawkBit Direct Device Integration API as
// far as SWUpdate's suricatta hawkBit backend uses it; docs/ddi-contract.rst
// is the description.

const (
	maxFeedbackBody   = 256 << 10
	maxConfigDataBody = 64 << 10
	maxDetails        = 50
	maxDetailBytes    = 1024
	maxStatusPerAct   = 1000
	maxAttributes     = 100
	maxAttrKeyBytes   = 128
	maxAttrValueBytes = 512
)

var controllerIDRE = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,128}$`)

func (s *Server) registerDDI(mux *http.ServeMux) {
	const base = "/{tenant}/controller/v1/{cid}"
	mux.HandleFunc("GET "+base, s.ddi(s.ddiPoll))
	mux.HandleFunc("GET "+base+"/deploymentBase/{action}", s.ddi(s.ddiDeployment))
	mux.HandleFunc("POST "+base+"/deploymentBase/{action}/feedback", s.ddi(s.ddiDeploymentFeedback))
	mux.HandleFunc("GET "+base+"/cancelAction/{action}", s.ddi(s.ddiCancel))
	mux.HandleFunc("POST "+base+"/cancelAction/{action}/feedback", s.ddi(s.ddiCancelFeedback))
	mux.HandleFunc("PUT "+base+"/configData", s.ddi(s.ddiConfigData))
	mux.HandleFunc("GET "+base+"/softwaremodules/{release}/artifacts/{file}", s.ddiDownload)
}

type ddiDevice struct {
	ID                int64
	ControllerID      string
	RequestAttributes bool
}

// ddiCtx is one authenticated device request inside its tenant's
// transaction.
type ddiCtx struct {
	w      http.ResponseWriter
	r      *http.Request
	tx     pgx.Tx
	tenant store.Tenant
	dev    ddiDevice
}

func (c *ddiCtx) ctx() context.Context { return c.r.Context() }

// selfURL is the device's base address, built with the tenant name as the
// device wrote it.
func (s *Server) selfURL(r *http.Request) string {
	return s.baseURL(r) + "/" + url.PathEscape(r.PathValue("tenant")) +
		"/controller/v1/" + url.PathEscape(r.PathValue("cid"))
}

// ddiTenant finds the tenant of a device request.
func (s *Server) ddiTenant(r *http.Request) (store.Tenant, error) {
	tenant, err := s.Store.TenantByName(r.Context(), r.PathValue("tenant"))
	if errors.Is(err, store.ErrNotFound) {
		// The same answer as for a wrong token: an unknown tenant is not
		// told apart from a known one.
		return tenant, errf(http.StatusUnauthorized, "not authorized")
	}
	if err != nil {
		return tenant, err
	}
	if tenant.Status != "active" {
		return tenant, errf(http.StatusForbidden, "tenant is suspended")
	}
	return tenant, nil
}

// ddi wraps a device handler: it finds the tenant, opens the tenant's
// transaction, authenticates the device and writes the answer after the
// transaction is committed.
func (s *Server) ddi(fn func(c *ddiCtx) (int, any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, err := s.ddiTenant(r)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		var code int
		var body any
		err = s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error {
			dev, err := s.authenticateDevice(r, tx, tenant, true)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE devices SET protocol = 'ddi'
				WHERE id = $1 AND protocol <> 'ddi'`, dev.ID); err != nil {
				return err
			}
			code, body, err = fn(&ddiCtx{w: w, r: r, tx: tx, tenant: tenant, dev: dev})
			return err
		})
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		writeJSON(w, code, body)
	}
}

// authenticateDevice checks the device's token or certificate. With a valid
// gateway token or certificate an unknown device is registered when
// register is set. Every failed check gives the same answer.
func (s *Server) authenticateDevice(r *http.Request, tx pgx.Tx, tenant store.Tenant, register bool) (ddiDevice, error) {
	ctx := r.Context()
	denied := errf(http.StatusUnauthorized, "not authorized")
	dev := ddiDevice{ControllerID: r.PathValue("cid")}
	if !controllerIDRE.MatchString(dev.ControllerID) {
		return dev, errf(http.StatusBadRequest, "invalid controller id")
	}
	var tokenHash []byte
	var disabled bool
	err := tx.QueryRow(ctx, `SELECT id, token_hash, request_attributes, disabled FROM devices
		WHERE controller_id = $1`, dev.ControllerID).Scan(&dev.ID, &tokenHash, &dev.RequestAttributes, &disabled)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return dev, err
	}

	scheme, credentials := authorization(r)
	switch scheme {
	case "TargetToken":
		if !tenant.AuthTargetToken || !found || !tokenMatches(credentials, tokenHash) {
			return dev, denied
		}
	case "GatewayToken":
		if !tenant.AuthGatewayToken || !tokenMatches(credentials, tenant.GatewayTokenHash) {
			return dev, denied
		}
	case "":
		// No token: a client certificate.
		if !tenant.AuthCertificate {
			return dev, denied
		}
		ok, err := s.verifyDeviceCertificate(ctx, tx, r, dev.ControllerID)
		if err != nil {
			return dev, err
		}
		if !ok {
			return dev, denied
		}
	default:
		return dev, denied
	}
	if disabled {
		return dev, errf(http.StatusForbidden, "device is disabled")
	}
	if !found {
		// Known by the tenant's gateway token or by a certificate of one
		// of its authorities, but new to the server.
		if !register {
			return dev, denied
		}
		if err := s.registerDevice(ctx, tx, tenant, &dev); err != nil {
			return dev, err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE devices SET last_poll = now(), address = $2 WHERE id = $1`,
		dev.ID, s.clientAddress(r))
	return dev, err
}

func (s *Server) registerDevice(ctx context.Context, tx pgx.Tx, tenant store.Tenant, dev *ddiDevice) error {
	if tenant.MaxDevices != nil {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&n); err != nil {
			return err
		}
		if n >= *tenant.MaxDevices {
			return errf(http.StatusForbidden, "device quota of the tenant is reached")
		}
	}
	// Two first polls of the same device may race.
	if _, err := tx.Exec(ctx, `INSERT INTO devices (tenant_id, controller_id) VALUES ($1, $2)
		ON CONFLICT (tenant_id, controller_id) DO NOTHING`, tenant.ID, dev.ControllerID); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT id, request_attributes FROM devices WHERE controller_id = $1`,
		dev.ControllerID).Scan(&dev.ID, &dev.RequestAttributes); err != nil {
		return err
	}
	return store.Audit(ctx, tx, tenant.ID, "device:"+dev.ControllerID, "device.registered", nil)
}

type ddiAction struct {
	ID        int64
	Status    string
	Kind      string
	ReleaseID int64
	// Window is the maintenance window of the action as JSON, if any.
	Window []byte
}

// currentAction is the action the device has to deal with next: the oldest
// one that is not closed. A retry that still waits is not offered, and
// neither is a deployment whose maintenance window is closed, nor one for
// which there is no place yet under a limit on concurrent updates.
func (s *Server) currentAction(ctx context.Context, tx pgx.Tx, tenantID, deviceID int64) (ddiAction, bool, error) {
	var a ddiAction
	err := tx.QueryRow(ctx, `SELECT id, status, kind, release_id, maintenance_window FROM actions
		WHERE device_id = $1 AND status IN `+store.ActiveStatuses+`
		AND (not_before IS NULL OR not_before <= now()) ORDER BY id LIMIT 1`,
		deviceID).Scan(&a.ID, &a.Status, &a.Kind, &a.ReleaseID, &a.Window)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, false, nil
	}
	if err != nil {
		return a, false, err
	}
	if held(a.Status, storedWindow(a.Window), time.Now()) {
		return a, false, nil
	}
	if a.Status == "pending" {
		if ok, err := s.admit(ctx, tx, tenantID, a.ID); err != nil || !ok {
			return a, false, err
		}
	}
	return a, true, nil
}

// deviceAction loads the action named in the URL if it belongs to the
// device.
func deviceAction(c *ddiCtx) (ddiAction, error) {
	var a ddiAction
	id, err := strconv.ParseInt(c.r.PathValue("action"), 10, 64)
	if err != nil {
		return a, errf(http.StatusNotFound, "no such action")
	}
	err = c.tx.QueryRow(c.ctx(), `SELECT id, status, kind, release_id, maintenance_window FROM actions
		WHERE id = $1 AND device_id = $2 FOR UPDATE`, id, c.dev.ID).
		Scan(&a.ID, &a.Status, &a.Kind, &a.ReleaseID, &a.Window)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, errf(http.StatusNotFound, "no such action")
	}
	return a, err
}

func isActive(status string) bool {
	switch status {
	case "pending", "retrieved", "running", "canceling":
		return true
	}
	return false
}

type link struct {
	Href string `json:"href"`
}

func pollingSleep(seconds int) string {
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
}

func (s *Server) ddiPoll(c *ddiCtx) (int, any, error) {
	self := s.selfURL(c.r)
	links := map[string]link{}
	act, ok, err := s.currentAction(c.ctx(), c.tx, c.tenant.ID, c.dev.ID)
	if err != nil {
		return 0, nil, err
	}
	if ok {
		id := strconv.FormatInt(act.ID, 10)
		if act.Status == "canceling" {
			links["cancelAction"] = link{self + "/cancelAction/" + id}
		} else {
			links["deploymentBase"] = link{self + "/deploymentBase/" + id}
		}
	}
	if c.dev.RequestAttributes {
		links["configData"] = link{self + "/configData"}
	}
	body := map[string]any{
		"config": map[string]any{
			"polling": map[string]string{"sleep": pollingSleep(c.tenant.PollingSeconds)},
		},
	}
	if len(links) > 0 {
		body["_links"] = links
	}
	return http.StatusOK, body, nil
}

func (s *Server) ddiDeployment(c *ddiCtx) (int, any, error) {
	act, err := deviceAction(c)
	if err != nil {
		return 0, nil, err
	}
	if held(act.Status, storedWindow(act.Window), time.Now()) {
		return 0, nil, errf(http.StatusNotFound, "no such action")
	}
	if !isActive(act.Status) {
		return 0, nil, errf(http.StatusNotFound, "no such action")
	}
	// The device reads the deployment again at every poll and during the
	// download; only the first time changes the state.
	if act.Status == "pending" {
		// A device that asks without having been offered the deployment
		// needs a place like any other.
		if ok, err := s.admit(c.ctx(), c.tx, c.tenant.ID, act.ID); err != nil {
			return 0, nil, err
		} else if !ok {
			return 0, nil, errf(http.StatusNotFound, "no such action")
		}
		if err := store.SetActionStatus(c.ctx(), c.tx, c.tenant.ID, act.ID, "retrieved", "server",
			"", "", nil, nil, []string{"Device retrieved the deployment."}); err != nil {
			return 0, nil, err
		}
	}

	var name, version string
	if err := c.tx.QueryRow(c.ctx(), `SELECT name, version FROM releases WHERE id = $1`,
		act.ReleaseID).Scan(&name, &version); err != nil {
		return 0, nil, err
	}
	rows, err := c.tx.Query(c.ctx(), `SELECT filename, size, sha1, md5, sha256 FROM artifacts
		WHERE release_id = $1 ORDER BY kind, filename`, act.ReleaseID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()

	self := s.selfURL(c.r)
	// SWUpdate takes "download" when it is built with TLS and falls back
	// to "download-http"; without TLS it wants "download-http".
	rel, relMD5 := "download-http", "md5sum-http"
	if strings.HasPrefix(self, "https://") {
		rel, relMD5 = "download", "md5sum"
	}
	expires := time.Now().Add(s.Cfg.DownloadURLTTL).Unix()
	artifacts := []map[string]any{}
	for rows.Next() {
		var filename, sha1, md5, sha256 string
		var size int64
		if err := rows.Scan(&filename, &size, &sha1, &md5, &sha256); err != nil {
			return 0, nil, err
		}
		query := "?e=" + strconv.FormatInt(expires, 10) + "&s=" +
			s.signDownload(c.tenant.ID, c.dev.ControllerID, act.ReleaseID, filename, expires)
		href := self + "/softwaremodules/" + strconv.FormatInt(act.ReleaseID, 10) +
			"/artifacts/" + url.PathEscape(filename)
		artifacts = append(artifacts, map[string]any{
			"filename": filename,
			"size":     size,
			"hashes":   map[string]string{"sha1": sha1, "md5": md5, "sha256": sha256},
			"_links": map[string]link{
				rel:    {href + query},
				relMD5: {href + ".MD5SUM" + query},
			},
		})
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}

	handling := "forced"
	if act.Kind == "soft" {
		handling = "attempt"
	}
	return http.StatusOK, map[string]any{
		"id": strconv.FormatInt(act.ID, 10),
		"deployment": map[string]any{
			"download": handling,
			"update":   handling,
			"chunks": []map[string]any{{
				"part":      "os",
				"name":      name,
				"version":   version,
				"artifacts": artifacts,
			}},
		},
	}, nil
}

// feedback is the body of a deployment or cancel feedback.
type feedback struct {
	Status *struct {
		Execution string `json:"execution"`
		Result    *struct {
			Finished string `json:"finished"`
			Progress *struct {
				Cnt *int `json:"cnt"`
				Of  *int `json:"of"`
			} `json:"progress"`
		} `json:"result"`
		Details []string `json:"details"`
	} `json:"status"`
}

var (
	executionValues = map[string]bool{"closed": true, "proceeding": true, "canceled": true,
		"scheduled": true, "rejected": true, "resumed": true, "downloaded": true, "download": true}
	finishedValues = map[string]bool{"success": true, "failure": true, "none": true}
)

func (c *ddiCtx) readFeedback() (execution, finished string, cnt, of *int, details []string, err error) {
	var fb feedback
	if err = readJSON(c.w, c.r, maxFeedbackBody, &fb); err != nil {
		return
	}
	if fb.Status == nil || fb.Status.Result == nil ||
		!executionValues[fb.Status.Execution] || !finishedValues[fb.Status.Result.Finished] {
		err = errf(http.StatusBadRequest, "feedback needs status.execution and status.result.finished with valid values")
		return
	}
	if p := fb.Status.Result.Progress; p != nil {
		cnt, of = p.Cnt, p.Of
	}
	details = fb.Status.Details
	if len(details) > maxDetails {
		details = details[:maxDetails]
	}
	for i := range details {
		details[i] = cleanText(details[i], maxDetailBytes)
	}
	return fb.Status.Execution, fb.Status.Result.Finished, cnt, of, details, nil
}

// cleanText makes device-supplied text storable: valid UTF-8, no NUL
// (Postgres refuses it in JSON), at most max bytes.
func cleanText(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "")
}

func (s *Server) ddiDeploymentFeedback(c *ddiCtx) (int, any, error) {
	execution, finished, cnt, of, details, err := c.readFeedback()
	if err != nil {
		return 0, nil, err
	}
	act, err := deviceAction(c)
	if err != nil {
		return 0, nil, err
	}
	if !isActive(act.Status) {
		return 0, nil, errf(http.StatusGone, "action is closed")
	}

	status := act.Status
	switch execution {
	case "closed":
		status = "finished"
		if finished == "failure" {
			status = "error"
		}
	case "canceled":
		status = "canceled"
	default:
		// Progress. A cancel request stays pending until the device
		// answers it.
		if status != "canceling" {
			status = "running"
		}
	}

	if isActive(status) {
		// Keep the history of a chatty device bounded.
		var n int
		if err := c.tx.QueryRow(c.ctx(), `SELECT count(*) FROM action_status WHERE action_id = $1`,
			act.ID).Scan(&n); err != nil {
			return 0, nil, err
		}
		if n >= maxStatusPerAct {
			_, err := c.tx.Exec(c.ctx(), `UPDATE actions SET status = $2, updated_at = now() WHERE id = $1`,
				act.ID, status)
			return http.StatusOK, nil, err
		}
	}
	if err := store.SetActionStatus(c.ctx(), c.tx, c.tenant.ID, act.ID, status, "device",
		execution, finished, cnt, of, details); err != nil {
		return 0, nil, err
	}
	if isActive(status) {
		return http.StatusOK, nil, nil
	}

	return http.StatusOK, nil, actionClosed(c.ctx(), c.tx, c.tenant.ID, c.dev, act, status)
}

// actionClosed notes what follows from the end of an action. What the
// device runs may have changed, so it is asked for its attributes again.
func actionClosed(ctx context.Context, tx pgx.Tx, tenantID int64, dev ddiDevice, act ddiAction, status string) error {
	var err error
	if status == "finished" {
		_, err = tx.Exec(ctx, `UPDATE devices SET request_attributes = true,
			installed_release_id = $2 WHERE id = $1`, dev.ID, act.ReleaseID)
	} else {
		_, err = tx.Exec(ctx, `UPDATE devices SET request_attributes = true WHERE id = $1`, dev.ID)
	}
	if err != nil {
		return err
	}
	if err := store.Audit(ctx, tx, tenantID, "device:"+dev.ControllerID, "deployment."+status,
		map[string]any{"deployment": act.ID, "release": act.ReleaseID, "device": dev.ControllerID}); err != nil {
		return err
	}
	if status == "error" {
		_, err = retryFailed(ctx, tx, tenantID, act.ID)
	}
	return err
}

func (s *Server) ddiCancel(c *ddiCtx) (int, any, error) {
	act, err := deviceAction(c)
	if err != nil {
		return 0, nil, err
	}
	if act.Status != "canceling" {
		return 0, nil, errf(http.StatusNotFound, "no such cancel action")
	}
	id := strconv.FormatInt(act.ID, 10)
	return http.StatusOK, map[string]any{
		"id":           id,
		"cancelAction": map[string]string{"stopId": id},
	}, nil
}

func (s *Server) ddiCancelFeedback(c *ddiCtx) (int, any, error) {
	execution, finished, cnt, of, details, err := c.readFeedback()
	if err != nil {
		return 0, nil, err
	}
	act, err := deviceAction(c)
	if err != nil {
		return 0, nil, err
	}
	if !isActive(act.Status) {
		return 0, nil, errf(http.StatusGone, "action is closed")
	}
	if act.Status != "canceling" {
		return 0, nil, errf(http.StatusConflict, "no cancel was requested for this action")
	}

	status := "canceling"
	switch {
	case execution == "canceled", execution == "closed" && finished != "failure":
		status = "canceled"
	case execution == "rejected", execution == "closed":
		// The device goes on with the update.
		status = "running"
		details = append(details, "Device rejected the cancel request.")
	}
	if err := store.SetActionStatus(c.ctx(), c.tx, c.tenant.ID, act.ID, status, "device",
		execution, finished, cnt, of, details); err != nil {
		return 0, nil, err
	}
	if status == "canceled" {
		err = store.Audit(c.ctx(), c.tx, c.tenant.ID, "device:"+c.dev.ControllerID, "deployment.canceled",
			map[string]any{"deployment": act.ID, "release": act.ReleaseID})
	}
	return http.StatusOK, nil, err
}

func (s *Server) ddiConfigData(c *ddiCtx) (int, any, error) {
	var body struct {
		Mode string            `json:"mode"`
		Data map[string]string `json:"data"`
	}
	if err := readJSON(c.w, c.r, maxConfigDataBody, &body); err != nil {
		return 0, nil, err
	}
	data := map[string]string{}
	for k, v := range body.Data {
		if k == "" || len(k) > maxAttrKeyBytes || len(v) > maxAttrValueBytes {
			return 0, nil, errf(http.StatusBadRequest,
				"attribute names are 1 to 128 bytes, values at most 512 bytes")
		}
		data[cleanText(k, maxAttrKeyBytes)] = cleanText(v, maxAttrValueBytes)
	}

	var current map[string]string
	var raw []byte
	if err := c.tx.QueryRow(c.ctx(), `SELECT attributes FROM devices WHERE id = $1 FOR UPDATE`,
		c.dev.ID).Scan(&raw); err != nil {
		return 0, nil, err
	}
	if err := json.Unmarshal(raw, &current); err != nil {
		return 0, nil, err
	}
	switch body.Mode {
	case "", "merge":
		for k, v := range data {
			current[k] = v
		}
	case "replace":
		current = data
	case "remove":
		for k := range data {
			delete(current, k)
		}
	default:
		return 0, nil, errf(http.StatusBadRequest, "mode must be merge, replace or remove")
	}
	if len(current) > maxAttributes {
		return 0, nil, errf(http.StatusForbidden, "too many attributes")
	}
	raw, err := json.Marshal(current)
	if err != nil {
		return 0, nil, err
	}
	_, err = c.tx.Exec(c.ctx(), `UPDATE devices SET attributes = $2, request_attributes = false WHERE id = $1`,
		c.dev.ID, raw)
	return http.StatusOK, nil, err
}

// signDownload makes the signature of a download address. It binds the
// address to one device, one release, one file and an expiry time, so the
// address works without a token: SWUpdate's delta downloader sends none.
func (s *Server) signDownload(tenantID int64, controllerID string, releaseID int64, filename string, expires int64) string {
	mac := hmac.New(sha256.New, s.urlKey)
	fmt.Fprintf(mac, "%d\n%s\n%d\n%s\n%d", tenantID, controllerID, releaseID, filename, expires)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) ddiDownload(w http.ResponseWriter, r *http.Request) {
	tenant, err := s.ddiTenant(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	filename, wantMD5 := strings.CutSuffix(r.PathValue("file"), ".MD5SUM")
	releaseID, err := strconv.ParseInt(r.PathValue("release"), 10, 64)
	if err != nil {
		s.writeError(w, r, errf(http.StatusNotFound, "no such file"))
		return
	}

	var sha1, md5, sha256hex string
	err = s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error {
		ctx := r.Context()
		var deviceID int64
		if sig := r.URL.Query().Get("s"); sig != "" {
			cid := r.PathValue("cid")
			expires, err := strconv.ParseInt(r.URL.Query().Get("e"), 10, 64)
			want := s.signDownload(tenant.ID, cid, releaseID, filename, expires)
			if err != nil || !hmac.Equal([]byte(sig), []byte(want)) || time.Now().Unix() > expires {
				return errf(http.StatusUnauthorized, "not authorized")
			}
			err = tx.QueryRow(ctx, `SELECT id FROM devices WHERE controller_id = $1 AND NOT disabled`,
				cid).Scan(&deviceID)
			if errors.Is(err, pgx.ErrNoRows) {
				return errf(http.StatusUnauthorized, "not authorized")
			}
			if err != nil {
				return err
			}
		} else {
			dev, err := s.authenticateDevice(r, tx, tenant, false)
			if err != nil {
				return err
			}
			deviceID = dev.ID
		}
		// A file is served only while the device has an open deployment
		// of its release; closing or cancelling it ends the access.
		var open bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM actions WHERE device_id = $1
			AND release_id = $2 AND status IN `+store.ActiveStatuses+`)`,
			deviceID, releaseID).Scan(&open); err != nil {
			return err
		}
		if !open {
			return errf(http.StatusNotFound, "no such file")
		}
		err := tx.QueryRow(ctx, `SELECT sha1, md5, sha256 FROM artifacts
			WHERE release_id = $1 AND filename = $2`, releaseID, filename).Scan(&sha1, &md5, &sha256hex)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "no such file")
		}
		return err
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	if wantMD5 {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "%s  %s\n", md5, filename)
		return
	}
	f, err := s.Artifacts.Open(tenant.ID, sha256hex)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+sha1+`"`)
	// ServeContent answers Range requests, single and multipart; delta
	// update depends on them.
	sent := &countingWriter{ResponseWriter: w}
	http.ServeContent(sent, r, "", time.Time{}, f)
	s.countDownload(tenant.ID, sent.bytes)
}
