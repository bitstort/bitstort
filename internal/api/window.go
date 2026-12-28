// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/window"
)

// Maintenance windows. A deployment can carry a window; while the device
// has not fetched the deployment and the window is closed, the device is
// not offered it, over either protocol. An update the device has begun
// is not held: the window says when updates start, not when they end.
//
// hawkBit's DDI has a download-only state for the time before a window.
// It is not used: SWUpdate installs while it downloads, and reports a
// deployment it is told to skip as finished.

// Where a window comes from.
const (
	windowTenant = "tenant" // the tenant's window, if it has one
	windowNone   = "none"
	windowOwn    = "own"
)

// windowChoice reads the maintenance_window of a request: left out,
// null or "none", "tenant", or a window as an object or as text. It
// returns "" for left out.
func windowChoice(raw json.RawMessage) (string, *window.Window, error) {
	raw = bytes.TrimSpace(raw)
	switch string(raw) {
	case "":
		return "", nil, nil
	case "null", `"none"`, `""`:
		return windowNone, nil, nil
	case `"tenant"`:
		return windowTenant, nil, nil
	}
	var w window.Window
	if err := json.Unmarshal(raw, &w); err != nil {
		return "", nil, errf(http.StatusBadRequest, "maintenance_window: "+err.Error())
	}
	return windowOwn, &w, nil
}

// storedWindow reads a window as the database has it; nil for none.
func storedWindow(raw []byte) *window.Window {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var w window.Window
	if json.Unmarshal(raw, &w) != nil {
		return nil
	}
	return &w
}

// windowParam is a window as a parameter for a jsonb column.
func windowParam(w *window.Window) *string {
	if w == nil {
		return nil
	}
	raw, _ := json.Marshal(struct {
		Days            []string `json:"days"`
		Start           string   `json:"start"`
		DurationMinutes int      `json:"duration_minutes"`
		Timezone        string   `json:"timezone"`
	}(*w))
	text := string(raw)
	return &text
}

// windowJSON is a window in an answer: the object, with the written
// form beside it.
func windowJSON(w *window.Window) any {
	if w == nil {
		return nil
	}
	return map[string]any{"days": w.Days, "start": w.Start, "duration_minutes": w.DurationMinutes,
		"timezone": w.Timezone, "text": w.String()}
}

// tenantWindow is the window of the tenant; nil for none.
func tenantWindow(ctx context.Context, tx pgx.Tx, tenantID int64) (*window.Window, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT maintenance_window FROM tenants WHERE id = $1`, tenantID).Scan(&raw)
	return storedWindow(raw), err
}

// resolveWindow turns a choice into the window a deployment gets.
func resolveWindow(ctx context.Context, tx pgx.Tx, tenantID int64, mode string, own *window.Window) (*window.Window, error) {
	switch mode {
	case windowOwn:
		return own, nil
	case windowTenant:
		return tenantWindow(ctx, tx, tenantID)
	}
	return nil, nil
}

// held says whether a deployment waits for its window: the device has
// not fetched it and the window is closed.
func held(status string, w *window.Window, now time.Time) bool {
	return status == "pending" && w != nil && !w.Open(now)
}

// releaseWindows tells the connected devices whose deployment waited for
// a window that has opened. A device that polls finds it by itself.
func (s *Server) releaseWindows(ctx context.Context) error {
	return s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		// Many deployments share few windows: look at each window once.
		rows, err := tx.Query(ctx, `SELECT DISTINCT maintenance_window FROM actions
			WHERE maintenance_window IS NOT NULL AND status = 'pending' AND NOT window_told`)
		if err != nil {
			return err
		}
		windows, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		now := time.Now()
		for _, raw := range windows {
			if w := storedWindow(raw); w != nil && !w.Open(now) {
				continue
			}
			if _, err := tx.Exec(ctx, `WITH due AS (
				UPDATE actions SET window_told = true WHERE maintenance_window = $1::jsonb
					AND status = 'pending' AND NOT window_told RETURNING device_id)
				SELECT pg_notify('bitstort_device', device_id::text) FROM due`, string(raw)); err != nil {
				return err
			}
		}
		return nil
	})
}
