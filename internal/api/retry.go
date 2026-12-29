// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Automatic retry. A deployment that the device reports as failed is made
// again, if its rule allows: a new deployment of the same release to the
// same device, which the device is offered after a wait. The wait doubles
// from one retry to the next.
//
// The server cannot tell why a deployment failed: SWUpdate reports a
// download that broke the same way as an image that does not install. So
// the rule counts every failure, and it is bounded: an image that can not
// be installed is tried a few times more, not for ever.

// retryRule says how often a deployment is made again after a failure,
// and how long the first retry waits.
type retryRule struct {
	Retries     int
	WaitSeconds int
}

const (
	maxRetries       = 10
	defaultRetryWait = 300
	maxRetryWait     = 86400
)

// newRetryRule checks a rule as a caller gave it; nil is "not given".
func newRetryRule(retries, wait *int) (retryRule, error) {
	r := retryRule{WaitSeconds: defaultRetryWait}
	if retries != nil {
		r.Retries = *retries
	}
	if wait != nil {
		r.WaitSeconds = *wait
	}
	if r.Retries < 0 || r.Retries > maxRetries {
		return r, errf(http.StatusBadRequest, fmt.Sprintf("retries is 0 to %d", maxRetries))
	}
	if r.WaitSeconds < 10 || r.WaitSeconds > maxRetryWait {
		return r, errf(http.StatusBadRequest, fmt.Sprintf("retry_wait_seconds is 10 to %d", maxRetryWait))
	}
	return r, nil
}

// retryFailed is called when a device has reported a deployment as
// failed. If the deployment has retries left, and nothing else is open
// for the device, it makes the next one and returns its id; else 0.
func retryFailed(ctx context.Context, tx pgx.Tx, tenantID, actionID int64) (int64, error) {
	var deviceID, releaseID int64
	var kind string
	var rolloutID, previous *int64
	var left, wait, attempt int
	var win *string
	err := tx.QueryRow(ctx, `SELECT a.device_id, a.release_id, a.kind, a.rollout_id, a.previous_release_id,
		a.retries_left, a.retry_wait_seconds, a.attempt, a.maintenance_window::text
		FROM actions a JOIN devices d ON d.id = a.device_id
		WHERE a.id = $1 AND a.retries_left > 0 AND NOT d.disabled
		AND NOT EXISTS (SELECT 1 FROM actions o WHERE o.device_id = a.device_id AND o.id <> a.id
			AND o.status IN `+store.ActiveStatuses+`)`, actionID).
		Scan(&deviceID, &releaseID, &kind, &rolloutID, &previous, &left, &wait, &attempt, &win)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// A rollout that was stopped makes nothing new.
	if rolloutID != nil {
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM rollouts WHERE id = $1`, *rolloutID).Scan(&status); err != nil {
			return 0, err
		}
		if status == "stopped" || status == "finished" {
			return 0, nil
		}
	}
	next := min(wait*2, maxRetryWait)
	var id int64
	var notBefore time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO actions
		(tenant_id, device_id, release_id, kind, rollout_id, previous_release_id,
		 retries_left, retry_wait_seconds, attempt, retry_of, not_before, maintenance_window)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now() + make_interval(secs => $11), $12::jsonb)
		RETURNING id, not_before`,
		tenantID, deviceID, releaseID, kind, rolloutID, previous, left-1, next, attempt+1, actionID, wait, win).
		Scan(&id, &notBefore); err != nil {
		return 0, err
	}
	// Who followed the first try follows the next one.
	if _, err := tx.Exec(ctx, `UPDATE actions SET want_log = (SELECT want_log FROM actions WHERE id = $2)
		WHERE id = $1`, id, actionID); err != nil {
		return 0, err
	}
	// The rollout counts the device by its latest deployment: open again,
	// not failed.
	if rolloutID != nil {
		if _, err := tx.Exec(ctx, `UPDATE rollout_targets SET action_id = $3
			WHERE rollout_id = $1 AND device_id = $2 AND action_id = $4`, *rolloutID, deviceID, id, actionID); err != nil {
			return 0, err
		}
	}
	if err := store.AddActionStatus(ctx, tx, tenantID, actionID, "server", "", "", nil, nil,
		[]string{fmt.Sprintf("Failed; deployment %d tries again.", id)}); err != nil {
		return 0, err
	}
	if err := store.AddActionStatus(ctx, tx, tenantID, id, "server", "", "", nil, nil,
		[]string{fmt.Sprintf("Try %d, after deployment %d failed. The device gets it from %s; %d more after this.",
			attempt+1, actionID, notBefore.UTC().Format("2006-01-02 15:04:05 UTC"), left-1)}); err != nil {
		return 0, err
	}
	return id, store.Audit(ctx, tx, tenantID, "server", "deployment.retried", map[string]any{
		"deployment": id, "after": actionID, "attempt": attempt + 1})
}

// releaseRetries tells the connected devices whose waiting deployment has
// become due. A device that polls finds it by itself.
func (s *Server) releaseRetries(ctx context.Context) error {
	return s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `WITH due AS (
			UPDATE actions SET not_before = NULL WHERE not_before <= now() RETURNING device_id)
			SELECT pg_notify('bitstort_device', device_id::text) FROM due`)
		return err
	})
}
