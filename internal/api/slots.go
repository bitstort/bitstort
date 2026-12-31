// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// A limit on the updates that run at the same time keeps a rollout from
// sending a whole step of devices to download at once. There are three:
// the server's, over all tenants (BITSTORT_MAX_CONCURRENT_UPDATES), the
// tenant's, and a rollout's own. A deployment is offered to its device
// only once it is admitted, and it is admitted while fewer deployments
// than every limit that applies are under way. Without a limit it is
// admitted when its device asks for it.
//
// Under way is a deployment that was admitted and has not ended. One
// whose device has been silent for slotStale no longer counts, so that
// devices that vanish in the middle do not hold the places for ever.

// underWay selects the deployments that hold a place. The interval is
// slotStale.
const underWay = `admitted_at IS NOT NULL AND status IN ('pending', 'retrieved', 'running')
	AND greatest(admitted_at, updated_at) > now() - interval '1 hour'`

// Keys of the advisory locks that put admissions in a row: one for the
// server's limit, and with the tenant's number one for each tenant.
const (
	lockSlotsServer = 726012
	lockSlotsTenant = 726013
)

// slotLimits are the limits that apply to one deployment; nil and 0 are
// no limit.
type slotLimits struct {
	server  int
	tenant  *int
	rollout *int
	// rolloutID is set with rollout.
	rolloutID *int64
}

func (l slotLimits) none() bool { return l.server <= 0 && l.tenant == nil && l.rollout == nil }

// full says whether a limit is reached.
func (l slotLimits) full(ctx context.Context, tx pgx.Tx) (bool, error) {
	var n int
	if l.rollout != nil {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM actions WHERE rollout_id = $1 AND `+underWay,
			*l.rolloutID).Scan(&n); err != nil || n >= *l.rollout {
			return true, err
		}
	}
	if l.tenant != nil {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM actions WHERE `+underWay).Scan(&n); err != nil || n >= *l.tenant {
			return true, err
		}
	}
	if l.server > 0 {
		// The other tenants count too: look past the tenant's own rows
		// for this one number.
		if _, err := tx.Exec(ctx, `SELECT set_config('app.provider', 'on', true)`); err != nil {
			return true, err
		}
		err := tx.QueryRow(ctx, `SELECT count(*) FROM actions WHERE `+underWay).Scan(&n)
		if _, err2 := tx.Exec(ctx, `SELECT set_config('app.provider', 'off', true)`); err == nil {
			err = err2
		}
		if err != nil || n >= l.server {
			return true, err
		}
	}
	return false, nil
}

// admit gives the deployment a place if it has none and there is one. It
// says whether the deployment has a place now. Only a deployment that
// waits for its device needs one: what the device has fetched goes on.
func (s *Server) admit(ctx context.Context, tx pgx.Tx, tenantID, actionID int64) (bool, error) {
	l := slotLimits{server: s.Cfg.MaxConcurrentUpdates}
	var admitted bool
	var status string
	if err := tx.QueryRow(ctx, `SELECT a.admitted_at IS NOT NULL, a.status, t.max_concurrent_updates,
			r.max_concurrent, r.id
		FROM actions a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN rollouts r ON r.id = a.rollout_id
		WHERE a.id = $1`, actionID).Scan(&admitted, &status, &l.tenant, &l.rollout, &l.rolloutID); err != nil {
		return false, err
	}
	if admitted || status != "pending" {
		return true, nil
	}
	if !l.none() {
		// Most devices that ask while all places are taken are turned
		// away here, without waiting for one another.
		if full, err := l.full(ctx, tx); err != nil {
			return false, err
		} else if full {
			return false, waiting(ctx, tx, actionID)
		}
		// Two devices must not take the last place: one at a time, the
		// server's lock first.
		if l.server > 0 {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, 0)`, lockSlotsServer); err != nil {
				return false, err
			}
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, lockSlotsTenant, int32(tenantID)); err != nil {
			return false, err
		}
		if full, err := l.full(ctx, tx); err != nil {
			return false, err
		} else if full {
			return false, waiting(ctx, tx, actionID)
		}
	}
	_, err := tx.Exec(ctx, `UPDATE actions SET admitted_at = now() WHERE id = $1`, actionID)
	return err == nil, err
}

// waiting notes when a deployment was first held back, for people to
// see why it does not start.
func waiting(ctx context.Context, tx pgx.Tx, actionID int64) error {
	_, err := tx.Exec(ctx, `UPDATE actions SET waiting_since = now() WHERE id = $1 AND waiting_since IS NULL`, actionID)
	return err
}

// waitsForPlace selects the deployments that are held back by a limit.
const waitsForPlace = `status = 'pending' AND admitted_at IS NULL AND waiting_since IS NOT NULL`

// releaseSlots tells connected devices whose deployment waits for a place
// to ask again. A device that polls asks by itself.
func (s *Server) releaseSlots(ctx context.Context) error {
	return s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT pg_notify('bitstort_device', w.device_id::text) FROM (
			SELECT a.device_id FROM actions a JOIN devices d ON d.id = a.device_id
				JOIN tenants t ON t.id = a.tenant_id LEFT JOIN rollouts r ON r.id = a.rollout_id
			WHERE a.status = 'pending' AND a.admitted_at IS NULL AND d.protocol = 'native'
				AND (a.not_before IS NULL OR a.not_before <= now())
				AND d.last_poll > now() - interval '10 minutes'
				AND ($1 OR t.max_concurrent_updates IS NOT NULL OR r.max_concurrent IS NOT NULL)
			ORDER BY a.id LIMIT 1000) w`, s.Cfg.MaxConcurrentUpdates > 0)
		return err
	})
}
