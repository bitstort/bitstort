// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Channels. A device follows at most one channel. The release published
// to a channel is deployed to the channel's devices: at once to those on
// it, and to a device that joins later when it joins. A device sees an
// ordinary deployment, over DDI or the native protocol.

var channelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func (s *Server) registerChannels(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/channels", s.mgmt(s.listChannels))
	mux.HandleFunc("POST "+t+"/channels", s.mgmt(s.createChannel))
	mux.HandleFunc("GET "+t+"/channels/{channel}", s.mgmt(s.getChannel))
	mux.HandleFunc("DELETE "+t+"/channels/{channel}", s.mgmt(s.deleteChannel))
	mux.HandleFunc("POST "+t+"/channels/{channel}/publish", s.mgmt(s.publishChannel))
}

var channelSelect = `SELECT c.name, c.kind, c.published_at, c.published_by, c.created_at, r.id, r.name, r.version,
	(SELECT count(*) FROM devices d WHERE d.channel_id = c.id),
	(SELECT count(*) FROM devices d WHERE d.channel_id = c.id AND d.installed_release_id = c.release_id),
	(SELECT count(DISTINCT a.device_id) FROM actions a JOIN devices d ON d.id = a.device_id
		WHERE d.channel_id = c.id AND a.release_id = c.release_id AND a.status IN ` + store.ActiveStatuses + `),
	(SELECT count(*) FROM devices d WHERE d.channel_id = c.id AND c.release_id IS NOT NULL
		AND NOT ` + fitsRelease("c.release_id", "d") + `),
	c.retries, c.retry_wait_seconds, c.window_mode,
	CASE c.window_mode WHEN 'own' THEN c.maintenance_window
		WHEN 'tenant' THEN (SELECT t.maintenance_window FROM tenants t WHERE t.id = c.tenant_id) END
	FROM channels c LEFT JOIN releases r ON r.id = c.release_id`

func scanChannel(row pgx.Row) (map[string]any, error) {
	var name, kind, publishedBy string
	var publishedAt *time.Time
	var created time.Time
	var relID *int64
	var relName, relVersion *string
	var devices, upToDate, updating, unfit, retries, retryWait int
	var windowMode string
	var rawWindow []byte
	if err := row.Scan(&name, &kind, &publishedAt, &publishedBy, &created, &relID, &relName, &relVersion,
		&devices, &upToDate, &updating, &unfit, &retries, &retryWait, &windowMode, &rawWindow); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	out := map[string]any{"name": name, "type": kind, "published_at": publishedAt, "published_by": publishedBy,
		"created_at": created, "release": nil, "devices": devices, "up_to_date": upToDate, "updating": updating,
		// Devices on the channel that do not get its release, because
		// it is not made for their hardware.
		"left_out": unfit,
		"retries":  retries, "retry_wait_seconds": retryWait,
		// window_from: tenant, none or own; maintenance_window is the
		// window that holds now.
		"window_from": windowMode, "maintenance_window": windowJSON(storedWindow(rawWindow))}
	if relID != nil {
		out["release"] = map[string]any{"id": *relID, "name": *relName, "version": *relVersion}
	}
	return out, nil
}

func (s *Server) listChannels(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), channelSelect+` ORDER BY c.name`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, c)
	}
	return http.StatusOK, out, rows.Err()
}

func (s *Server) getChannel(m *mgmtCtx) (int, any, error) {
	c, err := scanChannel(m.tx.QueryRow(m.ctx(), channelSelect+` WHERE c.name = $1`, m.r.PathValue("channel")))
	return http.StatusOK, c, err
}

func (s *Server) createChannel(m *mgmtCtx) (int, any, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if !channelRE.MatchString(in.Name) {
		return 0, nil, errf(http.StatusBadRequest,
			"a channel name is 1 to 63 characters of A-Z a-z 0-9 _ . - and starts with a letter or digit")
	}
	tag, err := m.tx.Exec(m.ctx(), `INSERT INTO channels (tenant_id, name) VALUES ($1, $2)
		ON CONFLICT (tenant_id, name) DO NOTHING`, m.tenant.ID, in.Name)
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, errf(http.StatusConflict, "a channel with this name exists")
	}
	if err := m.audit("channel.created", map[string]any{"channel": in.Name}); err != nil {
		return 0, nil, err
	}
	c, err := scanChannel(m.tx.QueryRow(m.ctx(), channelSelect+` WHERE c.name = $1`, in.Name))
	return http.StatusCreated, c, err
}

// deleteChannel removes a channel. Its devices stay and follow no channel;
// deployments already made go on.
func (s *Server) deleteChannel(m *mgmtCtx) (int, any, error) {
	name := m.r.PathValue("channel")
	tag, err := m.tx.Exec(m.ctx(), `DELETE FROM channels WHERE name = $1`, name)
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, store.ErrNotFound
	}
	return http.StatusNoContent, nil, m.audit("channel.deleted", map[string]any{"channel": name})
}

// publishChannel sets the release of a channel and deploys it to the
// channel's devices that do not run it. Publishing the release that is
// already there deploys it again to the devices where it failed or was
// cancelled. release_id null takes the release away: nothing is deployed
// to devices from then on, and open deployments go on.
func (s *Server) publishChannel(m *mgmtCtx) (int, any, error) {
	var in struct {
		ReleaseID *int64 `json:"release_id"`
		Type      string `json:"type"`
		// Retries and RetryWaitSeconds: see createDeployment. They hold
		// for the deployments the channel makes from now on; left out,
		// the channel keeps what it has.
		Retries          *int `json:"retries"`
		RetryWaitSeconds *int `json:"retry_wait_seconds"`
		// MaintenanceWindow: a window, "tenant" for the tenant's one
		// (so it is at first), or null for none. Left out, the channel
		// keeps what it has.
		MaintenanceWindow json.RawMessage `json:"maintenance_window"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if in.Type == "" {
		in.Type = "forced"
	}
	if in.Type != "forced" && in.Type != "soft" {
		return 0, nil, errf(http.StatusBadRequest, "type must be forced or soft")
	}
	if _, err := newRetryRule(in.Retries, in.RetryWaitSeconds); err != nil {
		return 0, nil, err
	}
	mode, own, werr := windowChoice(in.MaintenanceWindow)
	if werr != nil {
		return 0, nil, werr
	}
	name := m.r.PathValue("channel")
	var id int64
	err := m.tx.QueryRow(m.ctx(), `SELECT id FROM channels WHERE name = $1 FOR UPDATE`, name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	deployed := 0
	if in.ReleaseID == nil {
		if _, err := m.tx.Exec(m.ctx(), `UPDATE channels SET release_id = NULL, published_at = NULL,
			published_by = $2 WHERE id = $1`, id, m.caller.actor()); err != nil {
			return 0, nil, err
		}
	} else {
		var deployable bool
		err := m.tx.QueryRow(m.ctx(), `SELECT EXISTS (SELECT 1 FROM artifacts a WHERE a.release_id = r.id
			AND a.kind = 'swu') FROM releases r WHERE r.id = $1`, *in.ReleaseID).Scan(&deployable)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, errf(http.StatusBadRequest, "no such release")
		}
		if err != nil {
			return 0, nil, err
		}
		if !deployable {
			return 0, nil, errf(http.StatusConflict, "the release has no .swu yet")
		}
		// published_at stays when the same release is published again:
		// it is the time from which a deployment of the release counts
		// as this channel's try for a device.
		if _, err := m.tx.Exec(m.ctx(), `UPDATE channels SET kind = $3, published_by = $4,
			published_at = CASE WHEN release_id IS DISTINCT FROM $2 THEN now() ELSE published_at END,
			release_id = $2, retries = coalesce($5, retries),
			retry_wait_seconds = coalesce($6, retry_wait_seconds),
			window_mode = CASE WHEN $7 = '' THEN window_mode ELSE $7 END,
			maintenance_window = CASE WHEN $7 = '' THEN maintenance_window ELSE $8::jsonb END WHERE id = $1`,
			id, *in.ReleaseID, in.Type, m.caller.actor(), in.Retries, in.RetryWaitSeconds,
			mode, windowParam(own)); err != nil {
			return 0, nil, err
		}
		if deployed, err = channelSync(m.ctx(), m.tx, m.tenant.ID, &id, nil, true); err != nil {
			return 0, nil, err
		}
	}
	if err := m.audit("channel.published", map[string]any{"channel": name, "release": in.ReleaseID,
		"deployed_devices": deployed}); err != nil {
		return 0, nil, err
	}
	c, err := scanChannel(m.tx.QueryRow(m.ctx(), channelSelect+` WHERE c.id = $1`, id))
	if err != nil {
		return 0, nil, err
	}
	c["deployed_devices"] = deployed
	return http.StatusOK, c, nil
}

// channelSync deploys the release of a channel to the devices on it that
// are due: not disabled, not running the release, and without an open
// deployment of it. When a release is published, a device that runs it is
// due all the same if a deployment of another release is open for it: it
// is about to run that one. A device where the release failed or was cancelled
// since it was published is not due either, unless retry is set: only
// publishing tries again, a device is not retried behind the operator's
// back. With channelID or deviceID it looks only at that channel or
// device. It returns the number of deployments made.
func channelSync(ctx context.Context, tx pgx.Tx, tenantID int64, channelID, deviceID *int64, retry bool) (int, error) {
	rows, err := tx.Query(ctx, `SELECT d.id, c.release_id, c.kind, c.name, c.retries, c.retry_wait_seconds,
		CASE c.window_mode WHEN 'own' THEN c.maintenance_window
			WHEN 'tenant' THEN (SELECT t.maintenance_window FROM tenants t WHERE t.id = c.tenant_id) END
		FROM devices d JOIN channels c ON c.id = d.channel_id
		WHERE c.release_id IS NOT NULL AND NOT d.disabled
		AND (d.installed_release_id IS DISTINCT FROM c.release_id
			OR ($3 AND EXISTS (SELECT 1 FROM actions o WHERE o.device_id = d.id AND o.release_id <> c.release_id
				AND o.status IN `+store.ActiveStatuses+`)))
		AND NOT EXISTS (SELECT 1 FROM actions a WHERE a.device_id = d.id AND a.release_id = c.release_id
			AND (a.status IN `+store.ActiveStatuses+` OR (NOT $3 AND a.created_at >= c.published_at)))
		AND ($1::bigint IS NULL OR c.id = $1) AND ($2::bigint IS NULL OR d.id = $2)
		AND `+fitsRelease("c.release_id", "d")+`
		ORDER BY d.id`, channelID, deviceID, retry)
	if err != nil {
		return 0, err
	}
	type due struct {
		Device, Release    int64
		Kind, Channel      string
		Retries, RetryWait int
		Window             []byte
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return 0, err
	}
	for _, d := range list {
		if _, err := assign(ctx, tx, tenantID, d.Device, d.Release, d.Kind, "channel:"+d.Channel, nil,
			retryRule{d.Retries, d.RetryWait}, storedWindow(d.Window)); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}
