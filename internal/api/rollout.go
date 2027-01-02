// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
	"bitstort/internal/window"
)

// Rollouts: one release for the devices matching a filter, step by step.
// The devices and the steps are fixed when the rollout is created. The
// engine (RolloutTick) starts a step, watches its deployments and then
// either starts the next step or pauses the rollout.
//
// A step was called a group before there were groups of devices, and
// still is in the tables and in the names here (rollout_groups,
// groupState); to a user it is a step.

func (s *Server) registerRollouts(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/rollouts", s.mgmt(s.listRollouts))
	mux.HandleFunc("POST "+t+"/rollouts", s.limited(s.createRollout))
	mux.HandleFunc("GET "+t+"/rollouts/{rollout}", s.mgmt(s.getRollout))
	mux.HandleFunc("DELETE "+t+"/rollouts/{rollout}", s.limited(s.deleteRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/start", s.limited(s.startRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/again", s.limited(s.againRollout))
	mux.HandleFunc("GET "+t+"/rollouts/{rollout}/record", s.getRolloutRecord)
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/approve", s.admin(s.approveRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/deny", s.admin(s.denyRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/pause", s.limited(s.pauseRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/resume", s.limited(s.resumeRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/stop", s.limited(s.stopRollout))
	mux.HandleFunc("POST "+t+"/rollouts/{rollout}/rollback", s.limited(s.rollbackRollout))
	mux.HandleFunc("POST "+t+"/devices/{cid}/rollback", s.limited(s.rollbackDevice))
}

// deviceFilter selects devices. Every member that is set must match; an
// empty filter matches all devices. Disabled devices never match.
type deviceFilter struct {
	// Tags the device must all have.
	Tags []string `json:"tags,omitempty"`
	// Attributes the device must report with exactly these values.
	Attributes map[string]string `json:"attributes,omitempty"`
	// ControllerIDs limits the filter to these devices.
	ControllerIDs []string `json:"controller_ids,omitempty"`
	// Channel limits the filter to the devices that follow this channel.
	Channel string `json:"channel,omitempty"`
	// Hardware is the hardware type the device must have.
	Hardware string `json:"hardware,omitempty"`
	// Location is the location the device must have.
	Location string `json:"location,omitempty"`
	// Group limits the filter to the devices of this group, as they are
	// when the filter is used.
	Group string `json:"group,omitempty"`
	group *deviceFilter
	// RestOfRollout limits the filter to the devices of the rollout
	// with this id that did not install its release there: those that
	// failed, were cancelled, never answered or were never reached.
	RestOfRollout int64 `json:"rest_of_rollout,omitempty"`
}

// where is the filter as an SQL condition on the table devices, with its
// arguments numbered from $1. A filter that names a group must have been
// resolved first.
func (f deviceFilter) where() (string, []any, error) {
	cond, args := `NOT devices.disabled`, []any{}
	if err := f.conditions(&cond, &args); err != nil {
		return "", nil, err
	}
	if f.Group != "" {
		if f.group == nil {
			return "", nil, errors.New("device filter: the group was not resolved")
		}
		if err := f.group.conditions(&cond, &args); err != nil {
			return "", nil, err
		}
	}
	return cond, args, nil
}

func (m *mgmtCtx) rolloutID() (int64, error) {
	id, err := strconv.ParseInt(m.r.PathValue("rollout"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (s *Server) createRollout(m *mgmtCtx) (int, any, error) {
	in := struct {
		Name      string       `json:"name"`
		ReleaseID int64        `json:"release_id"`
		Type      string       `json:"type"`
		Filter    deviceFilter `json:"filter"`
		// Steps are the shares of the devices, in percent, reached after
		// each group: ascending, the last one 100. [10, 50, 100] makes
		// three groups of 10 %, 40 % and 50 % of the devices.
		Steps          []int `json:"steps"`
		SuccessPercent *int  `json:"success_percent"`
		ErrorPercent   *int  `json:"error_percent"`
		// StepTimeoutSeconds is how long a step waits for its devices.
		// After that the devices that have not answered are left
		// behind: the step is judged by those that have. Without it a
		// step waits for ever.
		StepTimeoutSeconds *int `json:"step_timeout_seconds"`
		// MaxConcurrent is how many of the rollout's devices may update
		// at the same time; without it only the tenant's and the
		// server's limits apply.
		MaxConcurrent *int `json:"max_concurrent"`
		// Retries and RetryWaitSeconds: see createDeployment. A device
		// whose deployment is being retried counts as open, not failed.
		Retries          *int `json:"retries"`
		RetryWaitSeconds *int `json:"retry_wait_seconds"`
		// MaintenanceWindow: a window, or null for none. Left out, or
		// "tenant", the rollout takes the tenant's window as it is now.
		MaintenanceWindow json.RawMessage `json:"maintenance_window"`
		// MetricConditions: after the devices of a step have installed,
		// the rollout watches their metrics for MetricWaitSeconds and
		// pauses when more than MetricFailPercent of those that
		// reported are beyond one of these limits.
		MetricConditions  []metricCondition `json:"metric_conditions"`
		MetricFailPercent *int              `json:"metric_fail_percent"`
		MetricWaitSeconds *int              `json:"metric_wait_seconds"`
	}{}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	// Somebody limited to groups makes a rollout for one of them: said
	// here in words, and kept by the database.
	if m.caller.Limited && in.Filter.Group == "" {
		return 0, nil, errf(http.StatusBadRequest, "name the group the rollout is for: one of the groups you are limited to")
	}
	health, err := newRolloutHealth(in.MetricConditions, in.MetricFailPercent, in.MetricWaitSeconds, m.tenant.MetricsSeconds)
	if err != nil {
		return 0, nil, err
	}
	if in.Name == "" || len(in.Name) > 128 {
		return 0, nil, errf(http.StatusBadRequest, "name must be 1 to 128 characters")
	}
	if in.Type == "" {
		in.Type = "forced"
	}
	if in.Type != "forced" && in.Type != "soft" {
		return 0, nil, errf(http.StatusBadRequest, "type must be forced or soft")
	}
	if len(in.Steps) == 0 {
		in.Steps = []int{100}
	}
	if len(in.Steps) > 20 || in.Steps[len(in.Steps)-1] != 100 {
		return 0, nil, errf(http.StatusBadRequest, "steps: at most 20, and the last one must be 100")
	}
	for i, p := range in.Steps {
		if p < 1 || (i > 0 && p <= in.Steps[i-1]) {
			return 0, nil, errf(http.StatusBadRequest, "steps must be ascending percentages from 1 to 100")
		}
	}
	success, errorPct := 100, 10
	if in.SuccessPercent != nil {
		success = *in.SuccessPercent
	}
	if in.ErrorPercent != nil {
		errorPct = *in.ErrorPercent
	}
	if success < 1 || success > 100 || errorPct < 0 || errorPct > 100 {
		return 0, nil, errf(http.StatusBadRequest, "success_percent is 1 to 100, error_percent 0 to 100")
	}
	if t := in.StepTimeoutSeconds; t != nil && (*t < 60 || *t > 365*24*3600) {
		return 0, nil, errf(http.StatusBadRequest, "step_timeout_seconds is 60 to 31536000 (one year)")
	}
	if n := in.MaxConcurrent; n != nil && (*n < 1 || *n > 1000000) {
		return 0, nil, errf(http.StatusBadRequest, "max_concurrent is 1 to 1000000")
	}
	retry, err := newRetryRule(in.Retries, in.RetryWaitSeconds)
	if err != nil {
		return 0, nil, err
	}
	mode, own, err := windowChoice(in.MaintenanceWindow)
	if err != nil {
		return 0, nil, err
	}
	if mode == "" {
		mode = windowTenant
	}
	win, err := resolveWindow(m.ctx(), m.tx, m.tenant.ID, mode, own)
	if err != nil {
		return 0, nil, err
	}
	var hasSWU bool
	if err := m.tx.QueryRow(m.ctx(), `SELECT EXISTS (SELECT 1 FROM artifacts
		WHERE release_id = $1 AND kind = 'swu')`, in.ReleaseID).Scan(&hasSWU); err != nil {
		return 0, nil, err
	}
	if !hasSWU {
		return 0, nil, errf(http.StatusBadRequest, "no such release, or it has no .swu yet")
	}
	if err := in.Filter.resolve(m); err != nil {
		return 0, nil, err
	}
	filter, err := json.Marshal(in.Filter)
	if err != nil {
		return 0, nil, err
	}
	var id int64
	if err := m.tx.QueryRow(m.ctx(), `INSERT INTO rollouts
		(tenant_id, name, release_id, kind, filter, success_percent, error_percent, created_by, step_timeout_seconds,
		 retries, retry_wait_seconds, maintenance_window, metric_conditions, metric_fail_percent, metric_wait_seconds,
		 max_concurrent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13::jsonb, $14, $15, $16) RETURNING id`,
		m.tenant.ID, in.Name, in.ReleaseID, in.Type, filter, success, errorPct, m.caller.actor(),
		in.StepTimeoutSeconds, retry.Retries, retry.WaitSeconds, windowParam(win),
		string(health.conditionsJSON()), health.FailPercent, health.WaitSeconds, in.MaxConcurrent).Scan(&id); err != nil {
		return 0, nil, err
	}

	// The devices, in an order that is stable for this rollout and spreads
	// them over the groups without regard to their names.
	cond, args, err := in.Filter.where()
	if err != nil {
		return 0, nil, err
	}
	// Devices the release is not made for are left out: they would
	// refuse it, and count as failed in their step.
	args = append(args, strconv.FormatInt(id, 10), in.ReleaseID)
	rows, err := m.tx.Query(m.ctx(), fmt.Sprintf(`SELECT id, %s FROM devices WHERE %s
		ORDER BY md5(id::text || '/' || $%d::text)`, fitsRelease(fmt.Sprintf("$%d", len(args)), "devices"),
		cond, len(args)-1), args...)
	if err != nil {
		return 0, nil, err
	}
	var devices []int64
	leftOut := 0
	var deviceID int64
	var fits bool
	if _, err := pgx.ForEachRow(rows, []any{&deviceID, &fits}, func() error {
		if fits {
			devices = append(devices, deviceID)
		} else {
			leftOut++
		}
		return nil
	}); err != nil {
		return 0, nil, err
	}
	if len(devices) == 0 && leftOut > 0 {
		return 0, nil, errf(http.StatusBadRequest, "the release is not made for the hardware of any device the filter matches")
	}
	if len(devices) == 0 {
		return 0, nil, errf(http.StatusBadRequest, "the filter matches no device")
	}
	next := 0
	for i, percent := range in.Steps {
		var groupID int64
		if err := m.tx.QueryRow(m.ctx(), `INSERT INTO rollout_groups (tenant_id, rollout_id, position, percent)
			VALUES ($1, $2, $3, $4) RETURNING id`, m.tenant.ID, id, i+1, percent).Scan(&groupID); err != nil {
			return 0, nil, err
		}
		// Rounded up, so that a small first step still gets a device.
		end := (len(devices)*percent + 99) / 100
		for ; next < end; next++ {
			if _, err := m.tx.Exec(m.ctx(), `INSERT INTO rollout_targets (tenant_id, rollout_id, group_id, device_id)
				VALUES ($1, $2, $3, $4)`, m.tenant.ID, id, groupID, devices[next]); err != nil {
				return 0, nil, err
			}
		}
	}
	if err := m.audit("rollout.created", map[string]any{"rollout": id, "name": in.Name,
		"release": in.ReleaseID, "devices": len(devices), "left_out": leftOut}); err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `UPDATE rollouts SET left_out = $2 WHERE id = $1`, id, leftOut); err != nil {
		return 0, nil, err
	}
	out, err := rolloutJSON(m.ctx(), m.tx, id, true)
	return http.StatusCreated, out, err
}

const groupStats = `SELECT g.id, g.position, g.percent, g.status, g.started_at, g.finished_at,
	count(t.device_id),
	count(*) FILTER (WHERE t.skipped OR a.status = 'finished'),
	count(*) FILTER (WHERE a.status = 'error'),
	count(*) FILTER (WHERE a.status = 'canceled'),
	count(*) FILTER (WHERE a.status IN ` + store.ActiveStatuses + `),
	g.timed_out, g.clock_at
	FROM rollout_groups g
	LEFT JOIN rollout_targets t ON t.group_id = g.id
	LEFT JOIN actions a ON a.id = t.action_id
	WHERE g.rollout_id = $1 GROUP BY g.id ORDER BY g.position`

type groupState struct {
	ID         int64      `json:"-"`
	Position   int        `json:"position"`
	Percent    int        `json:"percent"`
	Status     string     `json:"status"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Devices    int        `json:"devices"`
	Installed  int        `json:"installed"`
	Failed     int        `json:"failed"`
	Canceled   int        `json:"canceled"`
	Open       int        `json:"open"`
	// TimedOut: the step was closed by the time limit, and the devices
	// still open were left behind.
	TimedOut bool       `json:"timed_out"`
	ClockAt  *time.Time `json:"-"`
}

func rolloutGroups(ctx context.Context, tx pgx.Tx, rolloutID int64) ([]groupState, error) {
	rows, err := tx.Query(ctx, groupStats, rolloutID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[groupState])
}

func rolloutJSON(ctx context.Context, tx pgx.Tx, id int64, withGroups bool) (map[string]any, error) {
	var name, kind, status, note, createdBy, relName, relVersion string
	var filter []byte
	var startAt *time.Time
	var created, updated time.Time
	var success, errorPct int
	var stepTimeout *int
	var retry retryRule
	var rawWindow []byte
	var relID int64
	var conditions []byte
	var failPercent, waitSeconds int
	var watching *int
	var watchFrom *time.Time
	var requestedBy, decidedBy, decision, remark string
	var requestedAt, decidedAt *time.Time
	var maxConcurrent *int
	var underWayNow, waitingNow int
	err := tx.QueryRow(ctx, `SELECT o.name, o.kind, o.status, o.note, o.created_by, o.filter, o.start_at,
		o.created_at, o.updated_at, o.success_percent, o.error_percent, r.id, r.name, r.version,
		o.step_timeout_seconds, o.retries, o.retry_wait_seconds, o.maintenance_window,
		o.metric_conditions, o.metric_fail_percent, o.metric_wait_seconds,
		(SELECT g.position FROM rollout_groups g WHERE g.rollout_id = o.id AND g.status = 'running'
			AND g.watch_from IS NOT NULL),
		(SELECT g.watch_from FROM rollout_groups g WHERE g.rollout_id = o.id AND g.status = 'running'
			AND g.watch_from IS NOT NULL),
		o.requested_by, o.requested_at, o.decided_by, o.decided_at, o.decision, o.decision_remark,
		o.max_concurrent, (SELECT count(*) FROM actions a WHERE a.rollout_id = o.id AND `+underWay+`),
		(SELECT count(*) FROM actions a WHERE a.rollout_id = o.id AND `+waitsForPlace+`)
		FROM rollouts o JOIN releases r ON r.id = o.release_id WHERE o.id = $1`, id).
		Scan(&name, &kind, &status, &note, &createdBy, &filter, &startAt, &created, &updated,
			&success, &errorPct, &relID, &relName, &relVersion, &stepTimeout, &retry.Retries, &retry.WaitSeconds,
			&rawWindow, &conditions, &failPercent, &waitSeconds, &watching, &watchFrom,
			&requestedBy, &requestedAt, &decidedBy, &decidedAt, &decision, &remark,
			&maxConcurrent, &underWayNow, &waitingNow)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	out := map[string]any{"id": id, "name": name, "type": kind, "status": status, "note": note,
		"created_by": createdBy, "filter": json.RawMessage(filter), "start_at": startAt,
		"created_at": created, "updated_at": updated, "success_percent": success, "error_percent": errorPct,
		"step_timeout_seconds": stepTimeout,
		// How many of the rollout's devices may update at the same
		// time (null: no limit of its own), and how many do now.
		// waiting: how many asked and were held back by a limit, the
		// rollout's own, the tenant's or the server's.
		"max_concurrent": maxConcurrent, "under_way": underWayNow, "waiting": waitingNow,
		"retries": retry.Retries, "retry_wait_seconds": retry.WaitSeconds,
		"maintenance_window": windowJSON(storedWindow(rawWindow)),
		// The rollout's conditions on metrics; the two numbers mean
		// something only when there are conditions.
		"metric_conditions":   json.RawMessage(conditions),
		"metric_fail_percent": failPercent,
		"metric_wait_seconds": waitSeconds,
		// The step whose devices have installed and are being watched,
		// and since when; null when none is.
		"watching_step":  watching,
		"watching_since": watchFrom,
		"release":        map[string]any{"id": relID, "name": relName, "version": relVersion}}
	// The approval of the start: null for a rollout whose start was never
	// asked for with the tenant's approval on.
	// Devices of the filter that were left out when the rollout was made:
	// the release is not made for their hardware.
	var leftOut int
	if err := tx.QueryRow(ctx, `SELECT left_out FROM rollouts WHERE id = $1`, id).Scan(&leftOut); err != nil {
		return nil, err
	}
	out["left_out"] = leftOut
	out["approval"] = nil
	if requestedAt != nil {
		approval := map[string]any{"requested_by": requestedBy, "requested_at": requestedAt,
			"decision": nil, "decided_by": nil, "decided_at": nil, "remark": ""}
		if decision != "" {
			approval["decision"], approval["decided_by"], approval["decided_at"] = decision, decidedBy, decidedAt
			approval["remark"] = remark
		}
		out["approval"] = approval
	}
	groups, err := rolloutGroups(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	var total groupState
	for _, g := range groups {
		total.Devices += g.Devices
		total.Installed += g.Installed
		total.Failed += g.Failed
		total.Canceled += g.Canceled
		total.Open += g.Open
	}
	out["devices"], out["installed"], out["failed"] = total.Devices, total.Installed, total.Failed
	out["canceled"], out["open"] = total.Canceled, total.Open
	if withGroups {
		out["steps"] = groups
	}
	return out, nil
}

func (s *Server) listRollouts(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT id FROM rollouts ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return 0, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, id := range ids {
		o, err := rolloutJSON(m.ctx(), m.tx, id, false)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, o)
	}
	return http.StatusOK, out, nil
}

func (s *Server) getRollout(m *mgmtCtx) (int, any, error) {
	id, err := m.rolloutID()
	if err != nil {
		return 0, nil, err
	}
	out, err := rolloutJSON(m.ctx(), m.tx, id, true)
	if err == nil {
		// Whether a start of this rollout would be asked for first.
		out["approval_needed"] = m.tenant.RolloutApproval && out["status"] != "scheduled"
	}
	return http.StatusOK, out, err
}

// lockRollout reads a rollout's status and locks its row.
func (m *mgmtCtx) lockRollout() (id int64, status string, err error) {
	if id, err = m.rolloutID(); err != nil {
		return
	}
	err = m.tx.QueryRow(m.ctx(), `SELECT status FROM rollouts WHERE id = $1 FOR UPDATE`, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		err = store.ErrNotFound
	}
	return
}

// againRollout makes a new rollout like one that has ended, for the
// devices of it that did not install: the same release and the same
// settings. It is created, not started.
func (s *Server) againRollout(m *mgmtCtx) (int, any, error) {
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	if status != "finished" && status != "stopped" {
		return 0, nil, errf(http.StatusConflict, "the rollout is "+status+": only one that is finished or stopped is run again")
	}
	var name, kind string
	var releaseID int64
	var conditions, rawWindow []byte
	var success, errorPct, retries, retryWait, failPercent, waitSeconds int
	var stepTimeout, maxConcurrent *int
	var deleted bool
	if err := m.tx.QueryRow(m.ctx(), `SELECT o.name, o.kind, o.release_id, o.success_percent, o.error_percent,
		o.step_timeout_seconds, o.max_concurrent, o.retries, o.retry_wait_seconds, o.maintenance_window,
		o.metric_conditions, o.metric_fail_percent, o.metric_wait_seconds, r.deleted_at IS NOT NULL
		FROM rollouts o JOIN releases r ON r.id = o.release_id WHERE o.id = $1`, id).
		Scan(&name, &kind, &releaseID, &success, &errorPct, &stepTimeout, &maxConcurrent, &retries,
			&retryWait, &rawWindow, &conditions, &failPercent, &waitSeconds, &deleted); err != nil {
		return 0, nil, err
	}
	if deleted {
		return 0, nil, errf(http.StatusConflict, "the release of this rollout was deleted")
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT percent FROM rollout_groups WHERE rollout_id = $1 ORDER BY position`, id)
	if err != nil {
		return 0, nil, err
	}
	steps, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return 0, nil, err
	}
	// "again" is said once, however often a rollout is run again.
	const mark = " (again)"
	name = strings.TrimSuffix(name, mark)
	if len(name) > 128-len(mark) {
		name = strings.ToValidUTF8(name[:128-len(mark)], "")
	}
	// The devices are those of this rollout that did not install, and
	// no others: not the filter again, which a device may have come to
	// match since, or no longer match.
	rest := deviceFilter{RestOfRollout: id}
	cond, args, err := rest.where()
	if err != nil {
		return 0, nil, err
	}
	var left int
	if err := m.tx.QueryRow(m.ctx(), `SELECT count(*) FROM devices WHERE `+cond, args...).Scan(&left); err != nil {
		return 0, nil, err
	}
	if left == 0 {
		return 0, nil, errf(http.StatusConflict, "every device of the rollout has installed the release: nothing is left to do")
	}
	body := map[string]any{"name": name + mark, "release_id": releaseID, "type": kind,
		"filter": rest, "steps": steps, "success_percent": success, "error_percent": errorPct,
		"retries": retries, "retry_wait_seconds": retryWait,
		// The window the rollout had, not the tenant's of today.
		"maintenance_window": windowJSON(storedWindow(rawWindow))}
	if stepTimeout != nil {
		body["step_timeout_seconds"] = *stepTimeout
	}
	if maxConcurrent != nil {
		body["max_concurrent"] = *maxConcurrent
	}
	if c := bytes.TrimSpace(conditions); len(c) > 0 && string(c) != "[]" && string(c) != "null" {
		body["metric_conditions"], body["metric_fail_percent"], body["metric_wait_seconds"] =
			json.RawMessage(c), failPercent, waitSeconds
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	again := *m
	again.r = m.r.Clone(m.ctx())
	again.r.Body, again.r.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
	code, out, err := s.createRollout(&again)
	if err != nil {
		return 0, nil, err
	}
	created, _ := out.(map[string]any)
	if err := m.audit("rollout.again", map[string]any{"rollout": id, "new_rollout": created["id"]}); err != nil {
		return 0, nil, err
	}
	return code, out, nil
}

// setRollout changes a rollout's status and answers with the rollout.
func (m *mgmtCtx) setRollout(id int64, status, note, event string) (int, any, error) {
	if _, err := m.tx.Exec(m.ctx(), `UPDATE rollouts SET status = $2, note = $3, updated_at = now()
		WHERE id = $1`, id, status, note); err != nil {
		return 0, nil, err
	}
	if err := m.audit(event, map[string]any{"rollout": id}); err != nil {
		return 0, nil, err
	}
	out, err := rolloutJSON(m.ctx(), m.tx, id, true)
	return http.StatusOK, out, err
}

// startRollout starts a rollout now, or at the time given in start_at. With
// the tenant's approval on, it asks for the start instead: the rollout waits
// until an admin approves or denies it.
func (s *Server) startRollout(m *mgmtCtx) (int, any, error) {
	var in struct {
		StartAt *time.Time `json:"start_at"`
	}
	if m.r.ContentLength != 0 {
		if err := m.decode(&in); err != nil {
			return 0, nil, err
		}
	}
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	switch status {
	case "ready", "scheduled":
	case "denied":
		// The start can be asked for again.
	case "waiting_approval":
		// Asked for while the approval was on, and it is off now.
		if m.tenant.RolloutApproval {
			return 0, nil, errf(http.StatusConflict, "the rollout waits for an admin's approval")
		}
	default:
		return 0, nil, errf(http.StatusConflict, "the rollout is "+status)
	}
	var startAt *time.Time
	if in.StartAt != nil && in.StartAt.After(time.Now()) {
		startAt = in.StartAt
	}
	// A rollout that is scheduled has its approval, if it needed one: a
	// new time for it is not asked for again.
	if m.tenant.RolloutApproval && status != "scheduled" {
		if _, err := m.tx.Exec(m.ctx(), `UPDATE rollouts SET start_at = $2, requested_by = $3, requested_at = now(),
			decided_by = '', decided_at = NULL, decision = '', decision_remark = '' WHERE id = $1`,
			id, startAt, m.caller.actor()); err != nil {
			return 0, nil, err
		}
		return m.setRollout(id, "waiting_approval", "Start asked for by "+m.caller.actor()+".", "rollout.approval_requested")
	}
	if startAt != nil {
		if _, err := m.tx.Exec(m.ctx(), `UPDATE rollouts SET start_at = $2 WHERE id = $1`, id, startAt); err != nil {
			return 0, nil, err
		}
		return m.setRollout(id, "scheduled", "", "rollout.scheduled")
	}
	return m.setRollout(id, "running", "", "rollout.started")
}

// decideRollout records an admin's decision about a rollout whose start
// was asked for. An admin may decide about a start they asked for
// themselves: the approval is then a second step with a record, which is
// what a tenant with one admin needs.
func (s *Server) decideRollout(m *mgmtCtx, decision string) (id int64, remark string, startAt *time.Time, err error) {
	var in struct {
		Remark string `json:"remark"`
	}
	if m.r.ContentLength != 0 {
		if err = m.decode(&in); err != nil {
			return
		}
	}
	remark = cleanText(strings.TrimSpace(in.Remark), 1000)
	var status string
	if id, status, err = m.lockRollout(); err != nil {
		return
	}
	if status != "waiting_approval" {
		err = errf(http.StatusConflict, "the rollout is "+status+": no start is asked for")
		return
	}
	if err = m.tx.QueryRow(m.ctx(), `UPDATE rollouts SET decided_by = $2, decided_at = now(), decision = $3,
		decision_remark = $4 WHERE id = $1 RETURNING start_at`, id, m.caller.actor(), decision, remark).
		Scan(&startAt); err != nil {
		return
	}
	err = m.audit("rollout."+decision, map[string]any{"rollout": id, "remark": remark})
	return
}

// approveRollout lets a rollout start: now, or at the time that was asked for.
func (s *Server) approveRollout(m *mgmtCtx) (int, any, error) {
	id, _, startAt, err := s.decideRollout(m, "approved")
	if err != nil {
		return 0, nil, err
	}
	if startAt != nil && startAt.After(time.Now()) {
		return m.setRollout(id, "scheduled", "", "rollout.scheduled")
	}
	return m.setRollout(id, "running", "", "rollout.started")
}

// denyRollout refuses the start. The rollout stays; its start can be asked
// for again, or it is deleted.
func (s *Server) denyRollout(m *mgmtCtx) (int, any, error) {
	id, remark, _, err := s.decideRollout(m, "denied")
	if err != nil {
		return 0, nil, err
	}
	note := "Denied by " + m.caller.actor() + "."
	if remark != "" {
		note = "Denied by " + m.caller.actor() + ": " + remark
	}
	if _, err := m.tx.Exec(m.ctx(), `UPDATE rollouts SET status = 'denied', note = $2, updated_at = now()
		WHERE id = $1`, id, note); err != nil {
		return 0, nil, err
	}
	out, err := rolloutJSON(m.ctx(), m.tx, id, true)
	return http.StatusOK, out, err
}

func (s *Server) pauseRollout(m *mgmtCtx) (int, any, error) {
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	if status != "running" && status != "scheduled" {
		return 0, nil, errf(http.StatusConflict, "the rollout is "+status)
	}
	return m.setRollout(id, "paused", "Paused by "+m.caller.actor()+".", "rollout.paused")
}

func (s *Server) resumeRollout(m *mgmtCtx) (int, any, error) {
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	if status != "paused" {
		return 0, nil, errf(http.StatusConflict, "the rollout is "+status)
	}
	// The step that was running gets its time again: what passed while
	// the rollout was paused does not count, and resuming a rollout that
	// paused at the limit gives its devices that long once more.
	// A step that was being watched is watched anew, for as long again.
	if _, err := m.tx.Exec(m.ctx(), `UPDATE rollout_groups SET clock_at = now(),
		watch_from = CASE WHEN watch_from IS NOT NULL THEN now() END
		WHERE rollout_id = $1 AND status = 'running'`, id); err != nil {
		return 0, nil, err
	}
	return m.setRollout(id, "running", "Resumed by "+m.caller.actor()+".", "rollout.resumed")
}

// stopRollout ends a rollout for good: no further group starts, and the
// deployments still open are cancelled.
func (s *Server) stopRollout(m *mgmtCtx) (int, any, error) {
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	if status == "finished" || status == "stopped" {
		return 0, nil, errf(http.StatusConflict, "the rollout is "+status)
	}
	if err := cancelRolloutActions(m.ctx(), m.tx, m.tenant.ID, id, "Rollout stopped by "+m.caller.actor()+"."); err != nil {
		return 0, nil, err
	}
	return m.setRollout(id, "stopped", "Stopped by "+m.caller.actor()+".", "rollout.stopped")
}

func cancelRolloutActions(ctx context.Context, tx pgx.Tx, tenantID, rolloutID int64, reason string) error {
	rows, err := tx.Query(ctx, `SELECT id, status FROM actions WHERE rollout_id = $1
		AND status IN ('pending', 'retrieved', 'running') ORDER BY id FOR UPDATE`, rolloutID)
	if err != nil {
		return err
	}
	type open struct {
		ID     int64
		Status string
	}
	opens, err := pgx.CollectRows(rows, pgx.RowToStructByPos[open])
	if err != nil {
		return err
	}
	for _, o := range opens {
		if err := requestCancel(ctx, tx, tenantID, o.ID, o.Status, reason); err != nil {
			return err
		}
	}
	return nil
}

// deleteRollout removes a rollout that is not active. Its deployments stay
// in the devices' history.
func (s *Server) deleteRollout(m *mgmtCtx) (int, any, error) {
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	if status == "running" || status == "scheduled" || status == "paused" {
		return 0, nil, errf(http.StatusConflict, "stop the rollout before deleting it")
	}
	if _, err := m.tx.Exec(m.ctx(), `DELETE FROM rollouts WHERE id = $1`, id); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("rollout.deleted", map[string]any{"rollout": id})
}

// Rollback. A device falls back by itself when the new software does not
// start; the server cannot make it. What the server can do is deploy again
// the release the device ran before.

// rollbackRollout stops the rollout and deploys, to every device that
// installed its release, the release that device ran before.
func (s *Server) rollbackRollout(m *mgmtCtx) (int, any, error) {
	id, status, err := m.lockRollout()
	if err != nil {
		return 0, nil, err
	}
	if status != "finished" && status != "stopped" {
		if err := cancelRolloutActions(m.ctx(), m.tx, m.tenant.ID, id,
			"Rollout rolled back by "+m.caller.actor()+"."); err != nil {
			return 0, nil, err
		}
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT a.device_id, a.previous_release_id, a.kind
		FROM actions a JOIN devices d ON d.id = a.device_id
		JOIN releases p ON p.id = a.previous_release_id AND p.deleted_at IS NULL
		WHERE a.rollout_id = $1 AND a.status = 'finished' AND a.previous_release_id IS NOT NULL
		AND d.installed_release_id = a.release_id AND NOT d.disabled ORDER BY a.id`, id)
	if err != nil {
		return 0, nil, err
	}
	type back struct {
		DeviceID, ReleaseID int64
		Kind                string
	}
	backs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[back])
	if err != nil {
		return 0, nil, err
	}
	for _, b := range backs {
		if _, err := assign(m.ctx(), m.tx, m.tenant.ID, b.DeviceID, b.ReleaseID, b.Kind, m.caller.actor(), nil, retryRule{}, nil); err != nil {
			return 0, nil, err
		}
	}
	if _, err := m.tx.Exec(m.ctx(), `UPDATE rollouts SET status = 'stopped', note = $2, updated_at = now()
		WHERE id = $1`, id, fmt.Sprintf("Rolled back by %s: %d devices get their previous release.",
		m.caller.actor(), len(backs))); err != nil {
		return 0, nil, err
	}
	if err := m.audit("rollout.rolled_back", map[string]any{"rollout": id, "devices": len(backs)}); err != nil {
		return 0, nil, err
	}
	out, err := rolloutJSON(m.ctx(), m.tx, id, true)
	if err != nil {
		return 0, nil, err
	}
	out["rolled_back_devices"] = len(backs)
	return http.StatusOK, out, nil
}

// rollbackDevice deploys the release the device ran before its last
// installed update.
func (s *Server) rollbackDevice(m *mgmtCtx) (int, any, error) {
	cid := m.r.PathValue("cid")
	var deviceID int64
	var installed *int64
	err := m.tx.QueryRow(m.ctx(), `SELECT id, installed_release_id FROM devices WHERE controller_id = $1
		FOR UPDATE`, cid).Scan(&deviceID, &installed)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	var previous int64
	var kind string
	err = m.tx.QueryRow(m.ctx(), `SELECT previous_release_id, kind FROM actions
		WHERE device_id = $1 AND status = 'finished' AND release_id = $2 AND previous_release_id IS NOT NULL
		ORDER BY id DESC LIMIT 1`, deviceID, installed).Scan(&previous, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, errf(http.StatusConflict, "no previous release is known for this device")
	}
	if err != nil {
		return 0, nil, err
	}
	var deleted bool
	if err := m.tx.QueryRow(m.ctx(), `SELECT deleted_at IS NOT NULL FROM releases WHERE id = $1`, previous).
		Scan(&deleted); err != nil {
		return 0, nil, err
	}
	if deleted {
		return 0, nil, errf(http.StatusConflict, "the previous release of this device was deleted")
	}
	id, err := assign(m.ctx(), m.tx, m.tenant.ID, deviceID, previous, kind, m.caller.actor(), nil, retryRule{}, nil)
	if err != nil {
		return 0, nil, err
	}
	if err := m.audit("device.rolled_back", map[string]any{"device": cid, "deployment": id,
		"release": previous}); err != nil {
		return 0, nil, err
	}
	d, err := scanDeployment(m.tx.QueryRow(m.ctx(), deploymentSelect+` WHERE a.id = $1`, id))
	return http.StatusCreated, d, err
}

// The engine.

// RunRolloutEngine advances the rollouts of all tenants until ctx ends.
func (s *Server) RunRolloutEngine(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.RolloutTick(ctx); err != nil && ctx.Err() == nil {
				s.Log.Error("rollout engine", "err", err)
			}
		}
	}
}

// RolloutTick advances every active rollout as far as it can go now.
func (s *Server) RolloutTick(ctx context.Context) error {
	if err := s.releaseRetries(ctx); err != nil {
		return err
	}
	if err := s.releaseWindows(ctx); err != nil {
		return err
	}
	if err := s.releaseSlots(ctx); err != nil {
		return err
	}
	if err := s.metricsTick(ctx); err != nil {
		return err
	}
	if err := s.webhookTick(ctx); err != nil {
		return err
	}
	if err := s.usageTick(ctx); err != nil {
		return err
	}
	type active struct{ ID, TenantID int64 }
	var actives []active
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, tenant_id FROM rollouts
			WHERE status = 'running' OR (status = 'scheduled' AND start_at <= now()) ORDER BY id`)
		if err != nil {
			return err
		}
		actives, err = pgx.CollectRows(rows, pgx.RowToStructByPos[active])
		return err
	})
	if err != nil {
		return err
	}
	var firstErr error
	for _, a := range actives {
		err := s.Store.InTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
			return advanceRollout(ctx, tx, a.TenantID, a.ID)
		})
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("rollout %d: %w", a.ID, err)
		}
	}
	return firstErr
}

func advanceRollout(ctx context.Context, tx pgx.Tx, tenantID, id int64) error {
	// Another server instance may be at the same rollout: leave it to it.
	var status, kind string
	var releaseID int64
	var success, errorPct int
	var stepTimeout *int
	var retry retryRule
	var rawWindow, rawConditions []byte
	var health rolloutHealth
	err := tx.QueryRow(ctx, `SELECT status, kind, release_id, success_percent, error_percent, step_timeout_seconds,
		retries, retry_wait_seconds, maintenance_window, metric_conditions, metric_fail_percent, metric_wait_seconds
		FROM rollouts WHERE id = $1 FOR UPDATE SKIP LOCKED`, id).
		Scan(&status, &kind, &releaseID, &success, &errorPct, &stepTimeout, &retry.Retries, &retry.WaitSeconds,
			&rawWindow, &rawConditions, &health.FailPercent, &health.WaitSeconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(rawConditions, &health.Conditions); err != nil {
		return err
	}
	if status == "scheduled" {
		status = "running"
		if _, err := tx.Exec(ctx, `UPDATE rollouts SET status = 'running', updated_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		if err := store.Audit(ctx, tx, tenantID, "server", "rollout.started", map[string]any{"rollout": id}); err != nil {
			return err
		}
	}
	if status != "running" {
		return nil
	}
	finish := func(newStatus, note, event string) error {
		if _, err := tx.Exec(ctx, `UPDATE rollouts SET status = $2, note = $3, updated_at = now() WHERE id = $1`,
			id, newStatus, note); err != nil {
			return err
		}
		return store.Audit(ctx, tx, tenantID, "server", event, map[string]any{"rollout": id, "note": note})
	}

	// done closes a step whose devices have installed, or says that it
	// is still being watched for the rollout's conditions on metrics.
	// The step goes on being closed by "done" at every look until the
	// watch is over; what is to be told once is told when it starts.
	done := func(g *groupState, timedOut bool) (closed bool, err error) {
		if len(health.Conditions) > 0 {
			var began bool
			if err := tx.QueryRow(ctx, `SELECT watch_from IS NULL FROM rollout_groups WHERE id = $1`, g.ID).
				Scan(&began); err != nil {
				return false, err
			}
			state, note, err := health.watchStep(ctx, tx, g)
			if err != nil {
				return false, err
			}
			if began && timedOut {
				if _, err := tx.Exec(ctx, `UPDATE rollout_groups SET timed_out = true WHERE id = $1`, g.ID); err != nil {
					return false, err
				}
			}
			switch state {
			case stepWatching:
				return false, nil
			case stepUnwell:
				return false, finish("paused", note, "rollout.paused")
			}
			_, err = tx.Exec(ctx, `UPDATE rollout_groups SET status = 'finished', finished_at = now() WHERE id = $1`, g.ID)
			return err == nil, err
		}
		_, err = tx.Exec(ctx, `UPDATE rollout_groups SET status = 'finished', finished_at = now(),
			timed_out = $2 WHERE id = $1`, g.ID, timedOut)
		return err == nil, err
	}

	for {
		groups, err := rolloutGroups(ctx, tx, id)
		if err != nil {
			return err
		}
		var g *groupState
		for i := range groups {
			if groups[i].Status != "finished" {
				g = &groups[i]
				break
			}
		}
		if g == nil {
			return finish("finished", "All steps are done.", "rollout.finished")
		}
		if g.Status == "scheduled" {
			if err := startGroup(ctx, tx, tenantID, id, g.ID, releaseID, kind, retry, storedWindow(rawWindow)); err != nil {
				return err
			}
			continue // look at it again with its deployments
		}
		if len(health.Conditions) > 0 {
			// A step that is being watched has had its devices install:
			// only the watch decides about it now.
			var watching bool
			if err := tx.QueryRow(ctx, `SELECT watch_from IS NOT NULL FROM rollout_groups WHERE id = $1`, g.ID).
				Scan(&watching); err != nil {
				return err
			}
			if watching {
				closed, err := done(g, g.TimedOut)
				if err != nil || !closed {
					return err
				}
				continue
			}
		}
		switch {
		case g.Failed*100 > errorPct*g.Devices:
			return finish("paused", fmt.Sprintf("Step %d: %d of %d devices failed, more than %d %%.",
				g.Position, g.Failed, g.Devices, errorPct), "rollout.paused")
		case g.Installed*100 >= success*g.Devices:
			closed, err := done(g, false)
			if err != nil || !closed {
				return err // an error, paused, or still being watched
			}
			continue // the next group
		case g.Open == 0:
			// Nothing is running any more and the group did not get
			// there: a person has to decide.
			return finish("paused", fmt.Sprintf("Step %d ended with %d of %d devices installed, below %d %%.",
				g.Position, g.Installed, g.Devices, success), "rollout.paused")
		case stepTimeout != nil && g.ClockAt != nil &&
			time.Since(*g.ClockAt) >= time.Duration(*stepTimeout)*time.Second:
			// The step has had its time. The devices that have not
			// answered are left behind, with their deployments open:
			// they get the release when they come back. The step is
			// judged by the devices that have answered.
			limit := (time.Duration(*stepTimeout) * time.Second).String()
			answered := g.Devices - g.Open
			if answered == 0 {
				return finish("paused", fmt.Sprintf("Step %d: none of its %d devices answered within %s.",
					g.Position, g.Devices, limit), "rollout.paused")
			}
			if g.Installed*100 < success*answered {
				return finish("paused", fmt.Sprintf(
					"Step %d: after %s, %d of the %d devices that answered have installed, below %d %%; %d have not answered.",
					g.Position, limit, g.Installed, answered, success, g.Open), "rollout.paused")
			}
			if !g.TimedOut {
				if err := store.Audit(ctx, tx, tenantID, "server", "rollout.step.timeout", map[string]any{
					"rollout": id, "step": g.Position, "installed": g.Installed, "left_behind": g.Open}); err != nil {
					return err
				}
			}
			closed, err := done(g, true)
			if err != nil || !closed {
				return err // an error, paused, or still being watched
			}
			continue // the next group
		}
		return nil // the group is still at work
	}
}

// startGroup creates the deployments of a group. A device that runs the
// release already is skipped and counts as installed.
func startGroup(ctx context.Context, tx pgx.Tx, tenantID, rolloutID, groupID, releaseID int64, kind string,
	retry retryRule, win *window.Window) error {
	rows, err := tx.Query(ctx, `SELECT d.id, coalesce(d.installed_release_id = $2, false), d.disabled
		FROM rollout_targets t JOIN devices d ON d.id = t.device_id
		WHERE t.group_id = $1 ORDER BY d.id FOR UPDATE OF d`, groupID, releaseID)
	if err != nil {
		return err
	}
	type target struct {
		DeviceID  int64
		Installed bool
		Disabled  bool
	}
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[target])
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.Installed || t.Disabled {
			// A disabled device cannot fetch anything; it does not hold
			// the group up.
			if _, err := tx.Exec(ctx, `UPDATE rollout_targets SET skipped = true
				WHERE rollout_id = $1 AND device_id = $2`, rolloutID, t.DeviceID); err != nil {
				return err
			}
			continue
		}
		actionID, err := assign(ctx, tx, tenantID, t.DeviceID, releaseID, kind, "rollout "+strconv.FormatInt(rolloutID, 10), &rolloutID, retry, win)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE rollout_targets SET action_id = $3
			WHERE rollout_id = $1 AND device_id = $2`, rolloutID, t.DeviceID, actionID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE rollout_groups SET status = 'running', started_at = now(), clock_at = now() WHERE id = $1`, groupID)
	return err
}
