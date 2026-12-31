// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Groups of devices. A group is a name for the devices of a tenant that
// match conditions: a hardware type, a location, tags, attributes. Nobody
// puts a device into a group: it is in the group while it matches, so a
// device that is added later, or moved to another location, is in the
// right groups by itself. A rollout can be made for a group.

func (s *Server) registerGroups(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/groups", s.mgmt(s.listGroups))
	mux.HandleFunc("POST "+t+"/groups", s.mgmt(s.createGroup))
	mux.HandleFunc("GET "+t+"/groups/{group}", s.mgmt(s.getGroup))
	mux.HandleFunc("DELETE "+t+"/groups/{group}", s.mgmt(s.deleteGroup))
}

// hardwareOf is the hardware type of a device as SQL: what an operator
// set, or else what the device reports as the attribute "hardware".
// %s is the table's name or alias.
const hardwareOf = `coalesce(nullif(%[1]s.hardware, ''), %[1]s.attributes->>'hardware', '')`

// checkLabel checks a hardware type or location.
func checkLabel(what, v string) error {
	if len(v) > 128 || strings.TrimSpace(v) != v || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errf(http.StatusBadRequest, what+" is at most 128 characters, without control characters or spaces around it")
	}
	return nil
}

// groupFilter reads the conditions of the group named.
func groupFilter(m *mgmtCtx, name string) (deviceFilter, error) {
	var raw []byte
	err := m.tx.QueryRow(m.ctx(), `SELECT filter FROM device_groups WHERE name = $1`, name).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return deviceFilter{}, errf(http.StatusBadRequest, "no such group")
	}
	if err != nil {
		return deviceFilter{}, err
	}
	var f deviceFilter
	return f, json.Unmarshal(raw, &f)
}

// resolve reads the conditions of the filter's group, which where() needs.
func (f *deviceFilter) resolve(m *mgmtCtx) error {
	if f.RestOfRollout != 0 {
		var exists bool
		if err := m.tx.QueryRow(m.ctx(), `SELECT EXISTS (SELECT 1 FROM rollouts WHERE id = $1)`, f.RestOfRollout).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errf(http.StatusBadRequest, "rest_of_rollout: no such rollout")
		}
	}
	if f.Group == "" {
		return nil
	}
	g, err := groupFilter(m, f.Group)
	f.group = &g
	return err
}

func (s *Server) groupJSON(m *mgmtCtx, name string, raw []byte, created time.Time, createdBy string) (map[string]any, error) {
	var f deviceFilter
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	cond, args, err := f.where()
	if err != nil {
		return nil, err
	}
	var devices int
	if err := m.tx.QueryRow(m.ctx(), `SELECT count(*) FROM devices WHERE `+cond, args...).Scan(&devices); err != nil {
		return nil, err
	}
	if f.Tags == nil {
		f.Tags = []string{}
	}
	if f.Attributes == nil {
		f.Attributes = map[string]string{}
	}
	return map[string]any{"name": name, "hardware": f.Hardware, "location": f.Location, "tags": f.Tags,
		"attributes": f.Attributes, "devices": devices, "created_at": created, "created_by": createdBy}, nil
}

func (s *Server) listGroups(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT name, filter, created_at, created_by FROM device_groups ORDER BY name`)
	if err != nil {
		return 0, nil, err
	}
	type row struct {
		name, by string
		filter   []byte
		created  time.Time
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var g row
		return g, r.Scan(&g.name, &g.filter, &g.created, &g.by)
	})
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, g := range all {
		j, err := s.groupJSON(m, g.name, g.filter, g.created, g.by)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, j)
	}
	return http.StatusOK, out, nil
}

func (s *Server) getGroup(m *mgmtCtx) (int, any, error) {
	name := m.r.PathValue("group")
	var raw []byte
	var created time.Time
	var by string
	err := m.tx.QueryRow(m.ctx(), `SELECT filter, created_at, created_by FROM device_groups WHERE name = $1`,
		name).Scan(&raw, &created, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	out, err := s.groupJSON(m, name, raw, created, by)
	if err != nil {
		return 0, nil, err
	}
	// One group is shown with how its devices are doing. These count
	// all devices that match, the disabled ones as well.
	var f deviceFilter
	if err := json.Unmarshal(raw, &f); err != nil {
		return 0, nil, err
	}
	cond, args := `true`, []any{m.tenant.PollingSeconds}
	if err := f.conditions(&cond, &args); err != nil {
		return 0, nil, err
	}
	var total, online, overdue, never, disabled int
	if err := m.tx.QueryRow(m.ctx(), `SELECT count(*),
		count(*) FILTER (WHERE last_poll >= now() - `+onlineWindow+`),
		count(*) FILTER (WHERE last_poll < now() - `+onlineWindow+`),
		count(*) FILTER (WHERE last_poll IS NULL),
		count(*) FILTER (WHERE disabled) FROM devices WHERE `+cond, args...).
		Scan(&total, &online, &overdue, &never, &disabled); err != nil {
		return 0, nil, err
	}
	out["status"] = map[string]int{"total": total, "online": online, "overdue": overdue,
		"never_seen": never, "disabled": disabled}

	rows, err := m.tx.Query(m.ctx(), `SELECT r.id, r.name, r.version, count(*) FROM devices
		LEFT JOIN releases r ON r.id = devices.installed_release_id
		WHERE $1::int IS NOT NULL AND `+cond+` GROUP BY r.id ORDER BY count(*) DESC, r.id`, args...)
	if err != nil {
		return 0, nil, err
	}
	installed := []map[string]any{}
	for rows.Next() {
		var id *int64
		var relName, version *string
		var n int
		if err := rows.Scan(&id, &relName, &version, &n); err != nil {
			rows.Close()
			return 0, nil, err
		}
		entry := map[string]any{"release": nil, "devices": n}
		if id != nil {
			entry["release"] = map[string]any{"id": *id, "name": *relName, "version": *version}
		}
		installed = append(installed, entry)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	out["installed"] = installed

	// The rollouts that were made for this group, newest first.
	rows, err = m.tx.Query(m.ctx(), `SELECT o.id, o.name, o.status, r.name, r.version FROM rollouts o
		JOIN releases r ON r.id = o.release_id WHERE o.filter->>'group' = $1 ORDER BY o.id DESC LIMIT 20`, name)
	if err != nil {
		return 0, nil, err
	}
	rollouts := []map[string]any{}
	for rows.Next() {
		var id int64
		var rolloutName, status, relName, version string
		if err := rows.Scan(&id, &rolloutName, &status, &relName, &version); err != nil {
			rows.Close()
			return 0, nil, err
		}
		rollouts = append(rollouts, map[string]any{"id": id, "name": rolloutName, "status": status,
			"release": map[string]any{"name": relName, "version": version}})
	}
	rows.Close()
	out["rollouts"] = rollouts
	return http.StatusOK, out, rows.Err()
}

func (s *Server) createGroup(m *mgmtCtx) (int, any, error) {
	var in struct {
		Name       string            `json:"name"`
		Hardware   string            `json:"hardware"`
		Location   string            `json:"location"`
		Tags       []string          `json:"tags"`
		Attributes map[string]string `json:"attributes"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if !channelRE.MatchString(in.Name) {
		return 0, nil, errf(http.StatusBadRequest,
			"a group name is 1 to 63 characters of A-Z a-z 0-9 _ . - and starts with a letter or digit")
	}
	if err := checkLabel("hardware", in.Hardware); err != nil {
		return 0, nil, err
	}
	if err := checkLabel("location", in.Location); err != nil {
		return 0, nil, err
	}
	if len(in.Tags) > 32 || len(in.Attributes) > 32 {
		return 0, nil, errf(http.StatusBadRequest, "at most 32 tags and 32 attributes")
	}
	for _, tag := range in.Tags {
		if !tagRE.MatchString(tag) {
			return 0, nil, errf(http.StatusBadRequest,
				"a tag is 1 to 63 characters of A-Z a-z 0-9 _ . : - and starts with a letter or digit")
		}
	}
	for k, v := range in.Attributes {
		if k == "" || len(k) > 128 || len(v) > 512 {
			return 0, nil, errf(http.StatusBadRequest, "an attribute has a name of 1 to 128 and a value of at most 512 characters")
		}
	}
	if in.Hardware == "" && in.Location == "" && len(in.Tags) == 0 && len(in.Attributes) == 0 {
		return 0, nil, errf(http.StatusBadRequest,
			"a group needs a condition: hardware, location, tags or attributes")
	}
	raw, err := json.Marshal(deviceFilter{Hardware: in.Hardware, Location: in.Location, Tags: in.Tags,
		Attributes: in.Attributes})
	if err != nil {
		return 0, nil, err
	}
	tag, err := m.tx.Exec(m.ctx(), `INSERT INTO device_groups (tenant_id, name, filter, created_by)
		VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, name) DO NOTHING`, m.tenant.ID, in.Name, raw, m.caller.actor())
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, errf(http.StatusConflict, "a group with this name exists")
	}
	if err := m.audit("group.created", map[string]any{"group": in.Name, "filter": json.RawMessage(raw)}); err != nil {
		return 0, nil, err
	}
	out, err := s.groupJSON(m, in.Name, raw, time.Now(), m.caller.actor())
	return http.StatusCreated, out, err
}

// deleteGroup removes a group. Its devices are not touched, and rollouts
// made for it go on: their devices were fixed when they were created.
func (s *Server) deleteGroup(m *mgmtCtx) (int, any, error) {
	name := m.r.PathValue("group")
	tag, err := m.tx.Exec(m.ctx(), `DELETE FROM device_groups WHERE name = $1`, name)
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, store.ErrNotFound
	}
	return http.StatusNoContent, nil, m.audit("group.deleted", map[string]any{"group": name})
}

// conditions adds the filter's own conditions on the table devices to an
// SQL condition and its arguments.
func (f deviceFilter) conditions(cond *string, args *[]any) error {
	add := func(sql string, arg any) {
		*args = append(*args, arg)
		*cond += fmt.Sprintf(sql, len(*args))
	}
	if len(f.Tags) > 0 {
		add(` AND devices.tags @> $%d`, f.Tags)
	}
	if len(f.Attributes) > 0 {
		raw, err := json.Marshal(f.Attributes)
		if err != nil {
			return err
		}
		add(` AND devices.attributes @> $%d::jsonb`, raw)
	}
	if len(f.ControllerIDs) > 0 {
		add(` AND devices.controller_id = ANY($%d)`, f.ControllerIDs)
	}
	if f.Channel != "" {
		add(` AND devices.channel_id = (SELECT id FROM channels WHERE name = $%d)`, f.Channel)
	}
	if f.Hardware != "" {
		add(` AND `+fmt.Sprintf(hardwareOf, "devices")+` = $%d`, f.Hardware)
	}
	if f.Location != "" {
		add(` AND devices.location = $%d`, f.Location)
	}
	if f.RestOfRollout != 0 {
		// A device that was left out because it had the release, or
		// whose deployment finished, has installed.
		add(` AND devices.id IN (SELECT t.device_id FROM rollout_targets t LEFT JOIN actions a ON a.id = t.action_id
			WHERE t.rollout_id = $%d AND NOT t.skipped AND a.status IS DISTINCT FROM 'finished')`, f.RestOfRollout)
	}
	return nil
}
