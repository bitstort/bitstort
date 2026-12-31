// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bitstort/internal/version"
)

// The record of a rollout is one document with everything the server
// knows about it: what was deployed, with the hashes of its files and of
// its SBOM, to which devices, on whose word, and how it ended on each
// device. It is what is handed to somebody who asks how an update was
// brought out: a customer, an auditor, an authority.
//
// The record is a statement of this server, as true as its database. It
// is not signed.

// recordDevice is what the record says of one device.
type recordDevice struct {
	ControllerID string     `json:"controller_id"`
	Name         string     `json:"name"`
	Hardware     string     `json:"hardware"`
	Step         int        `json:"step"`
	Result       string     `json:"result"`
	Deployment   *int64     `json:"deployment"`
	Status       string     `json:"deployment_status"`
	Deployments  int        `json:"deployments"`
	Started      *time.Time `json:"started_at"`
	Ended        *time.Time `json:"ended_at"`
	Before       string     `json:"release_before"`
	Message      string     `json:"last_message"`
}

// Results of a device in a record.
const (
	resultInstalled  = "installed"
	resultHad        = "had the release"
	resultFailed     = "failed"
	resultCancelled  = "cancelled"
	resultOpen       = "open"
	resultNotReached = "not reached"
)

func (s *Server) rolloutRecord(m *mgmtCtx) (map[string]any, []recordDevice, error) {
	id, err := m.rolloutID()
	if err != nil {
		return nil, nil, err
	}
	rollout, err := rolloutJSON(m.ctx(), m.tx, id, true)
	if err != nil {
		return nil, nil, err
	}
	releaseID := rollout["release"].(map[string]any)["id"].(int64)
	release, err := m.releaseJSON(releaseID)
	if err != nil {
		return nil, nil, err
	}

	rows, err := m.tx.Query(m.ctx(), `SELECT d.controller_id, d.name, `+hardwareD+`, g.position, t.skipped,
		a.id, coalesce(a.status, ''), a.created_at, a.updated_at,
		coalesce(pr.name || ' ' || pr.version, ''),
		(SELECT count(*) FROM actions x WHERE x.rollout_id = $1 AND x.device_id = d.id),
		coalesce((SELECT s.details FROM action_status s WHERE s.action_id = a.id AND s.source = 'device'
			AND s.details <> '[]'::jsonb ORDER BY s.id DESC LIMIT 1), '[]'::jsonb)
		FROM rollout_targets t JOIN devices d ON d.id = t.device_id JOIN rollout_groups g ON g.id = t.group_id
		LEFT JOIN LATERAL (SELECT * FROM actions x WHERE x.rollout_id = $1 AND x.device_id = t.device_id
			ORDER BY x.id DESC LIMIT 1) a ON true
		LEFT JOIN releases pr ON pr.id = a.previous_release_id
		WHERE t.rollout_id = $1 ORDER BY g.position, d.controller_id`, id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	devices := []recordDevice{}
	summary := map[string]int{resultInstalled: 0, resultHad: 0, resultFailed: 0, resultCancelled: 0, resultOpen: 0, resultNotReached: 0}
	for rows.Next() {
		var d recordDevice
		var skipped bool
		var updated *time.Time
		var details []byte
		if err := rows.Scan(&d.ControllerID, &d.Name, &d.Hardware, &d.Step, &skipped, &d.Deployment, &d.Status,
			&d.Started, &updated, &d.Before, &d.Deployments, &details); err != nil {
			return nil, nil, err
		}
		switch {
		case skipped:
			d.Result = resultHad
		case d.Deployment == nil:
			d.Result = resultNotReached
		case d.Status == "finished":
			d.Result, d.Ended = resultInstalled, updated
		case d.Status == "error":
			d.Result, d.Ended = resultFailed, updated
		case d.Status == "canceled":
			d.Result, d.Ended = resultCancelled, updated
		default:
			d.Result = resultOpen
		}
		var lines []string
		if json.Unmarshal(details, &lines) == nil {
			d.Message = strings.Join(lines, "; ")
			if len(d.Message) > 500 {
				d.Message = strings.ToValidUTF8(d.Message[:500], "") + "…"
			}
		}
		summary[d.Result]++
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows.Close()

	// What people and the server did with the rollout.
	arows, err := m.tx.Query(m.ctx(), `SELECT at, actor, event, detail FROM audit_log
		WHERE event LIKE 'rollout.%' AND (detail->>'rollout' = $1 OR detail->>'new_rollout' = $1) ORDER BY id`,
		strconv.FormatInt(id, 10))
	if err != nil {
		return nil, nil, err
	}
	defer arows.Close()
	events := []map[string]any{}
	for arows.Next() {
		var at time.Time
		var actor, event string
		var detail []byte
		if err := arows.Scan(&at, &actor, &event, &detail); err != nil {
			return nil, nil, err
		}
		events = append(events, map[string]any{"at": at, "actor": actor, "event": event, "detail": json.RawMessage(detail)})
	}
	if err := arows.Err(); err != nil {
		return nil, nil, err
	}
	total := map[string]any{"devices": len(devices)}
	for k, n := range summary {
		total[strings.ReplaceAll(k, " ", "_")] = n
	}
	return map[string]any{
		"record":       "rollout",
		"generated_at": time.Now().UTC(),
		"generated_by": m.caller.actor(),
		"server":       map[string]any{"software": "Bitstort", "version": version.String()},
		"tenant":       map[string]any{"name": m.tenant.Name, "display_name": m.tenant.DisplayName},
		"rollout":      rollout,
		// With the hashes of its files and of its SBOM.
		"release": release,
		"summary": total,
		"devices": devices,
		"events":  events,
	}, devices, nil
}

// csvCell keeps a spreadsheet from taking a text for a formula.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// getRolloutRecord sends the record of a rollout as a file: JSON, or
// with ?format=csv the table of its devices alone.
func (s *Server) getRolloutRecord(w http.ResponseWriter, r *http.Request) {
	var record map[string]any
	var devices []recordDevice
	_, _, err := s.runMgmt(r, "viewer", func(m *mgmtCtx) (int, any, error) {
		var err error
		record, devices, err = s.rolloutRecord(m)
		return 0, nil, err
	})
	format := r.URL.Query().Get("format")
	if err == nil && format != "" && format != "json" && format != "csv" {
		err = errf(http.StatusBadRequest, "format is json or csv")
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	name := fmt.Sprintf("rollout-%s-record", r.PathValue("rollout"))
	var body bytes.Buffer
	h := w.Header()
	if format == "csv" {
		out := csv.NewWriter(&body)
		out.Write([]string{"device", "name", "hardware", "step", "result", "deployment", "deployments", "started_at",
			"ended_at", "release_before", "last_message"})
		stamp := func(t *time.Time) string {
			if t == nil {
				return ""
			}
			return t.UTC().Format(time.RFC3339)
		}
		for _, d := range devices {
			dep := ""
			if d.Deployment != nil {
				dep = strconv.FormatInt(*d.Deployment, 10)
			}
			out.Write([]string{csvCell(d.ControllerID), csvCell(d.Name), csvCell(d.Hardware), strconv.Itoa(d.Step), d.Result,
				dep, strconv.Itoa(d.Deployments), stamp(d.Started), stamp(d.Ended), csvCell(d.Before), csvCell(d.Message)})
		}
		out.Flush()
		h.Set("Content-Type", "text/csv; charset=utf-8")
		name += ".csv"
	} else {
		enc := json.NewEncoder(&body)
		enc.SetIndent("", "  ")
		if err := enc.Encode(record); err != nil {
			s.writeError(w, r, err)
			return
		}
		h.Set("Content-Type", "application/json")
		name += ".json"
	}
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	w.Write(body.Bytes())
}
