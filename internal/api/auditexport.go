// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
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
)

// The audit log as a file, to keep it or to give it to another tool: as
// CSV for a spreadsheet, or as JSON Lines, one event a line, which log
// tools read as it is. Oldest first, as a log is read.

// maxAuditExport is how many events one file holds. More than that is
// asked for in parts, by time: a file that was cut short without saying
// so would be a bad record.
const maxAuditExport = 100000

// auditTime reads ?from= or ?to=: a time (RFC 3339) or a day
// (2026-12-31), which is the day in UTC. A day as the end is meant
// with all of it.
func auditTime(text string, end bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, text); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", text)
	if err != nil {
		return t, errf(http.StatusBadRequest, "from and to are a day such as 2026-12-31 or a time such as 2026-12-31T14:00:00Z")
	}
	if end {
		t = t.AddDate(0, 0, 1)
	}
	return t, nil
}

// exportAudit sends the audit log as a file: ?format=csv (the default)
// or jsonl, ?from= and ?to= for a time range, ?q= as in the list.
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	var body bytes.Buffer
	_, _, err := s.runMgmt(r, "viewer", func(m *mgmtCtx) (int, any, error) {
		if err := m.wholeTenant(); err != nil {
			return 0, nil, err
		}
		if format != "csv" && format != "jsonl" {
			return 0, nil, errf(http.StatusBadRequest, "format is csv or jsonl")
		}
		query, args := `SELECT id, at, actor, event, detail FROM audit_log WHERE true`, []any{}
		filter := map[string]any{"format": format}
		if text := strings.TrimSpace(r.URL.Query().Get("q")); text != "" {
			args = append(args, likePattern(text))
			query += ` AND (actor ILIKE $1 OR event ILIKE $1 OR detail::text ILIKE $1)`
			filter["q"] = text
		}
		for _, key := range []string{"from", "to"} {
			text := r.URL.Query().Get(key)
			if text == "" {
				continue
			}
			t, err := auditTime(text, key == "to")
			if err != nil {
				return 0, nil, err
			}
			args = append(args, t)
			if key == "from" {
				query += fmt.Sprintf(` AND at >= $%d`, len(args))
			} else {
				query += fmt.Sprintf(` AND at < $%d`, len(args))
			}
			filter[key] = text
		}
		rows, err := m.tx.Query(m.ctx(), query+fmt.Sprintf(` ORDER BY id LIMIT %d`, maxAuditExport+1), args...)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		table := csv.NewWriter(&body)
		lines := json.NewEncoder(&body)
		if format == "csv" {
			table.Write([]string{"id", "at", "tenant", "actor", "event", "detail"})
		}
		n := 0
		for rows.Next() {
			var id int64
			var at time.Time
			var actor, event string
			var detail []byte
			if err := rows.Scan(&id, &at, &actor, &event, &detail); err != nil {
				return 0, nil, err
			}
			if n++; n > maxAuditExport {
				return 0, nil, errf(http.StatusRequestEntityTooLarge,
					fmt.Sprintf("more than %d events: ask for a part of them with from and to", maxAuditExport))
			}
			stamp := at.UTC().Format(time.RFC3339)
			if format == "csv" {
				table.Write([]string{strconv.FormatInt(id, 10), stamp, m.tenant.Name, csvCell(actor), event,
					string(detail)})
			} else if err := lines.Encode(map[string]any{"id": id, "at": stamp, "tenant": m.tenant.Name,
				"actor": actor, "event": event, "detail": json.RawMessage(detail)}); err != nil {
				return 0, nil, err
			}
		}
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
		rows.Close()
		table.Flush()
		// That the log left the server is itself worth a line.
		filter["events"] = n
		return 0, nil, m.audit("audit.exported", filter)
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	h := w.Header()
	name := "audit-" + r.PathValue("tenant") + "-" + time.Now().UTC().Format("20060102") + "." + format
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		h.Set("Content-Type", "application/x-ndjson")
	}
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	w.Write(body.Bytes())
}
