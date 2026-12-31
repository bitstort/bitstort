// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
)

// The long lists (devices, deployments, device keys, the audit log) are
// read in pages: ?limit= entries from ?offset=. The answer stays the list
// itself; how many entries there are in all, with the same filter, is in
// the header X-Total-Count.

const (
	maxPage     = 1000
	headerTotal = "X-Total-Count"
)

type totalKey struct{}

// listTotal carries the number of entries of a list from the handler to
// whoever writes the answer.
type listTotal struct {
	n   int
	set bool
}

// withTotal gives the request a place for that number.
func withTotal(r *http.Request) (*http.Request, *listTotal) {
	t := &listTotal{}
	return r.WithContext(context.WithValue(r.Context(), totalKey{}, t)), t
}

func (m *mgmtCtx) setTotal(n int) {
	if t, ok := m.ctx().Value(totalKey{}).(*listTotal); ok {
		t.n, t.set = n, true
	}
}

// page reads ?limit= and ?offset=. Without a limit a list gives its
// first 1000 entries, as it did before there were pages.
func (m *mgmtCtx) page() (limit, offset int, err error) {
	q := m.r.URL.Query()
	limit = maxPage
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > maxPage {
			return 0, 0, errf(http.StatusBadRequest, "limit is 1 to 1000")
		}
	}
	if v := q.Get("offset"); v != "" {
		if offset, err = strconv.Atoi(v); err != nil || offset < 0 {
			return 0, 0, errf(http.StatusBadRequest, "offset is a number from 0")
		}
	}
	return limit, offset, nil
}

// count notes how many rows the query has, for the header.
func (m *mgmtCtx) count(query string, args ...any) error {
	var n int
	if err := m.tx.QueryRow(m.ctx(), `SELECT count(*) FROM (`+query+`) counted`, args...).Scan(&n); err != nil {
		return err
	}
	m.setTotal(n)
	return nil
}

// likePattern makes the text somebody searches for a pattern for ILIKE
// that finds it anywhere, with nothing in it read as a wildcard.
func likePattern(text string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%"
}
