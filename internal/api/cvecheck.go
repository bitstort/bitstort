// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/cve"
	"bitstort/internal/store"
)

// The check for vulnerabilities that became known after a release was
// built. The SBOM of a release names its software, with CPE names; the
// National Vulnerability Database (NVD) is asked what it knows of each
// product, the answer is kept, and the versions in the releases are
// compared with the ranges in it. What the SBOM itself records as fixed
// or as not affecting the software is shown as that and not as open.
//
// It is off unless whoever runs the server switches it on
// (BITSTORT_CVE_CHECK=nvd), and a tenant chooses it for its releases:
// the server calls out, and the names of the software go to the NVD.
//
// The work is done by one loop, a product at a time, slowly: the NVD
// allows few requests. A product is asked about again after a day, and
// then only for what changed.

const (
	// cveRefresh is after how long a product is asked about again, and
	// cveRetry after how long one that failed.
	cveRefresh = 24 * time.Hour
	cveRetry   = time.Hour
	// cveFullAfter: the NVD gives changes for at most 120 days back;
	// after a longer gap everything is fetched anew.
	cveFullAfter = 100 * 24 * time.Hour
	cvePageSize  = 2000
	// cveEventIDs is how many identifiers an event names.
	cveEventIDs = 20
)

// cvePause is the wait between two requests: the NVD allows 5 in 30
// seconds without a key and 50 with one.
func (s *Server) cvePause() time.Duration {
	if s.cveNoPause {
		return 0
	}
	if s.Cfg.NVDAPIKey != "" {
		return 700 * time.Millisecond
	}
	return 6500 * time.Millisecond
}

// RunCVECheck does the check until ctx ends. It returns at once where
// the check is not switched on.
func (s *Server) RunCVECheck(ctx context.Context) {
	if s.Cfg.CVECheck == "" {
		return
	}
	for {
		worked, err := s.CVECheckStep(ctx)
		if err != nil && ctx.Err() == nil {
			s.Log.Error("check for vulnerabilities", "err", err)
		}
		wait := s.cvePause()
		if !worked || err != nil {
			wait = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// CVECheckStep does one piece of the work: it asks the database about
// one product that is due, or compares one release that is new. worked
// is false when there was nothing to do.
func (s *Server) CVECheckStep(ctx context.Context) (worked bool, err error) {
	if s.Cfg.CVECheck == "" {
		return false, nil
	}
	if err := s.cveNeeded(ctx); err != nil {
		return false, err
	}
	product, synced, ok, err := s.cveClaim(ctx)
	if err != nil {
		return false, err
	}
	if ok {
		return true, s.cveProduct(ctx, product, synced)
	}
	return s.cveNewRelease(ctx)
}

// cvePackage is a piece of software of a release that can be checked.
type cvePackage struct {
	component string
	product   cve.Product
}

// cvePackages reads the software of a release that has a CPE name; like
// is a pattern for the names, or empty for all.
func cvePackages(ctx context.Context, tx pgx.Tx, releaseID int64, like string) ([]cvePackage, error) {
	query, args := `SELECT DISTINCT component, version, cpe FROM sbom_packages WHERE release_id = $1 AND cpe <> ''`, []any{releaseID}
	if like != "" {
		query += ` AND cpe LIKE $2`
		args = append(args, like)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[cvePackage]bool{}
	var out []cvePackage
	for rows.Next() {
		var component, version, name string
		if err := rows.Scan(&component, &version, &name); err != nil {
			return nil, err
		}
		p, ok := cve.ParseCPE(name)
		if !ok {
			continue
		}
		if p.Version == "" {
			p.Version = version
		}
		pkg := cvePackage{component, p}
		if !seen[pkg] {
			seen[pkg] = true
			out = append(out, pkg)
		}
	}
	return out, rows.Err()
}

// checkedReleases is the condition for the SBOMs that are checked: of
// tenants that chose the check, of releases that were not deleted.
const checkedReleases = `FROM sboms s JOIN tenants t ON t.id = s.tenant_id JOIN releases r ON r.id = s.release_id
	WHERE t.cve_check AND t.status = 'active' AND r.deleted_at IS NULL`

// cveNeeded makes the products known that the checked releases have.
func (s *Server) cveNeeded(ctx context.Context) error {
	// Not at every step: the list changes when an SBOM is uploaded.
	if last := s.cveListed.Load(); time.Now().Unix()-last < 60 && !s.cveNoPause {
		return nil
	}
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT p.cpe FROM sbom_packages p WHERE p.cpe <> '' AND p.release_id IN
			(SELECT s.release_id `+checkedReleases+`)`)
		if err != nil {
			return err
		}
		keys := map[string]bool{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			if p, ok := cve.ParseCPE(name); ok {
				keys[p.Key()] = true
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		list := make([]string, 0, len(keys))
		for k := range keys {
			list = append(list, k)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cve_products (product) SELECT unnest($1::text[])
			ON CONFLICT DO NOTHING`, list); err != nil {
			return err
		}
		// A product that no release has any more is forgotten.
		_, err = tx.Exec(ctx, `DELETE FROM cve_products WHERE NOT (product = ANY($1::text[]))`, list)
		return err
	})
	if err == nil {
		s.cveListed.Store(time.Now().Unix())
	}
	return err
}

// cveClaim takes the product that waited longest. The next try is moved
// into the future at once, so that another server leaves it alone and a
// product that fails is not asked about in a loop.
func (s *Server) cveClaim(ctx context.Context) (product string, synced *time.Time, ok bool, err error) {
	err = s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE cve_products SET next_try = now() + $1::interval WHERE product =
			(SELECT product FROM cve_products WHERE next_try <= now() ORDER BY checked_at NULLS FIRST, product
				LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING product, synced_to`, cveRetry.String()).Scan(&product, &synced)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	return product, synced, ok, err
}

// cveFetch asks the NVD about a product: everything, or with since what
// changed from then on. The product is named without a version, with
// any vendor where none is known.
func (s *Server) cveFetch(ctx context.Context, product string, since *time.Time, now time.Time) ([]cve.Entry, error) {
	vendor, name, _ := strings.Cut(product, ":")
	var all []cve.Entry
	for start := 0; ; {
		q := url.Values{}
		q.Set("virtualMatchString", "cpe:2.3:*:"+vendor+":"+name)
		q.Set("resultsPerPage", strconv.Itoa(cvePageSize))
		q.Set("startIndex", strconv.Itoa(start))
		if since != nil {
			q.Set("lastModStartDate", since.UTC().Format("2006-01-02T15:04:05.000Z"))
			q.Set("lastModEndDate", now.UTC().Format("2006-01-02T15:04:05.000Z"))
		}
		req, err := http.NewRequestWithContext(ctx, "GET", s.Cfg.NVDURL+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "bitstort")
		if s.Cfg.NVDAPIKey != "" {
			req.Header.Set("apiKey", s.Cfg.NVDAPIKey)
		}
		resp, err := s.cveClient.Do(req)
		if err != nil {
			// Without the address: it can hold nothing secret, but the
			// text is shown to the provider as it is.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return nil, fmt.Errorf("no answer: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			// The NVD says in a header what it did not like.
			if msg := resp.Header.Get("message"); msg != "" {
				return nil, fmt.Errorf("the database answered %d: %s", resp.StatusCode, cleanText(msg, 200))
			}
			return nil, fmt.Errorf("the database answered %d", resp.StatusCode)
		}
		page, err := cve.ReadPage(resp.Body, name)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("the answer of the database cannot be read: %v", err)
		}
		all = append(all, page.Entries...)
		start += page.PerPage
		if page.PerPage <= 0 || start >= page.Total {
			return all, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.cvePause()):
		}
	}
}

// cveProduct asks about one product, keeps the answer, and compares the
// releases that have the product.
func (s *Server) cveProduct(ctx context.Context, product string, synced *time.Time) error {
	now := time.Now()
	var since *time.Time
	if synced != nil && now.Sub(*synced) < cveFullAfter {
		// An hour twice: what changed while the last answer was read.
		t := synced.Add(-time.Hour)
		since = &t
	}
	entries, err := s.cveFetch(ctx, product, since, now)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Said to the provider, and tried again later.
		return s.Store.InProvider(ctx, func(tx pgx.Tx) error {
			_, err2 := tx.Exec(ctx, `UPDATE cve_products SET error = $2 WHERE product = $1`, product, err.Error())
			return err2
		})
	}
	return s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		if since == nil {
			if _, err := tx.Exec(ctx, `DELETE FROM cve_entries WHERE product = $1`, product); err != nil {
				return err
			}
		}
		for _, e := range entries {
			if e.Rejected || len(e.Ranges) == 0 {
				// Withdrawn, or no longer about this product.
				if _, err := tx.Exec(ctx, `DELETE FROM cve_entries WHERE product = $1 AND id = $2`, product, e.ID); err != nil {
					return err
				}
				continue
			}
			ranges, err := json.Marshal(e.Ranges)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO cve_entries (product, id, severity, score, summary, published, modified, ranges)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
				ON CONFLICT (product, id) DO UPDATE SET severity = EXCLUDED.severity, score = EXCLUDED.score,
					summary = EXCLUDED.summary, published = EXCLUDED.published, modified = EXCLUDED.modified,
					ranges = EXCLUDED.ranges`,
				product, e.ID, e.Severity, e.Score, e.Summary, cveTime(e.Published), cveTime(e.Modified), ranges); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE cve_products SET checked_at = now(), synced_to = $2, error = '',
			next_try = now() + $3::interval, entries = (SELECT count(*) FROM cve_entries WHERE product = $1)
			WHERE product = $1`, product, now, cveRefresh.String()); err != nil {
			return err
		}
		// The releases that were compared already and have this product:
		// new ones are compared as a whole, later.
		vendor, name, _ := strings.Cut(product, ":")
		like := "cpe:%:" + likeEscape(vendor) + ":" + likeEscape(name) + "%"
		rows, err := tx.Query(ctx, `SELECT s.release_id, s.tenant_id `+checkedReleases+` AND s.cve_checked_at IS NOT NULL
			AND EXISTS (SELECT 1 FROM sbom_packages p WHERE p.release_id = s.release_id AND p.cpe LIKE $1)`, like)
		if err != nil {
			return err
		}
		type rel struct{ id, tenant int64 }
		releases, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (rel, error) {
			var r rel
			return r, row.Scan(&r.id, &r.tenant)
		})
		if err != nil {
			return err
		}
		if len(releases) == 0 {
			return nil
		}
		known, err := cveEntries(ctx, tx, []string{product})
		if err != nil {
			return err
		}
		for _, r := range releases {
			if err := cveCompare(ctx, tx, r.tenant, r.id, like, []string{product}, known); err != nil {
				return err
			}
		}
		return nil
	})
}

func cveTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// likeEscape makes a text stand for itself in a LIKE pattern.
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// cveEntries reads what is kept about products.
func cveEntries(ctx context.Context, tx pgx.Tx, products []string) (map[string][]cve.Entry, error) {
	rows, err := tx.Query(ctx, `SELECT product, id, severity, score, summary, ranges FROM cve_entries
		WHERE product = ANY($1::text[])`, products)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]cve.Entry{}
	for rows.Next() {
		var product string
		var e cve.Entry
		var score float32
		var ranges []byte
		if err := rows.Scan(&product, &e.ID, &e.Severity, &score, &e.Summary, &ranges); err != nil {
			return nil, err
		}
		e.Score = float64(score)
		if err := json.Unmarshal(ranges, &e.Ranges); err != nil {
			return nil, err
		}
		out[product] = append(out[product], e)
	}
	return out, rows.Err()
}

// cveNewRelease compares one release that was not compared yet, once
// all its products were asked about.
func (s *Server) cveNewRelease(ctx context.Context) (bool, error) {
	worked := false
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.release_id, s.tenant_id `+checkedReleases+` AND s.cve_checked_at IS NULL
			ORDER BY s.release_id FOR UPDATE OF s SKIP LOCKED`)
		if err != nil {
			return err
		}
		type rel struct{ id, tenant int64 }
		waiting, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (rel, error) {
			var r rel
			return r, row.Scan(&r.id, &r.tenant)
		})
		if err != nil {
			return err
		}
		for _, r := range waiting {
			packages, err := cvePackages(ctx, tx, r.id, "")
			if err != nil {
				return err
			}
			keys := []string{}
			for _, p := range packages {
				if !slices.Contains(keys, p.product.Key()) {
					keys = append(keys, p.product.Key())
				}
			}
			var unasked int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM unnest($1::text[]) k WHERE NOT EXISTS
				(SELECT 1 FROM cve_products c WHERE c.product = k AND c.checked_at IS NOT NULL)`, keys).Scan(&unasked); err != nil {
				return err
			}
			if unasked > 0 {
				// Its products come first; the release waits for them.
				continue
			}
			known, err := cveEntries(ctx, tx, keys)
			if err != nil {
				return err
			}
			if err := cveCompare(ctx, tx, r.tenant, r.id, "", keys, known); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE sboms SET cve_checked_at = now() WHERE release_id = $1`, r.id); err != nil {
				return err
			}
			worked = true
			// One release a step.
			return nil
		}
		return nil
	})
	return worked, err
}

// cveCompare compares the software of a release with what is known of
// the products named, and makes release_cves say the same: what is new
// is added, what no longer holds is removed. like narrows the software
// to that of the products, or is empty for all of it. New open findings
// are an event of the tenant.
func cveCompare(ctx context.Context, tx pgx.Tx, tenantID, releaseID int64, like string, products []string,
	known map[string][]cve.Entry) error {
	packages, err := cvePackages(ctx, tx, releaseID, like)
	if err != nil {
		return err
	}
	// What the SBOM itself says: fixed by the build, or not affecting it.
	said := map[string]string{}
	rows, err := tx.Query(ctx, `SELECT upper(id), status FROM sbom_vulnerabilities
		WHERE release_id = $1 AND status IN ('fixed', 'not_affected')`, releaseID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, status string
		if err := rows.Scan(&id, &status); err != nil {
			rows.Close()
			return err
		}
		said[id] = status
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	type key struct{ id, component string }
	// What people decided, for all releases of the tenant.
	decided := map[key]string{}
	rows, err = tx.Query(ctx, `SELECT id, component, decision FROM cve_decisions WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var decision string
		if err := rows.Scan(&k.id, &k.component, &decision); err != nil {
			rows.Close()
			return err
		}
		decided[k] = decision
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	type finding struct {
		product, version, severity, summary, state string
		score                                      float64
		decided                                    bool
	}
	found := map[key]finding{}
	for _, p := range packages {
		if !slices.Contains(products, p.product.Key()) {
			continue
		}
		for _, e := range known[p.product.Key()] {
			if !e.Affects(p.product) {
				continue
			}
			// What the build records comes first: it is a fact of the
			// release. Then what people decided.
			k := key{e.ID, p.component}
			state, byPeople := "open", false
			if s := said[e.ID]; s != "" {
				state = s
			} else if d := decided[k]; d != "" {
				state, byPeople = d, true
			}
			found[k] = finding{p.product.Key(), p.product.Version, e.Severity, e.Summary, state, e.Score, byPeople}
		}
	}
	// What was there before, of these products.
	before := map[key]string{}
	rows, err = tx.Query(ctx, `SELECT id, component, state FROM release_cves WHERE release_id = $1
		AND product = ANY($2::text[])`, releaseID, products)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var state string
		if err := rows.Scan(&k.id, &k.component, &state); err != nil {
			rows.Close()
			return err
		}
		before[k] = state
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for k := range before {
		if _, still := found[k]; !still {
			if _, err := tx.Exec(ctx, `DELETE FROM release_cves WHERE release_id = $1 AND id = $2 AND component = $3`,
				releaseID, k.id, k.component); err != nil {
				return err
			}
		}
	}
	// The new ones, with their scores: the event names the worst.
	scores := map[string]float64{}
	critical, high := 0, 0
	for k, f := range found {
		if _, err := tx.Exec(ctx, `INSERT INTO release_cves (tenant_id, release_id, id, product, component, version,
			severity, score, summary, state, decided) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (release_id, id, component) DO UPDATE SET product = EXCLUDED.product, version = EXCLUDED.version,
				severity = EXCLUDED.severity, score = EXCLUDED.score, summary = EXCLUDED.summary, state = EXCLUDED.state,
				decided = EXCLUDED.decided`,
			tenantID, releaseID, k.id, f.product, k.component, f.version, f.severity, f.score, f.summary, f.state,
			f.decided); err != nil {
			return err
		}
		if was, had := before[k]; f.state == "open" && (!had || was != "open") {
			if _, twice := scores[k.id]; twice {
				continue
			}
			scores[k.id] = f.score
			switch f.severity {
			case "CRITICAL":
				critical++
			case "HIGH":
				high++
			}
		}
	}
	if len(scores) == 0 {
		return nil
	}
	fresh := make([]string, 0, len(scores))
	for id := range scores {
		fresh = append(fresh, id)
	}
	slices.SortFunc(fresh, func(a, b string) int {
		if scores[a] != scores[b] {
			return cmp.Compare(scores[b], scores[a])
		}
		return strings.Compare(b, a)
	})
	n := len(fresh)
	if len(fresh) > cveEventIDs {
		fresh = fresh[:cveEventIDs]
	}
	var name, version string
	var devices int
	if err := tx.QueryRow(ctx, `SELECT r.name, r.version, (SELECT count(*) FROM devices d WHERE d.installed_release_id = r.id)
		FROM releases r WHERE r.id = $1`, releaseID).Scan(&name, &version, &devices); err != nil {
		return err
	}
	return store.Audit(ctx, tx, tenantID, "server", "vulnerability.found", map[string]any{
		"release": releaseID, "name": name, "version": version,
		// How many vulnerabilities are new for the release, and the
		// worst of them by name; how many devices run the release.
		"new": n, "critical": critical, "high": high, "ids": fresh, "devices": devices})
}

// cveCheckChanged is called when a tenant switches the check: off, what
// was found is removed; on, its releases are to be compared.
func (m *mgmtCtx) cveCheckChanged(on bool) error {
	if !on {
		if _, err := m.tx.Exec(m.ctx(), `DELETE FROM release_cves`); err != nil {
			return err
		}
	}
	_, err := m.tx.Exec(m.ctx(), `UPDATE sboms SET cve_checked_at = NULL`)
	return err
}

// cveSummary is what the check says of a release, for its description;
// nil where the tenant has no check.
func (m *mgmtCtx) cveSummary(releaseID int64) (map[string]any, error) {
	if !m.tenant.CVECheck {
		return nil, nil
	}
	var checked *time.Time
	var open, critical, high, handled, people, unnamed int
	err := m.tx.QueryRow(m.ctx(), `SELECT s.cve_checked_at,
		(SELECT count(DISTINCT id) FROM release_cves c WHERE c.release_id = s.release_id AND c.state = 'open'),
		(SELECT count(DISTINCT id) FROM release_cves c WHERE c.release_id = s.release_id AND c.state = 'open' AND c.severity = 'CRITICAL'),
		(SELECT count(DISTINCT id) FROM release_cves c WHERE c.release_id = s.release_id AND c.state = 'open' AND c.severity = 'HIGH'),
		(SELECT count(DISTINCT id) FROM release_cves c WHERE c.release_id = s.release_id AND c.state <> 'open' AND NOT c.decided),
		(SELECT count(DISTINCT id) FROM release_cves c WHERE c.release_id = s.release_id AND c.decided),
		(SELECT count(DISTINCT component) - count(DISTINCT component) FILTER (WHERE cpe <> '')
			FROM sbom_packages p WHERE p.release_id = s.release_id)
		FROM sboms s WHERE s.release_id = $1`, releaseID).Scan(&checked, &open, &critical, &high, &handled, &people, &unnamed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{
		// When the release was compared with the database; null: it waits.
		"checked_at": checked,
		"open":       open, "critical": critical, "high": high,
		// Found by the database, but fixed or not affecting the software
		// by what the SBOM says.
		"handled": handled,
		// Put away by people: it does not affect the product, or it is
		// accepted.
		"decided": people,
		// Pieces of software the SBOM gives no CPE name for: they cannot
		// be looked up.
		"components_not_checked": unnamed,
	}, nil
}

// cveSearch adds a search to a condition. The text is words: each is
// looked for in the identifier and in the name of the software, and all
// have to be found. A word with ! before it excludes: "!linux" leaves
// out what has "linux" in either, so that the many entries of one piece
// of software do not hide the rest.
func cveSearch(text, table, where string, args []any) (string, []any) {
	return cveWords(text, []string{table + "id", table + "component"}, where, args)
}

// cveWords is the search in the columns named: every word in one of
// them, and no word with ! before it in any.
func cveWords(text string, columns []string, where string, args []any) (string, []any) {
	for _, word := range strings.Fields(text) {
		not := ""
		if strings.HasPrefix(word, "!") {
			word, not = word[1:], "NOT "
		}
		if word == "" {
			continue
		}
		args = append(args, likePattern(word))
		parts := make([]string, len(columns))
		for i, column := range columns {
			parts[i] = fmt.Sprintf(`%s ILIKE $%d`, column, len(args))
		}
		where += ` AND ` + not + `(` + strings.Join(parts, ` OR `) + `)`
	}
	return where, args
}

// listReleaseCVEs lists what the check found for a release, the worst
// first, narrowed as cveFilter says: ?state=, ?severity=, ?q=, ?text=.
func (s *Server) listReleaseCVEs(m *mgmtCtx) (int, any, error) {
	id, _, err := m.releaseSBOM()
	if err != nil {
		return 0, nil, err
	}
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	q := m.r.URL.Query()
	where, args, err := cveFilter(q.Get("state"), q.Get("severity"), q.Get("q"), q.Get("text"), `c.release_id = $1`, []any{id})
	if err != nil {
		return 0, nil, err
	}
	if err := m.count(`SELECT 1 FROM release_cves c WHERE `+where, args...); err != nil {
		return 0, nil, err
	}
	args = append(args, limit, offset)
	rows, err := m.tx.Query(m.ctx(), `SELECT c.id, c.component, c.version, c.severity, c.score, c.summary, c.state, c.found_at,
		c.decided, coalesce(d.reason, ''), coalesce(d.decided_by, ''), d.decided_at
		FROM release_cves c LEFT JOIN cve_decisions d ON c.decided AND d.tenant_id = c.tenant_id AND d.id = c.id
			AND d.component = c.component
		WHERE `+where+fmt.Sprintf(` ORDER BY c.score DESC, c.id DESC, c.component LIMIT $%d OFFSET $%d`,
		len(args)-1, len(args)), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var vid, component, version, severity, summary, state, reason, by string
		var score float32
		var found time.Time
		var decided bool
		var at *time.Time
		if err := rows.Scan(&vid, &component, &version, &severity, &score, &summary, &state, &found, &decided, &reason,
			&by, &at); err != nil {
			return 0, nil, err
		}
		item := map[string]any{"id": vid, "component": component, "version": version, "severity": severity,
			"score": cveScore(score), "summary": summary, "state": state, "found_at": found,
			// The state is a decision of people, and not what the SBOM says.
			"decided": decided}
		if decided {
			item["reason"], item["decided_by"], item["decided_at"] = reason, by, at
		}
		out = append(out, item)
	}
	return http.StatusOK, out, rows.Err()
}

// cveStates are the states a finding can have.
var cveStates = []string{"open", "fixed", "not_affected", "accepted"}

// cveFilter adds what a list of findings is narrowed by to a condition
// on release_cves c: the state (empty is open, "all" is every state, and
// "decided" what people put away), the severities as a list ("critical,
// high"), the search in identifier and software, and the search in the
// description (about).
func cveFilter(state, severity, text, about, where string, args []any) (string, []any, error) {
	switch {
	case state == "":
		where += ` AND c.state = 'open'`
	case state == "all":
	case state == "decided":
		where += ` AND c.decided`
	case slices.Contains(cveStates, state):
		args = append(args, state)
		where += fmt.Sprintf(` AND c.state = $%d`, len(args))
	default:
		return "", nil, errf(http.StatusBadRequest, "state is open, fixed, not_affected, accepted, decided or all")
	}
	if list := splitList(strings.ToUpper(severity)); len(list) > 0 {
		for _, sev := range list {
			if !slices.Contains([]string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}, sev) {
				return "", nil, errf(http.StatusBadRequest, "severity is a list of critical, high, medium, low")
			}
		}
		args = append(args, list)
		where += fmt.Sprintf(` AND c.severity = ANY($%d::text[])`, len(args))
	}
	where, args = cveSearch(text, "c.", where, args)
	// The same for the words of the description, by themselves: "!linux"
	// there would leave out nearly everything a kernel has.
	where, args = cveWords(about, []string{"c.summary"}, where, args)
	return where, args, nil
}

// maxCVEDecide is how many findings one decision can be about.
const maxCVEDecide = 20000

// decideCVEs puts findings away, or takes them back: "not_affected" (the
// vulnerability does not affect the product) and "accepted" need a
// reason, "open" takes a decision back. The findings are named one by
// one, or they are all that a release has with a search, as its list
// shows them. A decision is about a vulnerability in a piece of
// software and holds for every release that has it, also later ones.
// What the SBOM itself records is not changed by it.
func (s *Server) decideCVEs(m *mgmtCtx) (int, any, error) {
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
		Findings []struct {
			ID        string `json:"id"`
			Component string `json:"component"`
		} `json:"findings"`
		// In place of findings: all of a release that match.
		Release  int64  `json:"release"`
		Q        string `json:"q"`
		Text     string `json:"text"`
		Severity string `json:"severity"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	in.Reason = strings.Join(strings.Fields(in.Reason), " ")
	switch in.Decision {
	case "not_affected", "accepted":
		if in.Reason == "" || len(in.Reason) > 500 {
			return 0, nil, errf(http.StatusBadRequest, "a decision needs a reason, of at most 500 characters")
		}
	case "open":
	default:
		return 0, nil, errf(http.StatusBadRequest, "decision is not_affected, accepted or open")
	}
	var ids, components []string
	switch {
	case in.Release != 0 && len(in.Findings) > 0:
		return 0, nil, errf(http.StatusBadRequest, "name the findings, or a release with a search, not both")
	case in.Release != 0:
		// What the list of the release shows: the open ones to put away,
		// the decided ones to take back.
		state := ""
		if in.Decision == "open" {
			state = "decided"
		}
		where, args, err := cveFilter(state, in.Severity, in.Q, in.Text, `c.release_id = $1`, []any{in.Release})
		if err != nil {
			return 0, nil, err
		}
		rows, err := m.tx.Query(m.ctx(), `SELECT DISTINCT c.id, c.component FROM release_cves c WHERE `+where, args...)
		if err != nil {
			return 0, nil, err
		}
		for rows.Next() {
			var id, component string
			if err := rows.Scan(&id, &component); err != nil {
				rows.Close()
				return 0, nil, err
			}
			ids, components = append(ids, id), append(components, component)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
	default:
		for _, f := range in.Findings {
			if f.ID == "" || f.Component == "" {
				return 0, nil, errf(http.StatusBadRequest, "a finding is an id and a component")
			}
			ids, components = append(ids, strings.ToUpper(f.ID)), append(components, f.Component)
		}
	}
	if len(ids) > maxCVEDecide {
		return 0, nil, errf(http.StatusRequestEntityTooLarge,
			fmt.Sprintf("at most %d findings in one decision", maxCVEDecide))
	}
	const named = `(SELECT * FROM unnest($1::text[], $2::text[]) AS f (id, component))`
	var changed int
	if in.Decision == "open" {
		if _, err := m.tx.Exec(m.ctx(), `DELETE FROM cve_decisions d USING `+named+` f
			WHERE d.id = f.id AND d.component = f.component`, ids, components); err != nil {
			return 0, nil, err
		}
		tag, err := m.tx.Exec(m.ctx(), `UPDATE release_cves c SET state = 'open', decided = false FROM `+named+` f
			WHERE c.decided AND c.id = f.id AND c.component = f.component`, ids, components)
		if err != nil {
			return 0, nil, err
		}
		changed = int(tag.RowsAffected())
	} else {
		// Only what the check found somewhere, and not what the SBOM of
		// every release with it has already put away.
		tag, err := m.tx.Exec(m.ctx(), `UPDATE release_cves c SET state = $3, decided = true FROM `+named+` f
			WHERE (c.state = 'open' OR c.decided) AND c.id = f.id AND c.component = f.component`,
			ids, components, in.Decision)
		if err != nil {
			return 0, nil, err
		}
		changed = int(tag.RowsAffected())
		if _, err := m.tx.Exec(m.ctx(), `INSERT INTO cve_decisions (tenant_id, id, component, decision, reason, decided_by)
			SELECT DISTINCT $3::bigint, f.id, f.component, $4, $5, $6 FROM `+named+` f
			WHERE EXISTS (SELECT 1 FROM release_cves c WHERE c.decided AND c.id = f.id AND c.component = f.component)
			ON CONFLICT (tenant_id, id, component) DO UPDATE SET decision = EXCLUDED.decision, reason = EXCLUDED.reason,
				decided_by = EXCLUDED.decided_by, decided_at = now()`,
			ids, components, m.tenant.ID, in.Decision, in.Reason, m.caller.actor()); err != nil {
			return 0, nil, err
		}
	}
	if changed == 0 {
		return 0, nil, errf(http.StatusNotFound, "no such finding to decide")
	}
	first, software := []string{}, []string{}
	for i := range ids {
		if len(first) < cveEventIDs && !slices.Contains(first, ids[i]) {
			first = append(first, ids[i])
		}
		if len(software) < cveEventIDs && !slices.Contains(software, components[i]) {
			software = append(software, components[i])
		}
	}
	detail := map[string]any{"decision": in.Decision, "vulnerabilities": len(ids), "ids": first, "components": software}
	if in.Reason != "" {
		detail["reason"] = in.Reason
	}
	if in.Release != 0 {
		// What chose them: the search, as it was typed.
		detail["release"] = in.Release
		for k, v := range map[string]string{"q": in.Q, "text": in.Text, "severity": in.Severity} {
			if v != "" {
				detail[k] = v
			}
		}
	}
	// vulnerabilities: how many were named; findings: in how many places
	// of the tenant's releases the state changed.
	return http.StatusOK, map[string]any{"decision": in.Decision, "vulnerabilities": len(ids), "findings": changed},
		m.audit("vulnerability.decided", detail)
}

// listCVEDecisions lists what people decided, the newest first.
func (s *Server) listCVEDecisions(m *mgmtCtx) (int, any, error) {
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	where, args := cveSearch(m.r.URL.Query().Get("q"), "c.", `true`, nil)
	if err := m.count(`SELECT 1 FROM cve_decisions c WHERE `+where, args...); err != nil {
		return 0, nil, err
	}
	args = append(args, limit, offset)
	rows, err := m.tx.Query(m.ctx(), `SELECT c.id, c.component, c.decision, c.reason, c.decided_by, c.decided_at
		FROM cve_decisions c WHERE `+where+fmt.Sprintf(` ORDER BY c.decided_at DESC, c.id DESC, c.component
		LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, component, decision, reason, by string
		var at time.Time
		if err := rows.Scan(&id, &component, &decision, &reason, &by, &at); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"id": id, "component": component, "decision": decision, "reason": reason,
			"decided_by": by, "decided_at": at})
	}
	return http.StatusOK, out, rows.Err()
}

// cveScore gives a score as it is written: 7.5, not 7.500000095.
func cveScore(v float32) float64 {
	f, _ := strconv.ParseFloat(strconv.FormatFloat(float64(v), 'f', 1, 32), 64)
	return f
}

// listCVEs lists the open vulnerabilities of the tenant's releases, the
// worst first, each with the releases it is in and how many devices run
// them. ?installed=true leaves those that a device runs, ?q= searches.
func (s *Server) listCVEs(m *mgmtCtx) (int, any, error) {
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	where, args := `c.state = 'open' AND r.deleted_at IS NULL`, []any{}
	if m.r.URL.Query().Get("installed") == "true" {
		where += ` AND EXISTS (SELECT 1 FROM devices d WHERE d.installed_release_id = c.release_id)`
	}
	where, args, err = cveFilter("all", m.r.URL.Query().Get("severity"), m.r.URL.Query().Get("q"),
		m.r.URL.Query().Get("text"), where, args)
	if err != nil {
		return 0, nil, err
	}
	from := ` FROM release_cves c JOIN releases r ON r.id = c.release_id WHERE ` + where
	if err := m.count(`SELECT 1`+from+` GROUP BY c.id`, args...); err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT c.id, max(c.severity), max(c.score), max(c.summary),
		array_agg(DISTINCT c.component), array_agg(DISTINCT c.release_id),
		(SELECT count(*) FROM devices d WHERE d.installed_release_id = ANY(array_agg(DISTINCT c.release_id)))`+from+
		fmt.Sprintf(` GROUP BY c.id ORDER BY max(c.score) DESC, c.id DESC LIMIT %d OFFSET %d`, limit, offset), args...)
	if err != nil {
		return 0, nil, err
	}
	type item struct {
		out      map[string]any
		releases []int64
	}
	var items []item
	wanted := []int64{}
	for rows.Next() {
		var vid, severity, summary string
		var score float32
		var components []string
		var releases []int64
		var devices int
		if err := rows.Scan(&vid, &severity, &score, &summary, &components, &releases, &devices); err != nil {
			rows.Close()
			return 0, nil, err
		}
		items = append(items, item{map[string]any{"id": vid, "severity": severity, "score": cveScore(score),
			"summary": summary, "components": components, "devices": devices}, releases})
		wanted = append(wanted, releases...)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	names := map[int64]map[string]any{}
	rrows, err := m.tx.Query(m.ctx(), `SELECT r.id, r.name, r.version,
		(SELECT count(*) FROM devices d WHERE d.installed_release_id = r.id) FROM releases r WHERE r.id = ANY($1::bigint[])`, wanted)
	if err != nil {
		return 0, nil, err
	}
	for rrows.Next() {
		var id int64
		var name, version string
		var devices int
		if err := rrows.Scan(&id, &name, &version, &devices); err != nil {
			rrows.Close()
			return 0, nil, err
		}
		names[id] = map[string]any{"id": id, "name": name, "version": version, "devices": devices}
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, it := range items {
		list := []map[string]any{}
		slices.Sort(it.releases)
		for i := len(it.releases) - 1; i >= 0; i-- {
			if r := names[it.releases[i]]; r != nil {
				list = append(list, r)
			}
		}
		it.out["releases"] = list
		out = append(out, it.out)
	}
	return http.StatusOK, out, nil
}

// cveState is what the provider is told of the check.
func (s *Server) cveState(ctx context.Context, tx pgx.Tx) (map[string]any, error) {
	out := map[string]any{"source": s.Cfg.CVECheck}
	if s.Cfg.CVECheck == "" {
		return out, nil
	}
	var products, waiting, failing, tenants int
	var oldest *time.Time
	var problem string
	err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE checked_at IS NULL),
		count(*) FILTER (WHERE error <> ''), min(checked_at), coalesce(max(error), ''),
		(SELECT count(*) FROM tenants WHERE cve_check) FROM cve_products`).
		Scan(&products, &waiting, &failing, &oldest, &problem, &tenants)
	if err != nil {
		return nil, err
	}
	out["tenants"], out["products"], out["products_waiting"], out["products_failing"] = tenants, products, waiting, failing
	// The oldest answer in use, and one of the reasons why asking fails.
	out["oldest_answer"], out["error"] = oldest, problem
	return out, nil
}
