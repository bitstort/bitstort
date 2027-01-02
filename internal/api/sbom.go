// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/sbom"
	"bitstort/internal/store"
)

// The software bill of materials (SBOM) of a release says which software
// is in it: the packages, their versions and licences. It is uploaded
// beside the .swu, as SPDX or CycloneDX, and never sent to a device.
// The server keeps the file as it came and the list of packages read out
// of it, and so can say what changes from one release to another and
// which devices run a given piece of software.

// maxSBOMBytes is the largest SBOM the server takes. The SPDX file of a
// large image has some tens of megabytes.
const maxSBOMBytes = 256 << 20

func (s *Server) registerSBOM(mux *http.ServeMux, t string) {
	mux.HandleFunc("PUT "+t+"/releases/{release}/sbom", s.putSBOM)
	mux.HandleFunc("GET "+t+"/releases/{release}/sbom", s.mgmt(s.getSBOM))
	mux.HandleFunc("DELETE "+t+"/releases/{release}/sbom", s.mgmt(s.deleteSBOM))
	mux.HandleFunc("GET "+t+"/releases/{release}/sbom/file", s.downloadSBOM)
	mux.HandleFunc("GET "+t+"/releases/{release}/sbom/packages", s.mgmt(s.listSBOMPackages))
	mux.HandleFunc("GET "+t+"/releases/{release}/sbom/vulnerabilities", s.mgmt(s.listSBOMVulnerabilities))
	mux.HandleFunc("GET "+t+"/releases/{release}/sbom/compare", s.mgmt(s.compareSBOM))
	mux.HandleFunc("GET "+t+"/releases/{release}/cves", s.mgmt(s.listReleaseCVEs))
	mux.HandleFunc("GET "+t+"/cves", s.mgmt(s.listCVEs))
	mux.HandleFunc("GET "+t+"/cve-decisions", s.mgmt(s.listCVEDecisions))
	mux.HandleFunc("POST "+t+"/cve-decisions", s.mgmt(s.decideCVEs))
	mux.HandleFunc("GET "+t+"/software", s.mgmt(s.findSoftware))
}

func (s *Server) putSBOM(w http.ResponseWriter, r *http.Request) {
	out, err := s.storeSBOM(r, r.URL.Query().Get("filename"), r.Body)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// sbomFilename makes a harmless file name of the one that was given.
func sbomFilename(name string, doc *sbom.Document) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f || c == '"' {
			return -1
		}
		return c
	}, name)
	if name == "" || name == "." || name == "/" || len(name) > 255 {
		switch {
		case doc.Archive:
			return "sbom.spdx.tar"
		case doc.Format == "cyclonedx":
			return "sbom.cdx.json"
		}
		return "sbom.spdx.json"
	}
	return name
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// storeSBOM reads body as the SBOM of the release in the URL, in place
// of the one the release had. Unlike the files of a release it can be
// added or replaced after the release was deployed: it describes the
// release and changes nothing of it.
func (s *Server) storeSBOM(r *http.Request, filename string, body io.Reader) (map[string]any, error) {
	c, tenant, err := s.authorizeTenant(r, "operator")
	if err != nil {
		return nil, err
	}
	releaseID, err := strconv.ParseInt(r.PathValue("release"), 10, 64)
	if err != nil {
		return nil, store.ErrNotFound
	}
	// Check the release before taking the upload.
	live := func(ctx context.Context, tx pgx.Tx) error {
		var deleted bool
		err := tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM releases WHERE id = $1 FOR UPDATE`, releaseID).Scan(&deleted)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && deleted) {
			return store.ErrNotFound
		}
		return err
	}
	if err := s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error { return live(r.Context(), tx) }); err != nil {
		return nil, err
	}

	// One pass over the file: it is parsed while its hash is made and it
	// is compressed for keeping.
	var packed bytes.Buffer
	zip, _ := gzip.NewWriterLevel(&packed, gzip.BestCompression)
	hash, size := sha256.New(), &countWriter{}
	in := io.TeeReader(io.LimitReader(body, maxSBOMBytes+1), io.MultiWriter(hash, zip, size))
	doc, perr := sbom.Parse(in)
	// What the parser did not need is still part of the file.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return nil, err
	}
	if err := zip.Close(); err != nil {
		return nil, err
	}
	switch {
	case size.n > maxSBOMBytes:
		return nil, errf(http.StatusRequestEntityTooLarge, "the SBOM is larger than the server accepts")
	case size.n == 0:
		return nil, errf(http.StatusBadRequest, "empty file")
	case errors.Is(perr, sbom.ErrFormat):
		return nil, errf(http.StatusBadRequest, strings.TrimPrefix(perr.Error(), sbom.ErrFormat.Error()+": ")+
			"; an SBOM is an SPDX or a CycloneDX document in JSON, or the .spdx.tar.zst archive of a Yocto build")
	case perr != nil:
		return nil, perr
	}
	filename = sbomFilename(filename, doc)
	sum := hex.EncodeToString(hash.Sum(nil))
	components := map[string]bool{}
	n := len(doc.Packages)
	names, versions, comps := make([]string, n), make([]string, n), make([]string, n)
	licenses, purls, cpes := make([]string, n), make([]string, n), make([]string, n)
	for i, p := range doc.Packages {
		names[i], versions[i], comps[i], licenses[i], purls[i], cpes[i] = p.Name, p.Version, p.Component, p.License, p.PURL, p.CPE
		components[p.Component] = true
	}

	nv := len(doc.Vulnerabilities)
	vIDs, vComps, vVersions := make([]string, nv), make([]string, nv), make([]string, nv)
	vStatus, vDetail := make([]string, nv), make([]string, nv)
	for i, v := range doc.Vulnerabilities {
		vIDs[i], vComps[i], vVersions[i], vStatus[i], vDetail[i] = v.ID, v.Component, v.Version, v.Status, v.Detail
	}

	var out map[string]any
	err = s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error {
		ctx := r.Context()
		m := &mgmtCtx{r: r, tx: tx, caller: c, tenant: tenant}
		if err := live(ctx, tx); err != nil {
			return err
		}
		// The .swu lists the sha256 of its SBOMs: another file is
		// not an SBOM of this release, whatever it is called.
		listed, err := swuSBOMs(ctx, tx, releaseID)
		if err != nil {
			return err
		}
		if listed != nil && !slices.Contains(listed, sum) {
			return errf(http.StatusConflict, "this is not an SBOM of the release: "+sbomMismatch(sum, listed))
		}
		var replaced bool
		if err := tx.QueryRow(ctx, `WITH gone AS (DELETE FROM sboms WHERE release_id = $1 RETURNING 1)
			SELECT EXISTS (SELECT 1 FROM gone)`, releaseID).Scan(&replaced); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sboms (release_id, tenant_id, filename, format, spec_version, name,
			size, sha256, packages, components, content, created_by, vulnerabilities)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			releaseID, tenant.ID, filename, doc.Format, doc.SpecVersion, doc.Name, size.n, sum, n, len(components),
			packed.Bytes(), c.actor(), nv); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sbom_vulnerabilities (tenant_id, release_id, id, component, version, status, detail)
			SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[])`,
			tenant.ID, releaseID, vIDs, vComps, vVersions, vStatus, vDetail); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sbom_packages (tenant_id, release_id, name, version, component, license, purl, cpe)
			SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])`,
			tenant.ID, releaseID, names, versions, comps, licenses, purls, cpes); err != nil {
			return err
		}
		if err := m.audit("release.sbom", map[string]any{"release_id": releaseID, "filename": filename,
			"format": doc.Format, "sha256": sum, "packages": n, "vulnerabilities": nv, "replaced": replaced}); err != nil {
			return err
		}
		out, err = m.sbomJSON(releaseID)
		return err
	})
	return out, err
}

// sbomJSON describes the SBOM of a release; nil if it has none.
func (m *mgmtCtx) sbomJSON(releaseID int64) (map[string]any, error) {
	var filename, format, spec, name, sum, by string
	var size int64
	var packages, components, vulnerabilities, fixed, notAffected int
	var created time.Time
	err := m.tx.QueryRow(m.ctx(), `SELECT filename, format, spec_version, name, size, sha256, packages, components,
		created_at, created_by, vulnerabilities,
		(SELECT count(*) FROM sbom_vulnerabilities v WHERE v.release_id = s.release_id AND v.status = 'fixed'),
		(SELECT count(*) FROM sbom_vulnerabilities v WHERE v.release_id = s.release_id AND v.status = 'not_affected')
		FROM sboms s WHERE release_id = $1`, releaseID).
		Scan(&filename, &format, &spec, &name, &size, &sum, &packages, &components, &created, &by,
			&vulnerabilities, &fixed, &notAffected)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Whether the .swu lists the hash of this file: true or false, and
	// null if the .swu lists no SBOM or is not there yet.
	var listed any
	hashes, err := swuSBOMs(m.ctx(), m.tx, releaseID)
	if err != nil {
		return nil, err
	}
	if hashes != nil {
		listed = slices.Contains(hashes, sum)
	}
	return map[string]any{"filename": filename, "format": format, "spec_version": spec, "name": name,
		"size": size, "sha256": sum, "packages": packages, "components": components, "listed_in_swu": listed,
		// What the document itself records about known vulnerabilities.
		"vulnerabilities": vulnerabilities, "vulnerabilities_fixed": fixed, "vulnerabilities_not_affected": notAffected,
		"created_at": created, "created_by": by}, nil
}

// releaseSBOM is the SBOM of the release in the URL, or "not found".
func (m *mgmtCtx) releaseSBOM() (int64, map[string]any, error) {
	id, err := m.releaseID()
	if err != nil {
		return 0, nil, err
	}
	out, err := m.sbomJSON(id)
	if err == nil && out == nil {
		err = store.ErrNotFound
	}
	return id, out, err
}

func (s *Server) getSBOM(m *mgmtCtx) (int, any, error) {
	_, out, err := m.releaseSBOM()
	return http.StatusOK, out, err
}

func (s *Server) deleteSBOM(m *mgmtCtx) (int, any, error) {
	id, out, err := m.releaseSBOM()
	if err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `DELETE FROM sboms WHERE release_id = $1`, id); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("release.sbom.delete", map[string]any{"release_id": id,
		"filename": out["filename"], "sha256": out["sha256"]})
}

// downloadSBOM sends the file as it was uploaded.
func (s *Server) downloadSBOM(w http.ResponseWriter, r *http.Request) {
	var packed []byte
	var filename string
	_, _, err := s.runMgmt(r, "viewer", func(m *mgmtCtx) (int, any, error) {
		id, err := m.releaseID()
		if err != nil {
			return 0, nil, err
		}
		err = m.tx.QueryRow(m.ctx(), `SELECT content, filename FROM sboms WHERE release_id = $1`, id).Scan(&packed, &filename)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, store.ErrNotFound
		}
		return 0, nil, err
	})
	var unzip *gzip.Reader
	if err == nil {
		unzip, err = gzip.NewReader(bytes.NewReader(packed))
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	h := w.Header()
	if strings.HasSuffix(filename, ".json") {
		h.Set("Content-Type", "application/json")
	} else {
		h.Set("Content-Type", "application/octet-stream")
	}
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	if _, err := io.Copy(w, unzip); err != nil {
		s.Log.Warn("send SBOM", "err", err)
	}
}

// softwareMatch is the condition for a package to match a search text,
// given as a pattern in the parameter with the number n: the text is in
// its name, in the name of the software it is a part of, or in its CPE.
func softwareMatch(n int) string {
	p := "$" + strconv.Itoa(n)
	return `(p.name ILIKE ` + p + ` OR p.component ILIKE ` + p + ` OR p.cpe ILIKE ` + p + `)`
}

// listSBOMPackages lists the packages of a release: ?q= searches, and
// ?limit= and ?offset= page.
func (s *Server) listSBOMPackages(m *mgmtCtx) (int, any, error) {
	id, _, err := m.releaseSBOM()
	if err != nil {
		return 0, nil, err
	}
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	where, args := `p.release_id = $1`, []any{id}
	if text := strings.TrimSpace(m.r.URL.Query().Get("q")); text != "" {
		args = append(args, likePattern(text))
		where += ` AND ` + softwareMatch(len(args))
	}
	if err := m.count(`SELECT 1 FROM sbom_packages p WHERE `+where, args...); err != nil {
		return 0, nil, err
	}
	args = append(args, limit, offset)
	rows, err := m.tx.Query(m.ctx(), `SELECT name, version, component, license, purl, cpe FROM sbom_packages p
		WHERE `+where+` ORDER BY name, version LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var name, version, component, license, purl, cpe string
		if err := rows.Scan(&name, &version, &component, &license, &purl, &cpe); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"name": name, "version": version, "component": component,
			"license": license, "purl": purl, "cpe": cpe})
	}
	return http.StatusOK, out, rows.Err()
}

// listSBOMVulnerabilities lists what the SBOM of a release records about
// known vulnerabilities: ?q= searches in the identifier and the name of
// the software, ?status= leaves one status, and ?limit= and ?offset=
// page.
func (s *Server) listSBOMVulnerabilities(m *mgmtCtx) (int, any, error) {
	id, _, err := m.releaseSBOM()
	if err != nil {
		return 0, nil, err
	}
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	where, args := `release_id = $1`, []any{id}
	if text := strings.TrimSpace(m.r.URL.Query().Get("q")); text != "" {
		args = append(args, likePattern(text))
		where += fmt.Sprintf(` AND (id ILIKE $%[1]d OR component ILIKE $%[1]d)`, len(args))
	}
	if status := m.r.URL.Query().Get("status"); status != "" {
		args = append(args, status)
		where += fmt.Sprintf(` AND status = $%d`, len(args))
	}
	if err := m.count(`SELECT 1 FROM sbom_vulnerabilities WHERE `+where, args...); err != nil {
		return 0, nil, err
	}
	args = append(args, limit, offset)
	rows, err := m.tx.Query(m.ctx(), `SELECT id, component, version, status, detail FROM sbom_vulnerabilities
		WHERE `+where+fmt.Sprintf(` ORDER BY component, id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var vid, component, version, status, detail string
		if err := rows.Scan(&vid, &component, &version, &status, &detail); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"id": vid, "component": component, "version": version,
			"status": status, "detail": detail})
	}
	return http.StatusOK, out, rows.Err()
}

// sbomContent is what an SBOM says a release holds: the versions of each
// piece of software, and the packages with the software they are part of.
type sbomContent struct {
	versions map[string]string
	packages map[string]string
}

func (m *mgmtCtx) sbomContent(releaseID int64) (sbomContent, error) {
	c := sbomContent{versions: map[string]string{}, packages: map[string]string{}}
	rows, err := m.tx.Query(m.ctx(), `SELECT name, version, component FROM sbom_packages WHERE release_id = $1
		ORDER BY component, version, name`, releaseID)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var name, version, component string
		if err := rows.Scan(&name, &version, &component); err != nil {
			return c, err
		}
		c.packages[name] = component
		// Seldom, one piece of software is there in two versions.
		if key := component + "\x00" + version; !seen[key] {
			seen[key] = true
			if old, ok := c.versions[component]; ok && old != "" && version != "" {
				version = old + ", " + version
			} else if ok && version == "" {
				version = old
			}
			c.versions[component] = version
		}
	}
	return c, rows.Err()
}

// compareSBOM says what changes from the release listed by ?with= to the
// release in the URL: software that is new, gone, or in another version,
// and packages that came or went while their software stayed as it was.
func (s *Server) compareSBOM(m *mgmtCtx) (int, any, error) {
	id, _, err := m.releaseSBOM()
	if err != nil {
		return 0, nil, err
	}
	other, err := strconv.ParseInt(m.r.URL.Query().Get("with"), 10, 64)
	if err != nil {
		return 0, nil, errf(http.StatusBadRequest, "with: the id of the release to compare with")
	}
	if other == id {
		return 0, nil, errf(http.StatusBadRequest, "a release is not compared with itself")
	}
	if sb, err := m.sbomJSON(other); err != nil {
		return 0, nil, err
	} else if sb == nil {
		return 0, nil, errf(http.StatusNotFound, "the release to compare with has no SBOM")
	}
	label := func(id int64) (map[string]any, error) {
		var name, version string
		err := m.tx.QueryRow(m.ctx(), `SELECT name, version FROM releases WHERE id = $1`, id).Scan(&name, &version)
		return map[string]any{"id": id, "name": name, "version": version}, err
	}
	from, err := label(other)
	if err != nil {
		return 0, nil, err
	}
	to, err := label(id)
	if err != nil {
		return 0, nil, err
	}
	before, err := m.sbomContent(other)
	if err != nil {
		return 0, nil, err
	}
	after, err := m.sbomContent(id)
	if err != nil {
		return 0, nil, err
	}

	added, removed, changed := []map[string]any{}, []map[string]any{}, []map[string]any{}
	same := map[string]bool{}
	for name, v := range after.versions {
		switch old, ok := before.versions[name]; {
		case !ok:
			added = append(added, map[string]any{"component": name, "version": v})
		case old != v:
			changed = append(changed, map[string]any{"component": name, "from": old, "to": v})
		default:
			same[name] = true
		}
	}
	for name, v := range before.versions {
		if _, ok := after.versions[name]; !ok {
			removed = append(removed, map[string]any{"component": name, "version": v})
		}
	}
	// Packages of software that is new, gone or changed say nothing
	// more: a kernel in a new version has all its modules "changed".
	pkgAdded, pkgRemoved := []map[string]any{}, []map[string]any{}
	for name, component := range after.packages {
		if _, ok := before.packages[name]; !ok && same[component] {
			pkgAdded = append(pkgAdded, map[string]any{"name": name, "component": component})
		}
	}
	for name, component := range before.packages {
		if _, ok := after.packages[name]; !ok && same[component] {
			pkgRemoved = append(pkgRemoved, map[string]any{"name": name, "component": component})
		}
	}
	by := func(list []map[string]any, key string) {
		sort.Slice(list, func(i, j int) bool { return list[i][key].(string) < list[j][key].(string) })
	}
	by(added, "component")
	by(removed, "component")
	by(changed, "component")
	by(pkgAdded, "name")
	by(pkgRemoved, "name")
	return http.StatusOK, map[string]any{"from": from, "to": to, "added": added, "removed": removed,
		"changed": changed, "unchanged": len(same), "packages_added": pkgAdded, "packages_removed": pkgRemoved}, nil
}

// findSoftware answers "where is this software": ?q= is searched in the
// SBOMs of all releases, and the answer names the releases that hold a
// match, in which version, and how many devices run each of them.
// ?version= narrows it to versions that begin so.
func (s *Server) findSoftware(m *mgmtCtx) (int, any, error) {
	text := strings.TrimSpace(m.r.URL.Query().Get("q"))
	if len(text) < 2 {
		return 0, nil, errf(http.StatusBadRequest, "q: the name of the software to look for, at least two characters")
	}
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	args := []any{likePattern(text)}
	where := softwareMatch(1)
	if v := strings.TrimSpace(m.r.URL.Query().Get("version")); v != "" {
		args = append(args, strings.TrimSuffix(likePattern(v), "%")[1:]+"%")
		where += ` AND p.version LIKE $2`
	}
	var devices, releases int
	if err := m.tx.QueryRow(m.ctx(), `SELECT
		(SELECT count(*) FROM devices d WHERE EXISTS (SELECT 1 FROM sbom_packages p
			WHERE p.release_id = d.installed_release_id AND `+where+`)),
		(SELECT count(DISTINCT p.release_id) FROM sbom_packages p WHERE `+where+`)`, args...).Scan(&devices, &releases); err != nil {
		return 0, nil, err
	}
	grouped := `SELECT p.component, p.version, p.release_id, count(*) AS packages, min(p.license) AS license
		FROM sbom_packages p WHERE ` + where + ` GROUP BY p.component, p.version, p.release_id`
	if err := m.count(grouped, args...); err != nil {
		return 0, nil, err
	}
	args = append(args, limit, offset)
	rows, err := m.tx.Query(m.ctx(), `SELECT g.component, g.version, g.packages, g.license, r.id, r.name, r.version,
		r.deleted_at IS NOT NULL, (SELECT count(*) FROM devices d WHERE d.installed_release_id = r.id)
		FROM (`+grouped+`) g JOIN releases r ON r.id = g.release_id
		ORDER BY lower(g.component), g.component, g.version, r.id DESC
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	matches := []map[string]any{}
	for rows.Next() {
		var component, version, license, relName, relVersion string
		var packages, onDevices int
		var relID int64
		var deleted bool
		if err := rows.Scan(&component, &version, &packages, &license, &relID, &relName, &relVersion, &deleted, &onDevices); err != nil {
			return 0, nil, err
		}
		rel := map[string]any{"id": relID, "name": relName, "version": relVersion}
		if deleted {
			rel["deleted"] = true
		}
		matches = append(matches, map[string]any{"component": component, "version": version, "packages": packages,
			"license": license, "release": rel, "devices": onDevices})
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	// The text may be the identifier of a vulnerability: then, what the
	// SBOMs record about it.
	vrows, err := m.tx.Query(m.ctx(), `SELECT v.id, v.component, v.version, v.status, v.detail, r.id, r.name, r.version,
		r.deleted_at IS NOT NULL, (SELECT count(*) FROM devices d WHERE d.installed_release_id = r.id)
		FROM sbom_vulnerabilities v JOIN releases r ON r.id = v.release_id
		WHERE v.id ILIKE $1 ORDER BY v.id, v.component, r.id DESC LIMIT 500`, likePattern(text))
	if err != nil {
		return 0, nil, err
	}
	defer vrows.Close()
	recorded := []map[string]any{}
	for vrows.Next() {
		var vid, component, version, status, detail, relName, relVersion string
		var relID int64
		var deleted bool
		var onDevices int
		if err := vrows.Scan(&vid, &component, &version, &status, &detail, &relID, &relName, &relVersion, &deleted, &onDevices); err != nil {
			return 0, nil, err
		}
		rel := map[string]any{"id": relID, "name": relName, "version": relVersion}
		if deleted {
			rel["deleted"] = true
		}
		recorded = append(recorded, map[string]any{"id": vid, "component": component, "version": version,
			"status": status, "detail": detail, "release": rel, "devices": onDevices})
	}
	if err := vrows.Err(); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"q": text, "matches": matches, "releases": releases, "devices": devices,
		"vulnerabilities": recorded}, nil
}
