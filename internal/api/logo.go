// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// A tenant can have a logo of its own. The web UI shows it to the people
// of the tenant in place of Bitstort's. It is one PNG file: a format
// that cannot carry a script, which the server reads completely before
// it keeps it.
const (
	maxLogoBytes = 256 << 10
	minLogoSide  = 32
	maxLogoSide  = 512
)

// logoRules is what the pages and the errors say about the file.
const logoRules = "a PNG file of at most 256 KiB, 32 to 512 pixels wide and high"

func (s *Server) registerLogo(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/logo", s.serveLogo)
	mux.HandleFunc("PUT "+t+"/logo", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLogoBytes+1))
		if err != nil {
			s.writeError(w, r, errf(http.StatusRequestEntityTooLarge, "the logo must be "+logoRules))
			return
		}
		if err := s.setLogo(r, raw); err != nil {
			s.writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE "+t+"/logo", func(w http.ResponseWriter, r *http.Request) {
		if err := s.setLogo(r, nil); err != nil {
			s.writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// checkLogo says whether raw is a picture the server keeps as a logo.
func checkLogo(raw []byte) error {
	bad := errf(http.StatusBadRequest, "the logo must be "+logoRules)
	if len(raw) == 0 || len(raw) > maxLogoBytes {
		return bad
	}
	// The size first: a small file can claim a picture that needs a lot
	// of memory to read.
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width < minLogoSide || cfg.Width > maxLogoSide ||
		cfg.Height < minLogoSide || cfg.Height > maxLogoSide {
		if err == nil {
			return errf(http.StatusBadRequest, fmt.Sprintf("the logo is %d × %d pixels; it must be %s",
				cfg.Width, cfg.Height, logoRules))
		}
		return bad
	}
	if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
		return bad
	}
	return nil
}

// setLogo gives the tenant of the request this logo, or none if raw is
// nil. It needs an admin of the tenant.
func (s *Server) setLogo(r *http.Request, raw []byte) error {
	if raw != nil {
		if err := checkLogo(raw); err != nil {
			return err
		}
	}
	_, _, err := s.runMgmt(r, "admin", func(m *mgmtCtx) (int, any, error) {
		if raw == nil {
			tag, err := m.tx.Exec(m.ctx(), `UPDATE tenants SET logo = NULL, logo_at = NULL
				WHERE id = $1 AND logo IS NOT NULL`, m.tenant.ID)
			if err != nil || tag.RowsAffected() == 0 {
				return 0, nil, err // nothing to remove is not an error
			}
			return 0, nil, m.audit("tenant.logo.removed", nil)
		}
		if _, err := m.tx.Exec(m.ctx(), `UPDATE tenants SET logo = $2, logo_at = now() WHERE id = $1`,
			m.tenant.ID, raw); err != nil {
			return 0, nil, err
		}
		return 0, nil, m.audit("tenant.logo.set", map[string]any{"bytes": len(raw)})
	})
	return err
}

// serveLogo sends the tenant's logo to somebody who may see the tenant.
// The pages name it with the time it was set, so a browser can keep it.
func (s *Server) serveLogo(w http.ResponseWriter, r *http.Request) {
	var raw []byte
	_, _, err := s.runMgmt(r, "viewer", func(m *mgmtCtx) (int, any, error) {
		err := m.tx.QueryRow(m.ctx(), `SELECT logo FROM tenants WHERE id = $1 AND logo IS NOT NULL`, m.tenant.ID).
			Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, store.ErrNotFound
		}
		return 0, nil, err
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/png")
	h.Set("Content-Length", strconv.Itoa(len(raw)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Cache-Control", "private, max-age=86400")
	w.Write(raw)
}

// logoURL is where the pages of a tenant find its logo; empty without one.
func logoURL(t store.Tenant) string {
	if t.LogoAt == nil {
		return ""
	}
	return "/ui/t/" + url.PathEscape(t.Name) + "/logo.png?v=" + strconv.FormatInt(t.LogoAt.Unix(), 10)
}

// uiLogoFile reads the file of a form that can carry a logo, and puts the
// form's CSRF token where the check of the session looks for it. It
// returns nil if the form had no file. A form with a file is sent as
// multipart; one without may come either way.
func uiLogoFile(w http.ResponseWriter, r *http.Request) (*http.Request, []byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLogoBytes+(64<<10))
	multipart := strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data")
	if multipart {
		if err := r.ParseMultipartForm(maxLogoBytes + (64 << 10)); err != nil {
			return r, nil, errf(http.StatusBadRequest, "the logo must be "+logoRules)
		}
	} else if err := r.ParseForm(); err != nil {
		return r, nil, errf(http.StatusBadRequest, "the form could not be read")
	}
	r2 := r.Clone(r.Context())
	r2.Header.Set("X-CSRF-Token", r.PostFormValue("csrf"))
	r2.Body, r2.ContentLength = http.NoBody, 0
	if !multipart {
		return r2, nil, nil
	}
	file, head, err := r.FormFile("logo")
	if err != nil || head.Size == 0 {
		return r2, nil, nil
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxLogoBytes+1))
	return r2, raw, err
}

// uiSetLogo takes the logo from the form in the tenant's settings.
func (s *Server) uiSetLogo(w http.ResponseWriter, r *http.Request) {
	back := "/ui/t/" + url.PathEscape(r.PathValue("tenant")) + "/settings"
	r2, raw, err := uiLogoFile(w, r)
	if err == nil && raw == nil {
		err = errf(http.StatusBadRequest, "choose a file first: "+logoRules)
	}
	if err == nil {
		err = s.setLogo(r2, raw)
	}
	uiRedirect(w, r, back, "The logo is set.", err)
}
