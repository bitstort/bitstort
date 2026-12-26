// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// Device certificates. The server does not issue certificates; it checks
// the one a device presents against the certificate authorities its
// tenant trusts. The common name of the certificate is the controller id.
//
// The certificate reaches the server in one of two ways: in the TLS
// handshake, when the server terminates TLS itself, or in the header
// X-Client-Cert (URL-encoded PEM, nginx: $ssl_client_escaped_cert) from a
// reverse proxy, when BITSTORT_TRUST_PROXY is set. The proxy has to request
// the certificate without checking its issuer (nginx: ssl_verify_client
// optional_no_ca); the handshake still proves that the device holds the
// key, and the issuer is checked here, per tenant.

func (s *Server) registerCAs(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/cas", s.mgmt(s.listCAs))
	mux.HandleFunc("POST "+t+"/cas", s.admin(s.createCA))
	mux.HandleFunc("DELETE "+t+"/cas/{ca}", s.admin(s.deleteCA))
}

// clientCertificates returns the certificate the client presented, first,
// and any intermediates it sent along.
func (s *Server) clientCertificates(r *http.Request) []*x509.Certificate {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates
	}
	if !s.Cfg.TrustProxy {
		return nil
	}
	escaped := r.Header.Get("X-Client-Cert")
	if escaped == "" {
		return nil
	}
	raw, err := url.QueryUnescape(escaped)
	if err != nil {
		return nil
	}
	return parseCertificates([]byte(raw))
}

func parseCertificates(pemData []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		certs = append(certs, cert)
	}
}

// verifyDeviceCertificate reports whether the request carries a valid
// certificate for the controller id, issued under one of the tenant's
// certificate authorities.
func (s *Server) verifyDeviceCertificate(ctx context.Context, tx pgx.Tx, r *http.Request, controllerID string) (bool, error) {
	certs := s.clientCertificates(r)
	if len(certs) == 0 || certs[0].Subject.CommonName != controllerID {
		return false, nil
	}
	rows, err := tx.Query(ctx, `SELECT pem FROM tenant_cas`)
	if err != nil {
		return false, err
	}
	pems, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	roots := x509.NewCertPool()
	for _, p := range pems {
		roots.AppendCertsFromPEM([]byte(p))
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil, nil
}

func (s *Server) listCAs(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT id, name, subject, fingerprint, not_after, created_at
		FROM tenant_cas ORDER BY id`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, subject, fingerprint string
		var notAfter, created time.Time
		if err := rows.Scan(&id, &name, &subject, &fingerprint, &notAfter, &created); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"id": id, "name": name, "subject": subject,
			"fingerprint": fingerprint, "not_after": notAfter, "created_at": created})
	}
	return http.StatusOK, out, rows.Err()
}

func (s *Server) createCA(m *mgmtCtx) (int, any, error) {
	var in struct {
		Name string `json:"name"`
		PEM  string `json:"pem"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	certs := parseCertificates([]byte(in.PEM))
	if len(certs) != 1 || !certs[0].IsCA {
		return 0, nil, errf(http.StatusBadRequest, "pem must hold exactly one certificate of a certificate authority")
	}
	ca := certs[0]
	if in.Name == "" {
		in.Name = ca.Subject.CommonName
	}
	sum := sha256.Sum256(ca.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	canonical := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	var id int64
	err := m.tx.QueryRow(m.ctx(), `INSERT INTO tenant_cas (tenant_id, name, pem, fingerprint, subject, not_after)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		m.tenant.ID, in.Name, canonical, fingerprint, ca.Subject.String(), ca.NotAfter).Scan(&id)
	if isUniqueViolation(err) {
		return 0, nil, errf(http.StatusConflict, "this certificate authority is already trusted")
	}
	if err != nil {
		return 0, nil, err
	}
	if err := m.audit("ca.added", map[string]any{"name": in.Name, "fingerprint": fingerprint}); err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, map[string]any{"id": id, "name": in.Name, "subject": ca.Subject.String(),
		"fingerprint": fingerprint, "not_after": ca.NotAfter}, nil
}

func (s *Server) deleteCA(m *mgmtCtx) (int, any, error) {
	id, err := strconv.ParseInt(m.r.PathValue("ca"), 10, 64)
	if err != nil {
		return 0, nil, store.ErrNotFound
	}
	var fingerprint string
	err = m.tx.QueryRow(m.ctx(), `DELETE FROM tenant_cas WHERE id = $1 RETURNING fingerprint`, id).Scan(&fingerprint)
	if err == pgx.ErrNoRows {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("ca.removed", map[string]any{"fingerprint": fingerprint})
}
