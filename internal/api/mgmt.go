// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"bitstort/internal/artifact"
	"bitstort/internal/store"
	"bitstort/internal/swdesc"
	"bitstort/internal/window"
)

// The management API, under /api/v1. A provider token may do everything in
// every tenant; a tenant token only works inside its own tenant.

const maxMgmtBody = 64 << 10

func (s *Server) registerMgmt(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/tenants", s.provider(s.listTenants))
	mux.HandleFunc("POST /api/v1/tenants", s.provider(s.createTenant))

	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t, s.mgmt(s.getTenant))
	mux.HandleFunc("PATCH "+t, s.admin(s.patchTenant))
	mux.HandleFunc("POST "+t+"/gateway-token", s.admin(s.rotateGatewayToken))
	mux.HandleFunc("POST "+t+"/tokens", s.admin(s.createAPIToken))
	mux.HandleFunc("GET "+t+"/tokens", s.admin(s.listAPITokens))
	mux.HandleFunc("DELETE "+t+"/tokens/{token}", s.admin(s.deleteAPIToken))

	mux.HandleFunc("GET "+t+"/devices", s.mgmt(s.listDevices))
	mux.HandleFunc("POST "+t+"/devices", s.mgmt(s.createDevice))
	mux.HandleFunc("GET "+t+"/devices/{cid}", s.mgmt(s.getDevice))
	mux.HandleFunc("PATCH "+t+"/devices/{cid}", s.mgmt(s.patchDevice))
	mux.HandleFunc("DELETE "+t+"/devices/{cid}", s.mgmt(s.deleteDevice))
	mux.HandleFunc("POST "+t+"/devices/{cid}/token", s.mgmt(s.rotateDeviceToken))

	mux.HandleFunc("GET "+t+"/releases", s.mgmt(s.listReleases))
	mux.HandleFunc("POST "+t+"/releases", s.mgmt(s.createRelease))
	mux.HandleFunc("GET "+t+"/releases/{release}", s.mgmt(s.getRelease))
	mux.HandleFunc("DELETE "+t+"/releases/{release}", s.mgmt(s.deleteRelease))
	mux.HandleFunc("PUT "+t+"/releases/{release}/artifacts/{file}", s.uploadArtifact)
	s.registerSBOM(mux, t)

	mux.HandleFunc("GET "+t+"/deployments", s.mgmt(s.listDeployments))
	mux.HandleFunc("POST "+t+"/deployments", s.limited(s.createDeployment))
	mux.HandleFunc("GET "+t+"/deployments/{action}", s.mgmt(s.getDeployment))
	mux.HandleFunc("POST "+t+"/deployments/{action}/cancel", s.limited(s.cancelDeployment))

	mux.HandleFunc("GET "+t+"/audit", s.mgmt(s.listAudit))
	mux.HandleFunc("GET "+t+"/audit/export", s.exportAudit)
	s.registerRollouts(mux)
	s.registerCAs(mux)
	s.registerChannels(mux)
	s.registerGroups(mux)
	s.registerEnrolments(mux)
	s.registerMetrics(mux)
	s.registerDeviceMetrics(mux)
	s.registerAlerts(mux)
	s.registerWebhook(mux)
	s.registerLogo(mux)
}

// caller is who makes a management request: an API token, or a person
// logged in to the web UI.
type caller struct {
	Name     string // token name or e-mail address
	Person   bool
	TenantID int64  // 0: provider
	Role     string // admin, operator or viewer; within TenantID
	// memberships of a person: tenant id (0: provider) to role. A token
	// has one, from TenantID and Role.
	memberships map[int64]string
	// limits of a person: tenant id to the ids of the groups of devices
	// the person is limited to there. No entry: not limited.
	limits map[int64][]int64
	// Limited and Groups are the limit in TenantID, once the request is
	// authorized for that tenant.
	Limited bool
	Groups  []int64
}

func (c caller) actor() string {
	if c.Person {
		return "user:" + c.Name
	}
	return "token:" + c.Name
}

var roleRank = map[string]int{"viewer": 1, "operator": 2, "admin": 3}

// roleIn is the caller's role in a tenant; the provider's people and
// tokens have their role in every tenant.
func (c caller) roleIn(tenantID int64) string {
	role := c.memberships[tenantID]
	if roleRank[c.memberships[0]] > roleRank[role] {
		role = c.memberships[0]
	}
	return role
}

func (c caller) isProvider() bool { return c.memberships[0] != "" }

// limitIn is the groups of devices the caller is limited to in a tenant.
// The provider's people are limited nowhere, and neither is a token.
func (c caller) limitIn(tenantID int64) (groups []int64, limited bool) {
	if c.isProvider() {
		return nil, false
	}
	groups, limited = c.limits[tenantID]
	return groups, limited
}

func (s *Server) authenticateCaller(r *http.Request) (caller, error) {
	var c caller
	scheme, credentials := authorization(r)
	if scheme == "" {
		return s.sessionCaller(r)
	}
	if scheme != "Bearer" || credentials == "" {
		return c, errf(http.StatusUnauthorized, "not authorized")
	}
	var tenantID *int64
	err := s.Store.Pool.QueryRow(r.Context(), `UPDATE api_tokens SET last_used = now()
		WHERE token_hash = $1 RETURNING name, tenant_id, role`, HashToken(credentials)).
		Scan(&c.Name, &tenantID, &c.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, errf(http.StatusUnauthorized, "not authorized")
	}
	if err != nil {
		return c, err
	}
	if tenantID != nil {
		c.TenantID = *tenantID
	}
	c.memberships = map[int64]string{c.TenantID: c.Role}
	return c, nil
}

// runProvider runs a handler only the provider's admins may call.
func (s *Server) runProvider(r *http.Request, fn func(r *http.Request, c caller) (int, any, error)) (int, any, error) {
	c, err := s.authenticateCaller(r)
	if err != nil {
		return 0, nil, err
	}
	if c.memberships[0] != "admin" {
		return 0, nil, errf(http.StatusForbidden, "only an admin of the provider may do this")
	}
	return fn(r, c)
}

func (s *Server) provider(fn func(r *http.Request, c caller) (int, any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxMgmtBody)
		code, body, err := s.runProvider(r, fn)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		writeJSON(w, code, body)
	}
}

// mgmtCtx is one authorized management request inside the transaction of
// the tenant listed in the URL.
type mgmtCtx struct {
	r      *http.Request
	tx     pgx.Tx
	caller caller
	tenant store.Tenant
}

func (m *mgmtCtx) ctx() context.Context { return m.r.Context() }

func (m *mgmtCtx) audit(event string, detail map[string]any) error {
	return store.Audit(m.ctx(), m.tx, m.tenant.ID, m.caller.actor(), event, detail)
}

func (m *mgmtCtx) decode(v any) error {
	if err := json.NewDecoder(m.r.Body).Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return errf(http.StatusBadRequest, "malformed JSON: "+err.Error())
	}
	return nil
}

// authorizeTenant authenticates the caller and checks that it has at
// least the role in the tenant listed in the URL. Without any role there,
// the answer is the same as for a tenant that does not exist.
func (s *Server) authorizeTenant(r *http.Request, role string) (caller, store.Tenant, error) {
	c, err := s.authenticateCaller(r)
	if err != nil {
		return c, store.Tenant{}, err
	}
	tenant, err := s.Store.TenantByName(r.Context(), r.PathValue("tenant"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && c.roleIn(tenant.ID) == "") {
		return c, tenant, errf(http.StatusNotFound, "no such tenant")
	}
	if err != nil {
		return c, tenant, err
	}
	c.TenantID, c.Role = tenant.ID, c.roleIn(tenant.ID)
	c.Groups, c.Limited = c.limitIn(tenant.ID)
	// "operator:limited": an operator, who may be limited to groups.
	role, forLimited := strings.CutSuffix(role, roleForLimited)
	if roleRank[c.Role] < roleRank[role] {
		return c, tenant, errf(http.StatusForbidden, "this needs the role "+role)
	}
	// What changes something is not for a limited person, unless it is
	// about devices alone and says so: a release, a channel or a group is
	// a matter of all devices of the tenant.
	if c.Limited && roleRank[role] > roleRank["viewer"] && !forLimited {
		return c, tenant, errf(http.StatusForbidden, "this is not for somebody who is limited to groups of devices")
	}
	return c, tenant, nil
}

// roleForLimited, after a role, says that somebody who is limited to
// groups of devices may do it too: the handler changes devices, their
// deployments or rollouts, and the database keeps it to the own ones.
const roleForLimited = ":limited"

// limited wraps a handler that changes something, for operators, also
// for those limited to groups of devices.
func (s *Server) limited(fn mgmtFunc) http.HandlerFunc {
	return s.mgmtRole("operator"+roleForLimited, fn)
}

// inTenant runs fn in the tenant's transaction as the caller sees it:
// limited to the caller's groups of devices, if there is such a limit.
func (s *Server) inTenant(ctx context.Context, c caller, tenant store.Tenant, fn func(tx pgx.Tx) error) error {
	if c.Limited {
		return s.Store.InTenantGroups(ctx, tenant.ID, c.Groups, fn)
	}
	return s.Store.InTenant(ctx, tenant.ID, fn)
}

// methodRole is the role a request needs by default: reading needs a
// viewer, changing an operator.
func methodRole(r *http.Request) string {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return "viewer"
	}
	return "operator"
}

type mgmtFunc func(m *mgmtCtx) (int, any, error)

// runMgmt authorizes the request for the tenant in its URL and runs fn in
// the tenant's transaction. The API and the web UI both go through it.
func (s *Server) runMgmt(r *http.Request, role string, fn mgmtFunc) (code int, body any, err error) {
	c, tenant, err := s.authorizeTenant(r, role)
	if err != nil {
		return 0, nil, err
	}
	err = s.inTenant(r.Context(), c, tenant, func(tx pgx.Tx) error {
		var err error
		code, body, err = fn(&mgmtCtx{r: r, tx: tx, caller: c, tenant: tenant})
		return err
	})
	// The database refused a row: it is of a device outside the groups,
	// or of nothing that is in a group.
	var pgErr *pgconn.PgError
	if c.Limited && errors.As(err, &pgErr) && pgErr.Code == "42501" {
		err = errf(http.StatusForbidden, "this is outside the groups of devices you are limited to")
	}
	return code, body, err
}

func (s *Server) mgmtRole(role string, fn mgmtFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxMgmtBody)
		need := role
		if need == "" {
			need = methodRole(r)
		}
		r, total := withTotal(r)
		code, body, err := s.runMgmt(r, need, fn)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		if total.set {
			w.Header().Set(headerTotal, strconv.Itoa(total.n))
		}
		writeJSON(w, code, body)
	}
}

// mgmt wraps a handler that viewers may read and operators may change.
func (s *Server) mgmt(fn mgmtFunc) http.HandlerFunc { return s.mgmtRole("", fn) }

// admin wraps a handler for the tenant's admins.
func (s *Server) admin(fn mgmtFunc) http.HandlerFunc { return s.mgmtRole("admin", fn) }

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func isCheckViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23514"
}

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// Tenants

// tenantOut describes a tenant, with what depends on the server.
func (s *Server) tenantOut(t store.Tenant) map[string]any {
	out := tenantJSON(t)
	// Whether this server checks for vulnerabilities at all: without,
	// cve_check cannot be switched on.
	out["cve_check_available"] = s.Cfg.CVECheck != ""
	return out
}

func tenantJSON(t store.Tenant) map[string]any {
	return map[string]any{
		"name":               t.Name,
		"display_name":       t.DisplayName,
		"status":             t.Status,
		"polling_seconds":    t.PollingSeconds,
		"metrics_seconds":    t.MetricsSeconds,
		"metrics_keep_days":  t.MetricsKeepDays,
		"maintenance_window": windowJSON(storedWindow(t.MaintenanceWindow)),
		"auth_target_token":  t.AuthTargetToken,
		"auth_gateway_token": t.AuthGatewayToken,
		"auth_certificate":   t.AuthCertificate,
		"auth_device_key":    t.AuthDeviceKey,
		// The start of a rollout needs an admin's approval.
		"rollout_approval": t.RolloutApproval,
		// The releases are checked against a public database of
		// vulnerabilities.
		"cve_check": t.CVECheck,
		// The updates that may be under way at the same time; null is
		// no limit.
		"max_concurrent_updates": t.MaxConcurrentUpdates,
		// The tenant's own identity provider; the secret is never shown.
		"oidc_issuer":            t.OIDCIssuer,
		"oidc_client_id":         t.OIDCClientID,
		"oidc_client_secret_set": t.OIDCClientSecret != "",
		// Where alerts are posted to; the secret is never shown.
		"alert_webhook_url":    t.AlertWebhookURL,
		"alert_webhook_signed": t.AlertWebhookSecret != "",
		// What is posted there: alerts, rollouts, deployments,
		// deployment_failures, devices.
		"alert_webhook_events": t.WebhookEvents,
		// When the tenant's own logo was set; null without one.
		"logo_at": t.LogoAt,
		// For an identity provider that does not mark addresses as
		// verified, such as Microsoft Entra ID.
		"oidc_allow_unverified_email": t.OIDCAllowUnverifiedEmail,
		"gateway_token_set":           len(t.GatewayTokenHash) > 0,
		"max_devices":                 t.MaxDevices,
		"max_storage_bytes":           t.MaxStorageBytes,
	}
}

func (s *Server) listTenants(r *http.Request, c caller) (int, any, error) {
	tenants, err := s.Store.Tenants(r.Context())
	if err != nil {
		return 0, nil, err
	}
	out := make([]map[string]any, 0, len(tenants))
	for _, t := range tenants {
		out = append(out, s.tenantOut(t))
	}
	return http.StatusOK, out, nil
}

func (s *Server) createTenant(r *http.Request, c caller) (int, any, error) {
	var in struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
		// AdminEmail is the tenant's first admin: the person the tenant
		// is handed to. More people are added in the tenant.
		AdminEmail string `json:"admin_email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return 0, nil, errf(http.StatusBadRequest, "malformed JSON: "+err.Error())
	}
	in.AdminEmail = strings.ToLower(strings.TrimSpace(in.AdminEmail))
	badEmail := false
	err := s.Store.InProvider(r.Context(), func(tx pgx.Tx) error {
		var id int64
		if err := tx.QueryRow(r.Context(), `INSERT INTO tenants (name, display_name) VALUES ($1, $2)
			RETURNING id`, in.Name, in.DisplayName).Scan(&id); err != nil {
			return err
		}
		detail := map[string]any{"tenant": in.Name}
		if in.AdminEmail != "" {
			if _, err := tx.Exec(r.Context(), `INSERT INTO users (tenant_id, email, role)
				VALUES ($1, $2, 'admin')`, id, in.AdminEmail); err != nil {
				badEmail = isCheckViolation(err)
				return err
			}
			detail["admin"] = in.AdminEmail
		}
		return store.Audit(r.Context(), tx, 0, c.actor(), "tenant.created", detail)
	})
	switch {
	case badEmail:
		return 0, nil, errf(http.StatusBadRequest, "admin_email is not an e-mail address")
	case isUniqueViolation(err):
		return 0, nil, errf(http.StatusConflict, "a tenant with this name exists")
	case isCheckViolation(err):
		return 0, nil, errf(http.StatusBadRequest,
			"tenant name must be 1 to 63 characters of A-Z a-z 0-9 _ . - and start with a letter or digit")
	case err != nil:
		return 0, nil, err
	}
	tenant, err := s.Store.TenantByName(r.Context(), in.Name)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, s.tenantOut(tenant), nil
}

func (s *Server) getTenant(m *mgmtCtx) (int, any, error) {
	return http.StatusOK, s.tenantOut(m.tenant), nil
}

func (s *Server) patchTenant(m *mgmtCtx) (int, any, error) {
	var in struct {
		DisplayName      *string `json:"display_name"`
		PollingSeconds   *int    `json:"polling_seconds"`
		MetricsSeconds   *int    `json:"metrics_seconds"`
		MetricsKeepDays  *int    `json:"metrics_keep_days"`
		AuthTargetToken  *bool   `json:"auth_target_token"`
		AuthGatewayToken *bool   `json:"auth_gateway_token"`
		AuthCertificate  *bool   `json:"auth_certificate"`
		AuthDeviceKey    *bool   `json:"auth_device_key"`
		RolloutApproval  *bool   `json:"rollout_approval"`
		CVECheck         *bool   `json:"cve_check"`
		// A number, or null for no limit.
		MaxConcurrentUpdates json.RawMessage `json:"max_concurrent_updates"`
		// The provider's part.
		OIDCIssuer       *string          `json:"oidc_issuer"`
		OIDCClientID     *string          `json:"oidc_client_id"`
		OIDCClientSecret *string          `json:"oidc_client_secret"`
		OIDCUnverified   *bool            `json:"oidc_allow_unverified_email"`
		Status           *string          `json:"status"`
		MaxDevices       *json.RawMessage `json:"max_devices"`
		MaxStorageBytes  *json.RawMessage `json:"max_storage_bytes"`
		// MaintenanceWindow is the tenant's window; null takes it away.
		MaintenanceWindow json.RawMessage `json:"maintenance_window"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	t := m.tenant
	loginChanged := false
	if in.Status != nil || in.MaxDevices != nil || in.MaxStorageBytes != nil ||
		in.OIDCIssuer != nil || in.OIDCClientID != nil || in.OIDCClientSecret != nil || in.OIDCUnverified != nil {
		if m.caller.memberships[0] != "admin" {
			return 0, nil, errf(http.StatusForbidden,
				"only the provider may change status, quotas and the identity provider")
		}
		// The server fetches the issuer's address: it is the provider's
		// to set, not the tenant's.
		if in.OIDCIssuer != nil {
			t.OIDCIssuer = strings.TrimRight(strings.TrimSpace(*in.OIDCIssuer), "/")
		}
		if in.OIDCClientID != nil {
			t.OIDCClientID = strings.TrimSpace(*in.OIDCClientID)
		}
		if in.OIDCClientSecret != nil {
			t.OIDCClientSecret = *in.OIDCClientSecret
		}
		if in.OIDCUnverified != nil {
			t.OIDCAllowUnverifiedEmail = *in.OIDCUnverified
		}
		if t.OIDCIssuer == "" {
			if in.OIDCUnverified != nil && *in.OIDCUnverified {
				return 0, nil, errf(http.StatusBadRequest,
					"oidc_allow_unverified_email is for a tenant's own identity provider; "+
						"for the server's one it is BITSTORT_OIDC_ALLOW_UNVERIFIED_EMAIL")
			}
			t.OIDCClientID, t.OIDCClientSecret, t.OIDCAllowUnverifiedEmail = "", "", false
		} else {
			u, err := url.Parse(t.OIDCIssuer)
			if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
				return 0, nil, errf(http.StatusBadRequest, "oidc_issuer must be an http(s) address")
			}
			if t.OIDCClientID == "" {
				return 0, nil, errf(http.StatusBadRequest, "oidc_client_id is needed with oidc_issuer")
			}
		}
		loginChanged = t.OIDCIssuer != m.tenant.OIDCIssuer || t.OIDCClientID != m.tenant.OIDCClientID
		if in.Status != nil {
			t.Status = *in.Status
		}
		// A JSON null lifts a quota.
		if in.MaxDevices != nil {
			t.MaxDevices = nil
			if err := json.Unmarshal(*in.MaxDevices, &t.MaxDevices); err != nil {
				return 0, nil, errf(http.StatusBadRequest, "max_devices must be a number or null")
			}
		}
		if in.MaxStorageBytes != nil {
			t.MaxStorageBytes = nil
			if err := json.Unmarshal(*in.MaxStorageBytes, &t.MaxStorageBytes); err != nil {
				return 0, nil, errf(http.StatusBadRequest, "max_storage_bytes must be a number or null")
			}
		}
	}
	if in.DisplayName != nil {
		t.DisplayName = *in.DisplayName
	}
	if in.PollingSeconds != nil {
		t.PollingSeconds = *in.PollingSeconds
	}
	if in.MetricsSeconds != nil {
		t.MetricsSeconds = *in.MetricsSeconds
	}
	if in.MetricsKeepDays != nil {
		t.MetricsKeepDays = *in.MetricsKeepDays
	}
	if t.MetricsSeconds != 0 && (t.MetricsSeconds < 10 || t.MetricsSeconds > 86400) {
		return 0, nil, errf(http.StatusBadRequest, "metrics_seconds is 0 for off, or 10 to 86400")
	}
	if t.MetricsKeepDays < 1 || t.MetricsKeepDays > 365 {
		return 0, nil, errf(http.StatusBadRequest, "metrics_keep_days is 1 to 365")
	}
	if in.AuthTargetToken != nil {
		t.AuthTargetToken = *in.AuthTargetToken
	}
	if in.AuthGatewayToken != nil {
		t.AuthGatewayToken = *in.AuthGatewayToken
	}
	if in.AuthCertificate != nil {
		t.AuthCertificate = *in.AuthCertificate
	}
	if in.AuthDeviceKey != nil {
		t.AuthDeviceKey = *in.AuthDeviceKey
	}
	if in.CVECheck != nil && *in.CVECheck != t.CVECheck {
		if *in.CVECheck && s.Cfg.CVECheck == "" {
			return 0, nil, errf(http.StatusConflict,
				"this server does not check for vulnerabilities; whoever runs it can switch that on (BITSTORT_CVE_CHECK)")
		}
		t.CVECheck = *in.CVECheck
		if err := m.cveCheckChanged(t.CVECheck); err != nil {
			return 0, nil, err
		}
	}
	if in.RolloutApproval != nil {
		t.RolloutApproval = *in.RolloutApproval
	}
	if in.MaxConcurrentUpdates != nil {
		t.MaxConcurrentUpdates = nil
		if err := json.Unmarshal(in.MaxConcurrentUpdates, &t.MaxConcurrentUpdates); err != nil ||
			t.MaxConcurrentUpdates != nil && (*t.MaxConcurrentUpdates < 1 || *t.MaxConcurrentUpdates > 1000000) {
			return 0, nil, errf(http.StatusBadRequest, "max_concurrent_updates is 1 to 1000000, or null for no limit")
		}
	}
	var login *string
	if t.OIDCIssuer != "" {
		raw, err := json.Marshal(map[string]any{"issuer": t.OIDCIssuer, "client_id": t.OIDCClientID,
			"client_secret": t.OIDCClientSecret, "allow_unverified_email": t.OIDCAllowUnverifiedEmail})
		if err != nil {
			return 0, nil, err
		}
		text := string(raw)
		login = &text
	}
	win := storedWindow(t.MaintenanceWindow)
	switch mode, own, err := windowChoice(in.MaintenanceWindow); {
	case err != nil:
		return 0, nil, err
	case mode == windowTenant:
		return 0, nil, errf(http.StatusBadRequest, "maintenance_window: this is the tenant's window; give a window or null")
	case mode != "":
		win = own
	}
	t.MaintenanceWindow = nil
	if p := windowParam(win); p != nil {
		t.MaintenanceWindow = []byte(*p)
	}
	_, err := m.tx.Exec(m.ctx(), `UPDATE tenants SET display_name = $2, polling_seconds = $3,
		auth_target_token = $4, auth_gateway_token = $5, status = $6, max_devices = $7,
		max_storage_bytes = $8, auth_certificate = $9, auth_device_key = $10, login_settings = $11::jsonb,
		maintenance_window = $12::jsonb, metrics_seconds = $13, metrics_keep_days = $14,
		rollout_approval = $15, max_concurrent_updates = $16, cve_check = $17
		WHERE id = $1`,
		t.ID, t.DisplayName, t.PollingSeconds, t.AuthTargetToken, t.AuthGatewayToken, t.Status,
		t.MaxDevices, t.MaxStorageBytes, t.AuthCertificate, t.AuthDeviceKey, login, windowParam(win),
		t.MetricsSeconds, t.MetricsKeepDays, t.RolloutApproval, t.MaxConcurrentUpdates, t.CVECheck)
	if isCheckViolation(err) {
		return 0, nil, errf(http.StatusBadRequest,
			"polling_seconds must be 10 to 86399, status active or suspended")
	}
	if err != nil {
		return 0, nil, err
	}
	if err := m.audit("tenant.changed", nil); err != nil {
		return 0, nil, err
	}
	// A connected device heard the interval of its metrics when it
	// connected. The signal goes out when this is stored for good.
	if t.MetricsSeconds != m.tenant.MetricsSeconds {
		if _, err := m.tx.Exec(m.ctx(), `SELECT pg_notify('bitstort_device', $1)`,
			tenantSignal+strconv.FormatInt(t.ID, 10)); err != nil {
			return 0, nil, err
		}
	}
	if t.OIDCAllowUnverifiedEmail != m.tenant.OIDCAllowUnverifiedEmail {
		if err := m.audit("tenant.login.unverified_email", map[string]any{"allowed": t.OIDCAllowUnverifiedEmail}); err != nil {
			return 0, nil, err
		}
	}
	if loginChanged {
		// Another identity provider speaks for the tenant's people now.
		// Their entries were bound to accounts of the old one: they are
		// bound again at the first login, by e-mail address, and nobody
		// stays logged in with the old one.
		if _, err := m.tx.Exec(m.ctx(), `UPDATE users SET subject = NULL WHERE tenant_id = $1`, t.ID); err != nil {
			return 0, nil, err
		}
		if _, err := m.tx.Exec(m.ctx(), `DELETE FROM sessions WHERE tenant_id = $1`, t.ID); err != nil {
			return 0, nil, err
		}
		if err := m.audit("tenant.login.changed", map[string]any{"issuer": t.OIDCIssuer}); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusOK, s.tenantOut(t), nil
}

// rotateGatewayToken sets a new gateway token and shows it once.
func (s *Server) rotateGatewayToken(m *mgmtCtx) (int, any, error) {
	token, err := NewToken()
	if err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `UPDATE tenants SET gateway_token_hash = $2 WHERE id = $1`,
		m.tenant.ID, HashToken(token)); err != nil {
		return 0, nil, err
	}
	if err := m.audit("tenant.gateway_token.rotated", nil); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"gateway_token": token}, nil
}

// createAPIToken makes a management token for this tenant and shows it
// once.
func (s *Server) createAPIToken(m *mgmtCtx) (int, any, error) {
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if in.Name == "" || len(in.Name) > 64 {
		return 0, nil, errf(http.StatusBadRequest, "name must be 1 to 64 characters")
	}
	if in.Role == "" {
		in.Role = "admin"
	}
	if roleRank[in.Role] == 0 {
		return 0, nil, errf(http.StatusBadRequest, "role must be admin, operator or viewer")
	}
	token, err := NewToken()
	if err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `INSERT INTO api_tokens (tenant_id, name, token_hash, role) VALUES ($1, $2, $3, $4)`,
		m.tenant.ID, in.Name, HashToken(token), in.Role); err != nil {
		return 0, nil, err
	}
	if err := m.audit("token.created", map[string]any{"name": in.Name}); err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, map[string]any{"name": in.Name, "role": in.Role, "token": token}, nil
}

// listAPITokens lists the tenant's API tokens: not the tokens themselves,
// of which only a hash is kept. The table has no row-level security, so
// the tenant is listed in each query.
func (s *Server) listAPITokens(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT id, name, role, created_at, last_used FROM api_tokens
		WHERE tenant_id = $1 ORDER BY id`, m.tenant.ID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, role string
		var created time.Time
		var used *time.Time
		if err := rows.Scan(&id, &name, &role, &created, &used); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"id": id, "name": name, "role": role, "created_at": created, "last_used": used})
	}
	return http.StatusOK, out, rows.Err()
}

// deleteAPIToken ends an API token: the next request with it is refused.
func (s *Server) deleteAPIToken(m *mgmtCtx) (int, any, error) {
	id, err := strconv.ParseInt(m.r.PathValue("token"), 10, 64)
	if err != nil {
		return 0, nil, store.ErrNotFound
	}
	var name, role string
	err = m.tx.QueryRow(m.ctx(), `DELETE FROM api_tokens WHERE id = $1 AND tenant_id = $2 RETURNING name, role`,
		id, m.tenant.ID).Scan(&name, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("token.deleted", map[string]any{"name": name, "role": role})
}

// Devices

var deviceSelect = `SELECT d.controller_id, d.name, d.attributes, d.last_poll, d.address, d.created_at,
	d.tags, d.disabled, r.id, r.name, r.version, d.protocol, d.ustate, d.slot, d.bootcount, d.swupdate,
	coalesce(ch.name, ''), ` + hardwareD + `, d.hardware, d.location,
	coalesce((SELECT e.fingerprint FROM enrolments e WHERE e.controller_id = d.controller_id
		AND e.status = 'accepted'), ''), d.description, d.metrics, d.metrics_at
	FROM devices d LEFT JOIN releases r ON r.id = d.installed_release_id
	LEFT JOIN channels ch ON ch.id = d.channel_id`

var hardwareD = fmt.Sprintf(hardwareOf, "d")

func scanDevice(row pgx.Row) (map[string]any, error) {
	var cid, name, address string
	var attributes []byte
	var lastPoll *time.Time
	var created time.Time
	var relID *int64
	var relName, relVersion *string
	var tags []string
	var disabled bool
	var protocol, ustate, slot, swupdate, channel, keyFingerprint string
	var hardware, hardwareSet, location, description string
	var bootcount *int
	var metrics []byte
	var metricsAt *time.Time
	if err := row.Scan(&cid, &name, &attributes, &lastPoll, &address, &created,
		&tags, &disabled, &relID, &relName, &relVersion, &protocol, &ustate, &slot, &bootcount, &swupdate,
		&channel, &hardware, &hardwareSet, &location, &keyFingerprint, &description,
		&metrics, &metricsAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	out := map[string]any{
		"controller_id": cid,
		"name":          name,
		"attributes":    json.RawMessage(attributes),
		"last_poll":     lastPoll,
		"address":       address,
		"created_at":    created,
		"tags":          tags,
		"disabled":      disabled,
		"installed":     nil,
		// The latest metrics the device reported, and when.
		"metrics":    json.RawMessage(metrics),
		"metrics_at": metricsAt,
		"protocol":   protocol,
		"ustate":     ustate,
		"slot":       slot,
		"bootcount":  bootcount,
		"swupdate":   swupdate,
		"channel":    channel,
		// The hardware type: what an operator set (hardware_set), or
		// else what the device reports as the attribute "hardware".
		"hardware":     hardware,
		"hardware_set": hardwareSet,
		"location":     location,
		// A free text about the device, written by an operator.
		"description": description,
		// The accepted device key, if the device has one.
		"key_fingerprint": keyFingerprint,
	}
	if relID != nil {
		out["installed"] = map[string]any{"id": *relID, "name": *relName, "version": *relVersion}
	}
	return out, nil
}

// markOverdue says in a device's JSON whether it is overdue: it polled
// before, but not within twice the tenant's polling interval.
func (m *mgmtCtx) markOverdue(d map[string]any) {
	last, _ := d["last_poll"].(*time.Time)
	d["overdue"] = last != nil && time.Since(*last) > 2*time.Duration(m.tenant.PollingSeconds)*time.Second
}

// listDevices lists devices, all or those with the tag in ?tag=, on the
// channel in ?channel=, with the hardware type in ?hardware=, at the
// location in ?location= and of the group in ?group=. ?overdue=true
// leaves the devices that are overdue, and ?not_seen_days=N those that
// did not poll for N days, or were created that long ago and never did.
// ?q= leaves the devices with that text in their id, name, hardware
// type, location, description or in one of their attributes. The list
// comes in pages.
func (s *Server) listDevices(m *mgmtCtx) (int, any, error) {
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	query, args := deviceSelect, []any{}
	query += ` WHERE true`
	if text := strings.TrimSpace(m.r.URL.Query().Get("q")); text != "" {
		args = append(args, likePattern(text))
		query += fmt.Sprintf(` AND (d.controller_id ILIKE $%[1]d OR d.name ILIKE $%[1]d OR d.hardware ILIKE $%[1]d
			OR d.location ILIKE $%[1]d OR d.description ILIKE $%[1]d OR EXISTS (
				SELECT 1 FROM jsonb_each_text(d.attributes) attr WHERE attr.value ILIKE $%[1]d))`, len(args))
	}
	if tag := m.r.URL.Query().Get("tag"); tag != "" {
		args = append(args, []string{tag})
		query += fmt.Sprintf(` AND d.tags @> $%d`, len(args))
	}
	if channel := m.r.URL.Query().Get("channel"); channel != "" {
		args = append(args, channel)
		query += fmt.Sprintf(` AND ch.name = $%d`, len(args))
	}
	// The devices that run a release, by its id.
	if v := m.r.URL.Query().Get("release"); v != "" {
		release, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0, nil, errf(http.StatusBadRequest, "release is the id of a release")
		}
		args = append(args, release)
		query += fmt.Sprintf(` AND d.installed_release_id = $%d`, len(args))
	}
	if hardware := m.r.URL.Query().Get("hardware"); hardware != "" {
		args = append(args, hardware)
		query += fmt.Sprintf(` AND `+hardwareD+` = $%d`, len(args))
	}
	if location := m.r.URL.Query().Get("location"); location != "" {
		args = append(args, location)
		query += fmt.Sprintf(` AND d.location = $%d`, len(args))
	}
	if v := m.r.URL.Query().Get("overdue"); v != "" {
		overdue, err := strconv.ParseBool(v)
		if err != nil {
			return 0, nil, errf(http.StatusBadRequest, "overdue is true or false")
		}
		args = append(args, m.tenant.PollingSeconds)
		if overdue {
			query += fmt.Sprintf(` AND d.last_poll < now() - make_interval(secs => 2 * $%d)`, len(args))
		} else {
			query += fmt.Sprintf(` AND NOT coalesce(d.last_poll < now() - make_interval(secs => 2 * $%d), false)`, len(args))
		}
	}
	if v := m.r.URL.Query().Get("not_seen_days"); v != "" {
		days, err := strconv.Atoi(v)
		if err != nil || days < 1 || days > 3650 {
			return 0, nil, errf(http.StatusBadRequest, "not_seen_days is a number of days from 1 to 3650")
		}
		args = append(args, days)
		query += fmt.Sprintf(` AND coalesce(d.last_poll, d.created_at) < now() - make_interval(days => $%d)`, len(args))
	}
	if group := m.r.URL.Query().Get("group"); group != "" {
		// Disabled devices are shown too; a rollout leaves them out.
		f, err := groupFilter(m, group)
		if err != nil {
			return 0, nil, err
		}
		cond := `true`
		if err := f.conditions(&cond, &args); err != nil {
			return 0, nil, err
		}
		query += ` AND d.id IN (SELECT devices.id FROM devices WHERE ` + cond + `)`
	}
	if err := m.count(query, args...); err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), query+fmt.Sprintf(` ORDER BY d.controller_id LIMIT %d OFFSET %d`, limit, offset), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return 0, nil, err
		}
		m.markOverdue(d)
		out = append(out, d)
	}
	return http.StatusOK, out, rows.Err()
}

func (s *Server) getDevice(m *mgmtCtx) (int, any, error) {
	d, err := scanDevice(m.tx.QueryRow(m.ctx(), deviceSelect+` WHERE d.controller_id = $1`,
		m.r.PathValue("cid")))
	if err != nil {
		return 0, nil, err
	}
	m.markOverdue(d)
	return http.StatusOK, d, nil
}

var tagRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$`)

// patchDevice changes a device's name, tags or disabled flag. A disabled
// device is refused whatever it presents; this is how a single device's
// access is revoked.
func (s *Server) patchDevice(m *mgmtCtx) (int, any, error) {
	var in struct {
		Name     *string   `json:"name"`
		Tags     *[]string `json:"tags"`
		Disabled *bool     `json:"disabled"`
		// Channel is the channel the device follows; "" for none.
		Channel *string `json:"channel"`
		// Hardware "" leaves the hardware type to what the device reports.
		Hardware *string `json:"hardware"`
		Location *string `json:"location"`
		// Description is a free text, at most 2000 characters.
		Description *string `json:"description"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if in.Description != nil && utf8.RuneCountInString(*in.Description) > 2000 {
		return 0, nil, errf(http.StatusBadRequest, "a description is at most 2000 characters")
	}
	cid := m.r.PathValue("cid")
	var channelID *int64
	if in.Channel != nil && *in.Channel != "" {
		err := m.tx.QueryRow(m.ctx(), `SELECT id FROM channels WHERE name = $1`, *in.Channel).Scan(&channelID)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, errf(http.StatusBadRequest, "no such channel")
		}
		if err != nil {
			return 0, nil, err
		}
	}
	if in.Hardware != nil {
		if err := checkLabel("hardware", *in.Hardware); err != nil {
			return 0, nil, err
		}
	}
	if in.Location != nil {
		if err := checkLabel("location", *in.Location); err != nil {
			return 0, nil, err
		}
	}
	if in.Tags != nil {
		if len(*in.Tags) > 32 {
			return 0, nil, errf(http.StatusBadRequest, "at most 32 tags")
		}
		for _, tag := range *in.Tags {
			if !tagRE.MatchString(tag) {
				return 0, nil, errf(http.StatusBadRequest,
					"a tag is 1 to 63 characters of A-Z a-z 0-9 _ . : - and starts with a letter or digit")
			}
		}
	}
	var deviceID int64
	err := m.tx.QueryRow(m.ctx(), `UPDATE devices SET name = coalesce($2, name),
		tags = coalesce($3, tags), disabled = coalesce($4, disabled),
		channel_id = CASE WHEN $5 THEN $6 ELSE channel_id END,
		hardware = coalesce($7, hardware), location = coalesce($8, location),
		description = coalesce($9, description)
		WHERE controller_id = $1 RETURNING id`,
		cid, in.Name, in.Tags, in.Disabled, in.Channel != nil, channelID, in.Hardware, in.Location,
		in.Description).Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	detail := map[string]any{"device": cid}
	if in.Channel != nil {
		detail["channel"] = *in.Channel
	}
	// A device that joins a channel, or is enabled again, gets the
	// channel's release if it is due.
	if in.Channel != nil || in.Disabled != nil {
		if _, err := channelSync(m.ctx(), m.tx, m.tenant.ID, nil, &deviceID, false); err != nil {
			return 0, nil, err
		}
	}
	if in.Tags != nil {
		detail["tags"] = *in.Tags
	}
	if in.Hardware != nil {
		detail["hardware"] = *in.Hardware
	}
	if in.Location != nil {
		detail["location"] = *in.Location
	}
	if in.Disabled != nil {
		detail["disabled"] = *in.Disabled
	}
	if err := m.audit("device.changed", detail); err != nil {
		return 0, nil, err
	}
	return s.getDevice(m)
}

// createDevice registers a device beforehand and shows its target token
// once.
func (s *Server) createDevice(m *mgmtCtx) (int, any, error) {
	var in struct {
		ControllerID string `json:"controller_id"`
		Name         string `json:"name"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	if !controllerIDRE.MatchString(in.ControllerID) {
		return 0, nil, errf(http.StatusBadRequest,
			"controller_id must be 1 to 128 characters of A-Z a-z 0-9 _ . : @ -")
	}
	if m.tenant.MaxDevices != nil {
		var n int
		if err := m.tx.QueryRow(m.ctx(), `SELECT count(*) FROM devices`).Scan(&n); err != nil {
			return 0, nil, err
		}
		if n >= *m.tenant.MaxDevices {
			return 0, nil, errf(http.StatusForbidden, "device quota of the tenant is reached")
		}
	}
	token, err := NewToken()
	if err != nil {
		return 0, nil, err
	}
	_, err = m.tx.Exec(m.ctx(), `INSERT INTO devices (tenant_id, controller_id, name, token_hash)
		VALUES ($1, $2, $3, $4)`, m.tenant.ID, in.ControllerID, in.Name, HashToken(token))
	if isUniqueViolation(err) {
		return 0, nil, errf(http.StatusConflict, "a device with this controller_id exists")
	}
	if err != nil {
		return 0, nil, err
	}
	if err := m.audit("device.created", map[string]any{"device": in.ControllerID}); err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, map[string]any{"controller_id": in.ControllerID, "target_token": token}, nil
}

func (s *Server) rotateDeviceToken(m *mgmtCtx) (int, any, error) {
	token, err := NewToken()
	if err != nil {
		return 0, nil, err
	}
	cid := m.r.PathValue("cid")
	tag, err := m.tx.Exec(m.ctx(), `UPDATE devices SET token_hash = $2 WHERE controller_id = $1`,
		cid, HashToken(token))
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, store.ErrNotFound
	}
	if err := m.audit("device.token.rotated", map[string]any{"device": cid}); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"controller_id": cid, "target_token": token}, nil
}

func (s *Server) deleteDevice(m *mgmtCtx) (int, any, error) {
	cid := m.r.PathValue("cid")
	tag, err := m.tx.Exec(m.ctx(), `DELETE FROM devices WHERE controller_id = $1`, cid)
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, store.ErrNotFound
	}
	// With its keys the device would come back by itself.
	if _, err := m.tx.Exec(m.ctx(), `DELETE FROM enrolments WHERE controller_id = $1`, cid); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, m.audit("device.deleted", map[string]any{"device": cid})
}

// Releases

func (m *mgmtCtx) releaseJSON(id int64) (map[string]any, error) {
	var name, version string
	var created time.Time
	var deleted *time.Time
	err := m.tx.QueryRow(m.ctx(), `SELECT name, version, created_at, deleted_at FROM releases WHERE id = $1`, id).
		Scan(&name, &version, &created, &deleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT filename, kind, size, sha1, md5, sha256 FROM artifacts
		WHERE release_id = $1 ORDER BY kind, filename`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	artifacts := []map[string]any{}
	deployable := false
	for rows.Next() {
		var filename, kind, sha1, md5, sha256 string
		var size int64
		if err := rows.Scan(&filename, &kind, &size, &sha1, &md5, &sha256); err != nil {
			return nil, err
		}
		deployable = deployable || kind == "swu"
		artifacts = append(artifacts, map[string]any{"filename": filename, "kind": kind, "size": size,
			"sha1": sha1, "md5": md5, "sha256": sha256})
	}
	out := map[string]any{"id": id, "name": name, "version": version, "created_at": created,
		"artifacts": artifacts, "deployable": deployable, "hardware": nil}
	// The sha256 of the SBOMs the .swu lists; null if it lists none.
	listed, err := swuSBOMs(m.ctx(), m.tx, id)
	if err != nil {
		return nil, err
	}
	out["sbom_hashes"] = nil
	if listed != nil {
		out["sbom_hashes"] = listed
	}
	// A deleted release is still there for the deployments it had.
	if deleted != nil {
		out["deleted_at"] = *deleted
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// The hardware the .swu is made for; null if it does not say.
	hw, err := releaseHardware(m.ctx(), m.tx, id)
	if err != nil {
		return nil, err
	}
	if hw != nil {
		out["hardware"] = map[string]any{"boards": hw.Boards, "others": hw.Others, "text": hw.String()}
	}
	sb, err := m.sbomJSON(id)
	if err != nil {
		return nil, err
	}
	if sb != nil {
		out["sbom"] = sb
		// What the check against the database of vulnerabilities says,
		// where the tenant has it.
		check, err := m.cveSummary(id)
		if err != nil {
			return nil, err
		}
		if check != nil {
			out["cve_check"] = check
		}
	}
	return out, nil
}

func (m *mgmtCtx) releaseID() (int64, error) {
	id, err := strconv.ParseInt(m.r.PathValue("release"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (s *Server) listReleases(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT id FROM releases WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 1000`)
	if err != nil {
		return 0, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, id := range ids {
		rel, err := m.releaseJSON(id)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, rel)
	}
	return http.StatusOK, out, nil
}

func (s *Server) createRelease(m *mgmtCtx) (int, any, error) {
	var in struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	// Spaces around them come from typing or pasting and are never
	// meant: "image" and " image" would be two releases that look alike.
	in.Name, in.Version = strings.TrimSpace(in.Name), strings.TrimSpace(in.Version)
	if in.Name == "" || len(in.Name) > 128 || in.Version == "" || len(in.Version) > 64 {
		return 0, nil, errf(http.StatusBadRequest, "name (1 to 128) and version (1 to 64 characters) are required")
	}
	var id int64
	err := m.tx.QueryRow(m.ctx(), `INSERT INTO releases (tenant_id, name, version) VALUES ($1, $2, $3)
		RETURNING id`, m.tenant.ID, in.Name, in.Version).Scan(&id)
	if isUniqueViolation(err) {
		return 0, nil, errf(http.StatusConflict, "this release name and version exist")
	}
	if err != nil {
		return 0, nil, err
	}
	if err := m.audit("release.created", map[string]any{"release": id, "name": in.Name,
		"version": in.Version}); err != nil {
		return 0, nil, err
	}
	rel, err := m.releaseJSON(id)
	return http.StatusCreated, rel, err
}

func (s *Server) getRelease(m *mgmtCtx) (int, any, error) {
	id, err := m.releaseID()
	if err != nil {
		return 0, nil, err
	}
	rel, err := m.releaseJSON(id)
	return http.StatusOK, rel, err
}

// deleteRelease removes a release that was never deployed, with its files.
// deleteRelease removes a release. One that was never deployed goes
// entirely. One that was deployed loses its files and is marked as
// deleted: the deployments it had still name it. That is refused while
// something still needs the release; that devices still run it can be
// overruled with force, for devices that never come back.
func (s *Server) deleteRelease(m *mgmtCtx) (int, any, error) {
	id, err := m.releaseID()
	if err != nil {
		return 0, nil, err
	}
	// force: also when devices still have it as their software.
	force := m.r.URL.Query().Get("force") == "true"
	var name, version string
	var gone, used bool
	err = m.tx.QueryRow(m.ctx(), `SELECT name, version, deleted_at IS NOT NULL,
		EXISTS (SELECT 1 FROM actions WHERE release_id = r.id) OR EXISTS (SELECT 1 FROM rollouts WHERE release_id = r.id)
		FROM releases r WHERE id = $1 FOR UPDATE`, id).Scan(&name, &version, &gone, &used)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && gone) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT DISTINCT sha256 FROM artifacts WHERE release_id = $1`, id)
	if err != nil {
		return 0, nil, err
	}
	blobs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, nil, err
	}
	var channel string
	err = m.tx.QueryRow(m.ctx(), `SELECT name FROM channels WHERE release_id = $1 ORDER BY name LIMIT 1`, id).Scan(&channel)
	if err == nil {
		return 0, nil, errf(http.StatusConflict,
			fmt.Sprintf("the release is published in channel %q: take it away there first", channel))
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, err
	}
	if used {
		var open, rollouts, devices int
		if err := m.tx.QueryRow(m.ctx(), `SELECT
			(SELECT count(*) FROM actions WHERE release_id = $1 AND status IN `+store.ActiveStatuses+`),
			(SELECT count(*) FROM rollouts WHERE release_id = $1 AND status NOT IN ('finished', 'stopped')),
			(SELECT count(*) FROM devices WHERE installed_release_id = $1)`, id).
			Scan(&open, &rollouts, &devices); err != nil {
			return 0, nil, err
		}
		switch {
		case open > 0:
			return 0, nil, errf(http.StatusConflict,
				fmt.Sprintf("%d deployments of the release are still open: cancel them first", open))
		case rollouts > 0:
			return 0, nil, errf(http.StatusConflict,
				fmt.Sprintf("%d rollouts of the release are not through: stop them first", rollouts))
		case devices > 0 && !force:
			// Devices that are lost never report another release.
			return 0, nil, errf(http.StatusConflict, fmt.Sprintf(
				"%d devices run this release: it is kept as long as one does, unless the delete is forced", devices))
		}
		if _, err := m.tx.Exec(m.ctx(), `DELETE FROM artifacts WHERE release_id = $1`, id); err != nil {
			return 0, nil, err
		}
		if _, err := m.tx.Exec(m.ctx(), `UPDATE releases SET deleted_at = now() WHERE id = $1`, id); err != nil {
			return 0, nil, err
		}
	} else if _, err := m.tx.Exec(m.ctx(), `DELETE FROM releases WHERE id = $1`, id); err != nil {
		return 0, nil, err
	}
	for _, sha := range blobs {
		if err := s.removeBlobIfUnused(m.ctx(), m.tx, m.tenant.ID, sha); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusNoContent, nil, m.audit("release.deleted", map[string]any{"release": id,
		"name": name, "version": version, "history_kept": used, "forced": force})
}

// removeBlobIfUnused deletes a stored file no artifact of the tenant
// refers to. The row lock on the tenant keeps an upload of the same
// content from racing with it.
func (s *Server) removeBlobIfUnused(ctx context.Context, tx pgx.Tx, tenantID int64, sha256hex string) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenantID); err != nil {
		return err
	}
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM artifacts WHERE sha256 = $1)`,
		sha256hex).Scan(&used); err != nil {
		return err
	}
	if used {
		return nil
	}
	return s.Artifacts.Remove(tenantID, sha256hex)
}

// uploadArtifact stores the request body as a file of a release. It does
// not use the mgmt wrapper: the upload runs before the transaction, so a
// slow upload holds no database connection.
func (s *Server) uploadArtifact(w http.ResponseWriter, r *http.Request) {
	out, err := s.upload(r, r.PathValue("file"), r.Body)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// upload stores body as the file filename of the release in the URL.
func (s *Server) upload(r *http.Request, filename string, body io.Reader) (map[string]any, error) {
	c, tenant, err := s.authorizeTenant(r, "operator")
	if err != nil {
		return nil, err
	}
	kind, err := artifact.Kind(filename)
	if err != nil {
		return nil, errf(http.StatusBadRequest, err.Error())
	}
	releaseID, err := strconv.ParseInt(r.PathValue("release"), 10, 64)
	if err != nil {
		return nil, store.ErrNotFound
	}
	// Check the release before taking the upload.
	err = s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM releases WHERE id = $1 AND deleted_at IS NULL)`,
			releaseID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return store.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	info, err := s.Artifacts.Put(tenant.ID, body, s.Cfg.MaxArtifactBytes)
	if errors.Is(err, artifact.ErrTooLarge) {
		return nil, errf(http.StatusRequestEntityTooLarge, "file is larger than the server accepts")
	}
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if info.Size == 0 {
		err = errf(http.StatusBadRequest, "empty file")
	}
	if err == nil {
		err = s.recordArtifact(r, c, tenant, releaseID, filename, kind, info, &out)
	}
	if err != nil {
		// The file is on disk but not recorded: remove it unless another
		// artifact has the same content.
		cleanup := context.WithoutCancel(r.Context())
		if cerr := s.Store.InTenant(cleanup, tenant.ID, func(tx pgx.Tx) error {
			return s.removeBlobIfUnused(cleanup, tx, tenant.ID, info.SHA256)
		}); cerr != nil {
			s.Log.Error("remove unrecorded upload", "err", cerr)
		}
		return nil, err
	}
	return out, nil
}

func (s *Server) recordArtifact(r *http.Request, c caller, tenant store.Tenant, releaseID int64,
	filename, kind string, info artifact.Info, out *map[string]any) error {
	return s.Store.InTenant(r.Context(), tenant.ID, func(tx pgx.Tx) error {
		ctx := r.Context()
		m := &mgmtCtx{r: r, tx: tx, caller: c, tenant: tenant}
		// Serializes uploads and blob removal within the tenant.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenant.ID); err != nil {
			return err
		}
		var deployed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM actions WHERE release_id = $1)`,
			releaseID).Scan(&deployed); err != nil {
			return err
		}
		if deployed {
			return errf(http.StatusConflict, "the release was deployed and can no longer change")
		}
		if tenant.MaxStorageBytes != nil {
			var used int64
			if err := tx.QueryRow(ctx, `SELECT coalesce(sum(size), 0) FROM
				(SELECT DISTINCT sha256, size FROM artifacts) a`).Scan(&used); err != nil {
				return err
			}
			if used+info.Size > *tenant.MaxStorageBytes {
				return errf(http.StatusForbidden, "storage quota of the tenant is reached")
			}
		}
		// What hardware the .swu is made for and which SBOMs it lists,
		// as far as it says.
		var hardware []byte
		var sboms []string
		if kind == "swu" {
			var err error
			hardware, sboms, err = s.readDescription(tenant.ID, info.SHA256)
			// SWUpdate would refuse the .swu on every device.
			var bad *swdesc.BadHashError
			if errors.As(err, &bad) {
				return errf(http.StatusBadRequest, bad.Error()+"; SWUpdate refuses this .swu")
			}
		}
		// An SBOM that is there already must be one the .swu lists.
		if sboms != nil {
			var have string
			err := tx.QueryRow(ctx, `SELECT sha256 FROM sboms WHERE release_id = $1`, releaseID).Scan(&have)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && !slices.Contains(sboms, have) {
				return errf(http.StatusConflict, "the SBOM of the release is not one this .swu lists: "+sbomMismatch(have, sboms)+
					"; delete the SBOM, or upload the .swu that belongs to it")
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO artifacts (tenant_id, release_id, filename, kind, size, sha1, md5, sha256,
			hardware, hardware_read, sbom_hashes) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, true, $10)`,
			tenant.ID, releaseID, filename, kind, info.Size, info.SHA1, info.MD5, info.SHA256, nullJSON(hardware), sboms)
		if isUniqueViolation(err) {
			return errf(http.StatusConflict, "the release has this file already, or already has a .swu")
		}
		if isForeignKeyViolation(err) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := m.audit("artifact.uploaded", map[string]any{"release": releaseID, "filename": filename,
			"sha256": info.SHA256, "size": info.Size}); err != nil {
			return err
		}
		*out, err = m.releaseJSON(releaseID)
		return err
	})
}

// Deployments

const deploymentSelect = `SELECT a.id, a.kind, a.status, a.created_at, a.updated_at,
	d.controller_id, r.id, r.name, r.version, a.attempt, a.retries_left, a.retry_of, a.not_before,
	a.maintenance_window, a.status = 'pending' AND a.admitted_at IS NULL AND a.waiting_since IS NOT NULL,
	a.waiting_since
	FROM actions a JOIN devices d ON d.id = a.device_id JOIN releases r ON r.id = a.release_id`

func scanDeployment(row pgx.Row) (map[string]any, error) {
	var id, relID int64
	var kind, status, cid, relName, relVersion string
	var created, updated time.Time
	var attempt, retriesLeft int
	var retryOf *int64
	var notBefore *time.Time
	var rawWindow []byte
	var waitsForPlace bool
	var waitingSince *time.Time
	if err := row.Scan(&id, &kind, &status, &created, &updated, &cid, &relID, &relName, &relVersion,
		&attempt, &retriesLeft, &retryOf, &notBefore, &rawWindow, &waitsForPlace, &waitingSince); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	// attempt is 1 for a first deployment; retry_of names the failed
	// deployment this one repeats; not_before is set while a retry waits.
	// waits_for_window: the device is not offered the deployment now,
	// because its maintenance window is closed; it opens at
	// window_opens_at.
	win := storedWindow(rawWindow)
	now := time.Now()
	waits := held(status, win, now)
	var opens *time.Time
	if waits {
		next := win.Next(now)
		opens = &next
	}
	// waits_for_place: the device asked for the deployment and was not
	// given it, because as many updates as a limit allows were under
	// way; waiting_since says when it first asked.
	if !waitsForPlace {
		waitingSince = nil
	}
	return map[string]any{"id": id, "type": kind, "status": status, "created_at": created,
		"waits_for_place": waitsForPlace, "waiting_since": waitingSince,
		"updated_at": updated, "controller_id": cid,
		"maintenance_window": windowJSON(win), "waits_for_window": waits, "window_opens_at": opens,
		"attempt": attempt, "retries_left": retriesLeft, "retry_of": retryOf, "not_before": notBefore,
		"release": map[string]any{"id": relID, "name": relName, "version": relVersion}}, nil
}

func (s *Server) listDeployments(m *mgmtCtx) (int, any, error) {
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	query, args := deploymentSelect+` WHERE true`, []any{}
	if cid := m.r.URL.Query().Get("device"); cid != "" {
		args = append(args, cid)
		query += fmt.Sprintf(` AND d.controller_id = $%d`, len(args))
	}
	// ?status= leaves the deployments in that state.
	if status := m.r.URL.Query().Get("status"); status != "" {
		args = append(args, status)
		query += fmt.Sprintf(` AND a.status = $%d`, len(args))
	}
	if err := m.count(query, args...); err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), query+fmt.Sprintf(` ORDER BY a.id DESC LIMIT %d OFFSET %d`, limit, offset), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, d)
	}
	return http.StatusOK, out, rows.Err()
}

func (m *mgmtCtx) actionID() (int64, error) {
	id, err := strconv.ParseInt(m.r.PathValue("action"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (s *Server) getDeployment(m *mgmtCtx) (int, any, error) {
	id, err := m.actionID()
	if err != nil {
		return 0, nil, err
	}
	d, err := scanDeployment(m.tx.QueryRow(m.ctx(), deploymentSelect+` WHERE a.id = $1`, id))
	if err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT at, source, execution, finished, progress_cnt, progress_of, details
		FROM action_status WHERE action_id = $1 ORDER BY id`, id)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	history := []map[string]any{}
	for rows.Next() {
		var at time.Time
		var source, execution, finished string
		var cnt, of *int
		var details []byte
		if err := rows.Scan(&at, &source, &execution, &finished, &cnt, &of, &details); err != nil {
			return 0, nil, err
		}
		history = append(history, map[string]any{"at": at, "source": source, "execution": execution,
			"finished": finished, "progress_cnt": cnt, "progress_of": of, "details": json.RawMessage(details)})
	}
	d["history"] = history
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	rows.Close()
	// How far the device is. One that speaks the native protocol says
	// it; for others the download is taken from what they reported.
	var rawProgress []byte
	var wantLog bool
	if err := m.tx.QueryRow(m.ctx(), `SELECT progress, want_log FROM actions WHERE id = $1`, id).
		Scan(&rawProgress, &wantLog); err != nil {
		return 0, nil, err
	}
	d["log_wanted"] = wantLog
	d["progress"] = nil
	if rawProgress != nil {
		d["progress"] = json.RawMessage(rawProgress)
	} else {
		for i := len(history) - 1; i >= 0; i-- {
			if cnt, _ := history[i]["progress_cnt"].(*int); history[i]["execution"] == "downloading" && cnt != nil {
				d["progress"] = map[string]any{"download": *cnt}
				break
			}
		}
	}
	// The device's log: of a failed update, or of any if it was asked for.
	var log string
	err = m.tx.QueryRow(m.ctx(), `SELECT log FROM action_logs WHERE action_id = $1`, id).Scan(&log)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, err
	}
	d["log"] = log
	return http.StatusOK, d, nil
}

// createDeployment assigns a release to a device. A deployment the device
// still has open is cancelled first: at once if the device never fetched
// it, otherwise by asking the device.
func (s *Server) createDeployment(m *mgmtCtx) (int, any, error) {
	var in struct {
		ControllerID string `json:"controller_id"`
		ReleaseID    int64  `json:"release_id"`
		Type         string `json:"type"`
		// Retries is how often the deployment is made again when the
		// device reports it as failed; RetryWaitSeconds is the wait
		// before the first retry, doubled for each one after.
		Retries          *int `json:"retries"`
		RetryWaitSeconds *int `json:"retry_wait_seconds"`
		// MaintenanceWindow holds the deployment back until a window
		// is open: a window, or "tenant" for the tenant's one. Left
		// out, a deployment made by hand waits for no window.
		MaintenanceWindow json.RawMessage `json:"maintenance_window"`
		// Log asks the device for the log of the installation also
		// when it goes well. A failed one sends its log anyway.
		Log bool `json:"log"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	mode, own, werr := windowChoice(in.MaintenanceWindow)
	if werr != nil {
		return 0, nil, werr
	}
	if in.Type == "" {
		in.Type = "forced"
	}
	if in.Type != "forced" && in.Type != "soft" {
		return 0, nil, errf(http.StatusBadRequest, "type must be forced or soft")
	}
	retry, rerr := newRetryRule(in.Retries, in.RetryWaitSeconds)
	if rerr != nil {
		return 0, nil, rerr
	}
	var deviceID int64
	err := m.tx.QueryRow(m.ctx(), `SELECT id FROM devices WHERE controller_id = $1 FOR UPDATE`,
		in.ControllerID).Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, errf(http.StatusBadRequest, "no such device")
	}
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
	// The device would refuse it: say so here, and ask it nothing.
	var fits bool
	var board, revision *string
	if err := m.tx.QueryRow(m.ctx(), `SELECT `+fitsRelease("$2", "d")+`, d.attributes->>'hardware',
		d.attributes->>'hwrevision' FROM devices d WHERE d.id = $1`, deviceID, in.ReleaseID).Scan(&fits, &board, &revision); err != nil {
		return 0, nil, err
	}
	if !fits {
		hw, err := releaseHardware(m.ctx(), m.tx, in.ReleaseID)
		if err != nil {
			return 0, nil, err
		}
		return 0, nil, errf(http.StatusConflict, fmt.Sprintf(
			"the release is not made for this device: the device is board %s revision %s, and the .swu accepts %s",
			*board, *revision, hw))
	}

	win, err := resolveWindow(m.ctx(), m.tx, m.tenant.ID, mode, own)
	if err != nil {
		return 0, nil, err
	}
	id, err := assign(m.ctx(), m.tx, m.tenant.ID, deviceID, in.ReleaseID, in.Type, m.caller.actor(), nil, retry, win)
	if err != nil {
		return 0, nil, err
	}
	if in.Log {
		if _, err := m.tx.Exec(m.ctx(), `UPDATE actions SET want_log = true WHERE id = $1`, id); err != nil {
			return 0, nil, err
		}
	}
	if err := m.audit("deployment.created", map[string]any{"deployment": id, "device": in.ControllerID,
		"release": in.ReleaseID, "type": in.Type, "retries": retry.Retries, "log": in.Log}); err != nil {
		return 0, nil, err
	}
	d, err := scanDeployment(m.tx.QueryRow(m.ctx(), deploymentSelect+` WHERE a.id = $1`, id))
	return http.StatusCreated, d, err
}

// assign creates the action that deploys a release to a device. An action
// the device still has open is cancelled first. rolloutID is nil for a
// deployment made by hand.
func assign(ctx context.Context, tx pgx.Tx, tenantID, deviceID, releaseID int64, kind, actor string,
	rolloutID *int64, retry retryRule, win *window.Window) (int64, error) {
	rows, err := tx.Query(ctx, `SELECT id, status FROM actions WHERE device_id = $1
		AND status IN ('pending', 'retrieved', 'running') ORDER BY id`, deviceID)
	if err != nil {
		return 0, err
	}
	type open struct {
		ID     int64
		Status string
	}
	opens, err := pgx.CollectRows(rows, pgx.RowToStructByPos[open])
	if err != nil {
		return 0, err
	}
	for _, o := range opens {
		if err := requestCancel(ctx, tx, tenantID, o.ID, o.Status, "Replaced by a new deployment."); err != nil {
			return 0, err
		}
	}
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO actions
		(tenant_id, device_id, release_id, kind, rollout_id, previous_release_id, retries_left, retry_wait_seconds,
		 maintenance_window)
		SELECT $1, d.id, $3, $4, $5, d.installed_release_id, $6, $7, $8::jsonb FROM devices d WHERE d.id = $2
		RETURNING id`, tenantID, deviceID, releaseID, kind, rolloutID, retry.Retries, retry.WaitSeconds,
		windowParam(win)).Scan(&id); err != nil {
		return 0, err
	}
	return id, store.AddActionStatus(ctx, tx, tenantID, id, "server", "", "", nil, nil,
		[]string{"Deployment created by " + actor + "."})
}

// requestCancel cancels an open action: directly when the device has not
// fetched it, else by offering the device a cancel action.
func requestCancel(ctx context.Context, tx pgx.Tx, tenantID, actionID int64, status, reason string) error {
	next := "canceling"
	if status == "pending" {
		next = "canceled"
	}
	return store.SetActionStatus(ctx, tx, tenantID, actionID, next, "server", "", "", nil, nil,
		[]string{reason})
}

func (s *Server) cancelDeployment(m *mgmtCtx) (int, any, error) {
	id, err := m.actionID()
	if err != nil {
		return 0, nil, err
	}
	var status string
	err = m.tx.QueryRow(m.ctx(), `SELECT status FROM actions WHERE id = $1 FOR UPDATE`, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, store.ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	switch status {
	case "pending", "retrieved", "running":
		if err := requestCancel(m.ctx(), m.tx, m.tenant.ID, id, status,
			"Cancel requested by "+m.caller.actor()+"."); err != nil {
			return 0, nil, err
		}
		if err := m.audit("deployment.cancel_requested", map[string]any{"deployment": id}); err != nil {
			return 0, nil, err
		}
	case "canceling":
		// Already asked.
	default:
		return 0, nil, errf(http.StatusConflict, "the deployment is closed")
	}
	d, err := scanDeployment(m.tx.QueryRow(m.ctx(), deploymentSelect+` WHERE a.id = $1`, id))
	return http.StatusOK, d, err
}

// wholeTenant refuses somebody who is limited to groups of devices what
// is about all devices of the tenant and cannot be cut to the own ones.
func (m *mgmtCtx) wholeTenant() error {
	if m.caller.Limited {
		return errf(http.StatusForbidden, "this is not for somebody who is limited to groups of devices")
	}
	return nil
}

func (s *Server) listAudit(m *mgmtCtx) (int, any, error) {
	if err := m.wholeTenant(); err != nil {
		return 0, nil, err
	}
	// Newest first, in pages. ?q= leaves the events with that text in
	// who did it, in the event's name or in its details.
	limit, offset, err := m.page()
	if err != nil {
		return 0, nil, err
	}
	query, args := `SELECT id, at, actor, event, detail FROM audit_log WHERE true`, []any{}
	if text := strings.TrimSpace(m.r.URL.Query().Get("q")); text != "" {
		args = append(args, likePattern(text))
		query += ` AND (actor ILIKE $1 OR event ILIKE $1 OR detail::text ILIKE $1)`
	}
	if err := m.count(query, args...); err != nil {
		return 0, nil, err
	}
	rows, err := m.tx.Query(m.ctx(), `SELECT at, actor, event, detail FROM (`+query+`) found`+
		fmt.Sprintf(` ORDER BY id DESC LIMIT %d OFFSET %d`, limit, offset), args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var at time.Time
		var actor, event string
		var detail []byte
		if err := rows.Scan(&at, &actor, &event, &detail); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"at": at, "actor": actor, "event": event,
			"detail": json.RawMessage(detail)})
	}
	return http.StatusOK, out, rows.Err()
}

// Hardware a release is made for

// fitsRelease is the condition that a device is one the release is made
// for: release is the release's id in the query, device the name the
// table of devices has there. The device is what it says it is, in the
// attributes hardware and hwrevision; the hardware type an operator set
// for a device is for groups and does not count here.
func fitsRelease(release, device string) string {
	return `hardware_fits((SELECT h.hardware FROM artifacts h WHERE h.release_id = ` + release +
		` AND h.kind = 'swu'), ` + device + `.attributes->>'hardware', ` + device + `.attributes->>'hwrevision')`
}

// readDescription reads from a stored .swu what hardware it is made for,
// as JSON, and the sha256 of the SBOMs it lists. Each is nil if the file
// does not say, or not in a way the server reads. The error is for a
// sw-description that is read and is wrong.
func (s *Server) readDescription(tenantID int64, sha256hex string) (hardware []byte, sboms []string, err error) {
	f, err := s.Artifacts.Open(tenantID, sha256hex)
	if err != nil {
		return nil, nil, nil
	}
	defer f.Close()
	d, err := swdesc.Describe(f)
	if errors.Is(err, swdesc.ErrNone) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if d.Hardware != nil {
		if raw, err := json.Marshal(d.Hardware); err == nil {
			hardware = raw
		}
	}
	if len(d.SBOM) > 0 {
		sboms = d.SBOM
	}
	return hardware, sboms, nil
}

// swuSBOMs is the sha256 of the SBOMs the .swu of a release lists; nil if
// it lists none, or the release has no .swu.
func swuSBOMs(ctx context.Context, tx pgx.Tx, releaseID int64) ([]string, error) {
	var listed []string
	err := tx.QueryRow(ctx, `SELECT sbom_hashes FROM artifacts WHERE release_id = $1 AND kind = 'swu'`, releaseID).Scan(&listed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return listed, err
}

// sbomMismatch says what a file is and what the .swu lists, for a refusal.
func sbomMismatch(have string, listed []string) string {
	return "the file has sha256 " + have + ", and the .swu lists " + strings.Join(listed, ", ")
}

// nullJSON is the parameter for a column that is NULL without a value.
func nullJSON(raw []byte) any {
	if raw == nil {
		return nil
	}
	return string(raw)
}

// releaseHardware is the hardware a release is made for; nil if its .swu
// does not say.
func releaseHardware(ctx context.Context, tx pgx.Tx, releaseID int64) (*swdesc.Hardware, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT hardware FROM artifacts WHERE release_id = $1 AND kind = 'swu'`, releaseID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && raw == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hw swdesc.Hardware
	if err := json.Unmarshal(raw, &hw); err != nil {
		return nil, err
	}
	return &hw, nil
}

// ReadStoredHardware reads the .swu files that were uploaded before the
// server read what it reads now from sw-description: the hardware a
// release is made for, and the SBOMs it lists. Once for each file. An
// SBOM that is there and turns out not to be listed stays: it was taken
// when nothing was known, and the page of the release says so.
func (s *Server) ReadStoredHardware(ctx context.Context) error {
	type file struct {
		ID, Tenant int64
		SHA256     string
	}
	var files []file
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, tenant_id, sha256 FROM artifacts WHERE NOT hardware_read ORDER BY id`)
		if err != nil {
			return err
		}
		files, err = pgx.CollectRows(rows, pgx.RowToStructByPos[file])
		return err
	})
	for _, f := range files {
		if err != nil {
			break
		}
		// A file that is there stays, also with an entry that is wrong.
		hardware, sboms, _ := s.readDescription(f.Tenant, f.SHA256)
		err = s.Store.InProvider(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE artifacts SET hardware_read = true,
				hardware = CASE WHEN kind = 'swu' THEN $2::jsonb END,
				sbom_hashes = CASE WHEN kind = 'swu' THEN $3::text[] END WHERE id = $1`, f.ID, nullJSON(hardware), sboms)
			return err
		})
	}
	return err
}
