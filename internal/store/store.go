// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package store is the access to Postgres: connection pool, schema
// migrations and the tenant-scoped transactions every query runs in.
package store

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned when a looked-up row does not exist.
var ErrNotFound = errors.New("not found")

type Store struct {
	Pool *pgxpool.Pool
}

func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	// The server's queries are short. The row policies carry sub-queries
	// that mostly never run, but their estimated cost makes Postgres
	// compile a query before running it, which takes far longer than the
	// query itself: some 180 ms for one of 10 ms.
	if _, set := cfg.ConnConfig.RuntimeParams["jit"]; !set {
		cfg.ConnConfig.RuntimeParams["jit"] = "off"
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	return &Store{Pool: pool}, nil
}

func (s *Store) Close() { s.Pool.Close() }

// Migrate applies the embedded migrations that are not yet recorded.
func (s *Store) Migrate(ctx context.Context) error {
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	// One server migrates at a time.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(726011)`); err != nil {
		return err
	}
	defer conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(726011)`)

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		var done bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`,
			name).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sql, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

// RoleBypassesIsolation reports whether the connected role is exempt from
// row-level security, in which case tenant isolation rests on the code
// alone.
func (s *Store) RoleBypassesIsolation(ctx context.Context) (bool, error) {
	var bypass bool
	err := s.Pool.QueryRow(ctx,
		`SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&bypass)
	return bypass, err
}

// InTenant runs fn in a transaction that sees only the rows of one tenant.
func (s *Store) InTenant(ctx context.Context, tenantID int64, fn func(tx pgx.Tx) error) error {
	return s.in(ctx, "app.tenant_id", strconv.FormatInt(tenantID, 10), fn)
}

// InTenantGroups is InTenant for a person who is limited to groups of
// devices: the transaction sees only the devices of the groups with these
// ids, and what belongs to them. No id at all is no device, not all of
// them; for somebody who is not limited there is InTenant.
func (s *Store) InTenantGroups(ctx context.Context, tenantID int64, groups []int64, fn func(tx pgx.Tx) error) error {
	// No group has the id 0.
	scope := "0"
	for _, id := range groups {
		scope += "," + strconv.FormatInt(id, 10)
	}
	return s.in(ctx, "app.tenant_id", strconv.FormatInt(tenantID, 10), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.groups', $1, true)`, scope); err != nil {
			return err
		}
		return fn(tx)
	})
}

// InProvider runs fn in a transaction that sees the rows of all tenants.
// It is for the provider's own operations only.
func (s *Store) InProvider(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return s.in(ctx, "app.provider", "on", fn)
}

func (s *Store) in(ctx context.Context, key, value string, fn func(tx pgx.Tx) error) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, key, value); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Secret returns the named server secret, creating a random one of n bytes
// on first use. All server instances on one database share it.
func (s *Store) Secret(ctx context.Context, name string, n int) ([]byte, error) {
	fresh := make([]byte, n)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	if _, err := s.Pool.Exec(ctx,
		`INSERT INTO server_secrets (name, value) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		name, fresh); err != nil {
		return nil, err
	}
	var value []byte
	err := s.Pool.QueryRow(ctx, `SELECT value FROM server_secrets WHERE name = $1`, name).Scan(&value)
	return value, err
}

type Tenant struct {
	ID               int64
	Name             string
	DisplayName      string
	Status           string
	PollingSeconds   int
	AuthTargetToken  bool
	AuthGatewayToken bool
	GatewayTokenHash []byte
	MaxDevices       *int
	MaxStorageBytes  *int64
	AuthCertificate  bool
	AuthDeviceKey    bool
	// RolloutApproval: the start of a rollout needs an admin's approval.
	RolloutApproval bool
	// MaxConcurrentUpdates limits the updates under way at the same
	// time; nil is no limit.
	MaxConcurrentUpdates *int
	// The tenant's own identity provider; no issuer means the
	// provider's one is used.
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	// OIDCAllowUnverifiedEmail takes the address of a person as that
	// identity provider gives it, without a mark that it is verified.
	OIDCAllowUnverifiedEmail bool
	// MaintenanceWindow is the tenant's window as JSON; empty for none.
	MaintenanceWindow []byte
	// MetricsSeconds is how often devices are asked for metrics; 0 is
	// off. MetricsKeepDays is how long the hourly figures are kept.
	MetricsSeconds  int
	MetricsKeepDays int
	// Where the tenant is told of its alerts, and what signs the
	// messages; empty for none.
	AlertWebhookURL    string
	AlertWebhookSecret string
	// WebhookEvents is what the tenant is told of: see WebhookClasses.
	WebhookEvents []string
	// CVECheck: the releases of the tenant are checked against a public
	// database of vulnerabilities, if the server does that at all.
	CVECheck bool
	// LogoAt is when the tenant's own logo was set; nil without one.
	LogoAt *time.Time
}

const tenantColumns = `id, name, display_name, status, polling_seconds, auth_target_token,
	auth_gateway_token, gateway_token_hash, max_devices, max_storage_bytes, auth_certificate, auth_device_key,
	coalesce(login_settings->>'issuer', ''), coalesce(login_settings->>'client_id', ''),
	coalesce(login_settings->>'client_secret', ''),
	coalesce((login_settings->>'allow_unverified_email')::boolean, false), maintenance_window,
	metrics_seconds, metrics_keep_days, alert_webhook_url, alert_webhook_secret, logo_at, rollout_approval, max_concurrent_updates, webhook_events, cve_check`

func scanTenant(row pgx.Row) (Tenant, error) {
	var t Tenant
	err := row.Scan(&t.ID, &t.Name, &t.DisplayName, &t.Status, &t.PollingSeconds, &t.AuthTargetToken,
		&t.AuthGatewayToken, &t.GatewayTokenHash, &t.MaxDevices, &t.MaxStorageBytes, &t.AuthCertificate, &t.AuthDeviceKey,
		&t.OIDCIssuer, &t.OIDCClientID, &t.OIDCClientSecret, &t.OIDCAllowUnverifiedEmail,
		&t.MaintenanceWindow, &t.MetricsSeconds, &t.MetricsKeepDays,
		&t.AlertWebhookURL, &t.AlertWebhookSecret, &t.LogoAt, &t.RolloutApproval, &t.MaxConcurrentUpdates,
		&t.WebhookEvents, &t.CVECheck)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// TenantByName finds a tenant by the name used in URLs, ignoring case.
func (s *Store) TenantByName(ctx context.Context, name string) (Tenant, error) {
	return scanTenant(s.Pool.QueryRow(ctx,
		`SELECT `+tenantColumns+` FROM tenants WHERE lower(name) = lower($1)`, name))
}

func (s *Store) Tenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+tenantColumns+` FROM tenants ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Audit records an event. tenantID 0 records an event of the provider and
// needs a provider transaction.
func Audit(ctx context.Context, tx pgx.Tx, tenantID int64, actor, event string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	body, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	var tenant *int64
	if tenantID != 0 {
		tenant = &tenantID
	}
	if _, err = tx.Exec(ctx, `INSERT INTO audit_log (tenant_id, actor, event, detail) VALUES ($1, $2, $3, $4)`,
		tenant, actor, event, body); err != nil {
		return err
	}
	// What a tenant can be told of is told from here, so that the
	// webhook and the audit log say the same.
	classes := webhookClasses(event)
	if tenantID == 0 || classes == nil {
		return nil
	}
	payload := map[string]any{"by": actor}
	for k, v := range detail {
		payload[k] = v
	}
	return QueueWebhook(ctx, tx, tenantID, event, classes, payload)
}

// WebhookClasses are the kinds of events a tenant can have posted to its
// webhook.
var WebhookClasses = []string{"alerts", "rollouts", "deployments", "deployment_failures", "devices", "vulnerabilities"}

// webhookClasses says which of a tenant's choices make the server post an
// event of the audit log; nil for an event that is never posted. Alerts
// are not in here: they are queued where they are raised.
func webhookClasses(event string) []string {
	switch {
	case strings.HasPrefix(event, "rollout."):
		return []string{"rollouts"}
	case event == "deployment.error":
		return []string{"deployments", "deployment_failures"}
	case event == "deployment.finished", event == "deployment.canceled":
		return []string{"deployments"}
	case event == "enrolment.requested":
		return []string{"devices"}
	case event == "vulnerability.found":
		return []string{"vulnerabilities"}
	}
	return nil
}

// QueueWebhook writes a message for the tenant's webhook, if the tenant
// has one now and chose one of the classes; nil classes is a message
// that is sent whatever was chosen. It is sent afterwards, by the engine.
func QueueWebhook(ctx context.Context, tx pgx.Tx, tenantID int64, event string, classes []string,
	payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO webhook_deliveries (tenant_id, event, payload)
		SELECT id, $2, $3::jsonb || jsonb_build_object('event', $2::text, 'tenant', name)
		FROM tenants WHERE id = $1 AND alert_webhook_url <> ''
			AND ($4::text[] IS NULL OR webhook_events && $4::text[])`, tenantID, event, raw, classes)
	return err
}

// ActiveStatuses are the states in which an action is still offered to the
// device.
const ActiveStatuses = `('pending', 'retrieved', 'running', 'canceling')`

// SetActionStatus moves an action to a new state and adds a line to its
// history.
func SetActionStatus(ctx context.Context, tx pgx.Tx, tenantID, actionID int64, status, source string,
	execution, finished string, cnt, of *int, details []string) error {
	// A deployment its device works on is under way, however it got
	// there: it counts for a limit on concurrent updates.
	if _, err := tx.Exec(ctx, `UPDATE actions SET status = $2, updated_at = now(),
		admitted_at = coalesce(admitted_at, CASE WHEN $2 IN ('retrieved', 'running') THEN now() END)
		WHERE id = $1`, actionID, status); err != nil {
		return err
	}
	return AddActionStatus(ctx, tx, tenantID, actionID, source, execution, finished, cnt, of, details)
}

// AddActionStatus adds a line to an action's history.
func AddActionStatus(ctx context.Context, tx pgx.Tx, tenantID, actionID int64, source string,
	execution, finished string, cnt, of *int, details []string) error {
	if details == nil {
		details = []string{}
	}
	body, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO action_status
		(tenant_id, action_id, source, execution, finished, progress_cnt, progress_of, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		tenantID, actionID, source, execution, finished, cnt, of, body)
	return err
}
