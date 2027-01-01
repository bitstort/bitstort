// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
)

// The webhook: a tenant names an address, and the server posts to it, as
// JSON, what the tenant chose: alerts that are raised or cleared, what
// happens to rollouts, deployments that ended, devices that wait to be
// accepted (store.WebhookClasses).
//
// A message is written to webhook_deliveries in the transaction of what
// it tells of and sent afterwards by the engine, a few times if need be. The
// address is chosen by a tenant, so the server does not call just
// anything: HTTPS only, and no address inside the server's own network,
// unless the provider allows that (BITSTORT_WEBHOOK_ALLOW_PRIVATE).

const (
	webhookTries   = 3
	webhookTimeout = 10 * time.Second
)

func (s *Server) registerWebhook(mux *http.ServeMux) {
	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("PUT "+t+"/alert-webhook", s.admin(s.putAlertWebhook))
	mux.HandleFunc("POST "+t+"/alert-webhook/test", s.admin(s.testAlertWebhook))
}

// checkWebhookURL says whether the server would call this address at all.
// Where the name leads is checked when the call is made.
func (s *Server) checkWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 500 {
		return errf(http.StatusBadRequest, "url must be an address such as https://hooks.example.com/bitstort")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && s.Cfg.WebhookAllowPrivate) {
		return errf(http.StatusBadRequest, "url must begin with https://")
	}
	if !s.Cfg.WebhookAllowPrivate {
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !publicAddr(ip) {
			return errf(http.StatusBadRequest, "url must not be an address inside the server's network")
		}
		if h := strings.ToLower(u.Hostname()); h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return errf(http.StatusBadRequest, "url must not be an address inside the server's network")
		}
	}
	return nil
}

// publicAddr says whether an address is one of the public internet.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, block := range []string{"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

// putAlertWebhook sets the address, the secret and what is posted:
// {"url": "...", "secret": "...", "events": ["alerts", "rollouts"]}.
// What is left out stays as it is. An empty url switches the webhook off
// and forgets the secret.
func (s *Server) putAlertWebhook(m *mgmtCtx) (int, any, error) {
	var in struct {
		URL    *string   `json:"url"`
		Secret *string   `json:"secret"`
		Events *[]string `json:"events"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	address, secret, events := m.tenant.AlertWebhookURL, m.tenant.AlertWebhookSecret, m.tenant.WebhookEvents
	if in.URL != nil {
		address = strings.TrimSpace(*in.URL)
	}
	if in.Secret != nil {
		secret = *in.Secret
	}
	if in.Events != nil {
		events = []string{}
		for _, c := range store.WebhookClasses {
			if slices.Contains(*in.Events, c) {
				events = append(events, c)
			}
		}
		for _, c := range *in.Events {
			if !slices.Contains(store.WebhookClasses, c) {
				return 0, nil, errf(http.StatusBadRequest, "events are of "+strings.Join(store.WebhookClasses, ", "))
			}
		}
	}
	if address == "" {
		secret = ""
	} else if err := s.checkWebhookURL(address); err != nil {
		return 0, nil, err
	}
	if secret != "" && (len(secret) < 16 || len(secret) > 200) {
		return 0, nil, errf(http.StatusBadRequest, "secret is 16 to 200 characters, or empty for messages without a signature")
	}
	if _, err := m.tx.Exec(m.ctx(), `UPDATE tenants SET alert_webhook_url = $2, alert_webhook_secret = $3,
		webhook_events = $4 WHERE id = $1`, m.tenant.ID, address, secret, events); err != nil {
		return 0, nil, err
	}
	out := map[string]any{"alert_webhook_url": address, "alert_webhook_signed": secret != "",
		"alert_webhook_events": events}
	return http.StatusOK, out, m.audit("alert_webhook.changed", out)
}

// testAlertWebhook sends a message of the event "test", to see that the
// receiver gets it.
func (s *Server) testAlertWebhook(m *mgmtCtx) (int, any, error) {
	if m.tenant.AlertWebhookURL == "" {
		return 0, nil, errf(http.StatusConflict, "no webhook is set")
	}
	err := queueWebhook(m.ctx(), m.tx, m.tenant, "test", map[string]any{"by": m.caller.actor()})
	return http.StatusAccepted, map[string]any{"queued": true}, err
}

// queueWebhook writes a message about an alert for the tenant's webhook,
// or the message of a test, which is sent whatever the tenant chose.
func queueWebhook(ctx context.Context, tx pgx.Tx, tenant store.Tenant, event string, detail map[string]any) error {
	classes := []string{"alerts"}
	if event == "test" {
		classes = nil
	}
	return store.QueueWebhook(ctx, tx, tenant.ID, event, classes, detail)
}

// webhookClient makes the calls. It follows no redirect and uses no proxy,
// and it looks at the address a name led to just before it connects.
func (s *Server) webhookClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if !s.Cfg.WebhookAllowPrivate {
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddr(ap.Addr()) {
				return fmt.Errorf("%s is inside the server's network", address)
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: webhookTimeout,
		Transport: &http.Transport{DialContext: dialer.DialContext, Proxy: nil, DisableKeepAlives: true,
			TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: webhookTimeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type webhookJob struct {
	ID       int64
	TenantID int64
	Event    string
	Payload  []byte
	At       time.Time
	Attempts int
	URL      string
	Secret   string
}

// webhookTick sends what is due. A message is taken by moving its next
// try into the future, so that another server leaves it alone, and the
// call itself is made outside any transaction.
func (s *Server) webhookTick(ctx context.Context) error {
	var jobs []webhookJob
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE webhook_deliveries w SET attempts = w.attempts + 1,
			next_try = now() + interval '1 minute' * power(4, w.attempts)
			FROM tenants t WHERE t.id = w.tenant_id AND w.id IN (
				SELECT id FROM webhook_deliveries WHERE done_at IS NULL AND next_try <= now()
				ORDER BY id LIMIT 50 FOR UPDATE SKIP LOCKED)
			RETURNING w.id, w.tenant_id, w.event, w.payload, w.created_at, w.attempts,
				t.alert_webhook_url, t.alert_webhook_secret`)
		if err != nil {
			return err
		}
		jobs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[webhookJob])
		return err
	})
	if err != nil || len(jobs) == 0 {
		return err
	}
	// In the order they were written: raised before cleared.
	slices.SortFunc(jobs, func(a, b webhookJob) int { return cmp.Compare(a.ID, b.ID) })
	client := s.webhookClient()
	for _, j := range jobs {
		problem := ""
		if j.URL == "" {
			problem = "the webhook was switched off"
		} else if err := s.sendWebhook(ctx, client, j); err != nil {
			problem = err.Error()
		}
		done := problem == "" || j.URL == "" || j.Attempts >= webhookTries
		err := s.Store.InTenant(ctx, j.TenantID, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE webhook_deliveries SET last_error = $2,
				done_at = CASE WHEN $3 THEN now() END WHERE id = $1`, j.ID, problem, done); err != nil {
				return err
			}
			if done && problem != "" && j.URL != "" {
				return store.Audit(ctx, tx, j.TenantID, "server", "alert_webhook.failed",
					map[string]any{"event": j.Event, "tries": j.Attempts, "error": problem})
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) sendWebhook(ctx context.Context, client *http.Client, j webhookJob) error {
	// The message as it was written, with its time and its number: a
	// receiver that gets one twice can tell.
	var payload map[string]any
	if err := json.Unmarshal(j.Payload, &payload); err != nil {
		return err
	}
	payload["id"], payload["at"] = j.ID, j.At.UTC().Format(time.RFC3339)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", j.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address cannot be used")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "bitstort")
	req.Header.Set("X-Bitstort-Event", j.Event)
	if j.Secret != "" {
		mac := hmac.New(sha256.New, []byte(j.Secret))
		mac.Write(body)
		req.Header.Set("X-Bitstort-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err != nil {
		// Without the address in it: the text ends up in the audit log.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("no answer: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %d", resp.StatusCode)
	}
	return nil
}
