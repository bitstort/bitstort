// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"bitstort/internal/store"
)

// People log in through an OpenID Connect identity provider. The server
// keeps no passwords. A person is entered beforehand with an e-mail
// address and a role, in a tenant or for the provider; the first login
// with that address binds the entry to the identity provider's subject,
// and from then on only that subject may use it.
//
// The provider's identity provider (BITSTORT_OIDC_*) serves the people of
// the provider and of every tenant that has none of its own. A tenant can
// have its own identity provider (tenants.login_settings). Such a provider
// is trusted for that tenant only: whatever it says about a person, a
// login through it reaches nothing but the tenant's own entries, and the
// tenant's entries are reached by no other login.

const (
	sessionCookie = "bitstort_session"
	loginCookie   = "bitstort_login"
	sessionTTL    = 12 * time.Hour
)

func (s *Server) registerAuth(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", s.authLogin)
	mux.HandleFunc("GET /auth/callback", s.authCallback)
	mux.HandleFunc("POST /auth/logout", s.authLogout)
	mux.HandleFunc("GET /auth/logged-out", s.authLoggedOut)

	const t = "/api/v1/tenants/{tenant}"
	mux.HandleFunc("GET "+t+"/users", s.admin(s.listUsers))
	mux.HandleFunc("POST "+t+"/users", s.admin(s.createUser))
	mux.HandleFunc("DELETE "+t+"/users/{email}", s.admin(s.deleteUser))
}

type oidcClient struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	// endSession is where the identity provider logs a person out
	// (OpenID Connect RP-Initiated Logout); "" if it has no such address.
	endSession string
}

// loginConfig says which identity provider a login uses.
type loginConfig struct {
	issuer, clientID, clientSecret string
	// tenant is set for a tenant's own identity provider: the login is
	// good for this tenant only.
	tenant     *int64
	tenantName string
	// allowUnverified takes the person's address as this identity
	// provider gives it, without a mark that it is verified.
	allowUnverified bool
}

// loginConfig picks the identity provider for a login that started at the
// tenant named, or anywhere else for "". A tenant without one of its own,
// and a name that is no tenant, get the provider's.
func (s *Server) loginConfig(ctx context.Context, tenantName string) (loginConfig, error) {
	if tenantName != "" {
		t, err := s.Store.TenantByName(ctx, tenantName)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return loginConfig{}, err
		}
		if err == nil && t.OIDCIssuer != "" {
			return loginConfig{t.OIDCIssuer, t.OIDCClientID, t.OIDCClientSecret, &t.ID, t.Name,
				t.OIDCAllowUnverifiedEmail}, nil
		}
	}
	if s.Cfg.OIDCIssuer == "" {
		return loginConfig{}, errf(http.StatusNotFound, "login is not configured on this server")
	}
	return loginConfig{issuer: s.Cfg.OIDCIssuer, clientID: s.Cfg.OIDCClientID, clientSecret: s.Cfg.OIDCClientSecret,
		allowUnverified: s.Cfg.OIDCAllowUnverifiedEmail}, nil
}

// oidc returns the client for an identity provider, reading the
// provider's configuration on first use. A failure is not kept: the next
// login tries again.
func (s *Server) oidc(ctx context.Context, cfg loginConfig) (*oidcClient, error) {
	key := cfg.issuer + "\x00" + cfg.clientID
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	if c := s.oidcClients[key]; c != nil {
		return c, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, cfg.issuer)
	if err != nil {
		return nil, err
	}
	if s.oidcClients == nil {
		s.oidcClients = map[string]*oidcClient{}
	}
	c := &oidcClient{provider: provider, verifier: provider.Verifier(&oidc.Config{ClientID: cfg.clientID})}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if provider.Claims(&meta) == nil {
		if u, err := url.Parse(meta.EndSession); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			c.endSession = meta.EndSession
		}
	}
	s.oidcClients[key] = c
	return c, nil
}

func (s *Server) oauthConfig(c *oidcClient, cfg loginConfig, r *http.Request) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     cfg.clientID,
		ClientSecret: cfg.clientSecret,
		Endpoint:     c.provider.Endpoint(),
		RedirectURL:  s.baseURL(r) + "/auth/callback",
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, name, value string, ttl time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.baseURL(r), "https://")}
	if ttl > 0 {
		c.MaxAge = int(ttl.Seconds())
	} else {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// authLogin starts a login. ?tenant= names the tenant the person wants
// to get into: its identity provider is used if it has one.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loginConfig(r.Context(), r.URL.Query().Get("tenant"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	c, err := s.oidc(r.Context(), cfg)
	if err != nil {
		s.Log.Warn("login: identity provider not reachable", "issuer", cfg.issuer, "err", err)
		s.renderMessage(w, r, http.StatusBadGateway, "Login failed", "The identity provider cannot be reached.")
		return
	}
	state, _ := NewToken()
	nonce, _ := NewToken()
	verifier := oauth2.GenerateVerifier()
	// The three values come back in the callback; they stay in the
	// browser meanwhile.
	// A page of the UI to go to afterwards.
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/ui/") || strings.Contains(next, "//") || strings.ContainsAny(next, "\\#") {
		next = "/ui/"
	}
	// The tenant whose identity provider is asked goes along: the answer
	// is checked against that provider and no other.
	s.setCookie(w, r, loginCookie, state+"."+nonce+"."+verifier+"."+
		base64.RawURLEncoding.EncodeToString([]byte(next))+"."+
		base64.RawURLEncoding.EncodeToString([]byte(cfg.tenantName)), 10*time.Minute)
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if r.URL.Query().Get("switch") != "" {
		// Somebody who is logged in at the identity provider with an
		// account that has no access here: ask again who they are.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	http.Redirect(w, r, s.oauthConfig(c, cfg, r).AuthCodeURL(state, opts...), http.StatusFound)
}

func (s *Server) authCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) {
		s.setCookie(w, r, loginCookie, "", 0)
		s.renderMessage(w, r, code, "Login failed", msg)
	}
	cookie, err := r.Cookie(loginCookie)
	if err != nil {
		fail(http.StatusBadRequest, "The login took too long or cookies are off. Start again.")
		return
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 5 {
		fail(http.StatusBadRequest, "The login took too long or cookies are off. Start again.")
		return
	}
	tenantName, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		fail(http.StatusBadRequest, "The login took too long or cookies are off. Start again.")
		return
	}
	cfg, err := s.loginConfig(r.Context(), string(tenantName))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if (cfg.tenant != nil) != (len(tenantName) > 0) {
		// The tenant's settings changed while the person logged in.
		fail(http.StatusBadRequest, "The login settings changed meanwhile. Start again.")
		return
	}
	c, err := s.oidc(r.Context(), cfg)
	if err != nil {
		s.Log.Warn("login: identity provider not reachable", "issuer", cfg.issuer, "err", err)
		fail(http.StatusBadGateway, "The identity provider cannot be reached.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(parts[0]), []byte(r.URL.Query().Get("state"))) != 1 {
		fail(http.StatusBadRequest, "The answer of the identity provider does not belong to this login. Start again.")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		fail(http.StatusForbidden, "The identity provider refused the login.")
		return
	}
	token, err := s.oauthConfig(c, cfg, r).Exchange(r.Context(), r.URL.Query().Get("code"),
		oauth2.VerifierOption(parts[2]))
	if err != nil {
		s.Log.Warn("login: code exchange failed", "err", err)
		fail(http.StatusBadGateway, "The identity provider did not confirm the login.")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := c.verifier.Verify(r.Context(), raw)
	if err != nil || idToken.Nonce != parts[1] {
		s.Log.Warn("login: id token refused", "err", err)
		fail(http.StatusBadGateway, "The identity provider's answer could not be verified.")
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"`
		// Microsoft Entra ID has no email_verified. xms_edov says that
		// the owner of the address's domain is verified, and
		// preferred_username is the name the person logs in with.
		DomainVerified any    `json:"xms_edov"`
		Username       string `json:"preferred_username"`
		Name           string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		fail(http.StatusForbidden, "The identity provider gave no e-mail address.")
		return
	}
	email, verified := loginAddress(claims.Email, claims.EmailVerified, claims.DomainVerified,
		claims.Username, cfg.allowUnverified)
	if email == "" {
		fail(http.StatusForbidden, "The identity provider gave no e-mail address.")
		return
	}
	if !verified {
		fail(http.StatusForbidden, "The e-mail address is not verified at the identity provider.")
		return
	}
	subject := idToken.Issuer + "|" + idToken.Subject

	// Bind the entries waiting for this address, then see what the person
	// has. An entry bound to another subject stays out of reach, and so
	// does every entry this identity provider does not speak for.
	ctx := r.Context()
	var memberships int
	sid, _ := NewToken()
	csrf, _ := NewToken()
	err = pgx.BeginFunc(ctx, s.Store.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET subject = $2 WHERE email = $1 AND subject IS NULL AND `+
			loginReach, email, subject, cfg.tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE users SET last_login = now(),
			name = CASE WHEN $4 = '' THEN name ELSE $4 END WHERE email = $1 AND subject = $2 AND `+loginReach,
			email, subject, cfg.tenant, claims.Name)
		if err != nil {
			return err
		}
		if memberships = int(tag.RowsAffected()); memberships == 0 {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO sessions (id_hash, email, subject, name, csrf, expires_at, tenant_id,
			id_token) VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6), $7, $8)`,
			HashToken(sid), email, subject, claims.Name, csrf, sessionTTL.Seconds(), cfg.tenant, raw)
		return err
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if memberships == 0 {
		s.Log.Info("login refused: no access", "email", email, "issuer", cfg.issuer)
		// The identity provider would send the same account again
		// without asking: offer to log in as somebody else.
		again := "/auth/login?switch=1"
		if cfg.tenantName != "" {
			again += "&tenant=" + url.QueryEscape(cfg.tenantName)
		}
		s.setCookie(w, r, loginCookie, "", 0)
		s.renderLogin(w, r, http.StatusForbidden, "Login failed",
			"You are logged in as "+email+", but have no access here. Ask an admin to add you.",
			again, "Log in with another account")
		return
	}
	s.setCookie(w, r, loginCookie, "", 0)
	s.setCookie(w, r, sessionCookie, sid, sessionTTL)
	next, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || !strings.HasPrefix(string(next), "/ui/") {
		next = []byte("/ui/")
	}
	http.Redirect(w, r, string(next), http.StatusFound)
}

func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if _, err := s.sessionCaller(r); err != nil {
		s.writeError(w, r, err)
		return
	}
	ctx := r.Context()
	// The tenant whose identity provider made the session, if it was one.
	tenantName := ""
	sess, _ := s.session(r)
	if sess.Tenant != nil {
		if err := s.Store.Pool.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, *sess.Tenant).Scan(&tenantName); err != nil {
			tenantName = ""
		}
	}
	idToken := ""
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		err := s.Store.Pool.QueryRow(ctx, `DELETE FROM sessions WHERE id_hash = $1 RETURNING id_token`,
			HashToken(cookie.Value)).Scan(&idToken)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.writeError(w, r, err)
			return
		}
	}
	s.setCookie(w, r, sessionCookie, "", 0)

	// The session here is gone. The person is still logged in at the
	// identity provider, which would let them straight in again: end
	// that as well, if the identity provider has an address for it.
	done := url.Values{}
	if tenantName != "" {
		done.Set("state", tenantName)
	}
	if to := s.endSessionURL(r, tenantName, sess.Tenant != nil, idToken); to != "" {
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	done.Set("local", "1")
	http.Redirect(w, r, "/auth/logged-out?"+done.Encode(), http.StatusSeeOther)
}

// endSessionURL is the address at the identity provider that ends the
// person's login there and sends the browser back to /auth/logged-out;
// "" if there is none.
func (s *Server) endSessionURL(r *http.Request, tenantName string, tenantLogin bool, idToken string) string {
	if idToken == "" {
		return ""
	}
	cfg, err := s.loginConfig(r.Context(), tenantName)
	if err != nil || (cfg.tenant != nil) != tenantLogin {
		return ""
	}
	c, err := s.oidc(r.Context(), cfg)
	if err != nil || c.endSession == "" {
		return ""
	}
	u, err := url.Parse(c.endSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("id_token_hint", idToken)
	q.Set("client_id", cfg.clientID)
	q.Set("post_logout_redirect_uri", s.baseURL(r)+"/auth/logged-out")
	if tenantName != "" {
		// Comes back with the redirect: where this person logs in.
		q.Set("state", tenantName)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

var tenantNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// authLoggedOut is the page after a logout.
func (s *Server) authLoggedOut(w http.ResponseWriter, r *http.Request) {
	again := "/ui/"
	if t := r.URL.Query().Get("state"); tenantNameRE.MatchString(t) {
		again = "/ui/t/" + url.PathEscape(t) + "/"
	}
	msg := "You are logged out, here and at the identity provider."
	if r.URL.Query().Get("local") != "" {
		msg = "You are logged out here. The identity provider offers no logout to this server: " +
			"you may still be logged in there, and would get in again without a password."
	}
	s.renderLogin(w, r, http.StatusOK, "Logged out", msg, again, "Log in")
}

// loginAddress is the address a login is known by, in lower case, and
// whether it may be used. emailVerified and domainVerified are the claims
// email_verified and xms_edov as they came; some identity providers send
// them as text.
//
// The address counts as verified with email_verified true, or, where
// that claim is missing, with xms_edov true. An identity provider that is
// trusted without such a mark (allowUnverified) may also name the person
// by preferred_username, if that is an address: Microsoft Entra ID sends
// no email for an account without a mailbox.
func loginAddress(email string, emailVerified, domainVerified any, username string, allowUnverified bool) (string, bool) {
	isTrue := func(v any) bool {
		switch v := v.(type) {
		case bool:
			return v
		case string:
			return v == "true" || v == "1"
		}
		return false
	}
	verified := isTrue(emailVerified)
	if emailVerified == nil {
		verified = isTrue(domainVerified)
	}
	if email == "" {
		if !allowUnverified || !strings.Contains(username, "@") || strings.ContainsAny(username, " \t\r\n") {
			return "", false
		}
		email = username
	}
	return strings.ToLower(email), verified || allowUnverified
}

// loginReach is the condition on users for the entries a login reaches;
// $3 is the tenant whose own identity provider was used, or NULL for the
// provider's one. The provider's reaches the provider's people and the
// tenants without an identity provider of their own.
const loginReach = `CASE WHEN $3::bigint IS NOT NULL THEN tenant_id = $3
	ELSE tenant_id IS NULL OR tenant_id IN (SELECT id FROM tenants
		WHERE coalesce(login_settings->>'issuer', '') = '') END`

type session struct {
	Email, Subject, Name, CSRF string
	// Tenant is set when the session was made with a tenant's own
	// identity provider.
	Tenant *int64
}

func (s *Server) session(r *http.Request) (session, error) {
	var sess session
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return sess, errf(http.StatusUnauthorized, "not authorized")
	}
	err = s.Store.Pool.QueryRow(r.Context(), `SELECT email, subject, name, csrf, tenant_id FROM sessions
		WHERE id_hash = $1 AND expires_at > now()`, HashToken(cookie.Value)).
		Scan(&sess.Email, &sess.Subject, &sess.Name, &sess.CSRF, &sess.Tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return sess, errf(http.StatusUnauthorized, "not authorized")
	}
	return sess, err
}

// sessionCaller is the person logged in with the request's session cookie.
// A request that changes something must also carry the session's CSRF
// token, in the header X-CSRF-Token or in the form field csrf: a cookie
// alone is sent by the browser on requests the person did not make.
func (s *Server) sessionCaller(r *http.Request) (caller, error) {
	c := caller{Person: true}
	sess, err := s.session(r)
	if err != nil {
		return c, err
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		token := r.Header.Get("X-CSRF-Token")
		if token == "" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			token = r.PostFormValue("csrf")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
			return c, errf(http.StatusForbidden, "missing or wrong CSRF token")
		}
	}
	c.Name = sess.Email
	c.memberships = map[int64]string{}
	// Looked up at every request: what a session reaches follows the
	// tenants' login settings as they are now.
	rows, err := s.Store.Pool.Query(r.Context(), `SELECT coalesce(tenant_id, 0), role, limited,
		(SELECT coalesce(array_agg(g.group_id), '{}') FROM user_groups g WHERE g.user_id = users.id) FROM users
		WHERE email = $1 AND subject = $2 AND `+loginReach, sess.Email, sess.Subject, sess.Tenant)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var tenantID int64
		var role string
		var limited bool
		var groups []int64
		if err := rows.Scan(&tenantID, &role, &limited, &groups); err != nil {
			return c, err
		}
		c.memberships[tenantID] = role
		if limited {
			if c.limits == nil {
				c.limits = map[int64][]int64{}
			}
			c.limits[tenantID] = groups
		}
	}
	if err := rows.Err(); err != nil {
		return c, err
	}
	if len(c.memberships) == 0 {
		return c, errf(http.StatusUnauthorized, "not authorized")
	}
	return c, nil
}

// People of a tenant.

func (s *Server) listUsers(m *mgmtCtx) (int, any, error) {
	rows, err := m.tx.Query(m.ctx(), `SELECT email, name, role, subject IS NOT NULL, created_at, last_login, limited,
		(SELECT coalesce(array_agg(g.name ORDER BY g.name), '{}') FROM user_groups ug
			JOIN device_groups g ON g.id = ug.group_id WHERE ug.user_id = users.id)
		FROM users WHERE tenant_id = $1 ORDER BY email`, m.tenant.ID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var email, name, role string
		var bound bool
		var created time.Time
		var lastLogin *time.Time
		var limited bool
		var groups []string
		if err := rows.Scan(&email, &name, &role, &bound, &created, &lastLogin, &limited, &groups); err != nil {
			return 0, nil, err
		}
		u := map[string]any{"email": email, "name": name, "role": role,
			"has_logged_in": bound, "created_at": created, "last_login": lastLogin,
			// null: all devices of the tenant. A list: only the devices
			// of these groups, and none if it is empty.
			"groups": nil}
		if limited {
			u["groups"] = groups
		}
		out = append(out, u)
	}
	return http.StatusOK, out, rows.Err()
}

// createUser gives the person with this e-mail address a role in the
// tenant, or changes the role. With groups the person is limited to the
// devices of these groups; without, or with null, to none.
func (s *Server) createUser(m *mgmtCtx) (int, any, error) {
	var in struct {
		Email  string    `json:"email"`
		Role   string    `json:"role"`
		Groups *[]string `json:"groups"`
	}
	if err := m.decode(&in); err != nil {
		return 0, nil, err
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if roleRank[in.Role] == 0 {
		return 0, nil, errf(http.StatusBadRequest, "role must be admin, operator or viewer")
	}
	limited := in.Groups != nil
	if limited && in.Role == "admin" {
		return 0, nil, errf(http.StatusBadRequest, "an admin cannot be limited to groups of devices")
	}
	// The groups by their names, before the person is changed.
	var groupIDs []int64
	names := []string{}
	if limited {
		for _, name := range *in.Groups {
			var id int64
			err := m.tx.QueryRow(m.ctx(), `SELECT id FROM device_groups WHERE name = $1`, name).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return 0, nil, errf(http.StatusBadRequest, "no such group: "+name)
			}
			if err != nil {
				return 0, nil, err
			}
			if !slices.Contains(groupIDs, id) {
				groupIDs, names = append(groupIDs, id), append(names, name)
			}
		}
		slices.Sort(names)
	}
	var userID int64
	err := m.tx.QueryRow(m.ctx(), `INSERT INTO users (tenant_id, email, role, limited) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, email) DO UPDATE SET role = EXCLUDED.role, limited = EXCLUDED.limited
		RETURNING id`, m.tenant.ID, in.Email, in.Role, limited).Scan(&userID)
	if isCheckViolation(err) {
		return 0, nil, errf(http.StatusBadRequest, "not an e-mail address")
	}
	if err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `DELETE FROM user_groups WHERE user_id = $1`, userID); err != nil {
		return 0, nil, err
	}
	if _, err := m.tx.Exec(m.ctx(), `INSERT INTO user_groups (tenant_id, user_id, group_id)
		SELECT $1, $2, unnest($3::bigint[])`, m.tenant.ID, userID, groupIDs); err != nil {
		return 0, nil, err
	}
	out := map[string]any{"email": in.Email, "role": in.Role, "groups": nil}
	detail := map[string]any{"email": in.Email, "role": in.Role}
	if limited {
		out["groups"], detail["groups"] = names, names
	}
	if err := m.audit("user.set", detail); err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, out, nil
}

func (s *Server) deleteUser(m *mgmtCtx) (int, any, error) {
	email := strings.ToLower(m.r.PathValue("email"))
	tag, err := m.tx.Exec(m.ctx(), `DELETE FROM users WHERE tenant_id = $1 AND email = $2`, m.tenant.ID, email)
	if err != nil {
		return 0, nil, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, store.ErrNotFound
	}
	return http.StatusNoContent, nil, m.audit("user.removed", map[string]any{"email": email})
}

// RunHousekeeping removes what has expired, until ctx ends.
func (s *Server) RunHousekeeping(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	if err := s.ReadStoredHardware(ctx); err != nil && ctx.Err() == nil {
		s.Log.Error("reading the hardware of stored releases", "err", err)
	}
	for {
		if _, err := s.Store.Pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`); err != nil && ctx.Err() == nil {
			s.Log.Error("housekeeping", "err", err)
		}
		// Keys that asked once and never came back.
		err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM enrolments WHERE status = 'pending'
				AND coalesce(last_seen, created_at) < now() - make_interval(secs => $1)`, pendingEnrolmentAge.Seconds())
			return err
		})
		if err != nil && ctx.Err() == nil {
			s.Log.Error("housekeeping", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
