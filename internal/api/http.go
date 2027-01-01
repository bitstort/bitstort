// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package api holds the HTTP interfaces of the server: the hawkBit DDI
// compatible device API and the management API.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bitstort/internal/artifact"
	"bitstort/internal/config"
	"bitstort/internal/store"
)

type Server struct {
	Store     *store.Store
	Artifacts *artifact.Storage
	Cfg       config.Config
	Log       *slog.Logger
	// urlKey signs download addresses.
	urlKey []byte

	oidcMu      sync.Mutex
	oidcClients map[string]*oidcClient

	hub deviceHub

	// load counts the requests, for the provider's view of the server.
	load loadStats

	// usage counts what the devices of each tenant download.
	usage usageCounter

	// The check for vulnerabilities: the client that asks the database,
	// when the list of products was last made, and, for tests, no wait
	// between two requests.
	cveClient  *http.Client
	cveListed  atomic.Int64
	cveNoPause bool

	// The day for which the partitions of metrics were made, and the
	// hour in which old metrics were last removed.
	metricsDay, metricsCleaned atomic.Int64
}

func New(st *store.Store, art *artifact.Storage, cfg config.Config, log *slog.Logger, urlKey []byte) *Server {
	s := &Server{Store: st, Artifacts: art, Cfg: cfg, Log: log, urlKey: urlKey,
		hub: deviceHub{conns: map[int64]*nativeConn{}}}
	s.load.started = time.Now()
	// The answer about a product with many vulnerabilities is large.
	s.cveClient = &http.Client{Timeout: 5 * time.Minute}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.Pool.Ping(r.Context()); err != nil {
			http.Error(w, "database unreachable", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	s.registerDDI(mux)
	s.registerNative(mux)
	s.registerMgmt(mux)
	s.registerAuth(mux)
	s.registerUI(mux)
	mux.HandleFunc("GET /api/v1/server", s.getServerLoad)
	mux.HandleFunc("GET /api/v1/usage", s.getServerUsage)
	return s.count(mux)
}

// httpError is an error with the status code and message the client gets.
type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

func errf(code int, msg string) error { return &httpError{code: code, msg: msg} }

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var he *httpError
	switch {
	case errors.As(err, &he):
	case errors.Is(err, store.ErrNotFound):
		he = &httpError{http.StatusNotFound, "not found"}
	default:
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			he = &httpError{http.StatusRequestEntityTooLarge, "request body too large"}
			break
		}
		s.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		he = &httpError{http.StatusInternalServerError, "internal error"}
	}
	if he.code == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeJSON(w, he.code, map[string]any{"error": he.msg})
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	if body == nil {
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(body)
}

// readJSON decodes a request body of at most max bytes into v.
func readJSON(w http.ResponseWriter, r *http.Request, max int64, v any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errf(http.StatusBadRequest, "malformed JSON: "+err.Error())
	}
	return nil
}

// baseURL is the address the client reached the server at, without a
// trailing slash.
func (s *Server) baseURL(r *http.Request) string {
	if s.Cfg.PublicURL != "" {
		return s.Cfg.PublicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if s.Cfg.TrustProxy {
		if p := r.Header.Get("X-Forwarded-Proto"); p == "http" || p == "https" {
			scheme = p
		}
	}
	return scheme + "://" + r.Host
}

func (s *Server) clientAddress(r *http.Request) string {
	if s.Cfg.TrustProxy {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			parts := strings.Split(fwd, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// NewToken returns a random token for a device, a gateway or the
// management API.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// HashToken is what the database keeps of a token. Tokens are 256 random
// bits, so a plain hash is enough.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func tokenMatches(token string, hash []byte) bool {
	return len(hash) > 0 && subtle.ConstantTimeCompare(HashToken(token), hash) == 1
}

// authorization splits "Scheme credentials".
func authorization(r *http.Request) (scheme, credentials string) {
	scheme, credentials, _ = strings.Cut(r.Header.Get("Authorization"), " ")
	return scheme, strings.TrimSpace(credentials)
}
