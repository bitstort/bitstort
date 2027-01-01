// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package config reads the server's settings from the environment.
package config

import (
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DatabaseURL string
	Listen      string
	DataDir     string
	// PublicURL is the address devices reach the server at. It goes into
	// every link of the DDI answers. Empty: taken from each request.
	PublicURL string
	// TrustProxy makes the server believe X-Forwarded-Proto and
	// X-Forwarded-For. Set it only behind a reverse proxy.
	TrustProxy bool
	// WebhookAllowPrivate lets the alert webhook of a tenant call
	// addresses inside the server's own network, and over plain HTTP.
	// For a server in one company's network; not for a hosted one.
	WebhookAllowPrivate bool
	// CVECheck is the database of vulnerabilities the releases are
	// checked against: "nvd", or empty for none, which is the default.
	// The server then calls out to it and sends the names of software.
	CVECheck string
	// NVDAPIKey lets the server ask the NVD ten times as often; NVDURL
	// is the address of its CVE interface, for a mirror.
	NVDAPIKey, NVDURL string
	TLSCert           string
	TLSKey            string
	// MaxArtifactBytes limits one uploaded file.
	MaxArtifactBytes int64
	// MaxConcurrentUpdates limits the updates under way at the same time
	// over all tenants; 0 is no limit.
	MaxConcurrentUpdates int
	// DownloadURLTTL is how long a signed download address stays valid.
	DownloadURLTTL time.Duration
	// The identity provider people log in with (OpenID Connect). Without
	// an issuer there is no login and no web UI, only API tokens.
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	// OIDCAllowUnverifiedEmail accepts logins at the server's identity
	// provider whose e-mail address it does not mark as verified. Only
	// for a provider that never sets the claim and is known to check
	// addresses. A tenant's own identity provider has its own setting.
	OIDCAllowUnverifiedEmail bool
}

func FromEnv() (Config, error) {
	c := Config{
		DatabaseURL:      os.Getenv("BITSTORT_DATABASE_URL"),
		Listen:           env("BITSTORT_LISTEN", ":8080"),
		DataDir:          env("BITSTORT_DATA_DIR", "./data"),
		PublicURL:        strings.TrimRight(os.Getenv("BITSTORT_PUBLIC_URL"), "/"),
		TLSCert:          os.Getenv("BITSTORT_TLS_CERT"),
		TLSKey:           os.Getenv("BITSTORT_TLS_KEY"),
		OIDCIssuer:       os.Getenv("BITSTORT_OIDC_ISSUER"),
		OIDCClientID:     os.Getenv("BITSTORT_OIDC_CLIENT_ID"),
		OIDCClientSecret: os.Getenv("BITSTORT_OIDC_CLIENT_SECRET"),
		MaxArtifactBytes: 4 << 30,
		DownloadURLTTL:   24 * time.Hour,
	}
	if c.DatabaseURL == "" {
		return c, errors.New("BITSTORT_DATABASE_URL is not set")
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, errors.New("BITSTORT_PUBLIC_URL must be an http or https address")
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("set both BITSTORT_TLS_CERT and BITSTORT_TLS_KEY, or neither")
	}
	if c.OIDCIssuer != "" && c.OIDCClientID == "" {
		return c, errors.New("BITSTORT_OIDC_ISSUER needs BITSTORT_OIDC_CLIENT_ID")
	}
	var err error
	if v := os.Getenv("BITSTORT_OIDC_ALLOW_UNVERIFIED_EMAIL"); v != "" {
		if c.OIDCAllowUnverifiedEmail, err = strconv.ParseBool(v); err != nil {
			return c, errors.New("BITSTORT_OIDC_ALLOW_UNVERIFIED_EMAIL must be true or false")
		}
	}
	if v := os.Getenv("BITSTORT_TRUST_PROXY"); v != "" {
		if c.TrustProxy, err = strconv.ParseBool(v); err != nil {
			return c, errors.New("BITSTORT_TRUST_PROXY must be true or false")
		}
	}
	if v := os.Getenv("BITSTORT_WEBHOOK_ALLOW_PRIVATE"); v != "" {
		if c.WebhookAllowPrivate, err = strconv.ParseBool(v); err != nil {
			return c, errors.New("BITSTORT_WEBHOOK_ALLOW_PRIVATE must be true or false")
		}
	}
	switch v := os.Getenv("BITSTORT_CVE_CHECK"); v {
	case "", "off":
	case "nvd":
		c.CVECheck = v
	default:
		return c, errors.New("BITSTORT_CVE_CHECK must be nvd or off")
	}
	c.NVDAPIKey = os.Getenv("BITSTORT_NVD_API_KEY")
	c.NVDURL = os.Getenv("BITSTORT_NVD_URL")
	if c.NVDURL == "" {
		c.NVDURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if v := os.Getenv("BITSTORT_MAX_ARTIFACT_BYTES"); v != "" {
		if c.MaxArtifactBytes, err = strconv.ParseInt(v, 10, 64); err != nil || c.MaxArtifactBytes <= 0 {
			return c, errors.New("BITSTORT_MAX_ARTIFACT_BYTES must be a positive number")
		}
	}
	if v := os.Getenv("BITSTORT_MAX_CONCURRENT_UPDATES"); v != "" {
		if c.MaxConcurrentUpdates, err = strconv.Atoi(v); err != nil || c.MaxConcurrentUpdates < 0 {
			return c, errors.New("BITSTORT_MAX_CONCURRENT_UPDATES must be a number, 0 for no limit")
		}
	}
	if v := os.Getenv("BITSTORT_DOWNLOAD_URL_TTL"); v != "" {
		if c.DownloadURLTTL, err = time.ParseDuration(v); err != nil || c.DownloadURLTTL <= 0 {
			return c, errors.New("BITSTORT_DOWNLOAD_URL_TTL must be a duration such as 24h")
		}
	}
	return c, nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
