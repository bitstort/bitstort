// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/store"
	"bitstort/internal/version"
)

// The web UI. It is rendered on the server. Its scripts show how far an
// upload is (upload.js), keep the page of a running deployment up to
// date (live.js) and show times in the time zone of the browser
// (time.js); every page works without them, in UTC. Every page
// and every form goes through the handlers of the management API (call),
// so a person in the UI may do exactly what the API lets them do.

//go:embed ui
var uiFS embed.FS

var uiTemplates = func() map[string]*template.Template {
	funcs := template.FuncMap{"version": version.String, "n": uiNumber, "ts": uiTime, "bytes": uiBytes, "join": uiJoin, "span": uiSpan,
		"active": func(status any) bool {
			return status == "scheduled" || status == "running" || status == "paused" || status == "waiting_approval"
		},
		// statename: a status as it is shown.
		"statename": func(status any) string {
			text, _ := status.(string)
			return strings.ReplaceAll(text, "_", " ")
		},
		"sysinfo": uiSystemInfo,
		"attr":    uiAttribute,
		// has: a value was given, even if it is 0.
		"has": func(v any) bool { return v != nil },
		// in says whether a list of the API has a value.
		"in": func(list any, v string) bool {
			l, _ := list.([]any)
			return slices.Contains(l, any(v))
		},
		"open": func(status string) bool { return status == "pending" || status == "retrieved" || status == "running" },
		"ops": func(status string) []string {
			return map[string][]string{
				"ready":            {"delete"},
				"waiting_approval": {"delete"},
				"denied":           {"delete"},
				"scheduled":        {"pause", "stop"},
				"running":          {"pause", "stop", "rollback"},
				"paused":           {"resume", "stop", "rollback"},
				"finished":         {"again", "rollback", "delete"},
				"stopped":          {"again", "delete"},
			}[status]
		},
		"opname": func(op string) string {
			return map[string]string{"pause": "Pause", "resume": "Resume", "stop": "Stop",
				"rollback": "Roll back", "delete": "Delete", "again": "Run again for the rest"}[op]
		},
	}
	out := map[string]*template.Template{}
	for _, name := range []string{"message", "landing", "secret", "home", "server", "usage", "overview", "devices", "device", "releases", "software", "vulnerabilities", "channels", "groups", "group", "alerts", "enrolments",
		"release", "deployment", "rollouts", "rollout", "audit", "settings"} {
		out[name] = template.Must(template.New(name).Funcs(funcs).ParseFS(uiFS, "ui/layout.html", "ui/"+name+".html"))
	}
	return out
}()

func uiNumber(v any) string {
	switch x := v.(type) {
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case nil:
		return "0"
	}
	return fmt.Sprint(v)
}

// uiTime writes a time in UTC, marked up so that the script of the pages
// can show it in the time zone of the browser instead.
func uiTime(v any) template.HTML {
	s, _ := v.(string)
	if s == "" {
		return "never"
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return template.HTML(template.HTMLEscapeString(s))
	}
	t = t.UTC()
	return template.HTML(`<time datetime="` + t.Format(time.RFC3339) + `">` +
		t.Format("2006-01-02 15:04:05") + ` UTC</time>`)
}

// uiWait says how long something is away: "58 minutes", "3 hours".
func uiWait(d time.Duration) string {
	unit := func(n int, name string) string {
		if n != 1 {
			name += "s"
		}
		return strconv.Itoa(n) + " " + name
	}
	switch minutes := int(d.Round(time.Minute) / time.Minute); {
	case minutes < 120:
		return unit(minutes, "minute")
	case minutes < 48*60:
		return unit((minutes+30)/60, "hour")
	default:
		return unit((minutes+12*60)/(24*60), "day")
	}
}

func uiBytes(v any) string {
	f, _ := v.(float64)
	for _, unit := range []string{"B", "KiB", "MiB", "GiB"} {
		if f < 1024 || unit == "GiB" {
			if unit == "B" {
				return fmt.Sprintf("%.0f B", f)
			}
			return fmt.Sprintf("%.1f %s", f, unit)
		}
		f /= 1024
	}
	return ""
}

func uiJoin(v any) string {
	list, _ := v.([]any)
	parts := make([]string, 0, len(list))
	for _, x := range list {
		parts = append(parts, fmt.Sprint(x))
	}
	return strings.Join(parts, ", ")
}

// systemKeys are the attributes of a device that the UI shows as system
// information, under a label, in this order. A device has them if the
// integrator set them as "identify" in SWUpdate. The hardware type and
// the revision SWUpdate sends by itself, hwrevision, are not among them:
// they are in the device's own panel, beside what the server knows.
var systemKeys = []struct{ Key, Label string }{
	{"board", "Board"}, {"hw_revision", "Hardware revision"},
	{"serial", "Serial number"}, {"os", "Operating system"}, {"os_version", "OS version"},
	{"kernel", "Kernel"}, {"arch", "Architecture"}, {"bootloader", "Bootloader"},
	{"hostname", "Host name"}, {"mac", "MAC address"}, {"ip", "IP address"},
}

type uiPair struct{ Label, Value string }

// uiAttribute is one attribute of a device as text; empty if the device
// has not sent it.
func uiAttribute(attributes any, key string) string {
	m, _ := attributes.(map[string]any)
	if v, ok := m[key]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

// uiSystemInfo picks the system information out of a device's attributes.
func uiSystemInfo(attributes any) []uiPair {
	m, _ := attributes.(map[string]any)
	var out []uiPair
	for _, k := range systemKeys {
		// The integrator's own revision gives way to SWUpdate's: one
		// line says "Hardware revision".
		if k.Key == "hw_revision" && m["hwrevision"] != nil && fmt.Sprint(m["hwrevision"]) != "" {
			continue
		}
		if v, ok := m[k.Key]; ok && fmt.Sprint(v) != "" {
			out = append(out, uiPair{k.Label, fmt.Sprint(v)})
		}
	}
	return out
}

type uiPage struct {
	Title, Tenant, Nav string
	// Logo is the address of the tenant's own logo; empty for Bitstort's.
	Logo             string
	User, Role, CSRF string
	Msg, Err         string
	CanEdit, IsAdmin bool
	// CanEditAll: may change what is about all devices of the tenant.
	// An operator who is limited to groups of devices may not; Limited
	// names those groups.
	CanEditAll bool
	Limited    bool
	Groups     []string
	// Provider: the person belongs to the provider, and is shown the
	// way to the server's own pages.
	Provider bool
	Data     map[string]any
}

func (s *Server) registerUI(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})
	mux.HandleFunc("GET /ui/static/app.css", func(w http.ResponseWriter, r *http.Request) {
		css, _ := uiFS.ReadFile("ui/app.css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=300")
		w.Write(css)
	})
	// The scripts: one shows how far the upload of a file is, one keeps
	// the page of a running deployment up to date, and one shows and
	// takes times in the time zone of the browser.
	for _, name := range []string{"upload.js", "live.js", "time.js"} {
		js, _ := uiFS.ReadFile("ui/" + name)
		mux.HandleFunc("GET /ui/static/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "max-age=300")
			w.Write(js)
		})
	}
	// The icon, and its variant with bright roots for a dark page.
	for _, name := range []string{"logo.svg", "logo-dark.svg"} {
		logo, _ := uiFS.ReadFile("ui/" + name)
		mux.HandleFunc("GET /ui/static/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "max-age=300")
			w.Write(logo)
		})
	}
	mux.HandleFunc("GET /api/v1/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		doc, _ := uiFS.ReadFile("ui/openapi.yaml")
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(doc)
	})
	mux.HandleFunc("GET /ui/{$}", s.uiHome)
	mux.HandleFunc("POST /ui/tenants", s.uiCreateTenant)
	mux.HandleFunc("GET /ui/server", s.uiServer)
	mux.HandleFunc("GET /ui/usage", s.uiUsage)

	const t = "/ui/t/{tenant}"
	mux.HandleFunc("GET "+t+"/{$}", s.uiTenantPage("overview", "overview", func(l *uiLoader) (string, error) {
		if err := l.get("metrics", s.tenantMetrics); err != nil {
			return "", err
		}
		if err := l.get("rollouts", s.listRollouts); err != nil {
			return "", err
		}
		// The newest events only.
		q := l.r.URL.Query()
		q.Set("limit", "8")
		l.r.URL.RawQuery = q.Encode()
		if err := l.get("alerts", s.listAlerts); err != nil {
			return "", err
		}
		// The newest of the audit log, for those who may read it:
		// somebody limited to groups of devices may not.
		err := l.get("audit", s.listAudit)
		var he *httpError
		if errors.As(err, &he) && he.code == http.StatusForbidden {
			err = nil
		}
		return "Overview", err
	}))
	mux.HandleFunc("GET "+t+"/devices", s.uiTenantPage("devices", "devices", func(l *uiLoader) (string, error) {
		// What the list is limited to, for the page to say.
		shown := []string{}
		for _, key := range []string{"group", "hardware", "location", "channel", "tag"} {
			if v := l.r.URL.Query().Get(key); v != "" {
				shown = append(shown, key+" "+v)
			}
		}
		if v := l.r.URL.Query().Get("release"); v != "" {
			shown = append(shown, "devices that run release "+v)
		}
		if l.r.URL.Query().Get("overdue") == "true" {
			shown = append(shown, "overdue devices")
		}
		if v := l.r.URL.Query().Get("not_seen_days"); v != "" {
			shown = append(shown, "devices not seen for "+v+" days")
		}
		if v := strings.TrimSpace(l.r.URL.Query().Get("q")); v != "" {
			shown = append(shown, "devices with “"+v+"”")
		}
		l.data["shown"] = strings.Join(shown, ", ")
		l.data["not_seen_days"] = l.r.URL.Query().Get("not_seen_days")
		l.data["q"] = l.r.URL.Query().Get("q")
		return "Devices", l.paged("devices", s.listDevices)
	}))
	mux.HandleFunc("GET "+t+"/devices/{cid}", s.uiTenantPage("device", "devices", func(l *uiLoader) (string, error) {
		if err := l.get("device", s.getDevice); err != nil {
			return "", err
		}
		// The page has parts; ?tab= says which one is shown.
		l.data["tab"] = "overview"
		switch tab := l.r.URL.Query().Get("tab"); tab {
		case "deployments", "attributes", "settings":
			l.data["tab"] = tab
		case "metrics":
			l.data["tab"] = tab
			// The times the page offers; anything else is a day.
			hours := l.r.URL.Query().Get("hours")
			if hours != "6" && hours != "168" && hours != "720" {
				hours = "24"
			}
			q := l.r.URL.Query()
			q.Set("hours", hours)
			q.Del("name")
			l.r.URL.RawQuery = q.Encode()
			var dm *deviceMetrics
			if err := l.get("metrics", func(m *mgmtCtx) (int, any, error) {
				var err error
				dm, err = s.deviceMetrics(m)
				return http.StatusOK, nil, err
			}); err != nil {
				return "", err
			}
			l.data["hours"] = hours
			l.data["interval"] = dm.Interval
			l.data["by_hour"] = dm.Resolution == "hour"
			l.data["charts"] = metricCharts(dm)
		}
		// listDeployments reads the device from the query.
		q := l.r.URL.Query()
		q.Set("device", l.r.PathValue("cid"))
		l.r.URL.RawQuery = q.Encode()
		if err := l.get("deployments", s.listDeployments); err != nil {
			return "", err
		}
		// The open alerts of this device: ?device= says which.
		if err := l.get("alerts", s.listAlerts); err != nil {
			return "", err
		}
		if err := l.get("channels", s.listChannels); err != nil {
			return "", err
		}
		return l.r.PathValue("cid"), l.get("releases", s.listReleases)
	}))
	mux.HandleFunc("GET "+t+"/releases", s.uiTenantPage("releases", "releases", func(l *uiLoader) (string, error) {
		return "Releases", l.get("releases", s.listReleases)
	}))
	mux.HandleFunc("GET "+t+"/releases/{release}", s.uiTenantPage("release", "releases", func(l *uiLoader) (string, error) {
		if err := l.get("release", s.getRelease); err != nil {
			return "", err
		}
		rel, _ := l.data["release"].(map[string]any)
		if rel["sbom"] == nil {
			return "Release", nil
		}
		// With an SBOM: its packages, the other releases it can be
		// compared with, and the comparison that was asked for.
		q := l.r.URL.Query()
		l.data["q"], l.data["with"] = q.Get("q"), q.Get("with")
		if err := l.get("releases", s.listReleases); err != nil {
			return "", err
		}
		if q.Get("with") != "" {
			if err := l.get("compare", s.compareSBOM); err != nil {
				var he *httpError
				if !errors.As(err, &he) {
					return "", err
				}
				l.data["compare_error"] = strings.ToUpper(he.msg[:1]) + he.msg[1:] + "."
			}
		}
		// One long list at a time: the packages, or what the SBOM
		// records about vulnerabilities.
		if q.Get("show") == "cves" && rel["cve_check"] != nil {
			l.data["show"], l.data["state"], l.data["severity"] = "cves", q.Get("state"), q.Get("severity")
			l.data["text"] = q.Get("text")
			// Where a decision comes back to: this list, as it is shown.
			l.data["here"] = l.r.URL.RequestURI()
			return "Release", l.paged("cves", s.listReleaseCVEs)
		}
		if q.Get("show") == "vulnerabilities" {
			l.data["show"] = "vulnerabilities"
			return "Release", l.paged("vulnerabilities", s.listSBOMVulnerabilities)
		}
		return "Release", l.paged("packages", s.listSBOMPackages)
	}))
	mux.HandleFunc("GET "+t+"/vulnerabilities", s.uiTenantPage("vulnerabilities", "releases", func(l *uiLoader) (string, error) {
		if err := l.get("tenant", s.getTenant); err != nil {
			return "", err
		}
		if tenant, _ := l.data["tenant"].(map[string]any); tenant["cve_check"] != true {
			return "Open vulnerabilities", nil
		}
		q := l.r.URL.Query()
		l.data["q"], l.data["text"], l.data["severity"] = q.Get("q"), q.Get("text"), q.Get("severity")
		l.data["installed"] = q.Get("installed") == "true"
		return "Open vulnerabilities", l.paged("cves", s.listCVEs)
	}))
	mux.HandleFunc("GET "+t+"/software", s.uiTenantPage("software", "releases", func(l *uiLoader) (string, error) {
		l.data["q"], l.data["version"] = l.r.URL.Query().Get("q"), l.r.URL.Query().Get("version")
		if len(strings.TrimSpace(l.r.URL.Query().Get("q"))) < 2 {
			return "Software", nil
		}
		q := l.r.URL.Query()
		q.Set("limit", "500")
		l.r.URL.RawQuery = q.Encode()
		return "Software", l.get("found", s.findSoftware)
	}))
	mux.HandleFunc("POST "+t+"/releases/{release}/upload", s.uiUpload)
	mux.HandleFunc("POST "+t+"/releases/{release}/sbom", s.uiUploadSBOM)
	mux.HandleFunc("POST "+t+"/logo", s.uiSetLogo)
	mux.HandleFunc("GET "+t+"/logo.png", s.serveLogo)
	mux.HandleFunc("GET "+t+"/deployments/{action}", s.uiTenantPage("deployment", "devices", func(l *uiLoader) (string, error) {
		return "Deployment " + l.r.PathValue("action"), l.get("deployment", s.getDeployment)
	}))
	mux.HandleFunc("GET "+t+"/rollouts", s.uiTenantPage("rollouts", "rollouts", func(l *uiLoader) (string, error) {
		if err := l.get("rollouts", s.listRollouts); err != nil {
			return "", err
		}
		if err := l.get("channels", s.listChannels); err != nil {
			return "", err
		}
		if err := l.get("groups", s.listGroups); err != nil {
			return "", err
		}
		return "Rollouts", l.get("releases", s.listReleases)
	}))
	mux.HandleFunc("GET "+t+"/groups/{group}", s.uiTenantPage("group", "groups", func(l *uiLoader) (string, error) {
		return l.r.PathValue("group"), l.get("group", s.getGroup)
	}))
	mux.HandleFunc("GET "+t+"/groups", s.uiTenantPage("groups", "groups", func(l *uiLoader) (string, error) {
		return "Groups", l.get("groups", s.listGroups)
	}))
	mux.HandleFunc("GET "+t+"/channels", s.uiTenantPage("channels", "channels", func(l *uiLoader) (string, error) {
		if err := l.get("channels", s.listChannels); err != nil {
			return "", err
		}
		return "Channels", l.get("releases", s.listReleases)
	}))
	mux.HandleFunc("GET "+t+"/rollouts/{rollout}", s.uiTenantPage("rollout", "rollouts", func(l *uiLoader) (string, error) {
		return "Rollout", l.get("rollout", s.getRollout)
	}))
	mux.HandleFunc("GET "+t+"/alerts", s.uiTenantPage("alerts", "alerts", func(l *uiLoader) (string, error) {
		if err := l.get("rules", s.listAlertRules); err != nil {
			return "", err
		}
		if err := l.get("groups", s.listGroups); err != nil {
			return "", err
		}
		if err := l.get("open", s.listAlerts); err != nil {
			return "", err
		}
		// The alerts that were cleared, the newest 50.
		q := l.r.URL.Query()
		q.Set("state", "all")
		l.r.URL.RawQuery = q.Encode()
		if err := l.get("all", s.listAlerts); err != nil {
			return "", err
		}
		cleared := []any{}
		all, _ := l.data["all"].([]any)
		for _, a := range all {
			if m, _ := a.(map[string]any); m["cleared_at"] != nil && len(cleared) < 50 {
				cleared = append(cleared, a)
			}
		}
		l.data["cleared"] = cleared
		return "Alerts", nil
	}))
	mux.HandleFunc("GET "+t+"/enrolments", s.uiTenantPage("enrolments", "enrolments", func(l *uiLoader) (string, error) {
		l.data["q"] = l.r.URL.Query().Get("q")
		return "Device keys", l.paged("enrolments", s.listEnrolments)
	}))
	mux.HandleFunc("GET "+t+"/audit", s.uiTenantPage("audit", "audit", func(l *uiLoader) (string, error) {
		l.data["q"] = l.r.URL.Query().Get("q")
		return "Audit log", l.paged("audit", s.listAudit)
	}))
	mux.HandleFunc("GET "+t+"/settings", s.uiTenantPage("settings", "settings", func(l *uiLoader) (string, error) {
		if err := l.getRole("admin", "tenant", s.getTenant); err != nil {
			return "", err
		}
		if err := l.getRole("admin", "users", s.listUsers); err != nil {
			return "", err
		}
		if err := l.getRole("admin", "tokens", s.listAPITokens); err != nil {
			return "", err
		}
		// The identity provider is the provider's to set.
		if c, err := s.sessionCaller(l.r); err == nil {
			l.data["provider_admin"] = c.memberships[0] == "admin"
		}
		l.data["callback"] = s.baseURL(l.r) + "/auth/callback"
		l.data["loggedout"] = s.baseURL(l.r) + "/auth/logged-out"
		l.data["address"] = s.baseURL(l.r) + "/ui/t/" + url.PathEscape(l.r.PathValue("tenant")) + "/"
		return "Settings", l.get("cas", s.listCAs)
	}))
	mux.HandleFunc("POST "+t+"/do/{op}", s.uiDo)
}

// call runs a handler of the management API for a request of the UI and
// returns its answer as the plain JSON data the API would send. body, if
// not nil, is sent as the JSON request body; pathValues are name, value
// pairs added to those of the UI's own address.
func (s *Server) call(r *http.Request, role string, fn mgmtFunc, body any, pathValues ...string) (any, error) {
	out, _, err := s.callCount(r, role, fn, body, pathValues...)
	return out, err
}

// callCount is call for a list that comes in pages: it returns as well
// how many entries the list has in all, or -1 if the handler did not say.
func (s *Server) callCount(r *http.Request, role string, fn mgmtFunc, body any, pathValues ...string) (any, int, error) {
	r2, total := withTotal(r)
	r2 = r2.Clone(r2.Context())
	for i := 0; i+1 < len(pathValues); i += 2 {
		r2.SetPathValue(pathValues[i], pathValues[i+1])
	}
	r2.Body, r2.ContentLength = http.NoBody, 0
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, -1, err
		}
		r2.Body, r2.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
	}
	if role == "" {
		role = methodRole(r)
	}
	_, out, err := s.runMgmt(r2, role, fn)
	if err != nil {
		return nil, -1, err
	}
	n := -1
	if total.set {
		n = total.n
	}
	plain, err := plainJSON(out)
	return plain, n, err
}

func plainJSON(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	err = json.Unmarshal(raw, &out)
	return out, err
}

type uiLoader struct {
	s    *Server
	r    *http.Request
	data map[string]any
}

func (l *uiLoader) get(key string, fn mgmtFunc) error { return l.getRole("", key, fn) }

func (l *uiLoader) getRole(role, key string, fn mgmtFunc) error {
	out, err := l.s.call(l.r, role, fn, nil)
	l.data[key] = out
	return err
}

// uiPageSize is how many entries of a long list a page shows.
const uiPageSize = 100

// paged loads one page of a long list under key, and under "pager" what
// the page says about it: which entries these are, of how many, and the
// addresses of the pages before and after.
func (l *uiLoader) paged(key string, fn mgmtFunc) error {
	q := l.r.URL.Query()
	q.Set("limit", strconv.Itoa(uiPageSize))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	q.Set("offset", strconv.Itoa(offset))
	l.r.URL.RawQuery = q.Encode()
	out, total, err := l.s.callCount(l.r, "", fn, nil)
	if err != nil {
		return err
	}
	l.data[key] = out
	rows, _ := out.([]any)
	pager := map[string]any{"total": total, "from": offset + 1, "to": offset + len(rows),
		"more": offset > 0 || offset+len(rows) < total}
	// The other pages keep the search and the filters.
	q.Del("limit")
	address := func(to int) string {
		q.Del("offset")
		if to > 0 {
			q.Set("offset", strconv.Itoa(to))
		}
		if len(q) == 0 {
			return l.r.URL.Path
		}
		return l.r.URL.Path + "?" + q.Encode()
	}
	if offset > 0 {
		pager["first"] = address(0)
		pager["previous"] = address(max(0, offset-uiPageSize))
	}
	if offset+len(rows) < total {
		pager["next"] = address(offset + uiPageSize)
		pager["last"] = address((total - 1) / uiPageSize * uiPageSize)
	}
	l.data["pager"] = pager
	return nil
}

func uiHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy",
		"default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, code int, name string, p uiPage) {
	p.Msg, p.Err = r.URL.Query().Get("msg"), r.URL.Query().Get("err")
	var buf bytes.Buffer
	if err := uiTemplates[name].ExecuteTemplate(&buf, "layout", p); err != nil {
		s.Log.Error("render page", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	uiHeaders(w)
	w.WriteHeader(code)
	w.Write(buf.Bytes())
}

// renderMessage shows a page with only a message, for a person who may
// not be logged in.
func (s *Server) renderMessage(w http.ResponseWriter, r *http.Request, code int, title, message string) {
	href := ""
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		href = "/auth/login"
	}
	s.renderLogin(w, r, code, title, message, href, "Log in")
}

// renderLogin shows a message with a button that leads to the login at
// href; no button for "".
func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, code int, title, message, href, label string) {
	p := uiPage{Title: title, Data: map[string]any{"message": message, "login": href, "login_label": label}}
	if sess, err := s.session(r); err == nil {
		p.User, p.CSRF = sess.Email, sess.CSRF
	}
	s.render(w, r, code, "message", p)
}

// uiError shows an error of a page. A person who is not logged in gets
// the landing page, which leads to the login and back to the page asked
// for.
func (s *Server) uiError(w http.ResponseWriter, r *http.Request, err error) {
	code, msg := http.StatusInternalServerError, "Something went wrong on the server."
	var he *httpError
	switch {
	case errors.As(err, &he):
		code, msg = he.code, he.msg
	case errors.Is(err, store.ErrNotFound):
		code, msg = http.StatusNotFound, "not found"
	default:
		s.Log.Error("page failed", "path", r.URL.Path, "err", err)
	}
	if code == http.StatusUnauthorized {
		// A page of a tenant logs in at the tenant's identity provider,
		// if it has one.
		tenant := r.PathValue("tenant")
		if _, err := s.loginConfig(r.Context(), tenant); err != nil {
			s.renderMessage(w, r, http.StatusNotFound, "No login",
				"No identity provider is configured on this server. The management API works with tokens.")
			return
		}
		// Back to this page after the login; after a form that was
		// sent without a session, to where the pages start.
		next := "/ui/"
		if r.Method == http.MethodGet {
			// Without the message of an action that was refused for
			// want of a session: it would greet the person after the
			// login.
			u := *r.URL
			q := u.Query()
			q.Del("err")
			q.Del("msg")
			u.RawQuery = q.Encode()
			next = u.RequestURI()
		} else if tenant != "" {
			next = "/ui/t/" + url.PathEscape(tenant) + "/"
		}
		to := "/auth/login?next=" + url.QueryEscape(next)
		if tenant != "" {
			to += "&tenant=" + url.QueryEscape(tenant)
		}
		// The same page for every address, whether there is such a
		// tenant or not: it tells a visitor nothing about who is here.
		w.Header().Set("Cache-Control", "no-store")
		s.render(w, r, http.StatusUnauthorized, "landing", uiPage{Title: "Log in", Data: map[string]any{"login": to}})
		return
	}
	s.renderMessage(w, r, code, http.StatusText(code), strings.ToUpper(msg[:1])+msg[1:]+".")
}

func (s *Server) uiHome(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	c, err := s.sessionCaller(r)
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	tenants, err := s.Store.Tenants(r.Context())
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	list := []any{}
	for _, t := range tenants {
		if role := c.roleIn(t.ID); role != "" {
			list = append(list, map[string]any{"name": t.Name, "display_name": t.DisplayName,
				"status": t.Status, "role": role})
		}
	}
	// With a single tenant and nothing else to do here, go straight in.
	if len(list) == 1 && !c.isProvider() && r.URL.RawQuery == "" {
		http.Redirect(w, r, "/ui/t/"+url.PathEscape(list[0].(map[string]any)["name"].(string))+"/", http.StatusFound)
		return
	}
	s.render(w, r, http.StatusOK, "home", uiPage{Title: "Tenants", User: sess.Email, CSRF: sess.CSRF,
		Provider: c.isProvider(),
		Role:     c.memberships[0], Data: map[string]any{"tenants": list, "provider_admin": c.memberships[0] == "admin"}})
}

// uiServer shows the provider's people how busy the server is.
// uiUsage is the provider's page on what each tenant uses.
func (s *Server) uiUsage(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	c, err := s.sessionCaller(r)
	if err == nil && !c.isProvider() {
		// Not said to exist to anybody else.
		err = store.ErrNotFound
	}
	var plain any
	if err == nil {
		var usage map[string]any
		if usage, err = s.serverUsage(r.Context()); err == nil {
			plain, err = plainJSON(usage)
		}
	}
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "usage", uiPage{Title: "Usage", Nav: "usage", User: sess.Email, CSRF: sess.CSRF,
		Provider: true, Role: c.memberships[0], Data: map[string]any{"usage": plain}})
}

func (s *Server) uiServer(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	c, err := s.sessionCaller(r)
	if err == nil && !c.isProvider() {
		// Not said to exist to anybody else.
		err = store.ErrNotFound
	}
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	load, err := s.serverLoad(r.Context())
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	busy := false
	host, _ := load["host"].(map[string]any)
	if l5, ok := host["load5"].(float64); ok {
		busy = l5 >= float64(runtime.NumCPU())
	}
	plain, err := plainJSON(load)
	if err != nil {
		s.uiError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "server", uiPage{Title: "Server", Nav: "server", User: sess.Email, CSRF: sess.CSRF,
		Provider: true, Role: c.memberships[0], Data: map[string]any{"load": plain, "busy": busy}})
}

func (s *Server) uiCreateTenant(w http.ResponseWriter, r *http.Request) {
	// The form can carry a logo for the tenant.
	r2, logo, err := uiLogoFile(w, r)
	if err != nil {
		uiRedirect(w, r, "/ui/", "", err)
		return
	}
	if logo != nil {
		// Before the tenant is made: a picture that is not taken should
		// not leave a tenant behind.
		if err := checkLogo(logo); err != nil {
			uiRedirect(w, r, "/ui/", "", err)
			return
		}
	}
	raw, _ := json.Marshal(map[string]string{"name": r.PostFormValue("name"),
		"display_name": r.PostFormValue("display_name"), "admin_email": r.PostFormValue("admin_email")})
	create := r2.Clone(r.Context())
	create.Body = io.NopCloser(bytes.NewReader(raw))
	if _, _, err := s.runProvider(create, s.createTenant); err != nil {
		uiRedirect(w, r, "/ui/", "", err)
		return
	}
	if logo != nil {
		r2.SetPathValue("tenant", r.PostFormValue("name"))
		if err := s.setLogo(r2, logo); err != nil {
			uiRedirect(w, r, "/ui/", "", fmt.Errorf("the tenant is created, but its logo was not set: %w", err))
			return
		}
	}
	uiRedirect(w, r, "/ui/", "Tenant created.", nil)
}

// uiTenantPage is a page inside a tenant: load fetches its data and
// returns the title.
func (s *Server) uiTenantPage(name, nav string, load func(l *uiLoader) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.session(r)
		if err != nil {
			s.uiError(w, r, err)
			return
		}
		c, tenant, err := s.authorizeTenant(r, "viewer")
		if err != nil {
			s.uiError(w, r, err)
			return
		}
		l := &uiLoader{s: s, r: r, data: map[string]any{}}
		title, err := load(l)
		if err != nil {
			s.uiError(w, r, err)
			return
		}
		page := uiPage{Title: title, Tenant: tenant.Name, Nav: nav, Logo: logoURL(tenant),
			User: sess.Email, Role: c.Role, CSRF: sess.CSRF,
			CanEdit: roleRank[c.Role] >= roleRank["operator"], IsAdmin: c.Role == "admin", Data: l.data}
		page.CanEditAll, page.Limited = page.CanEdit && !c.Limited, c.Limited
		if c.Limited {
			// The names of the groups, for the line that says so.
			page.Groups = []string{}
			err := s.inTenant(r.Context(), c, tenant, func(tx pgx.Tx) error {
				rows, err := tx.Query(r.Context(), `SELECT name FROM device_groups ORDER BY name`)
				if err != nil {
					return err
				}
				page.Groups, err = pgx.CollectRows(rows, pgx.RowTo[string])
				return err
			})
			if err != nil {
				s.uiError(w, r, err)
				return
			}
		}
		s.render(w, r, http.StatusOK, name, page)
	}
}

// uiRedirect sends the browser back to a page of the UI with a message.
func uiRedirect(w http.ResponseWriter, r *http.Request, to, msg string, err error) {
	q := url.Values{}
	if err != nil {
		text := "Something went wrong on the server."
		var he *httpError
		if errors.As(err, &he) {
			text = strings.ToUpper(he.msg[:1]) + he.msg[1:] + "."
		} else if errors.Is(err, store.ErrNotFound) {
			text = "Not found."
		}
		q.Set("err", text)
	} else if msg != "" {
		q.Set("msg", msg)
	}
	if len(q) > 0 {
		// The page may say which of its tabs is meant.
		if strings.Contains(to, "?") {
			to += "&" + q.Encode()
		} else {
			to += "?" + q.Encode()
		}
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// uiBack is where a form asks to go afterwards, if that is a page of the
// UI; else the fallback. Of a query only the tab of a page is kept.
func uiBack(r *http.Request, field, fallback string) string {
	to, query, _ := strings.Cut(r.PostFormValue(field), "?")
	if !strings.HasPrefix(to, "/ui/") || strings.ContainsAny(to, "\\#") || strings.Contains(to, "//") {
		return fallback
	}
	if q, err := url.ParseQuery(query); err == nil && tabRE.MatchString(q.Get("tab")) {
		to += "?tab=" + q.Get("tab")
	}
	return to
}

var tabRE = regexp.MustCompile(`^[a-z]{1,20}$`)

func splitList(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// uiDo handles the forms of the UI: it turns the form into the request
// the API expects and calls the API's handler.
func (s *Server) uiDo(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.uiError(w, r, errf(http.StatusBadRequest, "malformed form"))
		return
	}
	f := r.PostFormValue
	home := "/ui/t/" + url.PathEscape(r.PathValue("tenant"))
	back := uiBack(r, "back", home+"/")
	num := func(field string) int64 {
		n, _ := strconv.ParseInt(f(field), 10, 64)
		return n
	}
	// secret shows a token once in place of the redirect.
	secret := func(title, what, value, hint string) {
		sess, _ := s.session(r)
		s.render(w, r, http.StatusOK, "secret", uiPage{Title: title, Tenant: r.PathValue("tenant"),
			User: sess.Email, CSRF: sess.CSRF,
			Data: map[string]any{"what": what, "secret": value, "hint": hint, "back": back}})
	}
	field := func(out any, key string) string {
		m, _ := out.(map[string]any)
		return fmt.Sprint(m[key])
	}

	var out any
	var err error
	msg := "Saved."
	switch r.PathValue("op") {
	case "device-create":
		out, err = s.call(r, "", s.createDevice, map[string]any{"controller_id": f("controller_id"), "name": f("name")})
		if err == nil {
			back = home + "/devices/" + url.PathEscape(f("controller_id"))
			secret("Device created", "This is the device's target token.", field(out, "target_token"),
				"SWUpdate: -k <token>, or targettoken in the suricatta section of swupdate.cfg.")
			return
		}
		back = home + "/devices"
	case "device-edit":
		_, err = s.call(r, "", s.patchDevice, map[string]any{"name": f("name"), "tags": splitList(f("tags")),
			"disabled": f("disabled") != "", "channel": f("channel"),
			"hardware": strings.TrimSpace(f("hardware")), "location": strings.TrimSpace(f("location")),
			"description": strings.TrimSpace(f("description"))}, "cid", f("cid"))
		msg = "Device saved."
	case "group-create":
		_, err = s.call(r, "", s.createGroup, map[string]any{"name": f("name"),
			"hardware": strings.TrimSpace(f("hardware")), "location": strings.TrimSpace(f("location")),
			"tags": splitList(f("tags"))})
		msg = "Group created."
	case "alert-rule-create":
		threshold, perr := strconv.ParseFloat(strings.TrimSpace(f("threshold")), 64)
		if perr != nil {
			err = errf(http.StatusBadRequest, "the limit must be a number")
			break
		}
		_, err = s.call(r, "", s.createAlertRule, map[string]any{"metric": strings.TrimSpace(f("metric")),
			"op": f("op"), "threshold": threshold, "group": f("group")})
		msg = "Rule created."
	case "alert-rule-delete":
		_, err = s.call(r, "", s.deleteAlertRule, nil, "rule", f("rule"))
		msg = "Rule deleted."
	case "alert-clear":
		_, err = s.call(r, "operator"+roleForLimited, s.clearAlert, nil, "alert", f("alert"))
		msg = "Alert cleared."
	case "group-delete":
		_, err = s.call(r, "", s.deleteGroup, nil, "group", f("group"))
		msg = "Group deleted."
	case "channel-create":
		_, err = s.call(r, "", s.createChannel, map[string]any{"name": f("name")})
		msg = "Channel created."
	case "channel-delete":
		_, err = s.call(r, "", s.deleteChannel, nil, "channel", f("channel"))
		msg = "Channel deleted."
	case "channel-publish":
		body := map[string]any{"release_id": nil}
		if f("release_id") != "" {
			body["release_id"] = num("release_id")
		}
		if f("retries") != "" {
			body["retries"] = num("retries")
		}
		// tenant, none or a window; empty keeps what the channel has.
		if w := strings.TrimSpace(f("maintenance_window")); w != "" {
			body["maintenance_window"] = w
		}
		out, err = s.call(r, "", s.publishChannel, body, "channel", f("channel"))
		msg = "Published: " + field(out, "deployed_devices") + " devices get the release."
		if n := field(out, "left_out"); err == nil && n != "0" && n != "" {
			msg += " " + n + " on the channel are left out: the release is not made for their hardware."
		}
		if f("release_id") == "" {
			msg = "The channel has no release now."
		}
	case "device-token":
		out, err = s.call(r, "", s.rotateDeviceToken, nil, "cid", f("cid"))
		if err == nil {
			secret("New target token", "This is the device's new target token; the old one no longer works.",
				field(out, "target_token"), "")
			return
		}
	case "device-delete":
		_, err = s.call(r, "", s.deleteDevice, nil, "cid", f("cid"))
		msg = "Device deleted."
	case "device-rollback":
		_, err = s.call(r, "operator"+roleForLimited, s.rollbackDevice, nil, "cid", f("cid"))
		msg = "The previous release is deployed again."
	case "deploy":
		_, err = s.call(r, "operator"+roleForLimited, s.createDeployment, map[string]any{"controller_id": f("controller_id"),
			"release_id": num("release_id"), "type": f("type"), "retries": num("retries"),
			"log": f("log") == "true",
			// Empty: a deployment by hand waits for no window.
			"maintenance_window": strings.TrimSpace(f("maintenance_window"))})
		msg = "Deployment created."
	case "deployment-cancel":
		_, err = s.call(r, "operator"+roleForLimited, s.cancelDeployment, nil, "action", f("action"))
		msg = "Cancel requested."
	case "release-create":
		out, err = s.call(r, "", s.createRelease, map[string]any{"name": f("name"), "version": f("version")})
		back = home + "/releases"
		if err == nil {
			back += "/" + field(out, "id")
			msg = "Release created. Upload its files."
		}
	case "release-delete":
		del := r
		if f("force") == "true" {
			// The API takes it as a parameter of the address.
			del = r.Clone(r.Context())
			u := *r.URL
			u.RawQuery = "force=true"
			del.URL = &u
		}
		_, err = s.call(del, "", s.deleteRelease, nil, "release", f("release"))
		msg = "Release deleted."
		if err != nil {
			back = uiBack(r, "onerror", back)
		}
	case "cve-decide":
		// The findings that are ticked, each "id component"; or with
		// "every" all that the list shows with its search.
		body := map[string]any{"decision": f("decision"), "reason": f("reason")}
		if f("every") != "" {
			body["release"], body["q"], body["severity"] = num("release"), f("q"), f("severity")
			body["text"] = f("text")
		} else {
			findings := []map[string]string{}
			for _, v := range r.PostForm["finding"] {
				if id, component, ok := strings.Cut(v, " "); ok {
					findings = append(findings, map[string]string{"id": id, "component": component})
				}
			}
			if len(findings) == 0 {
				err = errf(http.StatusBadRequest, "tick the vulnerabilities the decision is about, or the box for all that are shown")
				break
			}
			body["findings"] = findings
		}
		var out any
		if out, err = s.call(r, "", s.decideCVEs, body); err == nil {
			done, _ := out.(map[string]any)
			msg = fmt.Sprintf("Decided for %v vulnerabilities.", done["vulnerabilities"])
			if f("decision") == "open" {
				msg = fmt.Sprintf("%v vulnerabilities are open again.", done["vulnerabilities"])
			}
		}
	case "sbom-delete":
		back = home + "/releases/" + url.PathEscape(f("release"))
		_, err = s.call(r, "", s.deleteSBOM, nil, "release", f("release"))
		msg = "SBOM removed."
	case "rollout-create":
		steps := []int{}
		for _, part := range splitList(f("steps")) {
			n, convErr := strconv.Atoi(strings.TrimSuffix(part, "%"))
			if convErr != nil {
				err = errf(http.StatusBadRequest, "steps must be numbers separated by commas")
			}
			steps = append(steps, n)
		}
		back = home + "/rollouts"
		if err == nil {
			success, errorPct := int(num("success_percent")), int(num("error_percent"))
			body := map[string]any{"name": f("name"), "release_id": num("release_id"),
				"type": f("type"), "filter": map[string]any{"tags": splitList(f("tags")), "channel": f("channel"), "group": f("group")}, "steps": steps,
				"success_percent": success, "error_percent": errorPct, "retries": num("retries")}
			if f("retry_wait_minutes") != "" {
				body["retry_wait_seconds"] = num("retry_wait_minutes") * 60
			}
			// Empty: the tenant's window.
			if w := strings.TrimSpace(f("maintenance_window")); w != "" {
				body["maintenance_window"] = w
			}
			// Conditions on metrics; the two numbers only with them.
			if text := strings.TrimSpace(f("metric_conditions")); text != "" {
				conditions, convErr := parseMetricConditions(text)
				if convErr != nil {
					err = convErr
				}
				body["metric_conditions"] = conditions
				body["metric_fail_percent"] = num("metric_fail_percent")
				if f("metric_wait_minutes") != "" {
					body["metric_wait_seconds"] = num("metric_wait_minutes") * 60
				}
			}
			// The form has the limit in hours; empty for none.
			if hours := strings.TrimSpace(f("step_timeout_hours")); hours != "" {
				h, convErr := strconv.ParseFloat(hours, 64)
				if convErr != nil || h <= 0 || h > 8760 {
					err = errf(http.StatusBadRequest, "the time limit for a step is a number of hours, at most 8760")
				}
				body["step_timeout_seconds"] = int(h * 3600)
			}
			if f("max_concurrent") != "" {
				body["max_concurrent"] = num("max_concurrent")
			}
			if err == nil {
				out, err = s.call(r, "operator"+roleForLimited, s.createRollout, body)
			}
		}
		if err == nil {
			back += "/" + field(out, "id")
			msg = "Rollout created. It starts when you start it."
			if n := field(out, "left_out"); n != "0" && n != "" {
				msg += " " + n + " devices of the filter are left out: the release is not made for their hardware."
			}
		}
	case "rollout-start":
		var body any
		msg = "Rollout started."
		if at := f("start_at"); at != "" {
			t, convErr := time.Parse("2006-01-02T15:04", at)
			if convErr != nil {
				err = errf(http.StatusBadRequest, "start time is not a date and time")
			}
			// The time is UTC as it stands. A browser that runs the
			// script takes it in its own time zone and says how far
			// that is from UTC at that time, in minutes, as JavaScript
			// counts them: UTC minus the local time.
			if off := f("tz_offset"); off != "" && err == nil {
				minutes, convErr := strconv.Atoi(off)
				if convErr != nil || minutes < -14*60 || minutes > 14*60 {
					err = errf(http.StatusBadRequest, "the time zone of the start time is not understood")
				}
				t = t.Add(time.Duration(minutes) * time.Minute)
			}
			body = map[string]any{"start_at": t}
			// Said as a span: it reads the same in every time zone.
			if wait := time.Until(t); wait >= time.Minute {
				msg = "Rollout scheduled: it starts in " + uiWait(wait) + "."
			}
		}
		if err == nil {
			out, err = s.call(r, "operator"+roleForLimited, s.startRollout, body, "rollout", f("rollout"))
			if field(out, "status") == "waiting_approval" {
				msg = "The start is asked for: an admin has to approve it."
			}
		}
	case "rollout-approve":
		out, err = s.call(r, "admin", s.approveRollout, map[string]any{"remark": f("remark")}, "rollout", f("rollout"))
		msg = "Rollout approved and started."
		if field(out, "status") == "scheduled" {
			msg = "Rollout approved: it starts at its time."
		}
	case "rollout-deny":
		_, err = s.call(r, "admin", s.denyRollout, map[string]any{"remark": f("remark")}, "rollout", f("rollout"))
		msg = "Rollout denied."
	case "rollout-pause":
		_, err = s.call(r, "operator"+roleForLimited, s.pauseRollout, nil, "rollout", f("rollout"))
		msg = "Rollout paused."
	case "rollout-resume":
		_, err = s.call(r, "operator"+roleForLimited, s.resumeRollout, nil, "rollout", f("rollout"))
		msg = "Rollout resumed."
	case "rollout-stop":
		_, err = s.call(r, "operator"+roleForLimited, s.stopRollout, nil, "rollout", f("rollout"))
		msg = "Rollout stopped."
	case "rollout-rollback":
		out, err = s.call(r, "operator"+roleForLimited, s.rollbackRollout, nil, "rollout", f("rollout"))
		msg = "Rolled back: " + field(out, "rolled_back_devices") + " devices get their previous release."
	case "rollout-again":
		out, err = s.call(r, "operator"+roleForLimited, s.againRollout, nil, "rollout", f("rollout"))
		msg = "A new rollout for the devices that do not have the release. It starts when you start it."
		if err == nil {
			back = home + "/rollouts/" + field(out, "id")
		}
	case "rollout-delete":
		_, err = s.call(r, "operator"+roleForLimited, s.deleteRollout, nil, "rollout", f("rollout"))
		msg = "Rollout deleted."
		if err == nil {
			back = home + "/rollouts"
		}
	case "tenant-edit":
		edit := map[string]any{}
		for _, name := range []string{"metrics_seconds", "metrics_keep_days"} {
			if f(name) != "" {
				edit[name] = num(name)
			}
		}
		maps.Copy(edit, map[string]any{"display_name": f("display_name"),
			"polling_seconds":    num("polling_seconds"),
			"auth_target_token":  f("auth_target_token") != "",
			"auth_gateway_token": f("auth_gateway_token") != "",
			"auth_certificate":   f("auth_certificate") != "",
			"auth_device_key":    f("auth_device_key") != "",
			"rollout_approval":   f("rollout_approval") != "",
			// An empty field takes the limit away.
			"max_concurrent_updates": nil,
			// An empty field takes the window away.
			"maintenance_window": strings.TrimSpace(f("maintenance_window"))})
		if f("max_concurrent_updates") != "" {
			edit["max_concurrent_updates"] = num("max_concurrent_updates")
		}
		// The box is on the form only where the server checks.
		if f("cve_check_shown") != "" {
			edit["cve_check"] = f("cve_check") != ""
		}
		_, err = s.call(r, "admin", s.patchTenant, edit)
	case "webhook-set":
		// Every box of the form is sent: none ticked is nothing posted.
		body := map[string]any{"url": f("url"), "events": append([]string{}, r.PostForm["events"]...)}
		// An empty field keeps the secret that is stored.
		if f("secret") != "" {
			body["secret"] = f("secret")
		}
		_, err = s.call(r, "admin", s.putAlertWebhook, body)
		msg = "Saved."
	case "webhook-test":
		_, err = s.call(r, "admin", s.testAlertWebhook, nil)
		msg = "A test message is on its way; if it does not get through, the audit log says so."
	case "tenant-login":
		body := map[string]any{"oidc_issuer": f("oidc_issuer"), "oidc_client_id": f("oidc_client_id")}
		if f("oidc_issuer") != "" {
			body["oidc_allow_unverified_email"] = f("oidc_allow_unverified_email") != ""
		}
		// An empty field keeps the secret that is stored.
		if f("oidc_client_secret") != "" {
			body["oidc_client_secret"] = f("oidc_client_secret")
		}
		_, err = s.call(r, "admin", s.patchTenant, body)
		msg = "Login settings saved."
	case "enrolment-accept":
		_, err = s.call(r, "", s.acceptEnrolmentByUser, nil, "enrolment", f("enrolment"))
		msg = "Key accepted."
	case "enrolment-reject":
		_, err = s.call(r, "", s.rejectEnrolmentByUser, nil, "enrolment", f("enrolment"))
		msg = "Key rejected."
	case "enrolment-delete":
		_, err = s.call(r, "", s.deleteEnrolment, nil, "enrolment", f("enrolment"))
		msg = "Key forgotten."
	case "enrolment-preauthorize":
		_, err = s.call(r, "", s.preauthorizeEnrolment, map[string]any{"controller_id": f("controller_id"),
			"public_key": f("public_key")})
		msg = "Key added."
	case "gateway-token":
		out, err = s.call(r, "admin", s.rotateGatewayToken, nil)
		if err == nil {
			secret("Gateway token", "This is the tenant's gateway token; an earlier one no longer works.",
				field(out, "gateway_token"), "SWUpdate: -g <token>. It is accepted once the setting is on.")
			return
		}
	case "token-create":
		out, err = s.call(r, "admin", s.createAPIToken, map[string]any{"name": f("name"), "role": f("role")})
		if err == nil {
			secret("API token created", "This is the token.", field(out, "token"),
				"Send it as: Authorization: Bearer <token>")
			return
		}
	case "token-delete":
		_, err = s.call(r, "admin", s.deleteAPIToken, nil, "token", f("token"))
		msg = "The token is deleted: a program that uses it is refused from now on."
	case "user-set":
		// Ticked: only the devices of the groups named, which may be none.
		person := map[string]any{"email": f("email"), "role": f("role")}
		if f("limited") != "" {
			person["groups"] = splitList(f("groups"))
		}
		_, err = s.call(r, "admin", s.createUser, person)
	case "user-delete":
		_, err = s.call(r, "admin", s.deleteUser, nil, "email", f("email"))
		msg = "Removed."
	case "ca-create":
		_, err = s.call(r, "admin", s.createCA, map[string]any{"pem": f("pem")})
		msg = "The authority is trusted now."
	case "logo-delete":
		err = s.setLogo(r, nil)
		msg = "The logo is removed; Bitstort's is shown."
	case "ca-delete":
		_, err = s.call(r, "admin", s.deleteCA, nil, "ca", f("ca"))
		msg = "Removed."
	default:
		err = store.ErrNotFound
	}
	uiRedirect(w, r, back, msg, err)
}

// uiUploadTo takes a file from a form of the release page and gives it
// to store. The form sends the CSRF token first and the file after it,
// so the file is streamed and never held in memory.
func (s *Server) uiUploadTo(w http.ResponseWriter, r *http.Request,
	store func(r *http.Request, filename string, body io.Reader) (string, error)) {
	back := "/ui/t/" + url.PathEscape(r.PathValue("tenant")) + "/releases/" + url.PathEscape(r.PathValue("release"))
	mr, err := r.MultipartReader()
	if err != nil {
		uiRedirect(w, r, back, "", errf(http.StatusBadRequest, "not a file upload"))
		return
	}
	token := ""
	for {
		part, err := mr.NextPart()
		if err != nil {
			uiRedirect(w, r, back, "", errf(http.StatusBadRequest, "no file was sent"))
			return
		}
		switch part.FormName() {
		case "csrf":
			raw, _ := io.ReadAll(io.LimitReader(part, 256))
			token = string(raw)
		case "file":
			r2 := r.Clone(r.Context())
			r2.Header.Set("X-CSRF-Token", token)
			msg, err := store(r2, part.FileName(), part)
			uiRedirect(w, r, back, msg, err)
			return
		}
	}
}

func (s *Server) uiUpload(w http.ResponseWriter, r *http.Request) {
	s.uiUploadTo(w, r, func(r *http.Request, filename string, body io.Reader) (string, error) {
		_, err := s.upload(r, filename, body)
		return "File uploaded.", err
	})
}

// uiUploadSBOM takes the SBOM of a release from the release page's form.
func (s *Server) uiUploadSBOM(w http.ResponseWriter, r *http.Request) {
	s.uiUploadTo(w, r, func(r *http.Request, filename string, body io.Reader) (string, error) {
		out, err := s.storeSBOM(r, filename, body)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("SBOM read: %v packages.", out["packages"]), nil
	})
}

// uiSpan shows a number of seconds as a time span: "36 hours", "3 days".
func uiSpan(v any) string {
	secs, ok := v.(float64)
	if !ok || secs <= 0 {
		return ""
	}
	unit := func(n float64, name string) string {
		text := strconv.FormatFloat(n, 'f', -1, 64)
		if n != 1 {
			name += "s"
		}
		return text + " " + name
	}
	switch {
	case secs >= 172800 && math.Mod(secs, 86400) == 0:
		return unit(secs/86400, "day")
	case secs >= 3600:
		return unit(math.Round(secs/360)/10, "hour")
	}
	return unit(math.Round(secs/6)/10, "minute")
}
