// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"bitstort/internal/version"
)

// The load of the server: how many requests it answers and how fast, how
// busy the machine and the database are, how much room is left. It is
// for the provider, who runs the server and decides when it needs a
// bigger machine; a tenant sees nothing of it.
//
// The figures on requests are counted in the server itself, second by
// second for the last five minutes. They start at zero with the server.

const (
	loadSeconds = 300
	// slowRequest: an answer that takes longer than this counts as slow.
	slowRequest = time.Second
)

// Kinds of requests.
const (
	kindDevice   = iota // a device polls or reports (DDI)
	kindConnect         // a device connects (native protocol)
	kindDownload        // a device downloads a file
	kindAPI             // the management API
	kindUI              // the web UI
	kindOther
	kinds
)

var kindNames = [kinds]string{"device", "connect", "download", "api", "ui", "other"}

// requestKind says what a request is, from its path.
func requestKind(path string) int {
	switch {
	case strings.HasPrefix(path, "/api/"):
		return kindAPI
	case strings.HasPrefix(path, "/ui/"), strings.HasPrefix(path, "/auth/"):
		return kindUI
	case strings.Contains(path, "/controller/v1/"):
		if strings.Contains(path, "/softwaremodules/") {
			return kindDownload
		}
		return kindDevice
	case strings.Contains(path, "/device/v1/"):
		return kindConnect
	}
	return kindOther
}

// loadSecond is what happened in one second.
type loadSecond struct {
	at       int64 // Unix time
	requests [kinds]int64
	// Of the requests that are timed: all but downloads and
	// connections, which last as long as the device needs.
	timed, slow int64
	time, max   time.Duration
	failed      int64         // answered with a server error
	bytes       int64         // sent in downloads
	dbWait      time.Duration // time requests waited for a database connection
}

type loadStats struct {
	started time.Time

	mu      sync.Mutex
	seconds [loadSeconds]loadSecond
	total   [kinds]int64
	bytes   int64
	// lastWait is the time the database pool had spent handing out
	// connections when it was last looked at.
	lastWait time.Duration

	inFlight  atomic.Int64
	downloads atomic.Int64
}

// second is the entry of the given time, emptied if it still holds an
// older second. The caller holds the lock.
func (l *loadStats) second(now int64) *loadSecond {
	s := &l.seconds[now%loadSeconds]
	if s.at != now {
		*s = loadSecond{at: now}
	}
	return s
}

// countingWriter notes the status and the size of an answer.
type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *countingWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// ReadFrom keeps the fast way of sending a file that the server has.
func (w *countingWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := io.Copy(w.ResponseWriter, r)
	w.bytes += n
	return n, err
}

func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// count wraps the server's handler and counts what goes through it.
func (s *Server) count(next http.Handler) http.Handler {
	l := &s.load
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := requestKind(r.URL.Path)
		if kind == kindConnect {
			// The connection of a device stays open for hours and is
			// taken over as a WebSocket: it is counted, not wrapped.
			l.mu.Lock()
			l.second(time.Now().Unix()).requests[kind]++
			l.total[kind]++
			l.mu.Unlock()
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		l.inFlight.Add(1)
		if kind == kindDownload {
			l.downloads.Add(1)
		}
		cw := &countingWriter{ResponseWriter: w}
		defer func() {
			l.inFlight.Add(-1)
			if kind == kindDownload {
				l.downloads.Add(-1)
			}
			took := time.Since(start)
			waited := s.Store.Pool.Stat().AcquireDuration()
			l.mu.Lock()
			defer l.mu.Unlock()
			sec := l.second(time.Now().Unix())
			sec.requests[kind]++
			l.total[kind]++
			if cw.status >= 500 {
				sec.failed++
			}
			if kind == kindDownload {
				sec.bytes += cw.bytes
				l.bytes += cw.bytes
			} else {
				sec.timed++
				sec.time += took
				sec.max = max(sec.max, took)
				if took > slowRequest {
					sec.slow++
				}
			}
			if waited > l.lastWait {
				sec.dbWait += waited - l.lastWait
			}
			l.lastWait = waited
		}()
		next.ServeHTTP(cw, r)
	})
}

// loadWindow sums the last n seconds.
type loadWindow struct {
	Seconds       int              `json:"seconds"`
	Requests      int64            `json:"requests"`
	PerSecond     float64          `json:"requests_per_second"`
	ByKind        map[string]int64 `json:"by_kind"`
	AverageMillis float64          `json:"average_ms"`
	MaxMillis     float64          `json:"max_ms"`
	Slow          int64            `json:"slow"`
	Failed        int64            `json:"failed"`
	DownloadBytes int64            `json:"download_bytes"`
	// DBWaitMillis: how long a request waited for a connection to the
	// database, on average.
	DBWaitMillis float64 `json:"database_wait_ms"`
	timed        int64
}

func (l *loadStats) window(n int) loadWindow {
	w := loadWindow{Seconds: n, ByKind: map[string]int64{}}
	now := time.Now().Unix()
	var spent, longest, waited time.Duration
	l.mu.Lock()
	for i := range l.seconds {
		s := &l.seconds[i]
		if s.at <= now-int64(n) || s.at > now {
			continue
		}
		for k, c := range s.requests {
			w.Requests += c
			w.ByKind[kindNames[k]] += c
		}
		w.timed += s.timed
		spent += s.time
		longest = max(longest, s.max)
		w.Slow += s.slow
		w.Failed += s.failed
		w.DownloadBytes += s.bytes
		waited += s.dbWait
	}
	l.mu.Unlock()
	// A server that has just started has not seen the whole window.
	seen := min(float64(n), max(time.Since(l.started).Seconds(), 1))
	w.PerSecond = float64(w.Requests) / seen
	if w.timed > 0 {
		w.AverageMillis = float64(spent.Microseconds()) / 1000 / float64(w.timed)
	}
	w.MaxMillis = float64(longest.Microseconds()) / 1000
	if w.Requests > 0 {
		w.DBWaitMillis = float64(waited.Microseconds()) / 1000 / float64(w.Requests)
	}
	return w
}

// serverLoad collects the figures and says what in them is a sign of a
// server that has too much to do.
func (s *Server) serverLoad(ctx context.Context) (map[string]any, error) {
	l := &s.load
	minute, five := l.window(60), l.window(loadSeconds)
	warnings := []string{}
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }

	host := map[string]any{"cpus": runtime.NumCPU()}
	if load, ok := hostLoad(); ok {
		host["load1"], host["load5"], host["load15"] = load[0], load[1], load[2]
		// The five minutes say more than a moment.
		if cpus := float64(runtime.NumCPU()); load[1] >= cpus {
			warn("The machine is busy: a load of %.1f over five minutes on %d CPUs.", load[1], runtime.NumCPU())
		}
	}
	if total, available, ok := hostMemory(); ok {
		host["memory_bytes"], host["memory_available_bytes"] = total, available
		if available < total/10 {
			warn("Memory is short: %s of %s are left.", uiBytes(float64(available)), uiBytes(float64(total)))
		}
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	pool := s.Store.Pool.Stat()
	database := map[string]any{"connections": pool.AcquiredConns(), "connections_max": pool.MaxConns()}
	devices := map[string]any{}
	updates := map[string]any{"limit": s.Cfg.MaxConcurrentUpdates}
	storage := map[string]any{}
	var check map[string]any
	err := s.Store.InProvider(ctx, func(tx pgx.Tx) error {
		var tenants, total, online, underWayNow, waitingNow, dbSize, artifacts int64
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM tenants),
			(SELECT count(*) FROM devices),
			(SELECT count(*) FROM devices d JOIN tenants t ON t.id = d.tenant_id
				WHERE d.last_poll >= now() - make_interval(secs => 2 * t.polling_seconds)),
			(SELECT count(*) FROM actions WHERE `+underWay+`),
			(SELECT count(*) FROM actions WHERE `+waitsForPlace+`),
			pg_database_size(current_database()),
			(SELECT coalesce(sum(size), 0) FROM (SELECT DISTINCT tenant_id, sha256, size FROM artifacts) a)`).
			Scan(&tenants, &total, &online, &underWayNow, &waitingNow, &dbSize, &artifacts); err != nil {
			return err
		}
		devices["tenants"], devices["total"], devices["online"] = tenants, total, online
		updates["under_way"], updates["waiting"] = underWayNow, waitingNow
		database["size_bytes"], storage["artifact_bytes"] = dbSize, artifacts
		var err error
		check, err = s.cveState(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.hub.mu.Lock()
	devices["connected"] = len(s.hub.conns)
	s.hub.mu.Unlock()
	if total, free, ok := diskSpace(s.Cfg.DataDir); ok {
		storage["disk_bytes"], storage["disk_free_bytes"] = total, free
		if free < total/10 {
			warn("The disk for the uploaded files is nearly full: %s of %s are free.",
				uiBytes(float64(free)), uiBytes(float64(total)))
		}
	}

	if five.timed >= 20 && five.Slow*20 > five.timed {
		warn("Answers are slow: %d of %d requests in the last five minutes took longer than a second.",
			five.Slow, five.timed)
	}
	if five.Failed > 0 {
		warn("%d requests in the last five minutes ended with an error of the server; its log says why.", five.Failed)
	}
	// With a connection free a request gets it in a millisecond or two;
	// a wait of tens of milliseconds means all were in use.
	if five.Requests >= 20 && five.DBWaitMillis > 20 {
		warn("Requests waited %.0f ms on average for a connection to the database in the last five minutes: the database is the narrow place.",
			five.DBWaitMillis)
	}
	database["wait_ms"] = five.DBWaitMillis

	return map[string]any{
		"version":        version.String(),
		"started_at":     l.started,
		"uptime_seconds": int64(time.Since(l.started).Seconds()),
		"host":           host,
		"process":        map[string]any{"goroutines": runtime.NumGoroutine(), "memory_bytes": mem.Sys},
		"requests": map[string]any{"in_flight": max(l.inFlight.Load()-1, 0), "last_minute": minute,
			"last_5_minutes": five},
		"downloads": map[string]any{"now": l.downloads.Load(),
			"bytes_per_second": float64(minute.DownloadBytes) / float64(minute.Seconds)},
		"devices":  devices,
		"updates":  updates,
		"database": database,
		"storage":  storage,
		// The check of releases for vulnerabilities: off, or how far it is.
		"cve_check": check,
		// What speaks for a server with too much to do; empty when
		// nothing does.
		"warnings": warnings,
	}, nil
}

// getServerLoad answers the provider with the load of the server.
func (s *Server) getServerLoad(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticateCaller(r)
	if err == nil && !c.isProvider() {
		err = errf(http.StatusForbidden, "only the provider may read this")
	}
	var out map[string]any
	if err == nil {
		out, err = s.serverLoad(r.Context())
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// prometheusLoad adds the load of the server to the export.
func (s *Server) prometheusLoad(b *strings.Builder) {
	l := &s.load
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
	}
	l.mu.Lock()
	total, sent := l.total, l.bytes
	l.mu.Unlock()
	fmt.Fprint(b, "# HELP bitstort_requests_total Requests answered since the server started, by kind.\n"+
		"# TYPE bitstort_requests_total counter\n")
	for k, n := range total {
		fmt.Fprintf(b, "bitstort_requests_total{kind=\"%s\"} %d\n", kindNames[k], n)
	}
	fmt.Fprintf(b, "# HELP bitstort_download_bytes_total Bytes sent in downloads since the server started.\n"+
		"# TYPE bitstort_download_bytes_total counter\nbitstort_download_bytes_total %d\n", sent)
	five := l.window(loadSeconds)
	gauge("bitstort_requests_in_flight", "Requests being answered now.", float64(max(l.inFlight.Load()-1, 0)))
	gauge("bitstort_request_average_seconds", "Average time of an answer in the last five minutes, without downloads.", five.AverageMillis/1000)
	gauge("bitstort_requests_slow", "Requests of the last five minutes that took longer than a second.", float64(five.Slow))
	gauge("bitstort_requests_failed", "Requests of the last five minutes that ended with an error of the server.", float64(five.Failed))
	gauge("bitstort_database_wait_seconds", "Average time a request waited for a database connection in the last five minutes.", five.DBWaitMillis/1000)
	gauge("bitstort_downloads", "Downloads under way now.", float64(l.downloads.Load()))
	s.hub.mu.Lock()
	connected := len(s.hub.conns)
	s.hub.mu.Unlock()
	gauge("bitstort_devices_connected", "Devices connected over the native protocol.", float64(connected))
	pool := s.Store.Pool.Stat()
	gauge("bitstort_database_connections", "Database connections in use.", float64(pool.AcquiredConns()))
	gauge("bitstort_database_connections_max", "Database connections the server may open.", float64(pool.MaxConns()))
	gauge("bitstort_host_cpus", "CPUs of the machine.", float64(runtime.NumCPU()))
	if load, ok := hostLoad(); ok {
		gauge("bitstort_host_load1", "Load average of the machine over one minute.", load[0])
		gauge("bitstort_host_load5", "Load average of the machine over five minutes.", load[1])
	}
	if total, available, ok := hostMemory(); ok {
		gauge("bitstort_host_memory_bytes", "Memory of the machine.", float64(total))
		gauge("bitstort_host_memory_available_bytes", "Memory of the machine that programs can still get.", float64(available))
	}
	if total, free, ok := diskSpace(s.Cfg.DataDir); ok {
		gauge("bitstort_disk_bytes", "Size of the disk for the uploaded files.", float64(total))
		gauge("bitstort_disk_free_bytes", "Free space on the disk for the uploaded files.", float64(free))
	}
}
