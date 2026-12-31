// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Loadsim plays many devices against a Bitstort server, to see how the
// server and its web UI behave with a large fleet. The devices speak DDI
// with the tenant's gateway token, so they register themselves at their
// first poll: use a tenant made for the test.
//
//	LOADSIM_GATEWAY_TOKEN=... loadsim -url https://bitstort.example.com \
//	    -tenant loadtest -devices 10000 -poll 60s -duration 10m
//
// Each device polls, sends its attributes when asked, and when it is given
// a deployment it downloads the files (and throws them away), waits as if
// it installed, and reports success or failure. The tool prints how many
// requests it made, how long the answers took, and how many downloads ran
// at the same time.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var (
	baseURL   = flag.String("url", "http://127.0.0.1:8080", "address of the server")
	tenant    = flag.String("tenant", "loadtest", "tenant the devices belong to")
	devices   = flag.Int("devices", 1000, "number of devices")
	first     = flag.Int("first", 0, "number of the first device")
	prefix    = flag.String("prefix", "sim-", "start of the device names")
	poll      = flag.Duration("poll", time.Minute, "time between two polls of a device")
	ramp      = flag.Duration("ramp", 0, "time over which the devices start (default: one poll time)")
	duration  = flag.Duration("duration", 5*time.Minute, "how long to run")
	install   = flag.Duration("install", 5*time.Second, "time a device takes to install")
	failPct   = flag.Float64("fail", 0, "percent of the installations that fail")
	bps       = flag.Int("bps", 0, "download speed of one device in bytes per second (0: as fast as it goes)")
	keepAlive = flag.Bool("keepalive", false, "keep connections open between polls (a device does not)")
	insecure  = flag.Bool("insecure", false, "do not check the server's certificate")
	report    = flag.Duration("report", 10*time.Second, "time between two lines of figures")
)

var hardware = []string{"gateway-a", "gateway-b", "panel-7", "panel-10", "sensor-hub"}

// stat collects the answers of one kind of request.
type stat struct {
	sync.Mutex
	times  []float32 // milliseconds
	errors int
	codes  map[int]int
	why    map[string]int // what went wrong, without the address
}

var (
	kinds = []string{"poll", "attributes", "deployment", "feedback", "download"}
	stats = map[string]*stat{}

	requests    atomic.Int64
	failures    atomic.Int64
	downloading atomic.Int64
	peak        atomic.Int64
	bytesRead   atomic.Int64
	installed   atomic.Int64
	failed      atomic.Int64
	token       string
	client      *http.Client
)

func note(kind string, start time.Time, code int, err error) {
	s := stats[kind]
	requests.Add(1)
	s.Lock()
	defer s.Unlock()
	if err != nil || code >= 400 {
		s.errors++
		s.codes[code]++
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			var oe *net.OpError
			if errors.As(err, &oe) {
				err = fmt.Errorf("%s: %w", oe.Op, oe.Err)
			}
			s.why[err.Error()]++
		}
		failures.Add(1)
		return
	}
	s.times = append(s.times, float32(time.Since(start).Microseconds())/1000)
}

// call makes one request with a JSON answer.
func call(ctx context.Context, kind, method, url string, body, into any) error {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "GatewayToken "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			note(kind, start, 0, err)
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	note(kind, start, resp.StatusCode, err)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%s: %s", kind, resp.Status)
	}
	if into != nil && len(raw) > 0 {
		return json.Unmarshal(raw, into)
	}
	return nil
}

// download reads one file and throws it away, at the speed of the device.
func download(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	n := downloading.Add(1)
	defer downloading.Add(-1)
	for {
		p := peak.Load()
		if n <= p || peak.CompareAndSwap(p, n) {
			break
		}
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			note("download", start, 0, err)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		note("download", start, resp.StatusCode, nil)
		return fmt.Errorf("download: %s", resp.Status)
	}
	buf := make([]byte, 32*1024)
	var got int64
	for {
		k, err := resp.Body.Read(buf)
		got += int64(k)
		bytesRead.Add(int64(k))
		if err == io.EOF {
			break
		}
		if err != nil {
			if ctx.Err() == nil {
				note("download", start, 0, err)
			}
			return err
		}
		if *bps > 0 {
			// Sleep until the bytes so far fit the speed.
			due := time.Duration(float64(got) / float64(*bps) * float64(time.Second))
			if wait := due - time.Since(start); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
	}
	note("download", start, resp.StatusCode, nil)
	return nil
}

type links map[string]struct {
	Href string `json:"href"`
}

func feedback(execution, finished string, cnt, of int, detail string) map[string]any {
	return map[string]any{"status": map[string]any{
		"execution": execution,
		"result": map[string]any{
			"finished": finished,
			"progress": map[string]int{"cnt": cnt, "of": of},
		},
		"details": []string{detail},
	}}
}

func deploy(ctx context.Context, url string) {
	var d struct {
		ID         string `json:"id"`
		Deployment struct {
			Chunks []struct {
				Artifacts []struct {
					Filename string `json:"filename"`
					Links    links  `json:"_links"`
				} `json:"artifacts"`
			} `json:"chunks"`
		} `json:"deployment"`
	}
	if call(ctx, "deployment", "GET", url, nil, &d) != nil {
		return
	}
	fb := url + "/feedback"
	if call(ctx, "feedback", "POST", fb, feedback("proceeding", "none", 0, 100, "Download starts."), nil) != nil {
		return
	}
	ok := true
	for _, c := range d.Deployment.Chunks {
		for _, a := range c.Artifacts {
			if len(a.Filename) > 4 && a.Filename[len(a.Filename)-4:] == ".zck" {
				continue
			}
			href := a.Links["download"].Href
			if href == "" {
				href = a.Links["download-http"].Href
			}
			if download(ctx, href) != nil {
				ok = false
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	if ok {
		call(ctx, "feedback", "POST", fb, feedback("proceeding", "none", 50, 100, "Installing."), nil)
		select {
		case <-time.After(*install):
		case <-ctx.Done():
			return
		}
		ok = rand.Float64()*100 >= *failPct
	}
	if ok {
		if call(ctx, "feedback", "POST", fb, feedback("closed", "success", 100, 100, "Installed."), nil) == nil {
			installed.Add(1)
		}
	} else {
		if call(ctx, "feedback", "POST", fb, feedback("closed", "failure", 0, 100, "Installation failed."), nil) == nil {
			failed.Add(1)
		}
	}
}

func device(ctx context.Context, n int) {
	name := fmt.Sprintf("%s%06d", *prefix, n)
	base := fmt.Sprintf("%s/%s/controller/v1/%s", *baseURL, *tenant, name)
	select {
	case <-time.After(time.Duration(rand.Float64() * float64(*ramp))):
	case <-ctx.Done():
		return
	}
	for ctx.Err() == nil {
		var p struct {
			Links links `json:"_links"`
		}
		if call(ctx, "poll", "GET", base, nil, &p) == nil {
			if l, ok := p.Links["configData"]; ok {
				call(ctx, "attributes", "PUT", l.Href, map[string]any{"mode": "merge", "data": map[string]string{
					"hardware":      hardware[n%len(hardware)],
					"SERIAL_NUMBER": fmt.Sprintf("SN%08d", n),
					"mac-address":   fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", n>>24&255, n>>16&255, n>>8&255, n&255),
				}}, nil)
			}
			if l, ok := p.Links["deploymentBase"]; ok {
				deploy(ctx, l.Href)
			}
		}
		wait := time.Duration(float64(*poll) * (0.9 + 0.2*rand.Float64()))
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
}

func percentile(sorted []float32, p float64) float32 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(float64(len(sorted)-1)*p)]
}

func main() {
	flag.Parse()
	token = os.Getenv("LOADSIM_GATEWAY_TOKEN")
	if token == "" {
		log.Fatal("LOADSIM_GATEWAY_TOKEN is not set")
	}
	if *ramp == 0 {
		*ramp = *poll
	}
	for _, k := range kinds {
		stats[k] = &stat{codes: map[int]int{}, why: map[string]int{}}
	}
	client = &http.Client{Transport: &http.Transport{
		DisableKeepAlives:   !*keepAlive,
		MaxIdleConnsPerHost: *devices,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: *insecure},
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < *devices; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			device(ctx, *first+i)
		}()
	}

	start := time.Now()
	go func() {
		t := time.NewTicker(*report)
		defer t.Stop()
		var lastReq, lastBytes int64
		for {
			select {
			case <-t.C:
			case <-ctx.Done():
				return
			}
			r, b := requests.Load(), bytesRead.Load()
			fmt.Printf("%6.0fs  %7.1f req/s  errors %d  downloads now %d (most %d)  %7.2f MiB/s  installed %d  failed %d\n",
				time.Since(start).Seconds(), float64(r-lastReq)/report.Seconds(), failures.Load(),
				downloading.Load(), peak.Load(), float64(b-lastBytes)/report.Seconds()/(1<<20),
				installed.Load(), failed.Load())
			lastReq, lastBytes = r, b
		}
	}()
	wg.Wait()

	fmt.Printf("\n%d devices, %s, poll every %s\n", *devices, time.Since(start).Round(time.Second), *poll)
	fmt.Printf("%-11s %9s %7s %9s %9s %9s %9s\n", "request", "answers", "errors", "p50 ms", "p95 ms", "p99 ms", "max ms")
	for _, k := range kinds {
		s := stats[k]
		sort.Slice(s.times, func(i, j int) bool { return s.times[i] < s.times[j] })
		fmt.Printf("%-11s %9d %7d %9.1f %9.1f %9.1f %9.1f", k, len(s.times), s.errors,
			percentile(s.times, 0.5), percentile(s.times, 0.95), percentile(s.times, 0.99), percentile(s.times, 1))
		if len(s.codes) > 0 {
			fmt.Printf("   errors by status (0: no answer): %v", s.codes)
		}
		fmt.Println()
		for w, n := range s.why {
			fmt.Printf("%11s %9d times: %s\n", "", n, w)
		}
	}
	fmt.Printf("downloaded %.1f MiB, at most %d downloads at the same time; installed %d, failed %d\n",
		float64(bytesRead.Load())/(1<<20), peak.Load(), installed.Load(), failed.Load())
}
