// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The charts of the user interface are drawn here, as SVG in the page:
// the pages draw nothing by script. The colours come from the style sheet.

// uiChart is one metric of a device as the page shows it.
type uiChart struct {
	Name                  string
	Latest, Min, Avg, Max string
	Points                int
	SVG                   template.HTML
}

func metricNumber(v float64) string {
	a := math.Abs(v)
	switch {
	case a >= 1e9 || (a != 0 && a < 0.001):
		return strconv.FormatFloat(v, 'g', 3, 64)
	case a >= 100:
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	s := strconv.FormatFloat(v, 'f', 2, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}

// metricCharts makes a chart for every metric, in the order of the names.
func metricCharts(dm *deviceMetrics) []uiChart {
	latest := map[string]float64{}
	_ = json.Unmarshal(dm.Latest, &latest)
	names := make([]string, 0, len(dm.Series))
	for name := range dm.Series {
		names = append(names, name)
	}
	sort.Strings(names)
	// Two points further apart than this are not joined by a line: the
	// device was silent in between.
	gap := 2.5 * 3600
	if dm.Resolution == "sample" && dm.Interval > 0 {
		gap = 2.5 * float64(dm.Interval)
	}
	out := []uiChart{}
	for _, name := range names {
		pts := dm.Series[name]
		c := uiChart{Name: name, Points: len(pts), Latest: "—"}
		if v, ok := latest[name]; ok {
			c.Latest = metricNumber(v)
		}
		lo, hi, sum := math.Inf(1), math.Inf(-1), 0.0
		for _, p := range pts {
			l, h := p.Value, p.Value
			if p.Min != nil && p.Max != nil {
				l, h = *p.Min, *p.Max
			}
			lo, hi, sum = math.Min(lo, l), math.Max(hi, h), sum+p.Value
		}
		c.Min, c.Avg, c.Max = metricNumber(lo), metricNumber(sum/float64(len(pts))), metricNumber(hi)
		c.SVG = chartSVG(name, pts, dm.From, dm.To, lo, hi, gap)
		out = append(out, c)
	}
	return out
}

func chartSVG(name string, pts []metricPoint, from, to time.Time, lo, hi, gap float64) template.HTML {
	const w, h, left, right, top, bottom = 640.0, 180.0, 56.0, 10.0, 10.0, 24.0
	if hi == lo {
		lo, hi = lo-1, hi+1
	} else {
		pad := (hi - lo) * 0.08
		lo, hi = lo-pad, hi+pad
	}
	span := to.Sub(from).Seconds()
	x := func(t time.Time) float64 {
		f := t.Sub(from).Seconds() / span
		return left + math.Max(0, math.Min(1, f))*(w-left-right)
	}
	y := func(v float64) float64 { return top + (hi-v)/(hi-lo)*(h-top-bottom) }
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %g %g" role="img" aria-label="%s from %s to %s">`,
		w, h, template.HTMLEscapeString(name), from.UTC().Format("2006-01-02 15:04"), to.UTC().Format("2006-01-02 15:04"))
	for i := 0; i <= 2; i++ {
		v := lo + (hi-lo)*float64(i)/2
		fmt.Fprintf(&b, `<line class="grid" x1="%g" x2="%g" y1="%.1f" y2="%.1f"/>`, left, w-right, y(v), y(v))
		fmt.Fprintf(&b, `<text class="tick" x="%g" y="%.1f" text-anchor="end">%s</text>`, left-6, y(v)+4, metricNumber(v))
	}
	layout := "15:04"
	switch {
	case span > 72*3600:
		layout = "Jan 2"
	case span > 12*3600:
		layout = "Jan 2 15:04"
	}
	fmt.Fprintf(&b, `<text class="tick" x="%g" y="%g">%s</text>`, left, h-6, from.UTC().Format(layout))
	fmt.Fprintf(&b, `<text class="tick" x="%g" y="%g" text-anchor="end">%s</text>`, w-right, h-6, to.UTC().Format(layout))

	// The points in runs without a gap.
	var runs [][]metricPoint
	for i, p := range pts {
		if i == 0 || p.At.Sub(pts[i-1].At).Seconds() > gap {
			runs = append(runs, nil)
		}
		runs[len(runs)-1] = append(runs[len(runs)-1], p)
	}
	for _, run := range runs {
		if run[0].Min != nil && len(run) > 1 {
			// Between the smallest and the largest value of each hour.
			b.WriteString(`<polygon class="band" points="`)
			for _, p := range run {
				fmt.Fprintf(&b, "%.1f,%.1f ", x(p.At), y(*p.Max))
			}
			for i := len(run) - 1; i >= 0; i-- {
				fmt.Fprintf(&b, "%.1f,%.1f ", x(run[i].At), y(*run[i].Min))
			}
			b.WriteString(`"/>`)
		}
		if len(run) == 1 {
			fmt.Fprintf(&b, `<circle class="dot" cx="%.1f" cy="%.1f" r="2.5"/>`, x(run[0].At), y(run[0].Value))
			continue
		}
		b.WriteString(`<polyline class="line" points="`)
		for _, p := range run {
			fmt.Fprintf(&b, "%.1f,%.1f ", x(p.At), y(p.Value))
		}
		b.WriteString(`"/>`)
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}
