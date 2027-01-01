// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package cve says which known vulnerabilities apply to a version of a
// piece of software: it reads what the National Vulnerability Database
// (NVD) answers about a product and compares versions against the
// ranges named there.
//
// The database is asked by product, not by version, and the comparing
// is done here. Its own query by version answers only for versions it
// has catalogued, and says nothing, as if there were none, for any
// other: a new release of a software would look clean.
package cve

import (
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode"
)

// Product is what a CPE name says of a piece of software. Vendor is "*"
// where the document that named it does not know one.
type Product struct {
	Vendor, Name, Version string
}

// Key is how a product is named to the database and in the cache: the
// vendor and the name, without the version.
func (p Product) Key() string { return p.Vendor + ":" + p.Name }

// ParseCPE reads a CPE 2.3 name (cpe:2.3:part:vendor:product:version:…)
// or an older one (cpe:/a:vendor:product:version). ok is false for a
// name without a product.
func ParseCPE(cpe string) (p Product, ok bool) {
	var fields []string
	switch {
	case strings.HasPrefix(cpe, "cpe:2.3:"):
		fields = splitCPE(cpe[len("cpe:2.3:"):])
	case strings.HasPrefix(cpe, "cpe:/"):
		fields = strings.Split(cpe[len("cpe:/"):], ":")
	default:
		return p, false
	}
	// part, vendor, product, version
	for len(fields) < 4 {
		fields = append(fields, "*")
	}
	p.Vendor, p.Name, p.Version = clean(fields[1]), clean(fields[2]), clean(fields[3])
	if p.Vendor == "" || p.Vendor == "-" {
		p.Vendor = "*"
	}
	if p.Name == "" || p.Name == "*" || p.Name == "-" || strings.ContainsAny(p.Name+p.Vendor, "? \t\n") {
		return p, false
	}
	if p.Version == "*" || p.Version == "-" {
		p.Version = ""
	}
	return p, true
}

// splitCPE splits at the colons that are not escaped.
func splitCPE(s string) []string {
	var out []string
	var field strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			field.WriteByte(s[i])
		case s[i] == ':':
			out = append(out, field.String())
			field.Reset()
		default:
			field.WriteByte(s[i])
		}
	}
	return append(out, field.String())
}

func clean(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Range is one statement of the database: these versions of the product
// are vulnerable. Version is an exact version, or empty for a range or
// for all versions.
type Range struct {
	Vendor         string `json:"vendor"`
	Version        string `json:"version,omitempty"`
	StartIncluding string `json:"si,omitempty"`
	StartExcluding string `json:"se,omitempty"`
	EndIncluding   string `json:"ei,omitempty"`
	EndExcluding   string `json:"ee,omitempty"`
}

// Holds says whether the range is about this product in this version. A
// product whose vendor is not known is taken for that of any vendor. A
// version that is not known is in no range.
func (r Range) Holds(p Product) bool {
	if p.Vendor != "*" && r.Vendor != "*" && p.Vendor != r.Vendor {
		return false
	}
	if p.Version == "" {
		return false
	}
	if r.Version != "" {
		return Compare(p.Version, r.Version) == 0
	}
	if r.StartIncluding != "" && Compare(p.Version, r.StartIncluding) < 0 {
		return false
	}
	if r.StartExcluding != "" && Compare(p.Version, r.StartExcluding) <= 0 {
		return false
	}
	if r.EndIncluding != "" && Compare(p.Version, r.EndIncluding) > 0 {
		return false
	}
	if r.EndExcluding != "" && Compare(p.Version, r.EndExcluding) >= 0 {
		return false
	}
	return true
}

// Entry is one vulnerability of a product.
type Entry struct {
	ID string
	// Severity is CRITICAL, HIGH, MEDIUM, LOW or empty; Score is the
	// CVSS base score it comes from, 0 without one.
	Severity  string
	Score     float64
	Summary   string
	Published time.Time
	Modified  time.Time
	// Rejected: the database withdrew the entry.
	Rejected bool
	Ranges   []Range
}

// Affects says whether any range of the entry holds for the product.
func (e Entry) Affects(p Product) bool {
	for _, r := range e.Ranges {
		if r.Holds(p) {
			return true
		}
	}
	return false
}

// before are the words that make a version an earlier one than the same
// without them: 1.0rc1 comes before 1.0.
var before = map[string]bool{"rc": true, "alpha": true, "beta": true, "pre": true, "dev": true}

// tokens cuts a version into its numbers and its words.
func tokens(v string) []string {
	var out []string
	v = strings.ToLower(v)
	for i := 0; i < len(v); {
		r := rune(v[i])
		switch {
		case unicode.IsDigit(r):
			j := i
			for j < len(v) && unicode.IsDigit(rune(v[j])) {
				j++
			}
			out = append(out, v[i:j])
			i = j
		case unicode.IsLetter(r):
			j := i
			for j < len(v) && unicode.IsLetter(rune(v[j])) {
				j++
			}
			out = append(out, v[i:j])
			i = j
		default:
			i++
		}
	}
	return out
}

func isNumber(t string) bool { return t != "" && t[0] >= '0' && t[0] <= '9' }

// Compare says whether version a is older (-1), the same (0) or newer
// (1) than b. Versions are compared number by number; a letter after a
// number makes a later version (1.1.1w is after 1.1.1), unless it is the
// mark of a version before the release (1.0rc1 is before 1.0).
func Compare(a, b string) int {
	ta, tb := tokens(a), tokens(b)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			return -rest(tb[i])
		case i >= len(tb):
			return rest(ta[i])
		}
		x, y := ta[i], tb[i]
		switch {
		case isNumber(x) && isNumber(y):
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				if len(x) < len(y) {
					return -1
				}
				return 1
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		case isNumber(x):
			// A number against a word: 1.0.1 is after 1.0rc1 and after 1.0a.
			return 1
		case isNumber(y):
			return -1
		default:
			if before[x] != before[y] {
				if before[x] {
					return -1
				}
				return 1
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return 0
}

// rest says what one more part does to a version that is otherwise the
// same: 1.0.1 and 1.0a are after 1.0, 1.0rc1 is before it. A further 0
// changes nothing by itself, but what follows it is not looked at: 1.0
// and 1.0.0 are taken for the same.
func rest(t string) int {
	if isNumber(t) {
		if strings.TrimLeft(t, "0") == "" {
			return 0
		}
		return 1
	}
	if before[t] {
		return -1
	}
	return 1
}

// Page is one answer of the database.
type Page struct {
	Total, PerPage, Start int
	Entries               []Entry
}

// nvdPage is the part of an answer that is read.
type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			VulnStatus   string `json:"vulnStatus"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics        map[string][]nvdMetric `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Vulnerable            bool   `json:"vulnerable"`
						Criteria              string `json:"criteria"`
						VersionStartIncluding string `json:"versionStartIncluding"`
						VersionStartExcluding string `json:"versionStartExcluding"`
						VersionEndIncluding   string `json:"versionEndIncluding"`
						VersionEndExcluding   string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	// CVSS 2 has the severity beside the data.
	BaseSeverity string `json:"baseSeverity"`
}

// metricOrder is which score is taken when an entry has several: the
// newest kind of score first.
var metricOrder = []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"}

func nvdTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.999", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// maxSummary is how much of a description is kept.
const maxSummary = 500

// ReadPage reads one answer of the database's CVE interface and keeps,
// of each entry, the ranges that are about the product named name: an
// entry can be about several products, such as a program and the
// systems it runs on.
func ReadPage(in io.Reader, name string) (Page, error) {
	var raw nvdPage
	if err := json.NewDecoder(in).Decode(&raw); err != nil {
		return Page{}, err
	}
	page := Page{Total: raw.TotalResults, PerPage: raw.ResultsPerPage, Start: raw.StartIndex}
	for _, v := range raw.Vulnerabilities {
		c := v.CVE
		if c.ID == "" {
			continue
		}
		e := Entry{ID: strings.ToUpper(c.ID), Published: nvdTime(c.Published), Modified: nvdTime(c.LastModified),
			Rejected: strings.EqualFold(c.VulnStatus, "Rejected")}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				e.Summary = strings.Join(strings.Fields(d.Value), " ")
				if len(e.Summary) > maxSummary {
					e.Summary = strings.ToValidUTF8(e.Summary[:maxSummary], "") + "…"
				}
				break
			}
		}
		for _, kind := range metricOrder {
			list := c.Metrics[kind]
			if len(list) == 0 {
				continue
			}
			// The database's own score before that of somebody else.
			m := list[0]
			for _, x := range list {
				if x.Type == "Primary" {
					m = x
					break
				}
			}
			e.Score = m.CVSSData.BaseScore
			e.Severity = strings.ToUpper(m.CVSSData.BaseSeverity)
			if e.Severity == "" {
				e.Severity = strings.ToUpper(m.BaseSeverity)
			}
			break
		}
		seen := map[Range]bool{}
		for _, conf := range c.Configurations {
			for _, node := range conf.Nodes {
				for _, m := range node.CPEMatch {
					if !m.Vulnerable {
						continue
					}
					p, ok := ParseCPE(m.Criteria)
					if !ok || p.Name != name {
						continue
					}
					r := Range{Vendor: p.Vendor, StartIncluding: m.VersionStartIncluding,
						StartExcluding: m.VersionStartExcluding, EndIncluding: m.VersionEndIncluding,
						EndExcluding: m.VersionEndExcluding}
					if r.StartIncluding == "" && r.StartExcluding == "" && r.EndIncluding == "" && r.EndExcluding == "" {
						// One version, or all of them where none is named.
						r.Version = p.Version
					}
					if !seen[r] {
						seen[r] = true
						e.Ranges = append(e.Ranges, r)
					}
				}
			}
		}
		page.Entries = append(page.Entries, e)
	}
	return page, nil
}
