// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package cve

import (
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	// Each list is in rising order.
	for _, list := range [][]string{
		{"0.9.8", "1.0.2", "1.0.2a", "1.0.2zs", "1.1.1", "1.1.1w", "1.1.1zj", "3.0.0", "3.0.1", "3.0.9", "3.0.10", "3.0.23", "3.1"},
		{"1.0alpha1", "1.0beta2", "1.0rc1", "1.0rc2", "1.0", "1.0.1", "1.1"},
		{"5.15.99", "6.1", "6.1.9", "6.1.100", "6.12", "6.12.37"},
		{"2.38", "2.39", "2.39+git", "2.40"},
		{"9", "10", "010.1"},
	} {
		for i, a := range list {
			for j, b := range list {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got := Compare(a, b); got != want {
					t.Errorf("Compare(%q, %q) = %d, want %d", a, b, got, want)
				}
			}
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0.0"}, {"1.2.3", "1_2_3"}, {"V1.2", "v1.2"}, {"01.2", "1.2"}} {
		if Compare(same[0], same[1]) != 0 || Compare(same[1], same[0]) != 0 {
			t.Errorf("%q and %q are not taken for the same", same[0], same[1])
		}
	}
}

func TestParseCPE(t *testing.T) {
	for name, want := range map[string]Product{
		"cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*": {"openssl", "openssl", "3.0.1"},
		"cpe:2.3:*:*:busybox:1.36.1:*:*:*:*:*:*:*":      {"*", "busybox", "1.36.1"},
		"cpe:2.3:o:Linux:Linux_Kernel:6.12:*":           {"linux", "linux_kernel", "6.12"},
		"cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*":           {"gnu", "glibc", ""},
		"cpe:2.3:a:vendor:pro\\:duct:1":                 {"vendor", "pro:duct", "1"},
		"cpe:/a:haxx:curl:8.5.0":                        {"haxx", "curl", "8.5.0"},
		"cpe:2.3:a:only":                                {},
		"pkg:generic/x@1":                               {},
		"cpe:2.3:a:v:*:1":                               {},
	} {
		got, ok := ParseCPE(name)
		if ok != (want.Name != "") || (ok && got != want) {
			t.Errorf("ParseCPE(%q) = %v, %v; want %v", name, got, ok, want)
		}
	}
}

const page = `{"resultsPerPage": 4, "startIndex": 0, "totalResults": 4, "vulnerabilities": [
 {"cve": {"id": "CVE-2022-0001", "published": "2022-03-15T17:15:08.513", "lastModified": "2024-11-21T06:39:38.243",
   "vulnStatus": "Modified", "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "A  loop\n in parsing."}],
   "metrics": {"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}],
     "cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}},
       {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
   "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
     {"vulnerable": true, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.2"},
     {"vulnerable": true, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.2"},
     {"vulnerable": true, "criteria": "cpe:2.3:a:openssl:openssl:1.0.2:beta1:*:*:*:*:*:*"},
     {"vulnerable": false, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionEndExcluding": "9"},
     {"vulnerable": true, "criteria": "cpe:2.3:o:debian:debian_linux:10.0:*:*:*:*:*:*:*"}]}]}]}},
 {"cve": {"id": "cve-2020-0002", "vulnStatus": "Analyzed", "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 4.3}, "baseSeverity": "MEDIUM"}]},
   "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"}]}]}]}},
 {"cve": {"id": "CVE-2021-0003", "vulnStatus": "Rejected"}},
 {"cve": {"id": "CVE-2021-0004", "vulnStatus": "Analyzed", "configurations": [{"nodes": [{"cpeMatch": [
     {"vulnerable": true, "criteria": "cpe:2.3:a:other:openssl:*:*:*:*:*:*:*:*", "versionStartExcluding": "1.0", "versionEndIncluding": "2.0"}]}]}]}}]}`

func TestReadPage(t *testing.T) {
	p, err := ReadPage(strings.NewReader(page), "openssl")
	if err != nil || p.Total != 4 || p.PerPage != 4 || len(p.Entries) != 4 {
		t.Fatalf("page: %+v, %v", p, err)
	}
	first, all, rejected, other := p.Entries[0], p.Entries[1], p.Entries[2], p.Entries[3]
	if first.ID != "CVE-2022-0001" || first.Severity != "HIGH" || first.Score != 7.5 || first.Summary != "A loop in parsing." ||
		first.Published.Year() != 2022 || first.Modified.Year() != 2024 || len(first.Ranges) != 2 {
		t.Fatalf("first entry: %+v", first)
	}
	if all.ID != "CVE-2020-0002" || all.Severity != "MEDIUM" || all.Score != 4.3 || !rejected.Rejected || rejected.Ranges != nil {
		t.Fatalf("entries: %+v, %+v", all, rejected)
	}
	affects := func(e Entry, vendor, version string) bool {
		return e.Affects(Product{Vendor: vendor, Name: "openssl", Version: version})
	}
	for _, c := range []struct {
		e               Entry
		vendor, version string
		want            bool
	}{
		{first, "openssl", "3.0.0", true}, {first, "openssl", "3.0.1", true}, {first, "openssl", "3.0.2", false},
		{first, "openssl", "2.9", false}, {first, "openssl", "1.0.2", true}, {first, "openssl", "1.0.2a", false},
		{first, "*", "3.0.1", true}, {first, "other", "3.0.1", false}, {first, "openssl", "", false},
		{all, "openssl", "0.1", true}, {all, "*", "99", true},
		{other, "other", "1.0", false}, {other, "other", "1.0.1", true}, {other, "other", "2.0", true},
		{other, "other", "2.0.1", false}, {other, "openssl", "1.5", false}, {other, "*", "1.5", true},
	} {
		if got := affects(c.e, c.vendor, c.version); got != c.want {
			t.Errorf("%s affects %s %s: %v, want %v", c.e.ID, c.vendor, c.version, got, c.want)
		}
	}
	// Asked about another product, the same answer has other ranges.
	if p, _ := ReadPage(strings.NewReader(page), "debian_linux"); len(p.Entries[0].Ranges) != 1 || p.Entries[0].Ranges[0].Version != "10.0" {
		t.Fatalf("ranges of the other product: %+v", p.Entries[0].Ranges)
	}
	if _, err := ReadPage(strings.NewReader("<html>busy</html>"), "openssl"); err == nil {
		t.Fatal("an answer that is not JSON was read")
	}
}
