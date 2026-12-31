// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package sbom

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// SPDX3 is a small document as a Yocto build writes it: installed
// packages beside their source, their recipe and the image itself, and
// the licences as elements of their own.
const SPDX3 = `{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
 {"type": "SpdxDocument", "spdxId": "http://spdx.org/doc/1", "name": "demo-image-box-20260101",
  "creationInfo": {"type": "CreationInfo", "specVersion": "3.0.1"}, "rootElement": ["http://spdx.org/sbom/1"]},
 {"type": "software_Package", "spdxId": "http://spdx.org/p/libssl3", "name": "libssl3",
  "software_packageVersion": "3.2.1", "software_primaryPurpose": "install", "creationInfo": "_:c1",
  "software_packageUrl": "pkg:yocto/core/openssl@3.2.1",
  "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": "pkg:yocto/core/openssl@3.2.1"},
   {"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:*:*:openssl:3.2.1:*:*:*:*:*:*:*"}]},
 {"type": "software_Package", "spdxId": "http://spdx.org/p/busybox", "name": "busybox",
  "software_packageVersion": "1.36.1", "software_primaryPurpose": "install", "creationInfo": "_:c1"},
 {"type": "software_Package", "spdxId": "http://spdx.org/s/openssl", "name": "openssl-3.2.1.tar.gz",
  "software_primaryPurpose": "source", "creationInfo": "_:c1"},
 {"type": "software_Package", "spdxId": "http://spdx.org/r/openssl", "name": "openssl",
  "software_packageVersion": "3.2.1", "software_primaryPurpose": "specification", "creationInfo": "_:c1"},
 {"type": "software_Package", "spdxId": "http://spdx.org/i/demo", "name": "demo-image",
  "software_primaryPurpose": "archive", "creationInfo": "_:c1"},
 {"type": "software_File", "spdxId": "http://spdx.org/f/1", "name": "usr/lib/libssl.so.3", "creationInfo": "_:c1"},
 {"type": "simplelicensing_LicenseExpression", "spdxId": "http://spdx.org/l/apache",
  "simplelicensing_licenseExpression": "Apache-2.0", "creationInfo": "_:c1"},
 {"type": "simplelicensing_LicenseExpression", "spdxId": "http://spdx.org/l/gpl",
  "simplelicensing_licenseExpression": "GPL-2.0-only", "creationInfo": "_:c1"},
 {"type": "Relationship", "spdxId": "http://spdx.org/rel/1", "from": "http://spdx.org/p/libssl3",
  "relationshipType": "hasDeclaredLicense", "to": ["http://spdx.org/l/apache"], "creationInfo": "_:c1"},
 {"type": "Relationship", "spdxId": "http://spdx.org/rel/2", "from": "http://spdx.org/p/busybox",
  "relationshipType": "hasDeclaredLicense", "to": ["http://spdx.org/l/gpl"], "creationInfo": "_:c1"},
 {"type": "Relationship", "spdxId": "http://spdx.org/rel/3", "from": "http://spdx.org/i/demo",
  "relationshipType": "contains", "to": ["http://spdx.org/f/1"], "creationInfo": "_:c1"}
]}`

const SPDX2 = `{"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "demo-2",
 "files": [{"fileName": "a", "SPDXID": "SPDXRef-a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}],
 "packages": [
  {"name": "zlib", "SPDXID": "SPDXRef-zlib", "versionInfo": "1.3.1", "licenseDeclared": "Zlib", "licenseConcluded": "NOASSERTION",
   "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"},
    {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/zlib@1.3.1"}]},
  {"name": "curl", "SPDXID": "SPDXRef-curl", "versionInfo": "8.7.1", "licenseDeclared": "NOASSERTION", "licenseConcluded": "curl"},
  {"name": "zlib", "SPDXID": "SPDXRef-zlib-again", "versionInfo": "1.3.1"}],
 "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-zlib"}]}`

const CycloneDX = `{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
 "metadata": {"component": {"type": "firmware", "name": "demo", "version": "7"}},
 "components": [
  {"type": "library", "name": "expat", "version": "2.6.2", "purl": "pkg:generic/expat@2.6.2",
   "cpe": "cpe:2.3:a:libexpat_project:libexpat:2.6.2:*:*:*:*:*:*:*", "licenses": [{"license": {"id": "MIT"}}]},
  {"type": "application", "group": "org.example", "name": "app", "version": "1.0",
   "licenses": [{"expression": "MIT OR Apache-2.0"}],
   "components": [{"type": "library", "name": "inner", "version": "0.1", "licenses": [{"license": {"name": "Own terms"}}]},
    {"type": "file", "name": "README"}]}],
 "dependencies": [{"ref": "a", "dependsOn": ["b"]}]}`

func find(t *testing.T, d *Document, name string) Package {
	t.Helper()
	for _, p := range d.Packages {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no package %q in %+v", name, d.Packages)
	return Package{}
}

func TestParse(t *testing.T) {
	d, err := Parse(strings.NewReader(SPDX3))
	if err != nil {
		t.Fatal(err)
	}
	if d.Format != "spdx" || d.SpecVersion != "3.0.1" || d.Name != "demo-image-box-20260101" || len(d.Packages) != 2 {
		t.Fatalf("SPDX 3: %+v", d)
	}
	if p := find(t, d, "libssl3"); p.Version != "3.2.1" || p.License != "Apache-2.0" ||
		p.PURL != "pkg:yocto/core/openssl@3.2.1" || !strings.Contains(p.CPE, ":openssl:3.2.1:") {
		t.Fatalf("libssl3: %+v", p)
	}
	if p := find(t, d, "libssl3"); p.Component != "openssl" {
		t.Fatalf("libssl3 is part of %q", p.Component)
	}
	if p := find(t, d, "busybox"); p.License != "GPL-2.0-only" || p.PURL != "" || p.Component != "busybox" {
		t.Fatalf("busybox: %+v", p)
	}

	// Without packages marked as installed, all but sources and recipes.
	d, err = Parse(strings.NewReader(strings.ReplaceAll(SPDX3, `"software_primaryPurpose": "install", `, "")))
	if err != nil || len(d.Packages) != 2 {
		t.Fatalf("SPDX 3 without purposes: %v, %+v", err, d)
	}

	d, err = Parse(strings.NewReader(SPDX2))
	if err != nil {
		t.Fatal(err)
	}
	if d.Format != "spdx" || d.SpecVersion != "2.3" || d.Name != "demo-2" || len(d.Packages) != 2 {
		t.Fatalf("SPDX 2: %+v", d)
	}
	if p := find(t, d, "zlib"); p.License != "Zlib" || p.PURL != "pkg:generic/zlib@1.3.1" || !strings.HasPrefix(p.CPE, "cpe:2.3:a:zlib") {
		t.Fatalf("zlib: %+v", p)
	}
	if p := find(t, d, "curl"); p.License != "curl" {
		t.Fatalf("curl: %+v", p)
	}

	d, err = Parse(strings.NewReader(CycloneDX))
	if err != nil {
		t.Fatal(err)
	}
	if d.Format != "cyclonedx" || d.SpecVersion != "1.6" || d.Name != "demo 7" || len(d.Packages) != 3 {
		t.Fatalf("CycloneDX: %+v", d)
	}
	if p := find(t, d, "expat"); p.License != "MIT" || p.PURL == "" || p.CPE == "" {
		t.Fatalf("expat: %+v", p)
	}
	if p := find(t, d, "org.example/app"); p.License != "MIT OR Apache-2.0" {
		t.Fatalf("app: %+v", p)
	}
	if p := find(t, d, "inner"); p.License != "Own terms" {
		t.Fatalf("inner: %+v", p)
	}
}

func TestComponent(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:yocto/core/openssl@3.2.1":                          "openssl",
		"pkg:yocto/raspberrypi/linux-raspberrypi@6.18.33%2Bgit": "linux-raspberrypi",
		"pkg:npm/%40angular/core@17.0.0":                        "core",
		"pkg:generic/zlib@1.3.1?download_url=https://x/y@z":     "zlib",
		"pkg:deb/debian/curl@8.7.1-1?arch=arm64#sub/path":       "curl",
		"pkg:generic/name":                                      "name",
		"pkg:generic":                                           "",
		"not a purl":                                            "",
		"":                                                      "",
	} {
		if got := component(purl); got != want {
			t.Errorf("component(%q) = %q, want %q", purl, got, want)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"empty":       ``,
		"not JSON":    `PK\x03\x04 something`,
		"an array":    `[1, 2]`,
		"cut off":     SPDX3[:len(SPDX3)/2],
		"other JSON":  `{"name": "x", "version": "1"}`,
		"no packages": `{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}`,
		"files only":  `{"spdxVersion": "SPDX-2.2", "name": "x", "files": [{"fileName": "a"}]}`,
	} {
		if d, err := Parse(strings.NewReader(text)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v, %+v", name, err, d)
		}
	}
}

// With SBOM_FILE set, a real file is read: SBOM_FILE=image.spdx.json go
// test -run Real -v ./internal/sbom
func TestParseReal(t *testing.T) {
	path := os.Getenv("SBOM_FILE")
	if path == "" {
		t.Skip("SBOM_FILE is not set")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s, %q: %d packages", d.Format, d.SpecVersion, d.Name, len(d.Packages))
	for i, p := range d.Packages {
		if i%(len(d.Packages)/8+1) == 0 {
			t.Logf("  %+v", p)
		}
	}
}
