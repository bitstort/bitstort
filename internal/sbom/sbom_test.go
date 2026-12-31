// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package sbom

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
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

// yoctoArchive is an archive as a Yocto build with SPDX 2.2 writes it
// for an image: the document of the image, which names the packages it
// contains in documents of their own, and those of the recipes, a tool
// of the build among them.
func yoctoArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name, body string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	add("demo-image-box.spdx.json", `{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.2", "name": "demo-image-box",
	 "packages": [{"SPDXID": "SPDXRef-Image-demo-image-box", "name": "demo-image", "versionInfo": "1.0"}],
	 "relationships": [
	  {"spdxElementId": "SPDXRef-Image-demo-image-box", "relationshipType": "CONTAINS", "relatedSpdxElement": "DocumentRef-libssl3:SPDXRef-Package-libssl3"},
	  {"spdxElementId": "SPDXRef-Image-demo-image-box", "relationshipType": "OTHER", "relatedSpdxElement": "DocumentRef-runtime-libssl3:SPDXRef-DOCUMENT"},
	  {"spdxElementId": "SPDXRef-Image-demo-image-box", "relationshipType": "CONTAINS", "relatedSpdxElement": "DocumentRef-busybox:SPDXRef-Package-busybox"}]}`)
	add("libssl3.spdx.json", `{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.2", "name": "libssl3",
	 "files": [{"SPDXID": "SPDXRef-PackagedFile-libssl3-1", "fileName": "usr/lib/libssl.so.3"}],
	 "packages": [{"SPDXID": "SPDXRef-Package-libssl3", "name": "libssl3", "versionInfo": "3.2.1", "licenseDeclared": "Apache-2.0",
	  "licenseConcluded": "NOASSERTION"}],
	 "relationships": [
	  {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-libssl3"},
	  {"spdxElementId": "SPDXRef-Package-libssl3", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-PackagedFile-libssl3-1"},
	  {"spdxElementId": "SPDXRef-Package-libssl3", "relationshipType": "GENERATED_FROM", "relatedSpdxElement": "DocumentRef-recipe-openssl:SPDXRef-Recipe-openssl"}]}`)
	add("runtime-libssl3.spdx.json", `{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.2", "name": "runtime-libssl3",
	 "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "AMENDS", "relatedSpdxElement": "DocumentRef-package-libssl3:SPDXRef-DOCUMENT"}]}`)
	add("recipe-openssl.spdx.json", `{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.2", "name": "recipe-openssl",
	 "packages": [{"SPDXID": "SPDXRef-Recipe-openssl", "name": "openssl", "versionInfo": "3.2.1", "licenseDeclared": "Apache-2.0",
	  "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "http://spdx.org/rdf/references/cpe23Type",
	   "referenceLocator": "cpe:2.3:*:openssl:openssl:3.2.1:*:*:*:*:*:*:*"}]},
	  {"SPDXID": "SPDXRef-Download-openssl-1", "name": "openssl", "versionInfo": "3.2.1"}],
	 "relationships": [{"spdxElementId": "DocumentRef-dependency-recipe-perl-native:SPDXRef-Recipe-perl-native",
	  "relationshipType": "BUILD_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-Recipe-openssl"}]}`)
	add("busybox.spdx.json", `{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.2", "name": "busybox",
	 "packages": [{"SPDXID": "SPDXRef-Package-busybox", "name": "busybox", "versionInfo": "1.36.1", "licenseDeclared": "GPL-2.0-only"}],
	 "relationships": []}`)
	add("recipe-perl-native.spdx.json", `{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.2", "name": "recipe-perl-native",
	 "packages": [{"SPDXID": "SPDXRef-Recipe-perl-native", "name": "perl-native", "versionInfo": "5.38.2"}]}`)
	add("index.json", `{"documents": [{"filename": "busybox.spdx.json", "documentNamespace": "http://x", "sha1": "00"}]}`)
	tw.Close()
	return buf.Bytes()
}

func TestParseArchive(t *testing.T) {
	plain := yoctoArchive(t)
	var packed, zipped bytes.Buffer
	// As the build writes it: a frame to skip, then the data.
	packed.Write([]byte{0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 1, 2, 3, 4})
	zw, _ := zstd.NewWriter(&packed)
	zw.Write(plain)
	zw.Close()
	gw := gzip.NewWriter(&zipped)
	gw.Write(plain)
	gw.Close()
	for name, file := range map[string][]byte{"tar": plain, "tar.zst": packed.Bytes(), "tar.gz": zipped.Bytes()} {
		d, err := Parse(bytes.NewReader(file))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The image's two packages; not the image, the recipes, the
		// downloads or the tools of the build.
		if d.Format != "spdx" || d.SpecVersion != "2.2" || d.Name != "demo-image-box" || !d.Archive || len(d.Packages) != 2 {
			t.Fatalf("%s: %+v", name, d)
		}
		if p := find(t, d, "libssl3"); p.Version != "3.2.1" || p.License != "Apache-2.0" || p.Component != "openssl" ||
			p.CPE != "cpe:2.3:*:openssl:openssl:3.2.1:*:*:*:*:*:*:*" {
			t.Fatalf("%s: libssl3: %+v", name, p)
		}
		if p := find(t, d, "busybox"); p.Component != "busybox" || p.License != "GPL-2.0-only" {
			t.Fatalf("%s: busybox: %+v", name, p)
		}
	}

	// One document, compressed.
	var one bytes.Buffer
	zw, _ = zstd.NewWriter(&one)
	zw.Write([]byte(SPDX3))
	zw.Close()
	if d, err := Parse(bytes.NewReader(one.Bytes())); err != nil || d.Archive || len(d.Packages) != 2 {
		t.Fatalf("a compressed document: %v, %+v", err, d)
	}

	// What is damaged or holds nothing is refused as a file, not as a
	// fault of the server.
	empty := func() []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		tw.WriteHeader(&tar.Header{Name: "README", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
		tw.Write([]byte("hi"))
		tw.Close()
		return buf.Bytes()
	}()
	for name, file := range map[string][]byte{"cut zstd": packed.Bytes()[:packed.Len()/2], "cut gzip": zipped.Bytes()[:zipped.Len()/2],
		"cut tar": plain[:len(plain)/2+100], "no document": empty, "zstd of nothing": packed.Bytes()[:12]} {
		if d, err := Parse(bytes.NewReader(file)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v, %+v", name, err, d)
		}
	}
}

// What an SPDX 3 document of a build says about vulnerabilities.
func TestParseVulnerabilities(t *testing.T) {
	graph := strings.TrimSuffix(SPDX3, "]}") + `,
 {"type": "software_Package", "spdxId": "http://spdx.org/r/tool-native", "name": "tool-native",
  "software_packageVersion": "1", "software_primaryPurpose": "specification", "creationInfo": "_:c1"},
 {"type": "security_Vulnerability", "spdxId": "http://spdx.org/v/CVE-2024-0001", "creationInfo": "_:c1",
  "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2024-0001"}]},
 {"type": "security_Vulnerability", "spdxId": "http://spdx.org/v/CVE-2024-0002", "creationInfo": "_:c1"},
 {"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": "http://spdx.org/x/1", "security_statusNotes": "fix-file-included",
  "from": "http://spdx.org/v/CVE-2024-0001", "relationshipType": "fixedIn", "to": ["http://spdx.org/r/openssl"], "creationInfo": "_:c1"},
 {"type": "security_VexNotAffectedVulnAssessmentRelationship", "spdxId": "http://spdx.org/x/2",
  "security_impactStatement": "Only on another system", "security_justificationType": "vulnerableCodeNotPresent",
  "from": "http://spdx.org/v/CVE-2024-0002", "relationshipType": "doesNotAffect", "to": ["http://spdx.org/r/openssl"], "creationInfo": "_:c1"},
 {"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": "http://spdx.org/x/3",
  "from": "http://spdx.org/v/CVE-2024-0001", "relationshipType": "fixedIn", "to": ["http://spdx.org/r/tool-native"], "creationInfo": "_:c1"}
]}`
	d, err := Parse(strings.NewReader(graph))
	if err != nil {
		t.Fatal(err)
	}
	// Not the one about a tool of the build.
	want := []Vulnerability{
		{ID: "CVE-2024-0001", Component: "openssl", Version: "3.2.1", Status: "fixed", Detail: "fix-file-included"},
		{ID: "CVE-2024-0002", Component: "openssl", Version: "3.2.1", Status: "not_affected",
			Detail: "Only on another system; vulnerableCodeNotPresent"}}
	if len(d.Vulnerabilities) != len(want) || d.Vulnerabilities[0] != want[0] || d.Vulnerabilities[1] != want[1] {
		t.Fatalf("vulnerabilities: %+v", d.Vulnerabilities)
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
	comps, status := map[string]bool{}, map[string]int{}
	for _, p := range d.Packages {
		comps[p.Component] = true
	}
	for _, v := range d.Vulnerabilities {
		status[v.Status]++
	}
	t.Logf("%s %s, archive %v: %d packages of %d pieces of software, %d vulnerabilities %v", d.Format, d.SpecVersion,
		d.Archive, len(d.Packages), len(comps), len(d.Vulnerabilities), status)
	if os.Getenv("SBOM_QUIET") != "" {
		return
	}
	for i, v := range d.Vulnerabilities {
		if i%(len(d.Vulnerabilities)/4+1) == 0 {
			t.Logf("  %+v", v)
		}
	}
	for i, p := range d.Packages {
		if i%(len(d.Packages)/8+1) == 0 {
			t.Logf("  %+v", p)
		}
	}
}
