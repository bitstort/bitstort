// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// spdxDoc writes an SPDX 3 document as a build writes it. Each package
// is given as name, version and the software it is a part of; beside
// them the document names their sources, which are not software of the
// image.
func spdxDoc(name string, pkgs ...[3]string) []byte {
	graph := []any{
		map[string]any{"type": "SpdxDocument", "spdxId": "http://x/doc", "name": name,
			"creationInfo": map[string]any{"type": "CreationInfo", "specVersion": "3.0.1"}},
		map[string]any{"type": "simplelicensing_LicenseExpression", "spdxId": "http://x/l/mit",
			"simplelicensing_licenseExpression": "MIT", "creationInfo": "_:c"},
	}
	for _, p := range pkgs {
		id := "http://x/p/" + p[0]
		graph = append(graph,
			map[string]any{"type": "software_Package", "spdxId": id, "name": p[0], "software_packageVersion": p[1],
				"software_primaryPurpose": "install", "software_packageUrl": "pkg:yocto/core/" + p[2] + "@" + p[1],
				"creationInfo": "_:c"},
			map[string]any{"type": "software_Package", "spdxId": "http://x/s/" + p[0], "name": p[2] + "-" + p[1] + ".tar.gz",
				"software_primaryPurpose": "source", "creationInfo": "_:c"},
			map[string]any{"type": "software_File", "spdxId": "http://x/f/" + p[0], "name": "usr/lib/" + p[0], "creationInfo": "_:c"},
			map[string]any{"type": "Relationship", "spdxId": "http://x/r/" + p[0], "from": id,
				"relationshipType": "hasDeclaredLicense", "to": []string{"http://x/l/mit"}, "creationInfo": "_:c"})
	}
	raw, _ := json.Marshal(map[string]any{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph})
	return raw
}

func names(list any, key string) string {
	var out []string
	for _, e := range list.([]any) {
		out = append(out, e.(map[string]any)[key].(string))
	}
	return strings.Join(out, " ")
}

func TestSBOM(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	other := e.tenant("other")
	viewer := "Bearer " + e.want(201, "POST", "/api/v1/tenants/acme/tokens", api,
		map[string]any{"name": "look", "role": "viewer"}).json(t)["token"].(string)
	rel1, _ := e.release("acme", api, "1.0")
	rel2, _ := e.release("acme", api, "2.0")
	p1, p2 := e.releasePath("acme", rel1), e.releasePath("acme", rel2)

	old := spdxDoc("image-1.0",
		[3]string{"libssl3", "3.2.1", "openssl"}, [3]string{"libcrypto3", "3.2.1", "openssl"},
		[3]string{"busybox", "1.36.1", "busybox"}, [3]string{"libz1", "1.3", "zlib"})
	next := spdxDoc("image-2.0",
		[3]string{"libssl3", "3.2.2", "openssl"}, [3]string{"libcrypto3", "3.2.2", "openssl"},
		[3]string{"openssl-bin", "3.2.2", "openssl"},
		[3]string{"busybox", "1.36.1", "busybox"}, [3]string{"busybox-udhcpc", "1.36.1", "busybox"},
		[3]string{"curl", "8.7.1", "curl"})

	// Nothing before an SBOM is there.
	e.want(404, "GET", p1+"/sbom", api, nil)
	e.want(404, "GET", p1+"/sbom/file", api, nil)
	e.want(404, "GET", p1+"/sbom/packages", api, nil)
	if rel := e.want(200, "GET", p1, api, nil).json(t); rel["sbom"] != nil {
		t.Fatalf("a release without SBOM says: %v", rel["sbom"])
	}

	// What is no SBOM is refused, and says why.
	for _, wrong := range [][]byte{[]byte("PK\x03\x04 not json"), []byte(`{"name": "x"}`), old[:len(old)/2],
		[]byte(`{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}`)} {
		r := e.want(400, "PUT", p1+"/sbom", api, wrong)
		if !strings.Contains(string(r.body), "SPDX or a CycloneDX document") {
			t.Fatalf("refusal of a wrong file: %s", r.body)
		}
	}
	e.want(400, "PUT", p1+"/sbom", api, []byte{})
	e.want(403, "PUT", p1+"/sbom", viewer, old)
	e.want(404, "PUT", p1+"/sbom", other, old)
	e.want(404, "PUT", "/api/v1/tenants/acme/releases/999/sbom", api, old)

	sb := e.want(201, "PUT", p1+"/sbom?filename=..%2Fimage-1.0.spdx.json", api, old).json(t)
	sum := sha256.Sum256(old)
	if sb["filename"] != "image-1.0.spdx.json" || sb["format"] != "spdx" || sb["spec_version"] != "3.0.1" ||
		sb["name"] != "image-1.0" || sb["packages"] != float64(4) || sb["components"] != float64(3) ||
		sb["size"] != float64(len(old)) || sb["sha256"] != hex.EncodeToString(sum[:]) || sb["created_by"] != "token:ci" {
		t.Fatalf("SBOM: %v", sb)
	}
	if rel := e.want(200, "GET", p1, viewer, nil).json(t); rel["sbom"].(map[string]any)["sha256"] != sb["sha256"] {
		t.Fatalf("release: %v", rel)
	}
	// The file comes back as it was sent.
	file := e.want(200, "GET", p1+"/sbom/file", viewer, nil)
	if !bytes.Equal(file.body, old) || !strings.Contains(file.header.Get("Content-Disposition"), "image-1.0.spdx.json") {
		t.Fatalf("download: %d bytes, %q", len(file.body), file.header.Get("Content-Disposition"))
	}
	e.want(404, "GET", p1+"/sbom/file", other, nil)
	e.want(404, "GET", p1+"/sbom/packages", other, nil)

	// Its packages, in pages and by search.
	r := e.want(200, "GET", p1+"/sbom/packages?limit=3", viewer, nil)
	var pkgs []any
	json.Unmarshal(r.body, &pkgs)
	if r.header.Get(headerTotal) != "4" || names(pkgs, "name") != "busybox libcrypto3 libssl3" {
		t.Fatalf("packages: total %q, %s", r.header.Get(headerTotal), r.body)
	}
	if p := pkgs[2].(map[string]any); p["version"] != "3.2.1" || p["component"] != "openssl" || p["license"] != "MIT" ||
		p["purl"] != "pkg:yocto/core/openssl@3.2.1" {
		t.Fatalf("libssl3: %v", p)
	}
	r = e.want(200, "GET", p1+"/sbom/packages?q=OpenSSL", viewer, nil)
	json.Unmarshal(r.body, &pkgs)
	if r.header.Get(headerTotal) != "2" || names(pkgs, "name") != "libcrypto3 libssl3" {
		t.Fatalf("search in the packages: %s", r.body)
	}

	// A device installs the release: the SBOM says what it runs.
	dev := e.device("acme", api, "dev1")
	e.device("acme", api, "dev2")
	e.deploy("acme", api, "dev1", rel1)
	l := links(t, e.want(200, "GET", "/acme/controller/v1/dev1", dev, nil).json(t))
	e.want(200, "GET", l["deploymentBase"], dev, nil)
	e.want(200, "POST", l["deploymentBase"]+"/feedback", dev, feedbackBody("closed", "success", "done"))

	// The SBOM describes the release and changes nothing of it: it can
	// still be sent after the release was deployed, where a file cannot.
	e.want(409, "PUT", p1+"/artifacts/extra.zck", api, []byte("x"))
	e.want(201, "PUT", p1+"/sbom", api, old)
	e.want(201, "PUT", p2+"/sbom", api, next)

	// What changes from 1.0 to 2.0.
	e.want(400, "GET", p2+"/sbom/compare", api, nil)
	e.want(400, "GET", p2+"/sbom/compare?with="+jsonNumber(rel2), api, nil)
	e.want(404, "GET", p2+"/sbom/compare?with=999", api, nil)
	diff := e.want(200, "GET", p2+"/sbom/compare?with="+jsonNumber(rel1), viewer, nil).json(t)
	if names(diff["added"], "component") != "curl" || names(diff["removed"], "component") != "zlib" ||
		names(diff["changed"], "component") != "openssl" || diff["unchanged"] != float64(1) ||
		// openssl-bin is new too, but as part of software that changed.
		names(diff["packages_added"], "name") != "busybox-udhcpc" || len(diff["packages_removed"].([]any)) != 0 {
		t.Fatalf("comparison: %v", diff)
	}
	if c := diff["changed"].([]any)[0].(map[string]any); c["from"] != "3.2.1" || c["to"] != "3.2.2" {
		t.Fatalf("changed: %v", c)
	}
	if diff["from"].(map[string]any)["version"] != "1.0" || diff["to"].(map[string]any)["version"] != "2.0" {
		t.Fatalf("comparison of %v with %v", diff["from"], diff["to"])
	}

	// Where is a piece of software, and which devices run it.
	e.want(400, "GET", "/api/v1/tenants/acme/software", api, nil)
	e.want(400, "GET", "/api/v1/tenants/acme/software?q=o", api, nil)
	found := e.want(200, "GET", "/api/v1/tenants/acme/software?q=openssl", viewer, nil).json(t)
	matches := found["matches"].([]any)
	if found["devices"] != float64(1) || found["releases"] != float64(2) || len(matches) != 2 {
		t.Fatalf("openssl: %v", found)
	}
	for _, raw := range matches {
		m := raw.(map[string]any)
		rel := m["release"].(map[string]any)
		switch {
		case rel["id"] == rel1 && m["version"] == "3.2.1" && m["devices"] == float64(1) && m["packages"] == float64(2):
		case rel["id"] == rel2 && m["version"] == "3.2.2" && m["devices"] == float64(0) && m["packages"] == float64(3):
		default:
			t.Fatalf("match: %v", m)
		}
	}
	// By the name of a package too, and narrowed to a version.
	if f := e.want(200, "GET", "/api/v1/tenants/acme/software?q=libz", api, nil).json(t); f["releases"] != float64(1) ||
		f["matches"].([]any)[0].(map[string]any)["component"] != "zlib" {
		t.Fatalf("libz: %v", f)
	}
	if f := e.want(200, "GET", "/api/v1/tenants/acme/software?q=openssl&version=3.2.2", api, nil).json(t); f["devices"] != float64(0) ||
		f["releases"] != float64(1) {
		t.Fatalf("openssl 3.2.2: %v", f)
	}
	if f := e.want(200, "GET", "/api/v1/tenants/acme/software?q=100%25", api, nil).json(t); len(f["matches"].([]any)) != 0 {
		t.Fatalf("a text with %%: %v", f)
	}
	// Another tenant finds nothing of it.
	if f := e.want(200, "GET", "/api/v1/tenants/other/software?q=openssl", other, nil).json(t); len(f["matches"].([]any)) != 0 {
		t.Fatalf("the other tenant finds: %v", f)
	}
	// The devices that run a release.
	if devs := e.list("/api/v1/tenants/acme/devices?release="+jsonNumber(rel1), api); len(devs) != 1 || devs[0]["controller_id"] != "dev1" {
		t.Fatalf("devices on the release: %v", devs)
	}
	e.want(400, "GET", "/api/v1/tenants/acme/devices?release=x", api, nil)

	// CycloneDX in place of the SPDX file.
	cdx := []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "image", "version": "2.0"}},
		"components": [{"type": "library", "name": "expat", "version": "2.6.2", "purl": "pkg:generic/expat@2.6.2",
		"licenses": [{"license": {"id": "MIT"}}]}, {"type": "file", "name": "README"}]}`)
	if sb := e.want(201, "PUT", p2+"/sbom", api, cdx).json(t); sb["format"] != "cyclonedx" || sb["spec_version"] != "1.6" ||
		sb["packages"] != float64(1) || sb["filename"] != "sbom.cdx.json" || sb["name"] != "image 2.0" {
		t.Fatalf("CycloneDX: %v", sb)
	}
	if f := e.want(200, "GET", "/api/v1/tenants/acme/software?q=openssl", api, nil).json(t); f["releases"] != float64(1) {
		t.Fatalf("after the SBOM was replaced: %v", f)
	}

	// The audit log has who sent which file.
	seen := 0
	for _, a := range e.list("/api/v1/tenants/acme/audit?q=release.sbom", api) {
		if a["event"] == "release.sbom" {
			seen++
		}
	}
	if seen != 4 {
		t.Fatalf("%d entries for SBOMs in the audit log, want 4", seen)
	}

	// Removed, it is gone; a release that is deleted takes its SBOM along.
	e.want(403, "DELETE", p2+"/sbom", viewer, nil)
	e.want(204, "DELETE", p2+"/sbom", api, nil)
	e.want(404, "DELETE", p2+"/sbom", api, nil)
	e.want(404, "GET", p2+"/sbom/file", api, nil)
	e.want(201, "PUT", p2+"/sbom", api, next)
	e.want(204, "DELETE", p2, api, nil)
	var left int
	if err := e.st.Pool.QueryRow(t.Context(), `SELECT count(*) FROM sbom_packages WHERE release_id = $1`, int64(rel2)).Scan(&left); err != nil || left != 0 {
		t.Fatalf("packages left of a deleted release: %d, %v", left, err)
	}
	// A deployed release that is deleted keeps it, as the record of what
	// the devices ran.
	e.want(204, "DELETE", p1+"?force=true", api, nil)
	e.want(404, "PUT", p1+"/sbom", api, old)
	if f := e.want(200, "GET", "/api/v1/tenants/acme/software?q=busybox", api, nil).json(t); f["devices"] != float64(1) ||
		f["matches"].([]any)[0].(map[string]any)["release"].(map[string]any)["deleted"] != true {
		t.Fatalf("after the release was deleted: %v", f)
	}
}

// An archive as older Yocto releases write it, and what an SPDX 3
// document records about vulnerabilities.
func TestSBOMArchiveAndVulnerabilities(t *testing.T) {
	e := newEnv(t)
	api := e.tenant("acme")
	other := e.tenant("other")
	rel1, _ := e.release("acme", api, "1.0")
	rel2, _ := e.release("acme", api, "2.0")
	p1, p2 := e.releasePath("acme", rel1), e.releasePath("acme", rel2)

	// The archive: the document of the image and those of its packages.
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	for name, body := range map[string]string{
		"image.spdx.json": `{"spdxVersion": "SPDX-2.2", "name": "image", "packages": [{"SPDXID": "SPDXRef-Image-image", "name": "image"}],
			"relationships": [{"spdxElementId": "SPDXRef-Image-image", "relationshipType": "CONTAINS", "relatedSpdxElement": "DocumentRef-libz1:SPDXRef-Package-libz1"}]}`,
		"libz1.spdx.json": `{"spdxVersion": "SPDX-2.2", "name": "libz1", "packages": [{"SPDXID": "SPDXRef-Package-libz1", "name": "libz1",
			"versionInfo": "1.3", "licenseDeclared": "Zlib"}], "relationships": [{"spdxElementId": "SPDXRef-Package-libz1",
			"relationshipType": "GENERATED_FROM", "relatedSpdxElement": "DocumentRef-recipe-zlib:SPDXRef-Recipe-zlib"}]}`,
		"recipe-zlib.spdx.json": `{"spdxVersion": "SPDX-2.2", "name": "recipe-zlib", "packages": [{"SPDXID": "SPDXRef-Recipe-zlib",
			"name": "zlib", "versionInfo": "1.3"}]}`,
		"recipe-tool-native.spdx.json": `{"spdxVersion": "SPDX-2.2", "name": "recipe-tool-native", "packages": [{"SPDXID": "SPDXRef-Recipe-tool-native",
			"name": "tool-native", "versionInfo": "9"}]}`,
	} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	var packed bytes.Buffer
	zw, _ := zstd.NewWriter(&packed)
	zw.Write(plain.Bytes())
	zw.Close()
	archive := packed.Bytes()

	e.want(400, "PUT", p1+"/sbom", api, archive[:len(archive)/2])
	sb := e.want(201, "PUT", p1+"/sbom?filename=image.spdx.tar.zst", api, archive).json(t)
	if sb["format"] != "spdx" || sb["spec_version"] != "2.2" || sb["packages"] != float64(1) || sb["name"] != "image" ||
		sb["filename"] != "image.spdx.tar.zst" || sb["size"] != float64(len(archive)) || sb["vulnerabilities"] != float64(0) {
		t.Fatalf("SBOM from an archive: %v", sb)
	}
	var pkgs []any
	json.Unmarshal(e.want(200, "GET", p1+"/sbom/packages", api, nil).body, &pkgs)
	if len(pkgs) != 1 || pkgs[0].(map[string]any)["name"] != "libz1" || pkgs[0].(map[string]any)["component"] != "zlib" {
		t.Fatalf("packages of the archive: %v", pkgs)
	}
	// It comes back as it was sent, and not as JSON.
	file := e.want(200, "GET", p1+"/sbom/file", api, nil)
	if !bytes.Equal(file.body, archive) || file.header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download of the archive: %d bytes, %q", len(file.body), file.header.Get("Content-Type"))
	}
	// Without a name it gets one that fits.
	if sb := e.want(201, "PUT", p1+"/sbom", api, plain.Bytes()).json(t); sb["filename"] != "sbom.spdx.tar" {
		t.Fatalf("name of an archive without one: %v", sb["filename"])
	}

	// An SPDX 3 document with what the build knows about vulnerabilities.
	var doc map[string]any
	json.Unmarshal(spdxDoc("image-2.0", [3]string{"libssl3", "3.2.2", "openssl"}, [3]string{"busybox", "1.36.1", "busybox"}), &doc)
	graph := doc["@graph"].([]any)
	recipe := func(name, version string) string {
		id := "http://x/recipe/" + name
		graph = append(graph, map[string]any{"type": "software_Package", "spdxId": id, "name": name,
			"software_packageVersion": version, "software_primaryPurpose": "specification", "creationInfo": "_:c"})
		return id
	}
	vex := func(kind, cve, to string, more map[string]any) {
		v := "http://x/v/" + cve + "/" + to[len("http://x/recipe/"):]
		graph = append(graph, map[string]any{"type": "security_Vulnerability", "spdxId": v, "creationInfo": "_:c",
			"externalIdentifier": []any{map[string]any{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": cve}}})
		rel := map[string]any{"type": "security_Vex" + kind + "VulnAssessmentRelationship", "spdxId": v + "/vex", "from": v,
			"to": []string{to}, "creationInfo": "_:c"}
		for k, x := range more {
			rel[k] = x
		}
		graph = append(graph, rel)
	}
	openssl, busybox, tool := recipe("openssl", "3.2.2"), recipe("busybox", "1.36.1"), recipe("tool-native", "9")
	vex("Fixed", "CVE-2024-0001", openssl, map[string]any{"security_statusNotes": "fix-file-included"})
	vex("NotAffected", "CVE-2024-0002", openssl, map[string]any{"security_impactStatement": "Only on another system"})
	vex("Fixed", "CVE-2023-0009", busybox, nil)
	vex("Fixed", "CVE-2024-0001", tool, nil)
	doc["@graph"] = graph
	withVex, _ := json.Marshal(doc)

	sb = e.want(201, "PUT", p2+"/sbom", api, withVex).json(t)
	if sb["packages"] != float64(2) || sb["vulnerabilities"] != float64(3) || sb["vulnerabilities_fixed"] != float64(2) ||
		sb["vulnerabilities_not_affected"] != float64(1) {
		t.Fatalf("SBOM with vulnerabilities: %v", sb)
	}
	r := e.want(200, "GET", p2+"/sbom/vulnerabilities", api, nil)
	var vulns []any
	json.Unmarshal(r.body, &vulns)
	if r.header.Get(headerTotal) != "3" || names(vulns, "id") != "CVE-2023-0009 CVE-2024-0001 CVE-2024-0002" {
		t.Fatalf("vulnerabilities: %s", r.body)
	}
	if v := vulns[2].(map[string]any); v["component"] != "openssl" || v["version"] != "3.2.2" || v["status"] != "not_affected" ||
		v["detail"] != "Only on another system" {
		t.Fatalf("CVE-2024-0002: %v", v)
	}
	json.Unmarshal(e.want(200, "GET", p2+"/sbom/vulnerabilities?q=cve-2024&status=fixed", api, nil).body, &vulns)
	if names(vulns, "id") != "CVE-2024-0001" {
		t.Fatalf("search in the vulnerabilities: %v", vulns)
	}
	json.Unmarshal(e.want(200, "GET", p2+"/sbom/vulnerabilities?q=busybox", api, nil).body, &vulns)
	if names(vulns, "id") != "CVE-2023-0009" {
		t.Fatalf("vulnerabilities of busybox: %v", vulns)
	}
	e.want(404, "GET", p2+"/sbom/vulnerabilities", other, nil)

	// The search over the releases knows a CVE.
	found := e.want(200, "GET", "/api/v1/tenants/acme/software?q=cve-2024-0001", api, nil).json(t)
	rec := found["vulnerabilities"].([]any)
	if len(rec) != 1 || len(found["matches"].([]any)) != 0 {
		t.Fatalf("search for a CVE: %v", found)
	}
	if v := rec[0].(map[string]any); v["id"] != "CVE-2024-0001" || v["status"] != "fixed" || v["component"] != "openssl" ||
		v["release"].(map[string]any)["id"] != rel2 || v["devices"] != float64(0) {
		t.Fatalf("CVE-2024-0001: %v", v)
	}
	if f := e.want(200, "GET", "/api/v1/tenants/other/software?q=cve-2024-0001", other, nil).json(t); len(f["vulnerabilities"].([]any)) != 0 {
		t.Fatalf("the other tenant finds: %v", f)
	}

	// Replaced by a document without them, they are gone.
	e.want(201, "PUT", p2+"/sbom", api, spdxDoc("image-2.0", [3]string{"libssl3", "3.2.3", "openssl"}))
	e.want(200, "GET", p2+"/sbom/vulnerabilities", api, nil)
	if f := e.want(200, "GET", "/api/v1/tenants/acme/software?q=cve-2024-0001", api, nil).json(t); len(f["vulnerabilities"].([]any)) != 0 {
		t.Fatalf("after the SBOM was replaced: %v", f)
	}
}

func TestSBOMUI(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	e.api.Cfg.OIDCIssuer, e.api.Cfg.OIDCClientID, e.api.Cfg.PublicURL = idp.srv.URL, "bitstort", e.srv.URL
	api := e.tenant("acme")
	rel1, _ := e.release("acme", api, "1.0")
	rel2, _ := e.release("acme", api, "2.0")
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "ada@example.com", "role": "operator"})
	e.want(201, "POST", "/api/v1/tenants/acme/users", api, map[string]any{"email": "vic@example.com", "role": "viewer"})
	idp.email, idp.subject = "ada@example.com", "sub-ada"
	b := e.browser()
	page1, page2 := "/ui/t/acme/releases/"+jsonNumber(rel1), "/ui/t/acme/releases/"+jsonNumber(rel2)

	b.mustGet(page1, "No SBOM.")
	csrf := b.csrf(page1)
	if _, body := b.postFile(page1+"/sbom", map[string]string{"csrf": csrf}, "file", "notes.json", []byte(`{"a": 1}`)); !strings.Contains(body, "neither an SPDX nor a CycloneDX document") {
		t.Fatalf("a wrong file:\n%s", body)
	}
	if _, body := b.postFile(page1+"/sbom", map[string]string{"csrf": "wrong"}, "file", "a.spdx.json", spdxDoc("a")); strings.Contains(body, "SBOM read") {
		t.Fatal("an upload without the token of the form was taken")
	}
	_, body := b.postFile(page1+"/sbom", map[string]string{"csrf": csrf}, "file", "image-1.0.spdx.json",
		spdxDoc("image-1.0", [3]string{"libssl3", "3.2.1", "openssl"}, [3]string{"libz1", "1.3", "zlib"}))
	for _, want := range []string{"SBOM read: 2 packages.", "image-1.0.spdx.json</a>, SPDX 3.0.1", "2 packages of 2 pieces of software",
		"<td>libssl3</td><td>3.2.1</td><td>openssl</td><td>MIT</td>", "Replace the SBOM", "1 to 2 of 2",
		`href="/api/v1/tenants/acme/releases/` + jsonNumber(rel1) + `/sbom/file"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("the release's page lacks %q:\n%s", want, body)
		}
	}
	// The link of the page gives the file to a person who is logged in.
	if code, file := b.get("/api/v1/tenants/acme/releases/" + jsonNumber(rel1) + "/sbom/file"); code != 200 || !strings.Contains(file, "spdx-context") {
		t.Fatalf("download from the page: %d", code)
	}
	if page := b.mustGet(page1+"?q=zlib", "<td>libz1</td>"); strings.Contains(page, "<td>libssl3</td>") {
		t.Fatal("the search in the packages shows all of them")
	}
	b.postFile(page2+"/sbom", map[string]string{"csrf": csrf}, "file", "image-2.0.spdx.json",
		spdxDoc("image-2.0", [3]string{"libssl3", "3.2.2", "openssl"}, [3]string{"curl", "8.7.1", "curl"}))
	cmp := b.mustGet(page2+"?with="+jsonNumber(rel1), "From image 1.0 to image 2.0")
	for _, want := range []string{"<td>openssl</td><td>3.2.1</td><td>3.2.2</td>", "<td>curl</td><td>8.7.1</td>", "<td>zlib</td><td>1.3</td>",
		"1 in another version, 1 new, 1 gone, 0 unchanged"} {
		if !strings.Contains(cmp, want) {
			t.Fatalf("the comparison lacks %q:\n%s", want, cmp)
		}
	}
	b.mustGet(page2+"?with=999", "The release to compare with has no SBOM.")

	// The list of releases marks them and has the search.
	b.mustGet("/ui/t/acme/releases", `<span class="tag">SBOM</span>`)
	b.mustGet("/ui/t/acme/software", "Find software")
	found := b.mustGet("/ui/t/acme/software?q=openssl", "<b>2</b> releases hold it")
	if !strings.Contains(found, "<b>0</b> devices run a release that holds it") || !strings.Contains(found, "image 2.0</a>") {
		t.Fatalf("the search:\n%s", found)
	}
	b.mustGet("/ui/t/acme/software?q=nothing-like-this", "No release holds software with")
	b.mustGet("/ui/t/acme/devices?release="+jsonNumber(rel1), "devices that run release "+jsonNumber(rel1))

	// What a build recorded about vulnerabilities.
	if page := b.mustGet(page1, "<td>libssl3</td>"); strings.Contains(page, "known vulnerabilities") {
		t.Fatal("an SBOM without vulnerabilities says it has some")
	}
	var doc map[string]any
	json.Unmarshal(spdxDoc("image-2.0", [3]string{"libssl3", "3.2.2", "openssl"}), &doc)
	doc["@graph"] = append(doc["@graph"].([]any),
		map[string]any{"type": "software_Package", "spdxId": "http://x/recipe/openssl", "name": "openssl",
			"software_packageVersion": "3.2.2", "software_primaryPurpose": "specification", "creationInfo": "_:c"},
		map[string]any{"type": "security_Vulnerability", "spdxId": "http://x/v/CVE-2024-0001", "creationInfo": "_:c"},
		map[string]any{"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": "http://x/vex/1",
			"from": "http://x/v/CVE-2024-0001", "to": []string{"http://x/recipe/openssl"},
			"security_statusNotes": "fix-file-included", "creationInfo": "_:c"})
	withVex, _ := json.Marshal(doc)
	_, body = b.postFile(page2+"/sbom", map[string]string{"csrf": csrf}, "file", "image-2.0.spdx.json", withVex)
	if !strings.Contains(body, "The build recorded 1 known vulnerabilities in this software: 1 fixed, 0 that do not affect it.") ||
		!strings.Contains(body, "<td>libssl3</td>") {
		t.Fatalf("a release with recorded vulnerabilities:\n%s", body)
	}
	vp := b.mustGet(page2+"?show=vulnerabilities", "<td>CVE-2024-0001</td><td>openssl</td><td>3.2.2</td>")
	if !strings.Contains(vp, `<span class="state finished">fixed</span></td><td>fix-file-included</td>`) || strings.Contains(vp, "<td>libssl3</td>") ||
		!strings.Contains(vp, "Show the packages") {
		t.Fatalf("the list of vulnerabilities:\n%s", vp)
	}
	b.mustGet(page2+"?show=vulnerabilities&q=nothing", "None with that text.")
	b.mustGet("/ui/t/acme/software?q=CVE-2024-0001", "What the SBOMs record about it")

	// The page asks the script for a progress line of each upload.
	for _, want := range []string{`data-upload="upload-progress"`, `data-upload="sbom-progress"`, `id="upload-progress"`, `id="sbom-progress"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("the release's page lacks %q", want)
		}
	}

	// Removed again.
	if _, body := b.post("/ui/t/acme/do/sbom-delete", map[string][]string{"csrf": {csrf}, "release": {jsonNumber(rel2)}}); !strings.Contains(body, "SBOM removed.") ||
		!strings.Contains(body, "No SBOM.") {
		t.Fatalf("after removing the SBOM:\n%s", body)
	}

	// A viewer reads it and is offered no upload.
	idp.email, idp.subject = "vic@example.com", "sub-vic"
	v := e.browser()
	if page := v.mustGet(page1, "<td>libssl3</td>"); strings.Contains(page, "Replace the SBOM") || strings.Contains(page, "Remove the SBOM") {
		t.Fatal("a viewer is offered to change the SBOM")
	}
	if _, body := v.postFile(page1+"/sbom", map[string]string{"csrf": v.csrf(page1)}, "file", "x.spdx.json", spdxDoc("x", [3]string{"a", "1", "a"})); strings.Contains(body, "SBOM read") {
		t.Fatal("a viewer replaced the SBOM")
	}
}
