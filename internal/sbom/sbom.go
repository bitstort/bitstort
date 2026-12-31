// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package sbom reads the list of packages out of a software bill of
// materials: SPDX 3 as JSON-LD (what a Yocto build writes for an image),
// SPDX 2 as JSON, or CycloneDX as JSON. The file may be compressed with
// zstd or gzip, and it may be a tar archive of SPDX 2 documents, as
// older Yocto releases write one for an image (IMAGE.spdx.tar.zst).
//
// Such a file can have tens of megabytes, most of it about single files.
// It is read as a stream and only the packages are kept, and with them
// what the document says about known vulnerabilities.
package sbom

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Package is one piece of software named by the document.
type Package struct {
	Name, Version string
	// License is the declared licence, as an SPDX expression where the
	// document has one.
	License string
	// PURL and CPE identify the software to other tools; either can be
	// empty.
	PURL, CPE string
	// Component is the software the package is a part of: a build
	// splits one piece of software into many packages, which all name
	// it in their package URL. Without one it is the package's name.
	Component string
}

// component takes the name out of a package URL:
// pkg:type/namespace/name@version?qualifiers#subpath.
func component(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimRight(rest, "/")
	i := strings.LastIndex(rest, "/")
	if i < 0 {
		// Only a type: no name.
		return ""
	}
	name, err := url.PathUnescape(rest[i+1:])
	if err != nil {
		return rest[i+1:]
	}
	return name
}

// Vulnerability is what the document says about one known vulnerability
// of one piece of software: a build records the ones it has patched and
// the ones that do not apply.
type Vulnerability struct {
	// ID is the identifier, such as CVE-2024-1234.
	ID string
	// Component and Version name the software.
	Component, Version string
	// Status is "fixed", "not_affected", "affected" or
	// "under_investigation".
	Status string
	// Detail is what the document says to it, such as why the software
	// is not affected.
	Detail string
}

// Document is what was read.
type Document struct {
	// Format is "spdx" or "cyclonedx".
	Format      string
	SpecVersion string
	// Name is the name the document gives itself or its subject.
	Name     string
	Packages []Package
	// Vulnerabilities the document itself records; SPDX 3 only.
	Vulnerabilities []Vulnerability
	// Archive: the file was a tar archive of documents, not one JSON
	// document.
	Archive bool
}

// MaxPackages is how many packages a document may name.
const MaxPackages = 200000

const (
	// maxUnpacked is how large a compressed file may be once unpacked.
	maxUnpacked = 4 << 30
	// maxMembers is how many documents an archive may hold.
	maxMembers = 200000
)

// ErrFormat wraps what is wrong with a document.
var ErrFormat = errors.New("not a usable SBOM")

func bad(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, args...)...)
}

// ref is a reference to another element: its identifier, or in some
// serializations the element itself.
type ref string

func (r *ref) UnmarshalJSON(raw []byte) error {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		*r = ref(s)
		return nil
	}
	var o struct {
		ID  string `json:"spdxId"`
		AID string `json:"@id"`
	}
	if json.Unmarshal(raw, &o) == nil {
		*r = ref(o.ID + o.AID)
	}
	return nil
}

// refs is one reference or a list of them.
type refs []ref

func (r *refs) UnmarshalJSON(raw []byte) error {
	var list []ref
	if json.Unmarshal(raw, &list) == nil {
		*r = list
		return nil
	}
	var one ref
	one.UnmarshalJSON(raw)
	if one != "" {
		*r = refs{one}
	}
	return nil
}

// spdx3 is an element of the graph of an SPDX 3 document, with the
// fields that are looked at.
type spdx3 struct {
	Type    string `json:"type"`
	AType   string `json:"@type"`
	ID      string `json:"spdxId"`
	AID     string `json:"@id"`
	Name    string `json:"name"`
	Version string `json:"software_packageVersion"`
	Purpose string `json:"software_primaryPurpose"`
	PURL    string `json:"software_packageUrl"`
	IDs     []struct {
		Type       string `json:"externalIdentifierType"`
		Identifier string `json:"identifier"`
	} `json:"externalIdentifier"`
	From         ref             `json:"from"`
	To           refs            `json:"to"`
	Relationship string          `json:"relationshipType"`
	Expression   string          `json:"simplelicensing_licenseExpression"`
	CreationInfo json.RawMessage `json:"creationInfo"`
	// Of a statement on a vulnerability.
	StatusNotes   string `json:"security_statusNotes"`
	Impact        string `json:"security_impactStatement"`
	Justification string `json:"security_justificationType"`
	Action        string `json:"security_actionStatement"`
}

// vex is a statement of an SPDX 3 document on a vulnerability: from the
// vulnerability to the software it is about.
type vex struct {
	from           string
	to             []string
	status, detail string
}

type spdx2 struct {
	ID       string `json:"SPDXID"`
	Name     string `json:"name"`
	Version  string `json:"versionInfo"`
	Declared string `json:"licenseDeclared"`
	Conclude string `json:"licenseConcluded"`
	Purpose  string `json:"primaryPackagePurpose"`
	Refs     []struct {
		Type    string `json:"referenceType"`
		Locator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

type cyclone struct {
	Type     string `json:"type"`
	Group    string `json:"group"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	CPE      string `json:"cpe"`
	Licenses []struct {
		Expression string `json:"expression"`
		License    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"license"`
	} `json:"licenses"`
	Components []cyclone `json:"components"`
}

type reader struct {
	dec *json.Decoder
	doc Document

	context, bomFormat, spdxVersion string
	sawGraph                        bool

	// SPDX 2: the packages, and the relationships that lead from this
	// document into another one.
	p2   []spdx2
	rel2 []relation2

	// SPDX 3: the vulnerabilities by their identifier in the document,
	// and what is said about them.
	vulns map[string]string
	vex   []vex

	// SPDX 3: the packages with their identifier and purpose, the
	// licence expressions, and which package declares which.
	p3       []spdx3
	licenses map[string]string
	declared map[string][]string

	packages []Package
}

// relation2 is a relationship of an SPDX 2 document.
type relation2 struct {
	Element string `json:"spdxElementId"`
	Related string `json:"relatedSpdxElement"`
	Type    string `json:"relationshipType"`
}

func (r *reader) add(p Package) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return nil
	}
	if p.Component == "" {
		p.Component = component(p.PURL)
	}
	if p.Component == "" {
		p.Component = p.Name
	}
	if len(r.packages) >= MaxPackages {
		return bad("more than %d packages", MaxPackages)
	}
	r.packages = append(r.packages, p)
	return nil
}

// skip passes over the value that comes next.
func (r *reader) skip() error {
	depth := 0
	for {
		t, err := r.dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// each calls fn for every entry of the array that comes next; fn decodes
// the entry. A value that is no array is passed over.
func (r *reader) each(fn func() error) error {
	t, err := r.dec.Token()
	if err != nil {
		return err
	}
	if t != json.Delim('[') {
		if d, ok := t.(json.Delim); ok && d == '{' {
			// Already inside the object: read to its end.
			for depth := 1; depth > 0; {
				t, err := r.dec.Token()
				if err != nil {
					return err
				}
				switch t {
				case json.Delim('{'), json.Delim('['):
					depth++
				case json.Delim('}'), json.Delim(']'):
					depth--
				}
			}
		}
		return nil
	}
	for r.dec.More() {
		if err := fn(); err != nil {
			return err
		}
	}
	_, err = r.dec.Token()
	return err
}

var versionInAddress = regexp.MustCompile(`/(\d+\.\d+(?:\.\d+)?)/`)

// Parse reads a document. An error that wraps ErrFormat says what in the
// document is not as it should be; any other error is one of reading.
func Parse(in io.Reader) (*Document, error) {
	buf := bufio.NewReaderSize(in, 64<<10)
	// Compressed, perhaps: unpack it, as often as it is packed, which
	// is once.
	var plain io.Reader = buf
	for range 2 {
		head, _ := buf.Peek(4)
		switch {
		// zstd data, or one of the frames a compressor that works in
		// parallel puts before it, which a reader skips.
		case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}),
			len(head) == 4 && head[0]&0xf0 == 0x50 && bytes.Equal(head[1:], []byte{0x2a, 0x4d, 0x18}):
			z, err := zstd.NewReader(buf, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(1<<30))
			if err != nil {
				return nil, bad("the file is not complete zstd data")
			}
			defer z.Close()
			plain = z
		case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
			z, err := gzip.NewReader(buf)
			if err != nil {
				return nil, bad("the file is not complete gzip data")
			}
			defer z.Close()
			plain = z
		default:
			plain = nil
		}
		if plain == nil {
			break
		}
		buf = bufio.NewReaderSize(&unpacked{in: plain, left: maxUnpacked}, 64<<10)
	}
	head, err := buf.Peek(512)
	if err != nil && err != io.EOF {
		return nil, damaged(err)
	}
	var docs []*reader
	archive := len(head) >= 262 && string(head[257:262]) == "ustar"
	if archive {
		if docs, err = parseArchive(buf); err != nil {
			return nil, err
		}
	} else {
		r, err := parseOne(buf)
		if err != nil {
			return nil, err
		}
		if r.doc.Format == "" {
			return nil, bad("the file is neither an SPDX nor a CycloneDX document")
		}
		docs = []*reader{r}
	}
	doc, err := combine(docs)
	if err != nil {
		return nil, err
	}
	doc.Archive = archive
	return doc, nil
}

// unpacked limits what comes out of a compressed file.
type unpacked struct {
	in   io.Reader
	left int64
}

func (u *unpacked) Read(p []byte) (int, error) {
	if u.left <= 0 {
		return 0, bad("unpacked, the file is larger than %d GiB", maxUnpacked>>30)
	}
	if int64(len(p)) > u.left {
		p = p[:u.left]
	}
	n, err := u.in.Read(p)
	u.left -= int64(n)
	if err != nil && err != io.EOF && !errors.Is(err, ErrFormat) {
		return n, damaged(err)
	}
	return n, err
}

// damaged tells an error in packed data, which is one of the file, from
// one of reading it.
func damaged(err error) error {
	if errors.Is(err, tar.ErrHeader) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, gzip.ErrChecksum) ||
		errors.Is(err, gzip.ErrHeader) || errors.Is(err, zstd.ErrMagicMismatch) || errors.Is(err, zstd.ErrCRCMismatch) ||
		errors.Is(err, zstd.ErrUnexpectedBlockSize) || errors.Is(err, zstd.ErrBlockTooSmall) ||
		errors.Is(err, zstd.ErrCompressedSizeTooBig) || errors.Is(err, zstd.ErrReservedBlockType) ||
		errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded) ||
		errors.Is(err, zstd.ErrFrameSizeMismatch) || errors.Is(err, zstd.ErrFrameSizeExceeded) {
		return bad("the file is damaged or cut off")
	}
	return err
}

// parseArchive reads the documents of a tar archive. What is no SPDX or
// CycloneDX document in it is passed over.
func parseArchive(in io.Reader) ([]*reader, error) {
	var docs []*reader
	tr := tar.NewReader(in)
	for members := 0; ; members++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, damaged(err)
		}
		if members >= maxMembers {
			return nil, bad("more than %d files in the archive", maxMembers)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json") || path.Base(h.Name) == "index.json" {
			continue
		}
		r, err := parseOne(tr)
		if err != nil {
			if errors.Is(err, ErrFormat) {
				return nil, bad("%s in the archive: %s", path.Base(h.Name), strings.TrimPrefix(err.Error(), ErrFormat.Error()+": "))
			}
			return nil, err
		}
		if r.doc.Format != "" {
			docs = append(docs, r)
		}
	}
	if len(docs) == 0 {
		return nil, bad("the archive holds no SPDX or CycloneDX document")
	}
	return docs, nil
}

// parseOne reads one JSON document. Format stays empty if it is neither
// SPDX nor CycloneDX.
func parseOne(in io.Reader) (*reader, error) {
	r := &reader{dec: json.NewDecoder(in), licenses: map[string]string{}, declared: map[string][]string{},
		vulns: map[string]string{}}
	if t, err := r.dec.Token(); err != nil || t != json.Delim('{') {
		if err != nil && !isSyntax(err) && err != io.EOF {
			return nil, err
		}
		return nil, bad("the file is not a JSON document")
	}
	for r.dec.More() {
		t, err := r.dec.Token()
		if err != nil {
			return nil, r.fail(err)
		}
		key, _ := t.(string)
		if err := r.member(key); err != nil {
			return nil, r.fail(err)
		}
	}
	switch {
	case r.sawGraph && strings.Contains(r.context, "spdx"):
		r.doc.Format = "spdx"
		if r.doc.SpecVersion == "" {
			if m := versionInAddress.FindStringSubmatch(r.context); m != nil {
				r.doc.SpecVersion = m[1]
			}
		}
		if err := r.finish3(); err != nil {
			return nil, err
		}
	case strings.HasPrefix(r.spdxVersion, "SPDX-"):
		r.doc.Format, r.doc.SpecVersion = "spdx", strings.TrimPrefix(r.spdxVersion, "SPDX-")
	case strings.EqualFold(r.bomFormat, "CycloneDX"):
		r.doc.Format = "cyclonedx"
	}
	return r, nil
}

// package2 makes a package of an SPDX 2 one.
func package2(p spdx2) Package {
	out := Package{Name: p.Name, Version: p.Version, License: license2(p.Declared)}
	if out.License == "" {
		out.License = license2(p.Conclude)
	}
	out.PURL, out.CPE = refs2(p)
	return out
}

// refs2 is the package URL and the CPE of an SPDX 2 package. The type
// of such a reference is a word, or the address that stands for it.
func refs2(p spdx2) (purl, cpe string) {
	for _, ref := range p.Refs {
		typ := ref.Type[strings.LastIndexAny(ref.Type, "/#")+1:]
		switch {
		case typ == "purl" && purl == "":
			purl = ref.Locator
		case strings.HasPrefix(typ, "cpe") && cpe == "":
			cpe = ref.Locator
		}
	}
	return purl, cpe
}

// external splits a reference into another document of an archive,
// "DocumentRef-NAME:SPDXRef-ID", into the name of that document and the
// identifier in it.
func external(ref string) (doc, id string, ok bool) {
	rest, found := strings.CutPrefix(ref, "DocumentRef-")
	if !found {
		return "", "", false
	}
	i := strings.LastIndex(rest, ":")
	if i < 0 {
		return "", "", false
	}
	return rest[:i], rest[i+1:], true
}

// combine makes one document of what was read. Of an archive of SPDX 2
// documents as a Yocto build writes it, one document is that of the
// image and says which packages of the other documents the image
// contains; those are its software, and not the recipes and the tools of
// the build, which the archive describes too.
func combine(docs []*reader) (*Document, error) {
	out := docs[0]
	contained := map[[2]string]bool{}
	for _, d := range docs {
		holds := false
		for _, rel := range d.rel2 {
			if doc, id, ok := external(rel.Related); ok && rel.Type == "CONTAINS" {
				contained[[2]string{doc, id}] = true
				holds = true
			}
		}
		if holds {
			out = d
		}
	}
	// The packages of each SPDX 2 document, by the document's name.
	type key = [2]string
	byID := map[key]spdx2{}
	if len(contained) > 0 {
		for _, d := range docs {
			for _, p := range d.p2 {
				byID[key{d.doc.Name, p.ID}] = p
			}
		}
	}
	for _, d := range docs {
		// A package says in a relationship which recipe it was made
		// from; the recipe has the CPE.
		from := map[string]key{}
		if len(contained) > 0 {
			for _, rel := range d.rel2 {
				if doc, id, ok := external(rel.Related); ok && rel.Type == "GENERATED_FROM" {
					from[rel.Element] = key{doc, id}
				}
			}
		}
		for _, p := range d.p2 {
			if len(contained) > 0 && !contained[key{d.doc.Name, p.ID}] {
				continue
			}
			pkg := package2(p)
			if recipe, ok := byID[from[p.ID]]; ok {
				pkg.Component = recipe.Name
				if _, cpe := refs2(recipe); pkg.CPE == "" {
					pkg.CPE = cpe
				}
			}
			if err := out.add(pkg); err != nil {
				return nil, err
			}
		}
		if d != out {
			// Packages of a CycloneDX or SPDX 3 document.
			for _, p := range d.packages {
				if err := out.add(p); err != nil {
					return nil, err
				}
			}
			out.doc.Vulnerabilities = append(out.doc.Vulnerabilities, d.doc.Vulnerabilities...)
		}
	}
	r := out
	if len(r.packages) == 0 {
		return nil, bad("the document names no package")
	}
	// The same package is often named more than once.
	sort.Slice(r.packages, func(i, j int) bool {
		a, b := r.packages[i], r.packages[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		// Of two entries for the same package, the one that says more
		// comes first and is kept.
		return len(a.License)+len(a.PURL)+len(a.CPE) > len(b.License)+len(b.PURL)+len(b.CPE)
	})
	for i, p := range r.packages {
		if i > 0 && p.Name == r.packages[i-1].Name && p.Version == r.packages[i-1].Version {
			continue
		}
		r.doc.Packages = append(r.doc.Packages, p)
	}
	v := r.doc.Vulnerabilities
	sort.SliceStable(v, func(i, j int) bool {
		if v[i].ID != v[j].ID {
			return v[i].ID < v[j].ID
		}
		return v[i].Component < v[j].Component
	})
	r.doc.Vulnerabilities = nil
	for i, x := range v {
		if i > 0 && x.ID == v[i-1].ID && x.Component == v[i-1].Component {
			continue
		}
		r.doc.Vulnerabilities = append(r.doc.Vulnerabilities, x)
	}
	return &r.doc, nil
}

func isSyntax(err error) bool {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	return errors.As(err, &syntax) || errors.As(err, &typ) || errors.Is(err, io.ErrUnexpectedEOF)
}

// fail turns an error of the JSON decoder into one about the document.
func (r *reader) fail(err error) error {
	if errors.Is(err, ErrFormat) {
		return err
	}
	if isSyntax(err) || err == io.EOF {
		return bad("the file is not a complete JSON document")
	}
	return err
}

// member reads the value of one member of the document.
func (r *reader) member(key string) error {
	switch key {
	case "@context":
		var v any
		if err := r.dec.Decode(&v); err != nil {
			return err
		}
		r.context = fmt.Sprint(v)
		return nil
	case "@graph":
		r.sawGraph = true
		return r.each(r.element3)
	case "spdxVersion":
		return r.dec.Decode(&r.spdxVersion)
	case "bomFormat":
		return r.dec.Decode(&r.bomFormat)
	case "specVersion":
		// CycloneDX; a string, in old documents a number.
		var v any
		if err := r.dec.Decode(&v); err != nil {
			return err
		}
		r.doc.SpecVersion = fmt.Sprint(v)
		return nil
	case "name":
		var v any
		if err := r.dec.Decode(&v); err != nil {
			return err
		}
		if s, ok := v.(string); ok {
			r.doc.Name = s
		}
		return nil
	case "metadata":
		var meta struct {
			Component struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
		}
		if err := r.dec.Decode(&meta); err != nil {
			return err
		}
		if r.doc.Name == "" {
			r.doc.Name = strings.TrimSpace(meta.Component.Name + " " + meta.Component.Version)
		}
		return nil
	case "packages":
		return r.each(func() error {
			var p spdx2
			if err := r.dec.Decode(&p); err != nil {
				return err
			}
			if len(r.p2) >= MaxPackages {
				return bad("more than %d packages", MaxPackages)
			}
			r.p2 = append(r.p2, p)
			return nil
		})
	case "relationships":
		return r.each(func() error {
			var rel relation2
			if err := r.dec.Decode(&rel); err != nil {
				return err
			}
			// Only those that lead into another document are needed.
			if strings.HasPrefix(rel.Related, "DocumentRef-") && (rel.Type == "CONTAINS" || rel.Type == "GENERATED_FROM") {
				r.rel2 = append(r.rel2, rel)
			}
			return nil
		})
	case "components":
		return r.each(func() error {
			var c cyclone
			if err := r.dec.Decode(&c); err != nil {
				return err
			}
			return r.component(c, 0)
		})
	}
	return r.skip()
}

// license2 leaves out the words SPDX 2 has for "not said".
func license2(s string) string {
	if s == "NOASSERTION" || s == "NONE" {
		return ""
	}
	return s
}

func (r *reader) component(c cyclone, depth int) error {
	// Single files and data sets are not what is asked for.
	if c.Type != "file" && c.Type != "data" {
		name := c.Name
		if c.Group != "" && name != "" {
			name = c.Group + "/" + name
		}
		var lic []string
		for _, l := range c.Licenses {
			for _, s := range []string{l.Expression, l.License.ID, l.License.Name} {
				if s != "" {
					lic = append(lic, s)
					break
				}
			}
		}
		if err := r.add(Package{Name: name, Version: c.Version, License: strings.Join(lic, " AND "),
			PURL: c.PURL, CPE: c.CPE}); err != nil {
			return err
		}
	}
	if depth > 32 {
		return nil
	}
	for _, sub := range c.Components {
		if err := r.component(sub, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// element3 reads one element of the graph of an SPDX 3 document.
func (r *reader) element3() error {
	var e spdx3
	if err := r.dec.Decode(&e); err != nil {
		return err
	}
	typ, id := e.Type+e.AType, e.ID+e.AID
	switch {
	case strings.HasSuffix(typ, "SpdxDocument"):
		if e.Name != "" {
			r.doc.Name = e.Name
		}
		var info struct {
			SpecVersion string `json:"specVersion"`
		}
		if json.Unmarshal(e.CreationInfo, &info) == nil && info.SpecVersion != "" {
			r.doc.SpecVersion = info.SpecVersion
		}
	case strings.HasSuffix(typ, "software_Package"), typ == "Package":
		if len(r.p3) >= 4*MaxPackages {
			return bad("more than %d packages", 4*MaxPackages)
		}
		e.ID, e.CreationInfo = id, nil
		r.p3 = append(r.p3, e)
	case strings.HasSuffix(typ, "LicenseExpression"):
		r.licenses[id] = e.Expression
	case strings.HasSuffix(typ, "security_Vulnerability"):
		// Its name is among its identifiers, or the end of its address.
		name := e.Name
		for _, x := range e.IDs {
			if x.Type == "cve" && x.Identifier != "" {
				name = x.Identifier
			}
		}
		if name == "" {
			name = id[strings.LastIndex(id, "/")+1:]
		}
		r.vulns[id] = name
	case strings.Contains(typ, "security_Vex") && strings.HasSuffix(typ, "VulnAssessmentRelationship"):
		v := vex{from: string(e.From)}
		switch {
		case strings.Contains(typ, "VexFixed"):
			v.status = "fixed"
		case strings.Contains(typ, "VexNotAffected"):
			v.status = "not_affected"
		case strings.Contains(typ, "VexAffected"):
			v.status = "affected"
		default:
			v.status = "under_investigation"
		}
		var say []string
		for _, text := range []string{e.Impact, e.Action, e.Justification, e.StatusNotes} {
			if text != "" {
				say = append(say, text)
			}
		}
		v.detail = strings.Join(say, "; ")
		for _, to := range e.To {
			v.to = append(v.to, string(to))
		}
		if len(r.vex) < 4*MaxPackages {
			r.vex = append(r.vex, v)
		}
	case e.Relationship == "hasDeclaredLicense":
		for _, to := range e.To {
			r.declared[string(e.From)] = append(r.declared[string(e.From)], string(to))
		}
	}
	return nil
}

// finish3 chooses the packages of an SPDX 3 document. A build system
// names, beside what is installed, the sources and the recipes it was
// built from, and its own tools. Where the document marks packages as
// installed, those are the software of the image; otherwise everything
// that is not marked as source or as a description of how to build.
func (r *reader) finish3() error {
	installed := false
	for _, e := range r.p3 {
		if e.Purpose == "install" {
			installed = true
			break
		}
	}
	for _, e := range r.p3 {
		switch {
		case installed && e.Purpose != "install":
			continue
		case e.Purpose == "source", e.Purpose == "specification", e.Purpose == "archive", e.Purpose == "patch":
			continue
		}
		p := Package{Name: e.Name, Version: e.Version, PURL: e.PURL}
		for _, x := range e.IDs {
			switch {
			case x.Type == "packageUrl" && p.PURL == "":
				p.PURL = x.Identifier
			case strings.HasPrefix(x.Type, "cpe") && p.CPE == "":
				p.CPE = x.Identifier
			}
		}
		var lic []string
		for _, l := range r.declared[e.ID] {
			if expr := r.licenses[l]; expr != "" {
				lic = append(lic, expr)
			}
		}
		sort.Strings(lic)
		p.License = strings.Join(lic, " AND ")
		if err := r.add(p); err != nil {
			return err
		}
	}
	// What the document says about vulnerabilities is said of the
	// recipes, those of the build's own tools included. Kept is what is
	// about software of the image: a recipe that an installed package
	// names as the software it is a part of.
	software := map[string]bool{}
	for _, p := range r.packages {
		software[p.Component] = true
	}
	byID := map[string]int{}
	for i, e := range r.p3 {
		byID[e.ID] = i
	}
	for _, v := range r.vex {
		name := r.vulns[v.from]
		if name == "" {
			name = v.from[strings.LastIndex(v.from, "/")+1:]
		}
		for _, to := range v.to {
			i, ok := byID[to]
			if !ok || (installed && !software[r.p3[i].Name]) {
				continue
			}
			r.doc.Vulnerabilities = append(r.doc.Vulnerabilities, Vulnerability{ID: name, Component: r.p3[i].Name,
				Version: r.p3[i].Version, Status: v.status, Detail: v.detail})
		}
	}
	return nil
}
