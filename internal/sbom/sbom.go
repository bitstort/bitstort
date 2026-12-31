// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package sbom reads the list of packages out of a software bill of
// materials: SPDX 3 as JSON-LD (what a Yocto build writes for an image),
// SPDX 2 as JSON, or CycloneDX as JSON.
//
// Such a file can have tens of megabytes, most of it about single files.
// It is read as a stream and only the packages are kept.
package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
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

// Document is what was read.
type Document struct {
	// Format is "spdx" or "cyclonedx".
	Format      string
	SpecVersion string
	// Name is the name the document gives itself or its subject.
	Name     string
	Packages []Package
}

// MaxPackages is how many packages a document may name.
const MaxPackages = 200000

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
}

type spdx2 struct {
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

	// SPDX 3: the packages with their identifier and purpose, the
	// licence expressions, and which package declares which.
	p3       []spdx3
	licenses map[string]string
	declared map[string][]string

	packages []Package
}

func (r *reader) add(p Package) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return nil
	}
	if p.Component = component(p.PURL); p.Component == "" {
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
	r := &reader{dec: json.NewDecoder(in), licenses: map[string]string{}, declared: map[string][]string{}}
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
	default:
		return nil, bad("the file is neither an SPDX nor a CycloneDX document")
	}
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
			out := Package{Name: p.Name, Version: p.Version, License: license2(p.Declared)}
			if out.License == "" {
				out.License = license2(p.Conclude)
			}
			for _, ref := range p.Refs {
				switch {
				case ref.Type == "purl" && out.PURL == "":
					out.PURL = ref.Locator
				case strings.HasPrefix(ref.Type, "cpe") && out.CPE == "":
					out.CPE = ref.Locator
				}
			}
			return r.add(out)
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
	return nil
}
