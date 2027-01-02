// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package swdesc reads from a .swu which hardware it is made for.
//
// A .swu is a cpio archive whose first file is sw-description. There the
// one who built it says on which revisions of the hardware the software
// runs, with hardware-compatibility: a list of revisions, each a word or,
// after "#RE:", a regular expression. One .swu can be made for several
// boards: a section named after a board holds what is for that board
// alone, its own list among it, and SWUpdate on a device looks first in
// the section of its board and then at what is common.
//
// A device knows its board and its revision, from /etc/hwrevision, and
// refuses a .swu that is not for it. The server reads the same lists to
// say so before the device is asked to try.
package swdesc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Hardware is what a .swu says about the hardware it is made for.
type Hardware struct {
	// Boards: for a board that has a section of its own, the revisions
	// the .swu accepts.
	Boards map[string][]string `json:"boards"`
	// Others: the revisions accepted of any other board. Empty: no
	// other board is accepted.
	Others []string `json:"others"`
}

// ErrNone: the .swu has no sw-description that can be read, or says
// nothing about hardware. Nothing is known then, and nothing is checked.
var ErrNone = errors.New("no hardware compatibility in the .swu")

// maxDescription is the most of a sw-description that is read.
const maxDescription = 4 << 20

// Read reads the hardware a .swu is made for from the start of the file.
func Read(r io.Reader) (*Hardware, error) {
	text, err := description(r)
	if err != nil {
		return nil, err
	}
	return Parse(text)
}

// Description is what the server reads from a sw-description.
type Description struct {
	// Hardware the .swu is made for; nil if it does not say.
	Hardware *Hardware
	// SBOM holds the sha256 of each SBOM the release is made of, as the
	// .swu lists them with "sbom", in small letters and sorted. The
	// SBOMs are not in the .swu: the hashes bind them to it.
	SBOM []string
}

// Describe reads the start of a .swu. ErrNone: its sw-description cannot
// be read at all.
func Describe(r io.Reader) (*Description, error) {
	text, err := description(r)
	if err != nil {
		return nil, err
	}
	root, err := parseText(text)
	if err != nil {
		return nil, err
	}
	d := &Description{}
	if d.SBOM, err = (tree{root}).hashes("sbom"); err != nil {
		return nil, err
	}
	if hw, err := Parse(text); err == nil {
		d.Hardware = hw
	}
	return d, nil
}

// description returns the first file of a cpio archive, which must be
// sw-description, in the format SWUpdate takes: "new ASCII", with or
// without checksum.
func description(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	header := make([]byte, 110)
	if _, err := io.ReadFull(br, header); err != nil {
		return nil, ErrNone
	}
	if magic := string(header[:6]); magic != "070701" && magic != "070702" {
		return nil, ErrNone
	}
	field := func(i int) (int64, error) {
		return strconv.ParseInt(string(header[6+8*i:14+8*i]), 16, 64)
	}
	size, err1 := field(6)
	nameSize, err2 := field(11)
	if err1 != nil || err2 != nil || nameSize < 1 || nameSize > 4096 || size < 1 || size > maxDescription {
		return nil, ErrNone
	}
	// The name ends with a zero byte, and the data starts at the next
	// multiple of four bytes, counted from the start of the header.
	name := make([]byte, nameSize+(4-(110+nameSize)%4)%4)
	if _, err := io.ReadFull(br, name); err != nil {
		return nil, ErrNone
	}
	if strings.TrimRight(string(name[:nameSize]), "\x00") != "sw-description" {
		return nil, ErrNone
	}
	text := make([]byte, size)
	if _, err := io.ReadFull(br, text); err != nil {
		return nil, ErrNone
	}
	return text, nil
}

// Parse reads the hardware from the text of a sw-description, in either
// of its two formats: libconfig or JSON. One that is encrypted, or that a
// program on the device reads in its own way, is not understood: ErrNone.
func Parse(text []byte) (*Hardware, error) {
	software, err := parseText(text)
	if err != nil {
		return nil, err
	}
	t := tree{software}
	// Every section at the top can be that of a board.
	others := t.accepted("")
	hw := &Hardware{Boards: map[string][]string{}, Others: others}
	found := len(others) > 0
	for _, board := range groups(software) {
		list := t.accepted(board)
		found = found || len(list) > 0
		if !slices.Equal(list, others) {
			hw.Boards[board] = list
		}
	}
	if !found {
		return nil, ErrNone
	}
	return hw, nil
}

// parseText returns what is under "software" in a sw-description.
func parseText(text []byte) (map[string]any, error) {
	var root map[string]any
	if trimmed := strings.TrimSpace(string(text)); strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
			return nil, ErrNone
		}
	} else {
		p := &parser{text: text}
		var err error
		if root, err = p.settings(0, false); err != nil {
			return nil, ErrNone
		}
	}
	software, ok := root["software"].(map[string]any)
	if !ok {
		return nil, ErrNone
	}
	return software, nil
}

// BadHashError: an entry that must be a sha256 is something else.
// SWUpdate refuses such a .swu on every device that reads the entry.
type BadHashError struct{ Field, Entry string }

func (e *BadHashError) Error() string {
	return fmt.Sprintf("%s in sw-description: %s is not a sha256, which is 64 hexadecimal digits", e.Field, e.Entry)
}

// hashes returns the sha256 values a field holds, a string or a list of
// strings, wherever SWUpdate could look for the field: at the top, in the
// section of a board, and in a software set and mode. A release can list
// other SBOMs for another board, so all of them are the release's. As
// in SWUpdate, the field must hold hashes and nothing else, and a list
// is not empty.
func (t tree) hashes(field string) ([]string, error) {
	out := []string{}
	add := func(v any) error {
		s, ok := v.(string)
		if !ok {
			return &BadHashError{field, fmt.Sprintf("%v", v)}
		}
		if len(s) != 64 || strings.Trim(s, "0123456789abcdefABCDEF") != "" {
			return &BadHashError{field, `"` + s + `"`}
		}
		if s = strings.ToLower(s); !slices.Contains(out, s) {
			out = append(out, s)
		}
		return nil
	}
	var walk func(path []string, depth int) error
	walk = func(path []string, depth int) error {
		section, at := t.find(path)
		if section == nil {
			return nil
		}
		switch v := section[field].(type) {
		case nil:
		case []any:
			if len(v) == 0 {
				return &BadHashError{field, "an empty list"}
			}
			for _, e := range v {
				if err := add(e); err != nil {
					return err
				}
			}
		default:
			if err := add(v); err != nil {
				return err
			}
		}
		// <board>.<set>.<mode> is as deep as SWUpdate looks.
		if depth == 3 {
			return nil
		}
		for _, name := range groups(section) {
			if err := walk(append(slices.Clone(at), name), depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(nil, 0); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}

// Fits reports whether a device of this board and revision is accepted.
// It is the rule the database applies, here for the tests and for a
// message.
func (h *Hardware) Fits(board, revision string) bool {
	list, own := h.Boards[board]
	if !own {
		list = h.Others
	}
	return slices.ContainsFunc(list, func(e string) bool {
		if re, isRE := strings.CutPrefix(e, "#RE:"); isRE {
			return matchRE(re, revision)
		}
		return e == revision
	})
}

// tree is the part of a sw-description under "software".
type tree struct{ root map[string]any }

// groups returns the names of the sections in a section, sorted.
func groups(section map[string]any) []string {
	names := []string{}
	for name, v := range section {
		if _, ok := v.(map[string]any); ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// find is the section at a path, as SWUpdate finds it: a section that
// holds "ref" stands for the section it points to. It returns the path
// where it ended, too, because what is looked up next is looked up there.
func (t tree) find(path []string) (map[string]any, []string) {
	for range 10 {
		var node any = t.root
		for _, name := range path {
			section, ok := node.(map[string]any)
			if !ok {
				return nil, nil
			}
			node = section[name]
		}
		section, ok := node.(map[string]any)
		if !ok {
			return nil, nil
		}
		ref, ok := section["ref"].(string)
		if !ok {
			return section, path
		}
		// "#./name" starts at the section that holds the one with the
		// link, and ".." goes one further up.
		if !strings.HasPrefix(ref, "#") || len(ref) < 3 || len(path) == 0 {
			return nil, nil
		}
		next := slices.Clone(path[:len(path)-1])
		for _, step := range strings.Split(ref[1:], "/") {
			switch step {
			case "", ".":
			case "..":
				if len(next) == 0 {
					return nil, nil
				}
				next = next[:len(next)-1]
			default:
				next = append(next, step)
			}
		}
		path = next
	}
	return nil, nil
}

// list is the hardware-compatibility of the section at a path, and
// whether there is one.
func (t tree) list(path []string) ([]string, bool) {
	section, _ := t.find(path)
	if section == nil {
		return nil, false
	}
	entries, ok := section["hardware-compatibility"].([]any)
	if !ok {
		return nil, false
	}
	out := []string{}
	for _, e := range entries {
		// SWUpdate takes the strings and skips everything else.
		if s, ok := e.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out, true
}

// accepted returns the revisions the description accepts of a board.
//
// SWUpdate looks for the list in four places and takes the first it
// finds: <board>.<set>.<mode>, <set>.<mode>, <board>, and the top. Set
// and mode are chosen on the device and the server does not know them,
// so every set and mode there is counts: the answer is every revision
// the device could be accepted with, and never fewer.
func (t tree) accepted(board string) []string {
	out := []string{}
	add := func(list []string) {
		for _, e := range list {
			if !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	modes := func(prefix []string) {
		section, at := t.find(prefix)
		if section == nil {
			return
		}
		for _, set := range groups(section) {
			inner, innerAt := t.find(append(slices.Clone(at), set))
			if inner == nil {
				continue
			}
			for _, mode := range groups(inner) {
				if list, ok := t.list(append(slices.Clone(innerAt), mode)); ok {
					add(list)
				}
			}
		}
	}
	own := false
	if board != "" {
		modes([]string{board})
		var list []string
		if list, own = t.list([]string{board}); own {
			add(list)
		}
	}
	modes(nil)
	if !own {
		if list, ok := t.list(nil); ok {
			add(list)
		}
	}
	slices.Sort(out)
	return out
}

// bare is a value of a libconfig file that is not a string: a number or
// a truth value.
type bare string

// parser reads the libconfig format as far as sw-description needs it.
type parser struct {
	text []byte
	pos  int
}

var errSyntax = errors.New("syntax")

func (p *parser) space() {
	for p.pos < len(p.text) {
		c := p.text[p.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			p.pos++
		case c == '#' || (c == '/' && p.peek(1) == '/'):
			for p.pos < len(p.text) && p.text[p.pos] != '\n' {
				p.pos++
			}
		case c == '/' && p.peek(1) == '*':
			end := strings.Index(string(p.text[p.pos+2:]), "*/")
			if end < 0 {
				p.pos = len(p.text)
				return
			}
			p.pos += end + 4
		default:
			return
		}
	}
}

func (p *parser) peek(n int) byte {
	if p.pos+n < len(p.text) {
		return p.text[p.pos+n]
	}
	return 0
}

func nameByte(c byte, first bool) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '*' ||
		(!first && (c >= '0' && c <= '9' || c == '_' || c == '-'))
}

// settings reads "name = value;" until the end of the section.
func (p *parser) settings(depth int, inGroup bool) (map[string]any, error) {
	if depth > 64 {
		return nil, errSyntax
	}
	out := map[string]any{}
	for {
		p.space()
		if p.pos >= len(p.text) {
			if inGroup {
				return nil, errSyntax
			}
			return out, nil
		}
		if p.text[p.pos] == '}' && inGroup {
			p.pos++
			return out, nil
		}
		if p.text[p.pos] == '@' {
			// @include: a file the server does not have.
			for p.pos < len(p.text) && p.text[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		start := p.pos
		for p.pos < len(p.text) && nameByte(p.text[p.pos], p.pos == start) {
			p.pos++
		}
		if p.pos == start {
			return nil, errSyntax
		}
		name := string(p.text[start:p.pos])
		p.space()
		if c := p.peek(0); c != ':' && c != '=' {
			return nil, errSyntax
		}
		p.pos++
		v, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		out[name] = v
		p.space()
		if c := p.peek(0); c == ';' || c == ',' {
			p.pos++
		}
	}
}

func (p *parser) value(depth int) (any, error) {
	p.space()
	switch c := p.peek(0); c {
	case 0:
		return nil, errSyntax
	case '{':
		p.pos++
		return p.settings(depth+1, true)
	case '(', '[':
		closing := byte(')')
		if c == '[' {
			closing = ']'
		}
		p.pos++
		list := []any{}
		for {
			p.space()
			if p.peek(0) == closing {
				p.pos++
				return list, nil
			}
			if depth > 64 {
				return nil, errSyntax
			}
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			p.space()
			if p.peek(0) == ',' {
				p.pos++
			} else if p.peek(0) != closing {
				return nil, errSyntax
			}
		}
	case '"':
		// Strings that follow one another are one string.
		var b strings.Builder
		for p.peek(0) == '"' {
			p.pos++
			for {
				if p.pos >= len(p.text) {
					return nil, errSyntax
				}
				c := p.text[p.pos]
				p.pos++
				if c == '"' {
					break
				}
				if c != '\\' {
					b.WriteByte(c)
					continue
				}
				e := p.peek(0)
				p.pos++
				switch e {
				case 0:
					return nil, errSyntax
				case '\\', '"':
					b.WriteByte(e)
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case 'f':
					b.WriteByte('\f')
				case 'x':
					n, err := strconv.ParseUint(string(p.text[p.pos:min(p.pos+2, len(p.text))]), 16, 8)
					if err != nil {
						return nil, errSyntax
					}
					b.WriteByte(byte(n))
					p.pos += 2
				default:
					// As libconfig: what is no escape stays as written,
					// which is how "\." comes to a regular expression.
					b.WriteByte('\\')
					b.WriteByte(e)
				}
			}
			p.space()
		}
		return b.String(), nil
	default:
		start := p.pos
		for p.pos < len(p.text) && !strings.ContainsRune(";,)]} \t\r\n", rune(p.text[p.pos])) {
			p.pos++
		}
		if p.pos == start {
			return nil, errSyntax
		}
		return bare(p.text[start:p.pos]), nil
	}
}

// String is for a message: "board A: 1.0, 1.2; other boards: 2.0".
func (h *Hardware) String() string {
	parts := []string{}
	boards := make([]string, 0, len(h.Boards))
	for b := range h.Boards {
		boards = append(boards, b)
	}
	slices.Sort(boards)
	revisions := func(list []string) string {
		if len(list) == 0 {
			return "no revision"
		}
		return "revision " + strings.Join(list, ", ")
	}
	for _, b := range boards {
		parts = append(parts, fmt.Sprintf("board %s %s", b, revisions(h.Boards[b])))
	}
	switch {
	case len(boards) == 0:
		parts = append(parts, revisions(h.Others))
	case len(h.Others) > 0:
		parts = append(parts, "other boards "+revisions(h.Others))
	}
	return strings.Join(parts, "; ")
}
