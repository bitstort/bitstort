// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package swdesc

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// cpio makes the start of a .swu: sw-description, and a file after it.
func cpio(description string) []byte {
	var b bytes.Buffer
	entry := func(name, data string) {
		fmt.Fprintf(&b, "070702%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name + "\x00")
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.WriteString(data)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	entry("sw-description", description)
	entry("rootfs.ext4", strings.Repeat("x", 1000))
	return b.Bytes()
}

func TestHardware(t *testing.T) {
	type device struct {
		board, revision string
		fits            bool
	}
	for _, c := range []struct {
		name, text string
		devices    []device
		shown      string
	}{
		{"one list for all", `software =
{
	version = "0.1.0";
	description = "Firmware";
	hardware-compatibility: [ "1.0", "1.2", "1.3"];
	images: ( { filename = "rootfs.ext4"; device = "/dev/mmcblk0p2"; } );
}`, []device{{"myboard", "1.0", true}, {"other", "1.3", true}, {"myboard", "2.0", false}, {"myboard", "1.00", false}},
			"revision 1.0, 1.2, 1.3"},

		{"a regular expression", `software = { version = "1"; # comment
	hardware-compatibility: [ "#RE:^1\.[023]$", 7, "revA" ]; /* a number is skipped */ }`,
			[]device{{"b", "1.0", true}, {"b", "1.2", true}, {"b", "1.1", false}, {"b", "11.0", false}, {"b", "revA", true},
				{"b", "7", false}}, `revision #RE:^1\.[023]$, revA`},

		// One .swu for several boards: each has a section with its own
		// list, and what has none falls back to the common list.
		{"several boards", `software = {
	version = "2.0";
	hardware-compatibility = [ "common" ];
	boardA = {
		hardware-compatibility = [ "1.0", "1.1" ];
		images: ( { filename = "a.img"; } );
	};
	boardB: {
		hardware-compatibility = [ "#RE:^2\." ];
		images: ( { filename = "b.img"; } );
	}
	boardC = { images: ( { filename = "c.img"; } ); };
}`, []device{{"boardA", "1.1", true}, {"boardA", "2.0", false}, {"boardA", "common", false}, {"boardB", "2.7", true},
			{"boardB", "1.0", false}, {"boardC", "common", true}, {"boardC", "1.0", false}, {"boardD", "common", true},
			{"boardD", "2.0", false}},
			`board boardA revision 1.0, 1.1; board boardB revision #RE:^2\.; other boards revision common`},

		// Boards only, and nothing in common: no other board is taken.
		{"boards only", `software = { version = "1";
	boardA = { hardware-compatibility = [ "1.0" ]; };
	boardB = { ref = "#./boardA"; };
}`, []device{{"boardA", "1.0", true}, {"boardB", "1.0", true}, {"boardB", "2.0", false}, {"boardC", "1.0", false}},
			"board boardA revision 1.0; board boardB revision 1.0"},

		// Sets and modes, which the device chooses: every list one of
		// them has counts, for the board or for all.
		{"sets and modes", `software = { version = "1";
	stable = {
		copy1 = { hardware-compatibility = [ "1.0" ]; };
		copy2 = { hardware-compatibility = [ "1.0", "1.5" ]; };
	};
	boardA = {
		stable = {
			copy1 = { hardware-compatibility = [ "9.0" ]; };
			copy2 = { ref = "#./copy1"; };
		};
	};
}`, []device{{"boardA", "9.0", true}, {"boardA", "1.5", true}, {"boardB", "1.5", true}, {"boardB", "9.0", false}},
			"board boardA revision 1.0, 1.5, 9.0; other boards revision 1.0, 1.5"},

		{"JSON", `{"software": {"version": "1", "hardware-compatibility": ["revC"],
	"boardA": {"hardware-compatibility": ["revA", "#RE:^revB[0-9]$"]}}}`,
			[]device{{"boardA", "revA", true}, {"boardA", "revB3", true}, {"boardA", "revC", false}, {"x", "revC", true}},
			"board boardA revision #RE:^revB[0-9]$, revA; other boards revision revC"},
	} {
		hw, err := Read(bytes.NewReader(cpio(c.text)))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if hw.String() != c.shown {
			t.Errorf("%s: shown as %q, not %q", c.name, hw.String(), c.shown)
		}
		for _, d := range c.devices {
			if got := hw.Fits(d.board, d.revision); got != d.fits {
				t.Errorf("%s: %s %s fits: %v, not %v (%s)", c.name, d.board, d.revision, got, d.fits, hw)
			}
		}
	}
}

// What cannot be read says nothing, and nothing is refused for it.
func TestNothingKnown(t *testing.T) {
	for name, file := range map[string][]byte{
		"no list":          cpio(`software = { version = "1"; images: ( { filename = "a"; } ); }`),
		"encrypted":        cpio("\x8f\x03\xa1 not a text \x00\x01{{{"),
		"broken":           cpio(`software = { version = "1"; hardware-compatibility = [ "1.0" `),
		"no software":      cpio(`other = { hardware-compatibility = [ "1.0" ]; }`),
		"not a cpio":       []byte("Zchunk or anything else, long enough to hold a header of one hundred and ten bytes, and some more of it to be sure"),
		"empty":            {},
		"another first":    bytes.Replace(cpio(`software = { hardware-compatibility = [ "1.0" ]; }`), []byte("sw-description"), []byte("sw-descriptio2"), 1),
		"a link in a loop": cpio(`software = { a = { ref = "#./b"; }; b = { ref = "#./a"; }; }`),
	} {
		if hw, err := Read(bytes.NewReader(file)); err != ErrNone {
			t.Errorf("%s: %v, %v", name, hw, err)
		}
	}
	// Nested without end: refused, not followed.
	if _, err := Parse([]byte("software = " + strings.Repeat("{ a = ", 100000))); err != ErrNone {
		t.Errorf("deep nesting: %v", err)
	}
}

// The SBOMs a .swu lists: one hash or a list, at the top or for a board.
func TestSBOMHashes(t *testing.T) {
	const a, b, c = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"one":      {`software = { version = "1"; sbom = "` + strings.ToUpper(b) + `"; }`, []string{b}},
		"a list":   {`software = { version = "1"; sbom = [ "` + b + `", "` + a + `", "` + b + `" ]; hardware-compatibility = [ "1.0" ]; }`, []string{a, b}},
		"a board":  {`software = { sbom = "` + a + `"; boardA = { sbom = [ "` + b + `" ]; stable = { copy1 = { sbom = "` + c + `"; }; }; }; }`, []string{a, c, b}},
		"JSON":     {`{"software": {"sbom": ["` + a + `"], "boardA": {"sbom": "` + b + `"}}}`, []string{a, b}},
		"none":     {`software = { version = "1"; }`, []string{}},
		"too deep": {`software = { b = { s = { m = { x = { sbom = "` + a + `"; }; }; }; }; }`, []string{}},
	} {
		d, err := Describe(bytes.NewReader(cpio(c.text)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if fmt.Sprint(d.SBOM) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, not %v", name, d.SBOM, c.want)
		}
		if (d.Hardware != nil) != (name == "a list") {
			t.Errorf("%s: hardware %v", name, d.Hardware)
		}
	}
	if _, err := Describe(bytes.NewReader([]byte("not a cpio"))); err != ErrNone {
		t.Errorf("no .swu: %v", err)
	}
	// What is not a sha256 is refused, as SWUpdate refuses it.
	for name, text := range map[string]string{
		"short":         `software = { sbom = "0102"; }`,
		"no digit":      `software = { sbom = [ "` + a + `", "` + a[:63] + `g" ]; }`,
		"a number":      `software = { sbom = [ 7 ]; }`,
		"an empty list": `software = { sbom = [ ]; }`,
		"a section":     `software = { sbom = { sha256 = "` + a + `"; }; }`,
		"for one board": `software = { sbom = "` + a + `"; boardA = { sbom = "abc"; }; }`,
		"JSON":          `{"software": {"sbom": ["` + a + `", 12]}}`,
	} {
		var bad *BadHashError
		if d, err := Describe(bytes.NewReader(cpio(text))); !errors.As(err, &bad) {
			t.Errorf("%s: %v, %v", name, d, err)
		}
	}
}
