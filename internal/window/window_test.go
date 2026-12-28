// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package window

import (
	"encoding/json"
	"testing"
	"time"
)

func at(t *testing.T, zone, text string) time.Time {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	out, err := time.ParseInLocation("2006-01-02 15:04", text, loc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWindow(t *testing.T) {
	// 2027-01-02 is a Saturday.
	w, err := Parse("sat,sun 22:00 6h Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	if w.String() != "sat,sun 22:00 6h Europe/Berlin" {
		t.Fatalf("written as %q", w.String())
	}
	for text, want := range map[string]bool{
		"2027-01-02 21:59": false, // Saturday, before
		"2027-01-02 22:00": true,
		"2027-01-03 03:59": true,  // Sunday, still Saturday's window
		"2027-01-03 04:00": false, // closed
		"2027-01-03 23:00": true,  // Sunday's window
		"2027-01-04 03:00": true,  // Monday morning, Sunday's window
		"2027-01-04 22:30": false, // Monday evening: no window
		"2027-01-02 01:00": false, // Saturday morning: Friday has none
	} {
		if got := w.Open(at(t, "Europe/Berlin", text)); got != want {
			t.Errorf("open at %s: %v, want %v", text, got, want)
		}
	}
	// The same moment, said in another time zone.
	if !w.Open(at(t, "UTC", "2027-01-02 21:30")) || w.Open(at(t, "UTC", "2027-01-02 20:30")) {
		t.Error("the time zone of the window is not used")
	}
	for from, want := range map[string]string{
		"2027-01-02 21:00": "2027-01-02 22:00",
		"2027-01-02 22:00": "2027-01-03 22:00", // open now: the next one
		"2027-01-04 05:00": "2027-01-09 22:00", // Monday: next Saturday
	} {
		if got := w.Next(at(t, "Europe/Berlin", from)); !got.Equal(at(t, "Europe/Berlin", want)) {
			t.Errorf("next after %s: %s, want %s", from, got, want)
		}
	}

	// The night the clocks go forward in Berlin (2027-03-28, 02:00 to
	// 03:00): the window is open for its length, not until a time of day.
	n, _ := Parse("daily 01:00 2h Europe/Berlin")
	if !n.Open(at(t, "UTC", "2027-03-28 01:30")) || n.Open(at(t, "UTC", "2027-03-28 02:00")) {
		t.Error("window in the night of the time change")
	}

	every, err := Parse("mon-sun 6:00 24h")
	if err != nil || every.String() != "daily 06:00 24h UTC" {
		t.Fatalf("every day: %q %v", every.String(), err)
	}
	for _, text := range []string{"2027-01-02 05:59", "2027-01-02 06:00", "2027-01-05 13:00"} {
		if !every.Open(at(t, "UTC", text)) {
			t.Errorf("a window of 24 hours every day is closed at %s", text)
		}
	}
	work, _ := Parse("fri-mon 12:00 90m")
	if work.String() != "mon,fri,sat,sun 12:00 1h30m UTC" {
		t.Fatalf("a range over the end of the week: %q", work.String())
	}

	for _, bad := range []string{"", "daily 22:00", "someday 22:00 6h", "daily 25:00 6h", "daily 22:00 5m",
		"daily 22:00 25h", "daily 22:00 6h Mars/Olympus", "daily 22:00 6h Local", "daily 22:00 90s", "mon-xyz 22:00 6h"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q was taken as a window", bad)
		}
	}

	// As JSON: an object or the written form.
	var a, b Window
	if err := json.Unmarshal([]byte(`{"days":["SUN","sat"],"start":"22:00","duration_minutes":360,"timezone":"Europe/Berlin"}`), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`"sat,sun 22:00 6h Europe/Berlin"`), &b); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() || a.String() != w.String() {
		t.Fatalf("%q and %q", a.String(), b.String())
	}
	if json.Unmarshal([]byte(`{"start":"22:00","duration_minutes":1}`), &a) == nil {
		t.Error("a window of one minute was taken")
	}
}
