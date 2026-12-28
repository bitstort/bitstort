// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package window describes a maintenance window: the times of the week
// in which devices may be given an update.
package window

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // the server is one binary; it brings the time zones along
)

// Window opens on some days of the week at a time of day, in a time
// zone, and stays open for a while. A window that opens late in the
// evening goes on into the next day.
type Window struct {
	// Days are the days on which it opens, "mon" to "sun"; none means
	// every day.
	Days []string `json:"days"`
	// Start is the time of day it opens, "22:00".
	Start string `json:"start"`
	// DurationMinutes is how long it stays open, 15 minutes to a day.
	DurationMinutes int `json:"duration_minutes"`
	// Timezone is a name such as "Europe/Berlin"; empty is UTC.
	Timezone string `json:"timezone"`
}

var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// week is the order in which days are written.
var week = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

func weekIndex(day string) int {
	for i, d := range week {
		if d == day {
			return i
		}
	}
	return -1
}

// Check says what is wrong with a window, and puts it in its usual form:
// the days in the order of the week, the time zone named.
func (w *Window) Check() error {
	seen := map[string]bool{}
	for _, d := range w.Days {
		d = strings.ToLower(strings.TrimSpace(d))
		if weekIndex(d) < 0 {
			return fmt.Errorf("%q is not a day: mon, tue, wed, thu, fri, sat or sun", d)
		}
		seen[d] = true
	}
	w.Days = []string{}
	if len(seen) < 7 { // all seven is every day
		for _, d := range week {
			if seen[d] {
				w.Days = append(w.Days, d)
			}
		}
	}
	if _, _, err := w.clock(); err != nil {
		return err
	}
	if w.DurationMinutes < 15 || w.DurationMinutes > 24*60 {
		return fmt.Errorf("a window is open for 15 minutes to 24 hours")
	}
	if w.Timezone == "" {
		w.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil || w.Timezone == "Local" {
		return fmt.Errorf("%q is not a time zone; use a name such as UTC or Europe/Berlin", w.Timezone)
	}
	return nil
}

func (w Window) clock() (hour, minute int, err error) {
	t, err := time.Parse("15:04", w.Start)
	if err != nil {
		return 0, 0, fmt.Errorf("the start %q is not a time of day such as 22:00", w.Start)
	}
	return t.Hour(), t.Minute(), nil
}

func (w Window) opensOn(day time.Weekday) bool {
	if len(w.Days) == 0 {
		return true
	}
	for _, d := range w.Days {
		if d == dayNames[day] {
			return true
		}
	}
	return false
}

// opening is the time the window opens on the day of t, shifted by days,
// and whether it opens on that day at all.
func (w Window) opening(t time.Time, shift int) (time.Time, bool) {
	hour, minute, _ := w.clock()
	start := time.Date(t.Year(), t.Month(), t.Day()+shift, hour, minute, 0, 0, t.Location())
	return start, w.opensOn(start.Weekday())
}

func (w Window) local(now time.Time) time.Time {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		loc = time.UTC
	}
	return now.In(loc)
}

// Open says whether the window is open at a time.
func (w Window) Open(now time.Time) bool {
	t := w.local(now)
	length := time.Duration(w.DurationMinutes) * time.Minute
	// It is open if it opened today or yesterday and has not closed.
	for _, shift := range []int{0, -1} {
		if start, ok := w.opening(t, shift); ok && !t.Before(start) && t.Before(start.Add(length)) {
			return true
		}
	}
	return false
}

// Next is the next time the window opens after a time.
func (w Window) Next(now time.Time) time.Time {
	t := w.local(now)
	for shift := 0; shift <= 8; shift++ {
		if start, ok := w.opening(t, shift); ok && start.After(t) {
			return start
		}
	}
	return time.Time{} // not reached: some day of the week is in the list
}

// String writes the window as Parse reads it: "sat,sun 22:00 6h
// Europe/Berlin".
func (w Window) String() string {
	days := "daily"
	if len(w.Days) > 0 {
		days = strings.Join(w.Days, ",")
	}
	length := fmt.Sprintf("%dh%dm", w.DurationMinutes/60, w.DurationMinutes%60)
	if w.DurationMinutes%60 == 0 {
		length = fmt.Sprintf("%dh", w.DurationMinutes/60)
	} else if w.DurationMinutes < 60 {
		length = fmt.Sprintf("%dm", w.DurationMinutes)
	}
	return days + " " + w.Start + " " + length + " " + w.Timezone
}

// Parse reads a window written as "DAYS START LENGTH [TIMEZONE]": the
// days as "daily", a list "sat,sun" or a range "mon-fri"; the start as
// "22:00"; the length as "6h" or "90m"; the time zone, UTC if left out.
func Parse(text string) (Window, error) {
	var w Window
	f := strings.Fields(text)
	if len(f) < 3 || len(f) > 4 {
		return w, fmt.Errorf(`a window is written as "DAYS START LENGTH [TIMEZONE]", such as "sat,sun 22:00 6h Europe/Berlin"`)
	}
	if days := strings.ToLower(f[0]); days != "daily" {
		for _, part := range strings.Split(days, ",") {
			from, to, isRange := strings.Cut(part, "-")
			if !isRange {
				w.Days = append(w.Days, part)
				continue
			}
			a, b := weekIndex(from), weekIndex(to)
			if a < 0 || b < 0 {
				return w, fmt.Errorf("%q is not a range of days such as mon-fri", part)
			}
			for i := a; ; i = (i + 1) % 7 {
				w.Days = append(w.Days, week[i])
				if i == b {
					break
				}
			}
		}
	}
	w.Start = f[1]
	if len(w.Start) == 4 { // 6:00
		w.Start = "0" + w.Start
	}
	length, err := time.ParseDuration(f[2])
	if err != nil || length%time.Minute != 0 {
		return w, fmt.Errorf("the length %q is not a time in hours and minutes such as 6h or 90m", f[2])
	}
	w.DurationMinutes = int(length / time.Minute)
	if len(f) == 4 {
		w.Timezone = f[3]
	}
	return w, w.Check()
}

// UnmarshalJSON reads a window as an object or in the written form.
func (w *Window) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		parsed, err := Parse(text)
		*w = parsed
		return err
	}
	type plain Window
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("a maintenance window is an object with days, start, duration_minutes and timezone, or a text")
	}
	*w = Window(p)
	return w.Check()
}
