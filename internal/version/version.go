// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package version says which Bitstort this is.
package version

import "runtime/debug"

// next is the version being worked on. A build that was not given a
// version of its own is a development build of it.
const next = "0.2.0"

// Version is set when a release is built:
//
//	go build -ldflags "-X bitstort/internal/version.Version=$(git describe --tags --dirty)"
var Version string

// String is the version to show: the one the build was given, or else
// that of a development build with the commit it was made from, such as
// 0.2.0-dev+9c7965061852.
func String() string {
	if Version != "" {
		return Version
	}
	v := next + "-dev"
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return v
	}
	var revision string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return v
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	v += "+" + revision
	if modified {
		v += ".dirty"
	}
	return v
}
