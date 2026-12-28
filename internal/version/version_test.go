// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	if got := String(); !strings.HasPrefix(got, next+"-dev") {
		t.Fatalf("a build without a version calls itself %q", got)
	}
	Version = "0.1.0-3-gabc1234"
	defer func() { Version = "" }()
	if got := String(); got != "0.1.0-3-gabc1234" {
		t.Fatalf("a build with a version calls itself %q", got)
	}
}
