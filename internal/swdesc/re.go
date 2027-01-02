// SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package swdesc

import "regexp"

// matchRE matches as SWUpdate does, with a POSIX extended expression
// that may match any part of the revision. An expression that is not
// understood accepts: the server must not refuse what a device takes.
func matchRE(expr, revision string) bool {
	re, err := regexp.CompilePOSIX(expr)
	if err != nil {
		return true
	}
	return re.MatchString(revision)
}
