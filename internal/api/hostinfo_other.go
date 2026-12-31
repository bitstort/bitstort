// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package api

// The figures of the machine are read on Linux only.

func hostLoad() (load [3]float64, ok bool)          { return load, false }
func hostMemory() (total, available int64, ok bool) { return 0, 0, false }
func diskSpace(string) (total, free int64, ok bool) { return 0, 0, false }
