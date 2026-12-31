// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// hostLoad reads the load averages of the machine. In a container these
// are the host's, which is what is wanted: the load of the whole machine.
func hostLoad() (load [3]float64, ok bool) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return load, false
	}
	f := strings.Fields(string(raw))
	if len(f) < 3 {
		return load, false
	}
	for i := range load {
		if load[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return load, false
		}
	}
	return load, true
}

// hostMemory reads the machine's memory, in bytes: all of it, and what
// programs can still get.
func hostMemory() (total, available int64, ok bool) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 2 {
			continue
		}
		kb, _ := strconv.ParseInt(p[1], 10, 64)
		switch p[0] {
		case "MemTotal:":
			total = kb << 10
		case "MemAvailable:":
			available = kb << 10
		}
	}
	return total, available, total > 0
}

// diskSpace is the size and the free space of the file system that holds
// dir, in bytes.
func diskSpace(dir string) (total, free int64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, false
	}
	return int64(st.Blocks) * int64(st.Bsize), int64(st.Bavail) * int64(st.Bsize), true
}
