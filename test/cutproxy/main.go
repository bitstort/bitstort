// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Cutproxy is a tool of the acceptance test: a TCP proxy between a device
// and the server that breaks a connection in the middle of an answer, the
// way a network does that goes away during a download.
//
//	cutproxy -listen 127.0.0.1:18081 -to 127.0.0.1:18080 -cut FILE
//
// While FILE exists it says what to break, in one line:
//
//	BYTES COUNT [TEXT]
//
// The answer to a request is cut off after BYTES bytes, with a reset of
// the connection, COUNT times; with TEXT only answers to requests whose
// first line contains it. After the last cut the proxy removes the file.
// It reads HTTP as far as it must to see where a request starts, so it
// is for plain HTTP.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

var (
	cutFile string
	cutLock sync.Mutex
)

// shouldCut says whether an answer that has reached sent bytes, to the
// request line given, is to be cut now, and at which byte. It counts the
// cut.
func shouldCut(request string, sent int) (int, bool) {
	cutLock.Lock()
	defer cutLock.Unlock()
	raw, err := os.ReadFile(cutFile)
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(raw))
	if len(f) < 2 {
		return 0, false
	}
	limit, err1 := strconv.Atoi(f[0])
	count, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || count < 1 || sent < limit {
		return 0, false
	}
	if len(f) > 2 && !strings.Contains(request, f[2]) {
		return 0, false
	}
	if count == 1 {
		os.Remove(cutFile)
	} else {
		f[1] = strconv.Itoa(count - 1)
		os.WriteFile(cutFile, []byte(strings.Join(f, " ")+"\n"), 0o644)
	}
	return limit, true
}

var methods = [][]byte{[]byte("GET "), []byte("PUT "), []byte("POST "), []byte("HEAD "), []byte("DELETE ")}

func serve(client net.Conn, to string) {
	defer client.Close()
	server, err := net.Dial("tcp", to)
	if err != nil {
		log.Printf("dial %s: %v", to, err)
		return
	}
	defer server.Close()

	var lock sync.Mutex
	request, sent := "", 0 // the request being answered, and bytes of its answer so far

	go func() {
		buf := make([]byte, 16384)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				for _, m := range methods {
					if bytes.HasPrefix(buf[:n], m) {
						line, _, _ := bytes.Cut(buf[:n], []byte("\r\n"))
						lock.Lock()
						request, sent = string(line), 0
						lock.Unlock()
						// What a client asks for when it resumes.
						if _, rest, ok := bytes.Cut(buf[:n], []byte("\r\nRange: ")); ok {
							r, _, _ := bytes.Cut(rest, []byte("\r\n"))
							log.Printf("asked with Range %s: %s", r, line)
						}
					}
				}
				if _, werr := server.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				server.(*net.TCPConn).CloseWrite()
				return
			}
		}
	}()

	buf := make([]byte, 16384)
	for {
		n, err := server.Read(buf)
		if n > 0 {
			lock.Lock()
			req, before := request, sent
			sent += n
			lock.Unlock()
			if limit, cut := shouldCut(req, before+n); cut {
				keep := limit - before
				if keep < 0 {
					keep = 0
				}
				if keep > n {
					keep = n
				}
				client.Write(buf[:keep])
				// A reset, not an orderly end.
				client.(*net.TCPConn).SetLinger(0)
				log.Printf("cut after %d bytes: %s", before+keep, req)
				return
			}
			if _, werr := client.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func main() {
	listen := flag.String("listen", "", "address to listen on")
	to := flag.String("to", "", "address of the server")
	flag.StringVar(&cutFile, "cut", "", "file that says what to cut")
	flag.Parse()
	if *listen == "" || *to == "" || cutFile == "" {
		fmt.Fprintln(os.Stderr, "usage: cutproxy -listen ADDR -to ADDR -cut FILE")
		os.Exit(2)
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s for %s", *listen, *to)
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, *to)
	}
}
