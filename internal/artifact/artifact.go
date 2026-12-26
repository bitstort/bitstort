// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

// Package artifact stores uploaded files on disk, one directory per
// tenant, addressed by their SHA-256.
package artifact

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ErrTooLarge is returned by Put when the upload exceeds the limit.
var ErrTooLarge = errors.New("file too large")

// File names become part of download URLs, which SWUpdate carries in fixed
// buffers (256 bytes for the name, 1024 for the URL).
var filenameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// Kind returns "swu" or "zck" for an acceptable file name, or an error.
// These are the two extensions SWUpdate's hawkBit backend accepts.
func Kind(filename string) (string, error) {
	if !filenameRE.MatchString(filename) {
		return "", errors.New("file name must be 1 to 128 characters of A-Z a-z 0-9 . _ + -")
	}
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".swu":
		return "swu", nil
	case ".zck":
		return "zck", nil
	}
	return "", errors.New("file name must end in .swu or .zck")
}

type Info struct {
	Size   int64
	SHA1   string
	MD5    string
	SHA256 string
}

type Storage struct {
	dir string
}

func NewStorage(dir string) (*Storage, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Storage{dir: dir}, nil
}

func (s *Storage) tenantDir(tenantID int64) string {
	return filepath.Join(s.dir, strconv.FormatInt(tenantID, 10))
}

func (s *Storage) path(tenantID int64, sha256hex string) string {
	return filepath.Join(s.tenantDir(tenantID), sha256hex)
}

// Put streams r to the tenant's directory, at most max bytes, and returns
// the size and digests. A file with the same content is stored once.
func (s *Storage) Put(tenantID int64, r io.Reader, max int64) (Info, error) {
	dir := s.tenantDir(tenantID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Info{}, err
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return Info{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	h1, h5, h256 := sha1.New(), md5.New(), sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h1, h5, h256), io.LimitReader(r, max+1))
	if err != nil {
		return Info{}, err
	}
	if n > max {
		return Info{}, ErrTooLarge
	}
	if err := tmp.Sync(); err != nil {
		return Info{}, err
	}
	info := Info{
		Size:   n,
		SHA1:   hex.EncodeToString(h1.Sum(nil)),
		MD5:    hex.EncodeToString(h5.Sum(nil)),
		SHA256: hex.EncodeToString(h256.Sum(nil)),
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return Info{}, err
	}
	if err := os.Rename(tmp.Name(), s.path(tenantID, info.SHA256)); err != nil {
		return Info{}, fmt.Errorf("store file: %w", err)
	}
	return info, nil
}

func (s *Storage) Open(tenantID int64, sha256hex string) (*os.File, error) {
	return os.Open(s.path(tenantID, sha256hex))
}

// Remove deletes a stored file. The caller checks that no artifact row
// refers to it any more.
func (s *Storage) Remove(tenantID int64, sha256hex string) error {
	err := os.Remove(s.path(tenantID, sha256hex))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
