/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package blockdev

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func tempImage(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(path, make([]byte, Align), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestOpenDirect: O_DIRECT where the file system takes it, the page
// cache where it does not (tmpfs).
func TestOpenDirect(t *testing.T) {
	path := tempImage(t)
	tests := []struct {
		name   string
		refuse error
		direct bool
	}{
		{"direct", nil, true},
		{"refused", unix.EINVAL, false},
		{"failing", unix.EIO, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			old := openFlags
			t.Cleanup(func() { openFlags = old })
			openFlags = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if flag&unix.O_DIRECT != 0 && tc.refuse != nil {
					return nil, &os.PathError{Op: "open", Path: name, Err: tc.refuse}
				}
				return os.OpenFile(name, flag&^unix.O_DIRECT, perm)
			}
			d, err := Open(path, false)
			if tc.refuse == unix.EIO {
				if err == nil {
					t.Fatal("opened")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if d.Direct() != tc.direct {
				t.Fatalf("direct %v", d.Direct())
			}
		})
	}
}

// TestReservations: an image file has no reservations; the statuses and
// errors of the ioctls.
func TestReservations(t *testing.T) {
	d, err := Open(tempImage(t), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{d.Register(0, 1, true), d.Register(1, 0, false), d.Reserve(1, 4), d.Release(1, 4),
		d.Preempt(1, 2, 4, true), d.Preempt(1, 2, 4, false)} {
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("got %v", err)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Reserve(1, 4); err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatalf("closed: %v", err)
	}
	tests := []struct {
		name  string
		st    uintptr
		errno unix.Errno
		want  error
	}{
		{"done", 0, 0, nil},
		{"conflict", 0x18, 0, ErrConflict},
		{"check condition", 2, 0, nil},
		{"unsupported", 0, unix.EOPNOTSUPP, ErrUnsupported},
		{"failed", 0, unix.EIO, unix.EIO},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ioctlError("reserve", tc.st, tc.errno)
			if tc.want == nil {
				if (err == nil) != (tc.st == 0) {
					t.Fatalf("got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
