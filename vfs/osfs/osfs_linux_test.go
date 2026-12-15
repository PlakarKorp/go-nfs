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

package osfs_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/osfs"
)

func TestChmodFaults(t *testing.T) {
	for _, tt := range []struct {
		name string
		op   string
		fail func(x *fixture) func(string) error
		want error
	}{
		{"open", "openat", func(*fixture) func(string) error { return on("file", syscall.EMFILE) }, syscall.EMFILE},
		{"stat", "fstat", func(*fixture) func(string) error { return always(syscall.EIO) }, syscall.EIO},
		{"replaced", "openat", func(x *fixture) func(string) error {
			return func(name string) error {
				if name == "file" {
					return os.Rename(filepath.Join(x.dir, "exists"), filepath.Join(x.dir, "sub", "file"))
				}
				return nil
			}
		}, vfs.ErrStale},
	} {
		t.Run(tt.name, func(t *testing.T) {
			x := newFixture(t)
			osfs.Fault(t, tt.op, tt.fail(x))
			_, err := x.f.SetAttr(ctx, x.file, &vfs.SetAttr{Mode: ptr[uint32](0o600)}, nil)
			wantErr(t, err, tt.want)
		})
	}
}

func TestCopyRange(t *testing.T) {
	dir := t.TempDir()
	open := func(name string, flags int) int {
		fd, err := unix.Open(name, flags|unix.O_CLOEXEC, 0o600)
		must(t, err)
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	must(t, os.WriteFile(filepath.Join(dir, "src"), []byte("0123456789"), 0o600))
	src := open(filepath.Join(dir, "src"), unix.O_RDONLY)
	dst := func(name string) int { return open(filepath.Join(dir, name), unix.O_WRONLY|unix.O_CREAT) }
	zero := open("/dev/zero", unix.O_RDONLY)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	for _, tt := range []struct {
		name     string
		clone    bool
		ctx      context.Context
		src, dst int
		n        int64
		fault    func() error
		done     int64
		err      error
	}{
		{"all", false, ctx, src, dst("all"), 10, nil, 10, nil},
		{"interrupted", false, ctx, src, dst("eintr"), 10, interruptOnce(), 10, nil},
		{"shrunk source", false, ctx, src, dst("short"), 100, nil, 10, nil},
		{"not a file", false, ctx, zero, dst("zero"), 10, nil, 10, nil},
		{"bad descriptors", false, ctx, -1, -1, 10, nil, 0, syscall.EBADF},
		{"cancelled", false, cancelled, src, dst("cancel"), 10, nil, 0, context.Canceled},
		{"clone not a file", true, ctx, zero, dst("clonezero"), 10, nil, 0, nil},
		{"clone bad descriptors", true, ctx, -1, -1, 10, nil, 0, syscall.EBADF},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fault != nil {
				osfs.FaultCopyFileRange(t, tt.fault)
			}
			var done int64
			var err error
			if tt.clone {
				err = osfs.CloneRange(tt.ctx, tt.src, 0, tt.dst, 0, tt.n)
			} else {
				done, err = osfs.CopyRange(tt.ctx, tt.src, 0, tt.dst, 0, tt.n)
			}
			if done != tt.done {
				t.Fatalf("copied %d, want %d", done, tt.done)
			}
			if tt.err != nil {
				wantErr(t, err, tt.err)
				return
			}
			must(t, err)
		})
	}
}

func interruptOnce() func() error {
	done := false
	return func() error {
		if done {
			return nil
		}
		done = true
		return unix.EINTR
	}
}
