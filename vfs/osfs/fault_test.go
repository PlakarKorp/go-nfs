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
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/osfs"
)

// fixture is a tree of root/sub/file holding "data", root/exists and
// root/sub/link pointing to file.
type fixture struct {
	t                             *testing.T
	f                             *osfs.FS
	dir                           string
	root, sub, file, exists, link vfs.Handle
}

func newFixture(t *testing.T) *fixture {
	f, dir := newFS(t)
	x := &fixture{t: t, f: f, dir: dir, root: f.Root()}
	x.sub = mkdir(t, f, x.root, "sub")
	x.file = create(t, f, x.sub, "file", "data")
	x.exists = create(t, f, x.root, "exists", "data")
	var err error
	x.link, _, err = f.Symlink(ctx, x.sub, "link", "file", nil)
	must(t, err)
	return x
}

// restarted serves the fixture's tree afresh, with an empty index.
func (x *fixture) restarted() *osfs.FS {
	g, err := osfs.New(x.dir, nil)
	must(x.t, err)
	x.t.Cleanup(func() { _ = g.Close() })
	return g
}

// always fails every call with err.
func always(err error) func(string) error {
	return func(string) error { return err }
}

// on fails the calls on name with err.
func on(name string, err error) func(string) error {
	return func(n string) error {
		if n == name {
			return err
		}
		return nil
	}
}

// nth fails the n-th call (from 1) on name, any name if empty, with err.
func nth(n int, name string, err error) func(string) error {
	calls := 0
	return func(got string) error {
		if name != "" && got != name {
			return nil
		}
		if calls++; calls == n {
			return err
		}
		return nil
	}
}

func TestFaults(t *testing.T) {
	eio := syscall.EIO
	other := vfs.Cred{UID: 4242, GID: 4242}
	for _, tt := range []struct {
		name string
		op   string
		fail func(x *fixture) func(string) error
		do   func(x *fixture) error
		want error
	}{
		{"new", "fstat", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, err := osfs.New(x.dir, nil)
			return err
		}, eio},
		{"locate", "statAt", func(*fixture) func(string) error { return on("file", eio) }, func(x *fixture) error {
			_, err := x.f.GetAttr(ctx, x.file)
			return err
		}, eio},
		{"walk open root", "openat", func(*fixture) func(string) error { return on(".", syscall.EMFILE) }, func(x *fixture) error {
			_, err := x.restarted().GetAttr(ctx, x.file)
			return err
		}, syscall.EMFILE},
		{"walk open", "openat", func(*fixture) func(string) error { return on("sub", syscall.EMFILE) }, func(x *fixture) error {
			_, err := x.restarted().GetAttr(ctx, x.file)
			return err
		}, syscall.EMFILE},
		{"walk stat", "statAt", func(*fixture) func(string) error { return on("file", eio) }, func(x *fixture) error {
			_, err := x.restarted().GetAttr(ctx, x.link)
			return err
		}, eio},
		{"walk readdir", "readdirnames", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, err := x.restarted().GetAttr(ctx, x.file)
			return err
		}, eio},
		{"replaced before open", "openat", func(x *fixture) func(string) error {
			return func(name string) error {
				if name == "file" {
					return os.Rename(filepath.Join(x.dir, "exists"), filepath.Join(x.dir, "sub", "file"))
				}
				return nil
			}
		}, func(x *fixture) error {
			_, _, err := x.f.Read(ctx, x.file, make([]byte, 4), 0)
			return err
		}, vfs.ErrStale},
		{"read stat", "fstat", func(*fixture) func(string) error { return nth(2, "", eio) }, func(x *fixture) error {
			_, _, err := x.f.Read(ctx, x.file, make([]byte, 4), 0)
			return err
		}, eio},
		{"read interrupted", "pread", func(*fixture) func(string) error { return nth(1, "", unix.EINTR) }, func(x *fixture) error {
			p := make([]byte, 4)
			n, _, err := x.f.Read(ctx, x.file, p, 0)
			if err == nil && string(p[:n]) != "data" {
				return errors.New("read " + string(p[:n]))
			}
			return err
		}, nil},
		{"read", "pread", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, _, err := x.f.Read(ctx, x.file, make([]byte, 4), 0)
			return err
		}, eio},
		{"write interrupted", "pwrite", func(*fixture) func(string) error { return nth(1, "", unix.EINTR) }, func(x *fixture) error {
			if _, _, err := x.f.Write(ctx, x.file, []byte("DATA"), 0, vfs.Unstable); err != nil {
				return err
			}
			if got := read(x.t, x.f, x.file); got != "DATA" {
				return errors.New("read " + got)
			}
			return nil
		}, nil},
		{"write", "pwrite", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, _, err := x.f.Write(ctx, x.file, []byte("DATA"), 0, vfs.Unstable)
			return err
		}, eio},
		{"write sync", "fullsync", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, _, err := x.f.Write(ctx, x.file, []byte("DATA"), 0, vfs.FileSync)
			return err
		}, eio},
		{"commit", "fullsync", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			return x.f.Commit(ctx, x.file, 0, 0)
		}, eio},
		{"truncate", "ftruncate", func(*fixture) func(string) error { return always(syscall.EFBIG) }, func(x *fixture) error {
			_, err := x.f.SetAttr(ctx, x.file, &vfs.SetAttr{Size: ptr[uint64](1)}, nil)
			return err
		}, syscall.EFBIG},
		{"setattr stat", "statAt", func(*fixture) func(string) error { return nth(2, "file", eio) }, func(x *fixture) error {
			_, err := x.f.SetAttr(ctx, x.file, &vfs.SetAttr{Mode: ptr[uint32](0o600)}, nil)
			return err
		}, eio},
		{"lookup parent", "statAt", func(*fixture) func(string) error { return on(".", eio) }, func(x *fixture) error {
			_, _, err := x.f.Lookup(ctx, x.sub, "..")
			return err
		}, eio},
		{"readlink", "readlinkat", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, err := x.f.Readlink(ctx, x.link)
			return err
		}, eio},
		{"create stat", "statAt", func(*fixture) func(string) error { return nth(1, "new", eio) }, func(x *fixture) error {
			_, _, err := x.f.Create(ctx, x.root, "new", vfs.Guarded, nil, [8]byte{})
			return err
		}, eio},
		{"create restat", "statAt", func(*fixture) func(string) error { return nth(2, "new", eio) }, func(x *fixture) error {
			_, _, err := x.f.Create(ctx, x.root, "new", vfs.Guarded, nil, [8]byte{})
			return err
		}, eio},
		{"create chown", "fchownat", func(*fixture) func(string) error { return always(syscall.EINVAL) }, func(x *fixture) error {
			_, _, err := x.f.Create(vfs.WithCred(ctx, &other), x.root, "new", vfs.Guarded, nil, [8]byte{})
			return err
		}, syscall.EINVAL},
		{"create verifier", "utimesNanoAt", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, _, err := x.f.Create(ctx, x.root, "new", vfs.Exclusive, nil, [8]byte{1})
			return err
		}, eio},
		{"create existing dir", "statAt", func(*fixture) func(string) error { return nth(2, ".", eio) }, func(x *fixture) error {
			_, _, err := x.f.Create(ctx, x.root, "exists", vfs.Unchecked, nil, [8]byte{})
			return err
		}, eio},
		{"create existing", "statAt", func(*fixture) func(string) error { return on("exists", eio) }, func(x *fixture) error {
			_, _, err := x.f.Create(ctx, x.root, "exists", vfs.Unchecked, nil, [8]byte{})
			return err
		}, eio},
		{"create existing truncate", "statAt", func(*fixture) func(string) error { return nth(2, "exists", eio) }, func(x *fixture) error {
			_, _, err := x.f.Create(ctx, x.root, "exists", vfs.Unchecked, &vfs.SetAttr{Size: ptr[uint64](1)}, [8]byte{})
			return err
		}, eio},
		{"readdir", "readdirnames", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, _, _, err := x.f.ReadDir(ctx, x.sub, 0, [8]byte{}, 0)
			return err
		}, eio},
		{"readdir removed", "statAt", func(x *fixture) func(string) error {
			return func(name string) error {
				if name == "link" {
					return os.Remove(filepath.Join(x.dir, "sub", "link"))
				}
				return nil
			}
		}, func(x *fixture) error {
			ents, _, _, err := x.f.ReadDir(ctx, x.sub, 0, [8]byte{}, 0)
			if err == nil && (len(ents) != 1 || ents[0].Name != "file") {
				return errors.New("removed entry listed")
			}
			return err
		}, nil},
		{"statfs open", "openat", func(*fixture) func(string) error { return on("sub", syscall.EMFILE) }, func(x *fixture) error {
			_, err := x.f.StatFS(ctx, x.sub)
			return err
		}, syscall.EMFILE},
		{"statfs", "statfs", func(*fixture) func(string) error { return always(eio) }, func(x *fixture) error {
			_, err := x.f.StatFS(ctx, x.sub)
			return err
		}, eio},
		{"listxattr", "flistxattr", func(*fixture) func(string) error { return always(unix.ERANGE) }, func(x *fixture) error {
			_, err := x.f.ListXattrs(ctx, x.file)
			return err
		}, syscall.E2BIG},
	} {
		t.Run(tt.name, func(t *testing.T) {
			x := newFixture(t)
			osfs.Fault(t, tt.op, tt.fail(x))
			err := tt.do(x)
			if tt.want == nil {
				must(t, err)
				return
			}
			wantErr(t, err, tt.want)
		})
	}
}

// TestFailedCreateLeavesNothing checks a create whose setup fails
// removes what it made.
func TestFailedCreateLeavesNothing(t *testing.T) {
	for _, tt := range []struct {
		name string
		mk   func(f *osfs.FS, dir vfs.Handle) error
	}{
		{"file", func(f *osfs.FS, dir vfs.Handle) error {
			_, _, err := f.Create(ctx, dir, "new", vfs.Guarded, nil, [8]byte{})
			return err
		}},
		{"dir", func(f *osfs.FS, dir vfs.Handle) error {
			_, _, err := f.Mkdir(ctx, dir, "new", nil)
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, dir := newFS(t)
			osfs.Fault(t, "statAt", nth(2, "new", syscall.EIO))
			wantErr(t, tt.mk(f, f.Root()), syscall.EIO)
			if _, err := os.Lstat(filepath.Join(dir, "new")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed create left %v", err)
			}
		})
	}
}

func TestCopyData(t *testing.T) {
	dir := t.TempDir()
	open := func(name string, flags int) int {
		fd, err := unix.Open(filepath.Join(dir, name), flags|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		must(t, err)
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	must(t, os.WriteFile(filepath.Join(dir, "src"), []byte("0123456789"), 0o600))
	src := open("src", unix.O_RDONLY)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	for _, tt := range []struct {
		name  string
		ctx   context.Context
		src   int
		dst   int
		n     int64
		fault func(string) error
		done  int64
		err   error
	}{
		{"all", ctx, src, open("all", unix.O_WRONLY), 10, nil, 10, nil},
		{"interrupted", ctx, src, open("eintr", unix.O_WRONLY), 10, nth(1, "", unix.EINTR), 10, nil},
		{"shrunk source", ctx, src, open("short", unix.O_WRONLY), 100, nil, 10, nil},
		{"bad source", ctx, -1, open("bad", unix.O_WRONLY), 10, nil, 0, syscall.EBADF},
		{"read-only destination", ctx, src, open("ro", unix.O_RDONLY), 10, nil, 0, syscall.EBADF},
		{"cancelled", cancelled, src, open("cancel", unix.O_WRONLY), 10, nil, 0, context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fault != nil {
				osfs.Fault(t, "pread", tt.fault)
			}
			done, err := osfs.CopyData(tt.ctx, tt.src, 0, tt.dst, 0, tt.n)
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

func TestBadDescriptor(t *testing.T) {
	for _, tt := range []struct {
		name string
		call func() error
	}{
		{"fstat", func() error { return osfs.Fstat(-1) }},
		{"statfs", func() error { return osfs.Statfs(-1) }},
		{"write", func() error { return osfs.WriteAt(-1, []byte("x"), 0) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantErr(t, tt.call(), syscall.EBADF)
		})
	}
}

// TestRescanOnce checks a resolution that misses right after another
// one rebuilt the index uses that index rather than walk again.
func TestRescanOnce(t *testing.T) {
	x := newFixture(t)
	must(t, os.Rename(filepath.Join(x.dir, "sub"), filepath.Join(x.dir, "moved")))
	bogus := slices.Clone(x.root)
	binary.BigEndian.PutUint64(bogus[8:], math.MaxUint64)
	walks, raced := 0, false
	osfs.Fault(t, "openat", func(name string) error {
		switch {
		case name == ".":
			walks++
		case name == "sub" && !raced:
			raced = true
			_, err := x.f.GetAttr(ctx, bogus)
			wantErr(t, err, vfs.ErrStale)
		}
		return nil
	})
	if got := read(t, x.f, x.file); got != "data" {
		t.Fatalf("read %q", got)
	}
	if walks != 1 {
		t.Fatalf("%d walks, want 1", walks)
	}
}
