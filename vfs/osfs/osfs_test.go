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
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/osfs"
)

var ctx = context.Background()

func isRoot() bool { return os.Geteuid() == 0 }

func newFS(t *testing.T) (*osfs.FS, string) {
	t.Helper()
	dir := t.TempDir()
	f, err := osfs.New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func create(t *testing.T, f *osfs.FS, dir vfs.Handle, name string, data string) vfs.Handle {
	t.Helper()
	h, _, err := f.Create(ctx, dir, name, vfs.Guarded, nil, [8]byte{})
	must(t, err)
	if data != "" {
		_, _, err = f.Write(ctx, h, []byte(data), 0, vfs.Unstable)
		must(t, err)
	}
	return h
}

func mkdir(t *testing.T, f *osfs.FS, dir vfs.Handle, name string) vfs.Handle {
	t.Helper()
	h, _, err := f.Mkdir(ctx, dir, name, nil)
	must(t, err)
	return h
}

func read(t *testing.T, f *osfs.FS, h vfs.Handle) string {
	t.Helper()
	p := make([]byte, 1<<16)
	n, eof, err := f.Read(ctx, h, p, 0)
	must(t, err)
	if !eof {
		t.Fatal("short read not at eof")
	}
	return string(p[:n])
}

func ptr[T any](v T) *T { return &v }

func TestNew(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	must(t, os.WriteFile(file, nil, 0o644))
	for _, root := range []string{filepath.Join(dir, "missing"), file} {
		if _, err := osfs.New(root, nil); err == nil {
			t.Errorf("New(%s) succeeded", root)
		}
	}
	f, err := osfs.New(dir, &osfs.Options{})
	must(t, err)
	if len(f.Root()) > vfs.MaxHandle {
		t.Errorf("root handle of %d bytes", len(f.Root()))
	}
	if f.WriteVerifier() == [8]byte{} {
		t.Error("zero write verifier")
	}
	must(t, f.Close())
	if f.Close() == nil {
		t.Error("second Close succeeded")
	}
}

func TestHandles(t *testing.T) {
	f, dir := newFS(t)
	root := f.Root()
	a, err := f.GetAttr(ctx, root)
	must(t, err)
	if a.Type != vfs.TypeDirectory {
		t.Fatalf("root type %v", a.Type)
	}
	_, err = f.GetAttr(ctx, vfs.Handle("short"))
	wantErr(t, err, syscall.EBADF)

	bogus := slices.Clone(root)
	binary.BigEndian.PutUint64(bogus[8:], math.MaxUint64)
	for range 2 { // the second hits the stale cache
		_, err = f.GetAttr(ctx, bogus)
		wantErr(t, err, vfs.ErrStale)
	}
	bt := slices.Clone(root)
	bt[23]++
	_, err = f.GetAttr(ctx, bt)
	wantErr(t, err, vfs.ErrStale)

	sub := mkdir(t, f, root, "sub")
	deep := mkdir(t, f, sub, "deep")
	h := create(t, f, deep, "file", "data")

	// Renames behind the FS's back are found by a walk.
	must(t, os.Rename(filepath.Join(dir, "sub"), filepath.Join(dir, "moved")))
	if got := read(t, f, h); got != "data" {
		t.Fatalf("read %q", got)
	}

	// So are handles of a previous instance.
	g, err := osfs.New(dir, nil)
	must(t, err)
	defer func() { _ = g.Close() }()
	if got := read(t, g, h); got != "data" {
		t.Fatalf("read %q after restart", got)
	}
	p, err := g.Parent(ctx, deep)
	must(t, err)
	a, err = g.GetAttr(ctx, p)
	must(t, err)
	sa, err := f.GetAttr(ctx, sub)
	must(t, err)
	if a.FileID != sa.FileID {
		t.Fatal("parent of deep is not sub")
	}

	// A symlink swapped in for a directory is not followed.
	outside := t.TempDir()
	must(t, os.Rename(filepath.Join(dir, "moved"), filepath.Join(outside, "sub")))
	must(t, os.Symlink(filepath.Join(outside, "sub"), filepath.Join(dir, "moved")))
	_, err = f.GetAttr(ctx, h)
	wantErr(t, err, vfs.ErrStale)

	// Removed files are stale.
	x := create(t, f, root, "x", "")
	must(t, os.Remove(filepath.Join(dir, "x")))
	_, err = f.GetAttr(ctx, x)
	wantErr(t, err, vfs.ErrStale)
}

func TestUnreadableDirectory(t *testing.T) {
	if isRoot() {
		t.Skip("root ignores permissions")
	}
	f, dir := newFS(t)
	sub := mkdir(t, f, f.Root(), "sub")
	h := create(t, f, sub, "file", "")
	locked := mkdir(t, f, f.Root(), "locked")
	_ = create(t, f, locked, "hidden", "")
	must(t, os.Chmod(filepath.Join(dir, "sub"), 0))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "sub"), 0o755) })
	_, err := f.GetAttr(ctx, h)
	wantErr(t, err, syscall.EACCES)

	// A walk skips what it cannot enter.
	must(t, os.Chmod(filepath.Join(dir, "locked"), 0))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "locked"), 0o755) })
	g, err := osfs.New(dir, nil)
	must(t, err)
	defer func() { _ = g.Close() }()
	_, err = g.GetAttr(ctx, h)
	wantErr(t, err, vfs.ErrStale)
}

func TestLookup(t *testing.T) {
	f, dir := newFS(t)
	root := f.Root()
	sub := mkdir(t, f, root, "sub")
	file := create(t, f, sub, "file", "")
	must(t, os.Symlink("/", filepath.Join(dir, "escape")))
	ra, _ := f.GetAttr(ctx, root)
	sa, _ := f.GetAttr(ctx, sub)

	tests := []struct {
		dir    vfs.Handle
		name   string
		err    error
		fileID uint64
		typ    vfs.Type
	}{
		{root, ".", nil, ra.FileID, vfs.TypeDirectory},
		{root, "..", nil, ra.FileID, vfs.TypeDirectory},
		{sub, "..", nil, ra.FileID, vfs.TypeDirectory},
		{root, "sub", nil, sa.FileID, vfs.TypeDirectory},
		{root, "escape", nil, 0, vfs.TypeSymlink},
		{root, "missing", syscall.ENOENT, 0, 0},
		{root, "a/b", syscall.EINVAL, 0, 0},
		{root, strings.Repeat("x", 256), syscall.ENAMETOOLONG, 0, 0},
		{file, "x", syscall.ENOTDIR, 0, 0},
		{file, ".", syscall.ENOTDIR, 0, 0},
		{file, "..", syscall.ENOTDIR, 0, 0},
		{vfs.Handle("bad"), ".", syscall.EBADF, 0, 0},
		{vfs.Handle("bad"), "..", syscall.EBADF, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, a, err := f.Lookup(ctx, tt.dir, tt.name)
			if tt.err != nil {
				wantErr(t, err, tt.err)
				return
			}
			must(t, err)
			if a.Type != tt.typ || tt.fileID != 0 && a.FileID != tt.fileID {
				t.Fatalf("attr %+v", a)
			}
			b, err := f.GetAttr(ctx, h)
			must(t, err)
			if b.FileID != a.FileID {
				t.Fatal("handle names another file")
			}
		})
	}
	_, err := f.Parent(ctx, file)
	wantErr(t, err, syscall.ENOTDIR)
}

func TestCreate(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	verf := [8]byte{0, 0, 0, 1, 0, 0, 0, 2}
	other := [8]byte{9}
	mtime := time.Unix(1000, 0)
	_ = mkdir(t, f, root, "dir")
	_ = create(t, f, root, "exists", "hello")

	tests := []struct {
		name string
		mode vfs.CreateMode
		s    *vfs.SetAttr
		verf [8]byte
		err  error
		size uint64
		perm uint32
	}{
		{"new", vfs.Unchecked, nil, [8]byte{}, nil, 0, 0o644},
		{"exists", vfs.Unchecked, nil, [8]byte{}, nil, 5, 0o644},
		{"exists", vfs.Unchecked, &vfs.SetAttr{Size: ptr[uint64](2)}, [8]byte{}, nil, 2, 0o644},
		{"exists", vfs.Unchecked, &vfs.SetAttr{Size: ptr[uint64](math.MaxUint64)}, [8]byte{}, syscall.EFBIG, 0, 0},
		{"exists", vfs.Guarded, nil, [8]byte{}, syscall.EEXIST, 0, 0},
		{"dir", vfs.Unchecked, nil, [8]byte{}, syscall.EEXIST, 0, 0},
		{"attrs", vfs.Guarded, &vfs.SetAttr{Mode: ptr[uint32](0o600), Size: ptr[uint64](10), Mtime: &mtime}, [8]byte{}, nil, 10, 0o600},
		{"excl", vfs.Exclusive, &vfs.SetAttr{Mtime: &mtime, MtimeNow: true}, verf, nil, 0, 0o644},
		{"excl", vfs.Exclusive, nil, verf, nil, 0, 0o644},
		{"excl", vfs.Exclusive, nil, other, syscall.EEXIST, 0, 0},
		{"dir", vfs.Exclusive, nil, [8]byte{}, syscall.EEXIST, 0, 0},
		{"huge", vfs.Guarded, &vfs.SetAttr{Size: ptr[uint64](math.MaxUint64)}, [8]byte{}, syscall.EFBIG, 0, 0},
		{"", vfs.Guarded, nil, [8]byte{}, syscall.EINVAL, 0, 0},
		{".", vfs.Guarded, nil, [8]byte{}, syscall.EINVAL, 0, 0},
		{"a\x00b", vfs.Guarded, nil, [8]byte{}, syscall.EINVAL, 0, 0},
		{strings.Repeat("x", 256), vfs.Guarded, nil, [8]byte{}, syscall.ENAMETOOLONG, 0, 0},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%.10s/%d", tt.name, tt.mode), func(t *testing.T) {
			h, a, err := f.Create(ctx, root, tt.name, tt.mode, tt.s, tt.verf)
			if tt.err != nil {
				wantErr(t, err, tt.err)
				return
			}
			must(t, err)
			if a.Type != vfs.TypeRegular || a.Size != tt.size || a.Mode != tt.perm {
				t.Fatalf("attr %+v", a)
			}
			if _, err := f.GetAttr(ctx, h); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, _, err := f.Lookup(ctx, root, "huge"); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("failed create left a file: %v", err)
	}
	a, err := f.GetAttr(ctx, mustLookup(t, f, root, "attrs"))
	must(t, err)
	if !a.Mtime.Equal(mtime) {
		t.Errorf("mtime %v", a.Mtime)
	}
	_, _, err = f.Create(ctx, mustLookup(t, f, root, "new"), "x", vfs.Guarded, nil, [8]byte{})
	wantErr(t, err, syscall.ENOTDIR)
	_, _, err = f.Create(ctx, vfs.Handle("bad"), "x", vfs.Unchecked, nil, [8]byte{})
	wantErr(t, err, syscall.EBADF)
}

func mustLookup(t *testing.T, f *osfs.FS, dir vfs.Handle, name string) vfs.Handle {
	t.Helper()
	h, _, err := f.Lookup(ctx, dir, name)
	must(t, err)
	return h
}

func TestOwnership(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for _, tt := range []struct {
		name    string
		noChown bool
		cred    vfs.Cred
		want    uint32
	}{
		{"self", false, vfs.Cred{UID: uid, GID: gid}, uid},
		{"other", false, vfs.Cred{UID: 4242, GID: 4242}, map[bool]uint32{true: 4242, false: uid}[isRoot()]},
		{"nochown", true, vfs.Cred{UID: 4242, GID: 4242}, uid},
		{"explicit", false, vfs.Cred{UID: 4242, GID: 4242}, uid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			f, err := osfs.New(dir, &osfs.Options{NoChown: tt.noChown})
			must(t, err)
			defer func() { _ = f.Close() }()
			c := vfs.WithCred(ctx, &tt.cred)
			var s *vfs.SetAttr
			if tt.name == "explicit" {
				s = &vfs.SetAttr{UID: &uid, GID: &gid}
			}
			_, a, err := f.Create(c, f.Root(), "file", vfs.Guarded, s, [8]byte{})
			must(t, err)
			if a.UID != tt.want {
				t.Fatalf("uid %d, want %d", a.UID, tt.want)
			}
		})
	}
}

func TestSetgidDirectory(t *testing.T) {
	f, _ := newFS(t)
	gid := uint32(os.Getegid())
	sg, _, err := f.Mkdir(ctx, f.Root(), "sg", &vfs.SetAttr{Mode: ptr[uint32](0o2775), GID: &gid})
	must(t, err)
	c := vfs.WithCred(ctx, &vfs.Cred{UID: uint32(os.Geteuid()), GID: 4242})
	_, a, err := f.Mkdir(c, sg, "child", nil)
	must(t, err)
	if a.GID != gid || a.Mode&0o2000 == 0 {
		t.Fatalf("child of setgid dir: gid %d mode %o", a.GID, a.Mode)
	}
}

func TestReadWrite(t *testing.T) {
	f, dir := newFS(t)
	root := f.Root()
	h := create(t, f, root, "file", "")
	for _, how := range []vfs.Stability{vfs.Unstable, vfs.DataSync, vfs.FileSync, 7} {
		n, got, err := f.Write(ctx, h, []byte("0123456789"), 0, how)
		must(t, err)
		if n != 10 || how <= vfs.FileSync && got != how || how > vfs.FileSync && got != vfs.Unstable {
			t.Fatalf("write %d %v", n, got)
		}
	}
	must(t, f.Commit(ctx, h, 0, 0))
	must(t, f.Commit(ctx, root, 0, 0))
	must(t, os.Symlink("file", filepath.Join(dir, "link")))
	link := mustLookup(t, f, root, "link")

	for _, tt := range []struct {
		h    vfs.Handle
		off  uint64
		size int
		want string
		eof  bool
		err  error
	}{
		{h, 0, 4, "0123", false, nil},
		{h, 6, 4, "6789", true, nil},
		{h, 8, 10, "89", true, nil},
		{h, 10, 10, "", true, nil},
		{h, math.MaxUint64, 10, "", true, nil},
		{h, math.MaxInt64 - 3, 10, "", true, nil},
		{root, 0, 1, "", false, syscall.EISDIR},
		{link, 0, 1, "", false, syscall.EINVAL},
		{vfs.Handle("bad"), 0, 1, "", false, syscall.EBADF},
	} {
		p := make([]byte, tt.size)
		n, eof, err := f.Read(ctx, tt.h, p, tt.off)
		if tt.err != nil {
			wantErr(t, err, tt.err)
			continue
		}
		must(t, err)
		if string(p[:n]) != tt.want || eof != tt.eof {
			t.Errorf("read at %d: %q %v", tt.off, p[:n], eof)
		}
	}
	_, _, err := f.Write(ctx, h, []byte("x"), math.MaxInt64, vfs.Unstable)
	wantErr(t, err, syscall.EFBIG)
	_, _, err = f.Write(ctx, root, []byte("x"), 0, vfs.Unstable)
	wantErr(t, err, syscall.EISDIR)
	wantErr(t, f.Commit(ctx, vfs.Handle("bad"), 0, 0), syscall.EBADF)
}

func TestSetAttr(t *testing.T) {
	f, dir := newFS(t)
	root := f.Root()
	h := create(t, f, root, "file", "0123456789")
	must(t, os.Symlink("file", filepath.Join(dir, "link")))
	link := mustLookup(t, f, root, "link")
	when := time.Unix(123456789, 42)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	otherUID := error(syscall.EPERM)
	if isRoot() {
		otherUID = nil
	}
	// A 32-bit time_t ends in 2038.
	late, lateErr := time.Unix(1<<32, 0), error(nil)
	if strconv.IntSize == 32 {
		lateErr = syscall.ERANGE
	}

	tests := []struct {
		name  string
		h     vfs.Handle
		s     vfs.SetAttr
		err   error
		check func(a *vfs.Attr) bool
	}{
		{"empty", h, vfs.SetAttr{}, nil, func(a *vfs.Attr) bool { return a.Size == 10 }},
		{"size", h, vfs.SetAttr{Size: ptr[uint64](4)}, nil, func(a *vfs.Attr) bool { return a.Size == 4 }},
		{"mode", h, vfs.SetAttr{Mode: ptr[uint32](0o4751)}, nil, func(a *vfs.Attr) bool { return a.Mode == 0o4751 }},
		{"owner", h, vfs.SetAttr{UID: &uid, GID: &gid}, nil, func(a *vfs.Attr) bool { return a.UID == uid && a.GID == gid }},
		{"group", h, vfs.SetAttr{GID: &gid}, nil, func(a *vfs.Attr) bool { return a.GID == gid }},
		{"times", h, vfs.SetAttr{Atime: &when, Mtime: &when}, nil, func(a *vfs.Attr) bool { return a.Atime.Equal(when) && a.Mtime.Equal(when) }},
		{"after 2038", h, vfs.SetAttr{Mtime: &late}, lateErr, func(a *vfs.Attr) bool { return a.Mtime.Equal(late) }},
		{"now", h, vfs.SetAttr{AtimeNow: true, MtimeNow: true}, nil, func(a *vfs.Attr) bool { return a.Mtime.After(when) }},
		{"other uid", h, vfs.SetAttr{UID: ptr[uint32](4242)}, otherUID, nil},
		{"dir size", root, vfs.SetAttr{Size: ptr[uint64](0)}, syscall.EISDIR, nil},
		{"link size", link, vfs.SetAttr{Size: ptr[uint64](0)}, syscall.EINVAL, nil},
		{"huge", h, vfs.SetAttr{Size: ptr[uint64](math.MaxUint64)}, syscall.EFBIG, nil},
		{"link mode", link, vfs.SetAttr{Mode: ptr[uint32](0o700)}, nil, nil},
		{"link times", link, vfs.SetAttr{Mtime: &when}, nil, func(a *vfs.Attr) bool { return a.Mtime.Equal(when) }},
		{"bad", vfs.Handle("bad"), vfs.SetAttr{}, syscall.EBADF, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := f.SetAttr(ctx, tt.h, &tt.s, nil)
			if tt.err != nil {
				wantErr(t, err, tt.err)
				return
			}
			must(t, err)
			if tt.check != nil && !tt.check(a) {
				t.Fatalf("attr %+v", a)
			}
		})
	}

	a, err := f.GetAttr(ctx, h)
	must(t, err)
	_, err = f.SetAttr(ctx, h, &vfs.SetAttr{Mode: ptr[uint32](0o644)}, ptr(a.Ctime.Add(time.Second)))
	wantErr(t, err, vfs.ErrNotSync)
	_, err = f.SetAttr(ctx, h, &vfs.SetAttr{Mode: ptr[uint32](0o644)}, &a.Ctime)
	must(t, err)
}

func TestNodes(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	file := create(t, f, root, "file", "")

	h, a, err := f.Symlink(ctx, root, "link", "some/target", &vfs.SetAttr{Mode: ptr[uint32](0o600)})
	must(t, err)
	if a.Type != vfs.TypeSymlink {
		t.Fatalf("symlink type %v", a.Type)
	}
	target, err := f.Readlink(ctx, h)
	must(t, err)
	if target != "some/target" {
		t.Fatalf("readlink %q", target)
	}
	_, err = f.Readlink(ctx, file)
	wantErr(t, err, syscall.EINVAL)
	_, err = f.Readlink(ctx, vfs.Handle("bad"))
	wantErr(t, err, syscall.EBADF)
	_, _, err = f.Symlink(ctx, root, "long", strings.Repeat("x", 4096), nil)
	wantErr(t, err, syscall.ENAMETOOLONG)
	_, _, err = f.Symlink(ctx, root, "link", "x", nil)
	wantErr(t, err, syscall.EEXIST)

	d, a, err := f.Mkdir(ctx, root, "dir", &vfs.SetAttr{Mode: ptr[uint32](0o700)})
	must(t, err)
	if a.Type != vfs.TypeDirectory || a.Mode != 0o700 {
		t.Fatalf("mkdir attr %+v", a)
	}
	_, _, err = f.Mkdir(ctx, root, "sized", &vfs.SetAttr{Size: ptr[uint64](1)})
	wantErr(t, err, syscall.EISDIR)
	if _, _, err := f.Lookup(ctx, root, "sized"); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("failed mkdir left a directory: %v", err)
	}

	devErr := error(syscall.EPERM)
	if isRoot() {
		devErr = nil
	}
	for _, tt := range []struct {
		typ vfs.Type
		err error
	}{
		{vfs.TypeFIFO, nil},
		{vfs.TypeChar, devErr},
		{vfs.TypeRegular, syscall.EINVAL},
	} {
		t.Run(fmt.Sprint(tt.typ), func(t *testing.T) {
			h, a, err := f.Mknod(ctx, d, fmt.Sprint("node", tt.typ), tt.typ, 1, 3, nil)
			if tt.err != nil {
				wantErr(t, err, tt.err)
				return
			}
			must(t, err)
			if a.Type != tt.typ || a.Mode != 0o644 {
				t.Fatalf("mknod attr %+v", a)
			}
			if tt.typ == vfs.TypeChar && (a.Major != 1 || a.Minor != 3) {
				t.Fatalf("device %d,%d", a.Major, a.Minor)
			}
			_, _, err = f.Read(ctx, h, make([]byte, 1), 0)
			wantErr(t, err, syscall.EINVAL)
		})
	}
	// Socket nodes depend on the system; only check they do not hang.
	_, _, _ = f.Mknod(ctx, d, "sock", vfs.TypeSocket, 0, 0, nil)
	_, _, err = f.Mknod(ctx, d, "block", vfs.TypeBlock, 1, 1, nil)
	if !isRoot() {
		wantErr(t, err, syscall.EPERM)
	}
}

func TestLinkRemove(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	file := create(t, f, root, "file", "x")
	dir := mkdir(t, f, root, "dir")
	_ = create(t, f, dir, "inner", "")

	must(t, f.Link(ctx, file, dir, "hard"))
	a, err := f.GetAttr(ctx, file)
	must(t, err)
	if a.Nlink != 2 {
		t.Fatalf("nlink %d", a.Nlink)
	}
	for _, tt := range []struct {
		h, dir vfs.Handle
		name   string
		err    error
	}{
		{file, dir, "hard", syscall.EEXIST},
		{dir, root, "d2", syscall.EISDIR},
		{file, root, "a/b", syscall.EINVAL},
		{file, file, "x", syscall.ENOTDIR},
		{vfs.Handle("bad"), root, "x", syscall.EBADF},
	} {
		wantErr(t, f.Link(ctx, tt.h, tt.dir, tt.name), tt.err)
	}

	for _, tt := range []struct {
		rmdir bool
		dir   vfs.Handle
		name  string
		err   error
	}{
		{false, root, "dir", syscall.EISDIR},
		{false, root, ".", syscall.EINVAL},
		{false, root, "..", syscall.EINVAL},
		{false, root, "a/b", syscall.EINVAL},
		{false, root, "missing", syscall.ENOENT},
		{false, file, "x", syscall.ENOTDIR},
		{true, root, "file", syscall.ENOTDIR},
		{true, root, ".", syscall.EINVAL},
		{true, root, "dir", syscall.ENOTEMPTY},
		{false, dir, "hard", nil},
		{false, dir, "inner", nil},
		{true, root, "dir", nil},
		{false, root, "file", nil},
	} {
		var err error
		if tt.rmdir {
			err = f.Rmdir(ctx, tt.dir, tt.name)
		} else {
			err = f.Remove(ctx, tt.dir, tt.name)
		}
		if tt.err == nil {
			must(t, err)
			continue
		}
		wantErr(t, err, tt.err)
	}
	_, err = f.GetAttr(ctx, file)
	wantErr(t, err, vfs.ErrStale)
}

func TestRename(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	a := mkdir(t, f, root, "a")
	b := mkdir(t, f, a, "b")
	full := mkdir(t, f, root, "full")
	_ = create(t, f, full, "x", "")
	file := create(t, f, a, "file", "data")
	_ = create(t, f, root, "plain", "")

	for _, tt := range []struct {
		fdir  vfs.Handle
		fname string
		tdir  vfs.Handle
		tname string
		err   error
	}{
		{a, "file", b, "renamed", nil},
		{root, "a", b, "loop", syscall.EINVAL},
		{root, "a", root, "full", syscall.ENOTEMPTY},
		{root, "a", root, "plain", syscall.ENOTDIR},
		{root, "plain", root, "full", syscall.EISDIR},
		{root, "missing", root, "x", syscall.ENOENT},
		{root, ".", root, "x", syscall.EINVAL},
		{root, "plain", root, "a/b", syscall.EINVAL},
		{root, "plain", file, "x", syscall.ENOTDIR},
		{root, "a", root, "c", nil},
	} {
		err := f.Rename(ctx, tt.fdir, tt.fname, tt.tdir, tt.tname)
		if tt.err == nil {
			must(t, err)
			continue
		}
		wantErr(t, err, tt.err)
	}
	if got := read(t, f, file); got != "data" {
		t.Fatalf("read %q after renames", got)
	}
}

func TestReadDir(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	want := map[string]bool{}
	for i := range 50 {
		name := fmt.Sprint("f", i)
		_ = create(t, f, root, name, "")
		want[name] = true
	}
	file := mustLookup(t, f, root, "f0")

	for _, max := range []int{0, 1, 7, 1000} {
		t.Run(fmt.Sprint(max), func(t *testing.T) {
			got := map[string]bool{}
			var cookie uint64
			var verf [8]byte
			for {
				ents, v, eof, err := f.ReadDir(ctx, root, cookie, verf, max)
				must(t, err)
				verf = v
				for _, e := range ents {
					if got[e.Name] || e.Cookie <= cookie || e.Attr == nil || e.FileID != e.Attr.FileID {
						t.Fatalf("entry %+v after cookie %d", e, cookie)
					}
					got[e.Name] = true
					cookie = e.Cookie
				}
				if eof {
					break
				}
			}
			if len(got) != len(want) {
				t.Fatalf("listed %d entries, want %d", len(got), len(want))
			}
		})
	}

	ents, verf, _, err := f.ReadDir(ctx, root, 0, [8]byte{}, 3)
	must(t, err)
	_, _, _, err = f.ReadDir(ctx, root, ents[2].Cookie, [8]byte{1}, 3)
	wantErr(t, err, vfs.ErrBadCookie)
	// Cookies outlive changes to the directory.
	must(t, f.Remove(ctx, root, ents[2].Name))
	_ = create(t, f, root, "late", "")
	_, v, _, err := f.ReadDir(ctx, root, ents[2].Cookie, verf, 3)
	must(t, err)
	if v != verf {
		t.Fatal("verifier changed")
	}
	_, _, _, err = f.ReadDir(ctx, file, 0, [8]byte{}, 3)
	wantErr(t, err, syscall.ENOTDIR)
}

func TestStatFS(t *testing.T) {
	f, _ := newFS(t)
	file := create(t, f, f.Root(), "file", "")
	for _, h := range []vfs.Handle{f.Root(), file} {
		s, err := f.StatFS(ctx, h)
		must(t, err)
		if s.TotalBytes == 0 || s.AvailBytes > s.TotalBytes {
			t.Fatalf("statfs %+v", s)
		}
	}
	_, err := f.StatFS(ctx, vfs.Handle("bad"))
	wantErr(t, err, syscall.EBADF)
}

func TestXattrs(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	h := create(t, f, root, "file", "")
	link, _, err := f.Symlink(ctx, root, "link", "file", nil)
	must(t, err)
	if err := f.SetXattr(ctx, h, "probe", []byte("v"), false, false); errors.Is(err, vfs.ErrNotSupported) {
		t.Skip("no extended attributes here")
	}

	for _, tt := range []struct {
		op              string
		h               vfs.Handle
		name, value     string
		create, replace bool
		err             error
	}{
		{"set", h, "a", "1", true, false, nil},
		{"set", h, "a", "2", true, false, syscall.EEXIST},
		{"set", h, "a", "3", false, true, nil},
		{"set", h, "b", "x", false, true, syscall.ENODATA},
		{"set", h, "big", strings.Repeat("x", osfs.MaxXattrSize+1), false, false, syscall.E2BIG},
		{"set", h, "", "x", false, false, syscall.EINVAL},
		{"set", link, "a", "x", false, false, syscall.EPERM},
		{"set", root, "d", "dir", false, false, nil},
		{"set", vfs.Handle("bad"), "a", "x", false, false, syscall.EBADF},
		{"get", h, "a", "3", false, false, nil},
		{"get", root, "d", "dir", false, false, nil},
		{"get", h, "b", "", false, false, syscall.ENODATA},
		{"get", h, "a\x00", "", false, false, syscall.EINVAL},
		{"get", link, "a", "", false, false, syscall.EPERM},
		{"remove", h, "probe", "", false, false, nil},
		{"remove", h, "probe", "", false, false, syscall.ENODATA},
		{"remove", h, "", "", false, false, syscall.EINVAL},
		{"remove", vfs.Handle("bad"), "a", "", false, false, syscall.EBADF},
	} {
		t.Run(tt.op+"/"+tt.name, func(t *testing.T) {
			var err error
			switch tt.op {
			case "set":
				err = f.SetXattr(ctx, tt.h, tt.name, []byte(tt.value), tt.create, tt.replace)
			case "get":
				var v []byte
				v, err = f.GetXattr(ctx, tt.h, tt.name)
				if err == nil && string(v) != tt.value {
					t.Fatalf("value %q", v)
				}
			case "remove":
				err = f.RemoveXattr(ctx, tt.h, tt.name)
			}
			if tt.err == nil {
				must(t, err)
				return
			}
			wantErr(t, err, tt.err)
		})
	}
	names, err := f.ListXattrs(ctx, h)
	must(t, err)
	if !slices.Contains(names, "a") || slices.Contains(names, "probe") {
		t.Fatalf("list %q", names)
	}
	_, err = f.ListXattrs(ctx, link)
	wantErr(t, err, syscall.EPERM)
}

func TestSparse(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	h := create(t, f, root, "file", "")
	data := bytes.Repeat([]byte{1}, 64<<10)
	_, _, err := f.Write(ctx, h, data, 0, vfs.FileSync)
	must(t, err)

	must(t, f.Deallocate(ctx, h, 1000, 20000))
	p := make([]byte, len(data))
	n, _, err := f.Read(ctx, h, p, 0)
	must(t, err)
	for i := range n {
		if want := byte(1); i >= 1000 && i < 21000 {
			want = 0
			if p[i] != want {
				t.Fatalf("byte %d is %d", i, p[i])
			}
		} else if p[i] != want {
			t.Fatalf("byte %d is %d", i, p[i])
		}
	}
	must(t, f.Deallocate(ctx, h, 10, 20))            // within a block
	must(t, f.Deallocate(ctx, h, 1<<20, 10))         // past the end
	must(t, f.Deallocate(ctx, h, 0, math.MaxUint64)) // to the end
	wantErr(t, f.Deallocate(ctx, h, math.MaxUint64, 1), syscall.EFBIG)
	wantErr(t, f.Deallocate(ctx, root, 0, 1), syscall.EISDIR)
	a, err := f.GetAttr(ctx, h)
	must(t, err)
	if a.Size != uint64(len(data)) {
		t.Fatalf("size %d after deallocate", a.Size)
	}

	off, err := f.Seek(ctx, h, 0, true)
	must(t, err)
	if off >= a.Size && runtime.GOOS == "darwin" {
		t.Errorf("no hole at %d", off)
	}
	_, err = f.Seek(ctx, h, a.Size, false)
	wantErr(t, err, syscall.ENXIO)
	_, err = f.Seek(ctx, h, math.MaxUint64, false)
	wantErr(t, err, syscall.ENXIO)
	_, err = f.Seek(ctx, root, 0, false)
	wantErr(t, err, syscall.EISDIR)

	allocErr := error(nil)
	if runtime.GOOS == "darwin" {
		allocErr = vfs.ErrNotSupported
	}
	err = f.Allocate(ctx, h, 0, 1<<17)
	if allocErr != nil {
		wantErr(t, err, allocErr)
	} else {
		must(t, err)
		if a, _ := f.GetAttr(ctx, h); a.Size != 1<<17 {
			t.Errorf("size %d after allocate", a.Size)
		}
	}
	must(t, f.Allocate(ctx, h, 0, 0))
	wantErr(t, f.Allocate(ctx, h, math.MaxInt64, 1), syscall.EFBIG)
	wantErr(t, f.Allocate(ctx, root, 0, 1), syscall.EISDIR)
}

func TestCopy(t *testing.T) {
	f, _ := newFS(t)
	root := f.Root()
	src := create(t, f, root, "src", "0123456789")
	link, _, err := f.Symlink(ctx, root, "link", "src", nil)
	must(t, err)
	cloneErr := error(nil)
	if runtime.GOOS == "darwin" {
		cloneErr = vfs.ErrNotSupported
	}

	for _, tt := range []struct {
		name                  string
		clone                 bool
		srcOff, dstOff, count uint64
		ctx                   context.Context
		dst                   vfs.Handle
		want                  string
		err                   error
	}{
		{"all", false, 0, 0, 0, ctx, nil, "0123456789", nil},
		{"part", false, 2, 3, 4, ctx, nil, "\x00\x00\x002345", nil},
		{"past end", false, 20, 0, 0, ctx, nil, "", nil},
		{"over end", false, 8, 0, 100, ctx, nil, "89", nil},
		{"huge dst", false, 0, math.MaxInt64, 0, ctx, nil, "", syscall.EFBIG},
		{"to dir", false, 0, 0, 0, ctx, root, "", syscall.EISDIR},
		{"clone", true, 0, 0, 0, ctx, nil, "0123456789", cloneErr},
		{"clone empty", true, 20, 0, 0, ctx, nil, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dst := tt.dst
			if dst == nil {
				dst = create(t, f, root, strings.ReplaceAll(tt.name, " ", "_"), "")
			}
			var err error
			if tt.clone {
				err = f.Clone(tt.ctx, src, tt.srcOff, dst, tt.dstOff, tt.count)
			} else {
				var n uint64
				n, err = f.Copy(tt.ctx, src, tt.srcOff, dst, tt.dstOff, tt.count)
				if err == nil && n != uint64(len(strings.TrimLeft(tt.want, "\x00"))) {
					t.Fatalf("copied %d", n)
				}
			}
			if tt.err != nil {
				wantErr(t, err, tt.err)
				return
			}
			must(t, err)
			if got := read(t, f, dst); got != tt.want {
				t.Fatalf("copy %q", got)
			}
		})
	}
	_, err = f.Copy(ctx, link, 0, src, 0, 0)
	wantErr(t, err, syscall.EINVAL)
	wantErr(t, f.Clone(ctx, src, 0, link, 0, 0), syscall.EINVAL)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	dst := create(t, f, root, "cancelled", "")
	_, err = f.Copy(cancelled, src, 0, dst, 0, 0)
	wantErr(t, err, context.Canceled)
}

func TestFileTypes(t *testing.T) {
	f, err := osfs.New("/dev", nil)
	must(t, err)
	defer func() { _ = f.Close() }()
	for _, tt := range []struct {
		names []string
		typ   vfs.Type
	}{
		{[]string{"null"}, vfs.TypeChar},
		{[]string{"disk0", "vda", "sda", "loop0"}, vfs.TypeBlock},
	} {
		for _, name := range tt.names {
			_, a, err := f.Lookup(ctx, f.Root(), name)
			if errors.Is(err, syscall.ENOENT) {
				continue
			}
			must(t, err)
			if a.Type != tt.typ {
				t.Errorf("/dev/%s type %v", name, a.Type)
			}
			break
		}
	}

	g, dir := newFS(t)
	t.Chdir(dir) // socket paths are short
	l, err := net.Listen("unix", "sock")
	must(t, err)
	defer func() { _ = l.Close() }()
	_, a, err := g.Lookup(ctx, g.Root(), "sock")
	must(t, err)
	if a.Type != vfs.TypeSocket {
		t.Errorf("socket type %v", a.Type)
	}
}

func TestConcurrentWalks(t *testing.T) {
	f, dir := newFS(t)
	sub := mkdir(t, f, f.Root(), "sub")
	var files []vfs.Handle
	for i := range 8 {
		files = append(files, create(t, f, sub, fmt.Sprint("f", i), fmt.Sprint(i)))
	}
	must(t, os.Rename(filepath.Join(dir, "sub"), filepath.Join(dir, "moved")))
	errs := make(chan error, len(files))
	for i, h := range files {
		go func() {
			p := make([]byte, 4)
			n, _, err := f.Read(ctx, h, p, 0)
			if err == nil && string(p[:n]) != fmt.Sprint(i) {
				err = fmt.Errorf("file %d reads %q", i, p[:n])
			}
			errs <- err
		}()
	}
	for range files {
		must(t, <-errs)
	}
}

func TestLargeXattr(t *testing.T) {
	f, dir := newFS(t)
	h := create(t, f, f.Root(), "file", "")
	big := bytes.Repeat([]byte("x"), osfs.MaxXattrSize+1)
	if err := unix.Setxattr(filepath.Join(dir, "file"), xattrName("big"), big, 0); err != nil {
		t.Skipf("no large extended attributes here: %v", err)
	}
	_, err := f.GetXattr(ctx, h, "big")
	wantErr(t, err, syscall.E2BIG)
}

func xattrName(name string) string {
	if runtime.GOOS == "linux" {
		return "user." + name
	}
	return name
}

// TestPermissions checks the host applies the server's permissions on
// top of the FS, and that what needs no permission does not ask for it.
func TestPermissions(t *testing.T) {
	if isRoot() {
		t.Skip("root ignores permissions")
	}
	f, dir := newFS(t)
	root := f.Root()
	chmod := func(t *testing.T, name string, mode os.FileMode) {
		path := filepath.Join(dir, name)
		must(t, os.Chmod(path, mode))
		t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
	}
	list := mkdir(t, f, root, "list")
	listed := create(t, f, list, "file", "")
	closed := mkdir(t, f, root, "closed")
	ro := create(t, f, root, "ro", "data")
	wo := create(t, f, root, "wo", "data")
	none := create(t, f, root, "none", "data")
	keep := mkdir(t, f, root, "keep")
	_ = create(t, f, keep, "file", "")
	chmod(t, "list", 0o444)
	chmod(t, "closed", 0)
	chmod(t, "ro", 0o444)
	chmod(t, "wo", 0o200)
	chmod(t, "none", 0)
	chmod(t, "keep", 0o555)
	// Only Linux opens a directory without reading it.
	statfsErr := error(nil)
	if runtime.GOOS == "darwin" {
		statfsErr = syscall.EACCES
	}

	for _, tt := range []struct {
		name string
		do   func() error
		want error
	}{
		{"stat in unsearchable dir", func() error { _, err := f.GetAttr(ctx, listed); return err }, syscall.EACCES},
		{"list unsearchable dir", func() error {
			_, _, _, err := f.ReadDir(ctx, list, 0, [8]byte{}, 0)
			return err
		}, syscall.EACCES},
		{"lookup in unreadable dir", func() error { _, _, err := f.Lookup(ctx, closed, "x"); return err }, syscall.EACCES},
		{"statfs of unreadable dir", func() error { _, err := f.StatFS(ctx, closed); return err }, statfsErr},
		{"read unreadable file", func() error { _, _, err := f.Read(ctx, none, make([]byte, 1), 0); return err }, syscall.EACCES},
		{"truncate read-only file", func() error {
			_, err := f.SetAttr(ctx, ro, &vfs.SetAttr{Size: ptr[uint64](0)}, nil)
			return err
		}, syscall.EACCES},
		{"commit write-only file", func() error {
			if _, _, err := f.Write(ctx, wo, []byte("DATA"), 0, vfs.Unstable); err != nil {
				return err
			}
			return f.Commit(ctx, wo, 0, 0)
		}, nil},
		{"commit inaccessible file", func() error { return f.Commit(ctx, none, 0, 0) }, syscall.EACCES},
		{"remove from read-only dir", func() error { return f.Remove(ctx, keep, "file") }, syscall.EACCES},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.do()
			if tt.want == nil {
				must(t, err)
				return
			}
			wantErr(t, err, tt.want)
		})
	}

	// A walk skips the entries of a directory it may list but not search.
	g, err := osfs.New(dir, nil)
	must(t, err)
	defer func() { _ = g.Close() }()
	if got := read(t, g, ro); got != "data" {
		t.Fatalf("read %q after restart", got)
	}
	_, err = g.GetAttr(ctx, listed)
	wantErr(t, err, vfs.ErrStale)
}

func TestChmodNotOwner(t *testing.T) {
	if isRoot() {
		t.Skip("root owns everything")
	}
	f, err := osfs.New("/dev", nil)
	must(t, err)
	defer func() { _ = f.Close() }()
	h, a, err := f.Lookup(ctx, f.Root(), "null")
	must(t, err)
	_, err = f.SetAttr(ctx, h, &vfs.SetAttr{Mode: &a.Mode}, nil)
	wantErr(t, err, syscall.EPERM)
}

func TestWalkHardLinks(t *testing.T) {
	f, dir := newFS(t)
	root := f.Root()
	sub := mkdir(t, f, root, "sub")
	h := create(t, f, sub, "file", "data")
	must(t, f.Link(ctx, h, root, "link"))
	g, err := osfs.New(dir, nil)
	must(t, err)
	defer func() { _ = g.Close() }()
	if got := read(t, g, h); got != "data" {
		t.Fatalf("read %q after restart", got)
	}
}
