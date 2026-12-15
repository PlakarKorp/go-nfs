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

package memfs_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

const block = 4096

var (
	_ vfs.FS     = (*memfs.FS)(nil)
	_ vfs.Xattrs = (*memfs.FS)(nil)
	_ vfs.Sparse = (*memfs.FS)(nil)
	_ vfs.Cloner = (*memfs.FS)(nil)
	_ vfs.ACLs   = (*memfs.FS)(nil)
)

// clock ticks one second on every reading.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Second)
	return c.t
}

type env struct {
	t    *testing.T
	fs   *memfs.FS
	ctx  context.Context
	root vfs.Handle
}

func newEnv(t *testing.T) *env {
	t.Helper()
	fs := memfs.New(1000, 100)
	fs.Now = (&clock{t: time.Unix(1_000_000, 0)}).now
	ctx := vfs.WithCred(context.Background(), &vfs.Cred{UID: 1000, GID: 100})
	return &env{t: t, fs: fs, ctx: ctx, root: fs.Root()}
}

func ptr[T any](v T) *T { return &v }

func isErr(t *testing.T, err, want error) {
	t.Helper()
	if want == nil && err != nil || want != nil && !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func (e *env) attr(h vfs.Handle) *vfs.Attr {
	e.t.Helper()
	a, err := e.fs.GetAttr(e.ctx, h)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) create(dir vfs.Handle, name string) vfs.Handle {
	e.t.Helper()
	h, _, err := e.fs.Create(e.ctx, dir, name, vfs.Guarded, nil, [8]byte{})
	if err != nil {
		e.t.Fatalf("Create(%s): %v", name, err)
	}
	return h
}

func (e *env) mkdir(dir vfs.Handle, name string) vfs.Handle {
	e.t.Helper()
	h, _, err := e.fs.Mkdir(e.ctx, dir, name, nil)
	if err != nil {
		e.t.Fatalf("Mkdir(%s): %v", name, err)
	}
	return h
}

func (e *env) symlink(dir vfs.Handle, name, target string) vfs.Handle {
	e.t.Helper()
	h, _, err := e.fs.Symlink(e.ctx, dir, name, target, nil)
	if err != nil {
		e.t.Fatalf("Symlink(%s): %v", name, err)
	}
	return h
}

func (e *env) write(h vfs.Handle, p []byte, off uint64) {
	e.t.Helper()
	n, how, err := e.fs.Write(e.ctx, h, p, off, vfs.Unstable)
	if err != nil || n != len(p) || how != vfs.FileSync {
		e.t.Fatalf("Write = %d, %v, %v", n, how, err)
	}
}

func (e *env) read(h vfs.Handle, off uint64, n int) ([]byte, bool) {
	e.t.Helper()
	p := bytes.Repeat([]byte{0xee}, n)
	got, eof, err := e.fs.Read(e.ctx, h, p, off)
	if err != nil {
		e.t.Fatal(err)
	}
	return p[:got], eof
}

func (e *env) names(dir vfs.Handle) []string {
	e.t.Helper()
	ents, _, _, err := e.fs.ReadDir(e.ctx, dir, 0, [8]byte{}, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, d := range ents {
		out = append(out, d.Name)
	}
	return out
}

func (e *env) free() uint64 {
	e.t.Helper()
	s, err := e.fs.StatFS(e.ctx, e.root)
	if err != nil {
		e.t.Fatal(err)
	}
	return s.FreeBytes
}

func TestNew(t *testing.T) {
	e := newEnv(t)
	a := e.attr(e.root)
	if a.Type != vfs.TypeDirectory || a.Mode != 0o755 || a.UID != 1000 || a.GID != 100 || a.Nlink != 2 {
		t.Fatalf("root attr = %+v", a)
	}
	if !bytes.Equal(e.fs.Root(), e.root) {
		t.Fatal("Root is not stable")
	}
	if len(e.root) > vfs.MaxHandle {
		t.Fatalf("handle of %d bytes exceeds MaxHandle", len(e.root))
	}
	p, err := e.fs.Parent(e.ctx, e.root)
	if err != nil || !bytes.Equal(p, e.root) {
		t.Fatalf("Parent(root) = %x, %v, want the root", p, err)
	}
	for _, name := range []string{".", ".."} {
		h, _, err := e.fs.Lookup(e.ctx, e.root, name)
		if err != nil || !bytes.Equal(h, e.root) {
			t.Fatalf("Lookup(root, %q) = %x, %v", name, h, err)
		}
	}
	if v := e.fs.WriteVerifier(); v != e.fs.WriteVerifier() {
		t.Fatal("WriteVerifier changes without a restart")
	}
	if memfs.New(0, 0).WriteVerifier() == e.fs.WriteVerifier() {
		t.Fatal("two file systems share a write verifier")
	}
	b := memfs.New(0, 0)
	ba, err := b.GetAttr(e.ctx, b.Root())
	if err != nil || ba.FSID == a.FSID {
		t.Fatalf("two file systems share FSID %x (%v)", a.FSID, err)
	}
}

func TestHandles(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	isErr(t, e.fs.Remove(e.ctx, e.root, "f"), nil)
	forged := bytes.Clone(e.root)
	forged[11]++
	tests := []struct {
		name string
		h    vfs.Handle
		want error
	}{
		{"short", e.root[:11], syscall.EBADF},
		{"long", append(bytes.Clone(e.root), 0), syscall.EBADF},
		{"removed", f, vfs.ErrStale},
		{"wrong generation", forged, vfs.ErrStale},
		{"unknown", vfs.Handle{0, 0, 0, 0, 0, 0, 0, 99, 0, 0, 0, 1}, vfs.ErrStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := e.fs.GetAttr(e.ctx, tt.h)
			isErr(t, err, tt.want)
			_, err = e.fs.SetAttr(e.ctx, tt.h, &vfs.SetAttr{}, nil)
			isErr(t, err, tt.want)
			_, _, err = e.fs.Lookup(e.ctx, tt.h, "x")
			isErr(t, err, tt.want)
			_, err = e.fs.Parent(e.ctx, tt.h)
			isErr(t, err, tt.want)
			_, err = e.fs.Readlink(e.ctx, tt.h)
			isErr(t, err, tt.want)
			_, _, err = e.fs.Read(e.ctx, tt.h, make([]byte, 1), 0)
			isErr(t, err, tt.want)
			_, _, err = e.fs.Write(e.ctx, tt.h, []byte("x"), 0, vfs.Unstable)
			isErr(t, err, tt.want)
			isErr(t, e.fs.Commit(e.ctx, tt.h, 0, 0), tt.want)
			_, _, err = e.fs.Create(e.ctx, tt.h, "x", vfs.Guarded, nil, [8]byte{})
			isErr(t, err, tt.want)
			isErr(t, e.fs.Link(e.ctx, tt.h, e.root, "x"), tt.want)
			isErr(t, e.fs.Link(e.ctx, e.create(e.root, "l"+tt.name), tt.h, "x"), tt.want)
			isErr(t, e.fs.Remove(e.ctx, tt.h, "x"), tt.want)
			isErr(t, e.fs.Rename(e.ctx, tt.h, "x", e.root, "y"), tt.want)
			isErr(t, e.fs.Rename(e.ctx, e.root, "l"+tt.name, tt.h, "y"), tt.want)
			_, _, _, err = e.fs.ReadDir(e.ctx, tt.h, 0, [8]byte{}, 0)
			isErr(t, err, tt.want)
			_, err = e.fs.StatFS(e.ctx, tt.h)
			isErr(t, err, tt.want)
			_, err = e.fs.GetXattr(e.ctx, tt.h, "user.a")
			isErr(t, err, tt.want)
			isErr(t, e.fs.SetXattr(e.ctx, tt.h, "user.a", nil, false, false), tt.want)
			_, err = e.fs.ListXattrs(e.ctx, tt.h)
			isErr(t, err, tt.want)
			isErr(t, e.fs.RemoveXattr(e.ctx, tt.h, "user.a"), tt.want)
			_, err = e.fs.GetACL(e.ctx, tt.h)
			isErr(t, err, tt.want)
			isErr(t, e.fs.SetACL(e.ctx, tt.h, nil), tt.want)
			isErr(t, e.fs.Allocate(e.ctx, tt.h, 0, 1), tt.want)
			isErr(t, e.fs.Deallocate(e.ctx, tt.h, 0, 1), tt.want)
			_, err = e.fs.Seek(e.ctx, tt.h, 0, false)
			isErr(t, err, tt.want)
			_, err = e.fs.Copy(e.ctx, tt.h, 0, e.create(e.root, "c"+tt.name), 0, 0)
			isErr(t, err, tt.want)
		})
	}
}

func TestGetAttr(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	e.write(f, []byte("x"), 3*block)
	a := e.attr(f)
	if a.Type != vfs.TypeRegular || a.Size != 3*block+1 || a.Used != block || a.Nlink != 1 {
		t.Fatalf("sparse file attr = %+v", a)
	}
	if a.UID != 1000 || a.GID != 100 || a.Mode != 0o644 {
		t.Fatalf("file owner or mode = %d:%d %o", a.UID, a.GID, a.Mode)
	}
	if a.FileID == e.attr(e.root).FileID || a.FSID != e.attr(e.root).FSID {
		t.Fatalf("FileID %d or FSID %x wrong", a.FileID, a.FSID)
	}
	if s := e.attr(e.symlink(e.root, "s", "target")); s.Size != 6 || s.Used != 6 || s.Mode != 0o777 {
		t.Fatalf("symlink attr = %+v", s)
	}
	if d := e.attr(e.root); d.Size != 2*32 || d.Used != d.Size {
		t.Fatalf("directory size = %d, used %d", d.Size, d.Used)
	}
	a.Size = 0
	if e.attr(f).Size == 0 {
		t.Fatal("GetAttr shares its result")
	}
}

func TestSetAttr(t *testing.T) {
	when := time.Unix(42, 0)
	tests := []struct {
		name  string
		s     vfs.SetAttr
		want  func(before, after *vfs.Attr) error
		isErr error
	}{
		{"nothing changes nothing", vfs.SetAttr{}, func(b, a *vfs.Attr) error {
			if !reflect.DeepEqual(a, b) {
				return fmt.Errorf("changed to %+v", a)
			}
			return nil
		}, nil},
		{"mode is masked", vfs.SetAttr{Mode: ptr(uint32(0o177777))}, func(b, a *vfs.Attr) error {
			if a.Mode != 0o7777 || a.Type != vfs.TypeRegular {
				return fmt.Errorf("mode %o type %d", a.Mode, a.Type)
			}
			return nil
		}, nil},
		{"owner", vfs.SetAttr{UID: ptr(uint32(5)), GID: ptr(uint32(6))}, func(b, a *vfs.Attr) error {
			if a.UID != 5 || a.GID != 6 || !a.Ctime.After(b.Ctime) || a.Mtime != b.Mtime || a.Change <= b.Change {
				return fmt.Errorf("attr %+v", a)
			}
			return nil
		}, nil},
		{"explicit times", vfs.SetAttr{Atime: &when, Mtime: &when}, func(b, a *vfs.Attr) error {
			if !a.Atime.Equal(when) || !a.Mtime.Equal(when) || !a.Ctime.After(b.Ctime) {
				return fmt.Errorf("times %v %v %v", a.Atime, a.Mtime, a.Ctime)
			}
			return nil
		}, nil},
		{"server times", vfs.SetAttr{AtimeNow: true, MtimeNow: true, Atime: &when, Mtime: &when}, func(b, a *vfs.Attr) error {
			if !a.Atime.After(b.Atime) || !a.Mtime.After(b.Mtime) {
				return fmt.Errorf("times %v %v", a.Atime, a.Mtime)
			}
			return nil
		}, nil},
		{"size changes mtime", vfs.SetAttr{Size: ptr(uint64(10))}, func(b, a *vfs.Attr) error {
			if a.Size != 10 || !a.Mtime.After(b.Mtime) || !a.Ctime.After(b.Ctime) {
				return fmt.Errorf("attr %+v", a)
			}
			return nil
		}, nil},
		{"size with an explicit mtime", vfs.SetAttr{Size: ptr(uint64(10)), Mtime: &when}, func(b, a *vfs.Attr) error {
			if a.Size != 10 || !a.Mtime.Equal(when) {
				return fmt.Errorf("attr %+v", a)
			}
			return nil
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			f := e.create(e.root, "f")
			before := e.attr(f)
			after, err := e.fs.SetAttr(e.ctx, f, &tt.s, nil)
			isErr(t, err, tt.isErr)
			if err := tt.want(before, after); err != nil {
				t.Fatal(err)
			}
			if got := e.attr(f); !reflect.DeepEqual(got, after) {
				t.Fatalf("GetAttr = %+v, SetAttr returned %+v", got, after)
			}
		})
	}
}

func TestSetAttrSizeOnOtherTypes(t *testing.T) {
	e := newEnv(t)
	_, err := e.fs.SetAttr(e.ctx, e.root, &vfs.SetAttr{Size: ptr(uint64(0))}, nil)
	isErr(t, err, syscall.EISDIR)
	_, err = e.fs.SetAttr(e.ctx, e.symlink(e.root, "s", "t"), &vfs.SetAttr{Size: ptr(uint64(0))}, nil)
	isErr(t, err, syscall.EINVAL)
	mode := uint32(0o600)
	_, err = e.fs.SetAttr(e.ctx, e.root, &vfs.SetAttr{Size: ptr(uint64(0)), Mode: &mode}, nil)
	isErr(t, err, syscall.EISDIR)
	if e.attr(e.root).Mode != 0o755 {
		t.Fatal("a failed SetAttr changed the mode")
	}
}

func TestSetAttrGuard(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	ctime := e.attr(f).Ctime
	stale := ctime.Add(-time.Second)
	mode := uint32(0o600)
	_, err := e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Mode: &mode}, &stale)
	isErr(t, err, vfs.ErrNotSync)
	if e.attr(f).Mode != 0o644 {
		t.Fatal("a guarded SetAttr that failed changed the mode")
	}
	a, err := e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Mode: &mode}, &ctime)
	isErr(t, err, nil)
	if a.Mode != 0o600 {
		t.Fatalf("mode = %o", a.Mode)
	}
}

func TestTruncate(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	data := bytes.Repeat([]byte("abcdefgh"), 3*block/8)
	e.write(f, data, 0)
	free := e.free()

	_, err := e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Size: ptr(uint64(block + 10))}, nil)
	isErr(t, err, nil)
	if e.free() != free+block {
		t.Fatalf("free = %d, want %d: the cut block is not released", e.free(), free+block)
	}
	got, eof := e.read(f, 0, 3*block)
	if !bytes.Equal(got, data[:block+10]) || !eof {
		t.Fatal("shrunk content is wrong")
	}

	_, err = e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Size: ptr(uint64(3 * block))}, nil)
	isErr(t, err, nil)
	if e.attr(f).Used != 2*block {
		t.Fatalf("growing allocated blocks: used %d", e.attr(f).Used)
	}
	got, _ = e.read(f, 0, 3*block)
	want := append(bytes.Clone(data[:block+10]), make([]byte, 2*block-10)...)
	if !bytes.Equal(got, want) {
		t.Fatal("regrown file does not read zeros past the old size")
	}

	_, err = e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Size: ptr(uint64(0))}, nil)
	isErr(t, err, nil)
	if a := e.attr(f); a.Size != 0 || a.Used != 0 {
		t.Fatalf("emptied file = %+v", a)
	}
}

func TestLookup(t *testing.T) {
	e := newEnv(t)
	d := e.mkdir(e.root, "d")
	f := e.create(d, "f")
	tests := []struct {
		name string
		dir  vfs.Handle
		file string
		want vfs.Handle
		err  error
	}{
		{"entry", d, "f", f, nil},
		{"dot", d, ".", d, nil},
		{"dot dot", d, "..", e.root, nil},
		{"missing", d, "g", nil, syscall.ENOENT},
		{"too long", d, strings.Repeat("x", memfs.MaxName+1), nil, syscall.ENAMETOOLONG},
		{"longest", d, strings.Repeat("x", memfs.MaxName), nil, syscall.ENOENT},
		{"not a directory", f, "x", nil, syscall.ENOTDIR},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, a, err := e.fs.Lookup(e.ctx, tt.dir, tt.file)
			isErr(t, err, tt.err)
			if err == nil && (!bytes.Equal(h, tt.want) || a.FileID != e.attr(tt.want).FileID) {
				t.Fatalf("Lookup = %x, want %x", h, tt.want)
			}
		})
	}
}

func TestParent(t *testing.T) {
	e := newEnv(t)
	d := e.mkdir(e.root, "d")
	sub := e.mkdir(d, "sub")
	if p, err := e.fs.Parent(e.ctx, sub); err != nil || !bytes.Equal(p, d) {
		t.Fatalf("Parent(sub) = %x, %v", p, err)
	}
	_, err := e.fs.Parent(e.ctx, e.create(d, "f"))
	isErr(t, err, syscall.ENOTDIR)
}

func TestReadlink(t *testing.T) {
	e := newEnv(t)
	target := strings.Repeat("a/", 2048)
	s := e.symlink(e.root, "s", target)
	if got, err := e.fs.Readlink(e.ctx, s); err != nil || got != target {
		t.Fatalf("Readlink = %q, %v", got, err)
	}
	_, err := e.fs.Readlink(e.ctx, e.create(e.root, "f"))
	isErr(t, err, syscall.EINVAL)
	_, _, err = e.fs.Symlink(e.ctx, e.root, "long", target+"x", nil)
	isErr(t, err, syscall.ENAMETOOLONG)
}

func TestReadWrite(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	e.write(f, []byte("hello"), block-2)
	e.write(f, []byte("tail"), 3*block)
	size := uint64(3*block + 4)
	tests := []struct {
		name string
		off  uint64
		n    int
		want []byte
		eof  bool
	}{
		{"hole", 0, 4, make([]byte, 4), false},
		{"across blocks", block - 3, 7, []byte("\x00hello\x00"), false},
		{"hole between blocks", 2 * block, 3, make([]byte, 3), false},
		{"up to the end", 3 * block, 4, []byte("tail"), true},
		{"past the end is short", 3*block + 2, 10, []byte("il"), true},
		{"at the end", size, 1, []byte{}, true},
		{"beyond the end", size + 100, 1, []byte{}, true},
		{"empty buffer", 0, 0, []byte{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, eof := e.read(f, tt.off, tt.n)
			if !bytes.Equal(got, tt.want) || eof != tt.eof {
				t.Fatalf("Read(%d, %d) = %q, %v, want %q, %v", tt.off, tt.n, got, eof, tt.want, tt.eof)
			}
		})
	}
	if a := e.attr(f); a.Size != size || a.Used != 3*block {
		t.Fatalf("size %d used %d", a.Size, a.Used)
	}
}

func TestReadUpdatesAtime(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	before := e.attr(f)
	e.read(f, 0, 1)
	after := e.attr(f)
	if !after.Atime.After(before.Atime) || after.Ctime != before.Ctime || after.Change != before.Change {
		t.Fatalf("Read changed %+v to %+v", before, after)
	}
}

func TestWriteUpdatesTimes(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	before := e.attr(f)
	e.write(f, []byte("x"), 0)
	after := e.attr(f)
	if !after.Mtime.After(before.Mtime) || !after.Ctime.After(before.Ctime) || after.Change <= before.Change {
		t.Fatalf("Write changed %+v to %+v", before, after)
	}
}

func TestReadWriteErrors(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	tests := []struct {
		name string
		h    vfs.Handle
		off  uint64
		err  error
	}{
		{"directory", e.root, 0, syscall.EISDIR},
		{"symlink", e.symlink(e.root, "s", "t"), 0, syscall.EINVAL},
		{"overflow", f, ^uint64(0) - 1, syscall.EFBIG},
		{"past the size limit", f, 1 << 62, syscall.EFBIG},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := e.fs.Write(e.ctx, tt.h, []byte("xy"), tt.off, vfs.FileSync)
			isErr(t, err, tt.err)
			if tt.off == 0 {
				_, _, err = e.fs.Read(e.ctx, tt.h, make([]byte, 1), 0)
				isErr(t, err, tt.err)
			}
		})
	}
	e.write(f, []byte("x"), 1<<62-1)
	isErr(t, e.fs.Commit(e.ctx, f, 0, 0), nil)
}

func TestWriteNoSpace(t *testing.T) {
	e := newEnv(t)
	e.fs.MaxBytes = 2 * block
	f := e.create(e.root, "f")
	e.write(f, []byte("old"), 0)
	_, _, err := e.fs.Write(e.ctx, f, bytes.Repeat([]byte("n"), 3*block), 0, vfs.FileSync)
	isErr(t, err, syscall.ENOSPC)
	if a := e.attr(f); a.Size != 3 || a.Used != block {
		t.Fatalf("a failed write changed the file to size %d used %d", a.Size, a.Used)
	}
	if got, _ := e.read(f, 0, 3); string(got) != "old" {
		t.Fatalf("a failed write changed the data to %q", got)
	}
	_, err = e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Size: ptr(uint64(2 * block))}, nil)
	isErr(t, err, nil)
	if got, _ := e.read(f, block, block); !bytes.Equal(got, make([]byte, block)) {
		t.Fatal("growing the file exposes the data of a failed write")
	}
	e.write(f, bytes.Repeat([]byte("y"), block), block)
	if e.free() != 0 {
		t.Fatalf("free = %d, want 0", e.free())
	}
}

func TestCreate(t *testing.T) {
	verf := [8]byte{1, 2, 3}
	tests := []struct {
		name  string
		exist bool
		mode  vfs.CreateMode
		verf  [8]byte
		s     *vfs.SetAttr
		same  bool
		size  uint64
		err   error
	}{
		{"guarded", false, vfs.Guarded, verf, nil, false, 0, nil},
		{"guarded with attributes", false, vfs.Guarded, verf, &vfs.SetAttr{Mode: ptr(uint32(0o600)), Size: ptr(uint64(10))}, false, 10, nil},
		{"guarded exists", true, vfs.Guarded, verf, nil, false, 0, syscall.EEXIST},
		{"unchecked", false, vfs.Unchecked, verf, nil, false, 0, nil},
		{"unchecked opens", true, vfs.Unchecked, verf, nil, true, 5, nil},
		{"unchecked truncates", true, vfs.Unchecked, verf, &vfs.SetAttr{Size: ptr(uint64(2))}, true, 2, nil},
		{"unchecked ignores other attributes", true, vfs.Unchecked, verf, &vfs.SetAttr{Mode: ptr(uint32(0o600))}, true, 5, nil},
		{"exclusive", false, vfs.Exclusive, verf, nil, false, 0, nil},
		{"exclusive retransmitted", true, vfs.Exclusive, verf, nil, true, 5, nil},
		{"exclusive other verifier", true, vfs.Exclusive, [8]byte{9}, nil, false, 0, syscall.EEXIST},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			var old vfs.Handle
			if tt.exist {
				var err error
				old, _, err = e.fs.Create(e.ctx, e.root, "f", tt.mode, nil, verf)
				isErr(t, err, nil)
				e.write(old, []byte("hello"), 0)
			}
			h, a, err := e.fs.Create(e.ctx, e.root, "f", tt.mode, tt.s, tt.verf)
			isErr(t, err, tt.err)
			if err != nil {
				return
			}
			if bytes.Equal(h, old) != tt.same {
				t.Fatalf("Create returned the existing file: %v, want %v", !tt.same, tt.same)
			}
			if a.Size != tt.size || a.Type != vfs.TypeRegular {
				t.Fatalf("attr = %+v, want size %d", a, tt.size)
			}
			if !tt.exist && tt.s != nil && a.Mode != *tt.s.Mode {
				t.Fatalf("mode = %o, want %o", a.Mode, *tt.s.Mode)
			}
			if tt.same && tt.s == nil && a.Mode != 0o644 {
				t.Fatalf("mode = %o", a.Mode)
			}
		})
	}
}

func TestCreateOverNonRegular(t *testing.T) {
	for _, mode := range []vfs.CreateMode{vfs.Unchecked, vfs.Guarded, vfs.Exclusive} {
		e := newEnv(t)
		e.mkdir(e.root, "d")
		_, _, err := e.fs.Create(e.ctx, e.root, "d", mode, nil, [8]byte{})
		isErr(t, err, syscall.EEXIST)
	}
}

func TestCreateOwnership(t *testing.T) {
	e := newEnv(t)
	ctx := vfs.WithCred(context.Background(), &vfs.Cred{UID: 5, GID: 6})
	plain := e.mkdir(e.root, "plain")
	sgid := e.mkdir(e.root, "sgid")
	_, err := e.fs.SetAttr(e.ctx, sgid, &vfs.SetAttr{Mode: ptr(uint32(0o2775)), GID: ptr(uint32(50))}, nil)
	isErr(t, err, nil)

	_, a, err := e.fs.Create(ctx, plain, "f", vfs.Guarded, nil, [8]byte{})
	isErr(t, err, nil)
	if a.UID != 5 || a.GID != 6 {
		t.Fatalf("file in a plain directory owned by %d:%d", a.UID, a.GID)
	}
	_, a, err = e.fs.Create(ctx, sgid, "f", vfs.Guarded, nil, [8]byte{})
	isErr(t, err, nil)
	if a.UID != 5 || a.GID != 50 || a.Mode&0o2000 != 0 {
		t.Fatalf("file in a setgid directory = %d:%d %o", a.UID, a.GID, a.Mode)
	}
	_, a, err = e.fs.Mkdir(ctx, sgid, "d", nil)
	isErr(t, err, nil)
	if a.GID != 50 || a.Mode != 0o2755 {
		t.Fatalf("directory in a setgid directory = %d %o", a.GID, a.Mode)
	}
	_, a, err = e.fs.Create(context.Background(), plain, "root", vfs.Guarded, nil, [8]byte{})
	isErr(t, err, nil)
	if a.UID != 0 || a.GID != 0 {
		t.Fatalf("file created without a cred owned by %d:%d, want root", a.UID, a.GID)
	}
}

func TestNames(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"", syscall.EINVAL},
		{".", syscall.EINVAL},
		{"..", syscall.EINVAL},
		{"a/b", syscall.EINVAL},
		{"a\x00b", syscall.EINVAL},
		{strings.Repeat("x", memfs.MaxName+1), syscall.ENAMETOOLONG},
		{strings.Repeat("x", memfs.MaxName), nil},
		{"...", nil},
	}
	ops := []struct {
		name string
		do   func(e *env, name string) error
	}{
		{"create", func(e *env, name string) error {
			_, _, err := e.fs.Create(e.ctx, e.root, name, vfs.Guarded, nil, [8]byte{})
			return err
		}},
		{"mkdir", func(e *env, name string) error {
			_, _, err := e.fs.Mkdir(e.ctx, e.root, name, nil)
			return err
		}},
		{"symlink", func(e *env, name string) error {
			_, _, err := e.fs.Symlink(e.ctx, e.root, name, "t", nil)
			return err
		}},
		{"mknod", func(e *env, name string) error {
			_, _, err := e.fs.Mknod(e.ctx, e.root, name, vfs.TypeFIFO, 0, 0, nil)
			return err
		}},
		{"link", func(e *env, name string) error {
			return e.fs.Link(e.ctx, e.create(e.root, "existing"), e.root, name)
		}},
		{"rename", func(e *env, name string) error {
			e.create(e.root, "existing")
			return e.fs.Rename(e.ctx, e.root, "existing", e.root, name)
		}},
	}
	for _, tt := range tests {
		for _, op := range ops {
			t.Run(fmt.Sprintf("%s %q", op.name, tt.name), func(t *testing.T) {
				isErr(t, op.do(newEnv(t), tt.name), tt.err)
			})
		}
	}
}

func TestMaxFiles(t *testing.T) {
	e := newEnv(t)
	e.fs.MaxFiles = 3
	e.create(e.root, "a")
	e.mkdir(e.root, "b")
	_, _, err := e.fs.Create(e.ctx, e.root, "c", vfs.Guarded, nil, [8]byte{})
	isErr(t, err, syscall.ENOSPC)
	_, _, err = e.fs.Mkdir(e.ctx, e.root, "c", nil)
	isErr(t, err, syscall.ENOSPC)
	_, _, err = e.fs.Symlink(e.ctx, e.root, "c", "t", nil)
	isErr(t, err, syscall.ENOSPC)
	isErr(t, e.fs.Remove(e.ctx, e.root, "a"), nil)
	e.create(e.root, "c")
	s, err := e.fs.StatFS(e.ctx, e.root)
	isErr(t, err, nil)
	if s.TotalFiles != 3 || s.FreeFiles != 0 || s.AvailFiles != 0 {
		t.Fatalf("StatFS = %+v", s)
	}
}

func TestMkdir(t *testing.T) {
	e := newEnv(t)
	before := e.attr(e.root)
	h, a, err := e.fs.Mkdir(e.ctx, e.root, "d", &vfs.SetAttr{Mode: ptr(uint32(0o700)), Size: ptr(uint64(10))})
	isErr(t, err, nil)
	if a.Type != vfs.TypeDirectory || a.Mode != 0o700 || a.Nlink != 2 || a.Size != 0 {
		t.Fatalf("Mkdir attr = %+v", a)
	}
	after := e.attr(e.root)
	if after.Nlink != before.Nlink+1 || after.Change <= before.Change || after.Mtime.Equal(before.Mtime) {
		t.Fatalf("parent after Mkdir = %+v", after)
	}
	_, _, err = e.fs.Mkdir(e.ctx, e.root, "d", nil)
	isErr(t, err, syscall.EEXIST)
	_, _, err = e.fs.Mkdir(e.ctx, e.create(h, "f"), "x", nil)
	isErr(t, err, syscall.ENOTDIR)
}

func TestMknod(t *testing.T) {
	e := newEnv(t)
	for _, typ := range []vfs.Type{vfs.TypeBlock, vfs.TypeChar, vfs.TypeSocket, vfs.TypeFIFO} {
		name := fmt.Sprint("n", typ)
		_, a, err := e.fs.Mknod(e.ctx, e.root, name, typ, 8, 1, &vfs.SetAttr{Mode: ptr(uint32(0o600))})
		isErr(t, err, nil)
		if a.Type != typ || a.Major != 8 || a.Minor != 1 || a.Mode != 0o600 {
			t.Fatalf("Mknod(%d) attr = %+v", typ, a)
		}
		_, _, err = e.fs.Mknod(e.ctx, e.root, name, typ, 8, 1, nil)
		isErr(t, err, syscall.EEXIST)
	}
	for _, typ := range []vfs.Type{vfs.TypeRegular, vfs.TypeDirectory, vfs.TypeSymlink, 0, 99} {
		_, _, err := e.fs.Mknod(e.ctx, e.root, "bad", typ, 0, 0, nil)
		isErr(t, err, syscall.EINVAL)
	}
	_, _, err := e.fs.Symlink(e.ctx, e.root, "nodev", "t", nil)
	isErr(t, err, nil)
	_, _, err = e.fs.Symlink(e.ctx, e.root, "nodev", "t", nil)
	isErr(t, err, syscall.EEXIST)
}

func TestLink(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	e.write(f, []byte("data"), 0)
	before := e.attr(f)
	isErr(t, e.fs.Link(e.ctx, f, e.root, "g"), nil)
	after := e.attr(f)
	if after.Nlink != 2 || after.Change <= before.Change || !after.Mtime.Equal(before.Mtime) {
		t.Fatalf("Link changed %+v to %+v", before, after)
	}
	g, _, err := e.fs.Lookup(e.ctx, e.root, "g")
	if err != nil || !bytes.Equal(g, f) {
		t.Fatalf("Lookup(g) = %x, %v, want the linked file", g, err)
	}
	isErr(t, e.fs.Link(e.ctx, f, e.root, "g"), syscall.EEXIST)
	isErr(t, e.fs.Link(e.ctx, e.mkdir(e.root, "d"), e.root, "dl"), syscall.EISDIR)
	isErr(t, e.fs.Link(e.ctx, f, f, "x"), syscall.ENOTDIR)

	isErr(t, e.fs.Remove(e.ctx, e.root, "f"), nil)
	if got, _ := e.read(g, 0, 4); string(got) != "data" || e.attr(g).Nlink != 1 {
		t.Fatal("the remaining link lost the file")
	}
	free := e.free()
	isErr(t, e.fs.Remove(e.ctx, e.root, "g"), nil)
	if e.free() != free+block {
		t.Fatal("removing the last link did not release the data")
	}
	_, err = e.fs.GetAttr(e.ctx, g)
	isErr(t, err, vfs.ErrStale)
}

func TestLinkMax(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	for i := 1; i < 65000; i++ {
		if err := e.fs.Link(e.ctx, f, e.root, fmt.Sprint(i)); err != nil {
			t.Fatalf("Link %d: %v", i, err)
		}
	}
	isErr(t, e.fs.Link(e.ctx, f, e.root, "last"), syscall.EMLINK)
}

func TestRemove(t *testing.T) {
	e := newEnv(t)
	e.mkdir(e.root, "d")
	f := e.create(e.root, "f")
	tests := []struct {
		name string
		dir  vfs.Handle
		file string
		err  error
	}{
		{"directory", e.root, "d", syscall.EISDIR},
		{"missing", e.root, "x", syscall.ENOENT},
		{"dot", e.root, ".", syscall.EINVAL},
		{"dot dot", e.root, "..", syscall.EINVAL},
		{"not a directory", f, "x", syscall.ENOTDIR},
		{"file", e.root, "f", nil},
		{"symlink", e.root, "s", nil},
		{"device", e.root, "n", nil},
	}
	e.symlink(e.root, "s", "t")
	_, _, err := e.fs.Mknod(e.ctx, e.root, "n", vfs.TypeFIFO, 0, 0, nil)
	isErr(t, err, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isErr(t, e.fs.Remove(e.ctx, tt.dir, tt.file), tt.err)
		})
	}
	if got := e.names(e.root); len(got) != 1 || got[0] != "d" {
		t.Fatalf("entries = %v", got)
	}
}

func TestRmdir(t *testing.T) {
	e := newEnv(t)
	d := e.mkdir(e.root, "d")
	e.mkdir(d, "sub")
	e.create(e.root, "f")
	isErr(t, e.fs.Rmdir(e.ctx, e.root, "f"), syscall.ENOTDIR)
	isErr(t, e.fs.Rmdir(e.ctx, e.root, "d"), syscall.ENOTEMPTY)
	isErr(t, e.fs.Rmdir(e.ctx, e.root, "x"), syscall.ENOENT)
	isErr(t, e.fs.Rmdir(e.ctx, d, ".."), syscall.EINVAL)
	nlink := e.attr(d).Nlink
	isErr(t, e.fs.Rmdir(e.ctx, d, "sub"), nil)
	if e.attr(d).Nlink != nlink-1 {
		t.Fatalf("parent nlink %d after Rmdir, want %d", e.attr(d).Nlink, nlink-1)
	}
	isErr(t, e.fs.Rmdir(e.ctx, e.root, "d"), nil)
	_, err := e.fs.GetAttr(e.ctx, d)
	isErr(t, err, vfs.ErrStale)
	if e.attr(e.root).Nlink != 2 {
		t.Fatalf("root nlink = %d", e.attr(e.root).Nlink)
	}
}

func TestRename(t *testing.T) {
	type tree struct {
		e         *env
		a, b, sub vfs.Handle
	}
	setup := func(t *testing.T) *tree {
		e := newEnv(t)
		a := e.mkdir(e.root, "a")
		b := e.mkdir(e.root, "b")
		sub := e.mkdir(a, "sub")
		e.create(a, "f")
		e.create(a, "g")
		e.create(b, "f")
		e.mkdir(b, "empty")
		full := e.mkdir(b, "full")
		e.create(full, "x")
		return &tree{e, a, b, sub}
	}
	tests := []struct {
		name               string
		from, fname        func(*tree) (vfs.Handle, string)
		err                error
		fromList, toList   []string
		fromNlink, toNlink uint32
	}{
		{"file within a directory", func(t *tree) (vfs.Handle, string) { return t.a, "f" }, func(t *tree) (vfs.Handle, string) { return t.a, "h" }, nil, []string{"sub", "g", "h"}, nil, 3, 0},
		{"file over a file", func(t *tree) (vfs.Handle, string) { return t.a, "f" }, func(t *tree) (vfs.Handle, string) { return t.a, "g" }, nil, []string{"sub", "g"}, nil, 3, 0},
		{"file across directories", func(t *tree) (vfs.Handle, string) { return t.a, "g" }, func(t *tree) (vfs.Handle, string) { return t.b, "g" }, nil, []string{"sub", "f"}, []string{"f", "empty", "full", "g"}, 3, 4},
		{"directory across directories", func(t *tree) (vfs.Handle, string) { return t.a, "sub" }, func(t *tree) (vfs.Handle, string) { return t.b, "sub" }, nil, []string{"f", "g"}, []string{"f", "empty", "full", "sub"}, 2, 5},
		{"directory over an empty directory", func(t *tree) (vfs.Handle, string) { return t.a, "sub" }, func(t *tree) (vfs.Handle, string) { return t.b, "empty" }, nil, []string{"f", "g"}, []string{"f", "full", "empty"}, 2, 4},
		{"directory over a full directory", func(t *tree) (vfs.Handle, string) { return t.a, "sub" }, func(t *tree) (vfs.Handle, string) { return t.b, "full" }, syscall.ENOTEMPTY, nil, nil, 0, 0},
		{"directory over a file", func(t *tree) (vfs.Handle, string) { return t.a, "sub" }, func(t *tree) (vfs.Handle, string) { return t.b, "f" }, syscall.ENOTDIR, nil, nil, 0, 0},
		{"file over a directory", func(t *tree) (vfs.Handle, string) { return t.a, "f" }, func(t *tree) (vfs.Handle, string) { return t.b, "empty" }, syscall.EISDIR, nil, nil, 0, 0},
		{"directory into itself", func(t *tree) (vfs.Handle, string) { return t.e.root, "a" }, func(t *tree) (vfs.Handle, string) { return t.a, "x" }, syscall.EINVAL, nil, nil, 0, 0},
		{"directory into its subdirectory", func(t *tree) (vfs.Handle, string) { return t.e.root, "a" }, func(t *tree) (vfs.Handle, string) { return t.sub, "x" }, syscall.EINVAL, nil, nil, 0, 0},
		{"onto itself", func(t *tree) (vfs.Handle, string) { return t.a, "f" }, func(t *tree) (vfs.Handle, string) { return t.a, "f" }, nil, []string{"sub", "f", "g"}, nil, 3, 0},
		{"missing source", func(t *tree) (vfs.Handle, string) { return t.a, "x" }, func(t *tree) (vfs.Handle, string) { return t.a, "y" }, syscall.ENOENT, nil, nil, 0, 0},
		{"dot source", func(t *tree) (vfs.Handle, string) { return t.a, "." }, func(t *tree) (vfs.Handle, string) { return t.b, "y" }, syscall.EINVAL, nil, nil, 0, 0},
		{"target not a directory", func(t *tree) (vfs.Handle, string) { return t.a, "f" }, func(t *tree) (vfs.Handle, string) {
			h, _, _ := t.e.fs.Lookup(t.e.ctx, t.a, "g")
			return h, "y"
		}, syscall.ENOTDIR, nil, nil, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := setup(t)
			e := tr.e
			fd, fname := tt.from(tr)
			td, tname := tt.fname(tr)
			moved, _, _ := e.fs.Lookup(e.ctx, fd, fname)
			before := e.attr(e.root)
			err := e.fs.Rename(e.ctx, fd, fname, td, tname)
			isErr(t, err, tt.err)
			if err != nil {
				if got := e.attr(e.root); got.Change != before.Change {
					t.Fatal("a failed Rename changed the tree")
				}
				return
			}
			if got := e.names(fd); !slices.Equal(got, tt.fromList) {
				t.Fatalf("source entries = %v, want %v", got, tt.fromList)
			}
			if e.attr(fd).Nlink != tt.fromNlink {
				t.Fatalf("source nlink = %d, want %d", e.attr(fd).Nlink, tt.fromNlink)
			}
			if tt.toList != nil {
				if got := e.names(td); !slices.Equal(got, tt.toList) {
					t.Fatalf("target entries = %v, want %v", got, tt.toList)
				}
				if e.attr(td).Nlink != tt.toNlink {
					t.Fatalf("target nlink = %d, want %d", e.attr(td).Nlink, tt.toNlink)
				}
			}
			h, _, err := e.fs.Lookup(e.ctx, td, tname)
			if err != nil || !bytes.Equal(h, moved) {
				t.Fatalf("Lookup of the new name = %x, %v, want the moved file", h, err)
			}
			if e.attr(h).Type == vfs.TypeDirectory {
				if p, err := e.fs.Parent(e.ctx, h); err != nil || !bytes.Equal(p, td) {
					t.Fatalf("Parent of the moved directory = %x, %v", p, err)
				}
			}
		})
	}
}

func TestRenameReplacedFileIsGone(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	g := e.create(e.root, "g")
	e.write(g, []byte("x"), 0)
	free := e.free()
	isErr(t, e.fs.Rename(e.ctx, e.root, "f", e.root, "g"), nil)
	_, err := e.fs.GetAttr(e.ctx, g)
	isErr(t, err, vfs.ErrStale)
	if e.free() != free+block {
		t.Fatal("the replaced file's data is not released")
	}
	if h, _, _ := e.fs.Lookup(e.ctx, e.root, "g"); !bytes.Equal(h, f) {
		t.Fatal("g is not the renamed file")
	}
}

func TestRenameHardLinks(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	isErr(t, e.fs.Link(e.ctx, f, e.root, "g"), nil)
	// POSIX: renaming onto another link of the same file does nothing.
	isErr(t, e.fs.Rename(e.ctx, e.root, "f", e.root, "g"), nil)
	if got := e.names(e.root); !slices.Equal(got, []string{"f", "g"}) || e.attr(f).Nlink != 2 {
		t.Fatalf("entries = %v, nlink %d", got, e.attr(f).Nlink)
	}
}

func TestReadDir(t *testing.T) {
	e := newEnv(t)
	d := e.mkdir(e.root, "d")
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		e.create(d, n)
	}
	ents, verf, eof, err := e.fs.ReadDir(e.ctx, d, 0, [8]byte{}, 2)
	isErr(t, err, nil)
	if len(ents) != 2 || ents[0].Name != "a" || ents[1].Name != "b" || eof {
		t.Fatalf("first page = %v, eof %v", ents, eof)
	}
	for _, ent := range ents {
		if ent.Cookie <= 2 || ent.Attr == nil || ent.Attr.FileID != ent.FileID || len(ent.Handle) == 0 {
			t.Fatalf("entry = %+v", ent)
		}
	}
	isErr(t, e.fs.Remove(e.ctx, d, "a"), nil)
	isErr(t, e.fs.Remove(e.ctx, d, "c"), nil)
	more, verf2, eof, err := e.fs.ReadDir(e.ctx, d, ents[1].Cookie, verf, 2)
	isErr(t, err, nil)
	if verf2 != verf {
		t.Fatal("the verifier changed")
	}
	if len(more) != 2 || more[0].Name != "d" || more[1].Name != "e" || !eof {
		t.Fatalf("second page after removals = %v, eof %v", more, eof)
	}
	if more[0].Cookie <= ents[1].Cookie {
		t.Fatal("cookies do not increase")
	}
	last, _, eof, err := e.fs.ReadDir(e.ctx, d, more[1].Cookie, verf, 0)
	isErr(t, err, nil)
	if len(last) != 0 || !eof {
		t.Fatalf("past the last entry = %v, %v", last, eof)
	}
	for _, c := range []uint64{1, 2} {
		all, _, eof, err := e.fs.ReadDir(e.ctx, d, c, verf, -1)
		isErr(t, err, nil)
		if len(all) != 3 || !eof {
			t.Fatalf("ReadDir after cookie %d = %v", c, all)
		}
	}
	_, _, _, err = e.fs.ReadDir(e.ctx, d, 1<<40, verf, 0)
	isErr(t, err, vfs.ErrBadCookie)
	_, _, _, err = e.fs.ReadDir(e.ctx, e.create(e.root, "f"), 0, verf, 0)
	isErr(t, err, syscall.ENOTDIR)
	other, _, _, err := e.fs.ReadDir(e.ctx, e.root, 0, [8]byte{}, 0)
	isErr(t, err, nil)
	if _, v, _, _ := e.fs.ReadDir(e.ctx, e.root, 0, [8]byte{}, 0); v == verf || len(other) != 2 {
		t.Fatal("two directories share a verifier")
	}
}

func TestStatFS(t *testing.T) {
	e := newEnv(t)
	e.fs.MaxBytes = 10 * block
	e.fs.MaxFiles = 10
	f := e.create(e.root, "f")
	e.write(f, []byte("x"), 0)
	s, err := e.fs.StatFS(e.ctx, f)
	isErr(t, err, nil)
	want := vfs.StatFS{
		TotalBytes: 10 * block, FreeBytes: 9 * block, AvailBytes: 9 * block,
		TotalFiles: 10, FreeFiles: 8, AvailFiles: 8,
	}
	if *s != want {
		t.Fatalf("StatFS = %+v, want %+v", *s, want)
	}
	e.fs.MaxBytes, e.fs.MaxFiles = 0, 0
	s, err = e.fs.StatFS(e.ctx, f)
	isErr(t, err, nil)
	if s.FreeBytes != 0 || s.FreeFiles != 0 {
		t.Fatalf("over the limits StatFS = %+v", *s)
	}
}

func TestXattrs(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	ctx := e.ctx
	names, err := e.fs.ListXattrs(ctx, f)
	if err != nil || len(names) != 0 {
		t.Fatalf("ListXattrs = %v, %v", names, err)
	}
	_, err = e.fs.GetXattr(ctx, f, "user.a")
	isErr(t, err, syscall.ENODATA)

	tests := []struct {
		name            string
		attr            string
		value           []byte
		create, replace bool
		err             error
	}{
		{"set", "user.b", []byte("1"), false, false, nil},
		{"create", "user.a", []byte("2"), true, false, nil},
		{"create existing", "user.a", []byte("3"), true, false, syscall.EEXIST},
		{"replace existing", "user.a", []byte("4"), false, true, nil},
		{"replace missing", "user.c", []byte("5"), false, true, syscall.ENODATA},
		{"overwrite", "user.b", []byte("6"), false, false, nil},
		{"empty value", "user.e", nil, false, false, nil},
		{"empty name", "", []byte("x"), false, false, syscall.EINVAL},
		{"long name", strings.Repeat("n", memfs.MaxName+1), []byte("x"), false, false, syscall.EINVAL},
		{"largest value", "user.big", make([]byte, memfs.MaxXattrSize), false, false, nil},
		{"value too big", "user.huge", make([]byte, memfs.MaxXattrSize+1), false, false, syscall.E2BIG},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isErr(t, e.fs.SetXattr(ctx, f, tt.attr, tt.value, tt.create, tt.replace), tt.err)
		})
	}
	names, err = e.fs.ListXattrs(ctx, f)
	if err != nil || !slices.Equal(names, []string{"user.a", "user.b", "user.big", "user.e"}) {
		t.Fatalf("ListXattrs = %v, %v", names, err)
	}
	for attr, want := range map[string]string{"user.a": "4", "user.b": "6", "user.e": ""} {
		if v, err := e.fs.GetXattr(ctx, f, attr); err != nil || string(v) != want {
			t.Fatalf("GetXattr(%s) = %q, %v, want %q", attr, v, err, want)
		}
	}

	value := []byte("orig")
	isErr(t, e.fs.SetXattr(ctx, f, "user.c", value, false, false), nil)
	value[0] = 'X'
	got, _ := e.fs.GetXattr(ctx, f, "user.c")
	got[1] = 'X'
	if again, _ := e.fs.GetXattr(ctx, f, "user.c"); string(again) != "orig" {
		t.Fatalf("stored value aliased: %q", again)
	}

	before := e.attr(f)
	isErr(t, e.fs.RemoveXattr(ctx, f, "user.a"), nil)
	if after := e.attr(f); after.Change <= before.Change {
		t.Fatal("RemoveXattr did not change the file")
	}
	isErr(t, e.fs.RemoveXattr(ctx, f, "user.a"), syscall.ENODATA)
	_, err = e.fs.GetXattr(ctx, f, "user.a")
	isErr(t, err, syscall.ENODATA)
}

func TestACL(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	if acl, err := e.fs.GetACL(e.ctx, f); err != nil || acl != nil {
		t.Fatalf("GetACL = %v, %v", acl, err)
	}
	acl := []vfs.ACE{{Type: 0, AccessMask: 1, Who: "OWNER@"}, {Type: 1, AccessMask: 2, Who: "EVERYONE@"}}
	before := e.attr(f)
	isErr(t, e.fs.SetACL(e.ctx, f, acl), nil)
	if e.attr(f).Change <= before.Change {
		t.Fatal("SetACL did not change the file")
	}
	acl[0].Who = "X"
	got, err := e.fs.GetACL(e.ctx, f)
	isErr(t, err, nil)
	if len(got) != 2 || got[0].Who != "OWNER@" || got[1].Who != "EVERYONE@" {
		t.Fatalf("GetACL = %v", got)
	}
	got[1].Who = "X"
	if again, _ := e.fs.GetACL(e.ctx, f); again[1].Who != "EVERYONE@" {
		t.Fatal("GetACL shares the stored ACL")
	}
}

func TestACLMode(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	ownerRW := vfs.ACE{Type: vfs.ACEAllow, AccessMask: vfs.ACEReadData | vfs.ACEWriteData | vfs.ACEAppendData, Who: vfs.WhoOwner}
	isErr(t, e.fs.SetACL(e.ctx, f, []vfs.ACE{ownerRW}), nil)
	if a := e.attr(f); a.Mode != 0o600 || len(a.ACL) != 1 {
		t.Fatalf("after SetACL mode %o acl %+v", a.Mode, a.ACL)
	}
	if _, err := e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Mode: ptr(uint32(0o4751))}, nil); err != nil {
		t.Fatal(err)
	}
	a := e.attr(f)
	if a.Mode != 0o4751 || vfs.ModeOfACL(a.ACL) != 0o751 {
		t.Fatalf("after chmod mode %o acl %+v", a.Mode, a.ACL)
	}
	isErr(t, e.fs.SetACL(e.ctx, f, nil), nil)
	if a := e.attr(f); a.Mode != 0o4751 || a.ACL != nil {
		t.Fatalf("after clearing mode %o acl %+v", a.Mode, a.ACL)
	}
}

func TestACLInheritance(t *testing.T) {
	e := newEnv(t)
	d := e.mkdir(e.root, "d")
	inh := vfs.ACE{Type: vfs.ACEAllow, Flags: vfs.ACEFileInherit | vfs.ACEDirectoryInherit,
		AccessMask: vfs.ACEReadData | vfs.ACEWriteData | vfs.ACEAppendData | vfs.ACEExecute, Who: vfs.WhoEveryone}
	isErr(t, e.fs.SetACL(e.ctx, d, []vfs.ACE{inh}), nil)
	tests := []struct {
		name string
		make func() vfs.Handle
		mode uint32
		acl  bool
	}{
		{"file without a mode", func() vfs.Handle { return e.create(d, "f") }, 0o777, true},
		{"file with a mode", func() vfs.Handle {
			h, _, err := e.fs.Create(e.ctx, d, "g", vfs.Guarded, &vfs.SetAttr{Mode: ptr(uint32(0o640))}, [8]byte{})
			isErr(t, err, nil)
			return h
		}, 0o640, true},
		{"directory", func() vfs.Handle { return e.mkdir(d, "sub") }, 0o777, true},
		{"device", func() vfs.Handle {
			h, _, err := e.fs.Mknod(e.ctx, d, "fifo", vfs.TypeFIFO, 0, 0, nil)
			isErr(t, err, nil)
			return h
		}, 0o777, true},
		{"symlinks inherit nothing", func() vfs.Handle { return e.symlink(d, "l", "f") }, 0o777, false},
		{"outside the directory", func() vfs.Handle { return e.create(e.root, "plain") }, 0o644, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := e.attr(tt.make())
			if a.Mode&0o777 != tt.mode || (a.ACL != nil) != tt.acl {
				t.Fatalf("mode %o acl %+v", a.Mode, a.ACL)
			}
		})
	}
}

func TestAllocate(t *testing.T) {
	e := newEnv(t)
	e.fs.MaxBytes = 4 * block
	f := e.create(e.root, "f")
	e.write(f, []byte("keep"), 0)
	isErr(t, e.fs.Allocate(e.ctx, f, 2, 2*block), nil)
	if a := e.attr(f); a.Size != 2*block+2 || a.Used != 3*block {
		t.Fatalf("after Allocate size %d used %d", a.Size, a.Used)
	}
	if got, _ := e.read(f, 0, 4); string(got) != "keep" {
		t.Fatalf("Allocate changed the data to %q", got)
	}
	isErr(t, e.fs.Allocate(e.ctx, f, 0, 1), nil)
	if e.attr(f).Size != 2*block+2 {
		t.Fatal("Allocate inside the file changed its size")
	}
	isErr(t, e.fs.Allocate(e.ctx, f, 0, 10*block), syscall.ENOSPC)
	isErr(t, e.fs.Allocate(e.ctx, f, ^uint64(0), 2), syscall.EFBIG)
	isErr(t, e.fs.Allocate(e.ctx, f, 1<<62, 1), syscall.EFBIG)
	isErr(t, e.fs.Allocate(e.ctx, e.root, 0, 1), syscall.EISDIR)
	isErr(t, e.fs.Allocate(e.ctx, e.symlink(e.root, "s", "t"), 0, 1), syscall.EINVAL)
}

func TestDeallocate(t *testing.T) {
	data := bytes.Repeat([]byte("z"), 3*block+100)
	tests := []struct {
		name        string
		off, length uint64
		zero        [2]uint64 // zeroed range
		used        uint64
	}{
		{"whole block", block, block, [2]uint64{block, 2 * block}, 3 * block},
		{"partial blocks", 10, block, [2]uint64{10, block + 10}, 4 * block},
		{"spanning", 100, 2 * block, [2]uint64{100, 2*block + 100}, 3 * block},
		{"clipped at the end", 3 * block, 1 << 40, [2]uint64{3 * block, 3*block + 100}, 4 * block},
		{"overflowing length", 3*block + 50, ^uint64(0), [2]uint64{3*block + 50, 3*block + 100}, 4 * block},
		{"past the end", 1 << 20, block, [2]uint64{0, 0}, 4 * block},
		{"empty", 10, 0, [2]uint64{0, 0}, 4 * block},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			f := e.create(e.root, "f")
			e.write(f, data, 0)
			isErr(t, e.fs.Deallocate(e.ctx, f, tt.off, tt.length), nil)
			a := e.attr(f)
			if a.Size != uint64(len(data)) || a.Used != tt.used {
				t.Fatalf("size %d used %d, want %d %d", a.Size, a.Used, len(data), tt.used)
			}
			got, _ := e.read(f, 0, len(data))
			want := bytes.Clone(data)
			clear(want[tt.zero[0]:tt.zero[1]])
			if !bytes.Equal(got, want) {
				t.Fatal("content after Deallocate is wrong")
			}
		})
	}
	e := newEnv(t)
	isErr(t, e.fs.Deallocate(e.ctx, e.root, 0, 1), syscall.EISDIR)
}

func TestSeek(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	e.write(f, []byte("x"), block+5)
	e.write(f, []byte("x"), 3*block)
	_, err := e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Size: ptr(uint64(5 * block))}, nil)
	isErr(t, err, nil)
	tests := []struct {
		name string
		off  uint64
		hole bool
		want uint64
		err  error
	}{
		{"data from a hole", 0, false, block, nil},
		{"data inside data", block + 7, false, block + 7, nil},
		{"data from a later hole", 2 * block, false, 3 * block, nil},
		{"no data after", 4 * block, false, 0, syscall.ENXIO},
		{"hole inside a hole", 10, true, 10, nil},
		{"hole from data", block, true, 2 * block, nil},
		{"hole in the tail", 3*block + 1, true, 4 * block, nil},
		{"past the end", 5 * block, true, 0, syscall.ENXIO},
		{"data past the end", 5 * block, false, 0, syscall.ENXIO},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := e.fs.Seek(e.ctx, f, tt.off, tt.hole)
			isErr(t, err, tt.err)
			if err == nil && got != tt.want {
				t.Fatalf("Seek(%d, %v) = %d, want %d", tt.off, tt.hole, got, tt.want)
			}
		})
	}

	full := e.create(e.root, "full")
	e.write(full, make([]byte, block+10), 0)
	if got, err := e.fs.Seek(e.ctx, full, 0, true); err != nil || got != block+10 {
		t.Fatalf("Seek(hole) of a full file = %d, %v, want its size", got, err)
	}
	_, err = e.fs.Seek(e.ctx, e.root, 0, false)
	isErr(t, err, syscall.EISDIR)
}

func TestCopy(t *testing.T) {
	src := make([]byte, 3*block)
	for i := range src {
		src[i] = byte(i % 251)
	}
	tests := []struct {
		name                  string
		srcOff, dstOff, count uint64
		want                  uint64
	}{
		{"range", 10, 0, 100, 100},
		{"to the end", block, 5, 0, 2 * block},
		{"clipped count", 2 * block, 0, 1 << 30, block},
		{"overflowing count", 2 * block, 0, ^uint64(0), block},
		{"source past the end", 3 * block, 0, 10, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			s := e.create(e.root, "s")
			d := e.create(e.root, "d")
			e.write(s, src, 0)
			n, err := e.fs.Copy(e.ctx, s, tt.srcOff, d, tt.dstOff, tt.count)
			isErr(t, err, nil)
			if n != tt.want {
				t.Fatalf("Copy = %d, want %d", n, tt.want)
			}
			if n == 0 {
				if e.attr(d).Size != 0 {
					t.Fatal("an empty copy grew the destination")
				}
				return
			}
			got, _ := e.read(d, tt.dstOff, int(n))
			if !bytes.Equal(got, src[tt.srcOff:tt.srcOff+n]) {
				t.Fatal("copied data differs")
			}
		})
	}
}

func TestCopyLarge(t *testing.T) {
	e := newEnv(t)
	s := e.create(e.root, "s")
	d := e.create(e.root, "d")
	size := uint64(2<<20 + 3*block)
	e.write(s, []byte("head"), 0)
	e.write(s, []byte("tail"), size-4)
	isErr(t, e.fs.Clone(e.ctx, s, 0, d, 0, 0), nil)
	if e.attr(d).Size != size {
		t.Fatalf("clone size = %d, want %d", e.attr(d).Size, size)
	}
	head, _ := e.read(d, 0, 4)
	tail, _ := e.read(d, size-4, 4)
	hole, _ := e.read(d, 1<<20, 10)
	if string(head) != "head" || string(tail) != "tail" || !bytes.Equal(hole, make([]byte, 10)) {
		t.Fatal("clone content differs")
	}
}

func TestCopyErrors(t *testing.T) {
	e := newEnv(t)
	f := e.create(e.root, "f")
	e.write(f, make([]byte, 3*block), 0)
	g := e.create(e.root, "g")
	_, err := e.fs.Copy(e.ctx, e.root, 0, g, 0, 0)
	isErr(t, err, syscall.EISDIR)
	_, err = e.fs.Copy(e.ctx, f, 0, e.root, 0, 0)
	isErr(t, err, syscall.EISDIR)
	_, err = e.fs.Copy(e.ctx, f, 0, g, 1<<62, 10)
	isErr(t, err, syscall.EFBIG)
	isErr(t, e.fs.Clone(e.ctx, f, 0, e.symlink(e.root, "s", "t"), 0, 0), syscall.EINVAL)

	e.fs.MaxBytes = 4 * block
	n, err := e.fs.Copy(e.ctx, f, 0, g, 0, 0)
	isErr(t, err, syscall.ENOSPC)
	if n != 0 || e.attr(g).Size != 0 {
		t.Fatalf("a failed copy wrote %d bytes, size %d", n, e.attr(g).Size)
	}
}

func TestConcurrent(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := e.ctx
			name := fmt.Sprint("f", i)
			h, _, err := e.fs.Create(ctx, e.root, name, vfs.Guarded, nil, [8]byte{})
			if err != nil {
				t.Error(err)
				return
			}
			for j := range 50 {
				p := []byte(fmt.Sprint(i, j))
				if _, _, err := e.fs.Write(ctx, h, p, uint64(j*block), vfs.Unstable); err != nil {
					t.Error(err)
					return
				}
				buf := make([]byte, len(p))
				if _, _, err := e.fs.Read(ctx, h, buf, uint64(j*block)); err != nil || !bytes.Equal(buf, p) {
					t.Errorf("Read = %q, %v, want %q", buf, err, p)
					return
				}
				if _, _, err := e.fs.Lookup(ctx, e.root, name); err != nil {
					t.Error(err)
				}
				if _, _, _, err := e.fs.ReadDir(ctx, e.root, 0, [8]byte{}, 0); err != nil {
					t.Error(err)
				}
			}
			if err := e.fs.Rename(ctx, e.root, name, e.root, name+"r"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := e.names(e.root); len(got) != 8 {
		t.Fatalf("entries = %v", got)
	}
}

func TestNamedAttrs(t *testing.T) {
	e := newEnv(t)
	var _ vfs.NamedAttrs = e.fs
	f := e.create(e.root, "f")
	_, err := e.fs.AttrDir(e.ctx, f, false)
	isErr(t, err, syscall.ENOENT)
	ad, err := e.fs.AttrDir(e.ctx, f, true)
	isErr(t, err, nil)
	if again, _ := e.fs.AttrDir(e.ctx, f, true); !bytes.Equal(again, ad) {
		t.Fatal("a second attribute directory")
	}
	if p, err := e.fs.Parent(e.ctx, ad); err != nil || !bytes.Equal(p, f) {
		t.Fatalf("Parent of the attribute directory = %v, %v", p, err)
	}
	na := e.create(ad, "a")
	e.write(na, []byte("value"), 0)
	if got, _ := e.read(na, 0, 10); string(got) != "value" {
		t.Fatalf("named attribute holds %q", got)
	}
	if names := e.names(ad); len(names) != 1 || names[0] != "a" {
		t.Fatalf("attribute directory lists %v", names)
	}
	_, err = e.fs.AttrDir(e.ctx, ad, true)
	isErr(t, err, syscall.EINVAL)
	_, err = e.fs.AttrDir(e.ctx, na, true)
	isErr(t, err, syscall.EINVAL)
	_, err = e.fs.AttrDir(e.ctx, vfs.Handle("short"), true)
	isErr(t, err, syscall.EBADF)

	t.Run("types and access follow the file", func(t *testing.T) {
		_, err := e.fs.SetAttr(e.ctx, f, &vfs.SetAttr{Mode: ptr(uint32(0o640))}, nil)
		isErr(t, err, nil)
		a, d := e.attr(na), e.attr(ad)
		if a.Type != vfs.TypeNamedAttr || a.Mode != 0o640 || a.UID != 1000 || a.Size != 5 {
			t.Fatalf("named attribute %+v", a)
		}
		if d.Type != vfs.TypeAttrDir || d.Mode != 0o750 || d.FileMode()&fs.ModeDir == 0 {
			t.Fatalf("attribute directory %+v", d)
		}
		acl := []vfs.ACE{{Type: vfs.ACEAllow, AccessMask: vfs.ACEReadNamedAttrs | vfs.ACEReadACL, Who: "2000"},
			{Type: vfs.ACEAllow, AccessMask: vfs.ACEWriteNamedAttrs | vfs.ACEReadData, Who: "3000"}}
		isErr(t, e.fs.SetACL(e.ctx, f, acl), nil)
		want := []vfs.ACE{{Type: vfs.ACEAllow, AccessMask: vfs.ACEReadNamedAttrs | vfs.ACEReadData | vfs.ACEExecute | vfs.ACEReadACL, Who: "2000"},
			{Type: vfs.ACEAllow, AccessMask: vfs.ACEWriteNamedAttrs | vfs.ACEWriteData | vfs.ACEAppendData | vfs.ACEDeleteChild, Who: "3000"}}
		if d := e.attr(ad); !reflect.DeepEqual(d.ACL, want) {
			t.Fatalf("attribute directory ACL %+v", d.ACL)
		}
		if a := e.attr(na); a.ACL[0].AccessMask&^vfs.ACEReadNamedAttrs != vfs.ACEReadData|vfs.ACEReadACL ||
			a.ACL[1].AccessMask&^vfs.ACEWriteNamedAttrs != vfs.ACEWriteData|vfs.ACEAppendData {
			t.Fatalf("named attribute ACL %+v", a.ACL)
		}
		isErr(t, e.fs.SetACL(e.ctx, f, nil), nil)
	})

	t.Run("what attribute directories refuse", func(t *testing.T) {
		_, err := e.fs.SetAttr(e.ctx, na, &vfs.SetAttr{Mode: ptr(uint32(0o600))}, nil)
		isErr(t, err, syscall.EINVAL)
		_, err = e.fs.SetAttr(e.ctx, na, &vfs.SetAttr{Size: ptr(uint64(2))}, nil)
		isErr(t, err, nil)
		isErr(t, e.fs.SetACL(e.ctx, ad, nil), syscall.EINVAL)
		_, _, err = e.fs.Mkdir(e.ctx, ad, "d", nil)
		isErr(t, err, syscall.EINVAL)
		isErr(t, e.fs.Link(e.ctx, na, e.root, "l"), syscall.EXDEV)
		isErr(t, e.fs.Link(e.ctx, f, ad, "l"), syscall.EXDEV)
		isErr(t, e.fs.Rename(e.ctx, ad, "a", e.root, "a"), syscall.EXDEV)
		isErr(t, e.fs.Rename(e.ctx, e.root, "f", ad, "f"), syscall.EXDEV)
		isErr(t, e.fs.Rename(e.ctx, ad, "a", ad, "b"), nil)
		_, _, err = e.fs.Create(e.ctx, ad, "b", vfs.Exclusive, nil, [8]byte{1})
		isErr(t, err, syscall.EEXIST)
	})

	t.Run("removing the file drops its attributes", func(t *testing.T) {
		before := e.free()
		g := e.create(e.root, "g")
		gd, _ := e.fs.AttrDir(e.ctx, g, true)
		e.write(e.create(gd, "x"), []byte("data"), 0)
		isErr(t, e.fs.Remove(e.ctx, e.root, "g"), nil)
		if e.free() != before {
			t.Fatal("named attribute data not freed")
		}
		_, err := e.fs.GetAttr(e.ctx, gd)
		isErr(t, err, vfs.ErrStale)
	})

	t.Run("too many files", func(t *testing.T) {
		g := e.create(e.root, "h")
		e.fs.MaxFiles = 1
		_, err := e.fs.AttrDir(e.ctx, g, true)
		isErr(t, err, syscall.ENOSPC)
	})
}
