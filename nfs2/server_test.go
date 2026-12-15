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

package nfs2_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs2"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
)

// call is a procedure called on two handles: the object, or the
// directory of a name, and the second directory of RENAME and LINK.
type call struct {
	name string
	fn   func(c *nfs2.Client, h, h2 nfs2.Fhandle) error
}

func calls() []call {
	n := func(name string, fn func(c *nfs2.Client, h, h2 nfs2.Fhandle) error) call { return call{name, fn} }
	err := func(_ any, err error) error { return err }
	return []call{
		n("GETATTR", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.GetAttr(bg, h)) }),
		n("SETATTR", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.SetAttr(bg, h, setMode(0o644))) }),
		n("LOOKUP", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.Lookup(bg, h, "x")) }),
		n("READLINK", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.Readlink(bg, h)) }),
		n("READ", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.Read(bg, h, 0, 10)) }),
		n("WRITE", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.Write(bg, h, 0, []byte("x"))) }),
		n("CREATE", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.Create(bg, h, "x", nfs2.KeepAttr())) }),
		n("MKDIR", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.Mkdir(bg, h, "x", nfs2.KeepAttr())) }),
		n("SYMLINK", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return c.Symlink(bg, h, "x", "y", nfs2.KeepAttr()) }),
		n("REMOVE", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return c.Remove(bg, h, "x") }),
		n("RMDIR", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return c.Rmdir(bg, h, "x") }),
		n("RENAME from", func(c *nfs2.Client, h, h2 nfs2.Fhandle) error { return c.Rename(bg, h, "x", h2, "y") }),
		n("RENAME to", func(c *nfs2.Client, h, h2 nfs2.Fhandle) error { return c.Rename(bg, h2, "x", h, "y") }),
		n("LINK file", func(c *nfs2.Client, h, h2 nfs2.Fhandle) error { return c.Link(bg, h, h2, "y") }),
		n("LINK dir", func(c *nfs2.Client, h, h2 nfs2.Fhandle) error { return c.Link(bg, h2, h, "y") }),
		n("READDIR", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.ReadDir(bg, h, nfs2.Nfscookie{}, 4096)) }),
		n("STATFS", func(c *nfs2.Client, h, _ nfs2.Fhandle) error { return err(c.StatFS(bg, h)) }),
	}
}

func TestNull(t *testing.T) {
	tg := local(t, &export.Table{})
	for _, network := range []string{"tcp", "udp"} {
		w := tg.wire(t, network, rootAuth)
		if err := w.Null(bg); err != nil {
			t.Errorf("%s: %v", network, err)
		}
		// ROOT and WRITECACHE are obsolete: knfsd answers them with
		// nothing, and so do we.
		c := dialRPC(t, network, tg.host, tg.nfsPort, rootAuth)
		for _, proc := range []uint32{nfs2.NFSPROC_ROOT, nfs2.NFSPROC_WRITECACHE} {
			if err := c.Call(bg, nfs2.NFS_PROGRAM, nfs2.NFS_V2, proc, nil, nil); err != nil {
				t.Errorf("%s proc %d: %v", network, proc, err)
			}
		}
	}
	w := tg.wire(t, "tcp", rootAuth)
	w.RPC.(*rpc.Client).Close()
	if err := w.Null(bg); err == nil {
		t.Error("Null on a closed client")
	}
	if _, err := w.GetAttr(bg, w.root); err == nil || status(err) != -1 {
		t.Errorf("GETATTR on a closed client: %v", err)
	}
}

// TestGarbageArgs sends every procedure no arguments.
func TestGarbageArgs(t *testing.T) {
	tg := local(t, &export.Table{})
	c := dialRPC(t, "tcp", tg.host, tg.nfsPort, rootAuth)
	for proc := uint32(1); proc <= nfs2.NFSPROC_STATFS; proc++ {
		if proc == nfs2.NFSPROC_ROOT || proc == nfs2.NFSPROC_WRITECACHE {
			continue
		}
		var ae *rpc.AcceptError
		if err := c.Call(bg, nfs2.NFS_PROGRAM, nfs2.NFS_V2, proc, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
			t.Errorf("proc %d: %v", proc, err)
		}
	}
}

// longRoot is a file system whose handles do not fit version 2's.
type longRoot struct{ vfs.FS }

func (l longRoot) Root() vfs.Handle { return append(l.FS.Root(), make([]byte, 20)...) }

// TestBadHandles checks handles that fail the server's checks, and calls
// refused before any handle is looked at: every procedure answers
// NFSERR_STALE, as knfsd does where version 3 has NFS3ERR_BADHANDLE.
func TestBadHandles(t *testing.T) {
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/open", FS: memFS(), Squash: export.SquashNone,
		Flavors: []export.Flavor{export.FlavorNone, export.FlavorSys}})
	addExport(t, tab, &export.Export{Path: "/long", FS: longRoot{memFS()}})
	addExport(t, tab, &export.Export{Path: "/far", FS: memFS(), Clients: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	open := mnt1(t, "tcp", tg.host, tg.mountPort, "/open")
	unknown := w.root
	binary.BigEndian.PutUint32(unknown[:], 0xffffffff)
	padded := w.root
	padded[nfs2.NFS_FHSIZE-1] = 1
	var long, far nfs2.Fhandle
	for _, e := range tab.All() {
		switch e.Path {
		case "/long":
			copy(long[:], e.Handle(e.FS.Root()))
		case "/far":
			copy(far[:], e.Handle(e.FS.Root()))
		}
	}
	stale := w.create(w.root, "gone", 0o644, "")
	if err := w.Remove(bg, w.root, "gone"); err != nil {
		t.Fatal(err)
	}
	none := tg.wire(t, "tcp", rpc.AuthNone{})
	for _, c := range calls() {
		t.Run(c.name, func(t *testing.T) {
			for _, h := range []nfs2.Fhandle{unknown, padded, long, stale} {
				want(t, "bad handle", c.fn(w.Client, h, w.root), nfs2.NFSERR_STALE)
			}
			want(t, "client", c.fn(w.Client, far, w.root), nfs2.NFSERR_ACCES)
			// The second handle of RENAME and LINK names another
			// export: EXDEV, which knfsd sends as NFSERR_ACCES.
			if strings.HasPrefix(c.name, "RENAME") || strings.HasPrefix(c.name, "LINK") {
				want(t, "other export", c.fn(w.Client, open, w.root), nfs2.NFSERR_ACCES)
			}
			// /open takes AUTH_NONE, /mem does not.
			var ae *rpc.AuthError
			if err := c.fn(none.Client, w.root, open); !errors.As(err, &ae) || ae.Stat != rpc.AUTH_TOOWEAK {
				t.Errorf("AUTH_NONE: %v", err)
			}
		})
	}
}

// TestReadOnly checks that a read-only export refuses every change.
func TestReadOnly(t *testing.T) {
	tab := &export.Table{}
	fs := memFS()
	addExport(t, tab, &export.Export{Path: "/ro", FS: fs, ReadOnly: true, Squash: export.SquashNone})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	ro := mnt1(t, "tcp", tg.host, tg.mountPort, "/ro")
	ctx := vfs.WithCred(bg, &vfs.Cred{})
	if _, _, err := fs.Create(ctx, fs.Root(), "x", vfs.Guarded, nil, [8]byte{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.Mkdir(ctx, fs.Root(), "d", nil); err != nil {
		t.Fatal(err)
	}
	x, _ := w.Lookup(bg, ro, "x")
	for _, c := range calls() {
		h := ro
		switch c.name {
		case "GETATTR", "LOOKUP", "READLINK", "READ", "READDIR", "STATFS":
			continue
		case "SETATTR", "WRITE", "LINK file":
			h = x.File
		}
		want(t, c.name, c.fn(w.Client, h, ro), nfs2.NFSERR_ROFS)
	}
}

// TestNotDir checks directory procedures on a regular file.
func TestNotDir(t *testing.T) {
	tg := local(t, &export.Table{})
	w := tg.wire(t, "tcp", rootAuth)
	f := w.create(w.root, "f", 0o644, "")
	for _, c := range calls() {
		switch c.name {
		case "LOOKUP", "CREATE", "MKDIR", "SYMLINK", "REMOVE", "RMDIR", "RENAME from", "RENAME to", "LINK dir", "READDIR":
			want(t, c.name, c.fn(w.Client, f, w.root), nfs2.NFSERR_NOTDIR)
		}
	}
	_, err := w.Read(bg, w.root, 0, 1)
	want(t, "read dir", err, nfs2.NFSERR_ISDIR)
	_, err = w.Write(bg, w.root, 0, []byte("x"))
	want(t, "write dir", err, nfs2.NFSERR_ISDIR)
	_, err = w.Readlink(bg, f)
	want(t, "readlink file", err, nfs2.NFSERR_INVAL)
}

// TestPermissions checks access as another identity, as version 3 does.
func TestPermissions(t *testing.T) {
	tg := local(t, &export.Table{})
	tg.sandbox(t)
	w := tg.wire(t, "tcp", rootAuth)
	other := w.as(tg, as(otherUID, otherGID))
	private := w.mkdir(w.root, "private", 0o700)
	w.create(private, "f", 0o644, "")
	closed := w.create(w.root, "closed", 0o600, "data")
	exec := w.create(w.root, "exec", 0o711, "data")
	shared := w.mkdir(w.root, "shared", 0o755)
	w.create(shared, "f", 0o644, "")
	sticky := w.mkdir(w.root, "sticky", 0o1777)
	w.create(sticky, "f", 0o644, "")
	w.create(sticky, "g", 0o644, "")
	mine := other.create(sticky, "mine", 0o644, "")
	writeOnly := w.mkdir(w.root, "wo", 0o733)
	owned := other.create(w.root, "owned", 0o4755, "")
	if _, err := w.SetAttr(bg, owned, setMode(0o4755)); err != nil {
		t.Fatal(err)
	}
	gid := nfs2.KeepAttr()
	gid.Gid = otherGID
	chmod := setMode(0o777)
	size := nfs2.KeepAttr()
	size.Size = 0
	err := func(_ any, err error) error { return err }
	for _, tt := range []struct {
		name string
		fn   func() error
		want nfs2.Nfsstat
	}{
		{"lookup without search", func() error { return err(other.Lookup(bg, private, "f")) }, nfs2.NFSERR_ACCES},
		{"read without permission", func() error { return err(other.Read(bg, closed, 0, 4)) }, nfs2.NFSERR_ACCES},
		{"read with execute", func() error { return err(other.Read(bg, exec, 0, 4)) }, nfs2.NFS_OK},
		{"read own file", func() error { return err(other.Read(bg, mine, 0, 4)) }, nfs2.NFS_OK},
		{"write without permission", func() error { return err(other.Write(bg, closed, 0, []byte("x"))) }, nfs2.NFSERR_ACCES},
		{"create in another's directory", func() error { return err(other.Create(bg, shared, "x", nfs2.KeepAttr())) }, nfs2.NFSERR_ACCES},
		{"truncate by create", func() error {
			return err(other.Create(bg, w.root, "closed", size))
		}, nfs2.NFSERR_ACCES},
		{"device by another", func() error {
			a := setMode(0o020644)
			a.Size = 0x0101
			return err(other.Create(bg, writeOnly, "dev", a))
		}, nfs2.NFSERR_PERM},
		{"remove from sticky", func() error { return other.Remove(bg, sticky, "f") }, nfs2.NFSERR_PERM},
		{"remove own from sticky", func() error { return other.Remove(bg, sticky, "mine") }, nfs2.NFS_OK},
		{"rename from sticky", func() error { return other.Rename(bg, sticky, "f", writeOnly, "f") }, nfs2.NFSERR_PERM},
		{"rename over sticky", func() error { return other.Rename(bg, writeOnly, "dev", sticky, "g") }, nfs2.NFSERR_NOENT},
		{"rename missing", func() error { return other.Rename(bg, writeOnly, "nope", sticky, "g") }, nfs2.NFSERR_NOENT},
		{"chmod by another", func() error { return err(other.SetAttr(bg, closed, chmod)) }, nfs2.NFSERR_PERM},
		{"readdir without read", func() error { return err(other.ReadDir(bg, writeOnly, nfs2.Nfscookie{}, 4096)) }, nfs2.NFSERR_ACCES},
		{"chgrp drops setuid", func() error {
			a, err := other.SetAttr(bg, owned, gid)
			if err == nil && a.Mode&0o7777 != 0o755 {
				t.Errorf("mode %o", a.Mode)
			}
			return err
		}, nfs2.NFS_OK},
	} {
		want(t, tt.name, tt.fn(), tt.want)
	}
	// Renaming over another's file in a sticky directory is refused too.
	other.create(writeOnly, "x", 0o644, "")
	want(t, "rename onto sticky", other.Rename(bg, writeOnly, "x", sticky, "g"), nfs2.NFSERR_PERM)
	// Writing drops the setuid bit of a file another owns.
	if _, err := w.SetAttr(bg, closed, setMode(0o4666)); err != nil {
		t.Fatal(err)
	}
	if a, err := other.Write(bg, closed, 0, []byte("x")); err != nil || a.Mode&0o7777 != 0o666 {
		t.Errorf("write by another: %+v %v", a, err)
	}
}

// TestSattr checks the conventions of version 2's sattr: all ones
// leaves a field alone, a microsecond count of 1000000 asks for the
// server's clock, and the mode's type bits are ignored.
func TestSattr(t *testing.T) {
	tg := local(t, &export.Table{})
	w := tg.wire(t, "tcp", rootAuth)
	f := w.create(w.root, "f", 0o644, "hello")
	at := nfs2.Timeval{Seconds: 1000000000, Useconds: 250}
	bad := nfs2.Timeval{Seconds: 1, Useconds: 1000001}
	now := uint32(time.Now().Unix())
	attr := func(fn func(a *nfs2.Sattr)) nfs2.Sattr {
		a := nfs2.KeepAttr()
		fn(&a)
		return a
	}
	for _, tt := range []struct {
		name  string
		attr  nfs2.Sattr
		want  nfs2.Nfsstat
		check func(a *nfs2.Fattr) bool
	}{
		{"nothing", nfs2.KeepAttr(), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Mode == 0o100644 && a.Size == 5 }},
		{"type bits", setMode(0o040600), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Mode == 0o100600 && a.Type == nfs2.NFREG }},
		{"client times", attr(func(a *nfs2.Sattr) { a.Atime, a.Mtime = at, at }), nfs2.NFS_OK,
			func(a *nfs2.Fattr) bool { return a.Atime == at && a.Mtime == at }},
		{"seconds only unset", attr(func(a *nfs2.Sattr) { a.Mtime = nfs2.Timeval{Seconds: nfs2.Unset, Useconds: 5} }), nfs2.NFS_OK,
			func(a *nfs2.Fattr) bool { return a.Mtime == at }},
		{"server times", attr(func(a *nfs2.Sattr) {
			a.Atime = nfs2.Timeval{Useconds: 1000000}
			a.Mtime = nfs2.Timeval{Useconds: 1000000}
		}), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Mtime.Seconds >= now && a.Atime.Seconds >= now }},
		{"bad atime", attr(func(a *nfs2.Sattr) { a.Atime = bad }), nfs2.NFSERR_INVAL, nil},
		{"bad mtime", attr(func(a *nfs2.Sattr) { a.Mtime = bad }), nfs2.NFSERR_INVAL, nil},
		{"size and owner", attr(func(a *nfs2.Sattr) { a.Size, a.Uid, a.Gid = 2, otherUID, otherGID }), nfs2.NFS_OK,
			func(a *nfs2.Fattr) bool { return a.Size == 2 && a.Uid == otherUID && a.Gid == otherGID }},
	} {
		a, err := w.SetAttr(bg, f, tt.attr)
		want(t, tt.name, err, tt.want)
		if tt.check != nil && (a == nil || !tt.check(a) || *a != *w.attr(f)) {
			t.Errorf("%s: %+v", tt.name, a)
		}
	}
	for _, c := range []struct {
		name string
		fn   func(a nfs2.Sattr) error
	}{
		{"create", func(a nfs2.Sattr) error { _, err := w.Create(bg, w.root, "x", a); return err }},
		{"mkdir", func(a nfs2.Sattr) error { _, err := w.Mkdir(bg, w.root, "x", a); return err }},
		{"symlink", func(a nfs2.Sattr) error { return w.Symlink(bg, w.root, "x", "y", a) }},
	} {
		want(t, c.name, c.fn(attr(func(a *nfs2.Sattr) { a.Mtime = bad })), nfs2.NFSERR_INVAL)
	}
}

// TestCreate checks CREATE: an existing file only takes the size, and
// the mode's type bits make special files as knfsd makes them.
func TestCreate(t *testing.T) {
	tg := local(t, &export.Table{})
	w := tg.wire(t, "tcp", rootAuth)
	w.create(w.root, "f", 0o600, "hello")
	w.mkdir(w.root, "d", 0o755)
	attr := func(mode, size uint32) nfs2.Sattr {
		a := setMode(mode)
		a.Size = size
		return a
	}
	for _, tt := range []struct {
		name  string
		file  string
		attr  nfs2.Sattr
		want  nfs2.Nfsstat
		check func(a *nfs2.Fattr) bool
	}{
		{"existing truncated", "f", attr(0o644, 2), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Size == 2 && a.Mode == 0o100600 }},
		{"existing kept", "f", nfs2.KeepAttr(), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Size == 2 }},
		{"existing directory", "d", nfs2.KeepAttr(), nfs2.NFSERR_EXIST, nil},
		{"regular", "r", attr(0o100640, nfs2.Unset), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Type == nfs2.NFREG && a.Mode == 0o100640 }},
		{"fifo as a char without size", "fifo", attr(0o020600, nfs2.Unset), nfs2.NFS_OK,
			func(a *nfs2.Fattr) bool { return a.Type == nfs2.NFCHR && a.Rdev == 0xffffffff && a.Mode == 0o010600 }},
		{"fifo", "fifo2", attr(0o010600, nfs2.Unset), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Mode == 0o010600 }},
		{"socket", "sock", attr(0o140600, nfs2.Unset), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Type == nfs2.NFSOCK }},
		{"char", "char", attr(0o020600, 0x0401), nfs2.NFS_OK,
			func(a *nfs2.Fattr) bool { return a.Type == nfs2.NFCHR && a.Rdev == 0x0401 && a.Mode == 0o020600 }},
		{"block", "block", attr(0o060600, 0x0802), nfs2.NFS_OK, func(a *nfs2.Fattr) bool { return a.Type == nfs2.NFBLK && a.Rdev == 0x0802 }},
		{"block without size", "b2", attr(0o060600, nfs2.Unset), nfs2.NFSERR_INVAL, nil},
		{"directory type", "d2", attr(0o040755, nfs2.Unset), nfs2.NFSERR_INVAL, nil},
	} {
		res, err := w.Create(bg, w.root, tt.file, tt.attr)
		want(t, tt.name, err, tt.want)
		if tt.check != nil && (res == nil || !tt.check(&res.Attributes)) {
			t.Errorf("%s: %+v", tt.name, res)
		}
	}
	// "." and ".." of the export root are the root.
	for _, name := range []string{"..", "."} {
		if res, err := w.Lookup(bg, w.root, name); err != nil || res.File != w.root {
			t.Errorf("lookup %s: %+v %v", name, res, err)
		}
	}
}

// TestLimits checks what version 2's 32-bit fields cannot carry.
func TestLimits(t *testing.T) {
	tab := &export.Table{}
	fs := memFS()
	fs.MaxBytes = 1 << 50
	addExport(t, tab, &export.Export{Path: "/big", FS: fs, Squash: export.SquashNone})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	big := mnt1(t, "tcp", tg.host, tg.mountPort, "/big")
	ctx := vfs.WithCred(bg, &vfs.Cred{})
	h, _, err := fs.Create(ctx, fs.Root(), "huge", vfs.Guarded, nil, [8]byte{})
	if err != nil {
		t.Fatal(err)
	}
	size := uint64(5 << 30)
	if _, err := fs.SetAttr(ctx, h, &vfs.SetAttr{Size: &size}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.Symlink(ctx, fs.Root(), "long", strings.Repeat("x", 2000), nil); err != nil {
		t.Fatal(err)
	}
	var fh nfs2.Fhandle
	for _, e := range tab.All() {
		if e.Path == "/big" {
			copy(fh[:], e.Handle(h))
		}
	}
	_, err = w.GetAttr(bg, fh)
	want(t, "getattr", err, nfs2.NFSERR_FBIG)
	_, err = w.Lookup(bg, big, "huge")
	want(t, "lookup", err, nfs2.NFSERR_FBIG)
	_, err = w.Read(bg, fh, 0, 10)
	want(t, "read", err, nfs2.NFSERR_FBIG)
	l, err := w.Lookup(bg, big, "long")
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Readlink(bg, l.File)
	want(t, "readlink", err, nfs2.NFSERR_NAMETOOLONG)

	f := w.create(w.root, "f", 0o644, "")
	_, err = w.Write(bg, f, 1<<32-5, []byte("12345"))
	want(t, "write past 4 GiB", err, nfs2.NFSERR_FBIG)
	if a, err := w.Write(bg, f, 1<<32-6, []byte("12345")); err != nil || a.Size != 1<<32-1 {
		t.Errorf("write to 4 GiB: %+v %v", a, err)
	}
	// Reads stop at 8 KiB.
	if res, err := w.Read(bg, f, 0, 100000); err != nil || len(res.Data) != nfs2.NFS_MAXDATA {
		t.Errorf("read %d %v", len(res.Data), err)
	}
	s, err := w.StatFS(bg, big)
	if err != nil || uint64(s.Bsize)*uint64(s.Blocks) != 1<<50 || s.Bsize <= 4096 {
		t.Errorf("statfs %+v %v", s, err)
	}
	// A READDIR whose count fits no entry cannot make progress.
	_, err = w.ReadDir(bg, big, nfs2.Nfscookie{}, 20)
	want(t, "tiny readdir", err, nfs2.NFSERR_IO)
}

// TestFattr checks how attributes are encoded.
func TestFattr(t *testing.T) {
	tab := &export.Table{}
	fs := memFS()
	addExport(t, tab, &export.Export{Path: "/m", FS: fs, Squash: export.SquashNone})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	m := mnt1(t, "tcp", tg.host, tg.mountPort, "/m")
	ctx := vfs.WithCred(bg, &vfs.Cred{})
	if _, _, err := fs.Mknod(ctx, fs.Root(), "dev", vfs.TypeChar, 300, 70000, nil); err != nil {
		t.Fatal(err)
	}
	h, _, err := fs.Create(ctx, fs.Root(), "f", vfs.Guarded, nil, [8]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.Write(ctx, h, make([]byte, 5000), 0, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	mtime := time.Unix(1600000000, 987654321)
	if _, err := fs.SetAttr(ctx, h, &vfs.SetAttr{Mtime: &mtime}, nil); err != nil {
		t.Fatal(err)
	}
	dev, err := w.Lookup(bg, m, "dev")
	// Linux's new_encode_dev: minor's low byte, major, minor's high bits.
	if err != nil || dev.Attributes.Rdev != 0x70|300<<8|(70000&^0xff)<<12 {
		t.Errorf("dev %+v %v", dev, err)
	}
	f, err := w.Lookup(bg, m, "f")
	a := f.Attributes
	va, _ := fs.GetAttr(ctx, h)
	if err != nil || a.Blocksize != 512 || uint64(a.Blocks)*512 < va.Used || a.Mtime != (nfs2.Timeval{Seconds: 1600000000, Useconds: 987654}) ||
		a.Fileid != uint32(va.FileID) || a.Fsid != uint32(va.FSID)^uint32(va.FSID>>32) {
		t.Errorf("file %+v %v", a, err)
	}
}

// cookieFS hands out cookies above 2^31 that pairs of entries share in
// their top 31 bits, so that READDIR replies must end between pairs.
type cookieFS struct{ vfs.FS }

func (c cookieFS) ReadDir(ctx context.Context, dir vfs.Handle, cookie uint64, verf [8]byte, n int) ([]vfs.DirEntry, [8]byte, bool, error) {
	all, v, _, err := c.FS.ReadDir(ctx, dir, 0, verf, 0)
	if err != nil {
		return nil, v, false, err
	}
	var out []vfs.DirEntry
	for _, e := range all {
		e.Cookie = (e.Cookie/2)<<40 | e.Cookie
		if e.Cookie > cookie {
			out = append(out, e)
		}
	}
	if n > 0 && len(out) > n {
		return out[:n], v, false, nil
	}
	return out, v, true, nil
}

// TestCookies lists a directory whose cookies need more than 32 bits in
// pages of every size, and checks no entry is lost or repeated.
func TestCookies(t *testing.T) {
	tab := &export.Table{}
	fs := memFS()
	addExport(t, tab, &export.Export{Path: "/c", FS: cookieFS{fs}, Squash: export.SquashNone})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	c := mnt1(t, "tcp", tg.host, tg.mountPort, "/c")
	ctx := vfs.WithCred(bg, &vfs.Cred{})
	const n = 9
	for i := range n {
		if _, _, err := fs.Create(ctx, fs.Root(), string(rune('a'+i)), vfs.Guarded, nil, [8]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	entry := 4 + 4 + 8 + 4 // follows, fileid, a one-letter name, cookie
	for per := 1; per <= n+1; per++ {
		count := uint32(12 + per*entry)
		var got []string
		var cookie nfs2.Nfscookie
		for {
			res, err := w.ReadDir(bg, c, cookie, count)
			if per == 1 && err != nil {
				// One entry per page would split a pair: refused.
				want(t, "one per page", err, nfs2.NFSERR_IO)
				got = append(got, "refused")
				break
			}
			if err != nil {
				t.Fatalf("%d per page: %v", per, err)
			}
			for e := res.Entries; e != nil; e = e.Nextentry {
				got = append(got, string(e.Name))
				cookie = e.Cookie
			}
			if res.Eof {
				break
			}
		}
		if wantGot := map[bool]string{true: "arefused", false: "abcdefghi"}[per == 1]; strings.Join(got, "") != wantGot {
			t.Errorf("%d per page: %v", per, got)
		}
	}
}
