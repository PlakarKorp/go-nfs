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

package nfs3_test

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

func TestNull(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		for _, network := range []string{"tcp", "udp"} {
			if err := tg.wire(t, network, rootAuth).Null(bg); err != nil {
				t.Errorf("%s: %v", network, err)
			}
		}
	})
}

// call is a procedure called on two handles: the object, or the
// directory of a name, and the second directory of RENAME and LINK.
type call struct {
	name string
	fn   func(c *nfs3.Client, h, h2 []byte) error
}

func calls() []call {
	n := func(name string, fn func(c *nfs3.Client, h, h2 []byte) error) call { return call{name, fn} }
	err := func(_ any, err error) error { return err }
	return []call{
		n("GETATTR", func(c *nfs3.Client, h, _ []byte) error { return err(c.GetAttr(bg, h)) }),
		n("SETATTR", func(c *nfs3.Client, h, _ []byte) error { return err(c.SetAttr(bg, h, setMode(0o644), nil)) }),
		n("LOOKUP", func(c *nfs3.Client, h, _ []byte) error { return err(c.Lookup(bg, h, "x")) }),
		n("ACCESS", func(c *nfs3.Client, h, _ []byte) error { return err(c.Access(bg, h, nfs3.ACCESS3_READ)) }),
		n("READLINK", func(c *nfs3.Client, h, _ []byte) error { return err(c.Readlink(bg, h)) }),
		n("READ", func(c *nfs3.Client, h, _ []byte) error { return err(c.Read(bg, h, 0, 10)) }),
		n("WRITE", func(c *nfs3.Client, h, _ []byte) error { return err(c.Write(bg, h, 0, []byte("x"), nfs3.FILE_SYNC)) }),
		n("CREATE", func(c *nfs3.Client, h, _ []byte) error {
			return err(c.Create(bg, h, "x", nfs3.Createhow3{Mode: nfs3.UNCHECKED}))
		}),
		n("MKDIR", func(c *nfs3.Client, h, _ []byte) error { return err(c.Mkdir(bg, h, "x", nfs3.Sattr3{})) }),
		n("SYMLINK", func(c *nfs3.Client, h, _ []byte) error { return err(c.Symlink(bg, h, "x", "y", nfs3.Sattr3{})) }),
		n("MKNOD", func(c *nfs3.Client, h, _ []byte) error {
			return err(c.Mknod(bg, h, "x", nfs3.Mknoddata3{Type: nfs3.NF3FIFO, PipeAttributes: &nfs3.Sattr3{}}))
		}),
		n("REMOVE", func(c *nfs3.Client, h, _ []byte) error { return c.Remove(bg, h, "x") }),
		n("RMDIR", func(c *nfs3.Client, h, _ []byte) error { return c.Rmdir(bg, h, "x") }),
		n("RENAME from", func(c *nfs3.Client, h, h2 []byte) error { return c.Rename(bg, h, "x", h2, "y") }),
		n("RENAME to", func(c *nfs3.Client, h, h2 []byte) error { return c.Rename(bg, h2, "x", h, "y") }),
		n("LINK file", func(c *nfs3.Client, h, h2 []byte) error { return c.Link(bg, h, h2, "y") }),
		n("LINK dir", func(c *nfs3.Client, h, h2 []byte) error { return c.Link(bg, h2, h, "y") }),
		n("READDIR", func(c *nfs3.Client, h, _ []byte) error { return err(c.ReadDir(bg, h, 0, nfs3.Cookieverf3{}, 4096)) }),
		n("READDIRPLUS", func(c *nfs3.Client, h, _ []byte) error {
			return err(c.ReadDirPlus(bg, h, 0, nfs3.Cookieverf3{}, 4096, 4096))
		}),
		n("FSSTAT", func(c *nfs3.Client, h, _ []byte) error { return err(c.FsStat(bg, h)) }),
		n("FSINFO", func(c *nfs3.Client, h, _ []byte) error { return err(c.FsInfo(bg, h)) }),
		n("PATHCONF", func(c *nfs3.Client, h, _ []byte) error { return err(c.PathConf(bg, h)) }),
		n("COMMIT", func(c *nfs3.Client, h, _ []byte) error { return err(c.Commit(bg, h, 0, 0)) }),
	}
}

// TestStaleHandles checks every procedure against the handle of a
// removed file, RFC 1813 NFS3ERR_STALE, the second handle being valid.
func TestStaleHandles(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		stale := w.create(w.root, "gone", 0o644, "")
		if err := w.Remove(bg, w.root, "gone"); err != nil {
			t.Fatal(err)
		}
		for _, c := range calls() {
			want(t, c.name, c.fn(w.Client, stale, w.root), nfs3.NFS3ERR_STALE)
		}
	})
}

// TestBadHandles checks handles that fail the server's consistency
// checks, and calls refused before any handle is looked at.
func TestBadHandles(t *testing.T) {
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/open", FS: memFS(), Squash: export.SquashNone,
		Flavors: []export.Flavor{export.FlavorNone, export.FlavorSys}})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	mc := &mount.Client{RPC: dialRPC(t, "tcp", tg.host, tg.mountPort, rootAuth)}
	open, _, err := mc.Mnt(bg, "/open")
	if err != nil {
		t.Fatal(err)
	}
	unknown := append([]byte{0xff, 0xff, 0xff, 0xff}, w.root[4:]...)
	short := append([]byte(nil), w.root[:8]...)
	none := tg.wire(t, "tcp", rpc.AuthNone{})
	none.root = w.root
	for _, c := range calls() {
		t.Run(c.name, func(t *testing.T) {
			for _, h := range [][]byte{{1}, unknown, short} {
				want(t, "bad handle", c.fn(w.Client, h, w.root), nfs3.NFS3ERR_BADHANDLE)
			}
			// The second handle of RENAME and LINK names another export.
			if strings.HasPrefix(c.name, "RENAME") || strings.HasPrefix(c.name, "LINK") {
				want(t, "other export", c.fn(w.Client, open, w.root), nfs3.NFS3ERR_XDEV)
			}
			// /open takes AUTH_NONE, /mem does not: the refused handle
			// is the first or, for "RENAME to" and "LINK dir", the
			// second.
			var ae *rpc.AuthError
			if err := c.fn(none.Client, w.root, open); !errors.As(err, &ae) || ae.Stat != rpc.AUTH_TOOWEAK {
				t.Errorf("AUTH_NONE: %v", err)
			}
		})
	}
}

// TestGarbageArgs sends every procedure no arguments.
func TestGarbageArgs(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		c := dialRPC(t, "tcp", tg.host, tg.nfsPort, rootAuth)
		for proc := uint32(1); proc <= nfs3.NFSPROC3_COMMIT; proc++ {
			var ae *rpc.AcceptError
			if err := c.Call(bg, nfs3.NFS_PROGRAM, nfs3.NFS_V3, proc, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
				t.Errorf("proc %d: %v", proc, err)
			}
		}
	})
}

func TestGetattrSetattr(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		f := w.create(w.root, "f", 0o644, "hello")
		d := w.mkdir(w.root, "d", 0o755)
		if a := w.attr(f); a.Type != nfs3.NF3REG || a.Mode != 0o644 || a.Size != 5 || a.Uid != 0 {
			t.Fatalf("attributes %+v", a)
		}
		ctime := w.attr(f).Ctime
		mtime := nfs3.Nfstime3{Seconds: 1000000000, Nseconds: 5}
		uid, gid := nfs3.Uid3(otherUID), nfs3.Gid3(otherGID)
		owned := other.create(w.root, "owned", 0o4755, "")
		tests := []struct {
			name  string
			w     *wire
			h     []byte
			attr  nfs3.Sattr3
			guard *nfs3.Nfstime3
			want  nfs3.Nfsstat3
			check func(a *nfs3.Fattr3) bool
		}{
			{name: "mode", w: w, h: f, attr: setMode(0o600), want: nfs3.NFS3_OK,
				check: func(a *nfs3.Fattr3) bool { return a.Mode == 0o600 }},
			{name: "stale guard", w: w, h: f, attr: setMode(0o640), guard: &nfs3.Nfstime3{Seconds: 1}, want: nfs3.NFS3ERR_NOT_SYNC,
				check: func(a *nfs3.Fattr3) bool { return a.Mode == 0o600 }},
			{name: "everything", w: w, h: f, attr: nfs3.Sattr3{
				Uid: nfs3.SetUid3{SetIt: true, Uid: uid}, Gid: nfs3.SetGid3{SetIt: true, Gid: gid},
				Size:  nfs3.SetSize3{SetIt: true, Size: 2},
				Atime: nfs3.SetAtime{SetIt: nfs3.SET_TO_CLIENT_TIME, Atime: &mtime},
				Mtime: nfs3.SetMtime{SetIt: nfs3.SET_TO_CLIENT_TIME, Mtime: &mtime},
			}, want: nfs3.NFS3_OK, check: func(a *nfs3.Fattr3) bool {
				return a.Uid == uid && a.Gid == gid && a.Size == 2 && a.Mtime == mtime && a.Atime == mtime
			}},
			{name: "server times", w: w, h: f, attr: nfs3.Sattr3{
				Atime: nfs3.SetAtime{SetIt: nfs3.SET_TO_SERVER_TIME},
				Mtime: nfs3.SetMtime{SetIt: nfs3.SET_TO_SERVER_TIME},
			}, want: nfs3.NFS3_OK, check: func(a *nfs3.Fattr3) bool { return a.Mtime.Seconds > mtime.Seconds }},
			{name: "size of a directory", w: w, h: d, attr: nfs3.Sattr3{Size: nfs3.SetSize3{SetIt: true}}, want: nfs3.NFS3ERR_ISDIR},
			{name: "chmod by another", w: other, h: d, attr: setMode(0o777), want: nfs3.NFS3ERR_PERM},
			{name: "truncate by another", w: other, h: w.create(w.root, "ro", 0o644, "x"),
				attr: nfs3.Sattr3{Size: nfs3.SetSize3{SetIt: true}}, want: nfs3.NFS3ERR_ACCES},
			{name: "chgrp drops setuid", w: other, h: owned,
				attr: nfs3.Sattr3{Gid: nfs3.SetGid3{SetIt: true, Gid: gid}}, want: nfs3.NFS3_OK,
				check: func(a *nfs3.Fattr3) bool { return a.Mode == 0o755 }},
		}
		for _, tt := range tests {
			wcc, err := tt.w.SetAttr(bg, tt.h, tt.attr, tt.guard)
			want(t, tt.name, err, tt.want)
			// knfsd leaves the attributes before out of some failures.
			if wcc == nil || !wcc.After.AttributesFollow || !tg.remote && !wcc.Before.AttributesFollow {
				t.Errorf("%s: wcc %+v", tt.name, wcc)
			}
			if tt.check != nil && !tt.check(w.attr(tt.h)) {
				t.Errorf("%s: attributes %+v", tt.name, w.attr(tt.h))
			}
		}
		// A guard matching the ctime lets the change through.
		ctime = w.attr(f).Ctime
		if _, err := w.SetAttr(bg, f, setMode(0o644), &ctime); err != nil {
			t.Errorf("guarded: %v", err)
		}
	})
}

func TestLookup(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		d := w.mkdir(w.root, "d", 0o755)
		f := w.create(d, "f", 0o644, "")
		private := w.mkdir(w.root, "private", 0o700)
		w.create(private, "f", 0o644, "")
		tests := []struct {
			name string
			w    *wire
			dir  []byte
			elem string
			want nfs3.Nfsstat3
			obj  []byte // the handle it names, compared by fileid
		}{
			{"file", w, d, "f", nfs3.NFS3_OK, f},
			{"dot", w, d, ".", nfs3.NFS3_OK, d},
			{"dot dot", w, d, "..", nfs3.NFS3_OK, w.root},
			{"missing", w, d, "nope", nfs3.NFS3ERR_NOENT, nil},
			{"in a file", w, f, "x", nfs3.NFS3ERR_NOTDIR, nil},
			{"no search permission", other, private, "f", nfs3.NFS3ERR_ACCES, nil},
		}
		for _, tt := range tests {
			res, err := tt.w.Lookup(bg, tt.dir, tt.elem)
			want(t, tt.name, err, tt.want)
			if tt.obj != nil && (res == nil || w.attr(res.Object.Data).Fileid != w.attr(tt.obj).Fileid ||
				!res.DirAttributes.AttributesFollow) {
				t.Errorf("%s: %+v", tt.name, res)
			}
		}
		if tg.remote {
			return // knfsd refuses names above 255 bytes as garbage
		}
		_, err := w.Lookup(bg, d, strings.Repeat("n", 256))
		want(t, "long name", err, nfs3.NFS3ERR_NAMETOOLONG)
	})
}

// TestLookupExportRoot checks that ".." of an export's root is the root
// itself: clients cannot climb out of an export.
func TestLookupExportRoot(t *testing.T) {
	tg := local(t, &export.Table{})
	w := tg.wire(t, "tcp", rootAuth)
	res, err := w.Lookup(bg, w.root, "..")
	if err != nil || !bytes.Equal(res.Object.Data, w.root) {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestAccess(t *testing.T) {
	const all = nfs3.ACCESS3_READ | nfs3.ACCESS3_LOOKUP | nfs3.ACCESS3_MODIFY | nfs3.ACCESS3_EXTEND | nfs3.ACCESS3_DELETE | nfs3.ACCESS3_EXECUTE
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		tests := []struct {
			name string
			w    *wire
			h    []byte
			want uint32
		}{
			{"root on a file", w, w.create(w.root, "f", 0o644, ""), nfs3.ACCESS3_READ | nfs3.ACCESS3_MODIFY | nfs3.ACCESS3_EXTEND},
			{"root on a program", w, w.create(w.root, "x", 0o744, ""), nfs3.ACCESS3_READ | nfs3.ACCESS3_MODIFY | nfs3.ACCESS3_EXTEND | nfs3.ACCESS3_EXECUTE},
			{"other on a file", other, w.create(w.root, "g", 0o644, ""), nfs3.ACCESS3_READ},
			{"root on a directory", w, w.mkdir(w.root, "d", 0o755), all &^ nfs3.ACCESS3_EXECUTE},
			{"other on a directory", other, w.mkdir(w.root, "e", 0o755), nfs3.ACCESS3_READ | nfs3.ACCESS3_LOOKUP},
			{"other on a drop box", other, w.mkdir(w.root, "box", 0o733),
				nfs3.ACCESS3_LOOKUP | nfs3.ACCESS3_MODIFY | nfs3.ACCESS3_EXTEND | nfs3.ACCESS3_DELETE},
			// Write without search permission changes no entry.
			{"other on a write-only directory", other, w.mkdir(w.root, "wo", 0o722), 0},
		}
		for _, tt := range tests {
			got, err := tt.w.Access(bg, tt.h, all)
			if err != nil || got != tt.want {
				t.Errorf("%s: %#x %v, want %#x", tt.name, got, err, tt.want)
			}
			// Only the bits asked for are answered.
			if got, err := tt.w.Access(bg, tt.h, nfs3.ACCESS3_READ); err != nil || got != tt.want&nfs3.ACCESS3_READ {
				t.Errorf("%s: read only %#x %v", tt.name, got, err)
			}
		}
	})
}

func TestReadlink(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		res, err := w.Symlink(bg, w.root, "l", "some/where", nfs3.Sattr3{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := w.Readlink(bg, res.Obj.Handle.Data); err != nil || got != "some/where" {
			t.Errorf("readlink %q %v", got, err)
		}
		_, err = w.Readlink(bg, w.create(w.root, "f", 0o644, ""))
		want(t, "regular file", err, nfs3.NFS3ERR_INVAL)
	})
}

func TestRead(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		f := w.create(w.root, "f", 0o644, "hello, world")
		link, err := w.Symlink(bg, w.root, "l", "f", nfs3.Sattr3{})
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			name  string
			w     *wire
			h     []byte
			off   uint64
			count uint32
			want  nfs3.Nfsstat3
			data  string
			eof   bool
		}{
			{name: "middle", w: w, h: f, off: 7, count: 3, data: "wor"},
			{name: "to the end", w: w, h: f, off: 7, count: 100, data: "world", eof: true},
			{name: "past the end", w: w, h: f, off: 100, count: 10, eof: true},
			{name: "directory", w: w, h: w.root, count: 10, want: nfs3.NFS3ERR_ISDIR},
			{name: "symlink", w: w, h: link.Obj.Handle.Data, count: 10, want: nfs3.NFS3ERR_INVAL},
			{name: "no permission", w: other, h: w.create(w.root, "secret", 0o600, "s"), count: 10, want: nfs3.NFS3ERR_ACCES},
			// The owner reads what it may not, as through an open
			// descriptor; execute permission is enough to load a program.
			{name: "owner", w: other, h: other.create(w.root, "mine", 0o200, "mine"), count: 10, data: "mine", eof: true},
			{name: "program", w: other, h: w.create(w.root, "prog", 0o711, "prog"), count: 10, data: "prog", eof: true},
		}
		for _, tt := range tests {
			res, err := tt.w.Read(bg, tt.h, tt.off, tt.count)
			want(t, tt.name, err, tt.want)
			if err == nil && (string(res.Data) != tt.data || int(res.Count) != len(tt.data) || res.Eof != tt.eof || !res.FileAttributes.AttributesFollow) {
				t.Errorf("%s: %q %d eof %v", tt.name, res.Data, res.Count, res.Eof)
			}
		}
	})
}

func TestWrite(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		f := w.create(w.root, "f", 0o644, "")
		link, err := w.Symlink(bg, w.root, "l", "f", nfs3.Sattr3{})
		if err != nil {
			t.Fatal(err)
		}
		suid := w.create(w.root, "suid", 0o4777, "")
		tests := []struct {
			name   string
			w      *wire
			h      []byte
			stable nfs3.StableHow
			want   nfs3.Nfsstat3
		}{
			{name: "unstable", w: w, h: f, stable: nfs3.UNSTABLE},
			{name: "data sync", w: w, h: f, stable: nfs3.DATA_SYNC},
			{name: "file sync", w: w, h: f, stable: nfs3.FILE_SYNC},
			{name: "directory", w: w, h: w.root, want: nfs3.NFS3ERR_ISDIR},
			{name: "symlink", w: w, h: link.Obj.Handle.Data, want: nfs3.NFS3ERR_INVAL},
			{name: "no permission", w: other, h: f, want: nfs3.NFS3ERR_ACCES},
			{name: "owner", w: other, h: other.create(w.root, "mine", 0o444, "")},
			{name: "setuid", w: other, h: suid},
		}
		commit, err := w.Commit(bg, f, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range tests {
			res, err := tt.w.Write(bg, tt.h, 0, []byte("data"), tt.stable)
			want(t, tt.name, err, tt.want)
			if err != nil {
				continue
			}
			// RFC 1813: committed at least as stable as asked, and one
			// verifier for WRITE and COMMIT.
			if res.Count != 4 || res.Committed < tt.stable || res.Verf != commit.Verf || !res.FileWcc.After.AttributesFollow {
				t.Errorf("%s: %+v", tt.name, res)
			}
		}
		// A write by someone other than root drops setuid, as Linux.
		if a := w.attr(suid); a.Mode != 0o777 || a.Size != 4 {
			t.Errorf("setuid file %+v", a)
		}
		if res, err := w.Commit(bg, f, 0, 4); err != nil || res.Verf != commit.Verf || !res.FileWcc.After.AttributesFollow {
			t.Errorf("commit %+v %v", res, err)
		}
		_, err = w.Commit(bg, w.root, 0, 0)
		want(t, "commit directory", err, nfs3.NFS3ERR_ISDIR)
		_, err = w.Commit(bg, link.Obj.Handle.Data, 0, 0)
		want(t, "commit symlink", err, nfs3.NFS3ERR_INVAL)
	})
}

// TestWriteCount checks the count of a WRITE against its data: the data
// beyond count is ignored, data short of it is invalid.
func TestWriteCount(t *testing.T) {
	tg := local(t, &export.Table{})
	w := tg.wire(t, "tcp", rootAuth)
	f := w.create(w.root, "f", 0o644, "")
	tests := []struct {
		name  string
		count uint32
		data  []byte
		want  nfs3.Nfsstat3
		size  uint64
	}{
		{"count below data", 2, []byte("abcd"), nfs3.NFS3_OK, 2},
		{"count above data", 8, []byte("abcd"), nfs3.NFS3ERR_INVAL, 2},
		{"above the maximum", nfs3.MaxIO + 1, make([]byte, nfs3.MaxIO+1), nfs3.NFS3ERR_INVAL, 2},
	}
	for _, tt := range tests {
		var res nfs3.WRITE3res
		args := nfs3.WRITE3args{File: nfs3.NfsFh3{Data: f}, Count: nfs3.Count3(tt.count), Stable: nfs3.FILE_SYNC, Data: tt.data}
		if err := w.RPC.Call(bg, nfs3.NFS_PROGRAM, nfs3.NFS_V3, nfs3.NFSPROC3_WRITE, &args, &res); err != nil || res.Status != tt.want {
			t.Errorf("%s: %v %v", tt.name, res.Status, err)
		}
		if a := w.attr(f); a.Size != nfs3.Size3(tt.size) {
			t.Errorf("%s: size %d", tt.name, a.Size)
		}
	}
}

func TestCreate(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		file := w.create(w.root, "file", 0o644, "data")
		w.mkdir(w.root, "dir", 0o755)
		closed := w.mkdir(w.root, "closed", 0o755)
		size0 := nfs3.Sattr3{Size: nfs3.SetSize3{SetIt: true}}
		verf := nfs3.Createverf3{1, 2, 3, 4, 5, 6, 7, 8}
		tests := []struct {
			name string
			w    *wire
			dir  []byte
			elem string
			how  nfs3.Createhow3
			want nfs3.Nfsstat3
			size int64 // of the file afterwards, -1 to skip
		}{
			{"unchecked", w, w.root, "new", nfs3.Createhow3{Mode: nfs3.UNCHECKED}, nfs3.NFS3_OK, 0},
			{"unchecked existing", w, w.root, "file", nfs3.Createhow3{Mode: nfs3.UNCHECKED}, nfs3.NFS3_OK, 4},
			{"unchecked truncating", w, w.root, "file", nfs3.Createhow3{Mode: nfs3.UNCHECKED, ObjAttributes: &size0}, nfs3.NFS3_OK, 0},
			{"guarded existing", w, w.root, "file", nfs3.Createhow3{Mode: nfs3.GUARDED, ObjAttributes: &nfs3.Sattr3{}}, nfs3.NFS3ERR_EXIST, -1},
			{"exclusive", w, w.root, "excl", nfs3.Createhow3{Mode: nfs3.EXCLUSIVE, Verf: verf}, nfs3.NFS3_OK, 0},
			// A retransmitted exclusive create succeeds, another fails.
			{"exclusive replay", w, w.root, "excl", nfs3.Createhow3{Mode: nfs3.EXCLUSIVE, Verf: verf}, nfs3.NFS3_OK, 0},
			{"exclusive other verifier", w, w.root, "excl", nfs3.Createhow3{Mode: nfs3.EXCLUSIVE, Verf: nfs3.Createverf3{9}}, nfs3.NFS3ERR_EXIST, -1},
			{"in a file", w, file, "x", nfs3.Createhow3{Mode: nfs3.UNCHECKED}, nfs3.NFS3ERR_NOTDIR, -1},
			{"no permission", other, closed, "x", nfs3.Createhow3{Mode: nfs3.UNCHECKED}, nfs3.NFS3ERR_ACCES, -1},
			{"truncating without permission", other, w.root, "file", nfs3.Createhow3{Mode: nfs3.UNCHECKED, ObjAttributes: &size0}, nfs3.NFS3ERR_ACCES, -1},
		}
		if !tg.remote {
			// knfsd answers OK, with no handle: no file is made.
			tests = append(tests, struct {
				name string
				w    *wire
				dir  []byte
				elem string
				how  nfs3.Createhow3
				want nfs3.Nfsstat3
				size int64
			}{"unchecked directory", w, w.root, "dir", nfs3.Createhow3{Mode: nfs3.UNCHECKED}, nfs3.NFS3ERR_EXIST, -1})
		}
		var exclID nfs3.Fileid3
		for _, tt := range tests {
			res, err := tt.w.Create(bg, tt.dir, tt.elem, tt.how)
			want(t, tt.name, err, tt.want)
			if err != nil || tt.size < 0 {
				continue
			}
			if !res.Obj.HandleFollows || !res.DirWcc.After.AttributesFollow {
				t.Errorf("%s: %+v", tt.name, res)
				continue
			}
			a := w.attr(res.Obj.Handle.Data)
			if a.Size != nfs3.Size3(tt.size) {
				t.Errorf("%s: size %d", tt.name, a.Size)
			}
			if tt.elem == "excl" {
				if exclID != 0 && a.Fileid != exclID {
					t.Errorf("%s: another file", tt.name)
				}
				exclID = a.Fileid
			}
		}
	})
}

func TestMkdirSymlinkMknod(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		file := w.create(w.root, "file", 0o644, "")
		pipe := setMode(0o640)
		dev := func(t nfs3.Ftype3) nfs3.Mknoddata3 {
			return nfs3.Mknoddata3{Type: t, Device: &nfs3.Devicedata3{DevAttributes: setMode(0o600), Spec: nfs3.Specdata3{Specdata1: 1, Specdata2: 3}}}
		}
		tests := []struct {
			name  string
			fn    func() (*nfs3.CREATE3resok, error)
			want  nfs3.Nfsstat3
			ftype nfs3.Ftype3
			mode  nfs3.Mode3
		}{
			{"mkdir", func() (*nfs3.CREATE3resok, error) { return w.Mkdir(bg, w.root, "d", setMode(0o711)) }, nfs3.NFS3_OK, nfs3.NF3DIR, 0o711},
			{"mkdir existing", func() (*nfs3.CREATE3resok, error) { return w.Mkdir(bg, w.root, "file", nfs3.Sattr3{}) }, nfs3.NFS3ERR_EXIST, 0, 0},
			{"mkdir in a file", func() (*nfs3.CREATE3resok, error) { return w.Mkdir(bg, file, "d", nfs3.Sattr3{}) }, nfs3.NFS3ERR_NOTDIR, 0, 0},
			{"mkdir without permission", func() (*nfs3.CREATE3resok, error) {
				return other.Mkdir(bg, w.mkdir(w.root, "closed", 0o755), "d", nfs3.Sattr3{})
			}, nfs3.NFS3ERR_ACCES, 0, 0},
			{"symlink", func() (*nfs3.CREATE3resok, error) { return w.Symlink(bg, w.root, "l", "file", nfs3.Sattr3{}) }, nfs3.NFS3_OK, nfs3.NF3LNK, 0o777},
			{"symlink existing", func() (*nfs3.CREATE3resok, error) { return w.Symlink(bg, w.root, "file", "x", nfs3.Sattr3{}) }, nfs3.NFS3ERR_EXIST, 0, 0},
			{"fifo", func() (*nfs3.CREATE3resok, error) {
				return w.Mknod(bg, w.root, "fifo", nfs3.Mknoddata3{Type: nfs3.NF3FIFO, PipeAttributes: &pipe})
			}, nfs3.NFS3_OK, nfs3.NF3FIFO, 0o640},
			{"socket", func() (*nfs3.CREATE3resok, error) {
				return w.Mknod(bg, w.root, "sock", nfs3.Mknoddata3{Type: nfs3.NF3SOCK, PipeAttributes: &pipe})
			}, nfs3.NFS3_OK, nfs3.NF3SOCK, 0o640},
			{"char device", func() (*nfs3.CREATE3resok, error) { return w.Mknod(bg, w.root, "null", dev(nfs3.NF3CHR)) }, nfs3.NFS3_OK, nfs3.NF3CHR, 0o600},
			{"block device", func() (*nfs3.CREATE3resok, error) { return w.Mknod(bg, w.root, "blk", dev(nfs3.NF3BLK)) }, nfs3.NFS3_OK, nfs3.NF3BLK, 0o600},
			{"device by another", func() (*nfs3.CREATE3resok, error) { return other.Mknod(bg, w.root, "x", dev(nfs3.NF3CHR)) }, nfs3.NFS3ERR_PERM, 0, 0},
			// RFC 1813: MKNOD makes no regular file nor directory.
			{"regular file", func() (*nfs3.CREATE3resok, error) {
				return w.Mknod(bg, w.root, "x", nfs3.Mknoddata3{Type: nfs3.NF3REG})
			}, nfs3.NFS3ERR_BADTYPE, 0, 0},
			{"directory", func() (*nfs3.CREATE3resok, error) {
				return w.Mknod(bg, w.root, "x", nfs3.Mknoddata3{Type: nfs3.NF3DIR})
			}, nfs3.NFS3ERR_BADTYPE, 0, 0},
		}
		for _, tt := range tests {
			res, err := tt.fn()
			want(t, tt.name, err, tt.want)
			if err != nil {
				continue
			}
			a := w.attr(res.Obj.Handle.Data)
			if a.Type != tt.ftype || a.Mode != tt.mode {
				t.Errorf("%s: %+v", tt.name, a)
			}
			if a.Type == nfs3.NF3CHR && (a.Rdev.Specdata1 != 1 || a.Rdev.Specdata2 != 3) {
				t.Errorf("%s: rdev %+v", tt.name, a.Rdev)
			}
		}
	})
}

func TestRemoveRmdir(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		file := w.create(w.root, "file", 0o644, "")
		full := w.mkdir(w.root, "full", 0o755)
		w.create(full, "f", 0o644, "")
		w.mkdir(w.root, "empty", 0o755)
		closed := w.mkdir(w.root, "closed", 0o755)
		w.create(closed, "f", 0o644, "")
		sticky := w.mkdir(w.root, "sticky", 0o1777)
		w.create(sticky, "roots", 0o666, "")
		other.create(sticky, "mine", 0o666, "")
		tests := []struct {
			name string
			fn   func() error
			want []nfs3.Nfsstat3
		}{
			{"remove", func() error { return w.Remove(bg, full, "f") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"remove missing", func() error { return w.Remove(bg, w.root, "nope") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOENT}},
			{"remove directory", func() error { return w.Remove(bg, w.root, "empty") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_ISDIR}},
			{"remove in a file", func() error { return w.Remove(bg, file, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTDIR}},
			{"remove without permission", func() error { return other.Remove(bg, closed, "f") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_ACCES}},
			{"remove another's in sticky", func() error { return other.Remove(bg, sticky, "roots") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_PERM}},
			{"remove own in sticky", func() error { return other.Remove(bg, sticky, "mine") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"rmdir file", func() error { return w.Rmdir(bg, w.root, "file") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTDIR}},
			{"rmdir missing", func() error { return w.Rmdir(bg, w.root, "nope") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOENT}},
			// Linux refuses "." with ACCES, ours with INVAL.
			{"rmdir dot", func() error { return w.Rmdir(bg, full, ".") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_INVAL, nfs3.NFS3ERR_ACCES}},
			{"rmdir", func() error { return w.Rmdir(bg, w.root, "full") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"rmdir not empty", func() error { return w.Rmdir(bg, w.root, "sticky") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTEMPTY, nfs3.NFS3ERR_EXIST}},
		}
		for _, tt := range tests {
			want(t, tt.name, tt.fn(), tt.want...)
		}
		// The removed directory's handle is stale.
		_, err := w.GetAttr(bg, full)
		want(t, "removed directory", err, nfs3.NFS3ERR_STALE)
	})
}

func TestRenameLink(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		file := w.create(w.root, "file", 0o644, "")
		w.create(w.root, "other", 0o644, "")
		a := w.mkdir(w.root, "a", 0o755)
		b := w.mkdir(a, "b", 0o755)
		w.create(b, "f", 0o644, "")
		w.mkdir(w.root, "empty", 0o755)
		sticky := w.mkdir(w.root, "sticky", 0o1777)
		w.create(sticky, "roots", 0o666, "")
		other.create(sticky, "mine", 0o666, "")
		tests := []struct {
			name string
			fn   func() error
			want []nfs3.Nfsstat3
		}{
			{"rename", func() error { return w.Rename(bg, w.root, "file", a, "moved") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"rename back", func() error { return w.Rename(bg, a, "moved", w.root, "file") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"rename onto itself", func() error { return w.Rename(bg, w.root, "file", w.root, "file") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"rename missing", func() error { return w.Rename(bg, w.root, "nope", w.root, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOENT}},
			{"rename file over directory", func() error { return w.Rename(bg, w.root, "file", w.root, "empty") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_ISDIR, nfs3.NFS3ERR_EXIST}},
			{"rename directory over file", func() error { return w.Rename(bg, w.root, "empty", w.root, "file") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTDIR, nfs3.NFS3ERR_EXIST}},
			{"rename over a full directory", func() error { return w.Rename(bg, w.root, "empty", a, "b") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTEMPTY, nfs3.NFS3ERR_EXIST}},
			{"rename into itself", func() error { return w.Rename(bg, w.root, "a", b, "a") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_INVAL}},
			{"rename in a file", func() error { return w.Rename(bg, file, "x", w.root, "y") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTDIR}},
			{"rename to a file", func() error { return w.Rename(bg, w.root, "file", file, "y") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTDIR}},
			{"rename without permission", func() error { return other.Rename(bg, a, "b", sticky, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_ACCES}},
			{"rename another's from sticky", func() error { return other.Rename(bg, sticky, "roots", sticky, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_PERM}},
			{"rename over another's in sticky", func() error { return other.Rename(bg, sticky, "mine", sticky, "roots") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_PERM}},
			{"rename own in sticky", func() error { return other.Rename(bg, sticky, "mine", sticky, "yours") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"link", func() error { return w.Link(bg, file, a, "hard") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
			{"link existing", func() error { return w.Link(bg, file, a, "hard") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_EXIST}},
			{"link directory", func() error { return w.Link(bg, a, w.root, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_ISDIR, nfs3.NFS3ERR_PERM}},
			{"link in a file", func() error { return w.Link(bg, file, file, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_NOTDIR}},
			{"link without permission", func() error { return other.Link(bg, file, a, "x") }, []nfs3.Nfsstat3{nfs3.NFS3ERR_ACCES}},
			{"replace", func() error { return w.Rename(bg, w.root, "other", w.root, "file") }, []nfs3.Nfsstat3{nfs3.NFS3_OK}},
		}
		for _, tt := range tests {
			want(t, tt.name, tt.fn(), tt.want...)
		}
		// The replaced file lives on through its hard link.
		if res, err := w.Lookup(bg, a, "hard"); err != nil || res.ObjAttributes.Attributes.Nlink != 1 {
			t.Errorf("hard link: %+v %v", res, err)
		}
	})
}

// readAll lists a directory with READDIR pages of count bytes.
func readAll(t *testing.T, w *wire, dir []byte, count uint32) []string {
	t.Helper()
	var names []string
	var cookie uint64
	var verf nfs3.Cookieverf3
	for {
		res, err := w.ReadDir(bg, dir, cookie, verf, count)
		if err != nil {
			t.Fatalf("readdir after %d: %v", cookie, err)
		}
		verf = res.Cookieverf
		for e := res.Reply.Entries; e != nil; e = e.Nextentry {
			if e.Name != "." && e.Name != ".." {
				names = append(names, string(e.Name))
			}
			cookie = uint64(e.Cookie)
		}
		if res.Reply.Eof {
			return names
		}
		if res.Reply.Entries == nil {
			t.Fatal("readdir: no entry and no end")
		}
	}
}

// readAllPlus lists a directory with READDIRPLUS and returns how many
// entries came with a handle.
func readAllPlus(t *testing.T, w *wire, dir []byte, dircount, maxcount uint32) ([]string, int) {
	t.Helper()
	var names []string
	var cookie uint64
	var verf nfs3.Cookieverf3
	handles := 0
	for {
		res, err := w.ReadDirPlus(bg, dir, cookie, verf, dircount, maxcount)
		if err != nil {
			t.Fatalf("readdirplus after %d: %v", cookie, err)
		}
		verf = res.Cookieverf
		for e := res.Reply.Entries; e != nil; e = e.Nextentry {
			if e.Name != "." && e.Name != ".." {
				names = append(names, string(e.Name))
				if e.NameHandle.HandleFollows && e.NameAttributes.AttributesFollow {
					handles++
				}
			}
			cookie = uint64(e.Cookie)
		}
		if res.Reply.Eof {
			return names, handles
		}
		if res.Reply.Entries == nil {
			t.Fatal("readdirplus: no entry and no end")
		}
	}
}

func TestReaddir(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		other := w.as(tg, as(otherUID, otherGID))
		n := 300 // more than the server reads from its file system at once
		if tg.remote {
			n = 40
		}
		d := w.mkdir(w.root, "d", 0o755)
		made := map[string]bool{}
		for i := range n {
			name := fmt.Sprintf("%s-%03d", strings.Repeat("x", i%40), i)
			w.create(d, name, 0o644, "")
			made[name] = true
		}
		check := func(what string, got []string) {
			t.Helper()
			seen := map[string]bool{}
			for _, n := range got {
				if seen[n] || !made[n] {
					t.Errorf("%s: unexpected or repeated %q", what, n)
				}
				seen[n] = true
			}
			if len(seen) != len(made) {
				t.Errorf("%s: %d entries, want %d", what, len(seen), len(made))
			}
		}
		check("readdir 1k", readAll(t, w, d, 1024))
		check("readdir 64k", readAll(t, w, d, 65536))
		names, handles := readAllPlus(t, w, d, 512, 2048)
		check("readdirplus", names)
		if handles != len(made) {
			t.Errorf("readdirplus: %d handles", handles)
		}
		names, _ = readAllPlus(t, w, d, 0, 65536)
		check("readdirplus without dircount", names)
		// Without search permission there are names but no handles.
		listable := w.mkdir(w.root, "listable", 0o744)
		w.create(listable, "f", 0o644, "")
		if names, handles := readAllPlus(t, other, listable, 4096, 4096); len(names) != 1 || handles != 0 {
			t.Errorf("unsearchable: %v, %d handles", names, handles)
		}
		file := w.create(w.root, "file", 0o644, "")
		closed := w.mkdir(w.root, "closed", 0o711)
		_, err := w.ReadDir(bg, file, 0, nfs3.Cookieverf3{}, 4096)
		want(t, "readdir file", err, nfs3.NFS3ERR_NOTDIR)
		_, err = w.ReadDirPlus(bg, file, 0, nfs3.Cookieverf3{}, 4096, 4096)
		want(t, "readdirplus file", err, nfs3.NFS3ERR_NOTDIR)
		_, err = other.ReadDir(bg, closed, 0, nfs3.Cookieverf3{}, 4096)
		want(t, "readdir unreadable", err, nfs3.NFS3ERR_ACCES)
		_, err = other.ReadDirPlus(bg, closed, 0, nfs3.Cookieverf3{}, 4096, 4096)
		want(t, "readdirplus unreadable", err, nfs3.NFS3ERR_ACCES)
		if tg.remote {
			return // knfsd answers a too small count with no entry, and ignores verifiers
		}
		// RFC 1813: TOOSMALL when not even one entry fits.
		_, err = w.ReadDir(bg, d, 0, nfs3.Cookieverf3{}, 100)
		want(t, "readdir too small", err, nfs3.NFS3ERR_TOOSMALL)
		_, err = w.ReadDirPlus(bg, d, 0, nfs3.Cookieverf3{}, 4096, 200)
		want(t, "readdirplus too small", err, nfs3.NFS3ERR_TOOSMALL)
		res, err := w.ReadDir(bg, d, 0, nfs3.Cookieverf3{}, 1024)
		if err != nil {
			t.Fatal(err)
		}
		c := uint64(res.Reply.Entries.Cookie)
		// A zero verifier is the client not knowing it: accepted.
		if _, err := w.ReadDir(bg, d, c, nfs3.Cookieverf3{}, 1024); err != nil {
			t.Errorf("zero verifier: %v", err)
		}
		_, err = w.ReadDir(bg, d, c, nfs3.Cookieverf3{9}, 1024)
		want(t, "readdir bad verifier", err, nfs3.NFS3ERR_BAD_COOKIE)
		_, err = w.ReadDirPlus(bg, d, c, nfs3.Cookieverf3{9}, 4096, 4096)
		want(t, "readdirplus bad verifier", err, nfs3.NFS3ERR_BAD_COOKIE)
		_, err = w.ReadDir(bg, d, 1<<40, res.Cookieverf, 1024)
		want(t, "readdir bad cookie", err, nfs3.NFS3ERR_BAD_COOKIE)
	})
}

func TestFsstatFsinfoPathconf(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		w := tg.wire(t, "tcp", rootAuth)
		st, err := w.FsStat(bg, w.root)
		if err != nil || st.Tbytes < st.Fbytes || st.Fbytes < st.Abytes || st.Tfiles < st.Ffiles || st.Tbytes == 0 {
			t.Errorf("fsstat %+v %v", st, err)
		}
		info, err := w.FsInfo(bg, w.root)
		want := nfs3.FSF3_LINK | nfs3.FSF3_SYMLINK | nfs3.FSF3_HOMOGENEOUS | nfs3.FSF3_CANSETTIME
		if err != nil || info.Rtmax < info.Rtpref || info.Wtmax < info.Wtpref || info.Rtpref == 0 || info.Wtpref == 0 ||
			info.Dtpref == 0 || info.Maxfilesize == 0 || int(info.Properties)&want != want {
			t.Errorf("fsinfo %+v %v", info, err)
		}
		// Over UDP, a reply fits a datagram.
		if info, err := tg.wire(t, "udp", rootAuth).FsInfo(bg, w.root); err != nil || info.Rtmax > 32768 || info.Wtmax > 32768 {
			t.Errorf("fsinfo over udp %+v %v", info, err)
		}
		pc, err := w.PathConf(bg, w.root)
		if err != nil || pc.NameMax != 255 || !pc.ChownRestricted || pc.CaseInsensitive || !pc.CasePreserving || pc.Linkmax == 0 ||
			!tg.remote && (!pc.NoTrunc || !pc.ObjAttributes.AttributesFollow) {
			t.Errorf("pathconf %+v %v", pc, err)
		}
	})
}

// TestReadOnly checks that a read-only export refuses every change with
// ROFS, and ACCESS says so.
func TestReadOnly(t *testing.T) {
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/ro", FS: memFS(), Squash: export.SquashNone, ReadOnly: true})
	tg := local(t, tab)
	rw := tg.wire(t, "tcp", rootAuth)
	f := rw.create(rw.root, "f", 0o644, "x")
	tg.export = "/ro"
	w := tg.wire(t, "tcp", rootAuth)
	if got, err := w.Access(bg, w.root, 0x3f); err != nil || got != nfs3.ACCESS3_READ|nfs3.ACCESS3_LOOKUP {
		t.Errorf("access %#x %v", got, err)
	}
	for _, c := range calls() {
		err := c.fn(w.Client, w.root, w.root)
		switch c.name {
		case "SETATTR", "CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR", "RENAME from", "RENAME to", "LINK dir":
			want(t, c.name, err, nfs3.NFS3ERR_ROFS)
		}
	}
	// WRITE needs a file there: none can be made, so take /mem's.
	// The file /mem made is in /ro's file system only by handle: ask
	// through /ro's export.
	h := append(append([]byte(nil), w.root[:4]...), f[4:]...)
	_, err := w.Write(bg, h, 0, []byte("x"), nfs3.FILE_SYNC)
	want(t, "write", err, nfs3.NFS3ERR_ROFS, nfs3.NFS3ERR_STALE)
}

// TestSquash checks the identities files are created with.
func TestSquash(t *testing.T) {
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/all", FS: memfs777(t), Squash: export.SquashAll, AnonUID: 1000, AnonGID: 1001})
	addExport(t, tab, &export.Export{Path: "/root", FS: memfs777(t)})
	tg := local(t, tab)
	tests := []struct {
		export   string
		uid, gid uint32
		owner    nfs3.Uid3
		group    nfs3.Gid3
	}{
		{"/all", otherUID, otherGID, 1000, 1001},
		{"/root", 0, 0, 65534, 65534},
		{"/root", otherUID, otherGID, otherUID, otherGID},
	}
	for _, tt := range tests {
		tg.export = tt.export
		w := tg.wire(t, "tcp", as(tt.uid, tt.gid))
		name := strconv.Itoa(int(tt.uid))
		res, err := w.Create(bg, w.root, name, nfs3.Createhow3{Mode: nfs3.UNCHECKED})
		if err != nil {
			t.Fatalf("%s as %d: %v", tt.export, tt.uid, err)
		}
		if a := res.ObjAttributes.Attributes; a.Uid != tt.owner || a.Gid != tt.group {
			t.Errorf("%s as %d: owned by %d:%d", tt.export, tt.uid, a.Uid, a.Gid)
		}
		// A squashed root cannot change what it does not own.
		if tt.export == "/root" && tt.uid == 0 {
			_, err := w.SetAttr(bg, w.root, setMode(0o700), nil)
			want(t, "squashed chmod", err, nfs3.NFS3ERR_PERM)
		}
	}
}

func memfs777(t *testing.T) vfs.FS {
	f := memFS()
	if _, err := f.SetAttr(bg, f.Root(), &vfs.SetAttr{Mode: ptr(uint32(0o777))}, nil); err != nil {
		t.Fatal(err)
	}
	return f
}

func ptr[T any](v T) *T { return &v }

// TestClients checks an export limited to other clients: its calls fail
// with ACCES, and it cannot be mounted.
func TestClients(t *testing.T) {
	tab := &export.Table{}
	fs := memFS()
	addExport(t, tab, &export.Export{Path: "/far", FS: fs, Clients: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	tg := local(t, tab)
	w := tg.wire(t, "tcp", rootAuth)
	far := tab.All()[0].Handle(fs.Root())
	for _, c := range calls() {
		want(t, c.name, c.fn(w.Client, far, far), nfs3.NFS3ERR_ACCES)
	}
}

// TestFaults checks the statuses of file system errors.
func TestFaults(t *testing.T) {
	tab := &export.Table{}
	ffs := &faultFS{FS: memFS()}
	addExport(t, tab, &export.Export{Path: "/fault", FS: ffs, Squash: export.SquashNone})
	tg := local(t, tab)
	tg.export = "/fault"
	w := tg.wire(t, "tcp", rootAuth)
	f := w.create(w.root, "f", 0o644, "")
	tests := []struct {
		op   string
		err  error
		fn   func() error
		want nfs3.Nfsstat3
	}{
		{"Read", syscall.ENODATA, func() error { _, err := w.Read(bg, f, 0, 1); return err }, nfs3.NFS3ERR_IO},
		{"Read", syscall.ENXIO, func() error { _, err := w.Read(bg, f, 0, 1); return err }, nfs3.NFS3ERR_NXIO},
		{"Write", syscall.ENOSPC, func() error { _, err := w.Write(bg, f, 0, []byte("x"), nfs3.FILE_SYNC); return err }, nfs3.NFS3ERR_NOSPC},
		{"Commit", syscall.EIO, func() error { _, err := w.Commit(bg, f, 0, 0); return err }, nfs3.NFS3ERR_IO},
		{"StatFS", syscall.EIO, func() error { _, err := w.FsStat(bg, w.root); return err }, nfs3.NFS3ERR_IO},
		{"ReadDir", syscall.EIO, func() error { _, err := w.ReadDir(bg, w.root, 0, nfs3.Cookieverf3{}, 4096); return err }, nfs3.NFS3ERR_IO},
		{"ReadDir", syscall.EIO, func() error { _, err := w.ReadDir(bg, w.root, 3, nfs3.Cookieverf3{}, 4096); return err }, nfs3.NFS3ERR_IO},
		{"ReadDir", syscall.EIO, func() error {
			_, err := w.ReadDirPlus(bg, w.root, 0, nfs3.Cookieverf3{}, 4096, 4096)
			return err
		}, nfs3.NFS3ERR_IO},
		{"ReadDir", syscall.EIO, func() error {
			_, err := w.ReadDirPlus(bg, w.root, 3, nfs3.Cookieverf3{}, 4096, 4096)
			return err
		}, nfs3.NFS3ERR_IO},
	}
	for _, tt := range tests {
		ffs.set(tt.op, tt.err)
		want(t, tt.op, tt.fn(), tt.want)
		ffs.set(tt.op, nil)
	}
	// The file system's own stability is reported when lower than asked
	// for, but never below it.
	for _, how := range []nfs3.StableHow{nfs3.UNSTABLE, nfs3.FILE_SYNC} {
		if res, err := w.Write(bg, f, 0, []byte("x"), how); err != nil || res.Committed != how {
			t.Errorf("write %v: %+v %v", how, res, err)
		}
	}
}

// TestUDPReplies checks that READ and READDIR replies over UDP fit the
// datagram size FSINFO advertises, whatever count asks for.
func TestUDPReplies(t *testing.T) {
	tab := &export.Table{}
	fs := memFS()
	addExport(t, tab, &export.Export{Path: "/udp", FS: fs, Squash: export.SquashNone, Flavors: []export.Flavor{export.FlavorNone}})
	h, _, err := fs.Create(bg, fs.Root(), "big", vfs.Unchecked, nil, [8]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.Write(bg, h, make([]byte, 100000), 0, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	for i := range 2000 {
		if _, _, err := fs.Create(bg, fs.Root(), fmt.Sprintf("file-%04d", i), vfs.Unchecked, nil, [8]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	s := rpc.NewServer()
	(&nfs3.Server{Exports: tab}).Register(s)
	e := tab.All()[0]
	root := nfs3.NfsFh3{Data: e.Handle(fs.Root())}
	// dispatch makes a call as it arrives in a datagram and returns the
	// size of its results.
	dispatch := func(proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) int {
		t.Helper()
		var enc xdr.Encoder
		for _, v := range []uint32{1, 0, 2, nfs3.NFS_PROGRAM, nfs3.NFS_V3, proc, 0, 0, 0, 0} { // AUTH_NONE
			if err := enc.PutUint32(v); err != nil {
				t.Fatal(err)
			}
		}
		if err := args.MarshalXDR(&enc); err != nil {
			t.Fatal(err)
		}
		reply := s.Dispatch(bg, &rpc.Request{Msg: enc.Bytes(), Network: "udp", Remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 700}})
		d := xdr.NewDecoder(reply)
		var m rpc.RpcMsg
		if err := m.UnmarshalXDR(d); err != nil {
			t.Fatal(err)
		}
		n := d.Len()
		if err := res.UnmarshalXDR(d); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Replies fit a datagram this system sends.
	limit := rpc.DatagramLimit()
	size := min(32768, (limit-1024)&^4095)
	var read nfs3.READ3res
	n := dispatch(nfs3.NFSPROC3_READ, &nfs3.READ3args{File: nfs3.NfsFh3{Data: e.Handle(h)}, Count: 1 << 20}, &read)
	if read.Status != nfs3.NFS3_OK || len(read.Resok.Data) != size || n > limit {
		t.Errorf("read: %v, %d bytes in %d", read.Status, len(read.Resok.Data), n)
	}
	var rd nfs3.READDIR3res
	if n := dispatch(nfs3.NFSPROC3_READDIR, &nfs3.READDIR3args{Dir: root, Count: 1 << 20}, &rd); rd.Status != nfs3.NFS3_OK || rd.Resok.Reply.Eof || n > limit {
		t.Errorf("readdir: %v, %d bytes", rd.Status, n)
	}
	var rdp nfs3.READDIRPLUS3res
	if n := dispatch(nfs3.NFSPROC3_READDIRPLUS, &nfs3.READDIRPLUS3args{Dir: root, Dircount: 1 << 20, Maxcount: 1 << 20}, &rdp); rdp.Status != nfs3.NFS3_OK || rdp.Resok.Reply.Eof || n > limit {
		t.Errorf("readdirplus: %v, %d bytes", rdp.Status, n)
	}
	var info nfs3.FSINFO3res
	if dispatch(nfs3.NFSPROC3_FSINFO, &nfs3.FSINFO3args{Fsroot: root}, &info); info.Status != nfs3.NFS3_OK || int(info.Resok.Rtmax) != size {
		t.Errorf("fsinfo: %+v", info.Resok)
	}
}
