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

package nfs4_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

// plainFS hides the optional interfaces of the file system it holds.
type plainFS struct{ vfs.FS }

func openattr(create bool) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_OPENATTR, Opopenattr: &nfs4.OPENATTR4args{Createdir: create}}
}

func TestNamedAttrsClient(t *testing.T) {
	ctx := context.Background()
	port := serve(t, &nfs4.Server{})
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			f := mount(t, target{host: "127.0.0.1", port: port, export: "/mem"}, m.minor)
			name := "f" + m.name
			if err := f.WriteFile(ctx, name, []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			if names, err := f.NamedAttrs(ctx, name); err != nil || names != nil {
				t.Fatalf("NamedAttrs of a plain file = %v, %v", names, err)
			}
			value := bytes.Repeat([]byte("v"), 3<<20) // several WRITEs
			if err := f.WriteNamedAttr(ctx, name, "big", value, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := f.WriteNamedAttr(ctx, name, "small", []byte("s"), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := f.ReadNamedAttr(ctx, name, "big"); err != nil || !bytes.Equal(got, value) {
				t.Fatalf("ReadNamedAttr = %d bytes, %v", len(got), err)
			}
			if got, err := f.ReadFile(ctx, name); err != nil || string(got) != "data" {
				t.Fatalf("the file holds %q, %v", got, err)
			}
			if names, err := f.NamedAttrs(ctx, name); err != nil || !slices.Equal(names, []string{"big", "small"}) {
				t.Fatalf("NamedAttrs = %v, %v", names, err)
			}
			if err := f.RemoveNamedAttr(ctx, name, "big"); err != nil {
				t.Fatal(err)
			}
			if names, _ := f.NamedAttrs(ctx, name); !slices.Equal(names, []string{"small"}) {
				t.Fatalf("NamedAttrs after a remove = %v", names)
			}
			file, err := f.OpenNamedAttr(ctx, name, "small", os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.WriteAt([]byte("t"), 1); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if got, _ := f.ReadNamedAttr(ctx, name, "small"); string(got) != "st" {
				t.Fatalf("after WriteAt %q", got)
			}

			errs := []struct {
				name string
				err  error
			}{
				{"read a missing attribute", func() error { _, err := f.ReadNamedAttr(ctx, name, "nope"); return err }()},
				{"read of a missing file", func() error { _, err := f.ReadNamedAttr(ctx, "nope", "a"); return err }()},
				{"write to a missing file", f.WriteNamedAttr(ctx, "nope", "a", nil, 0o600)},
				{"remove a missing attribute", f.RemoveNamedAttr(ctx, name, "nope")},
				{"remove without attributes", f.RemoveNamedAttr(ctx, "/", "a")},
				{"list a missing file", func() error { _, err := f.NamedAttrs(ctx, "nope"); return err }()},
			}
			for _, tc := range errs {
				t.Run(tc.name, func(t *testing.T) {
					if !errors.Is(tc.err, syscall.ENOENT) {
						t.Fatalf("got %v, want ENOENT", tc.err)
					}
				})
			}
			if _, err := f.OpenNamedAttr(ctx, name, "x/y", os.O_RDWR|os.O_CREATE, 0o600); err == nil {
				t.Fatal("a named attribute with a slash")
			}
		})
	}
	t.Run("file system without", func(t *testing.T) {
		tab := table(t, &export.Export{Path: "/plain", FS: plainFS{memfs.New(myUID, myGID)}, Squash: export.SquashNone})
		port, _ := serveTab(t, &nfs4.Server{}, tab, "127.0.0.1:0")
		f := mount(t, target{host: "127.0.0.1", port: port, export: "/plain"}, 0)
		if _, err := f.NamedAttrs(ctx, "/"); nfs4.StatusOf(err) != nfs4.NFS4ERR_NOTSUPP {
			t.Fatalf("NamedAttrs = %v", err)
		}
	})
}

func TestNamedAttrsServer(t *testing.T) {
	ffs := newFaultFS()
	tree(t, ffs)
	ro := memExport("/ro")
	ro.ReadOnly = true
	tree(t, ro.FS)
	far := memExport("/far")
	far.Clients = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	plain := &export.Export{Path: "/plain", FS: plainFS{memfs.New(myUID, myGID)}, Squash: export.SquashNone}
	d := newDirect(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}, ro, far, plain))
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	other := sysCred(4242)
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	wr := uint32(nfs4.OPEN4_SHARE_ACCESS_BOTH)
	runCases(t, d, ffs, []opCase{
		{name: "without a handle", ops: ops(openattr(true)), want: nfs4.NFS4ERR_NOFILEHANDLE},
		{name: "pseudo file system", ops: ops(putroot(), openattr(true)), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "unreachable export", ops: ops(putfh(far.Handle(far.FS.Root())), openattr(true)), want: nfs4.NFS4ERR_ACCESS},
		{name: "file system without", ops: ops(putfh(d.fhOf(me, "plain")), openattr(true)), want: nfs4.NFS4ERR_NOTSUPP},
		{name: "failing getattr", fail: "GetAttr", ops: ops(mem("f"), openattr(true)), want: nfs4.NFS4ERR_IO},
		{name: "none yet", ops: ops(mem("f"), openattr(false)), want: nfs4.NFS4ERR_NOENT},
		{name: "read-only export", ops: ops(putfh(d.fhOf(me, "ro", "f")), openattr(true)), want: nfs4.NFS4ERR_ROFS},
		{name: "unreadable file", cred: &other, ops: ops(mem("secret"), openattr(false)), want: nfs4.NFS4ERR_ACCESS},
		{name: "unwritable file", cred: &other, ops: ops(mem("f"), openattr(true)), want: nfs4.NFS4ERR_ACCESS},
		{name: "create", ops: ops(mem("f"), openattr(true), getattr(nfs4.FATTR4_TYPE))},
		{name: "of a directory", ops: ops(mem("d"), openattr(true))},
		{name: "of an attribute directory", ops: ops(mem("f"), openattr(false), openattr(false)), want: nfs4.NFS4ERR_INVAL},
		{name: "of an attribute directory 4.1", minor: 1, ops: ops(mem("f"), openattr(false), openattr(false)), want: nfs4.NFS4ERR_WRONG_TYPE},
		{name: "open a named attribute", minor: 1, ops: ops(mem("f"), openattr(false), open41("a", wr, 0, guarded()),
			writeOp(anonSid, 0, []byte("value")), readOp(anonSid, 0, 5))},
		{name: "no directory in it", ops: ops(mem("f"), openattr(false), mkdir("x")), want: nfs4.NFS4ERR_INVAL},
		{name: "no link into it", ops: ops(mem("f"), savefh(), openattr(false), linkOp("l")), want: nfs4.NFS4ERR_XDEV},
		{name: "no rename out of it", ops: ops(mem("f"), openattr(false), savefh(), mem(), renameOp("a", "a")), want: nfs4.NFS4ERR_XDEV},
	})
	full := mem("d", "x")
	ffs.MaxFiles = 1
	if res := d.call(me, 0, full, openattr(true)); res.Status != nfs4.NFS4ERR_NOSPC {
		t.Fatalf("OPENATTR on a full file system: %v", res.Status)
	}
	ffs.MaxFiles = 1 << 20

	res := d.call(me, 0, mem("f"), openattr(false), getfh(), getattr(nfs4.FATTR4_TYPE, nfs4.FATTR4_NAMED_ATTR),
		readdirOp(0, nfs4.Verifier4{}, 4096, 8192, nfs4.FATTR4_TYPE), lookup("a"), getattr(nfs4.FATTR4_TYPE, nfs4.FATTR4_SIZE),
		putfh(nil))
	if len(res.Resarray) < 7 {
		t.Fatalf("named attribute walk: %v", res.Status)
	}
	if ty, _ := nfs4.Get[nfs4.Fattr4Type](attrsOf(t, res.Resarray[3]), nfs4.FATTR4_TYPE); nfs4.NfsFtype4(ty) != nfs4.NF4ATTRDIR {
		t.Fatalf("attribute directory type %v", ty)
	}
	if v, _ := nfs4.Get[nfs4.Fattr4NamedAttr](attrsOf(t, res.Resarray[3]), nfs4.FATTR4_NAMED_ATTR); v {
		t.Fatal("an attribute directory with named attributes")
	}
	e := res.Resarray[4].Opreaddir.Resok4.Reply.Entries
	if e == nil || string(e.Name) != "a" || e.Nextentry != nil {
		t.Fatalf("attribute directory entries %+v", e)
	}
	a := attrsOf(t, res.Resarray[6])
	if ty, _ := nfs4.Get[nfs4.Fattr4Type](a, nfs4.FATTR4_TYPE); nfs4.NfsFtype4(ty) != nfs4.NF4NAMEDATTR {
		t.Fatalf("named attribute type %v", ty)
	}
	if size, _ := nfs4.Get[nfs4.Fattr4Size](a, nfs4.FATTR4_SIZE); size != 5 {
		t.Fatalf("named attribute size %d", size)
	}
	ad := res.Resarray[2].Opgetfh.Resok4.Object

	res = d.call(me, 0, putfh(ad), lookupp(), getfh())
	if res.Status != nfs4.NFS4_OK || !bytes.Equal(res.Resarray[2].Opgetfh.Resok4.Object, d.fhOf(me, "mem", "f")) {
		t.Fatalf("LOOKUPP of the attribute directory: %v", res.Status)
	}

	t.Run("named_attr", func(t *testing.T) {
		tests := []struct {
			name string
			fh   nfs4.NfsArgop4
			want bool
		}{
			{"with named attributes", mem("f"), true},
			{"empty attribute directory", mem("d"), false},
			{"no attribute directory", mem("l"), false},
			{"attribute directory", putfh(ad), false},
			{"file system without", putfh(d.fhOf(me, "plain")), false},
			{"pseudo file system", putroot(), false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				res := d.call(me, 0, tt.fh, getattr(nfs4.FATTR4_NAMED_ATTR))
				if res.Status != nfs4.NFS4_OK {
					t.Fatal(res.Status)
				}
				if v, _ := nfs4.Get[nfs4.Fattr4NamedAttr](attrsOf(t, res.Resarray[1]), nfs4.FATTR4_NAMED_ATTR); bool(v) != tt.want {
					t.Fatalf("named_attr %v", v)
				}
			})
		}
		t.Run("failing readdir", func(t *testing.T) {
			ffs.fail("ReadDir", syscall.EIO, 0)
			defer ffs.heal()
			res := d.call(me, 0, mem("f"), getattr(nfs4.FATTR4_NAMED_ATTR))
			if v, _ := nfs4.Get[nfs4.Fattr4NamedAttr](attrsOf(t, res.Resarray[1]), nfs4.FATTR4_NAMED_ATTR); v {
				t.Fatal("named_attr through a failing ReadDir")
			}
		})
	})

	t.Run("access", func(t *testing.T) {
		want := uint32(nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_MODIFY | nfs4.ACCESS4_DELETE)
		res := d.call(other, 0, putfh(ad), access(want))
		if res.Status != nfs4.NFS4_OK || uint32(res.Resarray[1].Opaccess.Resok4.Access) != nfs4.ACCESS4_READ|nfs4.ACCESS4_LOOKUP {
			t.Fatalf("ACCESS of another user to the attribute directory of a 644 file: %+v", res.Resarray[len(res.Resarray)-1])
		}
		if res := d.call(other, 0, putfh(ad), removeOp("a")); res.Status != nfs4.NFS4ERR_ACCESS {
			t.Fatalf("REMOVE by another user: %v", res.Status)
		}
		if res := d.call(me, 0, putfh(ad), removeOp("a")); res.Status != nfs4.NFS4_OK {
			t.Fatalf("REMOVE by the owner: %v", res.Status)
		}
	})
}
