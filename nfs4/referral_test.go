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
	"context"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
)

// entryAttrs returns the attributes of entry name of a READDIR reply.
func entryAttrs(t *testing.T, r nfs4.NfsResop4, name string) nfs4.Attrs {
	t.Helper()
	for e := r.Opreaddir.Resok4.Reply.Entries; e != nil; e = e.Nextentry {
		if string(e.Name) == name {
			a, err := nfs4.DecodeAttrs(&e.Attrs)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
	}
	t.Fatalf("no entry %q", name)
	return nil
}

func rdattr(a nfs4.Attrs) nfs4.Nfsstat4 {
	v, _ := nfs4.Get[nfs4.Fattr4RdattrError](a, nfs4.FATTR4_RDATTR_ERROR)
	return nfs4.Nfsstat4(v)
}

// TestReferralServer follows pynfs's FSLOC tests and knfsd's refer=: the
// referral is reached, then everything but the absent file system
// attributes is NFS4ERR_MOVED (RFC 8881 11.4.1).
func TestReferralServer(t *testing.T) {
	mem := memExport("/mem")
	tree(t, mem.FS)
	ref := memExport("/ref")
	ref.Refer = []export.Location{{Server: "b.example", Path: "/data"}, {Server: "c.example", Path: "/"}}
	nested := memExport("/mem/d")
	nested.Refer = []export.Location{{Server: "b.example", Path: "/d"}}
	d := newDirect(t, &nfs4.Server{}, table(t, mem, ref, nested))
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	toRef := ops(putroot(), lookup("ref"))
	with := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return append(ops(putroot(), lookup("ref")), o...) }
	runCases(t, d, nil, []opCase{
		{name: "lookup of the referral", ops: toRef},
		{name: "lookupp of the referral", ops: with(lookupp(), lookup("mem"))},
		{name: "getfh", ops: with(getfh()), want: nfs4.NFS4ERR_MOVED},
		{name: "lookup in it", ops: with(lookup("f")), want: nfs4.NFS4ERR_MOVED},
		{name: "readdir of it", ops: with(readdirOp(0, nfs4.Verifier4{}, 4096, 8192)), want: nfs4.NFS4ERR_MOVED},
		{name: "access", ops: with(access(nfs4.ACCESS4_READ)), want: nfs4.NFS4ERR_MOVED},
		{name: "FSLOC4a getattr", ops: with(getattr(nfs4.FATTR4_SIZE, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_FSID)), want: nfs4.NFS4ERR_MOVED},
		{name: "FSLOC5a getattr with rdattr_error", ops: with(getattr(nfs4.FATTR4_SIZE, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FSID)), want: nfs4.NFS4ERR_MOVED},
		{name: "FSLOC6a getattr of absent attributes", ops: with(getattr(nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FSID, nfs4.FATTR4_MOUNTED_ON_FILEID))},
		{name: "FSLOC4b readdir", ops: ops(putroot(), readdirOp(0, nfs4.Verifier4{}, 4096, 8192, nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID)), want: nfs4.NFS4ERR_MOVED},
		{name: "nested referral", ops: ops(putroot(), lookup("mem"), lookup("d"), getfh()), want: nfs4.NFS4ERR_MOVED},
		{name: "nested readdir", ops: ops(putroot(), lookup("mem"), readdirOp(0, nfs4.Verifier4{}, 4096, 8192, nfs4.FATTR4_SIZE)), want: nfs4.NFS4ERR_MOVED},
	})

	locs := nfs4.Fattr4FsLocations{FsRoot: nfs4.Pathname4{nfs4.Component4("ref")}, Locations: []nfs4.FsLocation4{
		{Server: []nfs4.Utf8strCis{nfs4.Utf8strCis([]byte("b.example"))}, Rootpath: nfs4.Pathname4{nfs4.Component4("data")}},
		{Server: []nfs4.Utf8strCis{nfs4.Utf8strCis([]byte("c.example"))}},
	}}
	t.Run("getattr", func(t *testing.T) {
		tests := []struct {
			name   string
			minor  uint32
			bits   []uint32
			want   []uint32
			rdattr nfs4.Nfsstat4
		}{
			{"FSLOC7a with rdattr_error", 0, []uint32{nfs4.FATTR4_SIZE, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FSID, nfs4.FATTR4_FS_LOCATIONS},
				[]uint32{nfs4.FATTR4_FSID, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FS_LOCATIONS}, nfs4.NFS4ERR_MOVED},
			{"FSLOC8a without", 0, []uint32{nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID, nfs4.FATTR4_FS_LOCATIONS},
				[]uint32{nfs4.FATTR4_FSID, nfs4.FATTR4_FS_LOCATIONS}, 0},
			{"only absent attributes", 0, []uint32{nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FS_LOCATIONS, nfs4.FATTR4_MOUNTED_ON_FILEID},
				[]uint32{nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FS_LOCATIONS, nfs4.FATTR4_MOUNTED_ON_FILEID}, nfs4.NFS4_OK},
			{"fs_locations_info in 4.1", 1, []uint32{nfs4.FATTR4_TYPE, nfs4.FATTR4_FS_LOCATIONS_INFO},
				[]uint32{nfs4.FATTR4_FS_LOCATIONS_INFO}, 0},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var res *nfs4.COMPOUND4res
				if tt.minor == 0 {
					res = d.call(me, 0, putroot(), lookup("ref"), getattr(tt.bits...))
				} else {
					res = d.session(me, "fsli", tt.minor, defChan).ready().run(putroot(), lookup("ref"), getattr(tt.bits...))
					res.Resarray = res.Resarray[1:]
				}
				if res.Status != nfs4.NFS4_OK {
					t.Fatal(res.Status)
				}
				a := attrsOf(t, res.Resarray[2])
				var got []uint32
				for _, n := range nfs4.Bitmap(tt.bits...).Bits() {
					if _, ok := a[n]; ok {
						got = append(got, n)
					}
				}
				if !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("attributes %v, want %v", got, tt.want)
				}
				if rdattr(a) != tt.rdattr {
					t.Fatalf("rdattr_error %v", rdattr(a))
				}
				if v, ok := nfs4.Get[nfs4.Fattr4FsLocations](a, nfs4.FATTR4_FS_LOCATIONS); ok && fmt.Sprintf("%s", v) != fmt.Sprintf("%s", locs) {
					t.Fatalf("fs_locations %+v", v)
				}
				if v, ok := nfs4.Get[nfs4.Fattr4FsLocationsInfo](a, nfs4.FATTR4_FS_LOCATIONS_INFO); ok {
					item := v.FliItems[1]
					if len(v.FliItems) != 2 || string(item.FliEntries[0].FlsServer) != "c.example" || item.FliEntries[0].FlsCurrency != -1 || len(v.FliFsRoot) != 1 {
						t.Fatalf("fs_locations_info %+v", v)
					}
				}
			})
		}
	})

	t.Run("fsid", func(t *testing.T) {
		res := d.call(me, 0, putroot(), lookup("ref"), getattr(nfs4.FATTR4_FSID), putroot(), lookup("mem"), getattr(nfs4.FATTR4_FSID))
		r, _ := nfs4.Get[nfs4.Fattr4Fsid](attrsOf(t, res.Resarray[2]), nfs4.FATTR4_FSID)
		m, _ := nfs4.Get[nfs4.Fattr4Fsid](attrsOf(t, res.Resarray[5]), nfs4.FATTR4_FSID)
		if r == m {
			t.Fatalf("the referral shares fsid %v with /mem", r)
		}
	})

	t.Run("no locations elsewhere", func(t *testing.T) {
		res := d.call(me, 0, putroot(), lookup("mem"), getattr(nfs4.FATTR4_FS_LOCATIONS))
		if v, _ := nfs4.Get[nfs4.Fattr4FsLocations](attrsOf(t, res.Resarray[2]), nfs4.FATTR4_FS_LOCATIONS); len(v.Locations) != 0 {
			t.Fatalf("fs_locations of /mem %+v", v)
		}
	})

	t.Run("readdir", func(t *testing.T) {
		tests := []struct {
			name string
			dir  []nfs4.NfsArgop4
			ent  string
			bits []uint32
			n    int
		}{
			{"FSLOC5b rdattr_error", ops(putroot()), "ref", []uint32{nfs4.FATTR4_SIZE, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FSID}, 2},
			{"FSLOC6b absent attributes", ops(putroot()), "ref", []uint32{nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FSID, nfs4.FATTR4_MOUNTED_ON_FILEID}, 3},
			{"FSLOC7b both", ops(putroot()), "ref", []uint32{nfs4.FATTR4_SIZE, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FSID, nfs4.FATTR4_FS_LOCATIONS}, 3},
			{"FSLOC8b fs_locations", ops(putroot()), "ref", []uint32{nfs4.FATTR4_SIZE, nfs4.FATTR4_FSID, nfs4.FATTR4_FS_LOCATIONS}, 2},
			{"nested", ops(putroot(), lookup("mem")), "d", []uint32{nfs4.FATTR4_SIZE, nfs4.FATTR4_RDATTR_ERROR, nfs4.FATTR4_FS_LOCATIONS}, 2},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				res := d.call(me, 0, append(tt.dir, readdirOp(0, nfs4.Verifier4{}, 4096, 8192, tt.bits...))...)
				if res.Status != nfs4.NFS4_OK {
					t.Fatal(res.Status)
				}
				a := entryAttrs(t, res.Resarray[len(tt.dir)], tt.ent)
				if len(a) != tt.n {
					t.Fatalf("%d attributes %v, want %d", len(a), a, tt.n)
				}
				if _, ok := a[nfs4.FATTR4_RDATTR_ERROR]; ok && rdattr(a) != nfs4.NFS4ERR_MOVED && tt.n != 3 {
					t.Fatalf("rdattr_error %v", rdattr(a))
				}
			})
		}
	})
}

// referralServer serves exps on a port it returns, after fix has set
// their referrals from that port.
func referralServer(t *testing.T, fix func(port int), exps ...*export.Export) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	fix(port)
	s := rpc.NewServer()
	(&nfs4.Server{Exports: table(t, exps...)}).Register(s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	t.Cleanup(func() {
		_ = s.Close()
		_ = l.Close() // in case Close ran before Serve took it
		<-done
	})
	return port
}

func TestReferralClient(t *testing.T) {
	ctx := context.Background()
	b := serve(t, &nfs4.Server{})
	bAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(b))
	{
		f := mount(t, target{host: "127.0.0.1", port: b, export: "/mem"}, 0)
		if err := f.MkdirAll(ctx, "sub/dir", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := f.WriteFile(ctx, "sub/dir/f", []byte("on b"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().(*net.TCPAddr).Port // refuses connections once closed
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	ref, loop, bad, mem := memExport("/ref"), memExport("/loop"), memExport("/bad"), memExport("/mem")
	nested := memExport("/mem/n")
	if _, _, err := mem.FS.Mkdir(ctx, mem.FS.Root(), "n", &vfs.SetAttr{}); err != nil {
		t.Fatal(err)
	}
	a := referralServer(t, func(port int) {
		self := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		ref.Refer = []export.Location{{Server: "127.0.0.1:" + strconv.Itoa(dead), Path: "/mem"}, {Server: bAddr, Path: "/mem/sub"}}
		loop.Refer = []export.Location{{Server: self, Path: "/loop"}}
		bad.Refer = []export.Location{{Server: "127.0.0.1:port", Path: "/"}}
		nested.Refer = []export.Location{{Server: self, Path: "/ref/dir"}}
	}, ref, loop, bad, mem, nested)

	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			f, err := nfs4.Mount(ctx, "127.0.0.1", "/ref/dir", &nfs4.Options{Port: a, Minor: m.minor})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := f.ReadFile(ctx, "f"); err != nil || string(got) != "on b" {
				t.Fatalf("ReadFile through the referral %q, %v", got, err)
			}
			if err := f.Close(ctx); err != nil {
				t.Fatal(err)
			}

			c, err := nfs4.Dial(ctx, "127.0.0.1", &nfs4.Options{Port: a, Minor: m.minor})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			locs, err := c.Locations(ctx, "/ref")
			want := []nfs4.Location{{Server: "127.0.0.1:" + strconv.Itoa(dead), Path: "/mem"}, {Server: bAddr, Path: "/mem/sub"}}
			if err != nil || !reflect.DeepEqual(locs, want) {
				t.Fatalf("Locations = %v, %v", locs, err)
			}
			if locs, err := c.Locations(ctx, "/mem"); err != nil || locs != nil {
				t.Fatalf("Locations of an export = %v, %v", locs, err)
			}
			if _, err := c.Locations(ctx, "/nope"); nfs4.StatusOf(err) != nfs4.NFS4ERR_NOENT {
				t.Fatalf("Locations of nothing: %v", err)
			}
			g, err := c.Open(ctx, "/ref")
			if err != nil {
				t.Fatal(err)
			}
			if g.Client == c {
				t.Fatal("Open stayed on the referring server")
			}
			if got, _ := g.ReadFile(ctx, "dir/f"); string(got) != "on b" {
				t.Fatalf("ReadFile %q", got)
			}
			if err := g.Close(ctx); err != nil {
				t.Fatal(err)
			}
			// /mem/n refers to /ref/dir, itself a referral.
			g, err = c.Open(ctx, "/mem/n")
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := g.ReadFile(ctx, "f"); string(got) != "on b" {
				t.Fatalf("ReadFile after two referrals %q", got)
			}
			if err := g.Close(ctx); err != nil {
				t.Fatal(err)
			}

			errs := []struct {
				name, path string
				want       nfs4.Nfsstat4
			}{
				{"loop", "/loop", nfs4.NFS4ERR_MOVED},
				{"bad port", "/bad", 0},
			}
			for _, tc := range errs {
				t.Run(tc.name, func(t *testing.T) {
					_, err := c.Open(ctx, tc.path)
					if err == nil || nfs4.StatusOf(err) != tc.want {
						t.Fatalf("Open %s: %v", tc.path, err)
					}
				})
			}
		})
	}
}
