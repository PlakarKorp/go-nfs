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
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// unit is the stripe unit of the pNFS labs.
const unit = 4096

// pnfsLab is a cbLab whose /mem export stripes over two data servers
// sharing its file system; /plain has none, /ro is /mem read-only and
// the /bad exports have the data servers given.
type pnfsLab struct {
	*cbLab
	ds   []string
	stop []func()
}

func newPNFSLab(t *testing.T, srv *nfs4.Server, bad ...string) *pnfsLab {
	t.Helper()
	ffs := newFaultFS()
	l := &pnfsLab{}
	for range 2 {
		port, stop := serveTab(t, &nfs4.Server{DataServer: true}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}), "127.0.0.1:0")
		l.ds = append(l.ds, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		l.stop = append(l.stop, stop)
	}
	exps := []*export.Export{
		{Path: "/mem", FS: ffs, Squash: export.SquashNone, DataServers: l.ds, StripeUnit: unit},
		{Path: "/plain", FS: ffs, Squash: export.SquashNone},
		{Path: "/ro", FS: ffs, Squash: export.SquashNone, ReadOnly: true, DataServers: l.ds},
	}
	for i, ds := range bad {
		exps = append(exps, &export.Export{Path: fmt.Sprintf("/bad%d", i), FS: ffs, Squash: export.SquashNone, DataServers: []string{ds}})
	}
	l.cbLab = newCBLabOf(t, srv, exps...)
	return l
}

// open opens name of /mem with access for h, creating it, and returns
// its handle and open stateid.
func (l *pnfsLab) open(h *holder, name string, access uint32) ([]byte, nfs4.Stateid4) {
	h.t.Helper()
	res := h.run(putfh(l.fhOf(me, "mem")), open41(name, access, 0, createWith(nfs4.UNCHECKED4, nil)), getfh())
	if res.Status != nfs4.NFS4_OK {
		h.t.Fatalf("OPEN %s: %v", name, res.Status)
	}
	return res.Resarray[2].Opgetfh.Resok4.Object, res.Resarray[1].Opopen.Resok4.Stateid
}

// layout gets a layout of fh for mode, and returns its stateid.
func (h *holder) layout(fh []byte, mode nfs4.Layoutiomode4, sid nfs4.Stateid4) nfs4.Stateid4 {
	h.t.Helper()
	res := h.run(putfh(fh), layoutGet(mode, sid))
	if res.Status != nfs4.NFS4_OK {
		h.t.Fatalf("LAYOUTGET: %v", res.Status)
	}
	return res.Resarray[1].Oplayoutget.LogrResok4.LogrStateid
}

func layoutGet(mode nfs4.Layoutiomode4, sid nfs4.Stateid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LAYOUTGET, Oplayoutget: &nfs4.LAYOUTGET4args{LogaLayoutType: nfs4.LAYOUT4_NFSV4_1_FILES,
		LogaIomode: mode, LogaLength: nfs4.NFS4_UINT64_MAX, LogaStateid: sid, LogaMaxcount: 4096}}
}

// layoutGetWith is layoutGet changed by fn.
func layoutGetWith(mode nfs4.Layoutiomode4, sid nfs4.Stateid4, fn func(*nfs4.LAYOUTGET4args)) nfs4.NfsArgop4 {
	op := layoutGet(mode, sid)
	fn(op.Oplayoutget)
	return op
}

func layoutReturn(mode nfs4.Layoutiomode4, r nfs4.Layoutreturn4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LAYOUTRETURN, Oplayoutreturn: &nfs4.LAYOUTRETURN4args{
		LoraLayoutType: nfs4.LAYOUT4_NFSV4_1_FILES, LoraIomode: mode, LoraLayoutreturn: r}}
}

func returnFile(sid nfs4.Stateid4, off, length uint64) nfs4.Layoutreturn4 {
	return nfs4.Layoutreturn4{LrReturntype: nfs4.LAYOUTRETURN4_FILE, LrLayout: &nfs4.LayoutreturnFile4{
		LrfOffset: nfs4.Offset4(off), LrfLength: nfs4.Length4(length), LrfStateid: sid}}
}

// layoutCommit commits writes up to last, none if negative.
func layoutCommit(sid nfs4.Stateid4, last int64) nfs4.NfsArgop4 {
	a := &nfs4.LAYOUTCOMMIT4args{LocaLength: nfs4.NFS4_UINT64_MAX, LocaStateid: sid,
		LocaLayoutupdate: nfs4.Layoutupdate4{LouType: nfs4.LAYOUT4_NFSV4_1_FILES}}
	if last >= 0 {
		a.LocaLastWriteOffset = nfs4.Newoffset4{NoNewoffset: true, NoOffset: nfs4.Offset4(last)}
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_LAYOUTCOMMIT, Oplayoutcommit: a}
}

func deviceList(typ nfs4.Layouttype4, cookie uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GETDEVICELIST, Opgetdevicelist: &nfs4.GETDEVICELIST4args{
		GdlaLayoutType: typ, GdlaMaxdevices: 16, GdlaCookie: nfs4.NfsCookie4(cookie)}}
}

func deviceInfo(id nfs4.Deviceid4, typ nfs4.Layouttype4, max uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GETDEVICEINFO, Opgetdeviceinfo: &nfs4.GETDEVICEINFO4args{
		GdiaDeviceId: id, GdiaLayoutType: typ, GdiaMaxcount: nfs4.Count4(max)}}
}

// device returns the device of export exp.
func (l *pnfsLab) device(h *holder, exp string) nfs4.Deviceid4 {
	h.t.Helper()
	res := h.run(putfh(l.fhOf(me, exp)), deviceList(nfs4.LAYOUT4_NFSV4_1_FILES, 0))
	if res.Status != nfs4.NFS4_OK || len(res.Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList) != 1 {
		h.t.Fatalf("GETDEVICELIST of %s: %v", exp, res.Status)
	}
	return res.Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList[0]
}

func decode(t *testing.T, b []byte, v xdr.Unmarshaler) {
	t.Helper()
	if err := xdr.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// TestPNFS: a client doing its I/O on the data servers of a files
// layout, and giving the layout back when recalled (RFC 8881 12, 13).
func TestPNFS(t *testing.T) {
	ctx := context.Background()
	l := newPNFSLab(t, &nfs4.Server{})
	plain, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: l.port, Minor: 1, NoLayouts: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close(ctx) }()
	data := bytes.Repeat([]byte("0123456789abcdef"), 5*unit/16+3)
	for _, m := range minors[1:] {
		t.Run(m.name, func(t *testing.T) {
			name := "f" + m.name
			a, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: l.port, Minor: m.minor, Unstable: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = a.Close(ctx) }()
			if err := a.WriteFile(ctx, name, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := plain.ReadFile(ctx, name); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("written through the data servers: %d bytes, %v", len(got), err)
			}
			if got, err := a.ReadFile(ctx, name); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("read through the data servers: %d bytes, %v", len(got), err)
			}
			// Six stripes, written then read.
			if st := a.Client.Stats(); st.LayoutIO < 12 || st.LayoutFallbacks != 0 {
				t.Fatalf("stats %+v", st)
			}

			rw, err := a.OpenFile(ctx, name, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			io := a.Client.Stats().LayoutIO
			for range 2 { // the second reuses the layout
				if _, err := rw.ReadAt(make([]byte, 1), 0); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := rw.WriteAt(data[:10], 0); err != nil { // a read-write layout now
				t.Fatal(err)
			}
			if err := rw.Close(); err != nil {
				t.Fatal(err)
			}
			if got := a.Client.Stats().LayoutIO; got != io+3 {
				t.Fatalf("%d I/Os on the data servers, want %d", got-io, 3)
			}

			cctx, cancel := context.WithCancel(ctx)
			c, err := a.Open(cctx, name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.ReadAt(make([]byte, 1), 0); err != nil {
				t.Fatal(err)
			}
			cancel()
			if _, err := c.ReadAt(make([]byte, 1), 0); !errors.Is(err, context.Canceled) {
				t.Fatalf("read once cancelled: %v", err)
			}
			_ = c.Close() // cancelled

			f, err := a.Open(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.ReadAt(make([]byte, 1), 0); err != nil {
				t.Fatal(err)
			}
			recalls := a.Client.Stats().Recalls
			if err := plain.Truncate(ctx, name, unit); err != nil {
				t.Fatal(err)
			}
			if got := a.Client.Stats().Recalls; got != recalls+1 {
				t.Fatalf("%d recalls, want %d", got, recalls+1)
			}
			buf := make([]byte, len(data))
			if n, _ := f.ReadAt(buf, 0); n != unit || !bytes.Equal(buf[:n], data[:unit]) {
				t.Fatalf("after the truncation: %d bytes", n)
			}
		})
	}
	t.Run("4.0", func(t *testing.T) {
		a := mount(t, target{host: "127.0.0.1", port: l.port, export: "/mem"}, nfs4.MinorV40)
		if got, err := a.ReadFile(ctx, "f4.1"); err != nil || len(got) != unit || a.Client.Stats().LayoutIO != 0 {
			t.Fatalf("%d bytes, %v, %+v", len(got), err, a.Client.Stats())
		}
	})
	t.Run("no layouts", func(t *testing.T) {
		for _, f := range []*nfs4.FS{plain, mountExport(t, l.port, "/plain")} {
			if err := f.WriteFile(ctx, "n", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := f.ReadFile(ctx, "n"); err != nil || !bytes.Equal(got, data) || f.Client.Stats().LayoutIO != 0 {
				t.Fatalf("%d bytes, %v, %+v", len(got), err, f.Client.Stats())
			}
		}
	})
	t.Run("data server gone", func(t *testing.T) {
		a := mountExport(t, l.port, "/mem")
		if err := a.WriteFile(ctx, "g", data, 0o644); err != nil {
			t.Fatal(err)
		}
		l.stop[1]()
		for range 2 {
			if got, err := a.ReadFile(ctx, "g"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("%d bytes, %v", len(got), err)
			}
		}
		if st := a.Client.Stats(); st.LayoutFallbacks < 2 {
			t.Fatalf("stats %+v", st)
		}
	})
}

func mountExport(t *testing.T, port int, exp string) *nfs4.FS {
	t.Helper()
	return mount(t, target{host: "127.0.0.1", port: port, export: exp}, 1)
}

// TestLayoutGet: what LAYOUTGET grants, RFC 8881 18.43.
func TestLayoutGet(t *testing.T) {
	l := newPNFSLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	f, fsid := l.open(h, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	g, gsid := l.open(h, "g", nfs4.OPEN4_SHARE_ACCESS_READ)
	res := h.run(putfh(g), lockNew(nfs4.READ_LT, gsid, 0, h.cl, "lo", 0, 1))
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("LOCK: %v", res.Status)
	}
	lsid := res.Resarray[1].Oplock.Resok4.LockStateid
	read, rw := nfs4.LAYOUTIOMODE4_READ, nfs4.LAYOUTIOMODE4_RW
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"no file handle", []nfs4.NfsArgop4{layoutGet(read, fsid)}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"pseudo file system", []nfs4.NfsArgop4{putroot(), layoutGet(read, fsid)}, nfs4.NFS4ERR_LAYOUTUNAVAILABLE},
		{"no data servers", []nfs4.NfsArgop4{putfh(l.fhOf(me, "plain", "f")), layoutGet(read, fsid)}, nfs4.NFS4ERR_LAYOUTUNAVAILABLE},
		{"layout type", []nfs4.NfsArgop4{putfh(f), layoutGetWith(read, fsid, func(a *nfs4.LAYOUTGET4args) {
			a.LogaLayoutType = nfs4.LAYOUT4_BLOCK_VOLUME
		})}, nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE},
		{"iomode", []nfs4.NfsArgop4{putfh(f), layoutGet(nfs4.LAYOUTIOMODE4_ANY, fsid)}, nfs4.NFS4ERR_BADIOMODE},
		{"length below minlength", []nfs4.NfsArgop4{putfh(f), layoutGetWith(read, fsid, func(a *nfs4.LAYOUTGET4args) {
			a.LogaLength, a.LogaMinlength = 10, 20
		})}, nfs4.NFS4ERR_INVAL},
		{"past the largest offset", []nfs4.NfsArgop4{putfh(f), layoutGetWith(read, fsid, func(a *nfs4.LAYOUTGET4args) {
			a.LogaOffset, a.LogaMinlength = nfs4.NFS4_UINT64_MAX-5, 10
		})}, nfs4.NFS4ERR_INVAL},
		{"directory", []nfs4.NfsArgop4{putfh(l.fhOf(me, "mem")), layoutGet(read, fsid)}, nfs4.NFS4ERR_ISDIR},
		{"read-only export", []nfs4.NfsArgop4{putfh(l.fhOf(me, "ro", "f")), layoutGet(rw, fsid)}, nfs4.NFS4ERR_ROFS},
		{"maxcount", []nfs4.NfsArgop4{putfh(f), layoutGetWith(read, fsid, func(a *nfs4.LAYOUTGET4args) { a.LogaMaxcount = 10 })}, nfs4.NFS4ERR_TOOSMALL},
		{"unknown stateid", []nfs4.NfsArgop4{putfh(f), layoutGet(read, nfs4.Stateid4{Seqid: 1, Other: [12]byte{9}})}, nfs4.NFS4ERR_BAD_STATEID},
		{"stateid of another file", []nfs4.NfsArgop4{putfh(f), layoutGet(read, gsid)}, nfs4.NFS4ERR_BAD_STATEID},
		{"read-only open", []nfs4.NfsArgop4{putfh(g), layoutGet(rw, gsid)}, nfs4.NFS4ERR_OPENMODE},
		{"lock of a read-only open", []nfs4.NfsArgop4{putfh(g), layoutGet(rw, lsid)}, nfs4.NFS4ERR_OPENMODE},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if res := h.run(tc.ops...); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	t.Run("attributes failing", func(t *testing.T) {
		l.ffs.fail("GetAttr", syscall.EIO, 0)
		defer l.ffs.heal()
		if res := h.run(putfh(f), layoutGet(read, fsid)); res.Status != nfs4.NFS4ERR_IO {
			t.Fatalf("got %v", res.Status)
		}
	})

	res = h.run(putfh(f), layoutGet(read, fsid))
	if res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	ok := res.Resarray[1].Oplayoutget.LogrResok4
	if ok.LogrStateid.Seqid != 1 || len(ok.LogrLayout) != 1 || ok.LogrReturnOnClose {
		t.Fatalf("got %+v", ok)
	}
	lo := ok.LogrLayout[0]
	var fl nfs4.Nfsv41FileLayout4
	decode(t, lo.LoContent.LocBody, &fl)
	if lo.LoOffset != 0 || lo.LoLength != nfs4.NFS4_UINT64_MAX || lo.LoIomode != read || fl.NflUtil != unit ||
		len(fl.NflFhList) != 1 || !bytes.Equal(fl.NflFhList[0], f) || fl.NflDeviceid != l.device(h, "mem") {
		t.Fatalf("layout %+v %+v", lo, fl)
	}
	sid := ok.LogrStateid
	steps := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
		seq  nfs4.Uint32T
	}{
		{"open stateid again", []nfs4.NfsArgop4{putfh(f), layoutGet(rw, fsid)}, nfs4.NFS4_OK, 2},
		{"layout stateid", []nfs4.NfsArgop4{putfh(f), layoutGet(read, nfs4.Stateid4{Seqid: 2, Other: sid.Other})}, nfs4.NFS4_OK, 3},
		// RFC 8881 12.5.3: LAYOUTGETs go in parallel, with older seqids.
		{"old layout stateid", []nfs4.NfsArgop4{putfh(f), layoutGet(read, sid)}, nfs4.NFS4_OK, 4},
		{"layout of another file", []nfs4.NfsArgop4{putfh(g), layoutGet(read, nfs4.Stateid4{Other: sid.Other})}, nfs4.NFS4ERR_BAD_STATEID, 0},
	}
	for _, s := range steps {
		res := h.run(s.ops...)
		if res.Status != s.want {
			t.Fatalf("%s: got %v, want %v", s.name, res.Status, s.want)
		}
		if s.want == nfs4.NFS4_OK && res.Resarray[1].Oplayoutget.LogrResok4.LogrStateid != (nfs4.Stateid4{Seqid: s.seq, Other: sid.Other}) {
			t.Fatalf("%s: stateid %+v", s.name, res.Resarray[1].Oplayoutget.LogrResok4.LogrStateid)
		}
	}
	// RFC 8881 18.38.3: a layout is returned, not freed.
	if res := h.run(testStateid(sid), freeStateidOp(nfs4.Stateid4{Other: sid.Other})); res.Status != nfs4.NFS4ERR_LOCKS_HELD ||
		res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0] != nfs4.NFS4ERR_OLD_STATEID {
		t.Fatalf("TEST_STATEID, FREE_STATEID: %v", res.Status)
	}
}

// TestLayoutReturn: what LAYOUTRETURN gives back, RFC 8881 18.44.
func TestLayoutReturn(t *testing.T) {
	l := newPNFSLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	f, fsid := l.open(h, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	g, gsid := l.open(h, "g", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	read, rw, all := nfs4.LAYOUTIOMODE4_READ, nfs4.LAYOUTIOMODE4_RW, nfs4.LAYOUTIOMODE4_ANY
	h.layout(f, read, fsid)
	sid := h.layout(f, rw, fsid)
	withArgs := func(fn func(*nfs4.LAYOUTRETURN4args)) nfs4.NfsArgop4 {
		op := layoutReturn(all, returnFile(sid, 0, nfs4.NFS4_UINT64_MAX))
		fn(op.Oplayoutreturn)
		return op
	}
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"iomode", []nfs4.NfsArgop4{putfh(f), withArgs(func(a *nfs4.LAYOUTRETURN4args) { a.LoraIomode = 0 })}, nfs4.NFS4ERR_INVAL},
		{"reclaim", []nfs4.NfsArgop4{putfh(f), withArgs(func(a *nfs4.LAYOUTRETURN4args) { a.LoraReclaim = true })}, nfs4.NFS4ERR_NO_GRACE},
		{"layout type", []nfs4.NfsArgop4{putfh(f), withArgs(func(a *nfs4.LAYOUTRETURN4args) {
			a.LoraLayoutType = nfs4.LAYOUT4_BLOCK_VOLUME
		})}, nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE},
		{"no file handle", []nfs4.NfsArgop4{layoutReturn(all, returnFile(sid, 0, 1))}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"no file handle for the fsid", []nfs4.NfsArgop4{layoutReturn(all, nfs4.Layoutreturn4{LrReturntype: nfs4.LAYOUTRETURN4_FSID})}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"unknown stateid", []nfs4.NfsArgop4{putfh(f), layoutReturn(all, returnFile(gsid, 0, 1))}, nfs4.NFS4ERR_BAD_STATEID},
		{"another file", []nfs4.NfsArgop4{putfh(g), layoutReturn(all, returnFile(sid, 0, 1))}, nfs4.NFS4ERR_BAD_STATEID},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if res := h.run(tc.ops...); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}

	steps := []struct {
		name string
		mode nfs4.Layoutiomode4
		off  uint64
		n    uint64
		// left is whether the layout stays.
		left bool
	}{
		{"part of it", all, 0, 100, true},
		{"read", read, 0, nfs4.NFS4_UINT64_MAX, true},
		{"read again", read, 0, nfs4.NFS4_UINT64_MAX, true},
		{"read-write", rw, 0, nfs4.NFS4_UINT64_MAX, false},
	}
	for _, s := range steps {
		res := h.run(putfh(f), layoutReturn(s.mode, returnFile(nfs4.Stateid4{Other: sid.Other}, s.off, s.n)))
		if res.Status != nfs4.NFS4_OK || res.Resarray[1].Oplayoutreturn.LorrStateid.LrsPresent != s.left {
			t.Fatalf("%s: %v %+v", s.name, res.Status, res.Resarray[1].Oplayoutreturn.LorrStateid)
		}
	}
	if res := h.run(testStateid(sid)); res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0] != nfs4.NFS4ERR_BAD_STATEID {
		t.Fatal("returned layout still valid")
	}

	for _, r := range []struct {
		name string
		fh   []byte
		typ  nfs4.LayoutreturnType4
		gone bool
	}{
		{"another file system", l.fhOf(me, "plain"), nfs4.LAYOUTRETURN4_FSID, false},
		{"its file system", l.fhOf(me, "mem"), nfs4.LAYOUTRETURN4_FSID, true},
		{"all", nil, nfs4.LAYOUTRETURN4_ALL, true},
	} {
		fl, gl := h.layout(f, read, fsid), h.layout(g, rw, gsid)
		ops := []nfs4.NfsArgop4{layoutReturn(all, nfs4.Layoutreturn4{LrReturntype: r.typ})}
		if r.fh != nil {
			ops = append([]nfs4.NfsArgop4{putfh(r.fh)}, ops...)
		}
		if res := h.run(ops...); res.Status != nfs4.NFS4_OK {
			t.Fatalf("%s: %v", r.name, res.Status)
		}
		want := nfs4.Nfsstat4(nfs4.NFS4_OK)
		if r.gone {
			want = nfs4.NFS4ERR_BAD_STATEID
		}
		res := h.run(testStateid(nfs4.Stateid4{Other: fl.Other}, nfs4.Stateid4{Other: gl.Other}))
		if codes := res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes; codes[0] != want || codes[1] != want {
			t.Fatalf("%s: %v, want %v", r.name, codes, want)
		}
	}
}

// TestLayoutCommit: LAYOUTCOMMIT growing the file, RFC 8881 18.42.
func TestLayoutCommit(t *testing.T) {
	l := newPNFSLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	f, fsid := l.open(h, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	g, gsid := l.open(h, "g", nfs4.OPEN4_SHARE_ACCESS_READ)
	sid := h.layout(f, nfs4.LAYOUTIOMODE4_RW, fsid)
	gl := h.layout(g, nfs4.LAYOUTIOMODE4_READ, gsid)
	reclaim := layoutCommit(sid, 0)
	reclaim.Oplayoutcommit.LocaReclaim = true
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
		// size is the new size reported, 0 for none.
		size uint64
	}{
		{"reclaim", []nfs4.NfsArgop4{putfh(f), reclaim}, nfs4.NFS4ERR_NO_GRACE, 0},
		{"pseudo file system", []nfs4.NfsArgop4{putroot(), layoutCommit(sid, 0)}, nfs4.NFS4ERR_LAYOUTUNAVAILABLE, 0},
		{"unknown stateid", []nfs4.NfsArgop4{putfh(f), layoutCommit(fsid, 0)}, nfs4.NFS4ERR_BAD_STATEID, 0},
		{"another file", []nfs4.NfsArgop4{putfh(g), layoutCommit(sid, 0)}, nfs4.NFS4ERR_BAD_STATEID, 0},
		{"read layout", []nfs4.NfsArgop4{putfh(g), layoutCommit(gl, 0)}, nfs4.NFS4ERR_BADIOMODE, 0},
		{"growing", []nfs4.NfsArgop4{putfh(f), layoutCommit(sid, 9999)}, nfs4.NFS4_OK, 10000},
		{"within", []nfs4.NfsArgop4{putfh(f), layoutCommit(sid, 99)}, nfs4.NFS4_OK, 0},
		{"no new offset", []nfs4.NfsArgop4{putfh(f), layoutCommit(sid, -1)}, nfs4.NFS4_OK, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := h.run(tc.ops...)
			if res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
			if tc.want != nfs4.NFS4_OK {
				return
			}
			ns := res.Resarray[1].Oplayoutcommit.LocrResok4.LocrNewsize
			if ns.NsSizechanged != (tc.size != 0) || uint64(ns.NsSize) != tc.size {
				t.Fatalf("new size %+v, want %d", ns, tc.size)
			}
		})
	}
	if size, _ := nfs4.Get[nfs4.Fattr4Size](attrsOf(t, h.run(putfh(f), getattr(nfs4.FATTR4_SIZE)).Resarray[1]), nfs4.FATTR4_SIZE); size != 10000 {
		t.Fatalf("size %d", size)
	}
	for _, op := range []string{"GetAttr", "SetAttr"} {
		t.Run(op+" failing", func(t *testing.T) {
			l.ffs.fail(op, syscall.EIO, 0)
			defer l.ffs.heal()
			if res := h.run(putfh(f), layoutCommit(sid, 19999)); res.Status != nfs4.NFS4ERR_IO {
				t.Fatalf("got %v", res.Status)
			}
		})
	}
}

// TestDevices: GETDEVICELIST and GETDEVICEINFO, RFC 8881 18.40, 18.41.
func TestDevices(t *testing.T) {
	l := newPNFSLab(t, &nfs4.Server{}, "[::1]:2050", "localhost:2051", "noport", "127.0.0.1:nfs", "bad host!:1")
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	files := nfs4.Layouttype4(nfs4.LAYOUT4_NFSV4_1_FILES)
	lists := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
		n    int
	}{
		{"no file handle", []nfs4.NfsArgop4{deviceList(files, 0)}, nfs4.NFS4ERR_NOFILEHANDLE, 0},
		{"pseudo file system", []nfs4.NfsArgop4{putroot(), deviceList(files, 0)}, nfs4.NFS4ERR_NOTSUPP, 0},
		{"layout type", []nfs4.NfsArgop4{putfh(l.fhOf(me, "mem")), deviceList(nfs4.LAYOUT4_OSD2_OBJECTS, 0)}, nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE, 0},
		{"cookie", []nfs4.NfsArgop4{putfh(l.fhOf(me, "mem")), deviceList(files, 2)}, nfs4.NFS4ERR_BAD_COOKIE, 0},
		{"first", []nfs4.NfsArgop4{putfh(l.fhOf(me, "mem")), deviceList(files, 0)}, nfs4.NFS4_OK, 1},
		{"next", []nfs4.NfsArgop4{putfh(l.fhOf(me, "mem")), deviceList(files, 1)}, nfs4.NFS4_OK, 0},
		{"no data servers", []nfs4.NfsArgop4{putfh(l.fhOf(me, "plain")), deviceList(files, 0)}, nfs4.NFS4_OK, 0},
	}
	for _, tc := range lists {
		t.Run(tc.name, func(t *testing.T) {
			res := h.run(tc.ops...)
			if res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
			if ok := res.Resarray[len(res.Resarray)-1].Opgetdevicelist.GdlrResok4; ok != nil && (len(ok.GdlrDeviceidList) != tc.n || !ok.GdlrEof) {
				t.Fatalf("got %+v", ok)
			}
		})
	}

	mem := l.device(h, "mem")
	res := h.run(deviceInfo(mem, files, 8))
	if res.Status != nfs4.NFS4ERR_TOOSMALL || res.Resarray[0].Opgetdeviceinfo.GdirMincount <= 8 {
		t.Fatalf("TOOSMALL: %v %+v", res.Status, res.Resarray[0].Opgetdeviceinfo)
	}
	addrsOf := func(t *testing.T, res *nfs4.COMPOUND4res) [][]nfs4.Netaddr4 {
		t.Helper()
		var da nfs4.Nfsv41FileLayoutDsAddr4
		decode(t, res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody, &da)
		var out [][]nfs4.Netaddr4
		for i, idx := range da.NfldaStripeIndices {
			if int(idx) != i {
				t.Fatalf("stripe indices %v", da.NfldaStripeIndices)
			}
			out = append(out, da.NfldaMultipathDsList[idx])
		}
		return out
	}
	min := res.Resarray[0].Opgetdeviceinfo.GdirMincount
	if res := h.run(deviceInfo(mem, files, uint32(min))); res.Status != nfs4.NFS4_OK {
		t.Fatalf("with the minimum count: %v", res.Status)
	} else {
		got := addrsOf(t, res)
		for i, ds := range l.ds {
			_, port, _ := net.SplitHostPort(ds)
			p, _ := strconv.Atoi(port)
			want := fmt.Sprintf("127.0.0.1.%d.%d", p>>8, p&0xff)
			if len(got) != 2 || len(got[i]) != 1 || got[i][0] != (nfs4.Netaddr4{NaRNetid: "tcp", NaRAddr: want}) {
				t.Fatalf("data servers %+v, want %s", got, want)
			}
		}
	}
	infos := []struct {
		name string
		id   nfs4.Deviceid4
		typ  nfs4.Layouttype4
		want nfs4.Nfsstat4
		addr nfs4.Netaddr4
	}{
		{"layout type", mem, nfs4.LAYOUT4_OSD2_OBJECTS, nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE, nfs4.Netaddr4{}},
		{"unknown", nfs4.Deviceid4{9}, files, nfs4.NFS4ERR_NOENT, nfs4.Netaddr4{}},
		{"IPv6", l.device(h, "bad0"), files, nfs4.NFS4_OK, nfs4.Netaddr4{NaRNetid: "tcp6", NaRAddr: "::1.8.2"}},
		{"host name", l.device(h, "bad1"), files, nfs4.NFS4_OK, nfs4.Netaddr4{}},
		{"no port", l.device(h, "bad2"), files, nfs4.NFS4ERR_SERVERFAULT, nfs4.Netaddr4{}},
		{"port name", l.device(h, "bad3"), files, nfs4.NFS4ERR_SERVERFAULT, nfs4.Netaddr4{}},
		{"bad host name", l.device(h, "bad4"), files, nfs4.NFS4ERR_SERVERFAULT, nfs4.Netaddr4{}},
	}
	for _, tc := range infos {
		t.Run(tc.name, func(t *testing.T) {
			res := h.run(deviceInfo(tc.id, tc.typ, 4096))
			if res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
			if tc.want != nfs4.NFS4_OK {
				return
			}
			got := addrsOf(t, res)
			if len(got) != 1 || len(got[0]) == 0 || tc.addr.NaRNetid != "" && got[0][0] != tc.addr {
				t.Fatalf("got %+v, want %+v", got, tc.addr)
			}
		})
	}
}

// TestLayoutAttributes: fs_layout_type and layout_blksize, RFC 8881
// 5.12.
func TestLayoutAttributes(t *testing.T) {
	l := newPNFSLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	for _, tc := range []struct {
		exp   string
		types nfs4.Fattr4FsLayoutTypes
		size  nfs4.Fattr4LayoutBlksize
	}{
		{"mem", nfs4.Fattr4FsLayoutTypes{nfs4.LAYOUT4_NFSV4_1_FILES}, unit},
		{"plain", nfs4.Fattr4FsLayoutTypes{}, 1 << 20},
	} {
		a := attrsOf(t, h.run(putfh(l.fhOf(me, tc.exp)), getattr(nfs4.FATTR4_FS_LAYOUT_TYPES, nfs4.FATTR4_LAYOUT_BLKSIZE)).Resarray[1])
		types, _ := nfs4.Get[nfs4.Fattr4FsLayoutTypes](a, nfs4.FATTR4_FS_LAYOUT_TYPES)
		size, _ := nfs4.Get[nfs4.Fattr4LayoutBlksize](a, nfs4.FATTR4_LAYOUT_BLKSIZE)
		if !slices.Equal(types, tc.types) || size != tc.size {
			t.Fatalf("%s: %v %v", tc.exp, types, size)
		}
	}
}

// TestPNFSRoles: the pNFS roles EXCHANGE_ID reports, RFC 8881 13.1.
func TestPNFSRoles(t *testing.T) {
	ds := uint32(nfs4.EXCHGID4_FLAG_USE_PNFS_DS)
	for _, tc := range []struct {
		name  string
		srv   *nfs4.Server
		exp   *export.Export
		flags uint32
		want  uint32
	}{
		{"plain", &nfs4.Server{}, &export.Export{Path: "/mem", FS: newFaultFS()}, ds, nfs4.EXCHGID4_FLAG_USE_NON_PNFS},
		{"metadata server", &nfs4.Server{}, &export.Export{Path: "/mem", FS: newFaultFS(), DataServers: []string{"a:1"}}, 0, nfs4.EXCHGID4_FLAG_USE_PNFS_MDS},
		{"data server", &nfs4.Server{DataServer: true}, &export.Export{Path: "/mem", FS: newFaultFS()}, ds, ds},
		{"data server, not asked", &nfs4.Server{DataServer: true}, &export.Export{Path: "/mem", FS: newFaultFS()}, 0, nfs4.EXCHGID4_FLAG_USE_NON_PNFS},
		{"both", &nfs4.Server{DataServer: true}, &export.Export{Path: "/mem", FS: newFaultFS(), DataServers: []string{"a:1"}}, ds, ds | nfs4.EXCHGID4_FLAG_USE_PNFS_MDS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDirect(t, tc.srv, table(t, tc.exp))
			res := d.call(me, 1, exchangeID("c", 1, tc.flags))
			if got := uint32(res.Resarray[0].OpexchangeId.EirResok4.EirFlags) & nfs4.EXCHGID4_FLAG_MASK_PNFS; got != tc.want {
				t.Fatalf("flags %#x, want %#x", got, tc.want)
			}
		})
	}
}

// TestLayoutRecall: layouts recalled before a change to their file, RFC
// 8881 12.5.5.
func TestLayoutRecall(t *testing.T) {
	recalled := func(a *nfs4.CBCOMPOUND4args) nfs4.Stateid4 {
		return a.Argarray[1].Opcblayoutrecall.CloraRecall.LorLayout.LorStateid
	}
	returning := func(h *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
		if res := h.run(putfh(h.dir), layoutReturn(nfs4.LAYOUTIOMODE4_ANY, returnFile(recalled(a), 0, nfs4.NFS4_UINT64_MAX))); res.Status != nfs4.NFS4_OK {
			return nil, fmt.Errorf("LAYOUTRETURN: %v", res.Status)
		}
		return cbReply(a, nfs4.NFS4_OK), nil
	}
	truncate := func(l *pnfsLab, f []byte) []nfs4.NfsArgop4 {
		size := nfs4.Fattr4Size(0)
		return []nfs4.NfsArgop4{putfh(f), setattr(attrs(nfs4.FATTR4_SIZE, &size))}
	}
	remove := func(l *pnfsLab, _ []byte) []nfs4.NfsArgop4 {
		return []nfs4.NfsArgop4{putfh(l.fhOf(me, "mem")), removeOp("f")}
	}
	tests := []struct {
		name   string
		change func(*pnfsLab, []byte) []nfs4.NfsArgop4
		answer answer
		// first is what the change first gets, after is TEST_STATEID's.
		first, after nfs4.Nfsstat4
	}{
		{"returned", truncate, returning, nfs4.NFS4_OK, nfs4.NFS4ERR_BAD_STATEID},
		{"returned on removal", remove, returning, nfs4.NFS4_OK, nfs4.NFS4ERR_BAD_STATEID},
		{"nothing held", truncate, answerWith(nfs4.NFS4ERR_NOMATCHING_LAYOUT), nfs4.NFS4_OK, nfs4.NFS4ERR_BAD_STATEID},
		{"recall failed", truncate, func(*holder, *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
			return nil, rpc.GarbageArgs(errors.New("no"))
		}, nfs4.NFS4_OK, nfs4.NFS4ERR_DELEG_REVOKED},
		{"to be returned", truncate, answerWith(nfs4.NFS4_OK), nfs4.NFS4ERR_DELAY, nfs4.NFS4ERR_BAD_STATEID},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newPNFSLab(t, &nfs4.Server{})
			b := l.session(me, "b", 1, defChan).ready()
			h := l.holder(t, "h", tc.answer)
			f, fsid := l.open(h, "f", nfs4.OPEN4_SHARE_ACCESS_READ)
			h.dir = f
			sid := h.layout(f, nfs4.LAYOUTIOMODE4_READ, fsid)
			change := tc.change(l, f)
			if res := b.run(change...); res.Status != tc.first {
				t.Fatalf("change: %v, want %v", res.Status, tc.first)
			}
			got := <-h.got
			if op := got.args.Argarray[1]; op.Argop != nfs4.OP_CB_LAYOUTRECALL || recalled(got.args) != (nfs4.Stateid4{Seqid: sid.Seqid + 1, Other: sid.Other}) {
				t.Fatalf("callback %v %+v", op.Argop, op.Opcblayoutrecall)
			}
			if tc.first == nfs4.NFS4ERR_DELAY {
				h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
				_, f2sid := l.open(h2, "f", nfs4.OPEN4_SHARE_ACCESS_READ)
				for _, c := range []struct {
					h    *holder
					sid  nfs4.Stateid4
					want nfs4.Nfsstat4
				}{{h, fsid, nfs4.NFS4ERR_RECALLCONFLICT}, {h2, f2sid, nfs4.NFS4ERR_LAYOUTTRYLATER}} {
					if res := c.h.run(putfh(f), layoutGet(nfs4.LAYOUTIOMODE4_READ, c.sid)); res.Status != c.want {
						t.Fatalf("LAYOUTGET while recalled: %v, want %v", res.Status, c.want)
					}
				}
				if res := b.run(change...); res.Status != nfs4.NFS4ERR_DELAY {
					t.Fatalf("change again: %v", res.Status)
				}
				if res, err := returning(h, got.args); err != nil || res.Status != nfs4.NFS4_OK {
					t.Fatal(err)
				}
				// Until the change is made, it is not given back.
				if res := h.run(putfh(f), layoutGet(nfs4.LAYOUTIOMODE4_READ, fsid)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
					t.Fatalf("LAYOUTGET once returned: %v", res.Status)
				}
				if res := b.run(change...); res.Status != nfs4.NFS4_OK {
					t.Fatalf("once returned: %v", res.Status)
				}
				if res := h.run(putfh(f), layoutGet(nfs4.LAYOUTIOMODE4_READ, fsid)); res.Status != nfs4.NFS4_OK {
					t.Fatalf("LAYOUTGET once changed: %v", res.Status)
				}
			}
			res, flags := h.runFlags(testStateid(sid))
			if code := res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0]; code != tc.after {
				t.Fatalf("TEST_STATEID %v, want %v", code, tc.after)
			}
			if revoked := flags&nfs4.SEQ4_STATUS_RECALLABLE_STATE_REVOKED != 0; revoked != (tc.after == nfs4.NFS4ERR_DELEG_REVOKED) {
				t.Fatalf("RECALLABLE_STATE_REVOKED %v", revoked)
			}
		})
	}
}

// TestLayoutWanted: a file whose change waited on a recall gets no
// layout until the change is made, or for a lease.
func TestLayoutWanted(t *testing.T) {
	const lease = 90 * time.Second
	clk := &clock{}
	l := newPNFSLab(t, &nfs4.Server{Now: clk.now})
	b := l.session(me, "b", 1, defChan).ready()
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	f, fsid := l.open(h, "f", nfs4.OPEN4_SHARE_ACCESS_READ)
	sid := h.layout(f, nfs4.LAYOUTIOMODE4_READ, fsid)
	size := nfs4.Fattr4Size(0)
	if res := b.run(putfh(f), setattr(attrs(nfs4.FATTR4_SIZE, &size))); res.Status != nfs4.NFS4ERR_DELAY {
		t.Fatalf("change: %v", res.Status)
	}
	<-h.got
	if res := h.run(putfh(f), layoutReturn(nfs4.LAYOUTIOMODE4_ANY, returnFile(nfs4.Stateid4{Other: sid.Other}, 0, nfs4.NFS4_UINT64_MAX))); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	// The change is never retried.
	clk.advance(lease / 2)
	if res := h.run(putfh(f), layoutGet(nfs4.LAYOUTIOMODE4_READ, fsid)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
		t.Fatalf("within the lease: %v", res.Status)
	}
	clk.advance(lease / 2)
	l.holder(t, "h2", answerWith(nfs4.NFS4_OK)) // sweeps
	if res := h.run(putfh(f), layoutGet(nfs4.LAYOUTIOMODE4_READ, fsid)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("after the lease: %v", res.Status)
	}
	b.run() // keeps b alive
}

// TestLayoutCallbacks: how a client answers CB_LAYOUTRECALL, RFC 8881
// 20.3.
func TestLayoutCallbacks(t *testing.T) {
	ctx := context.Background()
	l := newPNFSLab(t, &nfs4.Server{})
	f, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: l.port, Minor: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(ctx) }()
	c := &dirClient{FS: f, t: t, l: &dirLab{cbLab: l.cbLab}, conn: <-l.conns}
	held := func(name string) ([]byte, nfs4.Stateid4) {
		t.Helper()
		if err := f.WriteFile(ctx, name, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		file, err := f.Open(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		if _, err := file.ReadAt(make([]byte, 1), 0); err != nil {
			t.Fatal(err)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		return file.Handle(), l.layouts[string(file.Handle())]
	}
	recall := func(typ nfs4.Layouttype4, r nfs4.Layoutrecall4) nfs4.NfsCbArgop4 {
		return nfs4.NfsCbArgop4{Argop: nfs4.OP_CB_LAYOUTRECALL, Opcblayoutrecall: &nfs4.CBLAYOUTRECALL4args{
			CloraType: typ, CloraIomode: nfs4.LAYOUTIOMODE4_ANY, CloraRecall: r}}
	}
	ofFile := func(fh []byte, sid nfs4.Stateid4) nfs4.Layoutrecall4 {
		return nfs4.Layoutrecall4{LorRecalltype: nfs4.LAYOUTRECALL4_FILE, LorLayout: &nfs4.LayoutrecallFile4{
			LorFh: fh, LorLength: nfs4.NFS4_UINT64_MAX, LorStateid: sid}}
	}
	everything := nfs4.Layoutrecall4{LorRecalltype: nfs4.LAYOUTRECALL4_ALL}
	a, asid := held("a")
	held("b")
	tests := []struct {
		name string
		op   nfs4.NfsCbArgop4
		want nfs4.Nfsstat4
		// returns are the LAYOUTRETURNs it makes.
		returns int
	}{
		{"layout type", recall(nfs4.LAYOUT4_BLOCK_VOLUME, everything), nfs4.NFS4ERR_NOMATCHING_LAYOUT, 0},
		{"another file", recall(nfs4.LAYOUT4_NFSV4_1_FILES, ofFile([]byte("x"), asid)), nfs4.NFS4ERR_NOMATCHING_LAYOUT, 0},
		{"another layout", recall(nfs4.LAYOUT4_NFSV4_1_FILES, ofFile(a, nfs4.Stateid4{Other: [12]byte{9}})), nfs4.NFS4ERR_NOMATCHING_LAYOUT, 0},
		{"its layout", recall(nfs4.LAYOUT4_NFSV4_1_FILES, ofFile(a, nfs4.Stateid4{Seqid: asid.Seqid + 1, Other: asid.Other})), nfs4.NFS4_OK, 1},
		{"all", recall(nfs4.LAYOUT4_NFSV4_1_FILES, everything), nfs4.NFS4_OK, 1},
		{"all, none left", recall(nfs4.LAYOUT4_NFSV4_1_FILES, everything), nfs4.NFS4ERR_NOMATCHING_LAYOUT, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recalls := f.Client.Stats().Recalls
			if res := c.cb(tc.op); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
			if got := f.Client.Stats().Recalls - recalls; got != uint64(tc.returns) {
				t.Fatalf("%d recalls", got)
			}
			for n := 0; n < tc.returns; {
				if op := <-l.seen; op == nfs4.OP_LAYOUTRETURN {
					n++
				}
			}
		})
	}
}

// TestLayoutUnusable: layouts and devices a client cannot use leave the
// I/O on the server.
func TestLayoutUnusable(t *testing.T) {
	ctx := context.Background()
	data := bytes.Repeat([]byte("x"), 3*unit)
	onLayout := func(fn func(*nfs4.Layout4, *nfs4.Nfsv41FileLayout4)) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
		return func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
			for _, r := range res.Resarray {
				if r.Oplayoutget == nil || r.Oplayoutget.LogrResok4 == nil {
					continue
				}
				lo := &r.Oplayoutget.LogrResok4.LogrLayout[0]
				var fl nfs4.Nfsv41FileLayout4
				_ = xdr.Unmarshal(lo.LoContent.LocBody, &fl)
				fn(lo, &fl)
				var e xdr.Encoder
				_ = fl.MarshalXDR(&e)
				if lo.LoContent.LocBody != nil {
					lo.LoContent.LocBody = e.Bytes()
				}
			}
		}
	}
	onDevice := func(fn func(*nfs4.Nfsv41FileLayoutDsAddr4) []byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
		return func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
			for _, r := range res.Resarray {
				if r.Opgetdeviceinfo == nil || r.Opgetdeviceinfo.GdirResok4 == nil {
					continue
				}
				da := &r.Opgetdeviceinfo.GdirResok4.GdirDeviceAddr
				var a nfs4.Nfsv41FileLayoutDsAddr4
				_ = xdr.Unmarshal(da.DaAddrBody, &a)
				if b := fn(&a); b != nil {
					da.DaAddrBody = b
					continue
				}
				var e xdr.Encoder
				_ = a.MarshalXDR(&e)
				da.DaAddrBody = e.Bytes()
			}
		}
	}
	tests := []struct {
		name  string
		fault *fault
		post  func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res)
		// gets is how many LAYOUTGETs reading the file twice sends; io
		// whether some I/O went to the data servers.
		gets int
		io   bool
	}{
		// Unavailable for a file while it is open: the next open asks again.
		{"unavailable", &fault{op: nfs4.OP_LAYOUTGET, st: nfs4.NFS4ERR_LAYOUTUNAVAILABLE, n: 1}, nil, 2, true},
		{"unknown type", &fault{op: nfs4.OP_LAYOUTGET, st: nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE, n: 1}, nil, 1, false},
		{"try later", &fault{op: nfs4.OP_LAYOUTGET, st: nfs4.NFS4ERR_LAYOUTTRYLATER, n: 2}, nil, 2, false},
		{"device failing", &fault{op: nfs4.OP_GETDEVICEINFO, st: nfs4.NFS4ERR_SERVERFAULT, n: 1}, nil, 1, false},
		{"another type", nil, onLayout(func(lo *nfs4.Layout4, _ *nfs4.Nfsv41FileLayout4) { lo.LoContent.LocType = nfs4.LAYOUT4_BLOCK_VOLUME }), 1, false},
		{"part of the file", nil, onLayout(func(lo *nfs4.Layout4, _ *nfs4.Nfsv41FileLayout4) { lo.LoLength = 10 }), 1, false},
		{"garbage", nil, onLayout(func(lo *nfs4.Layout4, _ *nfs4.Nfsv41FileLayout4) { lo.LoContent.LocBody = nil }), 1, false},
		{"dense", nil, onLayout(func(_ *nfs4.Layout4, fl *nfs4.Nfsv41FileLayout4) { fl.NflUtil |= nfs4.NFL4_UFLG_DENSE }), 1, false},
		{"no stripe unit", nil, onLayout(func(_ *nfs4.Layout4, fl *nfs4.Nfsv41FileLayout4) { fl.NflUtil = 0 }), 1, false},
		{"no handles", nil, onLayout(func(_ *nfs4.Layout4, fl *nfs4.Nfsv41FileLayout4) { fl.NflFhList = nil }), 1, false},
		{"handles miscounted", nil, onLayout(func(_ *nfs4.Layout4, fl *nfs4.Nfsv41FileLayout4) {
			fl.NflFhList = append(fl.NflFhList, fl.NflFhList[0], fl.NflFhList[0])
		}), 1, false},
		{"device garbage", nil, onDevice(func(*nfs4.Nfsv41FileLayoutDsAddr4) []byte { return []byte{1} }), 1, false},
		{"no stripes", nil, onDevice(func(a *nfs4.Nfsv41FileLayoutDsAddr4) []byte { a.NfldaStripeIndices = nil; return nil }), 1, false},
		{"stripe out of range", nil, onDevice(func(a *nfs4.Nfsv41FileLayoutDsAddr4) []byte { a.NfldaStripeIndices[0] = 7; return nil }), 1, false},
		{"no usable address", nil, onDevice(func(a *nfs4.Nfsv41FileLayoutDsAddr4) []byte {
			a.NfldaMultipathDsList[0] = nfs4.MultipathList4{{NaRNetid: "udp", NaRAddr: "127.0.0.1.8.1"}, {NaRNetid: "tcp", NaRAddr: "1.2"},
				{NaRNetid: "tcp", NaRAddr: "127.0.0.1.x.1"}, {NaRNetid: "tcp", NaRAddr: "nohost.8.1"}}
			return nil
		}), 1, false},
		{"data server unreachable", nil, onDevice(func(a *nfs4.Nfsv41FileLayoutDsAddr4) []byte {
			a.NfldaMultipathDsList[1] = nfs4.MultipathList4{{NaRNetid: "tcp", NaRAddr: "127.0.0.1.0.1"}}
			return nil
		}), 2, true},
		{"handles by stripe", nil, onLayout(func(_ *nfs4.Layout4, fl *nfs4.Nfsv41FileLayout4) {
			fl.NflFhList, fl.NflFirstStripeIndex = append(fl.NflFhList, fl.NflFhList[0]), 1
		}), 2, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := pnfsProxy(t)
			var mu sync.Mutex
			gets := 0
			p.hooks(func(args *nfs4.COMPOUND4args) {
				mu.Lock()
				defer mu.Unlock()
				for _, op := range args.Argarray {
					if op.Argop == nfs4.OP_LAYOUTGET {
						gets++
					}
				}
			}, tc.post)
			if tc.fault != nil {
				p.fail(tc.fault)
			}
			f := p.mount(t, nfs4.Options{Minor: 1, NoLayouts: false})
			if err := p.direct(t).WriteFile(ctx, "f", data, 0o644); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
					t.Fatalf("%d bytes, %v", len(got), err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if gets != tc.gets || (f.Client.Stats().LayoutIO != 0) != tc.io {
				t.Fatalf("%d LAYOUTGETs, %+v; want %d", gets, f.Client.Stats(), tc.gets)
			}
		})
	}
}

// pnfsProxy is a proxy in front of a server whose /mem export stripes
// over two data servers.
func pnfsProxy(t *testing.T) *proxy {
	t.Helper()
	ffs := newFaultFS()
	var ds []string
	for range 2 {
		port, _ := serveTab(t, &nfs4.Server{DataServer: true}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone}), "127.0.0.1:0")
		ds = append(ds, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
	return newProxyOf(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: ffs, Squash: export.SquashNone, DataServers: ds, StripeUnit: unit}))
}

// TestLayoutReturns: a client committing and returning its layouts when
// the server fails it, revokes them or forgets them.
func TestLayoutReturns(t *testing.T) {
	ctx := context.Background()
	p := pnfsProxy(t)
	ops := make(chan nfs4.NfsOpnum4, 256)
	var revoke atomic.Bool
	p.hooks(func(args *nfs4.COMPOUND4args) {
		for _, op := range args.Argarray {
			select {
			case ops <- op.Argop:
			default:
			}
		}
	}, func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		if seq := res.Resarray[0].Opsequence; seq != nil && seq.SrResok4 != nil && revoke.Swap(false) {
			seq.SrResok4.SrStatusFlags |= nfs4.SEQ4_STATUS_RECALLABLE_STATE_REVOKED
		}
	})
	await := func(want map[nfs4.NfsOpnum4]int) {
		t.Helper()
		for got := map[nfs4.NfsOpnum4]int{}; !maps.Equal(got, want); {
			if op := <-ops; want[op] > 0 {
				got[op]++
			}
		}
	}
	f := p.mount(t, nfs4.Options{Minor: 1, DirDelegations: true})
	data := bytes.Repeat([]byte("y"), 2*unit)
	w, err := f.OpenFile(ctx, "w", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	commitFails := &fault{op: nfs4.OP_LAYOUTCOMMIT, st: nfs4.NFS4ERR_SERVERFAULT, n: 1}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	p.fail(commitFails)
	if err := w.Sync(); nfs4.StatusOf(err) != nfs4.NFS4ERR_SERVERFAULT {
		t.Fatalf("Sync: %v", err)
	}
	commitFails.n = 1
	if err := w.Close(); nfs4.StatusOf(err) != nfs4.NFS4ERR_SERVERFAULT {
		t.Fatalf("Close: %v", err)
	}

	// Told some state was revoked, it frees or returns all it holds.
	dirNames(t, f, ".")
	r, err := f.Open(ctx, "w")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := r.ReadAt(make([]byte, 1), 0); err != nil {
		t.Fatal(err)
	}
	for len(ops) > 0 {
		<-ops
	}
	p.fail(&fault{op: nfs4.OP_DELEGRETURN, st: nfs4.NFS4ERR_DELEG_REVOKED, n: 1})
	p.fail(&fault{op: nfs4.OP_LAYOUTRETURN, st: nfs4.NFS4ERR_DELEG_REVOKED, n: 1})
	revoke.Store(true)
	if _, err := f.Stat(ctx, "w"); err != nil {
		t.Fatal(err)
	}
	await(map[nfs4.NfsOpnum4]int{nfs4.OP_FREE_STATEID: 4, nfs4.OP_DELEGRETURN: 1, nfs4.OP_LAYOUTRETURN: 1})

	// A client ID the server forgot takes its layouts with it.
	if _, err := r.ReadAt(make([]byte, 1), 0); err != nil {
		t.Fatal(err)
	}
	p.expire(t)
	if got, err := f.ReadFile(ctx, "w"); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
}

// TestStateRevoked: a client whose directory delegations and layouts the
// server revoked frees them, RFC 8881 8.11.2.
func TestStateRevoked(t *testing.T) {
	ctx := context.Background()
	l := newPNFSLab(t, &nfs4.Server{})
	// Callbacks fail: the server revokes what it recalls.
	f, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: l.port, Minor: 1, DirDelegations: true,
		Conn: rpc.ConnOptions{Handler: rpc.NewServer()}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(ctx) }()
	other := mountExport(t, l.port, "/mem")
	for _, d := range []string{"d", "e"} {
		if err := f.Mkdir(ctx, d, 0o755); err != nil {
			t.Fatal(err)
		}
		dirNames(t, f, d)
	}
	var files []*nfs4.File
	for _, name := range []string{"x", "y"} {
		if err := f.WriteFile(ctx, name, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		file, err := f.Open(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		if _, err := file.ReadAt(make([]byte, 1), 0); err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	if err := other.WriteFile(ctx, "d/new", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := other.Truncate(ctx, "x", 0); err != nil {
		t.Fatal(err)
	}
	for len(l.seen) > 0 {
		<-l.seen
	}
	// The next call learns of it: what is cached goes.
	if got := dirNames(t, f, "d"); !slices.Equal(got, []string{"new"}) {
		t.Fatalf("got %v", got)
	}
	want := map[nfs4.NfsOpnum4]int{nfs4.OP_FREE_STATEID: 4, nfs4.OP_DELEGRETURN: 1, nfs4.OP_LAYOUTRETURN: 1}
	for got := map[nfs4.NfsOpnum4]int{}; !maps.Equal(got, want); {
		if op := <-l.seen; want[op] > 0 {
			got[op]++
		}
	}
	if n, err := files[1].ReadAt(make([]byte, 4), 0); n != 4 || err != nil {
		t.Fatalf("read after: %d, %v", n, err)
	}
}
