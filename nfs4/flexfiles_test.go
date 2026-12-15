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
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// dsFS is a data server's view of a lab's file system: it records who
// reads and writes, and fails them when told.
type dsFS struct {
	vfs.FS
	mu  sync.Mutex
	who []dsIO
	err error
}

// dsIO is a read or write on a data server, and who did it.
type dsIO struct {
	write    bool
	uid, gid uint32
}

func (f *dsFS) io(ctx context.Context, write bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := vfs.CredOf(ctx)
	f.who = append(f.who, dsIO{write, c.UID, c.GID})
	return f.err
}

func (f *dsFS) Read(ctx context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	if err := f.io(ctx, false); err != nil {
		return 0, false, err
	}
	return f.FS.Read(ctx, h, p, off)
}

func (f *dsFS) Write(ctx context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	if err := f.io(ctx, true); err != nil {
		return 0, 0, err
	}
	return f.FS.Write(ctx, h, p, off, how)
}

// creds returns the reads and writes so far.
func (f *dsFS) creds() []dsIO {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.who)
}

func (f *dsFS) failing(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// serveDS serves tab in NFSv3 and NFSv4, as nfsserver -ds does, and
// returns its address and a function stopping it.
func serveDS(t *testing.T, tab *export.Table) (string, func()) {
	t.Helper()
	s := rpc.NewServer()
	(&nfs3.Server{Exports: tab}).Register(s)
	(&nfs4.Server{Exports: tab, DataServer: true}).Register(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = s.Close()
			<-done
		})
	}
	t.Cleanup(stop)
	return l.Addr().String(), stop
}

// flexPaths are the exports of the data servers of the flexible files
// labs, in the order of their metadata servers.
var flexPaths = []string{"/mem", "/mirror", "/both", "/files"}

// dataServers starts two data servers of ffs, serving flexPaths.
func dataServers(t *testing.T, ffs *faultFS) (fss []*dsFS, addrs []string, stops []func()) {
	t.Helper()
	for range 2 {
		d := &dsFS{FS: ffs}
		var exps []*export.Export
		for _, p := range flexPaths {
			exps = append(exps, &export.Export{Path: p, FS: d, Squash: export.SquashNone})
		}
		addr, stop := serveDS(t, table(t, exps...))
		fss, addrs, stops = append(fss, d), append(addrs, addr), append(stops, stop)
	}
	return fss, addrs, stops
}

// flexExports are the exports of a metadata server over data servers
// addrs spoken to in vers: /mem stripes each file over both, /mirror
// mirrors it on both, /both offers the files layout too, /files only
// it, and /bad has a data server without an address.
func flexExports(ffs *faultFS, addrs []string, vers export.Version) []*export.Export {
	flex := []export.Layout{export.LayoutFlexFiles}
	return []*export.Export{
		{Path: "/mem", FS: ffs, Squash: export.SquashNone, DataServers: addrs, StripeUnit: unit, Layouts: flex, DataServerVersion: vers},
		{Path: "/mirror", FS: ffs, Squash: export.SquashNone, DataServers: addrs, Mirrors: 2, Layouts: flex, DataServerVersion: vers},
		{Path: "/both", FS: ffs, Squash: export.SquashNone, DataServers: addrs, StripeUnit: unit,
			Layouts: []export.Layout{export.LayoutFlexFiles, export.LayoutFiles}, DataServerVersion: vers},
		{Path: "/files", FS: ffs, Squash: export.SquashNone, DataServers: addrs, StripeUnit: unit},
		{Path: "/bad", FS: ffs, Squash: export.SquashNone, DataServers: []string{"noport"}, Layouts: flex},
	}
}

// flexLab is a cbLab handing out flexible files layouts.
type flexLab struct {
	*cbLab
	srv   *nfs4.Server
	clock clock
	ds    []*dsFS
	addrs []string
	stop  []func()
	// errs are the data server errors the clients reported.
	errs chan nfs4.FfIoerr4
}

func newFlexLab(t *testing.T, vers export.Version) *flexLab {
	t.Helper()
	ffs := newFaultFS()
	l := &flexLab{errs: make(chan nfs4.FfIoerr4, 64)}
	l.ds, l.addrs, l.stop = dataServers(t, ffs)
	srv := &nfs4.Server{Now: l.clock.now, LayoutErrors: func(_ []byte, e nfs4.FfIoerr4) {
		select {
		case l.errs <- e:
		default:
		}
	}}
	l.srv = srv
	l.cbLab = newCBLabOf(t, srv, flexExports(ffs, l.addrs, vers)...)
	return l
}

// mount mounts exp of the lab with o.
func (l *flexLab) mount(t *testing.T, exp string, o nfs4.Options) *nfs4.FS {
	t.Helper()
	ctx := context.Background()
	o.Port = l.port
	f, err := nfs4.Mount(ctx, "127.0.0.1", exp, &o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close(ctx) })
	return f
}

// openIn opens name of export exp with access for h, creating it.
func (l *flexLab) openIn(h *holder, exp, name string, access uint32) ([]byte, nfs4.Stateid4) {
	h.t.Helper()
	res := h.run(putfh(l.fhOf(me, exp)), open41(name, access, 0, createWith(nfs4.UNCHECKED4, nil)), getfh())
	if res.Status != nfs4.NFS4_OK {
		h.t.Fatalf("OPEN %s: %v", name, res.Status)
	}
	return res.Resarray[2].Opgetfh.Resok4.Object, res.Resarray[1].Opopen.Resok4.Stateid
}

func flexGet(mode nfs4.Layoutiomode4, sid nfs4.Stateid4) nfs4.NfsArgop4 {
	return layoutGetWith(mode, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaLayoutType = nfs4.LAYOUT4_FLEX_FILES })
}

// flexLayout gets a flexible files layout of fh, and returns its
// stateid and contents.
func (h *holder) flexLayout(fh []byte, mode nfs4.Layoutiomode4, sid nfs4.Stateid4) (nfs4.Stateid4, *nfs4.FfLayout4) {
	h.t.Helper()
	res := h.run(putfh(fh), flexGet(mode, sid))
	if res.Status != nfs4.NFS4_OK {
		h.t.Fatalf("LAYOUTGET: %v", res.Status)
	}
	ok := res.Resarray[1].Oplayoutget.LogrResok4
	lo := ok.LogrLayout[0]
	if lo.LoContent.LocType != nfs4.LAYOUT4_FLEX_FILES || lo.LoOffset != 0 || lo.LoLength != nfs4.NFS4_UINT64_MAX || lo.LoIomode != mode {
		h.t.Fatalf("layout %+v", lo)
	}
	var fl nfs4.FfLayout4
	decode(h.t, lo.LoContent.LocBody, &fl)
	return ok.LogrStateid, &fl
}

func flexReturn(typ nfs4.Layouttype4, sid nfs4.Stateid4, body []byte) nfs4.NfsArgop4 {
	op := layoutReturn(nfs4.LAYOUTIOMODE4_ANY, nfs4.Layoutreturn4{LrReturntype: nfs4.LAYOUTRETURN4_FILE, LrLayout: &nfs4.LayoutreturnFile4{
		LrfLength: nfs4.NFS4_UINT64_MAX, LrfStateid: sid, LrfBody: body}})
	op.Oplayoutreturn.LoraLayoutType = typ
	return op
}

func encode(t *testing.T, v xdr.Marshaler) []byte {
	t.Helper()
	b, err := xdr.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestFlexLayoutGet: the flexible files layouts the server hands out,
// RFC 8435 5.1, and their devices, 4.1.
func TestFlexLayoutGet(t *testing.T) {
	for _, v := range []export.Version{{Major: 3}, {Major: 4, Minor: 1}, {Major: 4, Minor: 2}} {
		t.Run(v.String(), func(t *testing.T) {
			l := newFlexLab(t, v)
			h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
			for _, tc := range []struct {
				exp string
				// mirrors and width are the shape of the layout, unit
				// its stripe unit: zero with one data server a mirror.
				mirrors, width int
				unit           nfs4.Length4
			}{
				{"mem", 1, 2, unit},
				{"mirror", 2, 1, 0},
			} {
				f, fsid := l.openIn(h, tc.exp, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
				_, fl := h.flexLayout(f, nfs4.LAYOUTIOMODE4_RW, fsid)
				a := attrsOf(t, h.run(putfh(f), getattr(nfs4.FATTR4_OWNER, nfs4.FATTR4_OWNER_GROUP)).Resarray[1])
				owner, _ := nfs4.Get[nfs4.Fattr4Owner](a, nfs4.FATTR4_OWNER)
				group, _ := nfs4.Get[nfs4.Fattr4OwnerGroup](a, nfs4.FATTR4_OWNER_GROUP)
				if len(fl.FflMirrors) != tc.mirrors || fl.FflStripeUnit != tc.unit || fl.FflFlags != nfs4.FF_FLAGS_NO_LAYOUTCOMMIT {
					t.Fatalf("%s: layout %+v", tc.exp, fl)
				}
				var addrs []string
				for _, m := range fl.FflMirrors {
					if len(m.FfmDataServers) != tc.width {
						t.Fatalf("%s: mirror %+v", tc.exp, m)
					}
					for _, ds := range m.FfmDataServers {
						// RFC 8435 5.1: the anonymous stateid with loose
						// coupling, as many handles as versions.
						if ds.FfdsStateid != (nfs4.Stateid4{}) || len(ds.FfdsFhVers) != 1 || !bytes.Equal(ds.FfdsFhVers[0], f) ||
							!bytes.Equal(ds.FfdsUser, owner) || !bytes.Equal(ds.FfdsGroup, group) {
							t.Fatalf("%s: data server %+v", tc.exp, ds)
						}
						res := h.run(deviceInfo(ds.FfdsDeviceid, nfs4.LAYOUT4_FLEX_FILES, 4096))
						if res.Status != nfs4.NFS4_OK || res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaLayoutType != nfs4.LAYOUT4_FLEX_FILES {
							t.Fatalf("GETDEVICEINFO: %v", res.Status)
						}
						var da nfs4.FfDeviceAddr4
						decode(t, res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody, &da)
						want := nfs4.FfDeviceVersions4{FfdvVersion: nfs4.Uint32T(v.Major), FfdvMinorversion: nfs4.Uint32T(v.Minor),
							FfdvRsize: nfs4.MaxIO, FfdvWsize: nfs4.MaxIO}
						if len(da.FfdaVersions) != 1 || da.FfdaVersions[0] != want || len(da.FfdaNetaddrs) != 1 {
							t.Fatalf("device %+v", da)
						}
						addrs = append(addrs, da.FfdaNetaddrs[0].NaRAddr)
					}
				}
				var want []string
				for _, a := range l.addrs {
					ap := netip.MustParseAddrPort(a)
					want = append(want, ap.Addr().String()+"."+strconv.Itoa(int(ap.Port()>>8))+"."+strconv.Itoa(int(ap.Port()&0xff)))
				}
				if !slices.Equal(addrs, want) {
					t.Fatalf("%s: data servers %v, want %v", tc.exp, addrs, want)
				}
			}
		})
	}
}

// TestFlexLayoutTypes: the layout types each export offers, and the
// devices of each, RFC 8881 5.12.1, 18.40, 18.41 and 18.43.
func TestFlexLayoutTypes(t *testing.T) {
	l := newFlexLab(t, export.Version{Major: 3})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	files, flex := nfs4.Layouttype4(nfs4.LAYOUT4_NFSV4_1_FILES), nfs4.Layouttype4(nfs4.LAYOUT4_FLEX_FILES)
	for _, tc := range []struct {
		exp   string
		types nfs4.Fattr4FsLayoutTypes
		// devices are how many GETDEVICELIST lists of each type.
		files, flex int
	}{
		{"mem", nfs4.Fattr4FsLayoutTypes{flex}, 0, 2},
		{"both", nfs4.Fattr4FsLayoutTypes{flex, files}, 1, 2},
		{"files", nfs4.Fattr4FsLayoutTypes{files}, 1, 0},
	} {
		t.Run(tc.exp, func(t *testing.T) {
			a := attrsOf(t, h.run(putfh(l.fhOf(me, tc.exp)), getattr(nfs4.FATTR4_FS_LAYOUT_TYPES)).Resarray[1])
			if types, _ := nfs4.Get[nfs4.Fattr4FsLayoutTypes](a, nfs4.FATTR4_FS_LAYOUT_TYPES); !slices.Equal(types, tc.types) {
				t.Fatalf("fs_layout_type %v, want %v", types, tc.types)
			}
			f, fsid := l.openIn(h, tc.exp, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
			for typ, n := range map[nfs4.Layouttype4]int{files: tc.files, flex: tc.flex} {
				res := h.run(putfh(l.fhOf(me, tc.exp)), deviceList(typ, 0))
				if got := res.Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList; len(got) != n {
					t.Fatalf("%v devices: %d, want %d", typ, len(got), n)
				}
				want := nfs4.Nfsstat4(nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE)
				if n > 0 {
					want = nfs4.NFS4_OK
				}
				get := layoutGetWith(nfs4.LAYOUTIOMODE4_READ, fsid, func(a *nfs4.LAYOUTGET4args) { a.LogaLayoutType = typ })
				if res := h.run(putfh(f), get); res.Status != want {
					t.Fatalf("LAYOUTGET %v: %v, want %v", typ, res.Status, want)
				}
			}
		})
	}

	mem, both := l.fhOf(me, "mem"), l.fhOf(me, "both")
	devs := func(fh []byte, typ nfs4.Layouttype4) []nfs4.Deviceid4 {
		return h.run(putfh(fh), deviceList(typ, 0)).Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList
	}
	filesDev, flexDev := devs(both, files)[0], devs(mem, flex)[0]
	bad := h.run(putfh(l.fhOf(me, "bad")), deviceList(flex, 0)).Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList[0]
	past := flexDev
	past[7] = 9
	for _, tc := range []struct {
		name string
		id   nfs4.Deviceid4
		typ  nfs4.Layouttype4
		want nfs4.Nfsstat4
	}{
		{"files device as flexible files", filesDev, flex, nfs4.NFS4ERR_NOENT},
		{"flexible files device as files", devs(both, flex)[0], files, nfs4.NFS4ERR_NOENT},
		{"past the data servers", past, flex, nfs4.NFS4ERR_NOENT},
		{"of an export without the type", flexDev, files, nfs4.NFS4ERR_NOENT},
		{"data server without an address", bad, flex, nfs4.NFS4ERR_SERVERFAULT},
		{"too small", flexDev, flex, nfs4.NFS4ERR_TOOSMALL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			max := uint32(4096)
			if tc.want == nfs4.NFS4ERR_TOOSMALL {
				max = 8
			}
			if res := h.run(deviceInfo(tc.id, tc.typ, max)); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
}

// TestFlexLayoutReturn: LAYOUTRETURN and LAYOUTCOMMIT of flexible files
// layouts, RFC 8435 9 and 5.2, and the errors reported, 9.1.
func TestFlexLayoutReturn(t *testing.T) {
	l := newFlexLab(t, export.Version{Major: 3})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	files, flex := nfs4.Layouttype4(nfs4.LAYOUT4_NFSV4_1_FILES), nfs4.Layouttype4(nfs4.LAYOUT4_FLEX_FILES)
	f, fsid := l.openIn(h, "both", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	f2, fsid3 := l.openIn(h, "both", "g", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	sid, fl := h.flexLayout(f, nfs4.LAYOUTIOMODE4_RW, fsid)
	fsid2 := h.layout(f, nfs4.LAYOUTIOMODE4_RW, fsid) // a files layout too
	if sid.Other == fsid2.Other {
		t.Fatal("one stateid for two layout types")
	}
	ioerr := nfs4.FfIoerr4{FfieOffset: 10, FfieLength: 20, FfieStateid: sid, FfieErrors: []nfs4.DeviceError4{
		{DeDeviceid: fl.FflMirrors[0].FfmDataServers[0].FfdsDeviceid, DeStatus: nfs4.NFS4ERR_NXIO, DeOpnum: nfs4.OP_WRITE}}}
	report := encode(t, &nfs4.FfLayoutreturn4{FflrIoerrReport: []nfs4.FfIoerr4{ioerr}})
	commit := func(typ nfs4.Layouttype4, sid nfs4.Stateid4) nfs4.NfsArgop4 {
		op := layoutCommit(sid, -1)
		op.Oplayoutcommit.LocaLayoutupdate.LouType = typ
		return op
	}
	valid := func(t *testing.T, sid nfs4.Stateid4, want nfs4.Nfsstat4) {
		t.Helper()
		res := h.run(testStateid(nfs4.Stateid4{Other: sid.Other}))
		if got := res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0]; got != want {
			t.Fatalf("TEST_STATEID %v, want %v", got, want)
		}
	}
	for _, tc := range []struct {
		name string
		op   nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"commit as files", commit(files, sid), nfs4.NFS4ERR_BAD_STATEID},
		{"commit", commit(flex, sid), nfs4.NFS4_OK},
		{"return as files", flexReturn(files, nfs4.Stateid4{Other: sid.Other}, nil), nfs4.NFS4ERR_BAD_STATEID},
		{"garbage", flexReturn(flex, nfs4.Stateid4{Other: sid.Other}, []byte{1}), nfs4.NFS4ERR_BADXDR},
		{"files layout type unknown", flexReturn(5, sid, nil), nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if res := h.run(putfh(f), tc.op); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
			valid(t, sid, nfs4.NFS4_OK)
		})
	}
	// An FSID return of one type leaves the other's.
	fsidOf := func(typ nfs4.Layouttype4) nfs4.NfsArgop4 {
		op := layoutReturn(nfs4.LAYOUTIOMODE4_ANY, nfs4.Layoutreturn4{LrReturntype: nfs4.LAYOUTRETURN4_FSID})
		op.Oplayoutreturn.LoraLayoutType = typ
		return op
	}
	if res := h.run(putfh(f), fsidOf(files)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	valid(t, fsid2, nfs4.NFS4ERR_BAD_STATEID)
	valid(t, sid, nfs4.NFS4_OK)
	// Clients sending no report at all are let through.
	other, _ := h.flexLayout(f2, nfs4.LAYOUTIOMODE4_READ, fsid3)
	if res := h.run(putfh(f2), flexReturn(flex, other, nil)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	valid(t, other, nfs4.NFS4ERR_BAD_STATEID)
	if res := h.run(putfh(f), flexReturn(flex, nfs4.Stateid4{Other: sid.Other}, report)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	valid(t, sid, nfs4.NFS4ERR_BAD_STATEID)
	if got := <-l.errs; got.FfieOffset != 10 || got.FfieLength != 20 || len(got.FfieErrors) != 1 || got.FfieErrors[0] != ioerr.FfieErrors[0] {
		t.Fatalf("reported %+v", got)
	}
}

// TestFlexLayoutRecall: a change by another client recalls a flexible
// files layout as such, RFC 8435 13.
func TestFlexLayoutRecall(t *testing.T) {
	l := newFlexLab(t, export.Version{Major: 3})
	b := l.session(me, "b", 1, defChan).ready()
	h := l.holder(t, "h", answerWith(nfs4.NFS4ERR_NOMATCHING_LAYOUT))
	f, fsid := l.openIn(h, "both", "f", nfs4.OPEN4_SHARE_ACCESS_READ)
	h.flexLayout(f, nfs4.LAYOUTIOMODE4_READ, fsid)
	size := nfs4.Fattr4Size(0)
	if res := b.run(putfh(f), setattr(attrs(nfs4.FATTR4_SIZE, &size))); res.Status != nfs4.NFS4_OK {
		t.Fatalf("truncation: %v", res.Status)
	}
	if got := (<-h.got).args.Argarray[1].Opcblayoutrecall; got == nil || got.CloraType != nfs4.LAYOUT4_FLEX_FILES {
		t.Fatalf("recall %+v", got)
	}
}

// TestLayoutErrorStats: LAYOUTERROR and LAYOUTSTATS, RFC 7862 15.6 and
// 15.7, RFC 8435 10 and 11.
func TestLayoutErrorStats(t *testing.T) {
	ctx := context.Background()
	l := newFlexLab(t, export.Version{Major: 3})
	a := l.mount(t, "/mem", nfs4.Options{})
	held := func(name string) []byte {
		t.Helper()
		if err := a.WriteFile(ctx, name, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		file, err := a.Open(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		if _, err := file.ReadAt(make([]byte, 1), 0); err != nil {
			t.Fatal(err)
		}
		return file.Handle()
	}
	f, g := held("f"), held("g")
	l.mu.Lock()
	sid := l.layouts[string(f)]
	l.mu.Unlock()
	errs := []nfs4.DeviceError4{{DeStatus: nfs4.NFS4ERR_IO, DeOpnum: nfs4.OP_READ}}
	layoutError := func(sid nfs4.Stateid4) nfs4.NfsArgop4 {
		return nfs4.NfsArgop4{Argop: nfs4.OP_LAYOUTERROR, Oplayouterror: &nfs4.LAYOUTERROR4args{LeaOffset: 1, LeaLength: 2, LeaStateid: sid, LeaErrors: errs}}
	}
	layoutStats := func(sid nfs4.Stateid4) nfs4.NfsArgop4 {
		return nfs4.NfsArgop4{Argop: nfs4.OP_LAYOUTSTATS, Oplayoutstats: &nfs4.LAYOUTSTATS4args{LsaStateid: sid,
			LsaLayoutupdate: nfs4.Layoutupdate4{LouType: nfs4.LAYOUT4_FLEX_FILES}}}
	}
	for _, tc := range []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"no file handle", []nfs4.NfsArgop4{layoutError(sid)}, nfs4.NFS4ERR_NOFILEHANDLE},
		{"unknown stateid", []nfs4.NfsArgop4{putfh(f), layoutError(nfs4.Stateid4{Other: [12]byte{9}})}, nfs4.NFS4ERR_BAD_STATEID},
		{"another file", []nfs4.NfsArgop4{putfh(g), layoutError(sid)}, nfs4.NFS4ERR_BAD_STATEID},
		{"statistics of another file", []nfs4.NfsArgop4{putfh(g), layoutStats(sid)}, nfs4.NFS4ERR_BAD_STATEID},
		{"statistics", []nfs4.NfsArgop4{putfh(f), layoutStats(sid)}, nfs4.NFS4_OK},
		{"error", []nfs4.NfsArgop4{putfh(f), layoutError(sid)}, nfs4.NFS4_OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := a.Client.Compound(ctx, tc.ops)
			if got := nfs4.StatusOf(err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	if got := <-l.errs; got.FfieOffset != 1 || got.FfieLength != 2 || got.FfieStateid != sid || !slices.Equal(got.FfieErrors, errs) {
		t.Fatalf("reported %+v", got)
	}
}

// pattern returns n bytes no two stripes of which are alike.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i/unit*7 + i)
	}
	return b
}

// TestFlexClient: the client does the I/O of a flexible files layout on
// its data servers, in the version they speak and as the owner of the
// file, or reading as another user of its group, RFC 8435 2.2, 2.2.2 and
// 5.4; writes go to every mirror, 8.1.
func TestFlexClient(t *testing.T) {
	ctx := context.Background()
	for _, v := range []export.Version{{Major: 3}, {Major: 4, Minor: 1}, {Major: 4, Minor: 2}} {
		for _, exp := range []string{"/mem", "/mirror"} {
			t.Run(v.String()+exp, func(t *testing.T) {
				l := newFlexLab(t, v)
				f := l.mount(t, exp, nfs4.Options{})
				data := pattern(5 * unit)
				if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
					t.Fatal(err)
				}
				got, err := f.ReadFile(ctx, "f")
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, data) {
					t.Fatal("read back differs")
				}
				if s := f.Client.Stats(); s.LayoutIO == 0 || s.LayoutFallbacks != 0 {
					t.Fatalf("stats %+v", s)
				}
				for i, d := range l.ds {
					reads, writes := 0, 0
					for _, c := range d.creds() {
						uid := myUID + 1
						if c.write {
							uid, writes = myUID, writes+1
						} else {
							reads++
						}
						if c.uid != uid || c.gid != myGID {
							t.Fatalf("data server %d: write %v as %d:%d", i, c.write, c.uid, c.gid)
						}
					}
					if writes == 0 || reads == 0 && exp == "/mem" {
						t.Fatalf("data server %d: %d reads, %d writes", i, reads, writes)
					}
				}
			})
		}
	}
}

// TestFlexFailover: a data server failing, a read goes to another
// mirror and a write to the server, and the errors are reported, RFC
// 8435 8.1 and 10.
func TestFlexFailover(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		minor uint32
		// vers is the version of the data servers; stop stops them
		// rather than failing their I/O.
		vers export.Version
		stop bool
		// report is the error the server hears of.
		report nfs4.Nfsstat4
	}{
		{"4.2 stopped", 0, export.Version{Major: 3}, true, nfs4.NFS4ERR_NXIO},
		{"4.2 failing", 0, export.Version{Major: 3}, false, nfs4.NFS4ERR_IO},
		{"4.1 stopped", 1, export.Version{Major: 3}, true, nfs4.NFS4ERR_NXIO},
		{"4.2 failing in 4.2", 0, export.Version{Major: 4, Minor: 2}, false, nfs4.NFS4ERR_IO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newFlexLab(t, tc.vers)
			f := l.mount(t, "/mirror", nfs4.Options{Minor: tc.minor})
			data := pattern(3 * unit)
			if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.stop {
				l.stop[0]()
			} else {
				l.ds[0].failing(syscall.EIO)
			}
			got, err := f.ReadFile(ctx, "f")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatal("read back differs")
			}
			if s := f.Client.Stats(); s.LayoutFallbacks != 0 {
				t.Fatalf("reads fell back: %+v", s)
			}
			// 4.1 has no LAYOUTERROR: the errors go with the return.
			if tc.minor == 1 {
				if err := f.Close(ctx); err != nil {
					t.Fatal(err)
				}
			}
			e := <-l.errs
			if len(e.FfieErrors) != 1 || e.FfieErrors[0].DeStatus != tc.report {
				t.Fatalf("reported %+v", e)
			}
		})
	}
}

// flexProxy is a proxy in front of a metadata server of flexExports
// over two data servers spoken to in NFSv3; errs receives the errors
// the clients report.
func flexProxy(t *testing.T) (*proxy, []*dsFS, chan nfs4.FfIoerr4) {
	t.Helper()
	return flexProxyOf(t, export.Version{Major: 3})
}

// flexProxyOf is flexProxy over data servers spoken to in vers.
func flexProxyOf(t *testing.T, vers export.Version) (*proxy, []*dsFS, chan nfs4.FfIoerr4) {
	t.Helper()
	ffs := newFaultFS()
	ds, addrs, _ := dataServers(t, ffs)
	errs := make(chan nfs4.FfIoerr4, 64)
	srv := &nfs4.Server{LayoutErrors: func(_ []byte, e nfs4.FfIoerr4) {
		select {
		case errs <- e:
		default:
		}
	}}
	return newProxyOf(t, srv, table(t, flexExports(ffs, addrs, vers)...)), ds, errs
}

// editLayouts has the flexible files layouts p hands out edited.
func editLayouts(t *testing.T, p *proxy, layout func(*nfs4.FfLayout4), device func(*nfs4.FfDeviceAddr4)) {
	p.hooks(nil, func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		for _, r := range res.Resarray {
			if g := r.Oplayoutget; g != nil && g.LogrResok4 != nil && layout != nil {
				for i := range g.LogrResok4.LogrLayout {
					c := &g.LogrResok4.LogrLayout[i].LoContent
					var fl nfs4.FfLayout4
					decode(t, c.LocBody, &fl)
					layout(&fl)
					c.LocBody = encode(t, &fl)
				}
			}
			if d := r.Opgetdeviceinfo; d != nil && d.GdirResok4 != nil && device != nil {
				a := &d.GdirResok4.GdirDeviceAddr
				var da nfs4.FfDeviceAddr4
				decode(t, a.DaAddrBody, &da)
				device(&da)
				a.DaAddrBody = encode(t, &da)
			}
		}
	})
}

// TestFlexLayoutEdits: the client's handling of the flexible files
// layouts and devices it is handed, RFC 8435 5 and 4.1.
func TestFlexLayoutEdits(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		opts   nfs4.Options
		layout func(*nfs4.FfLayout4)
		device func(*nfs4.FfDeviceAddr4)
		// raw edits the results as they are, before layout and device.
		raw func(*nfs4.NfsResop4)
		// usable is whether the client does its I/O on the data
		// servers; report the error it tells the server of.
		usable bool
		report nfs4.Nfsstat4
	}{
		{name: "as is", usable: true},
		{name: "no mirror", layout: func(fl *nfs4.FfLayout4) { fl.FflMirrors = nil }},
		{name: "no data server", layout: func(fl *nfs4.FfLayout4) { fl.FflMirrors[0].FfmDataServers = nil }},
		{name: "striped without a stripe unit", layout: func(fl *nfs4.FfLayout4) { fl.FflStripeUnit = 0 }},
		{name: "mirrors of different widths", layout: func(fl *nfs4.FfLayout4) {
			fl.FflMirrors = append(fl.FflMirrors, nfs4.FfMirror4{FfmDataServers: fl.FflMirrors[0].FfmDataServers[:1]})
		}},
		{name: "no handle for the version", layout: func(fl *nfs4.FfLayout4) { fl.FflMirrors[0].FfmDataServers[1].FfdsFhVers = nil }},
		{name: "unknown user", layout: func(fl *nfs4.FfLayout4) { fl.FflMirrors[0].FfmDataServers[0].FfdsUser = []byte("nobody") }},
		{name: "unknown group", layout: func(fl *nfs4.FfLayout4) { fl.FflMirrors[0].FfmDataServers[0].FfdsGroup = []byte("nobody") }},
		{name: "mapped owner", opts: nfs4.Options{IDMap: names{}}, layout: func(fl *nfs4.FfLayout4) {
			for i := range fl.FflMirrors[0].FfmDataServers {
				ds := &fl.FflMirrors[0].FfmDataServers[i]
				ds.FfdsUser, ds.FfdsGroup = []byte(names{}.User(myUID)), []byte(names{}.Group(myGID))
			}
		}, usable: true},
		{name: "unknown mapped user", opts: nfs4.Options{IDMap: names{}}, layout: func(fl *nfs4.FfLayout4) {
			fl.FflMirrors[0].FfmDataServers[0].FfdsUser = []byte("nobody")
		}},
		{name: "garbled layout", raw: func(r *nfs4.NfsResop4) {
			if g := r.Oplayoutget; g != nil && g.LogrResok4 != nil {
				g.LogrResok4.LogrLayout[0].LoContent.LocBody = []byte{1}
			}
		}},
		{name: "garbled device", raw: func(r *nfs4.NfsResop4) {
			if d := r.Opgetdeviceinfo; d != nil && d.GdirResok4 != nil {
				d.GdirResok4.GdirDeviceAddr.DaAddrBody = []byte{1}
			}
		}},
		{name: "no TCP address", device: func(da *nfs4.FfDeviceAddr4) { da.FfdaNetaddrs[0].NaRNetid = "udp" }},
		{name: "NFSv4.0", device: func(da *nfs4.FfDeviceAddr4) {
			da.FfdaVersions[0].FfdvVersion, da.FfdaVersions[0].FfdvMinorversion = 4, 0
		}, report: nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{name: "tightly coupled", device: func(da *nfs4.FfDeviceAddr4) { da.FfdaVersions[0].FfdvTightlyCoupled = true }, usable: true},
		{name: "small rsize and wsize", device: func(da *nfs4.FfDeviceAddr4) {
			da.FfdaVersions[0].FfdvRsize, da.FfdaVersions[0].FfdvWsize = 1024, 1024
		}, usable: true},
		{name: "second version", device: func(da *nfs4.FfDeviceAddr4) {
			da.FfdaVersions = append([]nfs4.FfDeviceVersions4{{FfdvVersion: 5}}, da.FfdaVersions...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, errs := flexProxy(t)
			editLayouts(t, p, tc.layout, tc.device)
			if tc.raw != nil {
				p.hooks(nil, func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
					for i := range res.Resarray {
						tc.raw(&res.Resarray[i])
					}
				})
			}
			f := p.mount(t, tc.opts)
			data := pattern(3 * unit)
			if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("read back: %v", err)
			}
			if s := f.Client.Stats(); (s.LayoutIO > 0) != tc.usable || s.LayoutFallbacks != 0 {
				t.Fatalf("stats %+v", s)
			}
			if tc.report != nfs4.NFS4_OK {
				if e := <-errs; len(e.FfieErrors) != 1 || e.FfieErrors[0].DeStatus != tc.report || e.FfieErrors[0].DeOpnum != nfs4.OP_GETDEVICEINFO {
					t.Fatalf("reported %+v", e)
				}
			}
		})
	}
}

// TestFlexFlags: the flags of flexible files layouts, RFC 8435 5.1.
func TestFlexFlags(t *testing.T) {
	ctx := context.Background()
	t.Run("NO_READ_IO", func(t *testing.T) {
		p, _, _ := flexProxy(t)
		editLayouts(t, p, func(fl *nfs4.FfLayout4) { fl.FflFlags |= nfs4.FF_FLAGS_NO_READ_IO }, nil)
		f := p.mount(t, nfs4.Options{})
		rw, err := f.OpenFile(ctx, "f", os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rw.Close() }()
		if _, err := rw.WriteAt([]byte("data"), 0); err != nil {
			t.Fatal(err)
		}
		io := f.Client.Stats().LayoutIO
		if io == 0 {
			t.Fatal("write not on the data servers")
		}
		got := make([]byte, 4)
		if _, err := rw.ReadAt(got, 0); err != nil || string(got) != "data" {
			t.Fatalf("read %q: %v", got, err)
		}
		if s := f.Client.Stats(); s.LayoutIO != io {
			t.Fatalf("read with a read-write layout on the data servers: %+v", s)
		}
	})
	// A new layout is tried before the server. In 4.1, the failing
	// layout is returned with its errors after that new one is got.
	for _, tc := range []struct {
		name string
		vers export.Version
		// write fails a write rather than a read.
		write bool
	}{
		{"NO_IO_THRU_MDS write", export.Version{Major: 4, Minor: 1}, true},
		{"NO_IO_THRU_MDS read", export.Version{Major: 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ds, _ := flexProxyOf(t, tc.vers)
			editLayouts(t, p, func(fl *nfs4.FfLayout4) { fl.FflFlags |= nfs4.FF_FLAGS_NO_IO_THRU_MDS }, nil)
			var gets atomic.Int32
			p.hooks(func(args *nfs4.COMPOUND4args) {
				if slices.Contains(opsOf(args), nfs4.OP_LAYOUTGET) {
					gets.Add(1)
				}
			}, p.post)
			f := p.mount(t, nfs4.Options{Minor: 1})
			if tc.write {
				ds[0].failing(syscall.EIO)
			}
			if err := f.WriteFile(ctx, "f", []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			from := gets.Load()
			if tc.write {
				from = 0
			} else {
				ds[0].failing(syscall.EIO)
				if got, err := f.ReadFile(ctx, "f"); err != nil || string(got) != "data" {
					t.Fatalf("read %q: %v", got, err)
				}
			}
			if s := f.Client.Stats(); s.LayoutFallbacks != 2 || gets.Load()-from != 2 {
				t.Fatalf("stats %+v, %d LAYOUTGETs", s, gets.Load()-from)
			}
			if got, err := p.direct(t).ReadFile(ctx, "f"); err != nil || string(got) != "data" {
				t.Fatalf("on the server %q: %v", got, err)
			}
		})
	}
}

// TestFlexUnreachable: data servers the client cannot reach leave the
// I/O to the server.
func TestFlexUnreachable(t *testing.T) {
	ctx := context.Background()
	for _, v := range []export.Version{{Major: 3}, {Major: 4, Minor: 1}} {
		t.Run(v.String(), func(t *testing.T) {
			l := newFlexLab(t, v)
			for _, stop := range l.stop {
				stop()
			}
			f := l.mount(t, "/mem", nfs4.Options{})
			if err := f.WriteFile(ctx, "f", []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := f.ReadFile(ctx, "f"); err != nil || string(got) != "data" {
				t.Fatalf("read %q: %v", got, err)
			}
			if s := f.Client.Stats(); s.LayoutIO != 0 || s.LayoutFallbacks == 0 {
				t.Fatalf("stats %+v", s)
			}
		})
	}
}

// TestFlexLayoutChoice: the layout type the client asks for, among
// those the file system offers, RFC 8881 5.12.1.
func TestFlexLayoutChoice(t *testing.T) {
	ctx := context.Background()
	files, flex := nfs4.Layouttype4(nfs4.LAYOUT4_NFSV4_1_FILES), nfs4.Layouttype4(nfs4.LAYOUT4_FLEX_FILES)
	isTypes := func(op *nfs4.NfsArgop4) bool {
		a := op.Opgetattr.AttrRequest
		return len(a) > 1 && a[1]&(1<<(nfs4.FATTR4_FS_LAYOUT_TYPES-32)) != 0
	}
	for _, tc := range []struct {
		name  string
		exp   string
		prefs []nfs4.Layouttype4
		// fault fails the first GETATTR of fs_layout_type.
		fault bool
		// want are the LAYOUTGETs, by type.
		want []nfs4.Layouttype4
	}{
		{name: "flexible files first", exp: "/both", want: []nfs4.Layouttype4{flex}},
		{name: "files preferred", exp: "/both", prefs: []nfs4.Layouttype4{files, flex}, want: []nfs4.Layouttype4{files}},
		{name: "only files", exp: "/files", want: []nfs4.Layouttype4{files}},
		{name: "not offered", exp: "/mem", prefs: []nfs4.Layouttype4{files}},
		{name: "types unknown", exp: "/mem", fault: true, want: []nfs4.Layouttype4{flex}},
		{name: "device unusable", exp: "/bad", want: []nfs4.Layouttype4{flex}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := flexProxy(t)
			var mu sync.Mutex
			var gets []nfs4.Layouttype4
			p.hooks(func(args *nfs4.COMPOUND4args) {
				for _, op := range args.Argarray {
					if op.Oplayoutget != nil {
						mu.Lock()
						gets = append(gets, op.Oplayoutget.LogaLayoutType)
						mu.Unlock()
					}
				}
			}, nil)
			if tc.fault {
				p.fail(&fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, n: 1, only: getattrOps, when: isTypes})
			}
			f, err := nfs4.Mount(ctx, "127.0.0.1", tc.exp, &nfs4.Options{Port: p.port, Layouts: tc.prefs})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close(ctx) })
			data := pattern(2 * unit)
			if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("read back: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(slices.Compact(gets), tc.want) {
				t.Fatalf("LAYOUTGETs %v, want %v", gets, tc.want)
			}
		})
	}
}

// TestFlexCanceled: a write whose context is canceled once its layout
// is held fails with the cancellation.
func TestFlexCanceled(t *testing.T) {
	ctx := context.Background()
	l := newFlexLab(t, export.Version{Major: 3})
	f := l.mount(t, "/mirror", nfs4.Options{})
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w, err := f.OpenFile(cctx, "f", os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteAt([]byte("data"), 0); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := w.WriteAt([]byte("data"), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("write once canceled: %v", err)
	}
	_ = w.Close() // canceled
}

// TestFlexDataServerDown: a data server reported failing twice for a
// file within a lease, by returns that all report it, is left out of its
// layouts, a layout without a mirror left unavailable (RFC 8435 2.2: the
// server hands out another layout or none). Once is not enough, a return
// in between not reporting it starts over, and other files keep it.
func TestFlexDataServerDown(t *testing.T) {
	l := newFlexLab(t, export.Version{Major: 3})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	read := nfs4.LAYOUTIOMODE4_READ
	mirror, msid := l.openIn(h, "mirror", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	other, osid := l.openIn(h, "mirror", "g", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	striped, ssid := l.openIn(h, "mem", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	report := func(fh []byte, open nfs4.Stateid4, devs ...nfs4.Deviceid4) {
		t.Helper()
		sid, _ := h.flexLayout(fh, read, open)
		e := nfs4.FfIoerr4{FfieStateid: sid}
		for _, d := range devs {
			e.FfieErrors = append(e.FfieErrors, nfs4.DeviceError4{DeDeviceid: d, DeStatus: nfs4.NFS4ERR_NXIO, DeOpnum: nfs4.OP_READ})
		}
		body := encode(t, &nfs4.FfLayoutreturn4{FflrIoerrReport: []nfs4.FfIoerr4{e}})
		if res := h.run(putfh(fh), flexReturn(nfs4.LAYOUT4_FLEX_FILES, sid, body)); res.Status != nfs4.NFS4_OK {
			t.Fatalf("LAYOUTRETURN: %v", res.Status)
		}
		<-l.errs
	}
	mirrors := func(fh []byte, open nfs4.Stateid4) []nfs4.Deviceid4 {
		t.Helper()
		_, fl := h.flexLayout(fh, read, open)
		var devs []nfs4.Deviceid4
		for _, m := range fl.FflMirrors {
			devs = append(devs, m.FfmDataServers[0].FfdsDeviceid)
		}
		return devs
	}
	both := mirrors(mirror, msid)
	report(mirror, msid, both[0])
	if got := mirrors(mirror, msid); len(got) != 2 {
		t.Fatalf("reported once: mirrors %x", got)
	}
	report(mirror, msid, both[1])
	report(mirror, msid, both[0])
	if got := mirrors(mirror, msid); len(got) != 2 {
		t.Fatalf("returned in between: mirrors %x", got)
	}
	report(mirror, msid, both[0])
	if got := mirrors(mirror, msid); !slices.Equal(got, both[1:]) {
		t.Fatalf("reported twice: mirrors %x", got)
	}
	if got := mirrors(other, osid); len(got) != 2 {
		t.Fatalf("another file: mirrors %x", got)
	}
	_, fl := h.flexLayout(striped, read, ssid)
	dev := fl.FflMirrors[0].FfmDataServers[1].FfdsDeviceid
	report(striped, ssid, dev)
	report(striped, ssid, dev)
	if res := h.run(putfh(striped), flexGet(read, ssid)); res.Status != nfs4.NFS4ERR_LAYOUTUNAVAILABLE {
		t.Fatalf("LAYOUTGET over a data server down: %v", res.Status)
	}

	// The holder renews its lease while the reports age.
	l.clock.advance(l.srv.Lease / 2)
	h.run()
	l.clock.advance(l.srv.Lease/2 + time.Second)
	if got := mirrors(mirror, msid); len(got) != 2 {
		t.Fatalf("a lease later: mirrors %x", got)
	}
	// Errors a lease apart do not add up.
	report(striped, ssid, dev)
	if got := mirrors(striped, ssid); len(got) != 1 {
		t.Fatalf("a lease later: mirrors %x", got)
	}

	// The server keeps a bounded number of failures: past it, reports
	// are only reported.
	many := make([]nfs4.Deviceid4, 4096)
	for i := range many {
		many[i] = nfs4.Deviceid4{byte(i >> 8), byte(i), 9}
	}
	many = append(many, both[0])
	report(other, osid, many...)
	report(other, osid, many...)
	if got := mirrors(other, osid); len(got) != 2 {
		t.Fatalf("past the bound: mirrors %x", got)
	}
}

// TestFlexOwnerOnly: a file only its owner reads is read on the server:
// a read layout gives another user, RFC 8435 2.2.2, the data servers
// refuse it, and the server has no layout left for it once told twice.
func TestFlexOwnerOnly(t *testing.T) {
	ctx := context.Background()
	l := newFlexLab(t, export.Version{Major: 3})
	f := l.mount(t, "/mem", nfs4.Options{Minor: 1})
	data := pattern(4 * unit)
	if err := f.WriteFile(ctx, "f", data, 0o600); err != nil {
		t.Fatal(err)
	}
	written := f.Client.Stats().LayoutIO
	r, err := f.Open(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	for range 4 {
		got := make([]byte, len(data))
		if _, err := r.ReadAt(got, 0); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read back: %v", err)
		}
	}
	// Reads fail on the data server until the server, told twice, has
	// no layout for the file: when depends on the returns carrying the
	// errors, sent in the background.
	if s := f.Client.Stats(); s.LayoutIO != written || s.LayoutFallbacks < 2 {
		t.Fatalf("stats %+v", s)
	}
}
