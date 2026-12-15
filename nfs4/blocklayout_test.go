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
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/blockfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

const (
	blk = blockfs.BlockSize
	// devStart is where the device gives files blocks.
	devStart = 1 << 20
)

// prLog records the reservation commands of a device.
type prLog struct {
	mu    sync.Mutex
	calls []string
	// gate, if set, holds preemptions until closed.
	gate chan struct{}
}

func (p *prLog) add(format string, a ...any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, fmt.Sprintf(format, a...))
	return nil
}

func (p *prLog) Register(old, new uint64, ignore bool) error { return p.add("register %#x", new) }
func (p *prLog) Reserve(key uint64, typ uint32) error        { return p.add("reserve %#x", key) }
func (p *prLog) Release(key uint64, typ uint32) error        { return p.add("release %#x", key) }
func (p *prLog) Preempt(key, victim uint64, typ uint32, abort bool) error {
	if p.gate != nil {
		<-p.gate
	}
	return p.add("preempt %#x", victim)
}

func (p *prLog) has(call string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.calls, call)
}

// blockFault is a blockfs whose layout methods fail on demand.
type blockFault struct {
	*blockfs.FS
	img string

	mu   sync.Mutex
	fail map[string]error
}

func (f *blockFault) err(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fail[op]
}

func (f *blockFault) set(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[op] = err
}

func (f *blockFault) BlockDevice(ctx context.Context) (*vfs.BlockDevice, error) {
	if err := f.err("BlockDevice"); err != nil {
		return nil, err
	}
	return f.FS.BlockDevice(ctx)
}

func (f *blockFault) MapBlocks(ctx context.Context, h vfs.Handle, off, n uint64, write bool) ([]vfs.Extent, error) {
	if err := f.err("MapBlocks"); err != nil {
		return nil, err
	}
	return f.FS.MapBlocks(ctx, h, off, n, write)
}

func (f *blockFault) Reserve(ctx context.Context, key uint64) error {
	if err := f.err("Reserve"); err != nil {
		return err
	}
	return f.FS.Reserve(ctx, key)
}

// newBlockFS returns a blockfs on an image of size bytes, with the
// reservations of pr if a SCSI disk.
func newBlockFS(t *testing.T, size int64, pr *prLog) *blockFault {
	t.Helper()
	img := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(img, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, size); err != nil {
		t.Fatal(err)
	}
	o := blockfs.Options{UID: myUID, GID: myGID}
	if pr != nil {
		o.SCSI, o.PR = &vfs.SCSIName{CodeSet: 1, DesignatorType: 3, Designator: []byte{0x60, 1, 2, 3, 4, 5, 6, 7}}, pr
	}
	f, err := blockfs.Open(img, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return &blockFault{FS: f, img: img, fail: map[string]error{}}
}

// blockLab serves /blk with block layouts, /scsi with SCSI layouts and
// /noname with SCSI layouts of a device without a SCSI name.
type blockLab struct {
	*cbLab
	blk, scsi *blockFault
	pr        *prLog
}

func newBlockLab(t *testing.T, srv *nfs4.Server) *blockLab {
	t.Helper()
	l := &blockLab{pr: &prLog{}}
	l.blk, l.scsi = newBlockFS(t, 4<<20, nil), newBlockFS(t, 4<<20, l.pr)
	l.cbLab = newCBLabOf(t, srv, &export.Export{Path: "/mem", FS: newFaultFS(), Squash: export.SquashNone},
		&export.Export{Path: "/blk", FS: l.blk, Squash: export.SquashNone, Layouts: []export.Layout{export.LayoutBlock}},
		&export.Export{Path: "/scsi", FS: l.scsi, Squash: export.SquashNone, Layouts: []export.Layout{export.LayoutSCSI}},
		&export.Export{Path: "/noname", FS: l.blk, Squash: export.SquashNone, Layouts: []export.Layout{export.LayoutSCSI}})
	return l
}

// open opens name in exp with access for h, creating it.
func (l *blockLab) open(h *holder, exp, name string, access uint32) ([]byte, nfs4.Stateid4) {
	h.t.Helper()
	res := h.run(putfh(l.fhOf(me, exp)), open41(name, access, 0, createWith(nfs4.UNCHECKED4, nil)), getfh())
	if res.Status != nfs4.NFS4_OK {
		h.t.Fatalf("OPEN %s/%s: %v", exp, name, res.Status)
	}
	return res.Resarray[2].Opgetfh.Resok4.Object, res.Resarray[1].Opopen.Resok4.Stateid
}

func typeOf(exp string) nfs4.Layouttype4 {
	if exp == "blk" {
		return nfs4.LAYOUT4_BLOCK_VOLUME
	}
	return nfs4.LAYOUT4_SCSI
}

// blockGet is a LAYOUTGET of the layouts of exp, for length bytes at off.
func blockGet(exp string, mode nfs4.Layoutiomode4, sid nfs4.Stateid4, off, length, minlength uint64) nfs4.NfsArgop4 {
	return layoutGetWith(mode, sid, func(a *nfs4.LAYOUTGET4args) {
		a.LogaLayoutType, a.LogaOffset, a.LogaLength, a.LogaMinlength = typeOf(exp), nfs4.Offset4(off), nfs4.Length4(length), nfs4.Length4(minlength)
	})
}

// extents returns the layout a LAYOUTGET got and its extents.
func extents(t *testing.T, res *nfs4.COMPOUND4res) (nfs4.Layout4, []nfs4.PnfsBlockExtent4) {
	t.Helper()
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("LAYOUTGET: %v", res.Status)
	}
	ok := res.Resarray[len(res.Resarray)-1].Oplayoutget.LogrResok4
	if len(ok.LogrLayout) != 1 {
		t.Fatalf("%d layouts", len(ok.LogrLayout))
	}
	var bl nfs4.PnfsBlockLayout4
	decode(t, ok.LogrLayout[0].LoContent.LocBody, &bl)
	return ok.LogrLayout[0], bl.BloExtents
}

// blockCommit is a LAYOUTCOMMIT of the blocks from off to end written,
// the file ending at last+1, as a client of exp sends it.
func blockCommit(t *testing.T, exp string, sid nfs4.Stateid4, off, end uint64, last int64) nfs4.NfsArgop4 {
	t.Helper()
	var body []byte
	var err error
	if exp == "blk" {
		body, err = xdr.Marshal(&nfs4.PnfsBlockLayoutupdate4{BluCommitList: []nfs4.PnfsBlockExtent4{{
			BexFileOffset: nfs4.Offset4(off), BexLength: nfs4.Length4(end - off), BexState: nfs4.PNFS_BLOCK_READ_WRITE_DATA}}})
	} else {
		body, err = xdr.Marshal(&nfs4.PnfsScsiLayoutupdate4{SluCommitList: []nfs4.PnfsScsiRange4{{
			SrFileOffset: nfs4.Offset4(off), SrLength: nfs4.Length4(end - off)}}})
	}
	if err != nil {
		t.Fatal(err)
	}
	op := layoutCommit(sid, last)
	op.Oplayoutcommit.LocaLayoutupdate = nfs4.Layoutupdate4{LouType: typeOf(exp), LouBody: body}
	return op
}

// writeDevice writes data on the image of f at storage offset off.
func writeDevice(t *testing.T, f *blockFault, off uint64, data []byte) {
	t.Helper()
	img, err := os.OpenFile(f.img, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = img.Close() }()
	if _, err := img.WriteAt(data, int64(off)); err != nil {
		t.Fatal(err)
	}
}

// TestBlockLayouts: a client writing a file on the device, through
// layouts of both types, RFC 5663 and RFC 8154.
func TestBlockLayouts(t *testing.T) {
	read, rw := nfs4.LAYOUTIOMODE4_READ, nfs4.LAYOUTIOMODE4_RW
	for _, exp := range []string{"blk", "scsi"} {
		t.Run(exp, func(t *testing.T) {
			l := newBlockLab(t, &nfs4.Server{})
			fs := map[string]*blockFault{"blk": l.blk, "scsi": l.scsi}[exp]
			h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
			f, sid := l.open(h, exp, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)

			res := h.run(putfh(f), getattr(nfs4.FATTR4_FS_LAYOUT_TYPES, nfs4.FATTR4_LAYOUT_BLKSIZE))
			a := attrsOf(t, res.Resarray[1])
			if types, _ := nfs4.Get[nfs4.Fattr4FsLayoutTypes](a, nfs4.FATTR4_FS_LAYOUT_TYPES); !slices.Equal(types, nfs4.Fattr4FsLayoutTypes{typeOf(exp)}) {
				t.Fatalf("layout types %v", types)
			}
			if bs, _ := nfs4.Get[nfs4.Fattr4LayoutBlksize](a, nfs4.FATTR4_LAYOUT_BLKSIZE); bs != blk {
				t.Fatalf("layout block size %d", bs)
			}

			// A writable layout of 2 blocks and a half: unwritten extents.
			lo, exts := extents(t, h.run(putfh(f), blockGet(exp, rw, sid, 100, 2*blk+blk/2, 2*blk)))
			if lo.LoOffset != 0 || lo.LoLength != 3*blk || lo.LoContent.LocType != typeOf(exp) || len(exts) != 1 ||
				exts[0].BexState != nfs4.PNFS_BLOCK_INVALID_DATA || exts[0].BexStorageOffset != devStart || exts[0].BexLength != 3*blk {
				t.Fatalf("layout %+v, extents %+v", lo, exts)
			}
			lsid := h.run(putfh(f), blockGet(exp, rw, sid, 0, blk, blk)).Resarray[1].Oplayoutget.LogrResok4.LogrStateid
			data := bytes.Repeat([]byte("block!"), blk/2)
			writeDevice(t, fs, devStart, data)
			res = h.run(putfh(f), blockCommit(t, exp, lsid, 0, 3*blk, int64(len(data)-1)), getattr(nfs4.FATTR4_SIZE))
			if res.Status != nfs4.NFS4_OK || !res.Resarray[1].Oplayoutcommit.LocrResok4.LocrNewsize.NsSizechanged {
				t.Fatalf("LAYOUTCOMMIT: %v", res.Status)
			}
			if size, _ := nfs4.Get[nfs4.Fattr4Size](attrsOf(t, res.Resarray[2]), nfs4.FATTR4_SIZE); size != nfs4.Fattr4Size(len(data)) {
				t.Fatalf("size %d", size)
			}
			// The server reads what the client wrote.
			res = h.run(putfh(f), readOp(sid, 0, len(data)))
			if res.Status != nfs4.NFS4_OK || !bytes.Equal(res.Resarray[1].Opread.Resok4.Data, data) {
				t.Fatalf("READ: %v", res.Status)
			}
			// Committed again, inside: the size stays.
			res = h.run(putfh(f), blockCommit(t, exp, lsid, 0, blk, 10))
			if res.Status != nfs4.NFS4_OK || res.Resarray[1].Oplayoutcommit.LocrResok4.LocrNewsize.NsSizechanged {
				t.Fatalf("LAYOUTCOMMIT inside: %v", res.Status)
			}

			// A readable layout: up to the end of the file, the rest
			// none.
			_, exts = extents(t, h.run(putfh(f), blockGet(exp, read, sid, 0, nfs4.NFS4_UINT64_MAX, 0)))
			if len(exts) != 1 || exts[0].BexState != nfs4.PNFS_BLOCK_READ_DATA || exts[0].BexLength != 3*blk {
				t.Fatalf("read extents %+v", exts)
			}
			_, exts = extents(t, h.run(putfh(f), blockGet(exp, read, sid, 8*blk, blk, 0)))
			if len(exts) != 1 || exts[0].BexState != nfs4.PNFS_BLOCK_NONE_DATA || exts[0].BexStorageOffset != 0 || exts[0].BexFileOffset != 8*blk {
				t.Fatalf("extents past the end %+v", exts)
			}

			// A writable layout over written and unwritten blocks.
			_, exts = extents(t, h.run(putfh(f), blockGet(exp, rw, sid, 0, 5*blk, 0)))
			var states []nfs4.PnfsBlockExtentState4
			for _, e := range exts {
				states = append(states, e.BexState)
			}
			if !slices.Equal(states, []nfs4.PnfsBlockExtentState4{nfs4.PNFS_BLOCK_READ_WRITE_DATA, nfs4.PNFS_BLOCK_INVALID_DATA}) {
				t.Fatalf("states %v", states)
			}

			// Given back by type.
			ret := layoutReturn(nfs4.LAYOUTIOMODE4_ANY, nfs4.Layoutreturn4{LrReturntype: nfs4.LAYOUTRETURN4_FSID})
			ret.Oplayoutreturn.LoraLayoutType = typeOf(exp)
			if res := h.run(putfh(f), ret); res.Status != nfs4.NFS4_OK {
				t.Fatalf("LAYOUTRETURN: %v", res.Status)
			}
			if res := h.run(testStateid(lsid)); res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0] != nfs4.NFS4ERR_BAD_STATEID {
				t.Fatal("layout not given back")
			}
		})
	}
}

// TestBlockLayoutGet: what LAYOUTGET refuses on block exports.
func TestBlockLayoutGet(t *testing.T) {
	l := newBlockLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	f, sid := l.open(h, "blk", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	g, gsid := l.open(h, "blk", "g", nfs4.OPEN4_SHARE_ACCESS_READ)
	read, rw := nfs4.LAYOUTIOMODE4_READ, nfs4.LAYOUTIOMODE4_RW
	res := h.run(putfh(f), lockNew(nfs4.READ_LT, sid, 0, h.cl, "lo", 0, 1))
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("LOCK: %v", res.Status)
	}
	locksid := res.Resarray[1].Oplock.Resok4.LockStateid
	lsid := h.run(putfh(g), blockGet("blk", read, gsid, 0, blk, 0)).Resarray[1].Oplayoutget.LogrResok4.LogrStateid
	extents(t, h.run(putfh(g), blockGet("blk", read, lsid, 0, blk, 0))) // lsid is old now
	get := func(mode nfs4.Layoutiomode4, sid nfs4.Stateid4, fn func(a *nfs4.LAYOUTGET4args)) nfs4.NfsArgop4 {
		op := blockGet("blk", mode, sid, 0, 4*blk, 0)
		if fn != nil {
			fn(op.Oplayoutget)
		}
		return op
	}
	tests := []struct {
		name  string
		fh    []byte
		op    nfs4.NfsArgop4
		fault string
		want  nfs4.Nfsstat4
	}{
		{"files type", f, get(read, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaLayoutType = nfs4.LAYOUT4_NFSV4_1_FILES }), "", nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE},
		{"too small", f, get(read, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaMaxcount = 80 }), "", nfs4.NFS4ERR_TOOSMALL},
		{"no device", f, get(read, sid, nil), "BlockDevice", nfs4.NFS4ERR_IO},
		{"unmapped", f, get(read, sid, nil), "MapBlocks", nfs4.NFS4ERR_IO},
		{"layout of another file", f, get(read, nfs4.Stateid4{Other: lsid.Other}, nil), "", nfs4.NFS4ERR_BAD_STATEID},
		{"open of another file", f, get(read, gsid, nil), "", nfs4.NFS4ERR_BAD_STATEID},
		{"old layout stateid", g, get(read, lsid, nil), "", nfs4.NFS4_OK},
		{"bad stateid", f, get(read, nfs4.Stateid4{Seqid: 1, Other: [12]byte{1}}, nil), "", nfs4.NFS4ERR_BAD_STATEID},
		{"written, opened to read", g, get(rw, gsid, nil), "", nfs4.NFS4ERR_OPENMODE},
		{"less than asked to read", f, get(read, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaMinlength = 2 * blk }), "", nfs4.NFS4_OK},
		{"lock stateid", f, get(read, locksid, nil), "", nfs4.NFS4_OK},
		{"past the largest file", f, get(rw, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaOffset = 1 << 63 }), "", nfs4.NFS4ERR_INVAL},
		{"its layout stateid", g, get(read, nfs4.Stateid4{Other: lsid.Other}, nil), "", nfs4.NFS4_OK},
		{"as much as fits", f, get(rw, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaMaxcount = 128; a.LogaLength = nfs4.NFS4_UINT64_MAX }), "", nfs4.NFS4_OK},
		{"no space", f, get(rw, sid, func(a *nfs4.LAYOUTGET4args) { a.LogaOffset, a.LogaLength, a.LogaMinlength = 64*blk, 8<<20, 8<<20 }), "", nfs4.NFS4ERR_NOSPC},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fault != "" {
				l.blk.set(tc.fault, syscall.EIO)
				defer l.blk.set(tc.fault, nil)
			}
			if res := h.run(putfh(tc.fh), tc.op); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	// Fragmented, a writable layout gets the extents that fit.
	for _, n := range []string{"a", "b", "c"} {
		x, xsid := l.open(h, "blk", n, nfs4.OPEN4_SHARE_ACCESS_BOTH)
		if n == "b" { // b goes, its layout would be recalled
			if res := h.run(putfh(x), writeOp(xsid, 0, make([]byte, 4*blk))); res.Status != nfs4.NFS4_OK {
				t.Fatalf("WRITE: %v", res.Status)
			}
			continue
		}
		extents(t, h.run(putfh(x), blockGet("blk", rw, xsid, 0, 4*blk, 0)))
	}
	if res := h.run(putfh(l.fhOf(me, "blk")), removeOp("b")); res.Status != nfs4.NFS4_OK {
		t.Fatalf("REMOVE: %v", res.Status)
	}
	x, xsid := l.open(h, "blk", "x", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	lo, exts := extents(t, h.run(putfh(x), blockGet("blk", rw, xsid, 0, 1<<20, 0)))
	if len(exts) != 2 || lo.LoLength != 1<<20 {
		t.Fatalf("fragmented: %+v %+v", lo, exts)
	}
	lo, exts = extents(t, h.run(putfh(x), layoutGetWith(rw, xsid, func(a *nfs4.LAYOUTGET4args) {
		a.LogaLayoutType, a.LogaLength, a.LogaMaxcount = nfs4.LAYOUT4_BLOCK_VOLUME, 1<<20, 128
	})))
	if len(exts) != 1 || lo.LoLength != exts[0].BexLength {
		t.Fatalf("cut to fit: %+v %+v", lo, exts)
	}
	// Less than the client needs is too small, to write and to read
	// what the file holds.
	xl := h.run(putfh(x), blockGet("blk", rw, xsid, 0, blk, 0)).Resarray[1].Oplayoutget.LogrResok4.LogrStateid
	if res := h.run(putfh(x), blockCommit(t, "blk", xl, 0, 1<<20, 1<<20-1)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("LAYOUTCOMMIT: %v", res.Status)
	}
	for _, mode := range []nfs4.Layoutiomode4{rw, read} {
		res := h.run(putfh(x), layoutGetWith(mode, xsid, func(a *nfs4.LAYOUTGET4args) {
			a.LogaLayoutType, a.LogaLength, a.LogaMinlength, a.LogaMaxcount = nfs4.LAYOUT4_BLOCK_VOLUME, 1<<20, 1<<20, 128
		}))
		if res.Status != nfs4.NFS4ERR_TOOSMALL {
			t.Fatalf("%v layout of less than needed: %v", mode, res.Status)
		}
	}
}

// TestBlockLayoutCommit: what LAYOUTCOMMIT refuses on block exports.
func TestBlockLayoutCommit(t *testing.T) {
	l := newBlockLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	for _, exp := range []string{"blk", "scsi"} {
		f, sid := l.open(h, exp, "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		res := h.run(putfh(f), blockGet(exp, nfs4.LAYOUTIOMODE4_RW, sid, 0, blk, blk))
		lsid := res.Resarray[1].Oplayoutget.LogrResok4.LogrStateid
		garbage := blockCommit(t, exp, lsid, 0, blk, -1)
		garbage.Oplayoutcommit.LocaLayoutupdate.LouBody = append(garbage.Oplayoutcommit.LocaLayoutupdate.LouBody, 0, 0, 0, 0)
		// A recall, or another LAYOUTGET, moves the stateid on: the
		// client commits with the one it had.
		old := blockCommit(t, exp, lsid, 0, blk, -1)
		extents(t, h.run(putfh(f), blockGet(exp, nfs4.LAYOUTIOMODE4_RW, lsid, 0, blk, blk)))
		empty := blockCommit(t, exp, lsid, 0, blk, 2*blk-1)
		empty.Oplayoutcommit.LocaLayoutupdate.LouBody = nil
		tests := []struct {
			name string
			op   nfs4.NfsArgop4
			want nfs4.Nfsstat4
		}{
			{"trailing bytes", garbage, nfs4.NFS4ERR_BADXDR},
			{"unallocated", blockCommit(t, exp, lsid, blk, 2*blk, -1), nfs4.NFS4ERR_INVAL},
			{"no new offset", blockCommit(t, exp, lsid, 0, blk, -1), nfs4.NFS4_OK},
			{"size only", empty, nfs4.NFS4_OK},
			{"older seqid", old, nfs4.NFS4_OK},
		}
		for _, tc := range tests {
			t.Run(exp+"/"+tc.name, func(t *testing.T) {
				if res := h.run(putfh(f), tc.op); res.Status != tc.want {
					t.Fatalf("got %v, want %v", res.Status, tc.want)
				}
			})
		}
	}
}

// TestBlockDevices: GETDEVICELIST and GETDEVICEINFO of block exports.
func TestBlockDevices(t *testing.T) {
	l := newBlockLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	device := func(exp string) nfs4.Deviceid4 {
		t.Helper()
		res := h.run(putfh(l.fhOf(me, exp)), deviceList(typeOf(exp), 0))
		if res.Status != nfs4.NFS4_OK || len(res.Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList) != 1 {
			t.Fatalf("GETDEVICELIST of %s: %v", exp, res.Status)
		}
		return res.Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList[0]
	}
	for _, c := range []struct {
		exp string
		typ nfs4.Layouttype4
	}{{"blk", nfs4.LAYOUT4_NFSV4_1_FILES}, {"blk", nfs4.LAYOUT4_SCSI}, {"scsi", nfs4.LAYOUT4_BLOCK_VOLUME}, {"mem", nfs4.LAYOUT4_SCSI}} {
		// Layout types not offered have no devices.
		if res := h.run(putfh(l.fhOf(me, c.exp)), deviceList(c.typ, 0)); res.Status != nfs4.NFS4_OK ||
			len(res.Resarray[1].Opgetdevicelist.GdlrResok4.GdlrDeviceidList) != 0 {
			t.Fatalf("GETDEVICELIST of %s for %v: %v", c.exp, c.typ, res.Status)
		}
	}

	blkDev, scsiDev, noname := device("blk"), device("scsi"), device("noname")
	second := blkDev
	second[7] = 1 // the export has device 0 only
	info := func(id nfs4.Deviceid4, typ nfs4.Layouttype4, max uint32) *nfs4.COMPOUND4res {
		return h.run(deviceInfo(id, typ, max))
	}
	res := info(blkDev, nfs4.LAYOUT4_BLOCK_VOLUME, 4096)
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("GETDEVICEINFO block: %v", res.Status)
	}
	var bda nfs4.PnfsBlockDeviceaddr4
	decode(t, res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody, &bda)
	dev, _ := l.blk.BlockDevice(context.Background())
	if v := bda.BdaVolumes; len(v) != 1 || v[0].Type != nfs4.PNFS_BLOCK_VOLUME_SIMPLE || len(v[0].BvSimpleInfo.BsvDs) != 1 ||
		!bytes.Equal(v[0].BvSimpleInfo.BsvDs[0].BscContents, dev.Signature[0].Contents) {
		t.Fatalf("block device %+v", bda)
	}

	res = info(scsiDev, nfs4.LAYOUT4_SCSI, 4096)
	if res.Status != nfs4.NFS4_OK || res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaLayoutType != nfs4.LAYOUT4_SCSI {
		t.Fatalf("GETDEVICEINFO scsi: %v", res.Status)
	}
	var sda nfs4.PnfsScsiDeviceaddr4
	decode(t, res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody, &sda)
	if v := sda.SdaVolumes; len(v) != 1 || v[0].Type != nfs4.PNFS_SCSI_VOLUME_BASE || v[0].SvSimpleInfo.SbvDesignatorType != nfs4.PS_DESIGNATOR_NAA ||
		v[0].SvSimpleInfo.SbvCodeSet != nfs4.PS_CODE_SET_BINARY || uint64(v[0].SvSimpleInfo.SbvPrKey) != uint64(h.cl) {
		t.Fatalf("SCSI device %+v", sda)
	}
	if !l.pr.has("reserve 0x676f6e6673000000") {
		t.Fatalf("not reserved: %v", l.pr.calls)
	}

	tests := []struct {
		name  string
		id    nfs4.Deviceid4
		typ   nfs4.Layouttype4
		max   uint32
		fs    *blockFault
		fault string
		want  nfs4.Nfsstat4
	}{
		{"other type", blkDev, nfs4.LAYOUT4_SCSI, 4096, nil, "", nfs4.NFS4ERR_NOENT},
		{"other device", second, nfs4.LAYOUT4_BLOCK_VOLUME, 4096, nil, "", nfs4.NFS4ERR_NOENT},
		{"unknown type", blkDev, 99, 4096, nil, "", nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE},
		{"too small", blkDev, nfs4.LAYOUT4_BLOCK_VOLUME, 16, nil, "", nfs4.NFS4ERR_TOOSMALL},
		{"no SCSI name", noname, nfs4.LAYOUT4_SCSI, 4096, nil, "", nfs4.NFS4ERR_INVAL},
		{"no device", blkDev, nfs4.LAYOUT4_BLOCK_VOLUME, 4096, l.blk, "BlockDevice", nfs4.NFS4ERR_IO},
		{"not reserved", scsiDev, nfs4.LAYOUT4_SCSI, 4096, l.scsi, "Reserve", nfs4.NFS4ERR_IO},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fs != nil {
				tc.fs.set(tc.fault, syscall.EIO)
				defer tc.fs.set(tc.fault, nil)
			}
			if res := info(tc.id, tc.typ, tc.max); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	res = h.run(putroot(), getattr(nfs4.FATTR4_FS_LAYOUT_TYPES))
	if types, _ := nfs4.Get[nfs4.Fattr4FsLayoutTypes](attrsOf(t, res.Resarray[1]), nfs4.FATTR4_FS_LAYOUT_TYPES); len(types) != 0 {
		t.Fatalf("layout types of the pseudo file system %v", types)
	}
	ret := layoutReturn(nfs4.LAYOUTIOMODE4_ANY, nfs4.Layoutreturn4{LrReturntype: nfs4.LAYOUTRETURN4_ALL})
	ret.Oplayoutreturn.LoraLayoutType = 99
	if res := h.run(putfh(l.fhOf(me, "blk")), ret); res.Status != nfs4.NFS4ERR_UNKNOWN_LAYOUTTYPE {
		t.Fatalf("LAYOUTRETURN of an unknown type: %v", res.Status)
	}
	// The block size of a device that fails: none.
	l.blk.set("BlockDevice", syscall.EIO)
	res = h.run(putfh(l.fhOf(me, "blk")), getattr(nfs4.FATTR4_LAYOUT_BLKSIZE))
	l.blk.set("BlockDevice", nil)
	if bs, _ := nfs4.Get[nfs4.Fattr4LayoutBlksize](attrsOf(t, res.Resarray[1]), nfs4.FATTR4_LAYOUT_BLKSIZE); bs == blk {
		t.Fatalf("block size %d", bs)
	}
}

// TestBlockConflicts: a writable layout excludes the layouts of other
// clients, RFC 8154 2.4.7, and the server recalls them first.
func TestBlockConflicts(t *testing.T) {
	read, rw := nfs4.LAYOUTIOMODE4_READ, nfs4.LAYOUTIOMODE4_RW
	returning := func(fh []byte, typ nfs4.Layouttype4) answer {
		return func(h *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
			r := a.Argarray[1].Opcblayoutrecall
			if r.CloraType != typ {
				return nil, fmt.Errorf("recall of type %v", r.CloraType)
			}
			ret := layoutReturn(nfs4.LAYOUTIOMODE4_ANY, returnFile(r.CloraRecall.LorLayout.LorStateid, 0, nfs4.NFS4_UINT64_MAX))
			ret.Oplayoutreturn.LoraLayoutType = typ
			if res := h.run(putfh(fh), ret); res.Status != nfs4.NFS4_OK {
				return nil, fmt.Errorf("LAYOUTRETURN: %v", res.Status)
			}
			return cbReply(a, nfs4.NFS4_OK), nil
		}
	}
	tests := []struct {
		name   string
		mine   nfs4.Layoutiomode4
		theirs nfs4.Layoutiomode4
		// recalled when the other holds a layout of mine.
		recalled bool
	}{
		{"readers share", read, read, false},
		{"writer then reader", rw, read, true},
		{"reader then writer", read, rw, true},
		{"writers", rw, rw, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newBlockLab(t, &nfs4.Server{})
			var fh []byte
			ans := func(h *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
				return returning(fh, nfs4.LAYOUT4_SCSI)(h, a)
			}
			h := l.holder(t, "h", ans)
			h2 := l.holder(t, "h2", ans)
			fh, sid := l.open(h, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
			_, sid2 := l.open(h2, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
			extents(t, h.run(putfh(fh), blockGet("scsi", tc.mine, sid, 0, blk, 0)))
			res := h2.run(putfh(fh), blockGet("scsi", tc.theirs, sid2, 0, blk, 0))
			if !tc.recalled {
				extents(t, res)
				return
			}
			if res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
				t.Fatalf("conflicting LAYOUTGET: %v", res.Status)
			}
			if got := <-h.got; got.args.Argarray[1].Argop != nfs4.OP_CB_LAYOUTRECALL {
				t.Fatalf("callback %v", got.args.Argarray[1].Argop)
			}
			// Wanted by h2: h waits.
			if res := h.run(putfh(fh), blockGet("scsi", tc.mine, sid, 0, blk, 0)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
				t.Fatalf("LAYOUTGET of the recalled: %v", res.Status)
			}
			extents(t, h2.run(putfh(fh), blockGet("scsi", tc.theirs, sid2, 0, blk, 0)))
		})
	}

	t.Run("recall pending", func(t *testing.T) {
		l := newBlockLab(t, &nfs4.Server{})
		h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
		h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
		fh, sid := l.open(h, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		_, sid2 := l.open(h2, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		extents(t, h.run(putfh(fh), blockGet("scsi", rw, sid, 0, blk, 0)))
		for range 2 {
			if res := h2.run(putfh(fh), blockGet("scsi", read, sid2, 0, blk, 0)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
				t.Fatalf("LAYOUTGET: %v", res.Status)
			}
		}
		<-h.got
		if res := h.run(putfh(fh), blockGet("scsi", rw, sid, 0, blk, 0)); res.Status != nfs4.NFS4ERR_RECALLCONFLICT {
			t.Fatalf("LAYOUTGET once recalled: %v", res.Status)
		}
		// A WRITE through the server is a change too.
		if res := h2.run(putfh(fh), writeOp(sid2, 0, []byte("x"))); res.Status != nfs4.NFS4ERR_DELAY {
			t.Fatalf("WRITE: %v", res.Status)
		}
	})

	t.Run("revoked and fenced", func(t *testing.T) {
		const lease = 90 * time.Second
		clk := &clock{}
		srv := &nfs4.Server{Now: clk.now}
		l := newBlockLab(t, srv)
		silent := func(*holder, *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
			return nil, rpc.GarbageArgs(errors.New("no"))
		}
		h := l.holder(t, "h", silent)
		h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
		fh, sid := l.open(h, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		_, sid2 := l.open(h2, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		extents(t, h.run(putfh(fh), blockGet("scsi", rw, sid, 0, blk, 0)))
		if res := h2.run(putfh(fh), blockGet("scsi", rw, sid2, 0, blk, 0)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
			t.Fatalf("LAYOUTGET: %v", res.Status)
		}
		<-h.got
		victim := fmt.Sprintf("preempt %#x", uint64(h.cl))
		// The recall failed: revoked, fenced, no block given before.
		get := blockGet("scsi", rw, sid2, 0, blk, 0)
		if res := h2.run(putfh(fh), get); res.Status != nfs4.NFS4_OK && res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
			t.Fatalf("LAYOUTGET revoking: %v", res.Status)
		}
		nfs4.WaitFences(srv)
		extents(t, h2.run(putfh(fh), get))
		if !l.pr.has(victim) {
			t.Fatalf("not fenced: %v", l.pr.calls)
		}

		// Expired, a client is fenced once purged.
		h3 := l.holder(t, "h3", answerWith(nfs4.NFS4_OK))
		g, gsid := l.open(h3, "scsi", "g", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		extents(t, h3.run(putfh(g), blockGet("scsi", rw, gsid, 0, blk, 0)))
		clk.advance(2 * lease)
		l.holder(t, "h4", answerWith(nfs4.NFS4_OK)) // sweeps
		nfs4.WaitFences(srv)
		if !l.pr.has(fmt.Sprintf("preempt %#x", uint64(h3.cl))) {
			t.Fatalf("not fenced once expired: %v", l.pr.calls)
		}
	})

	t.Run("wants expire", func(t *testing.T) {
		const lease = 90 * time.Second
		clk := &clock{}
		l := newBlockLab(t, &nfs4.Server{Now: clk.now})
		h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
		h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
		var fhs [][]byte
		var sids []nfs4.Stateid4
		for _, n := range []string{"f", "g"} {
			fh, sid := l.open(h, "scsi", n, nfs4.OPEN4_SHARE_ACCESS_BOTH)
			_, sid2 := l.open(h2, "scsi", n, nfs4.OPEN4_SHARE_ACCESS_BOTH)
			extents(t, h.run(putfh(fh), blockGet("scsi", rw, sid, 0, blk, 0)))
			fhs, sids = append(fhs, fh), append(sids, sid2)
		}
		for i := range fhs {
			if res := h2.run(putfh(fhs[i]), blockGet("scsi", read, sids[i], 0, blk, 0)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
				t.Fatalf("LAYOUTGET: %v", res.Status)
			}
			<-h.got
			for range 2 {
				clk.advance(lease/2 + time.Second)
				h.run()
				h2.run()
			}
		}
	})

	t.Run("expired holder", func(t *testing.T) {
		const lease = 90 * time.Second
		clk := &clock{}
		srv := &nfs4.Server{Now: clk.now}
		l := newBlockLab(t, srv)
		h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
		h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
		fh, sid := l.open(h, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		gh, gsid := l.open(h, "scsi", "g", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		_, sid2 := l.open(h2, "scsi", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		_, gsid2 := l.open(h2, "scsi", "g", nfs4.OPEN4_SHARE_ACCESS_BOTH)
		extents(t, h.run(putfh(fh), blockGet("scsi", rw, sid, 0, blk, 0)))
		extents(t, h.run(putfh(gh), blockGet("scsi", rw, gsid, 0, blk, 0)))
		// g wanted by h2, then f once that is old: h expired is revoked
		// rather than recalled.
		if res := h2.run(putfh(gh), blockGet("scsi", read, gsid2, 0, blk, 0)); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
			t.Fatalf("LAYOUTGET: %v", res.Status)
		}
		<-h.got
		for range 2 {
			clk.advance(lease/2 + time.Second)
			h2.run() // renews h2 only
		}
		// h is fenced before h2 gets blocks, and h2 writes nothing
		// through the server either.
		l.pr.gate = make(chan struct{})
		get := blockGet("scsi", rw, sid2, 0, blk, 0)
		if res := h2.run(putfh(fh), get); res.Status != nfs4.NFS4ERR_LAYOUTTRYLATER {
			t.Fatalf("LAYOUTGET while fencing: %v", res.Status)
		}
		if res := h2.run(putfh(fh), writeOp(sid2, 0, []byte("x"))); res.Status != nfs4.NFS4ERR_DELAY {
			t.Fatalf("WRITE while fencing: %v", res.Status)
		}
		close(l.pr.gate)
		nfs4.WaitFences(srv)
		extents(t, h2.run(putfh(fh), get))
		if !l.pr.has(fmt.Sprintf("preempt %#x", uint64(h.cl))) {
			t.Fatalf("not fenced: %v", l.pr.calls)
		}
	})
}

// TestBlockTruncate: a client truncating its file gives its layouts
// back first, RFC 8154 2.4.8: they may cover blocks freed.
func TestBlockTruncate(t *testing.T) {
	l := newBlockLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	fh, sid := l.open(h, "blk", "f", nfs4.OPEN4_SHARE_ACCESS_BOTH)
	extents(t, h.run(putfh(fh), blockGet("blk", nfs4.LAYOUTIOMODE4_RW, sid, 0, blk, 0)))
	size := nfs4.Fattr4Size(0)
	if res := h.run(putfh(fh), setattr(attrs(nfs4.FATTR4_SIZE, &size))); res.Status != nfs4.NFS4ERR_DELAY {
		t.Fatalf("SETATTR: %v", res.Status)
	}
	r := (<-h.got).args.Argarray[1].Opcblayoutrecall
	if r.CloraType != nfs4.LAYOUT4_BLOCK_VOLUME {
		t.Fatalf("recall of type %v", r.CloraType)
	}
	ret := layoutReturn(nfs4.LAYOUTIOMODE4_ANY, returnFile(r.CloraRecall.LorLayout.LorStateid, 0, nfs4.NFS4_UINT64_MAX))
	ret.Oplayoutreturn.LoraLayoutType = r.CloraType
	if res := h.run(putfh(fh), ret); res.Status != nfs4.NFS4_OK {
		t.Fatalf("LAYOUTRETURN: %v", res.Status)
	}
	if res := h.run(putfh(fh), setattr(attrs(nfs4.FATTR4_SIZE, &size))); res.Status != nfs4.NFS4_OK {
		t.Fatalf("SETATTR once returned: %v", res.Status)
	}
	// Its own WRITE through the server recalls nothing.
	extents(t, h.run(putfh(fh), blockGet("blk", nfs4.LAYOUTIOMODE4_RW, sid, 0, blk, 0)))
	if res := h.run(putfh(fh), writeOp(sid, 0, []byte("x"))); res.Status != nfs4.NFS4_OK {
		t.Fatalf("WRITE: %v", res.Status)
	}
}
