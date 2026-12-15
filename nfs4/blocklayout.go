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

package nfs4

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// The metadata server side of the pNFS block volume (RFC 5663) and SCSI
// (RFC 8154) layouts: clients read and write the extents of a file on
// the device of a vfs.BlockLayouts file system, which they find by its
// signature or its SCSI name. A client holding a writable layout on a
// file excludes all others (RFC 8154 2.4.7); the server recalls their
// layouts before it changes the file, its own included before it frees
// blocks. On SCSI devices the server holds a persistent reservation
// that only registered clients may access, and preempts the key of a
// client whose layouts it revokes.

// mdsKey is the reservation key of the server, apart from the keys of
// clients, their client IDs, whose upper half is odd.
const mdsKey uint64 = 0x676f6e6673000000 // "gonfs"

// prKey returns the reservation key of a client.
func prKey(cl *client) uint64 { return uint64(cl.id) }

// maxBlockAlloc bounds what a writable layout allocates past what the
// client needs.
const maxBlockAlloc = 64 << 20

// blockExtentSize is the size of an encoded pnfs_block_extent4.
const blockExtentSize = NFS4_DEVICEID4_SIZE + 8 + 8 + 8 + 4

// blockDriver is the block volume or the SCSI layout, of type typ.
type blockDriver struct{ typ Layouttype4 }

func (d blockDriver) get(c *compound, f *file, at *vfs.Attr, a *LAYOUTGET4args) *LAYOUTGET4res {
	return c.blockLayoutGet(f, blockLayoutsOf(f.exp), at.Size, a)
}

func (d blockDriver) commit(c *compound, f *file, at *vfs.Attr, a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	return c.blockLayoutCommit(f, blockLayoutsOf(f.exp), at.Size, a)
}

// devices is the device of the file system, the only one.
func (blockDriver) devices(*export.Export) []uint32 { return []uint32{0} }

func (d blockDriver) device(c *compound, e *export.Export, n uint32) ([]byte, Nfsstat4) {
	if n != 0 {
		return nil, NFS4ERR_NOENT
	}
	return c.blockDeviceInfo(e, d.typ)
}

func (blockDriver) returned(*Server, []byte, []byte) Nfsstat4 { return NFS4_OK }

// blockLayoutsOf returns the file system of export e if it serves block
// or SCSI layouts, nil otherwise.
func blockLayoutsOf(e *export.Export) vfs.BlockLayouts {
	if !offers(e, LAYOUT4_BLOCK_VOLUME) && !offers(e, LAYOUT4_SCSI) {
		return nil
	}
	return e.FS.(vfs.BlockLayouts) // export.Table.Add checked it
}

// layoutBlksize returns the layout_blksize of export e: the stripe unit
// of files layouts, the block size of block layouts.
func layoutBlksize(ctx context.Context, e *export.Export) uint32 {
	if bl := blockLayoutsOf(e); bl != nil {
		if d, err := bl.BlockDevice(ctx); err == nil {
			return d.BlockSize
		}
	}
	return stripeUnit(e)
}

// layoutWant is a client a layout was recalled for, and since when.
type layoutWant struct {
	cl    *client
	since time.Time
}

// recallsOwn reports whether a change t recalls layout g of the client
// making it: block layouts on files whose blocks it may free, lest the
// client write into blocks given to another file (RFC 8154 2.4.8).
func recallsOwn(g *grant, t touch) bool {
	return g.kind == layoutGrant && t.typ == noNotify && blockLayoutsOf(g.exp) != nil
}

// blockWrite is the change of a WRITE to the file of a block layout
// export: it recalls the layouts other clients hold on it (RFC 8154
// 2.4.7). The function returned ends it.
func (c *compound) blockWrite(f *file) (func(), Nfsstat4) {
	if blockLayoutsOf(f.exp) == nil {
		return func() {}, NFS4_OK
	}
	c.srv.st.mu.Lock()
	fencing := c.srv.st.fencing[f.exp] > 0
	c.srv.st.mu.Unlock()
	if fencing {
		// The blocks the server would write may be freed ones a fenced
		// client still writes.
		return nil, NFS4ERR_DELAY
	}
	cs, st := c.begin(touch{key: f.key(), typ: dataTouch})
	if st != NFS4_OK {
		return nil, st
	}
	return func() { cs.end(c, false) }, NFS4_OK
}

// dataTouch is a change of a file's data, which a client makes knowing
// of its own layouts.
const dataTouch NotifyType4 = -2

// blockConflicts recalls the layouts of other clients a layout of mode
// on the file of key conflicts with, and reports whether the client
// must try later. Called with st.mu; unlocks it to send the recalls.
func (c *compound) blockConflicts(key string, mode Layoutiomode4) bool {
	st := c.srv.st
	now := c.srv.now()
	if w, ok := st.layoutWants[key]; ok && w.cl != c.cl && now.Sub(w.since) < c.srv.Lease {
		return true
	}
	var recall []*grant
	wait := false
	for _, g := range append([]*grant(nil), st.byKey[key]...) {
		switch {
		case g.cl == c.cl || g.kind != layoutGrant:
		case mode != LAYOUTIOMODE4_RW && g.iomodes&(1<<LAYOUTIOMODE4_RW) == 0:
			// Readers share.
		case g.cl.expired(), !g.recalled.IsZero() && now.Sub(g.recalled) > c.srv.Lease:
			st.revokeGrant(g)
		case !g.recalled.IsZero():
			wait = true
		default:
			g.recalled = now
			g.seq++
			recall = append(recall, g)
		}
	}
	if !wait && len(recall) == 0 {
		delete(st.layoutWants, key)
		return false
	}
	if st.layoutWants == nil {
		st.layoutWants = map[string]layoutWant{}
	}
	for k, w := range st.layoutWants {
		if now.Sub(w.since) >= c.srv.Lease {
			delete(st.layoutWants, k)
		}
	}
	st.layoutWants[key] = layoutWant{c.cl, now}
	st.mu.Unlock()
	for _, g := range recall {
		c.srv.recall(c.ctx, g)
	}
	st.mu.Lock()
	return true
}

// blockRange returns the range of a file of size, in blocks of bs, a
// layout for a covers: past the end of the file only to write, and to
// write maxBlockAlloc at most unless the client needs more.
func blockRange(a *LAYOUTGET4args, size uint64, bs uint64) (off, length uint64) {
	off = uint64(a.LogaOffset) / bs * bs
	want := uint64(a.LogaLength)
	if a.LogaIomode == LAYOUTIOMODE4_RW {
		if want > maxBlockAlloc {
			want = max(maxBlockAlloc, uint64(a.LogaMinlength))
		}
	} else {
		want = min(want, max(size, uint64(a.LogaOffset))-uint64(a.LogaOffset))
	}
	end := uint64(a.LogaOffset) + want
	if end < uint64(a.LogaOffset) || end > 1<<62 {
		end = 1 << 62
	}
	end = max(end, uint64(a.LogaOffset)+1)
	return off, (end+bs-1)/bs*bs - off
}

// blockExtents returns the extents of a layout of mode from those of the
// file system.
func blockExtents(dev Deviceid4, xs []vfs.Extent, mode Layoutiomode4) []PnfsBlockExtent4 {
	var out []PnfsBlockExtent4
	for _, x := range xs {
		e := PnfsBlockExtent4{BexVolId: dev, BexFileOffset: Offset4(x.FileOffset), BexLength: Length4(x.Length),
			BexStorageOffset: Offset4(x.StorageOffset), BexState: PNFS_BLOCK_NONE_DATA}
		switch {
		case x.State == vfs.ExtentWritten && mode == LAYOUTIOMODE4_RW:
			e.BexState = PNFS_BLOCK_READ_WRITE_DATA
		case x.State == vfs.ExtentWritten:
			e.BexState = PNFS_BLOCK_READ_DATA
		case x.State == vfs.ExtentUnwritten && mode == LAYOUTIOMODE4_RW:
			e.BexState = PNFS_BLOCK_INVALID_DATA
		default:
			// RFC 8154 2.4.1: readable layouts hold no invalid data.
			e.BexStorageOffset = 0
		}
		out = append(out, e)
	}
	return out
}

// blockLayoutGet is LAYOUTGET on a block or SCSI layout export: the
// extents from the block holding the offset, allocated when writable.
func (c *compound) blockLayoutGet(f *file, bl vfs.BlockLayouts, size uint64, a *LAYOUTGET4args) *LAYOUTGET4res {
	fail := func(s Nfsstat4) *LAYOUTGET4res { return &LAYOUTGET4res{LogrStatus: s} }
	dev, err := bl.BlockDevice(f.ctx)
	if err != nil {
		return fail(statusOf(err))
	}
	// The result's size: return_on_close, stateid, one layout of one
	// extent at least.
	const overhead = 4 + 16 + 4 + 8 + 8 + 4 + 4 + 4 + 4
	if int(a.LogaMaxcount) < overhead+blockExtentSize {
		return fail(NFS4ERR_TOOSMALL)
	}
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	key := f.key()
	g, s := c.layoutGrantOf(key, a)
	switch {
	case s != NFS4_OK:
		return fail(s)
	case g != nil && !g.recalled.IsZero():
		return fail(NFS4ERR_RECALLCONFLICT)
	case st.busy(key), c.blockConflicts(key, a.LogaIomode), st.fencing[f.exp] > 0:
		return fail(NFS4ERR_LAYOUTTRYLATER)
	}
	off, length := blockRange(a, size, uint64(dev.BlockSize))
	write := a.LogaIomode == LAYOUTIOMODE4_RW
	xs, err := bl.MapBlocks(f.ctx, f.h, off, length, write)
	if errors.Is(err, syscall.ENOSPC) && write {
		// What the client needs may fit where what it asked for did not.
		need := *a
		need.LogaLength = max(need.LogaMinlength, 1)
		off, length = blockRange(&need, size, uint64(dev.BlockSize))
		xs, err = bl.MapBlocks(f.ctx, f.h, off, length, write)
	}
	if err != nil {
		return fail(statusOf(err))
	}
	exts := blockExtents(deviceID(f.exp, 0), xs, a.LogaIomode)
	exts = exts[:min(len(exts), (int(a.LogaMaxcount)-overhead)/blockExtentSize)]
	last := exts[len(exts)-1]
	end := uint64(last.BexFileOffset) + uint64(last.BexLength)
	if end-uint64(a.LogaOffset) < uint64(a.LogaMinlength) && (a.LogaIomode == LAYOUTIOMODE4_RW || end < size) {
		return fail(NFS4ERR_TOOSMALL)
	}
	var e xdr.Encoder
	_ = (&PnfsBlockLayout4{BloExtents: exts}).MarshalXDR(&e) // in-memory values encode
	if g == nil {
		g = &grant{kind: layoutGrant, typ: a.LogaLayoutType, other: st.newOther(c.cl), cl: c.cl, key: key, exp: f.exp}
		st.addGrant(g)
	}
	g.seq++
	g.iomodes |= 1 << a.LogaIomode
	lo := Layout4{LoOffset: Offset4(off), LoLength: Length4(end - off), LoIomode: a.LogaIomode,
		LoContent: LayoutContent4{LocType: a.LogaLayoutType, LocBody: e.Bytes()}}
	return &LAYOUTGET4res{LogrResok4: &LAYOUTGET4resok{LogrStateid: g.wire(), LogrLayout: []Layout4{lo}}}
}

// blockLayoutCommit is LAYOUTCOMMIT on a block or SCSI layout export:
// the blocks the client wrote become the file's, RFC 5663 2.3.2 and RFC
// 8154 2.4.2.
func (c *compound) blockLayoutCommit(f *file, bl vfs.BlockLayouts, size uint64, a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	fail := func(s Nfsstat4) *LAYOUTCOMMIT4res { return &LAYOUTCOMMIT4res{LocrStatus: s} }
	var ranges []vfs.Extent
	d := xdr.NewDecoder(a.LocaLayoutupdate.LouBody)
	switch {
	case len(a.LocaLayoutupdate.LouBody) == 0: // only the size, as pynfs BLOCK3 sends
	case a.LocaLayoutupdate.LouType == LAYOUT4_SCSI:
		var u PnfsScsiLayoutupdate4
		if err := u.UnmarshalXDR(d); err != nil || d.Len() != 0 {
			return fail(NFS4ERR_BADXDR)
		}
		for _, r := range u.SluCommitList {
			ranges = append(ranges, vfs.Extent{FileOffset: uint64(r.SrFileOffset), Length: uint64(r.SrLength)})
		}
	default:
		var u PnfsBlockLayoutupdate4
		if err := u.UnmarshalXDR(d); err != nil || d.Len() != 0 {
			return fail(NFS4ERR_BADXDR)
		}
		for _, e := range u.BluCommitList {
			// Linux sends no storage offset: the file's own extents
			// say where the data went.
			ranges = append(ranges, vfs.Extent{FileOffset: uint64(e.BexFileOffset), Length: uint64(e.BexLength)})
		}
	}
	var end uint64
	if a.LocaLastWriteOffset.NoNewoffset {
		end = uint64(a.LocaLastWriteOffset.NoOffset) + 1
	}
	if err := bl.CommitBlocks(f.ctx, f.h, ranges, end); err != nil {
		return fail(statusOf(err))
	}
	ok := &LAYOUTCOMMIT4resok{}
	if end > size {
		ok.LocrNewsize = Newsize4{NsSizechanged: true, NsSize: Length4(end)}
	}
	return &LAYOUTCOMMIT4res{LocrResok4: ok}
}

// blockDeviceInfo is GETDEVICEINFO of a block or SCSI layout export:
// the device's signature, or its SCSI name and the client's key, the
// device then reserved for registered initiators.
func (c *compound) blockDeviceInfo(e *export.Export, typ Layouttype4) (body []byte, s Nfsstat4) {
	dev, err := blockLayoutsOf(e).BlockDevice(c.ctx)
	if err != nil {
		return nil, statusOf(err)
	}
	var enc xdr.Encoder
	if typ == LAYOUT4_BLOCK_VOLUME {
		var sigs []PnfsBlockSigComponent4
		for _, s := range dev.Signature {
			sigs = append(sigs, PnfsBlockSigComponent4{BscSigOffset: Int64T(s.Offset), BscContents: s.Contents})
		}
		_ = (&PnfsBlockDeviceaddr4{BdaVolumes: []PnfsBlockVolume4{{Type: PNFS_BLOCK_VOLUME_SIMPLE,
			BvSimpleInfo: &PnfsBlockSimpleVolumeInfo4{BsvDs: sigs}}}}).MarshalXDR(&enc) // in-memory values encode
		return enc.Bytes(), NFS4_OK
	}
	if dev.SCSI == nil {
		return nil, NFS4ERR_INVAL
	}
	if err := e.FS.(vfs.PersistentReservations).Reserve(c.ctx, mdsKey); err != nil {
		return nil, statusOf(err)
	}
	_ = (&PnfsScsiDeviceaddr4{SdaVolumes: []PnfsScsiVolume4{{Type: PNFS_SCSI_VOLUME_BASE,
		SvSimpleInfo: &PnfsScsiBaseVolumeInfo4{SbvCodeSet: PnfsScsiCodeSet(dev.SCSI.CodeSet),
			SbvDesignatorType: PnfsScsiDesignatorType(dev.SCSI.DesignatorType), SbvDesignator: dev.SCSI.Designator,
			SbvPrKey: Uint64T(prKey(c.cl))}}}}).MarshalXDR(&enc) // in-memory values encode
	return enc.Bytes(), NFS4_OK
}

// fence fences the client of layout g off the SCSI device it covers,
// RFC 8154 2.4.10.4: its I/O fails from then on, in flight included.
// Called with st.mu as g goes.
func (st *state) fence(g *grant) {
	if g.kind != layoutGrant || g.typ != LAYOUT4_SCSI {
		return
	}
	// A device can take its time to preempt, or forever: LIO over
	// tcm_loop deadlocks on PREEMPT AND ABORT. Not with st.mu then, and
	// no block of the export is handed out until the client is off it.
	if st.fencing == nil {
		st.fencing = map[*export.Export]int{}
	}
	st.fencing[g.exp]++
	pr, victim := g.exp.FS.(vfs.PersistentReservations), prKey(g.cl)
	st.fences.Add(1)
	go func() {
		defer st.fences.Done()
		// A device that fails to preempt fails the client's I/O as
		// well: there is nothing more to do than the RFC's preemption.
		_ = pr.Preempt(context.Background(), mdsKey, victim)
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.fencing[g.exp]--; st.fencing[g.exp] == 0 {
			delete(st.fencing, g.exp)
		}
	}()
}
