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
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// The client side of the pNFS block volume (RFC 5663) and SCSI (RFC
// 8154) layouts: a file's READs and WRITEs go to the extents of the
// device its layout maps it onto, found by its signature or its SCSI
// name. Each WRITE is committed with LAYOUTCOMMIT as it is made: data
// on the device never waits on a layout the server may revoke, and the
// WRITE goes to the server when the commit fails. Only Linux finds
// devices; elsewhere the client does not ask for these layouts.

// volume is a device the extents of block layouts are on, read and
// written in whole blocks of blockAlign.
type volume interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Sync() error
	// Close closes the device, unregistering the key of a SCSI one.
	Close() error
}

// volumeOpener finds the devices of block layouts.
type volumeOpener interface {
	// bySignature opens the device whose contents match sigs.
	bySignature(sigs []PnfsBlockSigComponent4) (volume, error)
	// byName opens the SCSI logical unit v names, registering its key.
	byName(v *PnfsScsiBaseVolumeInfo4) (volume, error)
}

// blockAlign is the alignment of the extents the client uses: the
// largest block size servers use, as direct I/O needs.
const blockAlign = 4096

// volEntry is a device of the client, opened once.
type volEntry struct {
	mu   sync.Mutex
	done bool
	v    volume
	err  error
}

// blockExtent is an extent of a block layout.
type blockExtent struct {
	off, n, storage uint64
	state           PnfsBlockExtentState4
	id              Deviceid4
	vol             volume
}

func (e *blockExtent) end() uint64 { return e.off + e.n }

// blockLayout are the extents of the block or SCSI layout of a file.
type blockLayout struct {
	mu   sync.Mutex
	exts []blockExtent
	// size is the size of the file last seen.
	size uint64
	// wmu orders the writes of partial blocks, read, changed and
	// written back (RFC 8154 2.4.7).
	wmu sync.Mutex
}

// covers reports whether l covers I/O of mode of n bytes at off.
func (l *layout) covers(mode Layoutiomode4, off int64, n int) bool {
	if l.blk == nil {
		return true
	}
	_, ok := l.blk.pieces(uint64(off), uint64(off)+uint64(n), mode == LAYOUTIOMODE4_RW)
	return ok
}

// adopt takes the extents of old, the same layout on the server, that
// l does not cover.
func (l *layout) adopt(old *layout) {
	if l.blk == nil || old.blk == nil {
		return
	}
	b, o := l.blk, old.blk
	o.mu.Lock()
	defer o.mu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.size = max(b.size, o.size)
	lo, hi := b.exts[0].off, b.exts[len(b.exts)-1].end()
	for _, e := range o.exts {
		if e.off < lo {
			head := e
			head.n = min(e.end(), lo) - e.off
			b.exts = append(b.exts, head)
		}
		if e.end() > hi {
			tail := e
			tail.off = max(e.off, hi)
			tail.storage += tail.off - e.off
			tail.n = e.end() - tail.off
			b.exts = append(b.exts, tail)
		}
	}
	slices.SortFunc(b.exts, func(x, y blockExtent) int { return cmp.Compare(x.off, y.off) })
}

// pieces returns the extents of the blocks from a to b, cut to them,
// and whether they cover all of it, for a write if write is set.
func (b *blockLayout) pieces(a, z uint64, write bool) ([]blockExtent, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !write {
		z = min(z, b.size)
	}
	a = a / blockAlign * blockAlign
	var out []blockExtent
	for _, e := range b.exts {
		if a >= z {
			break
		}
		if e.end() <= a {
			continue
		}
		if e.off > a || write && e.state != PNFS_BLOCK_READ_WRITE_DATA && e.state != PNFS_BLOCK_INVALID_DATA {
			return nil, false
		}
		p := e
		p.off, p.storage = a, e.storage+a-e.off
		p.n = min(e.end(), z) - a
		out = append(out, p)
		a = p.end()
	}
	return out, a >= z
}

// written marks the blocks from a to z written.
func (b *blockLayout) written(a, z, end uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.size = max(b.size, end)
	var out []blockExtent
	for _, e := range b.exts {
		if e.state != PNFS_BLOCK_INVALID_DATA || e.end() <= a || e.off >= z {
			out = append(out, e)
			continue
		}
		// Split off the parts before and after, then mark the middle.
		for _, cut := range [][2]uint64{{e.off, max(e.off, a)}, {max(e.off, a), min(e.end(), z)}, {min(e.end(), z), e.end()}} {
			if cut[0] == cut[1] {
				continue
			}
			p := e
			p.off, p.n, p.storage = cut[0], cut[1]-cut[0], e.storage+cut[0]-e.off
			if cut[0] >= a && cut[1] <= z {
				p.state = PNFS_BLOCK_READ_WRITE_DATA
			}
			out = append(out, p)
		}
	}
	b.exts = out
}

// ranged reports whether layouts of type t map ranges of a file, rather
// than the whole of it.
func ranged(t Layouttype4) bool { return t == LAYOUT4_BLOCK_VOLUME || t == LAYOUT4_SCSI }

// blockLayoutArgs asks for the range of the I/O of n bytes at off in a
// block or SCSI LAYOUTGET, all of it to write.
func blockLayoutArgs(a *LAYOUTGET4args, off int64, n int) {
	if !ranged(a.LogaLayoutType) {
		return
	}
	a.LogaOffset, a.LogaLength, a.LogaMaxcount = Offset4(off), Length4(max(n, 1)), 1<<16
	if a.LogaIomode == LAYOUTIOMODE4_RW {
		a.LogaMinlength = a.LogaLength
	}
}

// blockDecoder is the block volume or the SCSI layout, of type typ.
type blockDecoder struct{ typ Layouttype4 }

// layout takes the extents of the layout in order, their devices open.
func (d blockDecoder) layout(ctx context.Context, c *Client, l *layout, body []byte) error {
	var bl PnfsBlockLayout4
	if err := bl.UnmarshalXDR(xdr.NewDecoder(body)); err != nil {
		return errNoLayout
	}
	mode := LAYOUTIOMODE4_READ
	if l.rw {
		mode = LAYOUTIOMODE4_RW
	}
	b := &blockLayout{}
	for _, x := range bl.BloExtents {
		e := blockExtent{off: uint64(x.BexFileOffset), n: uint64(x.BexLength), storage: uint64(x.BexStorageOffset),
			state: x.BexState, id: x.BexVolId}
		if !usable(&e, b.exts, mode) {
			return errNoLayout // copy-on-write, misaligned or out of order
		}
		if e.state != PNFS_BLOCK_NONE_DATA {
			v, err := c.volume(ctx, d.typ, e.id)
			if err != nil {
				return err
			}
			e.vol = v
		}
		b.exts = append(b.exts, e)
	}
	l.blk = b
	return nil
}

// device finds and opens the device of a da_addr_body.
func (d blockDecoder) device(body []byte) (*device, error) {
	if volumes == nil {
		return nil, errNoDevice
	}
	dec := xdr.NewDecoder(body)
	var v volume
	var err error
	if d.typ == LAYOUT4_BLOCK_VOLUME {
		var da PnfsBlockDeviceaddr4
		if err := da.UnmarshalXDR(dec); err != nil || len(da.BdaVolumes) != 1 || da.BdaVolumes[0].BvSimpleInfo == nil {
			return nil, errNoLayout // only simple volumes
		}
		v, err = volumes.bySignature(da.BdaVolumes[0].BvSimpleInfo.BsvDs)
	} else {
		var da PnfsScsiDeviceaddr4
		if err := da.UnmarshalXDR(dec); err != nil || len(da.SdaVolumes) != 1 || da.SdaVolumes[0].SvSimpleInfo == nil {
			return nil, errNoLayout // only base volumes
		}
		v, err = volumes.byName(da.SdaVolumes[0].SvSimpleInfo)
	}
	if err != nil {
		return nil, err
	}
	return &device{vol: v}, nil
}

func (blockDecoder) returned(*layout) []byte { return nil }

// usable reports whether extent e of a layout of mode can follow exts:
// aligned, in order, and of the states RFC 8154 2.4.1 allows but
// copy-on-write, which the client does not do.
func usable(e *blockExtent, exts []blockExtent, mode Layoutiomode4) bool {
	if e.off%blockAlign != 0 || e.n%blockAlign != 0 || e.storage%blockAlign != 0 || e.n == 0 || e.end() < e.off ||
		len(exts) > 0 && e.off < exts[len(exts)-1].end() {
		return false
	}
	if mode == LAYOUTIOMODE4_RW {
		return e.state == PNFS_BLOCK_READ_WRITE_DATA || e.state == PNFS_BLOCK_INVALID_DATA
	}
	return e.state == PNFS_BLOCK_READ_DATA || e.state == PNFS_BLOCK_NONE_DATA
}

// volume returns the device id of a layout of type typ, opened.
func (c *Client) volume(ctx context.Context, typ Layouttype4, id Deviceid4) (volume, error) {
	c.mu.Lock()
	if c.vols == nil {
		c.vols = map[Deviceid4]*volEntry{}
	}
	ve := c.vols[id]
	if ve == nil {
		ve = &volEntry{}
		c.vols[id] = ve
	}
	c.mu.Unlock()
	ve.mu.Lock()
	if !ve.done {
		ve.v, ve.err = c.openVolume(ctx, typ, id)
		ve.done = true
	}
	v, err := ve.v, ve.err
	ve.mu.Unlock()
	if err != nil {
		c.mu.Lock()
		if c.vols[id] == ve {
			delete(c.vols, id) // the next layout tries again
		}
		c.mu.Unlock()
		return nil, err
	}
	return v, nil
}

// openVolume finds and opens device id of a layout of type typ.
func (c *Client) openVolume(ctx context.Context, typ Layouttype4, id Deviceid4) (volume, error) {
	res, err := c.Compound(ctx, []NfsArgop4{{Argop: OP_GETDEVICEINFO, Opgetdeviceinfo: &GETDEVICEINFO4args{
		GdiaDeviceId: id, GdiaLayoutType: typ, GdiaMaxcount: 1 << 16,
	}}})
	if err != nil {
		return nil, err
	}
	d, err := layoutDecoders[typ].device(res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody)
	if err != nil {
		return nil, err
	}
	return d.vol, nil
}

// forgetVolume closes device id after an I/O error, RFC 8154 2.4.10.5:
// it is looked up again, and its key registered again, by the next
// layout using it.
func (c *Client) forgetVolume(id Deviceid4, v volume) {
	c.mu.Lock()
	ve := c.vols[id]
	if ve == nil || ve.v != v {
		c.mu.Unlock()
		return
	}
	delete(c.vols, id)
	c.mu.Unlock()
	_ = v.Close() // the device failed already
}

// closeVolumes closes the devices of the client.
func (c *Client) closeVolumes() {
	c.mu.Lock()
	vols := c.vols
	c.vols = nil
	c.mu.Unlock()
	for _, ve := range vols {
		ve.mu.Lock() // waits for an open in flight
		if ve.v != nil {
			_ = ve.v.Close() // the client is going
		}
		ve.v, ve.err, ve.done = nil, errNoLayout, true
		ve.mu.Unlock()
	}
}

// blockFailed stops using l and the device of e after an I/O error: the
// I/O goes to the server.
func (file *File) blockFailed(l *layout, e *blockExtent) {
	c := file.fs.Client
	if file.ctx.Err() != nil {
		return
	}
	c.stats.layoutFallbacks.Add(1)
	c.dropLayout(l)
	if e != nil {
		c.forgetVolume(e.id, e.vol)
	}
}

// span is the part of extent e from lo to hi, in its whole blocks: those
// from bstart to bend, the first at pos on the device.
type span struct {
	lo, hi, bstart, bend uint64
	pos                  int64
}

func spanOf(e *blockExtent, lo, hi uint64) span {
	lo, hi = max(lo, e.off), min(hi, e.end())
	s := span{lo: lo, hi: hi, bstart: lo / blockAlign * blockAlign, bend: (hi + blockAlign - 1) / blockAlign * blockAlign}
	s.pos = int64(e.storage + s.bstart - e.off)
	return s
}

// blockAlignUp returns n rounded up to whole blocks.
func blockAlignUp(n uint64) uint64 { return (n + blockAlign - 1) / blockAlign * blockAlign }

// blockReadAt reads count bytes at off from the device of l; ok is
// false when the read must go to the server instead.
func (file *File) blockReadAt(l *layout, off int64, count int) (data []byte, eof, ok bool) {
	b := l.blk
	start, end := uint64(off), uint64(off)+uint64(count)
	size, ok := file.blockSize(b, end)
	if !ok {
		return nil, false, false
	}
	if start >= size {
		return nil, true, true
	}
	end = min(end, size)
	ps, ok := b.pieces(start, blockAlignUp(end), false)
	if !ok {
		return nil, false, false
	}
	return file.blockRead(l, ps, start, end, size)
}

// blockWriteAt writes data at off on the device of l; ok is false when
// the write must go to the server instead.
func (file *File) blockWriteAt(l *layout, off int64, data []byte) (int, bool) {
	b := l.blk
	start, end := uint64(off), uint64(off)+uint64(len(data))
	if start%blockAlign != 0 || end%blockAlign != 0 {
		b.wmu.Lock()
		defer b.wmu.Unlock()
	}
	ps, ok := b.pieces(start, blockAlignUp(end), true)
	if !ok {
		return 0, false
	}
	return file.blockWrite(l, ps, start, data)
}

// blockSize returns the size of the file of b, asked for when I/O up to
// end goes past what it knows.
func (file *File) blockSize(b *blockLayout, end uint64) (uint64, bool) {
	b.mu.Lock()
	size := b.size
	b.mu.Unlock()
	if end <= size {
		return size, true
	}
	a, err := file.fs.getattr(file.ctx, file.h)
	if err != nil {
		return 0, false
	}
	b.mu.Lock()
	b.size = a.Size
	b.mu.Unlock()
	return a.Size, true
}

// blockRead reads the bytes from off to end of the file, of size, from
// the extents ps: unwritten extents and holes read as zeros.
func (file *File) blockRead(l *layout, ps []blockExtent, off, end, size uint64) ([]byte, bool, bool) {
	data := make([]byte, end-off)
	for i := range ps {
		e := &ps[i]
		if e.state != PNFS_BLOCK_READ_DATA && e.state != PNFS_BLOCK_READ_WRITE_DATA {
			continue // zeros
		}
		s := spanOf(e, off, end)
		buf := make([]byte, s.bend-s.bstart)
		if _, err := e.vol.ReadAt(buf, s.pos); err != nil {
			file.blockFailed(l, e)
			return nil, false, false
		}
		copy(data[s.lo-off:s.hi-off], buf[s.lo-s.bstart:])
	}
	file.fs.Client.stats.layoutIO.Add(1)
	return data, end >= size, true
}

// blockWrite writes data at off on the extents ps in whole blocks,
// keeping what the written blocks held around it and zeroing the rest of
// the unwritten ones, then commits it.
func (file *File) blockWrite(l *layout, ps []blockExtent, off uint64, data []byte) (int, bool) {
	end := off + uint64(len(data))
	var synced []volume
	for i := range ps {
		e := &ps[i]
		s := spanOf(e, off, end)
		buf := make([]byte, s.bend-s.bstart)
		if e.state == PNFS_BLOCK_READ_WRITE_DATA && s.lo != s.bstart {
			if _, err := e.vol.ReadAt(buf[:blockAlign], s.pos); err != nil {
				file.blockFailed(l, e)
				return 0, false
			}
		}
		if last := len(buf) - blockAlign; e.state == PNFS_BLOCK_READ_WRITE_DATA && s.hi != s.bend && (last > 0 || s.lo == s.bstart) {
			if _, err := e.vol.ReadAt(buf[last:], s.pos+int64(last)); err != nil {
				file.blockFailed(l, e)
				return 0, false
			}
		}
		copy(buf[s.lo-s.bstart:], data[s.lo-off:s.hi-off])
		if _, err := e.vol.WriteAt(buf, s.pos); err != nil {
			file.blockFailed(l, e)
			return 0, false
		}
		if !slices.Contains(synced, e.vol) {
			if err := e.vol.Sync(); err != nil {
				file.blockFailed(l, e)
				return 0, false
			}
			synced = append(synced, e.vol)
		}
	}
	if err := file.blockCommit(l, ps, end); err != nil {
		file.blockFailed(l, nil)
		return 0, false
	}
	l.blk.written(ps[0].off, ps[len(ps)-1].end(), end)
	file.fs.Client.stats.layoutIO.Add(1)
	return len(data), true
}

// blockCommit tells the server the extents ps were written, the file
// now ending at end at least: RFC 5663 2.3.2, RFC 8154 2.4.2.
func (file *File) blockCommit(l *layout, ps []blockExtent, end uint64) error {
	var enc xdr.Encoder
	if l.typ == LAYOUT4_SCSI {
		u := PnfsScsiLayoutupdate4{SluCommitList: []PnfsScsiRange4{{SrFileOffset: Offset4(ps[0].off),
			SrLength: Length4(ps[len(ps)-1].end() - ps[0].off)}}}
		_ = u.MarshalXDR(&enc) // in-memory values encode
	} else {
		var u PnfsBlockLayoutupdate4
		for _, e := range ps {
			u.BluCommitList = append(u.BluCommitList, PnfsBlockExtent4{BexVolId: e.id, BexFileOffset: Offset4(e.off),
				BexLength: Length4(e.n), BexStorageOffset: Offset4(e.storage), BexState: PNFS_BLOCK_READ_WRITE_DATA})
		}
		_ = u.MarshalXDR(&enc) // in-memory values encode
	}
	c := file.fs.Client
	c.mu.Lock()
	sid := l.sid
	c.mu.Unlock()
	sid.Seqid = 0 // the current one: recalls and LAYOUTGETs move it on
	_, err := c.Compound(file.ctx, []NfsArgop4{opPutfh(l.fh), {Argop: OP_LAYOUTCOMMIT, Oplayoutcommit: &LAYOUTCOMMIT4args{
		LocaOffset: Offset4(ps[0].off), LocaLength: Length4(ps[len(ps)-1].end() - ps[0].off), LocaStateid: sid,
		LocaLastWriteOffset: Newoffset4{NoNewoffset: true, NoOffset: Offset4(end - 1)},
		LocaLayoutupdate:    Layoutupdate4{LouType: l.typ, LouBody: enc.Bytes()},
	}}})
	if err != nil {
		return errors.Join(errNoLayout, err)
	}
	return nil
}
