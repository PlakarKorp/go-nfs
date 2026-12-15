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
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// The client side of pNFS files layouts, RFC 8881 13: a file's READs
// and WRITEs go to the data servers its layout stripes it over, and to
// the server when a data server fails.

// layout is a files layout held on a file.
type layout struct {
	fh   []byte
	sid  Stateid4
	rw   bool
	unit uint64
	// first and poff are the stripe index and offset the pattern starts
	// at; fhs the handles by stripe index, or one for all; ds the data
	// server addresses by stripe index.
	first uint32
	poff  uint64
	fhs   [][]byte
	ds    []string

	// io counts the calls using the layout: it is returned once they
	// are done. gone is set once it must not be used for more, by the
	// first of those letting it go.
	io      sync.WaitGroup
	gone    atomic.Bool
	release sync.Once
	// last is the end of the data written through it, 0 if none.
	last atomic.Uint64
}

// let marks l gone and reports whether the caller is the first to let
// it go: the one to return it.
func (l *layout) let() bool {
	first := false
	l.release.Do(func() { first = true })
	l.gone.Store(true)
	return first
}

// wrote records data written through l up to end.
func (l *layout) wrote(end uint64) {
	for last := l.last.Load(); end > last && !l.last.CompareAndSwap(last, end); last = l.last.Load() {
	}
}

// errNoLayout is a layout the client cannot use.
var errNoLayout = errors.New("nfs4: unusable layout")

// at returns where the I/O of n bytes at off goes, and how much of it
// that stripe holds.
func (l *layout) at(off uint64, n int) (addr string, fh []byte, count int) {
	rel := off - l.poff
	stripe := rel / l.unit
	i := (stripe + uint64(l.first)) % uint64(len(l.ds))
	fh = l.fhs[0]
	if len(l.fhs) > 1 {
		fh = l.fhs[i]
	}
	return l.ds[i], fh, int(min(uint64(n), l.unit-rel%l.unit))
}

// pnfs reports whether the client may ask for layouts.
func (c *Client) pnfs() bool {
	return !c.opts.NoLayouts && c.minor > 0 && c.flags&EXCHGID4_FLAG_USE_PNFS_MDS != 0
}

// layoutFor returns a layout for I/O of mode on file, held until its
// done; nil when the I/O goes to the server.
func (c *Client) layoutFor(file *File, mode Layoutiomode4) *layout {
	key := string(file.h)
	sid := file.stateid()
	c.mu.Lock()
	if !c.pnfs() || c.unavail[file.fs.export] || file.nostate {
		c.mu.Unlock()
		return nil
	}
	if l := c.layouts[key]; l != nil && (l.rw || mode == LAYOUTIOMODE4_READ) {
		l.io.Add(1)
		c.mu.Unlock()
		return l
	}
	if l := c.layouts[key]; l != nil {
		sid = l.sid // RFC 8881 12.5.3: once one is held, its stateid
	}
	c.mu.Unlock()
	res, err := c.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_LAYOUTGET, Oplayoutget: &LAYOUTGET4args{
		LogaLayoutType: LAYOUT4_NFSV4_1_FILES, LogaIomode: mode, LogaLength: NFS4_UINT64_MAX,
		LogaStateid: sid, LogaMaxcount: 4096,
	}}})
	if err != nil {
		switch StatusOf(err) {
		case NFS4ERR_LAYOUTUNAVAILABLE, NFS4ERR_UNKNOWN_LAYOUTTYPE, NFS4ERR_NOTSUPP, NFS4ERR_OP_ILLEGAL:
			c.mu.Lock()
			c.unavail[file.fs.export] = true
			c.mu.Unlock()
		}
		return nil
	}
	ok := res.Resarray[1].Oplayoutget.LogrResok4
	l, err := c.decodeLayout(file.ctx, file.h, ok, mode)
	if err != nil {
		// Unusable here: give it back and stay off layouts.
		c.mu.Lock()
		c.unavail[file.fs.export] = true
		c.mu.Unlock()
		c.returnLayout(file.ctx, &layout{fh: file.h, sid: ok.LogrStateid})
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.layouts[key]; old != nil {
		old.let() // the same layout on the server
		l.last.Store(old.last.Load())
	}
	c.layouts[key] = l
	l.io.Add(1)
	return l
}

// decodeLayout returns the files layout of a LAYOUTGET for mode,
// errNoLayout if it has none the client can use.
func (c *Client) decodeLayout(ctx context.Context, fh []byte, ok *LAYOUTGET4resok, mode Layoutiomode4) (*layout, error) {
	for _, lo := range ok.LogrLayout {
		if lo.LoContent.LocType != LAYOUT4_NFSV4_1_FILES || lo.LoOffset != 0 || lo.LoLength != NFS4_UINT64_MAX ||
			lo.LoIomode < mode {
			continue
		}
		var fl Nfsv41FileLayout4
		d := xdr.NewDecoder(lo.LoContent.LocBody)
		if err := fl.UnmarshalXDR(d); err != nil {
			return nil, errNoLayout
		}
		unit := uint64(fl.NflUtil &^ NFL4_UFLG_MASK)
		if unit == 0 || fl.NflUtil&NFL4_UFLG_DENSE != 0 || len(fl.NflFhList) == 0 {
			return nil, errNoLayout
		}
		ds, err := c.device(ctx, fl.NflDeviceid)
		if err != nil {
			return nil, err
		}
		if len(fl.NflFhList) != 1 && len(fl.NflFhList) != len(ds) {
			return nil, errNoLayout
		}
		l := &layout{fh: fh, sid: ok.LogrStateid, rw: lo.LoIomode == LAYOUTIOMODE4_RW, unit: unit,
			first: uint32(fl.NflFirstStripeIndex) % uint32(len(ds)), poff: uint64(fl.NflPatternOffset), ds: ds}
		for _, h := range fl.NflFhList {
			l.fhs = append(l.fhs, h)
		}
		return l, nil
	}
	return nil, errNoLayout
}

// device returns the data server addresses of a device by stripe index.
func (c *Client) device(ctx context.Context, id Deviceid4) ([]string, error) {
	c.mu.Lock()
	ds, ok := c.devices[id]
	c.mu.Unlock()
	if ok {
		return ds, nil
	}
	res, err := c.Compound(ctx, []NfsArgop4{{Argop: OP_GETDEVICEINFO, Opgetdeviceinfo: &GETDEVICEINFO4args{
		GdiaDeviceId: id, GdiaLayoutType: LAYOUT4_NFSV4_1_FILES, GdiaMaxcount: 65536,
	}}})
	if err != nil {
		return nil, err
	}
	var da Nfsv41FileLayoutDsAddr4
	if err := da.UnmarshalXDR(xdr.NewDecoder(res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody)); err != nil {
		return nil, errNoLayout
	}
	for _, i := range da.NfldaStripeIndices {
		if int(i) >= len(da.NfldaMultipathDsList) {
			return nil, errNoLayout
		}
		addr, ok := hostPort(da.NfldaMultipathDsList[i])
		if !ok {
			return nil, errNoLayout
		}
		ds = append(ds, addr)
	}
	if len(ds) == 0 {
		return nil, errNoLayout
	}
	c.mu.Lock()
	c.devices[id] = ds
	c.mu.Unlock()
	return ds, nil
}

// hostPort returns the first TCP address of a data server, RFC 5665
// 5.2.3.
func hostPort(l MultipathList4) (string, bool) {
	for _, na := range l {
		if na.NaRNetid != "tcp" && na.NaRNetid != "tcp6" {
			continue
		}
		parts := strings.Split(na.NaRAddr, ".")
		if len(parts) < 3 {
			continue
		}
		hi, err1 := strconv.ParseUint(parts[len(parts)-2], 10, 8)
		lo, err2 := strconv.ParseUint(parts[len(parts)-1], 10, 8)
		ip, err3 := netip.ParseAddr(strings.Join(parts[:len(parts)-2], "."))
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		return netip.AddrPortFrom(ip, uint16(hi<<8|lo)).String(), true
	}
	return "", false
}

// dataServer returns the client of the data server at addr, connecting
// to it the first time.
func (c *Client) dataServer(ctx context.Context, addr string) (*Client, error) {
	c.mu.Lock()
	dial := c.dss[addr]
	if dial == nil {
		dial = sync.OnceValues(func() (*Client, error) {
			host, port, _ := net.SplitHostPort(addr) // from hostPort
			p, _ := strconv.Atoi(port)
			o := c.opts
			o.Port, o.Minor, o.ClientID, o.pnfs = p, 1, c.opts.ClientID+"/ds", EXCHGID4_FLAG_USE_PNFS_DS
			o.NoLayouts, o.DirDelegations = true, false
			return Dial(ctx, host, &o)
		})
		c.dss[addr] = dial
	}
	c.mu.Unlock()
	ds, err := dial()
	if err != nil {
		c.mu.Lock()
		delete(c.dss, addr) // the next I/O tries again
		c.mu.Unlock()
	}
	return ds, err
}

// dsIO runs op, a READ or WRITE at off of count bytes at most, on the
// data server of l holding off; ok is false when it must go to the
// server instead.
func (file *File) dsIO(l *layout, off int64, count int, op func(n int) NfsArgop4) (res *NfsResop4, n int, ok bool) {
	if l == nil || l.gone.Load() || uint64(off) < l.poff {
		return nil, 0, false
	}
	c := file.fs.Client
	addr, fh, n := l.at(uint64(off), count)
	ds, err := c.dataServer(file.ctx, addr)
	if err == nil {
		var r *COMPOUND4res
		if r, err = ds.Compound(file.ctx, []NfsArgop4{opPutfh(fh), op(n)}); err == nil {
			c.stats.layoutIO.Add(1)
			return &r.Resarray[1], n, true
		}
	}
	if file.ctx.Err() != nil {
		return nil, 0, false
	}
	c.stats.layoutFallbacks.Add(1)
	c.dropLayout(l)
	return nil, 0, false
}

// dropLayout stops using l and returns it once its I/O is done.
func (c *Client) dropLayout(l *layout) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.layouts[string(l.fh)] == l {
		delete(c.layouts, string(l.fh))
	}
	if l.let() {
		c.later(func(ctx context.Context) { c.returnLayout(ctx, l) })
	}
}

// returnLayout commits what was written through l and returns it, once
// the I/O using it is done.
func (c *Client) returnLayout(ctx context.Context, l *layout) {
	l.io.Wait()
	_ = c.layoutCommit(ctx, l) // Sync reports its failures
	_, err := c.Compound(ctx, []NfsArgop4{opPutfh(l.fh), {Argop: OP_LAYOUTRETURN, Oplayoutreturn: &LAYOUTRETURN4args{
		LoraLayoutType: LAYOUT4_NFSV4_1_FILES, LoraIomode: LAYOUTIOMODE4_ANY,
		LoraLayoutreturn: Layoutreturn4{LrReturntype: LAYOUTRETURN4_FILE, LrLayout: &LayoutreturnFile4{
			LrfLength: NFS4_UINT64_MAX, LrfStateid: l.sid}},
	}}})
	if StatusOf(err) == NFS4ERR_DELEG_REVOKED {
		c.freeStateid(ctx, l.sid)
	}
}

// layoutCommit tells the server of the data written through l, RFC 8881
// 18.42: it may have grown the file.
func (c *Client) layoutCommit(ctx context.Context, l *layout) error {
	last := l.last.Swap(0)
	if last == 0 {
		return nil
	}
	_, err := c.Compound(ctx, []NfsArgop4{opPutfh(l.fh), {Argop: OP_LAYOUTCOMMIT, Oplayoutcommit: &LAYOUTCOMMIT4args{
		LocaLength: Length4(last), LocaStateid: l.sid,
		LocaLastWriteOffset: Newoffset4{NoNewoffset: true, NoOffset: Offset4(last - 1)},
		LocaLayoutupdate:    Layoutupdate4{LouType: LAYOUT4_NFSV4_1_FILES},
	}}})
	if err != nil {
		l.wrote(last) // for the next one
	}
	return err
}

// closeLayout returns the layout of file h when the file is closed,
// once synced.
func (c *Client) closeLayout(ctx context.Context, h []byte) {
	c.mu.Lock()
	l := c.layouts[string(h)]
	if l == nil {
		c.mu.Unlock()
		return
	}
	delete(c.layouts, string(h))
	l.let()
	c.mu.Unlock()
	c.returnLayout(ctx, l)
}

// syncLayout commits the data written through the layout of file h.
func (c *Client) syncLayout(ctx context.Context, h []byte) error {
	c.mu.Lock()
	l := c.layouts[string(h)]
	c.mu.Unlock()
	if l == nil {
		return nil
	}
	return c.layoutCommit(ctx, l)
}

// layoutRecalled handles CB_LAYOUTRECALL, RFC 8881 20.3: the layouts
// recalled are returned once the I/O using them is done.
func (c *Client) layoutRecalled(a *CBLAYOUTRECALL4args) Nfsstat4 {
	if a.CloraType != LAYOUT4_NFSV4_1_FILES {
		return NFS4ERR_NOMATCHING_LAYOUT
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var recalled []*layout
	r := &a.CloraRecall
	for key, l := range c.layouts {
		if r.LorRecalltype == LAYOUTRECALL4_FILE && (key != string(r.LorLayout.LorFh) || l.sid.Other != r.LorLayout.LorStateid.Other) {
			continue
		}
		if r.LorRecalltype == LAYOUTRECALL4_FILE {
			l.sid = r.LorLayout.LorStateid
		}
		delete(c.layouts, key)
		l.let()
		recalled = append(recalled, l)
	}
	if len(recalled) == 0 {
		return NFS4ERR_NOMATCHING_LAYOUT
	}
	c.stats.recalls.Add(uint64(len(recalled)))
	for _, l := range recalled {
		c.later(func(ctx context.Context) { c.returnLayout(ctx, l) })
	}
	return NFS4_OK
}
