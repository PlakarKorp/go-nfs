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
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// The metadata server side of pNFS, RFC 8881 12 and 13: a files layout
// striping each file of an export over its data servers, which share
// its file system and accept the stateids it hands out unchecked
// ("loose coupling", 13.9.1). A recalled or revoked layout is not
// fenced on the data servers.

// stripeUnit returns the stripe unit of export e.
func stripeUnit(e *export.Export) uint32 {
	if e.StripeUnit == 0 {
		return 1 << 20
	}
	return e.StripeUnit
}

// layoutTypes returns the layout types export e serves.
func layoutTypes(e *export.Export) Fattr4FsLayoutTypes {
	if e == nil || len(e.DataServers) == 0 {
		return Fattr4FsLayoutTypes{}
	}
	return Fattr4FsLayoutTypes{LAYOUT4_NFSV4_1_FILES}
}

// deviceOf returns the device of export e: its data servers.
func deviceOf(e *export.Export) Deviceid4 {
	var d Deviceid4
	binary.BigEndian.PutUint32(d[:], e.ID())
	return d
}

// mds reports whether the server hands out layouts.
func (srv *Server) mds() bool {
	for _, e := range srv.Exports.All() {
		if len(e.DataServers) > 0 {
			return true
		}
	}
	return false
}

// pnfsFlags returns the pNFS roles of EXCHANGE_ID for a client asking
// for flags.
func (srv *Server) pnfsFlags(flags Uint32T) Uint32T {
	var r Uint32T
	if srv.DataServer && flags&EXCHGID4_FLAG_USE_PNFS_DS != 0 {
		r |= EXCHGID4_FLAG_USE_PNFS_DS
	}
	if srv.mds() {
		r |= EXCHGID4_FLAG_USE_PNFS_MDS
	}
	if r == 0 {
		r = EXCHGID4_FLAG_USE_NON_PNFS
	}
	return r
}

// layoutFile resolves the current file for a layout operation.
func (c *compound) layoutFile(typ Layouttype4) (*file, Nfsstat4) {
	if c.cur.set() && c.cur.exp == nil {
		return nil, NFS4ERR_LAYOUTUNAVAILABLE
	}
	f, s := c.curFile()
	switch {
	case s != NFS4_OK:
		return nil, s
	case len(f.exp.DataServers) == 0:
		return nil, NFS4ERR_LAYOUTUNAVAILABLE
	case typ != LAYOUT4_NFSV4_1_FILES:
		return nil, NFS4ERR_UNKNOWN_LAYOUTTYPE
	}
	return f, NFS4_OK
}

// layoutGet implements LAYOUTGET, RFC 8881 18.43: a layout of the whole
// file, whatever range was asked.
func (c *compound) layoutGet(a *LAYOUTGET4args) *LAYOUTGET4res {
	fail := func(s Nfsstat4) *LAYOUTGET4res { return &LAYOUTGET4res{LogrStatus: s} }
	f, s := c.layoutFile(a.LogaLayoutType)
	if s != NFS4_OK {
		return fail(s)
	}
	if a.LogaIomode != LAYOUTIOMODE4_READ && a.LogaIomode != LAYOUTIOMODE4_RW {
		return fail(NFS4ERR_BADIOMODE)
	}
	if a.LogaLength < a.LogaMinlength || a.LogaMinlength > NFS4_UINT64_MAX-Length4(a.LogaOffset) {
		return fail(NFS4ERR_INVAL)
	}
	at, s := f.attr()
	if s != NFS4_OK {
		return fail(s)
	}
	if !isReg(at.Type) {
		return fail(c.wrongType(at.Type))
	}
	if a.LogaIomode == LAYOUTIOMODE4_RW && f.exp.ReadOnly {
		return fail(NFS4ERR_ROFS)
	}
	var e xdr.Encoder
	_ = (&Nfsv41FileLayout4{NflDeviceid: deviceOf(f.exp), NflUtil: NflUtil4(stripeUnit(f.exp)),
		NflFhList: []NfsFh4{NfsFh4(f.key())}}).MarshalXDR(&e) // in-memory values encode
	lo := Layout4{LoLength: NFS4_UINT64_MAX, LoIomode: a.LogaIomode,
		LoContent: LayoutContent4{LocType: LAYOUT4_NFSV4_1_FILES, LocBody: e.Bytes()}}
	// The result's size: return_on_close, stateid, one layout.
	if need := 4 + 16 + 4 + 8 + 8 + 4 + 4 + 4 + (len(lo.LoContent.LocBody)+3)&^3; int(a.LogaMaxcount) < need {
		return fail(NFS4ERR_TOOSMALL)
	}
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	key := f.key()
	g, s := c.grantOf(&a.LogaStateid, layoutGrant)
	switch {
	case s == NFS4_OK && g.key != key:
		return fail(NFS4ERR_BAD_STATEID)
	case s == NFS4_OK:
	case s == NFS4ERR_OLD_STATEID:
		return fail(s)
	default:
		x, s := c.findState(&a.LogaStateid)
		if s != NFS4_OK {
			return fail(s)
		}
		if x.file != key {
			return fail(NFS4ERR_BAD_STATEID)
		}
		open := x
		if x.open != nil {
			open = x.open
		}
		if a.LogaIomode == LAYOUTIOMODE4_RW && open.access&OPEN4_SHARE_ACCESS_WRITE == 0 {
			return fail(NFS4ERR_OPENMODE)
		}
		for _, x := range st.byKey[key] {
			if x.cl == c.cl && x.kind == layoutGrant {
				g = x
			}
		}
	}
	switch {
	case g != nil && !g.recalled.IsZero():
		return fail(NFS4ERR_RECALLCONFLICT)
	case st.busy(key):
		return fail(NFS4ERR_LAYOUTTRYLATER)
	case g == nil:
		g = &grant{kind: layoutGrant, other: st.newOther(c.cl), cl: c.cl, key: key, exp: f.exp}
		st.addGrant(g)
	}
	g.seq++
	g.iomodes |= 1 << a.LogaIomode
	return &LAYOUTGET4res{LogrResok4: &LAYOUTGET4resok{LogrStateid: g.wire(), LogrLayout: []Layout4{lo}}}
}

// layoutReturn implements LAYOUTRETURN, RFC 8881 18.44.
func (c *compound) layoutReturn(a *LAYOUTRETURN4args) *LAYOUTRETURN4res {
	fail := func(s Nfsstat4) *LAYOUTRETURN4res { return &LAYOUTRETURN4res{LorrStatus: s} }
	switch {
	case a.LoraIomode < LAYOUTIOMODE4_READ || a.LoraIomode > LAYOUTIOMODE4_ANY:
		return fail(NFS4ERR_INVAL)
	case a.LoraReclaim:
		return fail(NFS4ERR_NO_GRACE)
	case a.LoraLayoutType != LAYOUT4_NFSV4_1_FILES:
		return fail(NFS4ERR_UNKNOWN_LAYOUTTYPE)
	}
	st := c.srv.st
	switch a.LoraLayoutreturn.LrReturntype {
	case LAYOUTRETURN4_FILE:
		r := a.LoraLayoutreturn.LrLayout
		f, s := c.layoutFile(a.LoraLayoutType)
		if s != NFS4_OK {
			return fail(s)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		g, s := c.grantOf(&r.LrfStateid, layoutGrant)
		switch {
		case s != NFS4_OK:
			return fail(s)
		case g.key != f.key():
			return fail(NFS4ERR_BAD_STATEID)
		}
		if r.LrfOffset == 0 && r.LrfLength == NFS4_UINT64_MAX && st.giveBack(g, a.LoraIomode) {
			return &LAYOUTRETURN4res{LorrStateid: &LayoutreturnStateid{}}
		}
		g.seq++
		sid := g.wire()
		return &LAYOUTRETURN4res{LorrStateid: &LayoutreturnStateid{LrsPresent: true, LrsStateid: &sid}}
	case LAYOUTRETURN4_FSID:
		if !c.cur.set() {
			return fail(NFS4ERR_NOFILEHANDLE)
		}
		fallthrough
	default:
		st.mu.Lock()
		defer st.mu.Unlock()
		fsid := a.LoraLayoutreturn.LrReturntype == LAYOUTRETURN4_FSID
		for _, g := range st.grants {
			if g.cl == c.cl && g.kind == layoutGrant && (!fsid || g.exp == c.cur.exp) {
				st.giveBack(g, a.LoraIomode)
			}
		}
		return &LAYOUTRETURN4res{LorrStateid: &LayoutreturnStateid{}}
	}
}

// giveBack takes the iomode of layout g back, and reports whether g went
// with it. Called with st.mu.
func (st *state) giveBack(g *grant, mode Layoutiomode4) bool {
	if mode == LAYOUTIOMODE4_ANY {
		g.iomodes = 0
	}
	if g.iomodes &^= 1 << mode; g.iomodes != 0 {
		return false
	}
	st.dropGrant(g)
	return true
}

// layoutCommit implements LAYOUTCOMMIT, RFC 8881 18.42: the data servers
// wrote to the file system, the size can only have grown with them.
func (c *compound) layoutCommit(a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	fail := func(s Nfsstat4) *LAYOUTCOMMIT4res { return &LAYOUTCOMMIT4res{LocrStatus: s} }
	if a.LocaReclaim {
		return fail(NFS4ERR_NO_GRACE)
	}
	f, s := c.layoutFile(LAYOUT4_NFSV4_1_FILES)
	if s != NFS4_OK {
		return fail(s)
	}
	st := c.srv.st
	st.mu.Lock()
	g, s := c.grantOf(&a.LocaStateid, layoutGrant)
	switch {
	case s != NFS4_OK:
	case g.key != f.key():
		s = NFS4ERR_BAD_STATEID
	case g.iomodes&(1<<LAYOUTIOMODE4_RW) == 0:
		s = NFS4ERR_BADIOMODE
	}
	st.mu.Unlock()
	if s != NFS4_OK {
		return fail(s)
	}
	at, s := f.attr()
	if s != NFS4_OK {
		return fail(s)
	}
	ok := &LAYOUTCOMMIT4resok{}
	if end := uint64(a.LocaLastWriteOffset.NoOffset) + 1; a.LocaLastWriteOffset.NoNewoffset && end > at.Size {
		if _, err := f.fs.SetAttr(f.ctx, f.h, &vfs.SetAttr{Size: &end}, nil); err != nil {
			return fail(statusOf(err))
		}
		ok.LocrNewsize = Newsize4{NsSizechanged: true, NsSize: Length4(end)}
	}
	return &LAYOUTCOMMIT4res{LocrResok4: ok}
}

// exportOfDevice returns the export whose device is d.
func (srv *Server) exportOfDevice(d Deviceid4) *export.Export {
	for _, e := range srv.Exports.All() {
		if len(e.DataServers) > 0 && deviceOf(e) == d {
			return e
		}
	}
	return nil
}

// getDeviceInfo implements GETDEVICEINFO, RFC 8881 18.40.
func (c *compound) getDeviceInfo(a *GETDEVICEINFO4args) *GETDEVICEINFO4res {
	fail := func(s Nfsstat4) *GETDEVICEINFO4res { return &GETDEVICEINFO4res{GdirStatus: s} }
	if a.GdiaLayoutType != LAYOUT4_NFSV4_1_FILES {
		return fail(NFS4ERR_UNKNOWN_LAYOUTTYPE)
	}
	e := c.srv.exportOfDevice(a.GdiaDeviceId)
	if e == nil {
		return fail(NFS4ERR_NOENT)
	}
	da := Nfsv41FileLayoutDsAddr4{}
	for i, ds := range e.DataServers {
		addrs, err := c.netaddrs(ds)
		if err != nil {
			return fail(NFS4ERR_SERVERFAULT)
		}
		da.NfldaStripeIndices = append(da.NfldaStripeIndices, Uint32T(i))
		da.NfldaMultipathDsList = append(da.NfldaMultipathDsList, addrs)
	}
	var enc xdr.Encoder
	_ = da.MarshalXDR(&enc) // in-memory values encode
	body := enc.Bytes()
	// The result's size: layout type, body, notification bitmap.
	if need := Count4(4 + 4 + (len(body)+3)&^3 + 4); a.GdiaMaxcount < need {
		return &GETDEVICEINFO4res{GdirStatus: NFS4ERR_TOOSMALL, GdirMincount: need}
	}
	return &GETDEVICEINFO4res{GdirResok4: &GETDEVICEINFO4resok{
		GdirDeviceAddr: DeviceAddr4{DaLayoutType: LAYOUT4_NFSV4_1_FILES, DaAddrBody: body}, GdirNotification: Bitmap()}}
}

// netaddrs returns the universal addresses of data server ds, host:port.
func (c *compound) netaddrs(ds string) (MultipathList4, error) {
	host, port, err := net.SplitHostPort(ds)
	if err != nil {
		return nil, fmt.Errorf("data server %s: %w", ds, err)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("data server %s: %w", ds, err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(c.ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("data server %s: %w", ds, err)
	}
	var l MultipathList4
	for _, ip := range ips {
		l = append(l, uaddr(netip.AddrPortFrom(ip.Unmap(), uint16(p))))
	}
	return l, nil
}

// uaddr returns the netaddr4 of a TCP address, RFC 5665 5.2.3.
func uaddr(ap netip.AddrPort) Netaddr4 {
	netid := "tcp"
	if ap.Addr().Is6() {
		netid = "tcp6"
	}
	return Netaddr4{NaRNetid: netid, NaRAddr: fmt.Sprintf("%s.%d.%d", ap.Addr(), ap.Port()>>8, ap.Port()&0xff)}
}

// getDeviceList implements GETDEVICELIST, RFC 8881 18.41.
func (c *compound) getDeviceList(a *GETDEVICELIST4args) *GETDEVICELIST4res {
	if c.cur.set() && c.cur.exp == nil {
		return &GETDEVICELIST4res{GdlrStatus: NFS4ERR_NOTSUPP}
	}
	f, s := c.curFile()
	switch {
	case s != NFS4_OK:
		return &GETDEVICELIST4res{GdlrStatus: s}
	case a.GdlaLayoutType != LAYOUT4_NFSV4_1_FILES:
		return &GETDEVICELIST4res{GdlrStatus: NFS4ERR_UNKNOWN_LAYOUTTYPE}
	case a.GdlaCookie > 1:
		return &GETDEVICELIST4res{GdlrStatus: NFS4ERR_BAD_COOKIE}
	}
	ok := &GETDEVICELIST4resok{GdlrCookie: 1, GdlrEof: true}
	if a.GdlaCookie == 0 && len(f.exp.DataServers) > 0 {
		ok.GdlrDeviceidList = []Deviceid4{deviceOf(f.exp)}
	}
	return &GETDEVICELIST4res{GdlrResok4: ok}
}
