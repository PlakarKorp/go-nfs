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
	"slices"
	"strconv"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// The metadata server side of pNFS, RFC 8881 12: layouts of the files
// of an export over its data servers, which share its file system, or
// over the device of its file system (blocklayout.go). Data servers are
// loosely coupled (RFC 8881 13.9.1, RFC 8435 2): they accept the I/O of
// the clients unchecked, and a recalled or revoked layout is not fenced
// on them. What differs between the layout types is a layoutDriver.

// layoutDriver is a layout type the server hands out.
type layoutDriver interface {
	// get answers LAYOUTGET a on file f, of attributes at, checked.
	get(c *compound, f *file, at *vfs.Attr, a *LAYOUTGET4args) *LAYOUTGET4res
	// commit answers LAYOUTCOMMIT a on file f, of attributes at, of a
	// layout of the client.
	commit(c *compound, f *file, at *vfs.Attr, a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res
	// devices returns the numbers of the devices of export e.
	devices(e *export.Export) []uint32
	// device returns the da_addr_body of device n of export e.
	device(c *compound, e *export.Export, n uint32) ([]byte, Nfsstat4)
	// returned takes the lrf_body of a LAYOUTRETURN of file fh.
	returned(srv *Server, fh, body []byte) Nfsstat4
}

// layoutDrivers are the layout types the server knows.
var layoutDrivers = map[Layouttype4]layoutDriver{
	LAYOUT4_NFSV4_1_FILES: filesLayout{},
	LAYOUT4_FLEX_FILES:    flexLayout{},
	LAYOUT4_BLOCK_VOLUME:  blockDriver{LAYOUT4_BLOCK_VOLUME},
	LAYOUT4_SCSI:          blockDriver{LAYOUT4_SCSI},
}

// stripeUnit returns the stripe unit of export e.
func stripeUnit(e *export.Export) uint32 {
	if e.StripeUnit == 0 {
		return 1 << 20
	}
	return e.StripeUnit
}

// layoutTypes returns the layout types export e serves.
func layoutTypes(e *export.Export) Fattr4FsLayoutTypes {
	t := Fattr4FsLayoutTypes{}
	if e != nil {
		for _, l := range e.Layouts {
			t = append(t, Layouttype4(l))
		}
	}
	return t
}

// offers reports whether export e serves layouts of type typ.
func offers(e *export.Export, typ Layouttype4) bool {
	return slices.Contains(e.Layouts, export.Layout(typ))
}

// deviceID returns the ID of device n of export e.
func deviceID(e *export.Export, n uint32) Deviceid4 {
	var d Deviceid4
	binary.BigEndian.PutUint32(d[:], e.ID())
	binary.BigEndian.PutUint32(d[4:], n)
	return d
}

// mds reports whether the server hands out layouts.
func (srv *Server) mds() bool {
	for _, e := range srv.Exports.All() {
		if len(e.Layouts) > 0 {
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
	case len(f.exp.Layouts) == 0:
		return nil, NFS4ERR_LAYOUTUNAVAILABLE
	case !offers(f.exp, typ):
		return nil, NFS4ERR_UNKNOWN_LAYOUTTYPE
	}
	return f, NFS4_OK
}

// layoutGet implements LAYOUTGET, RFC 8881 18.43.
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
	return layoutDrivers[a.LogaLayoutType].get(c, f, at, a)
}

// wholeLayout answers LAYOUTGET a on file f with a layout of the whole
// file of loc_body body, whatever range was asked, or s if it failed.
func (c *compound) wholeLayout(f *file, a *LAYOUTGET4args, body []byte, s Nfsstat4) *LAYOUTGET4res {
	fail := func(s Nfsstat4) *LAYOUTGET4res { return &LAYOUTGET4res{LogrStatus: s} }
	if s != NFS4_OK {
		return fail(s)
	}
	lo := Layout4{LoLength: NFS4_UINT64_MAX, LoIomode: a.LogaIomode,
		LoContent: LayoutContent4{LocType: a.LogaLayoutType, LocBody: body}}
	// The result's size: return_on_close, stateid, one layout.
	if need := 4 + 16 + 4 + 8 + 8 + 4 + 4 + 4 + (len(lo.LoContent.LocBody)+3)&^3; int(a.LogaMaxcount) < need {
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
	case st.busy(key):
		return fail(NFS4ERR_LAYOUTTRYLATER)
	case g == nil:
		g = &grant{kind: layoutGrant, typ: a.LogaLayoutType, other: st.newOther(c.cl), cl: c.cl, key: key, exp: f.exp}
		st.addGrant(g)
	}
	g.seq++
	g.iomodes |= 1 << a.LogaIomode
	return &LAYOUTGET4res{LogrResok4: &LAYOUTGET4resok{LogrStateid: g.wire(), LogrLayout: []Layout4{lo}}}
}

// layoutGrantOf returns the layout of the type of LAYOUTGET a the client
// holds on file key, nil if none, from the stateid of a: one of its
// layout stateids, of any seqid since LAYOUTGETs go in parallel (RFC
// 8881 12.5.3), or a stateid of an open, lock or delegation of key.
// Called with st.mu.
func (c *compound) layoutGrantOf(key string, a *LAYOUTGET4args) (*grant, Nfsstat4) {
	sid := a.LogaStateid
	g, s := c.grantOf(&sid, layoutGrant)
	if s == NFS4ERR_OLD_STATEID {
		sid.Seqid = 0
		g, s = c.grantOf(&sid, layoutGrant)
	}
	switch {
	case s == NFS4_OK && (g.key != key || g.typ != a.LogaLayoutType):
		return nil, NFS4ERR_BAD_STATEID
	case s == NFS4_OK:
		return g, NFS4_OK
	}
	x, s := c.findState(&a.LogaStateid)
	if s != NFS4_OK {
		return nil, s
	}
	if x.file != key {
		return nil, NFS4ERR_BAD_STATEID
	}
	open := x
	if x.open != nil {
		open = x.open
	}
	if a.LogaIomode == LAYOUTIOMODE4_RW && open.access&OPEN4_SHARE_ACCESS_WRITE == 0 {
		return nil, NFS4ERR_OPENMODE
	}
	for _, x := range c.srv.st.byKey[key] {
		if x.cl == c.cl && x.kind == layoutGrant && x.typ == a.LogaLayoutType {
			g = x
		}
	}
	return g, NFS4_OK
}

// layoutReturn implements LAYOUTRETURN, RFC 8881 18.44.
func (c *compound) layoutReturn(a *LAYOUTRETURN4args) *LAYOUTRETURN4res {
	fail := func(s Nfsstat4) *LAYOUTRETURN4res { return &LAYOUTRETURN4res{LorrStatus: s} }
	typ := a.LoraLayoutType
	switch {
	case a.LoraIomode < LAYOUTIOMODE4_READ || a.LoraIomode > LAYOUTIOMODE4_ANY:
		return fail(NFS4ERR_INVAL)
	case a.LoraReclaim:
		return fail(NFS4ERR_NO_GRACE)
	case layoutDrivers[typ] == nil:
		return fail(NFS4ERR_UNKNOWN_LAYOUTTYPE)
	}
	st := c.srv.st
	switch a.LoraLayoutreturn.LrReturntype {
	case LAYOUTRETURN4_FILE:
		r := a.LoraLayoutreturn.LrLayout
		f, s := c.layoutFile(typ)
		if s != NFS4_OK {
			return fail(s)
		}
		if s := layoutDrivers[typ].returned(c.srv, c.cur.raw, r.LrfBody); s != NFS4_OK {
			return fail(s)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		g, s := c.grantOf(&r.LrfStateid, layoutGrant)
		switch {
		case s != NFS4_OK:
			return fail(s)
		case g.key != f.key() || g.typ != typ:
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
			if g.cl == c.cl && g.kind == layoutGrant && g.typ == typ && (!fsid || g.exp == c.cur.exp) {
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

// layoutCommit implements LAYOUTCOMMIT, RFC 8881 18.42.
func (c *compound) layoutCommit(a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	fail := func(s Nfsstat4) *LAYOUTCOMMIT4res { return &LAYOUTCOMMIT4res{LocrStatus: s} }
	if a.LocaReclaim {
		return fail(NFS4ERR_NO_GRACE)
	}
	typ := a.LocaLayoutupdate.LouType
	f, s := c.layoutFile(typ)
	if s != NFS4_OK {
		return fail(s)
	}
	st := c.srv.st
	st.mu.Lock()
	g, s := c.grantOf(&a.LocaStateid, layoutGrant)
	if s == NFS4ERR_OLD_STATEID {
		// A recall moves the stateid on (RFC 8881 12.5.3) as the client
		// commits what it wrote before returning the layout: Linux does
		// so with the stateid it had, which knfsd accepts too.
		sid := a.LocaStateid
		sid.Seqid = 0
		g, s = c.grantOf(&sid, layoutGrant)
	}
	switch {
	case s != NFS4_OK:
	case g.key != f.key() || g.typ != typ:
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
	return layoutDrivers[typ].commit(c, f, at, a)
}

// commitSize answers LAYOUTCOMMIT a on file f of attributes at when the
// data servers wrote to the file system: the size can only have grown.
func (c *compound) commitSize(f *file, at *vfs.Attr, a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	fail := func(s Nfsstat4) *LAYOUTCOMMIT4res { return &LAYOUTCOMMIT4res{LocrStatus: s} }
	ok := &LAYOUTCOMMIT4resok{}
	if end := uint64(a.LocaLastWriteOffset.NoOffset) + 1; a.LocaLastWriteOffset.NoNewoffset && end > at.Size {
		if _, err := f.fs.SetAttr(f.ctx, f.h, &vfs.SetAttr{Size: &end}, nil); err != nil {
			return fail(statusOf(err))
		}
		ok.LocrNewsize = Newsize4{NsSizechanged: true, NsSize: Length4(end)}
	}
	return &LAYOUTCOMMIT4res{LocrResok4: ok}
}

// layoutOf checks that sid is a layout of the client on the current
// file.
func (c *compound) layoutOf(sid *Stateid4) Nfsstat4 {
	if !c.cur.set() {
		return NFS4ERR_NOFILEHANDLE
	}
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	g, s := c.grantOf(sid, layoutGrant)
	if s == NFS4_OK && g.key != string(c.cur.raw) {
		s = NFS4ERR_BAD_STATEID
	}
	return s
}

// layoutError implements LAYOUTERROR, RFC 7862 15.6: errors a client
// met on the data servers, reported as RFC 8435 10 has it. With shared
// storage there is nothing to repair: they are only reported.
func (c *compound) layoutError(a *LAYOUTERROR4args) *LAYOUTERROR4res {
	if s := c.layoutOf(&a.LeaStateid); s != NFS4_OK {
		return &LAYOUTERROR4res{LerStatus: s}
	}
	c.srv.reportLayoutError(c.cur.raw, FfIoerr4{FfieOffset: a.LeaOffset, FfieLength: a.LeaLength, FfieStateid: a.LeaStateid, FfieErrors: a.LeaErrors})
	return &LAYOUTERROR4res{}
}

// layoutStats implements LAYOUTSTATS, RFC 7862 15.7: the statistics are
// accepted and dropped.
func (c *compound) layoutStats(a *LAYOUTSTATS4args) *LAYOUTSTATS4res {
	return &LAYOUTSTATS4res{LsrStatus: c.layoutOf(&a.LsaStateid)}
}

// failKey is a data server of a file.
type failKey struct {
	file string
	dev  Deviceid4
}

// failure is the errors reported on a data server of a file within a
// lease: how many, since when.
type failure struct {
	n     int
	since time.Time
}

// maxFailing bounds the failures the server keeps.
const maxFailing = 4096

// reportLayoutError reports the data server errors of a client on file
// fh. A data server reported failing twice for a file within a lease,
// with no layout return in between that does not report it, is left out
// of its layouts for the rest of it: Linux retries a layout over a data
// server it cannot use forever, reporting it in every return (RFC 8435
// 2.2 leaves the server to hand out another layout or none). Once is not
// enough: the client may have got over the error.
func (srv *Server) reportLayoutError(fh []byte, e FfIoerr4) {
	st := srv.st
	now := srv.now()
	st.mu.Lock()
	for k, f := range st.failing {
		if now.Sub(f.since) >= srv.Lease {
			delete(st.failing, k)
		}
	}
	for _, de := range e.FfieErrors {
		k := failKey{string(fh), de.DeDeviceid}
		f, ok := st.failing[k]
		if !ok && len(st.failing) >= maxFailing {
			continue
		}
		if !ok {
			f.since = now
		}
		f.n++
		st.failing[k] = f
	}
	st.mu.Unlock()
	if srv.LayoutErrors != nil {
		srv.LayoutErrors(fh, e)
	}
}

// exportOfDevice returns the export of device d, and its number there.
func (srv *Server) exportOfDevice(d Deviceid4) (*export.Export, uint32) {
	n := binary.BigEndian.Uint32(d[4:])
	for _, e := range srv.Exports.All() {
		if len(e.Layouts) > 0 && deviceID(e, n) == d {
			return e, n
		}
	}
	return nil, 0
}

// getDeviceInfo implements GETDEVICEINFO, RFC 8881 18.40.
func (c *compound) getDeviceInfo(a *GETDEVICEINFO4args) *GETDEVICEINFO4res {
	fail := func(s Nfsstat4) *GETDEVICEINFO4res { return &GETDEVICEINFO4res{GdirStatus: s} }
	drv := layoutDrivers[a.GdiaLayoutType]
	if drv == nil {
		return fail(NFS4ERR_UNKNOWN_LAYOUTTYPE)
	}
	e, n := c.srv.exportOfDevice(a.GdiaDeviceId)
	if e == nil || !offers(e, a.GdiaLayoutType) {
		return fail(NFS4ERR_NOENT)
	}
	body, s := drv.device(c, e, n)
	if s != NFS4_OK {
		return fail(s)
	}
	// The result's size: layout type, body, notification bitmap.
	if need := Count4(4 + 4 + (len(body)+3)&^3 + 4); a.GdiaMaxcount < need {
		return &GETDEVICEINFO4res{GdirStatus: NFS4ERR_TOOSMALL, GdirMincount: need}
	}
	return &GETDEVICEINFO4res{GdirResok4: &GETDEVICEINFO4resok{
		GdirDeviceAddr: DeviceAddr4{DaLayoutType: a.GdiaLayoutType, DaAddrBody: body}, GdirNotification: Bitmap()}}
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
	drv := layoutDrivers[a.GdlaLayoutType]
	switch {
	case s != NFS4_OK:
		return &GETDEVICELIST4res{GdlrStatus: s}
	case drv == nil:
		return &GETDEVICELIST4res{GdlrStatus: NFS4ERR_UNKNOWN_LAYOUTTYPE}
	case a.GdlaCookie > 1:
		return &GETDEVICELIST4res{GdlrStatus: NFS4ERR_BAD_COOKIE}
	}
	ok := &GETDEVICELIST4resok{GdlrCookie: 1, GdlrEof: true}
	if a.GdlaCookie == 0 && offers(f.exp, a.GdlaLayoutType) {
		for _, n := range drv.devices(f.exp) {
			ok.GdlrDeviceidList = append(ok.GdlrDeviceidList, deviceID(f.exp, n))
		}
	}
	return &GETDEVICELIST4res{GdlrResok4: ok}
}

// filesLayout is the files layout, RFC 8881 13: each file striped over
// all the data servers of its export, one device, under the handle of
// the metadata server.
type filesLayout struct{}

func (l filesLayout) get(c *compound, f *file, at *vfs.Attr, a *LAYOUTGET4args) *LAYOUTGET4res {
	body, s := l.layout(c.srv.st, f, at)
	return c.wholeLayout(f, a, body, s)
}

func (filesLayout) commit(c *compound, f *file, at *vfs.Attr, a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	return c.commitSize(f, at, a)
}

func (filesLayout) layout(_ *state, f *file, _ *vfs.Attr) ([]byte, Nfsstat4) {
	var e xdr.Encoder
	_ = (&Nfsv41FileLayout4{NflDeviceid: deviceID(f.exp, 0), NflUtil: NflUtil4(stripeUnit(f.exp)),
		NflFhList: []NfsFh4{NfsFh4(f.key())}}).MarshalXDR(&e) // in-memory values encode
	return e.Bytes(), NFS4_OK
}

func (filesLayout) devices(*export.Export) []uint32 { return []uint32{0} }

func (filesLayout) device(c *compound, e *export.Export, n uint32) ([]byte, Nfsstat4) {
	if n != 0 {
		return nil, NFS4ERR_NOENT
	}
	da := Nfsv41FileLayoutDsAddr4{}
	for i, ds := range e.DataServers {
		addrs, err := c.netaddrs(ds)
		if err != nil {
			return nil, NFS4ERR_SERVERFAULT
		}
		da.NfldaStripeIndices = append(da.NfldaStripeIndices, Uint32T(i))
		da.NfldaMultipathDsList = append(da.NfldaMultipathDsList, addrs)
	}
	var enc xdr.Encoder
	_ = da.MarshalXDR(&enc) // in-memory values encode
	return enc.Bytes(), NFS4_OK
}

func (filesLayout) returned(*Server, []byte, []byte) Nfsstat4 { return NFS4_OK }

// flexLayout is the flexible files layout, RFC 8435: each data server a
// device, the data servers of an export split into its mirrors, each
// striping the file over its own. They are any NFS servers: the client
// reads and writes there as the owner of the file, with the anonymous
// stateid, under the handle of the metadata server, which is the same
// in NFSv3.
type flexLayout struct{}

func (l flexLayout) get(c *compound, f *file, at *vfs.Attr, a *LAYOUTGET4args) *LAYOUTGET4res {
	body, s := l.layout(c.srv.st, f, at, a.LogaIomode)
	return c.wholeLayout(f, a, body, s)
}

func (flexLayout) commit(c *compound, f *file, at *vfs.Attr, a *LAYOUTCOMMIT4args) *LAYOUTCOMMIT4res {
	return c.commitSize(f, at, a)
}

func (flexLayout) layout(st *state, f *file, at *vfs.Attr, mode Layoutiomode4) ([]byte, Nfsstat4) {
	e := f.exp
	per := uint32(len(e.DataServers)) / e.Mirrors
	// The data servers write to the file system: its size is the
	// file's, there is nothing to commit.
	fl := FfLayout4{FflFlags: FF_FLAGS_NO_LAYOUTCOMMIT}
	if per > 1 {
		fl.FflStripeUnit = Length4(stripeUnit(e))
	}
	// RFC 8435 2.2.2: a read layout gives a user that is not the owner,
	// reading as the group or others.
	uid := at.UID
	if mode == LAYOUTIOMODE4_READ {
		uid++
	}
	ds := FfDataServer4{FfdsFhVers: []NfsFh4{NfsFh4(f.key())},
		FfdsUser:  Fattr4Owner(strconv.FormatUint(uint64(uid), 10)),
		FfdsGroup: Fattr4OwnerGroup(strconv.FormatUint(uint64(at.GID), 10))}
	for m := range e.Mirrors {
		var mirror FfMirror4
		up := true
		for i := range per {
			ds.FfdsDeviceid = deviceID(e, m*per+i+1)
			up = up && !st.failed(f.key(), ds.FfdsDeviceid)
			mirror.FfmDataServers = append(mirror.FfmDataServers, ds)
		}
		if up {
			fl.FflMirrors = append(fl.FflMirrors, mirror)
		}
	}
	if len(fl.FflMirrors) == 0 {
		return nil, NFS4ERR_LAYOUTUNAVAILABLE // the I/O goes to the server
	}
	var enc xdr.Encoder
	_ = fl.MarshalXDR(&enc) // in-memory values encode
	return enc.Bytes(), NFS4_OK
}

// failed reports whether data server d of file key was reported failing
// twice within a lease.
func (st *state) failed(key string, d Deviceid4) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	f := st.failing[failKey{key, d}]
	return f.n >= 2 && st.srv.now().Sub(f.since) < st.srv.Lease
}

// devices numbers the data servers from 1, 0 being the files layout's.
func (flexLayout) devices(e *export.Export) []uint32 {
	var ns []uint32
	for i := range e.DataServers {
		ns = append(ns, uint32(i)+1)
	}
	return ns
}

func (flexLayout) device(c *compound, e *export.Export, n uint32) ([]byte, Nfsstat4) {
	if n == 0 || int(n) > len(e.DataServers) {
		return nil, NFS4ERR_NOENT
	}
	addrs, err := c.netaddrs(e.DataServers[n-1])
	if err != nil {
		return nil, NFS4ERR_SERVERFAULT
	}
	v := e.DataServerVersion
	var enc xdr.Encoder
	_ = (&FfDeviceAddr4{FfdaNetaddrs: addrs, FfdaVersions: []FfDeviceVersions4{{FfdvVersion: Uint32T(v.Major), FfdvMinorversion: Uint32T(v.Minor),
		FfdvRsize: MaxIO, FfdvWsize: MaxIO}}}).MarshalXDR(&enc) // in-memory values encode
	return enc.Bytes(), NFS4_OK
}

// returned reports the errors of an ff_layoutreturn4, RFC 8435 9.3.
// Clients sending none at all are let through.
func (flexLayout) returned(srv *Server, fh, body []byte) Nfsstat4 {
	var r FfLayoutreturn4
	if len(body) != 0 {
		if err := xdr.Unmarshal(body, &r); err != nil {
			return NFS4ERR_BADXDR
		}
	}
	srv.forgetFailures(fh, r.FflrIoerrReport)
	for _, e := range r.FflrIoerrReport {
		srv.reportLayoutError(fh, e)
	}
	return NFS4_OK
}

// forgetFailures forgets the failures of the data servers of file fh a
// layout return does not report: the client got over them.
func (srv *Server) forgetFailures(fh []byte, report []FfIoerr4) {
	st := srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	for k := range st.failing {
		if k.file == string(fh) && !slices.ContainsFunc(report, func(e FfIoerr4) bool {
			return slices.ContainsFunc(e.FfieErrors, func(de DeviceError4) bool { return de.DeDeviceid == k.dev })
		}) {
			delete(st.failing, k)
		}
	}
}
