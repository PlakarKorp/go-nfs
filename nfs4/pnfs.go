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
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// The client side of pNFS, RFC 8881 12: a file's READs and WRITEs go to
// the data servers its layout stripes it over, or to the device it maps
// it onto (blockclient.go), and to the server when they fail. What
// differs between the layout types is a layoutDecoder.

// layout is a layout held on a file.
type layout struct {
	typ Layouttype4
	fh  []byte
	sid Stateid4
	rw  bool
	// flags are those of a flexible files layout.
	flags FfFlags4
	unit  uint64
	// first and poff are the stripe index and offset the pattern starts
	// at; mirrors the copies of the file, each its stripes by index.
	first   uint32
	poff    uint64
	mirrors [][]*dsFile
	// pref is the mirror reads go to first.
	pref atomic.Uint32

	// io counts the calls using the layout: it is returned once they
	// are done. gone is set once it must not be used for more, by the
	// first of those letting it go.
	io      sync.WaitGroup
	gone    atomic.Bool
	release sync.Once
	// last is the end of the data written through it, 0 if none.
	last atomic.Uint64

	// errs are the errors met on the data servers, reported when it is
	// returned.
	mu   sync.Mutex
	errs []FfIoerr4

	// blk are the extents of a block or SCSI layout.
	blk *blockLayout
}

// dsFile is a file on a data server: a stripe of a mirror.
type dsFile struct {
	dev          Deviceid4
	addr         string
	major, minor uint32
	fh           []byte
	// auth is the identity to use there, the client's when nil; sid the
	// stateid, the file's when nil.
	auth rpc.ClientAuth
	sid  *Stateid4
	// rsize and wsize bound the I/O, unbounded when zero.
	rsize, wsize uint32
}

// maxErrs bounds the errors a layout keeps for its return.
const maxErrs = 16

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

// failed records errors met on the data servers for I/O of n bytes at
// off.
func (l *layout) failed(off uint64, n int, errs []DeviceError4) FfIoerr4 {
	e := FfIoerr4{FfieOffset: Offset4(off), FfieLength: Length4(n), FfieStateid: l.sid, FfieErrors: errs}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.errs) < maxErrs {
		l.errs = append(l.errs, e)
	}
	return e
}

// errNoLayout is a layout the client cannot use.
var errNoLayout = errors.New("nfs4: unusable layout")

// errVersion is a device whose NFS versions the client cannot speak.
var errVersion = errors.New("nfs4: no NFS version of the device spoken")

// stripe returns the stripe index of off, and how much of n bytes from
// there that stripe holds.
func (l *layout) stripe(off uint64, n int) (int, int) {
	if l.unit == 0 {
		return 0, n
	}
	rel := off - l.poff
	i := (rel/l.unit + uint64(l.first)) % uint64(len(l.mirrors[0]))
	return int(i), int(min(uint64(n), l.unit-rel%l.unit))
}

// usable reports whether l may be used for I/O at off.
func (l *layout) usable(off int64) bool {
	return l != nil && !l.gone.Load() && uint64(off) >= l.poff
}

// pnfs reports whether the client may ask for layouts.
func (c *Client) pnfs() bool {
	return !c.opts.NoLayouts && c.minor > 0 && c.flags&EXCHGID4_FLAG_USE_PNFS_MDS != 0
}

// layoutPrefs returns the layout types the client uses, by preference.
func (c *Client) layoutPrefs() []Layouttype4 {
	if len(c.opts.Layouts) > 0 {
		return c.opts.Layouts
	}
	// Linux prefers flexible files too: mirrors, and errors reported.
	prefs := []Layouttype4{LAYOUT4_FLEX_FILES, LAYOUT4_NFSV4_1_FILES}
	if volumes != nil {
		// Where it finds devices, the client reads and writes them.
		prefs = append([]Layouttype4{LAYOUT4_SCSI, LAYOUT4_BLOCK_VOLUME}, prefs...)
	}
	return prefs
}

// layoutType returns the layout type to ask for on file, 0 for none,
// from those its file system offers (RFC 8881 5.12.1).
func (c *Client) layoutType(file *File) Layouttype4 {
	c.mu.Lock()
	typ, known := c.ltypes[file.fs.export]
	c.mu.Unlock()
	if known {
		return typ
	}
	res, err := c.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), opGetattr(FATTR4_FS_LAYOUT_TYPES)})
	if err != nil {
		return 0 // the next I/O asks again
	}
	a, _ := DecodeAttrs(&res.Resarray[1].Opgetattr.Resok4.ObjAttributes) // none usable if garbled
	offered, _ := Get[Fattr4FsLayoutTypes](a, FATTR4_FS_LAYOUT_TYPES)
	for _, t := range c.layoutPrefs() {
		if slices.Contains(offered, t) && layoutDecoders[t] != nil {
			typ = t
			break
		}
	}
	c.mu.Lock()
	c.ltypes[file.fs.export] = typ
	c.mu.Unlock()
	return typ
}

// layoutFor returns a layout for I/O of mode of n bytes at off on file,
// held until its done; nil when the I/O goes to the server.
func (c *Client) layoutFor(file *File, mode Layoutiomode4, off int64, n int) *layout {
	key := string(file.h)
	sid := file.stateid()
	c.mu.Lock()
	if typ, known := c.ltypes[file.fs.export]; !c.pnfs() || known && typ == 0 || file.nostate || file.nolayouts.Load() {
		c.mu.Unlock()
		return nil
	}
	if l := c.layouts[key]; l != nil && (l.rw || mode == LAYOUTIOMODE4_READ) && l.covers(mode, off, n) {
		if mode == LAYOUTIOMODE4_READ && l.rw && l.flags&FF_FLAGS_NO_READ_IO != 0 {
			// RFC 8435 5.1: not read with a read-write layout.
			c.mu.Unlock()
			return nil
		}
		l.io.Add(1)
		c.mu.Unlock()
		return l
	}
	if l := c.layouts[key]; l != nil {
		sid = l.sid // RFC 8881 12.5.3: once one is held, its stateid
	}
	c.mu.Unlock()
	typ := c.layoutType(file)
	if typ == 0 {
		return nil
	}
	get := &LAYOUTGET4args{LogaLayoutType: typ, LogaIomode: mode, LogaLength: NFS4_UINT64_MAX,
		LogaStateid: sid, LogaMaxcount: 4096}
	blockLayoutArgs(get, off, n)
	res, err := c.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_LAYOUTGET, Oplayoutget: get}})
	if err != nil {
		switch StatusOf(err) {
		case NFS4ERR_LAYOUTUNAVAILABLE:
			// RFC 8881 18.43.3: none for the file, for as long as it is
			// open here.
			file.nolayouts.Store(true)
		case NFS4ERR_UNKNOWN_LAYOUTTYPE, NFS4ERR_NOTSUPP, NFS4ERR_OP_ILLEGAL:
			c.mu.Lock()
			c.ltypes[file.fs.export] = 0
			c.mu.Unlock()
		}
		return nil
	}
	ok := res.Resarray[1].Oplayoutget.LogrResok4
	l, err := c.decodeLayout(file.ctx, file.h, ok, typ, mode)
	if err != nil {
		// Unusable here: give it back and stay off layouts.
		c.mu.Lock()
		c.ltypes[file.fs.export] = 0
		c.mu.Unlock()
		c.returnLayout(file.ctx, l)
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.layouts[key]; old != nil {
		old.let() // the same layout on the server
		l.last.Store(old.last.Load())
		l.adopt(old)
	}
	c.layouts[key] = l
	l.io.Add(1)
	return l
}

// layoutDecoder is a layout type the client uses.
type layoutDecoder interface {
	// layout fills l, its type, handle, stateid and iomode set, from
	// the loc_body of a layout.
	layout(ctx context.Context, c *Client, l *layout, body []byte) error
	// device decodes the da_addr_body of a device.
	device(body []byte) (*device, error)
	// returned returns the lrf_body of the LAYOUTRETURN of l.
	returned(l *layout) []byte
}

// layoutDecoders are the layout types the client knows.
var layoutDecoders = map[Layouttype4]layoutDecoder{
	LAYOUT4_NFSV4_1_FILES: filesDecoder{},
	LAYOUT4_FLEX_FILES:    flexDecoder{},
	LAYOUT4_BLOCK_VOLUME:  blockDecoder{LAYOUT4_BLOCK_VOLUME},
	LAYOUT4_SCSI:          blockDecoder{LAYOUT4_SCSI},
}

// device is a device of a layout type.
type device struct {
	// addrs are the data servers by stripe index.
	addrs []string
	// major and minor are the NFS version spoken there, vers its index
	// among those offered; rsize and wsize bound its I/O, tight is set
	// when it is tightly coupled.
	major, minor uint32
	vers         int
	rsize, wsize uint32
	tight        bool
	// vol is the device of a block or SCSI layout, open.
	vol volume
}

type deviceKey struct {
	typ Layouttype4
	id  Deviceid4
}

// decodeLayout returns the layout of type typ of a LAYOUTGET for mode,
// and errNoLayout if it has none the client can use: the layout is then
// only to be returned.
func (c *Client) decodeLayout(ctx context.Context, fh []byte, ok *LAYOUTGET4resok, typ Layouttype4, mode Layoutiomode4) (*layout, error) {
	l := &layout{typ: typ, fh: fh, sid: ok.LogrStateid}
	for _, lo := range ok.LogrLayout {
		whole := lo.LoOffset == 0 && lo.LoLength == NFS4_UINT64_MAX
		if lo.LoContent.LocType != typ || !whole && !ranged(typ) || lo.LoIomode < mode {
			continue
		}
		l.rw = lo.LoIomode == LAYOUTIOMODE4_RW
		return l, layoutDecoders[typ].layout(ctx, c, l, lo.LoContent.LocBody)
	}
	return l, errNoLayout
}

// device returns device id of layout type typ.
func (c *Client) device(ctx context.Context, typ Layouttype4, id Deviceid4) (*device, error) {
	key := deviceKey{typ, id}
	c.mu.Lock()
	d, ok := c.devices[key]
	c.mu.Unlock()
	if ok {
		return d, nil
	}
	res, err := c.Compound(ctx, []NfsArgop4{{Argop: OP_GETDEVICEINFO, Opgetdeviceinfo: &GETDEVICEINFO4args{
		GdiaDeviceId: id, GdiaLayoutType: typ, GdiaMaxcount: 65536,
	}}})
	if err != nil {
		return nil, err
	}
	if d, err = layoutDecoders[typ].device(res.Resarray[0].Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.devices[key] = d
	c.mu.Unlock()
	return d, nil
}

// filesDecoder is the files layout, RFC 8881 13.
type filesDecoder struct{}

func (filesDecoder) layout(ctx context.Context, c *Client, l *layout, body []byte) error {
	var fl Nfsv41FileLayout4
	if err := fl.UnmarshalXDR(xdr.NewDecoder(body)); err != nil {
		return errNoLayout
	}
	unit := uint64(fl.NflUtil &^ NFL4_UFLG_MASK)
	if unit == 0 || fl.NflUtil&NFL4_UFLG_DENSE != 0 || len(fl.NflFhList) == 0 {
		return errNoLayout
	}
	d, err := c.device(ctx, LAYOUT4_NFSV4_1_FILES, fl.NflDeviceid)
	if err != nil {
		return err
	}
	if len(fl.NflFhList) != 1 && len(fl.NflFhList) != len(d.addrs) {
		return errNoLayout
	}
	l.unit, l.first, l.poff = unit, uint32(fl.NflFirstStripeIndex)%uint32(len(d.addrs)), uint64(fl.NflPatternOffset)
	var stripes []*dsFile
	for i, addr := range d.addrs {
		fh := fl.NflFhList[0]
		if len(fl.NflFhList) > 1 {
			fh = fl.NflFhList[i]
		}
		stripes = append(stripes, &dsFile{dev: fl.NflDeviceid, addr: addr, major: 4, minor: 1, fh: fh})
	}
	l.mirrors = [][]*dsFile{stripes}
	return nil
}

func (filesDecoder) device(body []byte) (*device, error) {
	var da Nfsv41FileLayoutDsAddr4
	if err := da.UnmarshalXDR(xdr.NewDecoder(body)); err != nil {
		return nil, errNoLayout
	}
	d := &device{}
	for _, i := range da.NfldaStripeIndices {
		if int(i) >= len(da.NfldaMultipathDsList) {
			return nil, errNoLayout
		}
		addr, ok := hostPort(da.NfldaMultipathDsList[i])
		if !ok {
			return nil, errNoLayout
		}
		d.addrs = append(d.addrs, addr)
	}
	if len(d.addrs) == 0 {
		return nil, errNoLayout
	}
	return d, nil
}

func (filesDecoder) returned(*layout) []byte { return nil }

// flexDecoder is the flexible files layout, RFC 8435.
type flexDecoder struct{}

func (flexDecoder) layout(ctx context.Context, c *Client, l *layout, body []byte) error {
	var fl FfLayout4
	if err := xdr.Unmarshal(body, &fl); err != nil || len(fl.FflMirrors) == 0 {
		return errNoLayout
	}
	width := len(fl.FflMirrors[0].FfmDataServers)
	if width == 0 || width > 1 && fl.FflStripeUnit == 0 {
		return errNoLayout
	}
	var uidOf, gidOf func(string) (uint32, bool)
	if m := c.opts.IDMap; m != nil {
		uidOf, gidOf = m.UID, m.GID
	}
	l.unit, l.flags = uint64(fl.FflStripeUnit), fl.FflFlags
	for _, m := range fl.FflMirrors {
		if len(m.FfmDataServers) != width {
			return errNoLayout
		}
		var stripes []*dsFile
		for _, ds := range m.FfmDataServers {
			d, err := c.device(ctx, LAYOUT4_FLEX_FILES, ds.FfdsDeviceid)
			if errors.Is(err, errVersion) {
				// RFC 8435 5.4: reported when the layout is returned.
				l.failed(0, 0, []DeviceError4{{DeDeviceid: ds.FfdsDeviceid, DeStatus: NFS4ERR_MINOR_VERS_MISMATCH, DeOpnum: OP_GETDEVICEINFO}})
			}
			if err != nil {
				return err
			}
			if d.vers >= len(ds.FfdsFhVers) {
				return errNoLayout
			}
			f := &dsFile{dev: ds.FfdsDeviceid, addr: d.addrs[0], major: d.major, minor: d.minor, fh: ds.FfdsFhVers[d.vers],
				sid: &ds.FfdsStateid, rsize: d.rsize, wsize: d.wsize}
			if !d.tight {
				// RFC 8435 2.2: the synthetic identity of the file.
				uid, ok1 := ffID(string(ds.FfdsUser), uidOf)
				gid, ok2 := ffID(string(ds.FfdsGroup), gidOf)
				if !ok1 || !ok2 {
					return errNoLayout
				}
				a := DefaultAuth()
				a.UID, a.GID, a.GIDs = uid, gid, nil
				f.auth = a
			}
			stripes = append(stripes, f)
		}
		l.mirrors = append(l.mirrors, stripes)
	}
	return nil
}

// ffID returns the id of the user or group of a data server: numeric, as
// servers send them, else mapped if the client maps names.
func ffID(s string, mapped func(string) (uint32, bool)) (uint32, bool) {
	if id, ok := parseID(s); ok {
		return id, true
	}
	if mapped == nil {
		return 0, false
	}
	return mapped(s)
}

func (flexDecoder) device(body []byte) (*device, error) {
	var da FfDeviceAddr4
	if err := xdr.Unmarshal(body, &da); err != nil {
		return nil, errNoLayout
	}
	addr, ok := hostPort(da.FfdaNetaddrs)
	if !ok {
		return nil, errNoLayout
	}
	for i, v := range da.FfdaVersions {
		switch {
		case v.FfdvVersion == 3 && v.FfdvMinorversion == 0, v.FfdvVersion == 4 && (v.FfdvMinorversion == 1 || v.FfdvMinorversion == 2):
			return &device{addrs: []string{addr}, major: uint32(v.FfdvVersion), minor: uint32(v.FfdvMinorversion), vers: i,
				rsize: uint32(v.FfdvRsize), wsize: uint32(v.FfdvWsize), tight: v.FfdvTightlyCoupled}, nil
		}
	}
	return nil, errVersion
}

// returned reports the errors met on the data servers, RFC 8435 9.3.
func (flexDecoder) returned(l *layout) []byte {
	l.mu.Lock()
	r := FfLayoutreturn4{FflrIoerrReport: l.errs}
	l.mu.Unlock()
	var e xdr.Encoder
	_ = r.MarshalXDR(&e) // in-memory values encode
	return e.Bytes()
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

// dsConn is a connection to a data server.
type dsConn interface {
	readAt(ctx context.Context, f *dsFile, sid Stateid4, off uint64, n int) ([]byte, bool, error)
	writeAt(ctx context.Context, f *dsFile, sid Stateid4, off uint64, data []byte) (int, error)
	Close(ctx context.Context) error
}

// dsConnOf returns the connection to the data server of f, connecting
// the first time.
func (c *Client) dsConnOf(ctx context.Context, f *dsFile) (dsConn, error) {
	key := fmt.Sprintf("%d.%d/%s", f.major, f.minor, f.addr)
	c.mu.Lock()
	dial := c.dss[key]
	if dial == nil {
		dial = sync.OnceValues(func() (dsConn, error) {
			if f.major == 3 {
				r, err := rpc.Dial(ctx, "tcp", f.addr, &rpc.DialOptions{Auth: c.opts.Auth, ReservedPort: c.opts.ReservedPort,
					Reconnect: c.opts.Reconnect, TLS: c.opts.TLS, TLSProgram: nfs3.NFS_PROGRAM, TLSVersion: nfs3.NFS_V3})
				if err != nil {
					return nil, err
				}
				return &nfs3DS{rpc: r, auth: c.opts.Auth}, nil
			}
			host, port, _ := net.SplitHostPort(f.addr) // from hostPort
			p, _ := strconv.Atoi(port)
			o := c.opts
			o.Port, o.Minor, o.ClientID, o.pnfs = p, f.minor, c.opts.ClientID+"/ds", EXCHGID4_FLAG_USE_PNFS_DS
			o.NoLayouts, o.DirDelegations = true, false
			return Dial(ctx, host, &o)
		})
		c.dss[key] = dial
	}
	c.mu.Unlock()
	ds, err := dial()
	if err != nil {
		c.mu.Lock()
		delete(c.dss, key) // the next I/O tries again
		c.mu.Unlock()
	}
	return ds, err
}

// authKey carries the identity of a call in its context.
type authKey struct{}

// withAuth returns ctx making calls as auth, if not nil.
func withAuth(ctx context.Context, auth rpc.ClientAuth) context.Context {
	if auth == nil {
		return ctx
	}
	return context.WithValue(ctx, authKey{}, auth)
}

func (c *Client) readAt(ctx context.Context, f *dsFile, sid Stateid4, off uint64, n int) ([]byte, bool, error) {
	if f.sid != nil {
		sid = *f.sid
	}
	res, err := c.Compound(withAuth(ctx, f.auth), []NfsArgop4{opPutfh(f.fh),
		{Argop: OP_READ, Opread: &READ4args{Stateid: sid, Offset: Offset4(off), Count: Count4(n)}}})
	if err != nil {
		return nil, false, err
	}
	ok := res.Resarray[1].Opread.Resok4
	return ok.Data, ok.Eof, nil
}

func (c *Client) writeAt(ctx context.Context, f *dsFile, sid Stateid4, off uint64, data []byte) (int, error) {
	if f.sid != nil {
		sid = *f.sid
	}
	res, err := c.Compound(withAuth(ctx, f.auth), []NfsArgop4{opPutfh(f.fh),
		{Argop: OP_WRITE, Opwrite: &WRITE4args{Stateid: sid, Offset: Offset4(off), Stable: FILE_SYNC4, Data: data}}})
	if err != nil {
		return 0, err
	}
	return int(res.Resarray[1].Opwrite.Resok4.Count), nil
}

// nfs3DS is a data server spoken to in NFSv3, RFC 8435 4.1.
type nfs3DS struct {
	rpc  *rpc.Client
	auth rpc.ClientAuth
}

// authCaller makes the calls of an NFSv3 client as an identity.
type authCaller struct {
	rpc  *rpc.Client
	auth rpc.ClientAuth
}

func (a authCaller) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	return a.rpc.CallAuth(ctx, a.auth, prog, vers, proc, args, res)
}

func (s *nfs3DS) client(f *dsFile) *nfs3.Client {
	auth := s.auth
	if f.auth != nil {
		auth = f.auth
	}
	return &nfs3.Client{RPC: authCaller{s.rpc, auth}}
}

func (s *nfs3DS) readAt(ctx context.Context, f *dsFile, _ Stateid4, off uint64, n int) ([]byte, bool, error) {
	res, err := s.client(f).Read(ctx, f.fh, off, uint32(n))
	if err != nil {
		return nil, false, err
	}
	return res.Data, res.Eof, nil
}

func (s *nfs3DS) writeAt(ctx context.Context, f *dsFile, _ Stateid4, off uint64, data []byte) (int, error) {
	res, err := s.client(f).Write(ctx, f.fh, off, data, nfs3.FILE_SYNC)
	if err != nil {
		return 0, err
	}
	return int(res.Count), nil
}

func (s *nfs3DS) Close(context.Context) error { return s.rpc.Close() }

// dsStatus returns the status reporting an error of a data server, RFC
// 8435 9.1.1: NFSv3 statuses have the numbers of NFSv4's, and a server
// not answering is NFS4ERR_NXIO.
func dsStatus(err error) Nfsstat4 {
	var e3 *nfs3.Error
	switch s := StatusOf(err); {
	case s != NFS4_OK:
		return s
	case errors.As(err, &e3):
		return Nfsstat4(e3.Status)
	}
	return NFS4ERR_NXIO
}

// bounded returns n bounded by limit, if not zero.
func bounded(n int, limit uint32) int {
	if limit > 0 && int(limit) < n {
		return int(limit)
	}
	return n
}

// dsRead reads at most count bytes at off from a data server of l, the
// mirrors in turn; ok is false when the read must go to the server.
func (file *File) dsRead(l *layout, sid Stateid4, off int64, count int, retried bool) (data []byte, eof, ok bool) {
	if !l.usable(off) {
		return nil, false, false
	}
	if l.blk != nil {
		return file.blockReadAt(l, off, count)
	}
	c := file.fs.Client
	i, n := l.stripe(uint64(off), count)
	first := int(l.pref.Load())
	var errs []DeviceError4
	for k := range l.mirrors {
		m := (first + k) % len(l.mirrors)
		f := l.mirrors[m][i]
		ds, err := c.dsConnOf(file.ctx, f)
		if err == nil {
			if data, eof, err = ds.readAt(file.ctx, f, sid, uint64(off), bounded(n, f.rsize)); err == nil {
				c.stats.layoutIO.Add(1)
				l.pref.Store(uint32(m))
				if len(errs) > 0 {
					c.reportErrors(l, l.failed(uint64(off), n, errs))
				}
				return data, eof, true
			}
		}
		if file.ctx.Err() != nil {
			return nil, false, false
		}
		errs = append(errs, DeviceError4{DeDeviceid: f.dev, DeStatus: dsStatus(err), DeOpnum: OP_READ})
	}
	if c.dsFailed(l, uint64(off), n, errs) && !retried {
		if l := c.layoutFor(file, LAYOUTIOMODE4_READ, off, count); l != nil {
			defer l.io.Done()
			return file.dsRead(l, sid, off, count, true)
		}
	}
	return nil, false, false
}

// dsWrite writes buf at off to every mirror of l, and returns what was
// written; ok is false when the write must go to the server.
func (file *File) dsWrite(l *layout, sid Stateid4, off int64, buf []byte, retried bool) (written int, ok bool) {
	if !l.usable(off) {
		return 0, false
	}
	if l.blk != nil {
		return file.blockWriteAt(l, off, buf)
	}
	c := file.fs.Client
	i, n := l.stripe(uint64(off), len(buf))
	written = n
	for _, m := range l.mirrors {
		f := m[i]
		ds, err := c.dsConnOf(file.ctx, f)
		if err == nil {
			var w int
			if w, err = ds.writeAt(file.ctx, f, sid, uint64(off), buf[:bounded(n, f.wsize)]); err == nil {
				c.stats.layoutIO.Add(1)
				written = min(written, w)
				continue
			}
		}
		if file.ctx.Err() != nil {
			return 0, false
		}
		// RFC 8435 8.2.2: the first error fails the write.
		errs := []DeviceError4{{DeDeviceid: f.dev, DeStatus: dsStatus(err), DeOpnum: OP_WRITE}}
		if c.dsFailed(l, uint64(off), n, errs) && !retried {
			if l := c.layoutFor(file, LAYOUTIOMODE4_RW, off, len(buf)); l != nil {
				defer l.io.Done()
				return file.dsWrite(l, sid, off, buf, true)
			}
		}
		return 0, false
	}
	if written > 0 && l.flags&FF_FLAGS_NO_LAYOUTCOMMIT == 0 {
		l.wrote(uint64(off) + uint64(written))
	}
	return written, true
}

// dsFailed reports errors met on the data servers of l, stops using it,
// and reports whether the I/O is to try a new layout before going to
// the server (RFC 8435 5.1, 7).
func (c *Client) dsFailed(l *layout, off uint64, n int, errs []DeviceError4) bool {
	c.stats.layoutFallbacks.Add(1)
	if l.typ == LAYOUT4_FLEX_FILES {
		c.reportErrors(l, l.failed(off, n, errs))
	}
	c.dropLayout(l)
	return l.flags&FF_FLAGS_NO_IO_THRU_MDS != 0
}

// reportErrors tells the server of errors met on the data servers of l
// without waiting for its return, RFC 8435 10.
func (c *Client) reportErrors(l *layout, e FfIoerr4) {
	if c.minor < 2 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.later(func(ctx context.Context) {
		_, _ = c.Compound(ctx, []NfsArgop4{opPutfh(l.fh), {Argop: OP_LAYOUTERROR, Oplayouterror: &LAYOUTERROR4args{
			LeaOffset: e.FfieOffset, LeaLength: e.FfieLength, LeaStateid: e.FfieStateid, LeaErrors: e.FfieErrors,
		}}}) // a hint: the return carries them too
	})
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
		LoraLayoutType: l.typ, LoraIomode: LAYOUTIOMODE4_ANY,
		LoraLayoutreturn: Layoutreturn4{LrReturntype: LAYOUTRETURN4_FILE, LrLayout: &LayoutreturnFile4{
			LrfLength: NFS4_UINT64_MAX, LrfStateid: l.sid, LrfBody: layoutDecoders[l.typ].returned(l)}},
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
		LocaLayoutupdate:    Layoutupdate4{LouType: l.typ},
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
	c.mu.Lock()
	defer c.mu.Unlock()
	var recalled []*layout
	r := &a.CloraRecall
	for key, l := range c.layouts {
		if l.typ != a.CloraType || r.LorRecalltype == LAYOUTRECALL4_FILE && (key != string(r.LorLayout.LorFh) || l.sid.Other != r.LorLayout.LorStateid.Other) {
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
