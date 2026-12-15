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

package rpcbind

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Registry is the table of registered services that a port mapper
// serves. Only callers on the loopback interface may change it.
type Registry struct {
	mu      sync.Mutex
	entries []Rpcb
	stats   [RPCBVERS_STAT]RpcbStat
	// Now returns the time GETTIME answers, time.Now if nil.
	Now func() time.Time
	// Forward makes the indirect calls of CALLIT, BCAST and INDIRECT;
	// they fail with no reply when nil.
	Forward func(ctx context.Context, addr netip.AddrPort, cred, verf rpc.OpaqueAuth, prog, vers, proc uint32, args []byte) ([]byte, error)
}

func protNetid(prot uint32) string {
	switch prot {
	case IPPROTO_TCP:
		return "tcp"
	case IPPROTO_UDP:
		return "udp"
	}
	return ""
}

func netidProt(netid string) uint32 {
	switch netid {
	case "tcp":
		return IPPROTO_TCP
	case "udp":
		return IPPROTO_UDP
	}
	return 0
}

// Add registers a service, replacing nothing: it fails if the program,
// version and netid are already registered.
func (r *Registry) Add(e Rpcb) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.entries {
		if x.RProg == e.RProg && x.RVers == e.RVers && x.RNetid == e.RNetid {
			return false
		}
	}
	r.entries = append(r.entries, e)
	return true
}

// Remove unregisters a program version, over one netid or all of them
// when netid is empty, and reports whether anything was removed.
func (r *Registry) Remove(prog, vers uint32, netid string) bool {
	return r.removeOwned(prog, vers, netid, superuser)
}

// removeOwned is Remove for a caller: RFC 1833 lets only the owner of
// the registrations, or the superuser, remove them.
func (r *Registry) removeOwned(prog, vers uint32, netid, owner string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := make([]Rpcb, 0, len(r.entries))
	for _, x := range r.entries {
		if x.RProg != prog || x.RVers != vers || (netid != "" && x.RNetid != netid) {
			kept = append(kept, x)
			continue
		}
		if owner != superuser && x.ROwner != owner {
			return false
		}
	}
	removed := len(kept) != len(r.entries)
	r.entries = kept
	return removed
}

// Entries returns the registrations.
func (r *Registry) Entries() []Rpcb {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Rpcb(nil), r.entries...)
}

func (r *Registry) find(prog, vers uint32, netid string, anyVers bool) (Rpcb, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var best Rpcb
	found := false
	for _, x := range r.entries {
		if x.RProg != prog || x.RNetid != netid {
			continue
		}
		if x.RVers == vers {
			return x, true
		}
		if anyVers && !found {
			best, found = x, true
		}
	}
	return best, found
}

// count counts a call to a procedure Register serves: vers is 2 to 4
// and proc at most 12.
func (r *Registry) count(vers, proc uint32) {
	r.mu.Lock()
	r.stats[vers-PMAP_VERS].Info[proc]++
	r.mu.Unlock()
}

// changed counts a successful SET or UNSET, as rpcbind does.
func (r *Registry) changed(c *rpc.Call, set, ok bool) *xbool {
	if ok {
		r.mu.Lock()
		if st := &r.stats[c.Vers-PMAP_VERS]; set {
			st.Setinfo++
		} else {
			st.Unsetinfo++
		}
		r.mu.Unlock()
	}
	b := xbool(ok)
	return &b
}

func null(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) { return nil, nil }

func local(c *rpc.Call) bool {
	var ip net.IP
	switch a := c.Request.Remote.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	default:
		return true // a local transport such as a unix socket
	}
	return ip.IsLoopback()
}

func decode[T any, P interface {
	*T
	xdr.Unmarshaler
}](d *xdr.Decoder) (*T, error) {
	v := P(new(T))
	if err := v.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	return v, nil
}

// Register serves the port mapper versions 2, 3 and 4 on s.
func (r *Registry) Register(s *rpc.Server) {
	counted := func(vers, proc uint32, p rpc.Procedure) rpc.Procedure {
		return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
			r.count(vers, proc)
			return p(ctx, c, d)
		}
	}
	v2 := map[uint32]rpc.Procedure{
		PMAPPROC_NULL:    null,
		PMAPPROC_SET:     r.pmapSet,
		PMAPPROC_UNSET:   r.pmapUnset,
		PMAPPROC_GETPORT: r.pmapGetport,
		PMAPPROC_DUMP:    r.pmapDump,
		PMAPPROC_CALLIT:  r.pmapCallit,
	}
	for proc, p := range v2 {
		v2[proc] = counted(PMAP_VERS, proc, p)
	}
	s.Register(PMAP_PROG, PMAP_VERS, v2)
	for _, vers := range []uint32{RPCBVERS, RPCBVERS4} {
		procs := map[uint32]rpc.Procedure{
			0:                    null,
			RPCBPROC_SET:         r.rpcbSet,
			RPCBPROC_UNSET:       r.rpcbUnset,
			RPCBPROC_GETADDR:     r.rpcbGetaddr(false),
			RPCBPROC_DUMP:        r.rpcbDump,
			RPCBPROC_CALLIT:      r.rpcbCallit(false),
			RPCBPROC_GETTIME:     r.rpcbGettime,
			RPCBPROC_UADDR2TADDR: r.rpcbUaddr2taddr,
			RPCBPROC_TADDR2UADDR: r.rpcbTaddr2uaddr,
		}
		if vers == RPCBVERS4 {
			procs[RPCBPROC_GETVERSADDR] = r.rpcbGetaddr(true)
			procs[RPCBPROC_INDIRECT] = r.rpcbCallit(true)
			procs[RPCBPROC_GETADDRLIST] = r.rpcbGetaddrlist
			procs[RPCBPROC_GETSTAT] = r.rpcbGetstat
		}
		for proc, p := range procs {
			procs[proc] = counted(vers, proc, p)
		}
		s.Register(RPCBPROG, vers, procs)
	}
}

func (r *Registry) pmapSet(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	m, err := decode[Mapping](d)
	if err != nil {
		return nil, err
	}
	netid := protNetid(m.Prot)
	ok := local(c) && netid != "" && m.Port <= 65535 &&
		r.Add(Rpcb{RProg: m.Prog, RVers: m.Vers, RNetid: netid, RAddr: FormatUaddr(netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(m.Port))), ROwner: owner(c)})
	return r.changed(c, true, ok), nil
}

func (r *Registry) pmapUnset(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	m, err := decode[Mapping](d)
	if err != nil {
		return nil, err
	}
	return r.changed(c, false, local(c) && r.removeOwned(m.Prog, m.Vers, "", owner(c))), nil
}

func (r *Registry) pmapGetport(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	m, err := decode[Mapping](d)
	if err != nil {
		return nil, err
	}
	var port xuint
	if e, ok := r.find(m.Prog, m.Vers, protNetid(m.Prot), false); ok {
		if ap, err := ParseUaddr(e.RAddr); err == nil {
			port = xuint(ap.Port())
		}
	}
	return &port, nil
}

func (r *Registry) pmapDump(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
	var res PmaplistPtr
	entries := r.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		prot := netidProt(e.RNetid)
		ap, err := ParseUaddr(e.RAddr)
		if prot == 0 || err != nil {
			continue
		}
		res.List = &Pmaplist{Map: Mapping{Prog: e.RProg, Vers: e.RVers, Prot: prot, Port: uint32(ap.Port())}, Next: res.List}
	}
	return &res, nil
}

// errNoForward drops an indirect call: RFC 1833 has the port mapper stay
// silent when it cannot forward.
var errNoForward = rpc.ErrDrop

func (r *Registry) forward(ctx context.Context, c *rpc.Call, prog, vers, proc uint32, args []byte, anyVers bool) (Rpcb, []byte, error) {
	netid := Netid(c.Request.Local)
	e, ok := r.find(prog, vers, netid, anyVers)
	if !ok || r.Forward == nil {
		return e, nil, errNoForward
	}
	ap, err := ParseUaddr(e.RAddr)
	if err != nil {
		return e, nil, errNoForward
	}
	if ap.Addr().IsUnspecified() {
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), ap.Port())
	}
	res, err := r.Forward(ctx, ap, c.Cred, rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}, prog, vers, proc, args)
	if err != nil {
		return e, nil, errNoForward
	}
	return e, res, nil
}

func (r *Registry) pmapCallit(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	a, err := decode[CallArgs](d)
	if err != nil {
		return nil, err
	}
	e, res, err := r.forward(ctx, c, a.Prog, a.Vers, a.Proc, a.Args, false)
	if err != nil {
		return nil, err
	}
	ap, _ := ParseUaddr(e.RAddr)
	return &CallResult{Port: uint32(ap.Port()), Res: res}, nil
}

// superuser owns the registrations of uid 0, as rpcbind names it.
const superuser = "superuser"

// owner names the caller after its AUTH_SYS uid, which only local
// callers may use: SET and UNSET refuse the others.
func owner(c *rpc.Call) string {
	switch {
	case c.Auth.Sys == nil:
		return "unknown"
	case c.Auth.Sys.Uid == 0:
		return superuser
	}
	return fmt.Sprint(c.Auth.Sys.Uid)
}

func (r *Registry) rpcbSet(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	e, err := decode[Rpcb](d)
	if err != nil {
		return nil, err
	}
	e.ROwner = owner(c)
	return r.changed(c, true, local(c) && r.Add(*e)), nil
}

func (r *Registry) rpcbUnset(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	e, err := decode[Rpcb](d)
	if err != nil {
		return nil, err
	}
	return r.changed(c, false, local(c) && r.removeOwned(e.RProg, e.RVers, e.RNetid, owner(c))), nil
}

// mergeAddr answers with the address the caller reached us on when a
// service registered the unspecified address.
func mergeAddr(c *rpc.Call, uaddr string) string {
	ap, err := ParseUaddr(uaddr)
	if err != nil || !ap.Addr().IsUnspecified() {
		return uaddr
	}
	la, err := netip.ParseAddrPort(c.Request.Local.String())
	if err != nil {
		return uaddr
	}
	return FormatUaddr(netip.AddrPortFrom(la.Addr(), ap.Port()))
}

func (r *Registry) rpcbGetaddr(exact bool) rpc.Procedure {
	return func(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		q, err := decode[Rpcb](d)
		if err != nil {
			return nil, err
		}
		// RFC 1833 and Linux ignore r_netid for the transport's; we
		// honour it, which answers tcp6 over an IPv4 transport.
		netid := q.RNetid
		if netid == "" {
			netid = Netid(c.Request.Local)
		}
		var res RpcbString
		// GETADDR answers for another version when the one asked for
		// is missing, GETVERSADDR does not.
		if e, ok := r.find(q.RProg, q.RVers, netid, !exact); ok {
			res = RpcbString(mergeAddr(c, e.RAddr))
		}
		return &res, nil
	}
}

func (r *Registry) rpcbDump(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
	var res RpcblistPtr
	entries := r.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		res.List = &RpList{RpcbMap: entries[i], RpcbNext: res.List}
	}
	return &res, nil
}

func (r *Registry) rpcbCallit(indirect bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := decode[RpcbRmtcallargs](d)
		if err != nil {
			return nil, err
		}
		e, res, err := r.forward(ctx, c, a.Prog, a.Vers, a.Proc, a.Args, false)
		if err != nil {
			if indirect {
				// INDIRECT answers even when it cannot forward.
				return nil, &rpc.AcceptError{Stat: rpc.SYSTEM_ERR}
			}
			return nil, err
		}
		return &RpcbRmtcallres{Addr: mergeAddr(c, e.RAddr), Results: res}, nil
	}
}

func (r *Registry) rpcbGettime(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	t := xuint(now().Unix())
	return &t, nil
}

// The transport addresses of RFC 1833 are the sockaddr of the platform:
// we encode the Linux layout, family in little-endian order.
const (
	afInet  = 2
	afInet6 = 10
)

// TaddrOf returns the netbuf of an address.
func TaddrOf(ap netip.AddrPort) Netbuf {
	var b []byte
	if ap.Addr().Is4() || ap.Addr().Is4In6() {
		b = make([]byte, 16)
		binary.LittleEndian.PutUint16(b, afInet)
		binary.BigEndian.PutUint16(b[2:], ap.Port())
		a := ap.Addr().Unmap().As4()
		copy(b[4:], a[:])
	} else {
		b = make([]byte, 28)
		binary.LittleEndian.PutUint16(b, afInet6)
		binary.BigEndian.PutUint16(b[2:], ap.Port())
		a := ap.Addr().As16()
		copy(b[8:], a[:])
	}
	return Netbuf{Maxlen: uint32(len(b)), Buf: b}
}

// AddrOfTaddr parses a netbuf.
func AddrOfTaddr(n Netbuf) (netip.AddrPort, error) {
	b := n.Buf
	if len(b) < 2 {
		return netip.AddrPort{}, fmt.Errorf("taddr: %d bytes", len(b))
	}
	switch binary.LittleEndian.Uint16(b) {
	case afInet:
		if len(b) < 8 {
			break
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[2:])), nil
	case afInet6:
		if len(b) < 24 {
			break
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), binary.BigEndian.Uint16(b[2:])), nil
	}
	return netip.AddrPort{}, fmt.Errorf("taddr: unsupported address of %d bytes", len(b))
}

func (r *Registry) rpcbUaddr2taddr(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	s, err := decode[RpcbString](d)
	if err != nil {
		return nil, err
	}
	ap, err := ParseUaddr(string(*s))
	if err != nil {
		return &Netbuf{}, nil
	}
	n := TaddrOf(ap)
	return &n, nil
}

func (r *Registry) rpcbTaddr2uaddr(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	n, err := decode[Netbuf](d)
	if err != nil {
		return nil, err
	}
	var res RpcbString
	if ap, err := AddrOfTaddr(*n); err == nil {
		res = RpcbString(FormatUaddr(ap))
	}
	return &res, nil
}

func (r *Registry) rpcbGetaddrlist(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	q, err := decode[Rpcb](d)
	if err != nil {
		return nil, err
	}
	var res RpcbEntryListPtr
	entries := r.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.RProg != q.RProg || e.RVers != q.RVers || (q.RNetid != "" && e.RNetid != q.RNetid) {
			continue
		}
		proto, semantics, family := "tcp", uint32(3), "inet" // NC_TPI_COTS_ORD
		if e.RNetid == "udp" || e.RNetid == "udp6" {
			proto, semantics = "udp", 1 // NC_TPI_CLTS
		}
		if len(e.RNetid) > 3 && e.RNetid[3] == '6' {
			family = "inet6"
		}
		res.List = &RpcbEntryList{RpcbEntryMap: RpcbEntry{
			RMaddr:       mergeAddr(c, e.RAddr),
			RNcNetid:     e.RNetid,
			RNcSemantics: semantics,
			RNcProtofmly: family,
			RNcProto:     proto,
		}, RpcbEntryNext: res.List}
	}
	return &res, nil
}

func (r *Registry) rpcbGetstat(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := RpcbStatByvers(r.stats)
	return &res, nil
}
