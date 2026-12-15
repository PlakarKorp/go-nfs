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

// Package export holds the exports an NFS server serves and the checks
// every call goes through: client address, transport security, flavor,
// source port and identity squashing.
package export

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"slices"
	"sync"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
)

// Squash says which identities are mapped to the anonymous one.
type Squash uint8

// Squash modes.
const (
	// SquashRoot maps uid 0 to the anonymous identity, the default.
	SquashRoot Squash = iota
	// SquashNone keeps every identity.
	SquashNone
	// SquashAll maps every identity to the anonymous one.
	SquashAll
)

// Flavor is an authentication flavor an export accepts: an RPC flavor,
// or an RPCSEC_GSS pseudo-flavor for a service level.
type Flavor uint32

// Flavors, the pseudo-flavors are those of RFC 2623.
const (
	FlavorNone  Flavor = Flavor(rpc.AUTH_NONE)
	FlavorSys   Flavor = Flavor(rpc.AUTH_SYS)
	FlavorKrb5  Flavor = 390003
	FlavorKrb5i Flavor = 390004
	FlavorKrb5p Flavor = 390005
)

// Xprtsec is a transport security mode an export accepts, as the
// xprtsec option of Linux exports(5).
type Xprtsec uint8

// Transport security modes.
const (
	// XprtsecNone is a connection without RPC-with-TLS.
	XprtsecNone Xprtsec = iota + 1
	// XprtsecTLS is RPC-with-TLS without a verified client certificate.
	XprtsecTLS
	// XprtsecMTLS is RPC-with-TLS with a verified client certificate.
	XprtsecMTLS
)

// XprtsecOf returns the transport security of a request.
func XprtsecOf(req *rpc.Request) Xprtsec {
	switch {
	case req.TLS == nil:
		return XprtsecNone
	case len(req.TLS.VerifiedChains) == 0:
		return XprtsecTLS
	}
	return XprtsecMTLS
}

// Export is an exported file system.
type Export struct {
	// Path is the name clients mount, "/" rooted.
	Path string
	FS   vfs.FS
	// ReadOnly refuses every change.
	ReadOnly bool
	Squash   Squash
	// AnonUID and AnonGID are the anonymous identity, 65534 when both
	// are zero unless AnonSet is true.
	AnonUID, AnonGID uint32
	// AnonSet keeps AnonUID and AnonGID as given, root included.
	AnonSet bool
	// Clients limits the client addresses, all when empty.
	Clients []netip.Prefix
	// Flavors are the accepted flavors, AUTH_SYS when empty.
	Flavors []Flavor
	// Secure requires a source port below 1024.
	Secure bool
	// Xprtsec are the accepted transport security modes, all when
	// empty as with Linux. Only NFS calls are checked: MOUNT, NLM and
	// NSM have no TLS on Linux.
	Xprtsec []Xprtsec
	// MapPrincipal maps an RPCSEC_GSS principal to an identity, the
	// anonymous identity when nil or when it fails.
	MapPrincipal func(principal string) (*vfs.Cred, error)
	// Refer makes the export a referral, as the refer option of Linux
	// exports(5): NFSv4 clients are sent to these locations and FS is
	// not served.
	Refer []Location
	// DataServers make NFSv4.1 clients do their I/O on these servers,
	// host:port, with pNFS layouts striping each file over them (RFC
	// 8881 12). Each must serve the same file system with the same
	// handles: the same exports, added in the same order.
	DataServers []string
	// Layouts are the layout types offered: over DataServers, the files
	// layout when empty, or LayoutBlock or LayoutSCSI alone.
	Layouts []Layout
	// StripeUnit is the bytes of a file each data server holds in turn,
	// a multiple of 64, 1 MiB when zero.
	StripeUnit uint32
	// Mirrors is the number of copies of each file clients write with a
	// flexible files layout, 1 when zero: DataServers are split into
	// Mirrors groups of equal size, each striping the file over its
	// servers.
	Mirrors uint32
	// DataServerVersion is the NFS version clients speak to the data
	// servers of a flexible files layout: 3, 4.1 or 4.2, 3 when zero.
	DataServerVersion Version

	id uint32
}

// Layout is a pNFS layout type, numbered as layouttype4.
type Layout uint32

// Layout types.
const (
	// LayoutFiles is the files layout, RFC 8881 13: the data servers
	// accept the stateids of the metadata server.
	LayoutFiles Layout = 1
	// LayoutFlexFiles is the flexible files layout, RFC 8435: the data
	// servers are any NFS servers, which the clients may mirror the
	// files over.
	LayoutFlexFiles Layout = 4
	// LayoutBlock lets clients read and write the device of a
	// vfs.BlockLayouts file system directly, finding it by its
	// signature (RFC 5663). Nothing fences a client off the device.
	LayoutBlock Layout = 3
	// LayoutSCSI is LayoutBlock on a SCSI logical unit named by its
	// designator, whose persistent reservations fence off the clients
	// whose layouts are revoked (RFC 8154). The file system must
	// implement vfs.PersistentReservations.
	LayoutSCSI Layout = 5
)

// Version is an NFS version and minor version.
type Version struct {
	Major, Minor uint32
}

// String returns v as 3 or 4.1.
func (v Version) String() string {
	if v.Major < 4 {
		return fmt.Sprint(v.Major)
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// Location is a file system on another server, Path in its namespace.
type Location struct {
	Server string
	Path   string
}

// ID returns the export's handle prefix.
func (e *Export) ID() uint32 { return e.id }

// Errors of Check.
var (
	ErrNoExport = errors.New("export: no such export")
	ErrClient   = errors.New("export: client not allowed")
	ErrFlavor   = errors.New("export: flavor not allowed")
	ErrInsecure = errors.New("export: source port not reserved")
	// ErrXprtsec is an ErrFlavor, which servers answer with
	// NFS4ERR_WRONGSEC as Linux does for xprtsec (fs/nfsd/export.c,
	// check_xprtsec_policy).
	ErrXprtsec   = fmt.Errorf("%w: transport security", ErrFlavor)
	ErrBadHandle = errors.New("export: bad handle")
)

// Table is the set of exports.
type Table struct {
	mu      sync.RWMutex
	exports []*Export
	nextID  uint32
}

// Add adds an export.
func (t *Table) Add(e *Export) error {
	if e.FS == nil {
		return fmt.Errorf("export %s: no file system", e.Path)
	}
	if e.StripeUnit%64 != 0 {
		return fmt.Errorf("export %s: stripe unit %d is not a multiple of 64", e.Path, e.StripeUnit)
	}
	if err := e.checkLayouts(); err != nil {
		return fmt.Errorf("export %s: %w", e.Path, err)
	}
	e.Path = path.Clean("/" + e.Path)
	if !e.AnonSet && e.AnonUID == 0 && e.AnonGID == 0 {
		e.AnonUID, e.AnonGID = 65534, 65534
	}
	if len(e.Flavors) == 0 {
		e.Flavors = []Flavor{FlavorSys}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, x := range t.exports {
		if x.Path == e.Path {
			return fmt.Errorf("export %s: already exported", e.Path)
		}
	}
	t.nextID++
	e.id = t.nextID
	t.exports = append(t.exports, e)
	return nil
}

// checkLayouts checks the pNFS settings of e and fills in their
// defaults.
func (e *Export) checkLayouts() error {
	for _, l := range e.Layouts {
		switch l {
		case LayoutFiles, LayoutFlexFiles:
		case LayoutBlock, LayoutSCSI:
			return e.checkBlock()
		default:
			return fmt.Errorf("unknown layout type %d", l)
		}
	}
	switch v := e.DataServerVersion; v {
	case Version{}, Version{3, 0}, Version{4, 1}, Version{4, 2}:
	default:
		return fmt.Errorf("data server version %s", v)
	}
	n := uint32(len(e.DataServers))
	switch {
	case n == 0 && len(e.Layouts) > 0:
		return errors.New("layouts without data servers")
	case n == 0:
		return nil
	case e.Mirrors > n || e.Mirrors > 0 && n%e.Mirrors != 0:
		return fmt.Errorf("%d data servers do not make %d mirrors", n, e.Mirrors)
	}
	if len(e.Layouts) == 0 {
		e.Layouts = []Layout{LayoutFiles}
	}
	e.Mirrors = max(e.Mirrors, 1)
	if e.DataServerVersion == (Version{}) {
		e.DataServerVersion = Version{3, 0}
	}
	return nil
}

// All returns the exports.
func (t *Table) All() []*Export {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Clone(t.exports)
}

// ByPath returns the export mounted at p.
func (t *Table) ByPath(p string) (*Export, error) {
	p = path.Clean("/" + p)
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, e := range t.exports {
		if e.Path == p {
			return e, nil
		}
	}
	return nil, ErrNoExport
}

// Handle prefixes a file system handle with the export's identifier.
func (e *Export) Handle(h vfs.Handle) []byte {
	out := make([]byte, 4+len(h))
	binary.BigEndian.PutUint32(out, e.id)
	copy(out[4:], h)
	return out
}

// Resolve splits a protocol handle into its export and file system
// handle.
func (t *Table) Resolve(h []byte) (*Export, vfs.Handle, error) {
	if len(h) < 4 {
		return nil, nil, ErrBadHandle
	}
	id := binary.BigEndian.Uint32(h)
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, e := range t.exports {
		if e.id == id {
			return e, vfs.Handle(h[4:]), nil
		}
	}
	return nil, nil, ErrBadHandle
}

func addrOf(a net.Addr) (netip.AddrPort, bool) {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.AddrPort(), true
	case *net.UDPAddr:
		return a.AddrPort(), true
	}
	return netip.AddrPort{}, false
}

// FlavorOf returns the flavor of an authenticated call.
func FlavorOf(info *rpc.AuthInfo) Flavor {
	if info.Flavor != rpc.RPCSEC_GSS {
		return Flavor(info.Flavor)
	}
	switch info.Service {
	case rpc.RpcGssSvcIntegrity:
		return FlavorKrb5i
	case rpc.RpcGssSvcPrivacy:
		return FlavorKrb5p
	}
	return FlavorKrb5
}

// CheckClient checks a client's address and source port.
func (e *Export) CheckClient(call *rpc.Call) error {
	ap, ok := addrOf(call.Request.Remote)
	if !ok {
		return nil // local transports are trusted
	}
	if e.Secure && ap.Port() >= 1024 {
		return ErrInsecure
	}
	if len(e.Clients) == 0 {
		return nil
	}
	ip := ap.Addr().Unmap()
	for _, p := range e.Clients {
		if p.Contains(ip) {
			return nil
		}
	}
	return ErrClient
}

// Check checks a call against the export and returns the caller's
// identity after squashing.
func (e *Export) Check(call *rpc.Call) (*vfs.Cred, error) {
	if err := e.CheckClient(call); err != nil {
		return nil, err
	}
	if len(e.Xprtsec) > 0 && !slices.Contains(e.Xprtsec, XprtsecOf(call.Request)) {
		return nil, ErrXprtsec
	}
	if !slices.Contains(e.Flavors, FlavorOf(&call.Auth)) {
		return nil, ErrFlavor
	}
	return e.Cred(&call.Auth), nil
}

// Cred returns the identity of a caller after squashing.
func (e *Export) Cred(info *rpc.AuthInfo) *vfs.Cred {
	anon := &vfs.Cred{UID: e.AnonUID, GID: e.AnonGID}
	var c *vfs.Cred
	switch {
	case info.Sys != nil:
		c = &vfs.Cred{UID: info.Sys.Uid, GID: info.Sys.Gid, GIDs: slices.Clone(info.Sys.Gids)}
	case info.Principal != "" && e.MapPrincipal != nil:
		if m, err := e.MapPrincipal(info.Principal); err == nil && m != nil {
			c = &vfs.Cred{UID: m.UID, GID: m.GID, GIDs: slices.Clone(m.GIDs)}
		}
	}
	switch {
	case c == nil, e.Squash == SquashAll:
		return anon
	case e.Squash != SquashRoot:
		return c
	}
	if c.UID == 0 {
		c.UID = e.AnonUID
	}
	if c.GID == 0 {
		c.GID = e.AnonGID
	}
	for i, g := range c.GIDs {
		if g == 0 {
			c.GIDs[i] = e.AnonGID
		}
	}
	return c
}

// Context returns ctx carrying the caller's identity for the file system.
func Context(ctx context.Context, c *vfs.Cred) context.Context {
	return vfs.WithCred(ctx, c)
}
