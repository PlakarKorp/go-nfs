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

//go:generate go run ../cmd/xdrgen -pkg rpcbind -o rpcbind_gen.go rpcbind.x

// Package rpcbind implements the port mapper (version 2) and rpcbind
// (versions 3 and 4) of RFC 1833: a client to look services up and
// register them, and a server keeping the registry.
package rpcbind

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// ErrNotRegistered is returned when a program is not registered.
var ErrNotRegistered = errors.New("rpcbind: program not registered")

// Caller makes RPC calls: an *rpc.Client.
type Caller interface {
	Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

// Client queries and updates a port mapper.
type Client struct {
	C Caller
}

type xbool bool

func (b *xbool) MarshalXDR(e *xdr.Encoder) error { return e.PutBool(bool(*b)) }

func (b *xbool) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Bool()
	*b = xbool(v)
	return err
}

type xuint uint32

func (u *xuint) MarshalXDR(e *xdr.Encoder) error { return e.PutUint32(uint32(*u)) }

func (u *xuint) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Uint32()
	*u = xuint(v)
	return err
}

// GetPort returns the port of a program version over a protocol
// (IPPROTO_TCP or IPPROTO_UDP), with port mapper version 2.
func (c *Client) GetPort(ctx context.Context, prog, vers, prot uint32) (uint16, error) {
	var port xuint
	m := Mapping{Prog: prog, Vers: vers, Prot: prot}
	if err := c.C.Call(ctx, PMAP_PROG, PMAP_VERS, PMAPPROC_GETPORT, &m, &port); err != nil {
		return 0, fmt.Errorf("getport: %w", err)
	}
	if port == 0 || port > 65535 {
		return 0, fmt.Errorf("%w: %d version %d", ErrNotRegistered, prog, vers)
	}
	return uint16(port), nil
}

// Dump lists the port mapper version 2 registrations.
func (c *Client) Dump(ctx context.Context) ([]Mapping, error) {
	var res PmaplistPtr
	if err := c.C.Call(ctx, PMAP_PROG, PMAP_VERS, PMAPPROC_DUMP, nil, &res); err != nil {
		return nil, fmt.Errorf("dump: %w", err)
	}
	var out []Mapping
	for l := res.List; l != nil; l = l.Next {
		out = append(out, l.Map)
	}
	return out, nil
}

// Set registers a mapping with port mapper version 2.
func (c *Client) Set(ctx context.Context, m Mapping) error {
	return c.boolCall(ctx, PMAP_VERS, PMAPPROC_SET, &m, "set")
}

// Unset removes the mappings of a program version, whatever the protocol
// and port, with port mapper version 2.
func (c *Client) Unset(ctx context.Context, prog, vers uint32) error {
	return c.boolCall(ctx, PMAP_VERS, PMAPPROC_UNSET, &Mapping{Prog: prog, Vers: vers}, "unset")
}

func (c *Client) boolCall(ctx context.Context, vers, proc uint32, args xdr.Marshaler, what string) error {
	var ok xbool
	if err := c.C.Call(ctx, PMAP_PROG, vers, proc, args, &ok); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if !ok {
		return fmt.Errorf("%s: refused", what)
	}
	return nil
}

// GetAddr returns the universal address of a program version over a
// netid ("tcp", "udp", "tcp6", "udp6"), with rpcbind version 4. RFC 1833
// has the server ignore netid and answer for the transport the call came
// in on, as Linux rpcbind does: call over a transport of the netid.
func (c *Client) GetAddr(ctx context.Context, prog, vers uint32, netid string) (string, error) {
	var addr RpcbString
	r := Rpcb{RProg: prog, RVers: vers, RNetid: netid}
	if err := c.C.Call(ctx, RPCBPROG, RPCBVERS4, RPCBPROC4_GETADDR, &r, &addr); err != nil {
		return "", fmt.Errorf("getaddr: %w", err)
	}
	if addr == "" {
		return "", fmt.Errorf("%w: %d version %d over %s", ErrNotRegistered, prog, vers, netid)
	}
	return string(addr), nil
}

// DumpV4 lists the rpcbind version 4 registrations.
func (c *Client) DumpV4(ctx context.Context) ([]Rpcb, error) {
	var res RpcblistPtr
	if err := c.C.Call(ctx, RPCBPROG, RPCBVERS4, RPCBPROC4_DUMP, nil, &res); err != nil {
		return nil, fmt.Errorf("dump: %w", err)
	}
	var out []Rpcb
	for l := res.List; l != nil; l = l.RpcbNext {
		out = append(out, l.RpcbMap)
	}
	return out, nil
}

// SetV4 registers a program version at a universal address with rpcbind
// version 4.
func (c *Client) SetV4(ctx context.Context, r Rpcb) error {
	return c.boolCall(ctx, RPCBVERS4, RPCBPROC4_SET, &r, "set")
}

// UnsetV4 removes registrations with rpcbind version 4: all netids when
// r.RNetid is empty.
func (c *Client) UnsetV4(ctx context.Context, r Rpcb) error {
	return c.boolCall(ctx, RPCBVERS4, RPCBPROC4_UNSET, &r, "unset")
}

// GetTime returns the port mapper host's time in seconds since the epoch.
func (c *Client) GetTime(ctx context.Context) (uint32, error) {
	var t xuint
	if err := c.C.Call(ctx, RPCBPROG, RPCBVERS4, RPCBPROC4_GETTIME, nil, &t); err != nil {
		return 0, fmt.Errorf("gettime: %w", err)
	}
	return uint32(t), nil
}

// FormatUaddr returns the universal address of an IP and port: the
// dotted or colon address followed by ".hi.lo".
func FormatUaddr(ap netip.AddrPort) string {
	return fmt.Sprintf("%s.%d.%d", ap.Addr().Unmap(), ap.Port()>>8, ap.Port()&0xff)
}

// ParseUaddr parses a universal address.
func ParseUaddr(s string) (netip.AddrPort, error) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return netip.AddrPort{}, fmt.Errorf("uaddr %q: no port", s)
	}
	j := strings.LastIndexByte(s[:i], '.')
	if j < 0 {
		return netip.AddrPort{}, fmt.Errorf("uaddr %q: no port", s)
	}
	hi, err1 := strconv.ParseUint(s[j+1:i], 10, 8)
	lo, err2 := strconv.ParseUint(s[i+1:], 10, 8)
	if err1 != nil || err2 != nil {
		return netip.AddrPort{}, fmt.Errorf("uaddr %q: invalid port", s)
	}
	a, err := netip.ParseAddr(s[:j])
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("uaddr %q: %w", s, err)
	}
	return netip.AddrPortFrom(a, uint16(hi<<8|lo)), nil
}

// Netid returns the rpcbind netid of an address: tcp, tcp6, udp or udp6.
func Netid(a net.Addr) string {
	var ip net.IP
	var proto string
	switch a := a.(type) {
	case *net.TCPAddr:
		ip, proto = a.IP, "tcp"
	case *net.UDPAddr:
		ip, proto = a.IP, "udp"
	default:
		return a.Network()
	}
	if ip.To4() == nil {
		return proto + "6"
	}
	return proto
}
