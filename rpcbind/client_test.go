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

package rpcbind_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// fakeCaller fails, or answers every call with res.
type fakeCaller struct {
	err error
	res []byte
}

func (f fakeCaller) Call(_ context.Context, _, _, _ uint32, _ xdr.Marshaler, res xdr.Unmarshaler) error {
	if f.err != nil {
		return f.err
	}
	return res.UnmarshalXDR(xdr.NewDecoder(f.res))
}

func TestClientErrors(t *testing.T) {
	ctx := context.Background()
	failing := &rpcbind.Client{C: fakeCaller{err: errFail}}
	calls := map[string]func(c *rpcbind.Client) error{
		"getport": func(c *rpcbind.Client) error { _, err := c.GetPort(ctx, 1, 1, rpcbind.IPPROTO_TCP); return err },
		"dump":    func(c *rpcbind.Client) error { _, err := c.Dump(ctx); return err },
		"set":     func(c *rpcbind.Client) error { return c.Set(ctx, rpcbind.Mapping{}) },
		"unset":   func(c *rpcbind.Client) error { return c.Unset(ctx, 1, 1) },
		"getaddr": func(c *rpcbind.Client) error { _, err := c.GetAddr(ctx, 1, 1, "tcp"); return err },
		"dumpv4":  func(c *rpcbind.Client) error { _, err := c.DumpV4(ctx); return err },
		"setv4":   func(c *rpcbind.Client) error { return c.SetV4(ctx, rpcbind.Rpcb{}) },
		"unsetv4": func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rpcbind.Rpcb{}) },
		"gettime": func(c *rpcbind.Client) error { _, err := c.GetTime(ctx); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if err := call(failing); !errors.Is(err, errFail) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("port above 65535", func(t *testing.T) {
		c := &rpcbind.Client{C: fakeCaller{res: []byte{0, 1, 0, 0}}}
		if _, err := c.GetPort(ctx, 1, 1, rpcbind.IPPROTO_TCP); !errors.Is(err, rpcbind.ErrNotRegistered) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestUaddr(t *testing.T) {
	tests := []struct {
		uaddr string
		ap    netip.AddrPort
		ok    bool
	}{
		{"127.0.0.1.8.1", netip.MustParseAddrPort("127.0.0.1:2049"), true},
		{"0.0.0.0.0.111", netip.MustParseAddrPort("0.0.0.0:111"), true},
		{"192.0.2.1.255.255", netip.MustParseAddrPort("192.0.2.1:65535"), true},
		{"::1.0.111", netip.MustParseAddrPort("[::1]:111"), true},
		{"::.8.1", netip.MustParseAddrPort("[::]:2049"), true},
		{"2001:db8::1.3.232", netip.MustParseAddrPort("[2001:db8::1]:1000"), true},
		{"", netip.AddrPort{}, false},
		{"127", netip.AddrPort{}, false},
		{"127.0", netip.AddrPort{}, false},
		{"127.0.0.1.256.1", netip.AddrPort{}, false},
		{"127.0.0.1.1.256", netip.AddrPort{}, false},
		{"127.0.0.1.-1.1", netip.AddrPort{}, false},
		{"127.0.0.1..1", netip.AddrPort{}, false},
		{"host.example.8.1", netip.AddrPort{}, false},
		{"/run/rpcbind.sock", netip.AddrPort{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.uaddr, func(t *testing.T) {
			ap, err := rpcbind.ParseUaddr(tt.uaddr)
			if (err == nil) != tt.ok || ap != tt.ap {
				t.Fatalf("got %v, %v", ap, err)
			}
			if tt.ok {
				if s := rpcbind.FormatUaddr(ap); s != tt.uaddr {
					t.Fatalf("formatted back as %q", s)
				}
			}
		})
	}
	// Mapped addresses are the IPv4 ones on the wire.
	if s := rpcbind.FormatUaddr(netip.MustParseAddrPort("[::ffff:10.0.0.1]:2049")); s != "10.0.0.1.8.1" {
		t.Fatalf("mapped: %q", s)
	}
}

func TestNetid(t *testing.T) {
	tests := []struct {
		addr net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, "tcp"},
		{&net.TCPAddr{IP: net.IPv6loopback}, "tcp6"},
		{&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1)}, "udp"},
		{&net.UDPAddr{IP: net.ParseIP("::ffff:10.0.0.1")}, "udp"},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8::1")}, "udp6"},
		{&net.UnixAddr{Name: "/run/rpcbind.sock", Net: "unix"}, "unix"},
	}
	for _, tt := range tests {
		t.Run(tt.addr.String(), func(t *testing.T) {
			if got := rpcbind.Netid(tt.addr); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
