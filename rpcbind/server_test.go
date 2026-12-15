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
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/xdr"
)

const (
	progP = 0x20000101
	progQ = 0x20000102
	progF = 0x20000103
	progR = 0x20000104
)

var errFail = errors.New("injected failure")

// opaque encodes as its raw bytes.
type opaque []byte

func (o opaque) MarshalXDR(e *xdr.Encoder) error { return e.PutFixedOpaque(o) }

// xbool and xuint decode the results of the procedures answering them.
type xbool bool

func (b *xbool) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Bool()
	*b = xbool(v)
	return err
}

type xuint uint32

func (u *xuint) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Uint32()
	*u = xuint(v)
	return err
}

// env is a port mapper served on loopback TCP and UDP.
type env struct {
	reg      *rpcbind.Registry
	srv      *rpc.Server
	tcp, udp string
}

func newEnv(t *testing.T, reg *rpcbind.Registry) *env {
	t.Helper()
	s := rpc.NewServer()
	reg.Register(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = s.Serve(l) })        // returns when the server closes
	wg.Go(func() { _ = s.ServePacket(pc) }) // likewise
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		wg.Wait()
		_ = l.Close()  // in case the server closed before serving it
		_ = pc.Close() // likewise
	})
	return &env{reg: reg, srv: s, tcp: l.Addr().String(), udp: pc.LocalAddr().String()}
}

func (e *env) dial(t *testing.T, network string, auth rpc.ClientAuth) (*rpc.Client, *rpcbind.Client) {
	t.Helper()
	addr := e.tcp
	if network == "udp" {
		addr = e.udp
	}
	o := &rpc.DialOptions{Auth: auth, ConnOptions: rpc.ConnOptions{Retransmit: 50 * time.Millisecond, MaxRetransmits: 20}}
	c, err := rpc.Dial(context.Background(), network, addr, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, &rpcbind.Client{C: c}
}

func uid(n uint32) rpc.ClientAuth { return &rpc.AuthSys{MachineName: "test", UID: n} }

func TestSetUnset(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, &rpcbind.Registry{})
	clients := map[string]*rpcbind.Client{}
	for name, auth := range map[string]rpc.ClientAuth{"1000": uid(1000), "1001": uid(1001), "root": uid(0), "none": nil} {
		_, clients[name] = e.dial(t, "tcp", auth)
	}
	rb := func(vers uint32, netid string) rpcbind.Rpcb {
		return rpcbind.Rpcb{RProg: progP, RVers: vers, RNetid: netid, RAddr: "127.0.0.1.4.0", ROwner: "ignored"}
	}
	steps := []struct {
		name string
		who  string
		do   func(c *rpcbind.Client) error
		ok   bool
	}{
		{"set", "1000", func(c *rpcbind.Client) error { return c.SetV4(ctx, rb(1, "tcp")) }, true},
		{"set again", "1000", func(c *rpcbind.Client) error { return c.SetV4(ctx, rb(1, "tcp")) }, false},
		{"set another netid", "1001", func(c *rpcbind.Client) error { return c.SetV4(ctx, rb(1, "udp")) }, true},
		{"unset another's", "1001", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(1, "tcp")) }, false},
		{"unset without credential", "none", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(1, "tcp")) }, false},
		{"unset all, some another's", "1001", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(1, "")) }, false},
		{"unset own", "1000", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(1, "tcp")) }, true},
		{"superuser unsets another's", "root", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(1, "")) }, true},
		{"unset nothing", "root", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(1, "")) }, false},
		{"set without credential", "none", func(c *rpcbind.Client) error { return c.SetV4(ctx, rb(2, "tcp")) }, true},
		{"unset without credential", "none", func(c *rpcbind.Client) error { return c.UnsetV4(ctx, rb(2, "")) }, true},
		{"pmap set", "1000", func(c *rpcbind.Client) error {
			return c.Set(ctx, rpcbind.Mapping{Prog: progP, Vers: 3, Prot: rpcbind.IPPROTO_TCP, Port: 2049})
		}, true},
		{"pmap set port above 65535", "1000", func(c *rpcbind.Client) error {
			return c.Set(ctx, rpcbind.Mapping{Prog: progP, Vers: 4, Prot: rpcbind.IPPROTO_TCP, Port: 65536})
		}, false},
		{"pmap set unknown protocol", "1000", func(c *rpcbind.Client) error {
			return c.Set(ctx, rpcbind.Mapping{Prog: progP, Vers: 4, Prot: 99, Port: 1})
		}, false},
		{"pmap unset another's", "1001", func(c *rpcbind.Client) error { return c.Unset(ctx, progP, 3) }, false},
		{"pmap unset own", "1000", func(c *rpcbind.Client) error { return c.Unset(ctx, progP, 3) }, true},
	}
	for _, st := range steps {
		err := st.do(clients[st.who])
		if (err == nil) != st.ok {
			t.Fatalf("%s by %s: %v, want ok %v", st.name, st.who, err, st.ok)
		}
	}
	if left := e.reg.Entries(); len(left) != 0 {
		t.Fatalf("left registered: %+v", left)
	}

	t.Run("owners recorded", func(t *testing.T) {
		if err := clients["1000"].SetV4(ctx, rb(1, "tcp")); err != nil {
			t.Fatal(err)
		}
		if err := clients["root"].Set(ctx, rpcbind.Mapping{Prog: progP, Vers: 3, Prot: rpcbind.IPPROTO_UDP, Port: 2049}); err != nil {
			t.Fatal(err)
		}
		if err := clients["none"].SetV4(ctx, rb(2, "tcp")); err != nil {
			t.Fatal(err)
		}
		rs, err := clients["none"].DumpV4(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := []rpcbind.Rpcb{
			{RProg: progP, RVers: 1, RNetid: "tcp", RAddr: "127.0.0.1.4.0", ROwner: "1000"},
			{RProg: progP, RVers: 3, RNetid: "udp", RAddr: "0.0.0.0.8.1", ROwner: "superuser"},
			{RProg: progP, RVers: 2, RNetid: "tcp", RAddr: "127.0.0.1.4.0", ROwner: "unknown"},
		}
		if !slices.Equal(rs, want) {
			t.Fatalf("dump %+v, want %+v", rs, want)
		}
		// Remove serves the owner of the registry, not a caller.
		if !e.reg.Remove(progP, 1, "") || e.reg.Remove(progP, 1, "") {
			t.Fatal("Remove")
		}
	})
}

// callMsg encodes an AUTH_NONE call to the port mapper.
func callMsg(t *testing.T, vers, proc uint32, args xdr.Marshaler) []byte {
	t.Helper()
	var e xdr.Encoder
	for _, v := range []uint32{1, uint32(rpc.CALL), rpc.RPCVersion, rpcbind.PMAP_PROG, vers, proc, 0, 0, 0, 0} {
		_ = e.PutUint32(v) // never fails without a limit
	}
	b, err := xdr.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return append(e.Bytes(), b...)
}

// results returns the results of a successful reply.
func results(t *testing.T, reply []byte) *xdr.Decoder {
	t.Helper()
	d := xdr.NewDecoder(reply)
	var m rpc.RpcMsg
	if err := m.UnmarshalXDR(d); err != nil {
		t.Fatal(err)
	}
	if m.Body.Rbody.Rstat != rpc.MSG_ACCEPTED || m.Body.Rbody.Areply.ReplyData.Stat != rpc.SUCCESS {
		t.Fatalf("reply %+v", m.Body.Rbody)
	}
	return d
}

func TestRemoteCallersRefused(t *testing.T) {
	reg := &rpcbind.Registry{}
	reg.Add(rpcbind.Rpcb{RProg: progP, RVers: 1, RNetid: "tcp", RAddr: "0.0.0.0.8.1", ROwner: "unknown"})
	s := rpc.NewServer()
	reg.Register(s)
	t.Cleanup(func() { _ = s.Close() })
	r := rpcbind.Rpcb{RProg: progP, RVers: 1, RNetid: "tcp", RAddr: "0.0.0.0.8.1"}
	m := rpcbind.Mapping{Prog: progQ, Vers: 1, Prot: rpcbind.IPPROTO_TCP, Port: 1}
	tests := []struct {
		name string
		vers uint32
		proc uint32
		args xdr.Marshaler
	}{
		{"pmap set", rpcbind.PMAP_VERS, rpcbind.PMAPPROC_SET, &m},
		{"pmap unset", rpcbind.PMAP_VERS, rpcbind.PMAPPROC_UNSET, &rpcbind.Mapping{Prog: progP, Vers: 1}},
		{"set", rpcbind.RPCBVERS, rpcbind.RPCBPROC_SET, &rpcbind.Rpcb{RProg: progQ, RVers: 1, RNetid: "tcp"}},
		{"unset", rpcbind.RPCBVERS4, rpcbind.RPCBPROC4_UNSET, &r},
	}
	for _, tt := range tests {
		for _, remote := range []net.Addr{
			&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 700},
			&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 700},
		} {
			t.Run(tt.name+" from "+remote.String(), func(t *testing.T) {
				req := &rpc.Request{Msg: callMsg(t, tt.vers, tt.proc, tt.args), Network: remote.Network(), Local: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 111}, Remote: remote}
				var ok xbool
				if err := ok.UnmarshalXDR(results(t, s.Dispatch(context.Background(), req))); err != nil || ok {
					t.Fatalf("got %v, %v", ok, err)
				}
			})
		}
	}
	if len(reg.Entries()) != 1 {
		t.Fatalf("registry changed: %+v", reg.Entries())
	}
}

func populated(t *testing.T) *rpcbind.Registry {
	t.Helper()
	reg := &rpcbind.Registry{}
	for _, r := range []rpcbind.Rpcb{
		{RProg: progP, RVers: 1, RNetid: "tcp", RAddr: "0.0.0.0.8.1"},
		{RProg: progP, RVers: 1, RNetid: "udp", RAddr: "0.0.0.0.8.2"},
		{RProg: progP, RVers: 1, RNetid: "tcp6", RAddr: "::.8.3"},
		{RProg: progP, RVers: 1, RNetid: "udp6", RAddr: "::.8.4"},
		{RProg: progP, RVers: 3, RNetid: "tcp", RAddr: "10.0.0.1.8.5"},
		{RProg: progQ, RVers: 1, RNetid: "local", RAddr: "/run/q.sock"},
		{RProg: progQ, RVers: 1, RNetid: "tcp", RAddr: "junk"},
	} {
		if !reg.Add(r) {
			t.Fatalf("duplicate %+v", r)
		}
	}
	return reg
}

func TestQueries(t *testing.T) {
	ctx := context.Background()
	reg := populated(t)
	reg.Now = func() time.Time { return time.Unix(1234567890, 0) }
	e := newEnv(t, reg)
	tcp, pmt := e.dial(t, "tcp", nil)
	udp, pmu := e.dial(t, "udp", nil)

	t.Run("getport", func(t *testing.T) {
		tests := []struct {
			name             string
			prog, vers, prot uint32
			port             uint16
		}{
			{"tcp", progP, 1, rpcbind.IPPROTO_TCP, 0x801},
			{"udp", progP, 1, rpcbind.IPPROTO_UDP, 0x802},
			{"another address", progP, 3, rpcbind.IPPROTO_TCP, 0x805},
			{"missing version", progP, 2, rpcbind.IPPROTO_TCP, 0},
			{"unknown protocol", progP, 1, 99, 0},
			{"unparsable address", progQ, 1, rpcbind.IPPROTO_TCP, 0},
			{"unregistered", progR, 1, rpcbind.IPPROTO_TCP, 0},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p, err := pmu.GetPort(ctx, tt.prog, tt.vers, tt.prot)
				if tt.port == 0 {
					if !errors.Is(err, rpcbind.ErrNotRegistered) {
						t.Fatalf("got %d, %v", p, err)
					}
					return
				}
				if err != nil || p != tt.port {
					t.Fatalf("got %d, %v, want %d", p, err, tt.port)
				}
			})
		}
	})
	t.Run("dump", func(t *testing.T) {
		ms, err := pmt.Dump(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Version 2 has no room for tcp6, local or unparsable addresses.
		want := []rpcbind.Mapping{
			{Prog: progP, Vers: 1, Prot: rpcbind.IPPROTO_TCP, Port: 0x801},
			{Prog: progP, Vers: 1, Prot: rpcbind.IPPROTO_UDP, Port: 0x802},
			{Prog: progP, Vers: 3, Prot: rpcbind.IPPROTO_TCP, Port: 0x805},
		}
		if !slices.Equal(ms, want) {
			t.Fatalf("dump %+v, want %+v", ms, want)
		}
		rs, err := pmu.DumpV4(ctx)
		if err != nil || !slices.Equal(rs, reg.Entries()) {
			t.Fatalf("dump v4 %+v, %v", rs, err)
		}
	})
	t.Run("getaddr", func(t *testing.T) {
		tests := []struct {
			name  string
			c     *rpc.Client
			vers  uint32
			proc  uint32
			q     rpcbind.Rpcb
			uaddr string
		}{
			{"wildcard answered with the address called", tcp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progP, RVers: 1, RNetid: "tcp"}, "127.0.0.1.8.1"},
			{"netid of the transport", udp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progP, RVers: 1}, "127.0.0.1.8.2"},
			{"netid honoured", tcp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progP, RVers: 1, RNetid: "udp6"}, "127.0.0.1.8.4"},
			{"version 3", tcp, 3, rpcbind.RPCBPROC_GETADDR, rpcbind.Rpcb{RProg: progP, RVers: 1}, "127.0.0.1.8.1"},
			{"specific address", tcp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progP, RVers: 3}, "10.0.0.1.8.5"},
			{"another version", tcp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progP, RVers: 2}, "127.0.0.1.8.1"},
			{"getversaddr exact", tcp, 4, rpcbind.RPCBPROC_GETVERSADDR, rpcbind.Rpcb{RProg: progP, RVers: 3}, "10.0.0.1.8.5"},
			{"getversaddr no other version", tcp, 4, rpcbind.RPCBPROC_GETVERSADDR, rpcbind.Rpcb{RProg: progP, RVers: 2}, ""},
			{"unparsable address as is", tcp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progQ, RVers: 1}, "junk"},
			{"unregistered", tcp, 4, rpcbind.RPCBPROC4_GETADDR, rpcbind.Rpcb{RProg: progR, RVers: 1}, ""},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var s rpcbind.RpcbString
				if err := tt.c.Call(ctx, rpcbind.RPCBPROG, tt.vers, tt.proc, &tt.q, &s); err != nil || string(s) != tt.uaddr {
					t.Fatalf("got %q, %v, want %q", s, err, tt.uaddr)
				}
			})
		}
		if ua, err := pmt.GetAddr(ctx, progP, 1, "tcp"); err != nil || ua != "127.0.0.1.8.1" {
			t.Fatalf("client: %q, %v", ua, err)
		}
		if _, err := pmt.GetAddr(ctx, progR, 1, "tcp"); !errors.Is(err, rpcbind.ErrNotRegistered) {
			t.Fatalf("client, unregistered: %v", err)
		}
	})
	t.Run("getaddrlist", func(t *testing.T) {
		entry := func(port byte, netid string, sem uint32, family, proto string) rpcbind.RpcbEntry {
			return rpcbind.RpcbEntry{RMaddr: "127.0.0.1.8." + string('0'+port), RNcNetid: netid, RNcSemantics: sem, RNcProtofmly: family, RNcProto: proto}
		}
		tests := []struct {
			name  string
			netid string
			want  []rpcbind.RpcbEntry
		}{
			{"all netids", "", []rpcbind.RpcbEntry{
				entry(1, "tcp", 3, "inet", "tcp"),
				entry(2, "udp", 1, "inet", "udp"),
				entry(3, "tcp6", 3, "inet6", "tcp"),
				entry(4, "udp6", 1, "inet6", "udp"),
			}},
			{"one netid", "udp6", []rpcbind.RpcbEntry{entry(4, "udp6", 1, "inet6", "udp")}},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var l rpcbind.RpcbEntryListPtr
				q := rpcbind.Rpcb{RProg: progP, RVers: 1, RNetid: tt.netid}
				if err := tcp.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_GETADDRLIST, &q, &l); err != nil {
					t.Fatal(err)
				}
				var got []rpcbind.RpcbEntry
				for e := l.List; e != nil; e = e.RpcbEntryNext {
					got = append(got, e.RpcbEntryMap)
				}
				if !slices.Equal(got, tt.want) {
					t.Fatalf("got %+v, want %+v", got, tt.want)
				}
			})
		}
	})
	t.Run("gettime", func(t *testing.T) {
		if now, err := pmt.GetTime(ctx); err != nil || now != 1234567890 {
			t.Fatalf("got %d, %v", now, err)
		}
		var v3 xuint
		if err := tcp.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS, rpcbind.RPCBPROC_GETTIME, nil, &v3); err != nil || v3 != 1234567890 {
			t.Fatalf("version 3: %d, %v", v3, err)
		}
	})
	t.Run("uaddr2taddr and back", func(t *testing.T) {
		tests := []struct {
			uaddr string
			taddr []byte
		}{
			{"127.0.0.1.0.111", []byte{2, 0, 0, 111, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}},
			{"::1.8.1", append([]byte{10, 0, 8, 1, 0, 0, 0, 0}, append(make([]byte, 15), 1, 0, 0, 0, 0)...)},
			{"not an address", nil},
		}
		for _, tt := range tests {
			t.Run(tt.uaddr, func(t *testing.T) {
				var nb rpcbind.Netbuf
				s := rpcbind.RpcbString(tt.uaddr)
				if err := tcp.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC4_UADDR2TADDR, &s, &nb); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(nb.Buf, tt.taddr) || nb.Maxlen != uint32(len(tt.taddr)) {
					t.Fatalf("taddr %+v, want %v", nb, tt.taddr)
				}
				var back rpcbind.RpcbString
				if err := tcp.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS, rpcbind.RPCBPROC_TADDR2UADDR, &nb, &back); err != nil {
					t.Fatal(err)
				}
				if want := tt.uaddr; (tt.taddr == nil && back != "") || (tt.taddr != nil && string(back) != want) {
					t.Fatalf("back %q", back)
				}
			})
		}
	})
}

func TestGettimeClock(t *testing.T) {
	e := newEnv(t, &rpcbind.Registry{})
	_, pm := e.dial(t, "tcp", nil)
	before := time.Now().Unix()
	now, err := pm.GetTime(context.Background())
	after := time.Now().Unix()
	if err != nil || int64(now) < before || int64(now) > after {
		t.Fatalf("got %d, %v, want %d-%d", now, err, before, after)
	}
}

func TestTaddr(t *testing.T) {
	tests := []struct {
		name string
		ap   netip.AddrPort
		buf  []byte
	}{
		{"ipv4", netip.MustParseAddrPort("192.0.2.1:2049"), []byte{2, 0, 8, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"ipv4 mapped", netip.MustParseAddrPort("[::ffff:192.0.2.1]:2049"), []byte{2, 0, 8, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"ipv6", netip.MustParseAddrPort("[2001:db8::1]:111"), []byte{10, 0, 0, 111, 0, 0, 0, 0, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := rpcbind.TaddrOf(tt.ap)
			if !bytes.Equal(n.Buf, tt.buf) || n.Maxlen != uint32(len(tt.buf)) {
				t.Fatalf("got %+v, want %v", n, tt.buf)
			}
			back, err := rpcbind.AddrOfTaddr(n)
			if err != nil || back != netip.AddrPortFrom(tt.ap.Addr().Unmap(), tt.ap.Port()) {
				t.Fatalf("back %v, %v", back, err)
			}
		})
	}
	for _, buf := range [][]byte{nil, {2}, {2, 0, 0, 1, 127, 0, 0}, {10, 0, 0, 1, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0, 0, 0}} {
		if ap, err := rpcbind.AddrOfTaddr(rpcbind.Netbuf{Buf: buf}); err == nil {
			t.Errorf("%v parsed as %v", buf, ap)
		}
	}
}

// forwarded is what a Forward was asked.
type forwarded struct {
	addr             netip.AddrPort
	cred             rpc.OpaqueAuth
	prog, vers, proc uint32
	args             []byte
}

func TestIndirect(t *testing.T) {
	ctx := context.Background()
	reg := &rpcbind.Registry{}
	reg.Add(rpcbind.Rpcb{RProg: progF, RVers: 1, RNetid: "udp", RAddr: "0.0.0.0.3.232"})
	reg.Add(rpcbind.Rpcb{RProg: progF, RVers: 1, RNetid: "tcp", RAddr: "10.0.0.9.3.233"})
	reg.Add(rpcbind.Rpcb{RProg: progQ, RVers: 1, RNetid: "udp", RAddr: "junk"})
	reg.Add(rpcbind.Rpcb{RProg: progQ, RVers: 2, RNetid: "udp", RAddr: "0.0.0.0.0.1"})
	got := make(chan forwarded, 1)
	reg.Forward = func(_ context.Context, addr netip.AddrPort, cred, _ rpc.OpaqueAuth, prog, vers, proc uint32, args []byte) ([]byte, error) {
		if prog == progQ {
			return nil, errFail
		}
		got <- forwarded{addr, cred, prog, vers, proc, args}
		return []byte{0, 0, 0, 7}, nil
	}
	e := newEnv(t, reg)
	tcp, _ := e.dial(t, "tcp", uid(5))
	udp, _ := e.dial(t, "udp", uid(5))
	ra := rpcbind.RpcbRmtcallargs{Prog: progF, Vers: 1, Proc: 3, Args: []byte{1, 2, 3, 4}}

	tests := []struct {
		name string
		c    *rpc.Client
		vers uint32
		proc uint32
		args xdr.Marshaler
		res  xdr.Unmarshaler
		want xdr.Unmarshaler
		addr string
	}{
		{"pmap callit", udp, rpcbind.PMAP_VERS, rpcbind.PMAPPROC_CALLIT, &rpcbind.CallArgs{Prog: progF, Vers: 1, Proc: 3, Args: ra.Args}, &rpcbind.CallResult{}, &rpcbind.CallResult{Port: 1000, Res: []byte{0, 0, 0, 7}}, "127.0.0.1:1000"},
		{"callit", udp, rpcbind.RPCBVERS, rpcbind.RPCBPROC_CALLIT, &ra, &rpcbind.RpcbRmtcallres{}, &rpcbind.RpcbRmtcallres{Addr: "127.0.0.1.3.232", Results: []byte{0, 0, 0, 7}}, "127.0.0.1:1000"},
		{"bcast", udp, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_BCAST, &ra, &rpcbind.RpcbRmtcallres{}, &rpcbind.RpcbRmtcallres{Addr: "127.0.0.1.3.232", Results: []byte{0, 0, 0, 7}}, "127.0.0.1:1000"},
		{"indirect", tcp, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_INDIRECT, &ra, &rpcbind.RpcbRmtcallres{}, &rpcbind.RpcbRmtcallres{Addr: "10.0.0.9.3.233", Results: []byte{0, 0, 0, 7}}, "10.0.0.9:1001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.c.Call(ctx, rpcbind.PMAP_PROG, tt.vers, tt.proc, tt.args, tt.res); err != nil {
				t.Fatal(err)
			}
			if !equalXDR(t, tt.res, tt.want) {
				t.Fatalf("got %+v, want %+v", tt.res, tt.want)
			}
			f := <-got
			if f.addr.String() != tt.addr || f.prog != progF || f.vers != 1 || f.proc != 3 || !bytes.Equal(f.args, ra.Args) || f.cred.Flavor != rpc.AUTH_SYS {
				t.Fatalf("forwarded %+v", f)
			}
		})
	}

	// Without a forward an indirect call is dropped, or SYSTEM_ERR for
	// INDIRECT.
	quick, err := rpc.Dial(ctx, "udp", e.udp, &rpc.DialOptions{ConnOptions: rpc.ConnOptions{Retransmit: 20 * time.Millisecond, MaxRetransmits: -1}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = quick.Close() })
	fails := []struct {
		name string
		prog uint32
		vers uint32
	}{
		{"unregistered", progR, 1},
		{"version not registered", progF, 2},
		{"unparsable address", progQ, 1},
		{"forward fails", progQ, 2},
	}
	for _, f := range fails {
		t.Run(f.name, func(t *testing.T) {
			a := rpcbind.RpcbRmtcallargs{Prog: f.prog, Vers: f.vers}
			ca := rpcbind.CallArgs{Prog: f.prog, Vers: f.vers}
			if err := quick.Call(ctx, rpcbind.PMAP_PROG, rpcbind.PMAP_VERS, rpcbind.PMAPPROC_CALLIT, &ca, nil); !errors.Is(err, rpc.ErrTimeout) {
				t.Errorf("pmap callit: %v", err)
			}
			if err := quick.Call(ctx, rpcbind.PMAP_PROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_BCAST, &a, nil); !errors.Is(err, rpc.ErrTimeout) {
				t.Errorf("bcast: %v", err)
			}
			var ae *rpc.AcceptError
			if err := quick.Call(ctx, rpcbind.PMAP_PROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_INDIRECT, &a, nil); !errors.As(err, &ae) || ae.Stat != rpc.SYSTEM_ERR {
				t.Errorf("indirect: %v", err)
			}
		})
	}
	t.Run("no forward", func(t *testing.T) {
		e := newEnv(t, populated(t))
		c, err := rpc.Dial(ctx, "udp", e.udp, &rpc.DialOptions{ConnOptions: rpc.ConnOptions{Retransmit: 20 * time.Millisecond, MaxRetransmits: -1}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		a := rpcbind.RpcbRmtcallargs{Prog: progP, Vers: 1}
		if err := c.Call(ctx, rpcbind.PMAP_PROG, rpcbind.RPCBVERS, rpcbind.RPCBPROC_CALLIT, &a, nil); !errors.Is(err, rpc.ErrTimeout) {
			t.Fatalf("got %v", err)
		}
	})
}

func equalXDR(t *testing.T, a, b xdr.Unmarshaler) bool {
	t.Helper()
	ma, oka := a.(xdr.Marshaler)
	mb, okb := b.(xdr.Marshaler)
	if !oka || !okb {
		t.Fatal("not marshalable")
	}
	ba, err := xdr.Marshal(ma)
	if err != nil {
		t.Fatal(err)
	}
	bb, err := xdr.Marshal(mb)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(ba, bb)
}

func TestGarbageArgs(t *testing.T) {
	e := newEnv(t, &rpcbind.Registry{})
	c, _ := e.dial(t, "tcp", nil)
	procs := map[uint32][]uint32{
		rpcbind.PMAP_VERS: {rpcbind.PMAPPROC_SET, rpcbind.PMAPPROC_UNSET, rpcbind.PMAPPROC_GETPORT, rpcbind.PMAPPROC_CALLIT},
		rpcbind.RPCBVERS:  {1, 2, 3, 5, 7, 8},
		rpcbind.RPCBVERS4: {1, 2, 3, 5, 7, 8, 9, 10, 11},
	}
	for vers, ps := range procs {
		for _, proc := range ps {
			var ae *rpc.AcceptError
			if err := c.Call(context.Background(), rpcbind.PMAP_PROG, vers, proc, opaque{0, 0, 0, 9}, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
				t.Errorf("version %d procedure %d: %v", vers, proc, err)
			}
		}
	}
}

func TestGetstat(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, populated(t))
	c, pm := e.dial(t, "tcp", uid(7))
	steps := []func() error{
		func() error { return c.Call(ctx, rpcbind.PMAP_PROG, 2, 0, nil, nil) },
		func() error { _, err := pm.GetPort(ctx, progP, 1, rpcbind.IPPROTO_TCP); return err },
		func() error { _, err := pm.GetPort(ctx, progP, 1, rpcbind.IPPROTO_UDP); return err },
		func() error {
			return pm.Set(ctx, rpcbind.Mapping{Prog: progR, Vers: 1, Prot: rpcbind.IPPROTO_TCP, Port: 9})
		},
		func() error { return pm.Unset(ctx, progR, 1) },
		func() error {
			return c.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS, rpcbind.RPCBPROC_SET, &rpcbind.Rpcb{RProg: progR, RVers: 2, RNetid: "tcp"}, nil)
		},
		func() error { _, err := pm.GetAddr(ctx, progP, 1, "tcp"); return err },
	}
	for i, step := range steps {
		if err := step(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	// A refused SET is counted as a call, not as a registration.
	if err := pm.SetV4(ctx, rpcbind.Rpcb{RProg: progR, RVers: 2, RNetid: "tcp"}); err == nil {
		t.Fatal("duplicate set accepted")
	}
	var st rpcbind.RpcbStatByvers
	if err := c.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_GETSTAT, nil, &st); err != nil {
		t.Fatal(err)
	}
	want := rpcbind.RpcbStatByvers{
		{Info: rpcbind.RpcbsProc{1, 1, 1, 2}, Setinfo: 1, Unsetinfo: 1},
		{Info: rpcbind.RpcbsProc{0, 1}, Setinfo: 1},
		{Info: rpcbind.RpcbsProc{0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
	}
	if !equalXDR(t, &st, &want) {
		t.Fatalf("stat %+v, want %+v", st, want)
	}
}

// TestLocalTransport serves the port mapper over a connection without an
// IP address, as a unix socket is.
func TestLocalTransport(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, populated(t))
	a, b := net.Pipe()
	e.srv.ServeConn(a)
	c := rpc.NewStreamConn(b, nil)
	t.Cleanup(func() { _ = c.Close() })
	pm := &rpcbind.Client{C: connCaller{c, uid(9)}}
	// Trusted as local, and its wildcard addresses left as they are.
	if err := pm.SetV4(ctx, rpcbind.Rpcb{RProg: progR, RVers: 1, RNetid: "tcp", RAddr: "0.0.0.0.1.2"}); err != nil {
		t.Fatal(err)
	}
	if ua, err := pm.GetAddr(ctx, progR, 1, "tcp"); err != nil || ua != "0.0.0.0.1.2" {
		t.Fatalf("got %q, %v", ua, err)
	}
}

// connCaller makes an *rpc.Conn a Caller.
type connCaller struct {
	c    *rpc.Conn
	auth rpc.ClientAuth
}

func (cc connCaller) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	return cc.c.Call(ctx, cc.auth, prog, vers, proc, args, res)
}
