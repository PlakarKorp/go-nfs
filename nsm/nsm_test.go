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

package nsm_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/PlakarKorp/go-nfs/nsm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/xdr"
)

type store struct {
	last    int32
	loadErr error
	saveErr error
	saved   []int32
}

func (s *store) Load() (int32, error) { return s.last, s.loadErr }
func (s *store) Save(v int32) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	s.saved = append(s.saved, v)
	return nil
}

func TestNewServerState(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name  string
		store *store
		want  int32
		err   bool
	}{
		{"even", &store{last: 4}, 5, false},
		{"odd", &store{last: 5}, 7, false},
		{"none", &store{}, 1, false},
		{"negative", &store{last: -3}, 1, false},
		{"load", &store{loadErr: boom}, 0, true},
		{"save", &store{saveErr: boom}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := nsm.NewServer(tc.store)
			if tc.err {
				if !errors.Is(err, boom) {
					t.Fatalf("err %v", err)
				}
				return
			}
			if err != nil || s.State() != tc.want || !slices.Equal(tc.store.saved, []int32{tc.want}) {
				t.Fatalf("state %v %d %v", err, s.State(), tc.store.saved)
			}
		})
	}
	s, err := nsm.NewServer(nil)
	if err != nil || s.State() != 1 {
		t.Fatalf("nil store: %v %d", err, s.State())
	}
}

// fakeConn is a connection seen as coming from another address.
type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (c fakeConn) RemoteAddr() net.Addr { return c.remote }

// connFrom serves s over a pipe whose peer appears at remote, nil for
// the pipe's own non-IP address.
func connFrom(t *testing.T, s *rpc.Server, remote net.Addr) *rpc.Conn {
	t.Helper()
	a, b := net.Pipe()
	nc := net.Conn(a)
	if remote != nil {
		nc = fakeConn{a, remote}
	}
	s.ServeConn(nc)
	c := rpc.NewStreamConn(b, nil)
	t.Cleanup(func() { c.Close() })
	return c
}

type host struct {
	srv  *rpc.Server
	addr string
	port int
}

func serve(t *testing.T) *host {
	t.Helper()
	s := rpc.NewServer()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Serve(l)
	}()
	t.Cleanup(func() {
		s.Close()
		<-done
	})
	return &host{srv: s, addr: l.Addr().String(), port: l.Addr().(*net.TCPAddr).Port}
}

func dial(t *testing.T, addr string) *rpc.Client {
	t.Helper()
	c, err := rpc.Dial(context.Background(), "tcp", addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// connCaller makes the calls of a Client over a Conn.
type connCaller struct{ c *rpc.Conn }

func (c connCaller) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	return c.c.Call(ctx, nil, prog, vers, proc, args, res)
}

const cbProg = 0x20001234

// collect gathers the errors a server reports, from its handlers.
func collect(srv *nsm.Server) func() []error {
	ch := make(chan error, 16)
	srv.OnError = func(err error) { ch <- err }
	return func() []error {
		var out []error
		for {
			select {
			case err := <-ch:
				out = append(out, err)
			default:
				return out
			}
		}
	}
}

func TestServer(t *testing.T) {
	ctx := context.Background()
	st := &store{}
	srv, err := nsm.NewServer(st)
	if err != nil {
		t.Fatal(err)
	}
	errs := collect(srv)
	srv.MaxMonitors = 2

	h := serve(t)
	srv.Register(h.srv)
	reg := &rpcbind.Registry{}
	reg.Register(h.srv)
	srv.PortmapPort = h.port

	// The program the monitor calls back.
	got := make(chan nsm.Status, 8)
	h.srv.Register(cbProg, 1, map[uint32]rpc.Procedure{
		7: func(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
			var s nsm.Status
			if err := s.UnmarshalXDR(d); err != nil {
				return nil, rpc.GarbageArgs(err)
			}
			got <- s
			return nil, nil
		},
	})
	ap := netip.MustParseAddrPort(h.addr)
	reg.Add(rpcbind.Rpcb{RProg: cbProg, RVers: 1, RNetid: "tcp", RAddr: rpcbind.FormatUaddr(ap)})
	// A program registered at a port nobody listens on.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := netip.MustParseAddrPort(dead.Addr().String())
	dead.Close()
	reg.Add(rpcbind.Rpcb{RProg: cbProg, RVers: 2, RNetid: "tcp", RAddr: rpcbind.FormatUaddr(deadAddr)})

	c := &nsm.Client{C: dial(t, h.addr)}
	if s, err := c.Stat(ctx, "peer"); err != nil || s != 1 {
		t.Fatalf("stat: %v %d", err, s)
	}
	my := nsm.MyId{MyName: "localhost", MyProg: cbProg, MyVers: 1, MyProc: 7}
	priv := [16]byte{1, 2, 3}
	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "peer", MyId: my}, Priv: priv}); err != nil {
		t.Fatalf("mon: %v", err)
	}
	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "127.0.0.1", MyId: my}}); err != nil {
		t.Fatalf("mon by address: %v", err)
	}
	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "third", MyId: my}}); !errors.Is(err, nsm.ErrFailed) {
		t.Fatalf("mon over the limit: %v", err)
	}
	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "peer", MyId: my}, Priv: priv}); err != nil {
		t.Fatalf("mon again: %v", err)
	}
	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MyId: my}}); !errors.Is(err, nsm.ErrFailed) {
		t.Fatalf("mon no name: %v", err)
	}

	hooked := make(chan string, 4)
	stop := srv.Watch("peer", netip.Addr{}, func(h string, _ int32) { hooked <- h })
	stopAddr := srv.Watch("byaddr", netip.MustParseAddr("::ffff:127.0.0.1"), func(h string, _ int32) { hooked <- h })
	stopOther := srv.Watch("other", netip.Addr{}, func(h string, _ int32) { hooked <- "other" })
	defer stopOther()
	mon := srv.Monitored()
	slices.Sort(mon)
	if !slices.Equal(mon, []string{"127.0.0.1", "byaddr", "other", "peer"}) {
		t.Fatalf("monitored %v", mon)
	}

	// A notification about "PEER" from 127.0.0.1 matches peer by name,
	// and 127.0.0.1 and byaddr by address.
	if err := c.Notify(ctx, "PEER", 9); err != nil {
		t.Fatalf("notify: %v", err)
	}
	var hosts []string
	for range 2 {
		hosts = append(hosts, <-hooked)
	}
	slices.Sort(hosts)
	if !slices.Equal(hosts, []string{"byaddr", "peer"}) {
		t.Fatalf("hooks %v", hosts)
	}
	var names []string
	for range 2 {
		s := <-got
		if s.State != 9 {
			t.Fatalf("callback %+v", s)
		}
		if s.MonName == "peer" && s.Priv != priv {
			t.Fatalf("priv %v", s.Priv)
		}
		names = append(names, s.MonName)
	}
	slices.Sort(names)
	if e := errs(); !slices.Equal(names, []string{"127.0.0.1", "peer"}) || len(e) != 0 {
		t.Fatalf("callbacks %v %v", names, e)
	}
	stop()
	stopAddr()

	if s, err := c.Unmon(ctx, &nsm.MonId{MonName: "127.0.0.1", MyId: my}); err != nil || s != 1 {
		t.Fatalf("unmon: %v %d", err, s)
	}
	// Callbacks that fail are reported: an unreachable program, one
	// that is not registered, a procedure it lacks.
	for i, id := range []nsm.MyId{
		{MyName: "x", MyProg: cbProg, MyVers: 2, MyProc: 7},
		{MyName: "x", MyProg: cbProg, MyVers: 3, MyProc: 7},
		{MyName: "x", MyProg: cbProg, MyVers: 1, MyProc: 8},
	} {
		if _, err := c.UnmonAll(ctx, &my); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "peer", MyId: id}}); err != nil {
			t.Fatal(err)
		}
		if err := c.Notify(ctx, "peer", 11); err != nil || len(errs()) != 1 {
			t.Fatalf("failing callback %d: %v", i, err)
		}
		my = id
	}
	if s, err := c.UnmonAll(ctx, &my); err != nil || s != 1 || len(srv.Monitored()) != 1 {
		t.Fatalf("unmon all: %v %d %v", err, s, srv.Monitored())
	}

	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "peer", MyId: my}}); err != nil {
		t.Fatal(err)
	}
	if err := c.SimuCrash(ctx); err != nil || srv.State() != 3 || !slices.Equal(srv.Monitored(), []string{"other"}) {
		t.Fatalf("simu crash: %v %d %v", err, srv.State(), srv.Monitored())
	}
	st.saveErr = errors.New("disk full")
	var ae *rpc.AcceptError
	if err := c.SimuCrash(ctx); !errors.As(err, &ae) || ae.Stat != rpc.SYSTEM_ERR || srv.State() != 3 {
		t.Fatalf("simu crash, save fails: %v %d", err, srv.State())
	}

	// Undecodable arguments.
	raw := dial(t, h.addr)
	for _, proc := range []uint32{nsm.SM_STAT, nsm.SM_MON, nsm.SM_UNMON, nsm.SM_UNMON_ALL, nsm.SM_NOTIFY} {
		if err := raw.Call(ctx, nsm.SM_PROG, nsm.SM_VERS, proc, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
			t.Fatalf("garbage %d: %v", proc, err)
		}
	}
}

func TestRemoteCallers(t *testing.T) {
	ctx := context.Background()
	srv, err := nsm.NewServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := serve(t)
	srv.Register(h.srv)
	remote := &nsm.Client{C: connCaller{connFrom(t, h.srv, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 700})}}
	my := nsm.MyId{MyName: "x", MyProg: 1, MyVers: 1, MyProc: 1}
	id := nsm.MonId{MonName: "peer", MyId: my}
	if _, err := remote.Mon(ctx, &nsm.Mon{MonId: id}); !errors.Is(err, nsm.ErrFailed) {
		t.Fatalf("remote mon: %v", err)
	}
	// A transport without addresses is local.
	pipe := &nsm.Client{C: connCaller{connFrom(t, h.srv, nil)}}
	if _, err := pipe.Mon(ctx, &nsm.Mon{MonId: id}); err != nil {
		t.Fatalf("pipe mon: %v", err)
	}
	udp := &nsm.Client{C: connCaller{connFrom(t, h.srv, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 700})}}
	if _, err := udp.Unmon(ctx, &id); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.UnmonAll(ctx, &my); err != nil {
		t.Fatal(err)
	}
	if err := remote.SimuCrash(ctx); err != nil || srv.State() != 1 || len(srv.Monitored()) != 1 {
		t.Fatalf("remote changes: %v %d %v", err, srv.State(), srv.Monitored())
	}
}

type failCaller struct{}

func (failCaller) Call(context.Context, uint32, uint32, uint32, xdr.Marshaler, xdr.Unmarshaler) error {
	return errors.New("down")
}

func TestClientErrors(t *testing.T) {
	ctx := context.Background()
	c := &nsm.Client{C: failCaller{}}
	if _, err := c.Stat(ctx, "x"); err == nil {
		t.Fatal("stat")
	}
	if _, err := c.Unmon(ctx, &nsm.MonId{}); err == nil {
		t.Fatal("unmon")
	}
	if err := c.SimuCrash(ctx); err == nil {
		t.Fatal("simu crash")
	}
	if err := c.Notify(ctx, "x", 1); err == nil {
		t.Fatal("notify")
	}
}

func TestDefaults(t *testing.T) {
	// With no port mapper configured the call back goes to port 111,
	// where nothing registered this program.
	srv, err := nsm.NewServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	errs := collect(srv)
	h := serve(t)
	srv.Register(h.srv)
	c := &nsm.Client{C: dial(t, h.addr)}
	ctx := context.Background()
	if _, err := c.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "peer", MyId: nsm.MyId{MyProg: cbProg + 99, MyVers: 1, MyProc: 1}}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Notify(ctx, "peer", 3); err != nil || len(errs()) != 1 {
		t.Fatalf("notify: %v", err)
	}
}
