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

package rpc_test

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

func dialClient(t *testing.T, network, addr string, o *rpc.DialOptions) *rpc.Client {
	t.Helper()
	c, err := rpc.Dial(context.Background(), network, addr, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func call(c interface {
	Call(context.Context, uint32, uint32, uint32, xdr.Marshaler, xdr.Unmarshaler) error
}, v uint32) (uint32, error) {
	in, out := u32(v), u32(0)
	err := c.Call(context.Background(), testProg, 1, 1, &in, &out)
	return uint32(out), err
}

// binderAuth records the client Dial binds it to.
type binderAuth struct {
	rpc.AuthNone
	bound rpc.AuthCaller
}

func (b *binderAuth) Bind(c rpc.AuthCaller) { b.bound = c }

func TestClient(t *testing.T) {
	s := newTestServer(t)
	tcp, udp := serve(t, s)
	for network, addr := range map[string]string{"tcp": tcp, "udp": udp} {
		t.Run(network, func(t *testing.T) {
			b := &binderAuth{}
			c := dialClient(t, network, addr, &rpc.DialOptions{Auth: b})
			if out, err := call(c, 1); err != nil || out != 2 {
				t.Fatalf("call: %d, %v", out, err)
			}
			if b.bound != rpc.AuthCaller(c) {
				t.Fatalf("auth bound to %v, want the client", b.bound)
			}
			in, out := u32(5), u32(0)
			if err := b.bound.CallAuth(context.Background(), &rpc.AuthSys{UID: 10}, testProg, 1, 1, &in, &out); err != nil || out != 16 {
				t.Fatalf("call through the binding: %d, %v", out, err)
			}
			conn := c.Conn()
			if conn.RemoteAddr().String() != addr || conn.LocalAddr().Network() != network {
				t.Fatalf("addresses %v -> %v", conn.LocalAddr(), conn.RemoteAddr())
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if err := c.Close(); err != nil {
				t.Fatalf("second close: %v", err)
			}
			if _, err := call(c, 1); !errors.Is(err, rpc.ErrClosed) {
				t.Fatalf("call after close: %v", err)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		if _, err := rpc.Dial(context.Background(), "tcp", closedAddr(t, "tcp"), nil); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("on connect fails", func(t *testing.T) {
		o := &rpc.DialOptions{OnConnect: func(context.Context, *rpc.Conn) error { return errFail }}
		if _, err := rpc.Dial(context.Background(), "tcp", tcp, o); !errors.Is(err, errFail) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestReservedPort(t *testing.T) {
	s := newTestServer(t)
	tcp, udp := serve(t, s)
	for network, addr := range map[string]string{"tcp": tcp, "udp": udp} {
		t.Run(network, func(t *testing.T) {
			var ports []int
			// The second client finds the first one's port taken and
			// moves down.
			for range 2 {
				c, err := rpc.Dial(context.Background(), network, addr, &rpc.DialOptions{ReservedPort: true})
				if errors.Is(err, syscall.EACCES) {
					t.Skip("binding a reserved port needs privileges here")
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				if _, err := call(c, 1); err != nil {
					t.Fatal(err)
				}
				_, p, _ := net.SplitHostPort(c.Conn().LocalAddr().String())
				port, _ := net.LookupPort(network, p)
				ports = append(ports, port)
			}
			if ports[0] >= 1024 || ports[1] >= 1024 || ports[0] == ports[1] {
				t.Fatalf("local ports %v", ports)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		_, err := rpc.Dial(context.Background(), "tcp", closedAddr(t, "tcp"), &rpc.DialOptions{ReservedPort: true})
		if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.EACCES) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestReconnect(t *testing.T) {
	t.Run("server restarted", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		s1 := newTestServer(t)
		serveListeners(t, s1, l, nil)
		var connects atomic.Int32
		c := dialClient(t, "tcp", addr, &rpc.DialOptions{Reconnect: 1, OnConnect: func(context.Context, *rpc.Conn) error {
			connects.Add(1)
			return nil
		}})
		if _, err := call(c, 1); err != nil {
			t.Fatal(err)
		}
		if err := s1.Close(); err != nil {
			t.Fatal(err)
		}
		l2, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		serveListeners(t, newTestServer(t), l2, nil)
		if out, err := call(c, 1); err != nil || out != 2 {
			t.Fatalf("after restart: %d, %v", out, err)
		}
		if n := connects.Load(); n != 2 {
			t.Fatalf("%d connections, want 2", n)
		}
	})
	tests := []struct {
		name      string
		reconnect int
		err       error
	}{
		// The call broke under way: without Reconnect it fails, with it
		// the redial finds the server gone.
		{"broken without reconnect", 0, rpc.ErrClosed},
		{"redial refused", 1, syscall.ECONNREFUSED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ds := newDispatchServer(t)
			tcp, _ := serve(t, ds.Server)
			c := dialClient(t, "tcp", tcp, &rpc.DialOptions{Reconnect: tt.reconnect})
			errc := make(chan error, 1)
			go func() { errc <- c.Call(context.Background(), testProg, 2, procWaitCtx, nil, nil) }()
			<-ds.started
			if err := ds.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-errc; !errors.Is(err, tt.err) {
				t.Fatalf("got %v, want %v", err, tt.err)
			}
		})
	}
}

func TestConnClose(t *testing.T) {
	ds := newDispatchServer(t)
	tcp, udp := serve(t, ds.Server)
	for network, addr := range map[string]string{"tcp": tcp, "udp": udp} {
		t.Run(network, func(t *testing.T) {
			c := dialConn(t, network, addr, nil)
			errc := make(chan error, 1)
			go func() { errc <- c.Call(context.Background(), nil, testProg, 2, procBlock, nil, nil) }()
			<-ds.started
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-errc; !errors.Is(err, rpc.ErrClosed) {
				t.Fatalf("pending call: %v", err)
			}
			<-c.Done()
			if !errors.Is(c.Err(), rpc.ErrClosed) {
				t.Fatalf("err %v", c.Err())
			}
			if err := c.Call(context.Background(), nil, testProg, 1, 0, nil, nil); !errors.Is(err, rpc.ErrClosed) {
				t.Fatalf("call after close: %v", err)
			}
			if err := c.Close(); err != nil {
				t.Fatalf("second close: %v", err)
			}
		})
	}
}

func TestContextCancel(t *testing.T) {
	ds := newDispatchServer(t)
	tcp, udp := serve(t, ds.Server)
	for network, addr := range map[string]string{"tcp": tcp, "udp": udp} {
		t.Run(network, func(t *testing.T) {
			c := dialConn(t, network, addr, nil)
			ctx, cancel := context.WithCancel(context.Background())
			errc := make(chan error, 1)
			go func() { errc <- c.Call(ctx, nil, testProg, 2, procBlock, nil, nil) }()
			<-ds.started
			cancel()
			if err := <-errc; !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled under way: %v", err)
			}
			// A procedure that answers at once: the call must not be sent.
			for range 100 {
				if err := c.Call(ctx, nil, testProg, 1, 0, nil, nil); !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled before: %v", err)
				}
			}
			if err := c.Err(); err != nil {
				t.Fatalf("a cancelled call broke the connection: %v", err)
			}
		})
	}
}

func TestConcurrentCalls(t *testing.T) {
	s := newTestServer(t)
	tcp, udp := serve(t, s)
	for network, addr := range map[string]string{"tcp": tcp, "udp": udp} {
		t.Run(network, func(t *testing.T) {
			c := dialClient(t, network, addr, &rpc.DialOptions{ConnOptions: rpc.ConnOptions{Retransmit: 100 * time.Millisecond, MaxRetransmits: 50}})
			var wg sync.WaitGroup
			for g := range 32 {
				wg.Go(func() {
					for i := range 20 {
						v := uint32(g*1000 + i)
						if out, err := call(c, v); err != nil || out != v+1 {
							t.Errorf("call %d: %d, %v", v, out, err)
							return
						}
					}
				})
			}
			wg.Wait()
		})
	}
}

// countAuth counts the transmissions of the calls it accepts.
type countAuth struct {
	n      atomic.Int32
	second chan struct{}
}

func (a *countAuth) Accept(_ context.Context, _ *rpc.Call, _ []byte, _ rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	if a.n.Add(1) == 2 {
		close(a.second)
	}
	return &rpc.Accepted{Info: rpc.AuthInfo{Flavor: fakeFlavor}, Args: body}, nil
}

func TestDatagram(t *testing.T) {
	ctx := context.Background()
	t.Run("retransmission answered once", func(t *testing.T) {
		ds := newDispatchServer(t)
		ca := &countAuth{second: make(chan struct{})}
		ds.SetAuth(fakeFlavor, ca)
		ds.SetReplyCache(rpc.NewReplyCache(16))
		var runs atomic.Int32
		ds.Register(testProg, 4, map[uint32]rpc.Procedure{1: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			<-ca.second // the client retransmitted while we ran
			v := u32(runs.Add(1))
			return &v, nil
		}})
		_, udp := serve(t, ds.Server)
		c := dialConn(t, "udp", udp, &rpc.ConnOptions{Retransmit: 5 * time.Millisecond, MaxRetransmitInterval: 10 * time.Millisecond, MaxRetransmits: 1000})
		var out u32
		if err := c.Call(ctx, &fakeAuth{}, testProg, 4, 1, nil, &out); err != nil || out != 1 {
			t.Fatalf("call: %d, %v", out, err)
		}
		if n := runs.Load(); n != 1 {
			t.Fatalf("ran %d times", n)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		ds := newDispatchServer(t)
		ca := &countAuth{second: make(chan struct{})}
		ds.SetAuth(fakeFlavor, ca)
		_, udp := serve(t, ds.Server)
		c := dialConn(t, "udp", udp, &rpc.ConnOptions{Retransmit: time.Millisecond, MaxRetransmitInterval: 2 * time.Millisecond, MaxRetransmits: 3})
		if err := c.Call(ctx, &fakeAuth{}, testProg, 2, procDrop, nil, nil); !errors.Is(err, rpc.ErrTimeout) {
			t.Fatalf("got %v", err)
		}
		<-ca.second // retransmitted
	})
	tests := []struct {
		name string
		addr func(t *testing.T, udp string) string
		proc uint32
		args xdr.Marshaler
		o    rpc.ConnOptions
		err  error
	}{
		{name: "no retransmission", proc: procDrop, o: rpc.ConnOptions{Retransmit: time.Millisecond, MaxRetransmits: -1}, err: rpc.ErrTimeout},
		{name: "reply above datagram size", proc: procBig, o: rpc.ConnOptions{Retransmit: 50 * time.Millisecond, MaxRetransmits: -1}, err: rpc.ErrTimeout},
		{name: "call above datagram size", args: opaque(make([]byte, rpc.MaxDatagram)), err: rpc.ErrRecordTooLarge},
		{name: "port unreachable", addr: func(t *testing.T, _ string) string { return closedAddr(t, "udp") }, o: rpc.ConnOptions{Retransmit: 20 * time.Millisecond, MaxRetransmits: 1}, err: rpc.ErrTimeout},
	}
	if runtime.GOOS == "darwin" {
		tests = append(tests, struct {
			name string
			addr func(t *testing.T, udp string) string
			proc uint32
			args xdr.Marshaler
			o    rpc.ConnOptions
			err  error
		}{name: "call above the system's datagram size", args: opaque(make([]byte, 16<<10)), err: rpc.ErrRecordTooLarge})
	}
	ds := newDispatchServer(t)
	_, udp := serve(t, ds.Server)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := udp
			if tt.addr != nil {
				addr = tt.addr(t, udp)
			}
			c := dialConn(t, "udp", addr, &tt.o)
			err := c.Call(ctx, nil, testProg, 2, tt.proc, tt.args, nil)
			if !errors.Is(err, tt.err) || errors.Is(err, rpc.ErrClosed) {
				t.Fatalf("got %v, want %v", err, tt.err)
			}
			if c.Err() != nil {
				t.Fatalf("connection failed: %v", c.Err())
			}
		})
	}
	t.Run("transient socket errors", func(t *testing.T) {
		nc, err := net.Dial("udp", udp)
		if err != nil {
			t.Fatal(err)
		}
		f := &flaky{Conn: nc}
		f.failWrites.Store(1)
		f.failReads.Store(1)
		c := rpc.NewDatagramConn(f, &rpc.ConnOptions{Retransmit: 5 * time.Millisecond, MaxRetransmits: 100})
		t.Cleanup(func() { _ = c.Close() })
		if err := c.Call(ctx, nil, testProg, 1, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("stream reply fits", func(t *testing.T) {
		tcp, _ := serve(t, newDispatchServer(t).Server)
		c := dialConn(t, "tcp", tcp, nil)
		if err := c.Call(ctx, nil, testProg, 2, procBig, nil, nil); err != nil {
			t.Fatal(err)
		}
	})
}

func TestStreamFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("send fails", func(t *testing.T) {
		tcp, _ := serve(t, newTestServer(t))
		nc, err := net.Dial("tcp", tcp)
		if err != nil {
			t.Fatal(err)
		}
		f := &flaky{Conn: nc}
		f.failWrites.Store(1)
		c := rpc.NewStreamConn(f, nil)
		t.Cleanup(func() { _ = c.Close() })
		if err := c.Call(ctx, nil, testProg, 1, 0, nil, nil); !errors.Is(err, rpc.ErrClosed) || !errors.Is(err, errFail) {
			t.Fatalf("got %v", err)
		}
		<-c.Done()
	})
	t.Run("reply send fails", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		cli := dialConn(t, "tcp", l.Addr().String(), nil)
		nc, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		f := &flaky{Conn: nc}
		f.failWrites.Store(1)
		srv := rpc.NewStreamConn(f, &rpc.ConnOptions{Handler: newTestServer(t)})
		t.Cleanup(func() { _ = srv.Close() })
		if err := cli.Call(ctx, nil, testProg, 1, 0, nil, nil); !errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("client: %v", err)
		}
		<-srv.Done()
		if !errors.Is(srv.Err(), errFail) {
			t.Fatalf("server: %v", srv.Err())
		}
	})
	t.Run("record above the server's limit", func(t *testing.T) {
		s := newTestServer(t)
		s.SetConnOptions(rpc.ConnOptions{MaxRecord: 64})
		tcp, _ := serve(t, s)
		c := dialConn(t, "tcp", tcp, nil)
		if err := c.Call(ctx, nil, testProg, 1, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := c.Call(ctx, nil, testProg, 1, 0, opaque(make([]byte, 64)), nil); !errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestInflightLimit(t *testing.T) {
	ds := newDispatchServer(t)
	ds.SetConnOptions(rpc.ConnOptions{MaxInflight: 1})
	tcp, _ := serve(t, ds.Server)
	nc, err := net.Dial("tcp", tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	var out []byte
	for xid := range uint32(2) {
		out = rpc.AppendRecord(out, encodeCall(t, xid, 2, testProg, 2, procWaitCtx, rpc.OpaqueAuth{}, nil), 0)
	}
	if _, err := nc.Write(out); err != nil {
		t.Fatal(err)
	}
	<-ds.started
	// The second call waits for a slot the first holds until Close.
	if err := ds.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ds.started:
		t.Fatal("the second call ran")
	default:
	}
}

func TestServeConnBackchannel(t *testing.T) {
	const cbProg = 0x20000002
	s := newTestServer(t)
	s.Register(testProg, 5, map[uint32]rpc.Procedure{1: func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		var v, out u32
		if err := v.UnmarshalXDR(d); err != nil {
			return nil, rpc.GarbageArgs(err)
		}
		if err := c.Request.Conn.Call(ctx, nil, cbProg, 1, 1, &v, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}})
	cb := rpc.NewServer()
	cb.Register(cbProg, 1, map[uint32]rpc.Procedure{1: func(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		var v u32
		if err := v.UnmarshalXDR(d); err != nil {
			return nil, rpc.GarbageArgs(err)
		}
		v *= 2
		return &v, nil
	}})
	t.Cleanup(func() { _ = cb.Close() })

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	cli := dialConn(t, "tcp", l.Addr().String(), &rpc.ConnOptions{Handler: cb})
	nc, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	srv := s.ServeConn(nc)
	in, out := u32(21), u32(0)
	if err := cli.Call(context.Background(), nil, testProg, 5, 1, &in, &out); err != nil || out != 42 {
		t.Fatalf("call: %d, %v", out, err)
	}
	if srv.RemoteAddr().String() != cli.LocalAddr().String() {
		t.Fatalf("server conn peer %v, want %v", srv.RemoteAddr(), cli.LocalAddr())
	}
}

func TestDatagramHandler(t *testing.T) {
	a, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	_ = b.Close()
	// Two connected sockets, each the other's peer.
	ua, err := net.DialUDP("udp", a.LocalAddr().(*net.UDPAddr), b.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	ub, err := net.DialUDP("udp", b.LocalAddr().(*net.UDPAddr), a.LocalAddr().(*net.UDPAddr))
	if err != nil {
		_ = ua.Close()
		t.Fatal(err)
	}
	srv := rpc.NewDatagramConn(ua, &rpc.ConnOptions{Handler: newTestServer(t)})
	t.Cleanup(func() { _ = srv.Close() })
	cli := rpc.NewDatagramConn(ub, nil)
	t.Cleanup(func() { _ = cli.Close() })
	in, out := u32(1), u32(0)
	if err := cli.Call(context.Background(), &rpc.AuthSys{UID: 3}, testProg, 1, 1, &in, &out); err != nil || out != 5 {
		t.Fatalf("call: %d, %v", out, err)
	}
}

func TestServerLifecycle(t *testing.T) {
	t.Run("closed server", func(t *testing.T) {
		s := rpc.NewServer()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		// The listeners handed to a closed server are closed, not left
		// accepting connections nobody serves.
		if err := s.Serve(l); !errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("serve: %v", err)
		}
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("listener left open: %v", err)
		}
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ServePacket(pc); !errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("serve packet: %v", err)
		}
		if _, _, err := pc.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("packet conn left open: %v", err)
		}
		other, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = other.Close() }()
		nc, err := net.Dial("tcp", other.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c := s.ServeConn(nc)
		<-c.Done()
		if !errors.Is(c.Err(), rpc.ErrClosed) {
			t.Fatalf("serve conn: %v", c.Err())
		}
	})
	t.Run("listener closed under the server", func(t *testing.T) {
		s := newTestServer(t)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_ = l.Close()
		if err := s.Serve(l); err == nil || errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("serve: %v", err)
		}
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_ = pc.Close()
		if err := s.ServePacket(pc); err == nil || errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("serve packet: %v", err)
		}
	})
	t.Run("close waits for datagram calls", func(t *testing.T) {
		ds := newDispatchServer(t)
		_, udp := serve(t, ds.Server)
		c := dialConn(t, "udp", udp, &rpc.ConnOptions{Retransmit: time.Hour})
		errc := make(chan error, 1)
		go func() { errc <- c.Call(context.Background(), nil, testProg, 2, procWaitCtx, nil, nil) }()
		<-ds.started
		if err := ds.Close(); err != nil {
			t.Fatal(err)
		}
		if !ds.cancelled.Load() {
			t.Fatal("Close returned with a call still running")
		}
		_ = c.Close() // no reply will come
		if err := <-errc; !errors.Is(err, rpc.ErrClosed) {
			t.Fatalf("call: %v", err)
		}
	})
}
