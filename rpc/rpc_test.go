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
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

type u32 uint32

func (v *u32) MarshalXDR(e *xdr.Encoder) error { e.PutUint32(uint32(*v)); return nil }
func (v *u32) UnmarshalXDR(d *xdr.Decoder) error {
	x, err := d.Uint32()
	*v = u32(x)
	return err
}

const testProg = 0x20000001

func newTestServer(t *testing.T) *rpc.Server {
	t.Helper()
	s := rpc.NewServer()
	s.Register(testProg, 1, map[uint32]rpc.Procedure{
		1: func(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
			var v u32
			if err := v.UnmarshalXDR(d); err != nil {
				return nil, rpc.GarbageArgs(err)
			}
			v++
			if c.Auth.Sys != nil {
				v += u32(c.Auth.Sys.Uid)
			}
			return &v, nil
		},
		2: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return nil, errors.New("boom")
		},
	})
	s.Register(testProg, 3, nil)
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return s
}

func dialBoth(t *testing.T, s *rpc.Server) map[string]*rpc.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(l)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.ServePacket(pc)

	tc, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	conns := map[string]*rpc.Conn{
		"tcp": rpc.NewStreamConn(tc, &rpc.ConnOptions{MaxFragment: 3}),
		"udp": rpc.NewDatagramConn(uc, &rpc.ConnOptions{Retransmit: 50 * time.Millisecond}),
	}
	t.Cleanup(func() {
		for _, c := range conns {
			c.Close()
		}
	})
	return conns
}

func TestCallRoundTrip(t *testing.T) {
	s := newTestServer(t)
	for name, c := range dialBoth(t, s) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			in, out := u32(41), u32(0)
			if err := c.Call(ctx, nil, testProg, 1, 1, &in, &out); err != nil || out != 42 {
				t.Fatalf("none: %v %d", err, out)
			}
			if err := c.Call(ctx, &rpc.AuthSys{UID: 100, MachineName: "m"}, testProg, 1, 1, &in, &out); err != nil || out != 142 {
				t.Fatalf("sys: %v %d", err, out)
			}
			if err := c.Call(ctx, nil, testProg, 1, 0, nil, nil); err != nil {
				t.Fatalf("null: %v", err)
			}
			var ae *rpc.AcceptError
			if err := c.Call(ctx, nil, testProg, 1, 2, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.SYSTEM_ERR {
				t.Fatalf("system err: %v", err)
			}
			if err := c.Call(ctx, nil, testProg, 1, 9, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.PROC_UNAVAIL {
				t.Fatalf("proc unavail: %v", err)
			}
			if err := c.Call(ctx, nil, testProg, 2, 1, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.PROG_MISMATCH || ae.Low != 1 || ae.High != 3 {
				t.Fatalf("prog mismatch: %v", err)
			}
			if err := c.Call(ctx, nil, testProg+1, 1, 1, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.PROG_UNAVAIL {
				t.Fatalf("prog unavail: %v", err)
			}
			if err := c.Call(ctx, nil, testProg, 1, 1, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
				t.Fatalf("garbage: %v", err)
			}
		})
	}
}

// closedListener reports, as one its owner closed first does, that it
// is closed already.
type closedListener struct {
	net.Listener
	accepting chan struct{}
	done      chan struct{}
}

func (l *closedListener) Accept() (net.Conn, error) {
	close(l.accepting)
	<-l.done
	return nil, net.ErrClosed
}

func (l *closedListener) Close() error {
	close(l.done)
	return &net.OpError{Op: "close", Net: "tcp", Err: net.ErrClosed}
}

func TestCloseClosedListener(t *testing.T) {
	s := rpc.NewServer()
	l := &closedListener{accepting: make(chan struct{}), done: make(chan struct{})}
	served := make(chan error, 1)
	go func() { served <- s.Serve(l) }()
	<-l.accepting
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := <-served; !errors.Is(err, net.ErrClosed) && !errors.Is(err, rpc.ErrClosed) && err != nil {
		t.Fatalf("serve: %v", err)
	}
}

// scriptedListener fails Accept with errs, then hands out conn, then
// fails with its last error until closed.
type scriptedListener struct {
	net.Listener
	errs   chan error
	failed chan struct{} // receives each error handed out
	conn   chan net.Conn
	closed chan struct{}
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.errs:
		l.failed <- struct{}{}
		return nil, err
	default:
	}
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *scriptedListener) Close() error { close(l.closed); return nil }

func TestServeAcceptErrors(t *testing.T) {
	tests := []struct {
		name  string
		errs  []error
		serve bool  // a connection follows the errors
		want  error // Serve's result, before Close
	}{
		{name: "out of descriptors", errs: []error{syscall.EMFILE, syscall.ENFILE, &net.OpError{Op: "accept", Err: syscall.ECONNABORTED}}, serve: true},
		{name: "broken listener", errs: []error{syscall.EINVAL}, want: syscall.EINVAL},
		// The sixth retry waits 160ms: Close interrupts it.
		{name: "closed while waiting", errs: []error{syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t)
			l := &scriptedListener{errs: make(chan error, len(tt.errs)), failed: make(chan struct{}, len(tt.errs)), conn: make(chan net.Conn, 1), closed: make(chan struct{})}
			for _, e := range tt.errs {
				l.errs <- e
			}
			served := make(chan error, 1)
			go func() { served <- s.Serve(l) }()
			switch {
			case tt.serve:
				cs, cc := net.Pipe()
				l.conn <- cs
				c := rpc.NewStreamConn(cc, nil)
				defer c.Close()
				if err := c.Call(context.Background(), nil, testProg, 1, 0, nil, nil); err != nil {
					t.Fatalf("call after accept errors: %v", err)
				}
			case tt.want != nil:
				if err := <-served; !errors.Is(err, tt.want) {
					t.Fatalf("serve: %v, want %v", err, tt.want)
				}
				return
			default:
				for range 6 {
					<-l.failed
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-served; !errors.Is(err, rpc.ErrClosed) {
				t.Fatalf("serve after close: %v", err)
			}
		})
	}
}

func TestDatagramLimit(t *testing.T) {
	if n := rpc.DatagramLimit(); n <= 0 || n > rpc.MaxDatagram {
		t.Fatalf("DatagramLimit %d", n)
	}
}
