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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-nfs/internal/tlstest"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

const tlsProg = 0x20000003

// Transport security a call came over, as procTLSMode reports it.
const (
	modeNone = iota
	modeTLS
	modeMTLS
)

const (
	procTLSMode  = 1
	procTLSBlock = 2
)

// tlsServer serves tlsProg over TLS on loopback TCP.
type tlsServer struct {
	*rpc.Server
	addr    string
	entered chan struct{}
	release chan struct{}
}

func newTLSServer(t *testing.T, cfg *tls.Config) *tlsServer {
	t.Helper()
	ts := &tlsServer{Server: newTestServer(t), entered: make(chan struct{}, 1), release: make(chan struct{})}
	ts.SetTLS(cfg)
	ts.Register(tlsProg, 1, map[uint32]rpc.Procedure{
		procTLSMode: func(_ context.Context, c *rpc.Call, _ *xdr.Decoder) (xdr.Marshaler, error) {
			mode := u32(modeNone)
			switch st := c.Request.TLS; {
			case st != nil && len(st.VerifiedChains) > 0:
				mode = modeMTLS
			case st != nil:
				mode = modeTLS
			}
			return &mode, nil
		},
		procTLSBlock: func(ctx context.Context, _ *rpc.Call, _ *xdr.Decoder) (xdr.Marshaler, error) {
			ts.entered <- struct{}{}
			<-ts.release
			return nil, nil
		},
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveListeners(t, ts.Server, l, nil)
	ts.addr = l.Addr().String()
	return ts
}

func mode(t *testing.T, c *rpc.Client) u32 {
	t.Helper()
	var m u32
	if err := c.Call(context.Background(), tlsProg, 1, procTLSMode, nil, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func tlsOpts(cfg *tls.Config) *rpc.DialOptions {
	return &rpc.DialOptions{TLS: cfg, TLSProgram: tlsProg, TLSVersion: 1}
}

func TestTLS(t *testing.T) {
	pki := tlstest.New(t)
	ts := newTLSServer(t, pki.ServerConfig(tls.VerifyClientCertIfGiven))
	tests := []struct {
		name string
		opts *rpc.DialOptions
		want u32
	}{
		{"plain", nil, modeNone},
		{"tls", tlsOpts(pki.ClientConfig(false)), modeTLS},
		{"mtls", tlsOpts(pki.ClientConfig(true)), modeMTLS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dialClient(t, "tcp", ts.addr, tt.opts)
			if got := mode(t, c); got != tt.want {
				t.Fatalf("mode %d, want %d", got, tt.want)
			}
			if st := c.Conn().TLS(); (st != nil) != (tt.want != modeNone) {
				t.Fatalf("client TLS state %v", st)
			}
			if st := c.Conn().TLS(); st != nil && (st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != "sunrpc") {
				t.Fatalf("version %x, protocol %q", st.Version, st.NegotiatedProtocol)
			}
		})
	}
}

func TestTLSReconnect(t *testing.T) {
	pki := tlstest.New(t)
	ts := newTLSServer(t, pki.ServerConfig(tls.VerifyClientCertIfGiven))
	connects := 0
	o := tlsOpts(pki.ClientConfig(true))
	o.Reconnect = 1
	o.OnConnect = func(_ context.Context, c *rpc.Conn) error {
		connects++
		if c.TLS() == nil {
			return errors.New("OnConnect before TLS")
		}
		return nil
	}
	c := dialClient(t, "tcp", ts.addr, o)
	first := c.Conn()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if got := mode(t, c); got != modeMTLS {
		t.Fatalf("mode %d after reconnecting", got)
	}
	if c.Conn() == first || connects != 2 {
		t.Fatalf("%d connections", connects)
	}
}

func TestTLSDialFailures(t *testing.T) {
	pki := tlstest.New(t)
	ts := newTLSServer(t, pki.ServerConfig(tls.VerifyClientCertIfGiven))
	plain := newTestServer(t)
	plainTCP, plainUDP := serve(t, plain)
	untrusting := pki.ClientConfig(false)
	untrusting.RootCAs = x509.NewCertPool()
	tests := []struct {
		name, network, addr string
		cfg                 *tls.Config
		want                error
		wantText            string
	}{
		{"datagram", "udp", plainUDP, pki.ClientConfig(false), nil, "stream transport"},
		{"no RPC-with-TLS", "tcp", plainTCP, pki.ClientConfig(false), rpc.ErrTLSUnsupported, ""},
		{"untrusted server", "tcp", ts.addr, untrusting, nil, "tls handshake"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := rpc.Dial(context.Background(), tt.network, tt.addr, tlsOpts(tt.cfg))
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.wantText) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("client certificate required", func(t *testing.T) {
		strict := newTLSServer(t, pki.ServerConfig(tls.RequireAndVerifyClientCert))
		// TLS 1.3 clients finish before the server checks them: the
		// first call finds the connection closed.
		c, err := rpc.Dial(context.Background(), "tcp", strict.addr, tlsOpts(pki.ClientConfig(false)))
		if err == nil {
			defer c.Close()
			var m u32
			err = c.Call(context.Background(), tlsProg, 1, procTLSMode, nil, &m)
		}
		if err == nil {
			t.Fatal("a client without a certificate got through")
		}
	})
	t.Run("server disabled", func(t *testing.T) {
		off := newTLSServer(t, pki.ServerConfig(tls.NoClientCert))
		off.SetTLS(nil)
		if _, err := rpc.Dial(context.Background(), "tcp", off.addr, tlsOpts(pki.ClientConfig(false))); !errors.Is(err, rpc.ErrTLSUnsupported) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestTLSProbeRefused(t *testing.T) {
	pki := tlstest.New(t)
	ts := newTLSServer(t, pki.ServerConfig(tls.NoClientCert))
	probe := &badAuth{cred: rpc.OpaqueAuth{Flavor: rpc.AUTH_TLS}}
	tests := []struct {
		name string
		opts *rpc.DialOptions
		proc uint32
		busy bool
		want rpc.AuthStat
	}{
		// RFC 9289 section 4.1.
		{"within TLS", tlsOpts(pki.ClientConfig(false)), 0, false, rpc.AUTH_BADCRED},
		{"calls in flight", nil, 0, true, rpc.AUTH_BADCRED},
		{"not the NULL procedure", nil, procTLSMode, false, rpc.AUTH_REJECTEDCRED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dialClient(t, "tcp", ts.addr, tt.opts)
			done := make(chan error, 1)
			if tt.busy {
				go func() { done <- c.Call(context.Background(), tlsProg, 1, procTLSBlock, nil, nil) }()
				<-ts.entered
			}
			err := c.CallAuth(context.Background(), probe, tlsProg, 1, tt.proc, nil, nil)
			var ae *rpc.AuthError
			if !errors.As(err, &ae) || ae.Stat != tt.want {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if tt.busy {
				ts.release <- struct{}{}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if got := mode(t, c); (got != modeNone) != (tt.opts != nil) {
				t.Fatalf("connection now in mode %d", got)
			}
		})
	}
	t.Run("truncated call", func(t *testing.T) {
		nc, err := net.Dial("tcp", ts.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		// Too short to be a probe, answered by nothing; the next call is.
		msg := rpc.AppendRecord(nil, []byte{0, 0, 0, 1, 0, 0, 0, 0}, 0)
		msg = rpc.AppendRecord(msg, encodeCall(t, 2, 2, tlsProg, 1, 0, rpc.OpaqueAuth{}, nil), 0)
		if _, err := nc.Write(msg); err != nil {
			t.Fatal(err)
		}
		reply, err := rpc.ReadRecord(nc, 1024)
		if err != nil || len(reply) < 4 || reply[3] != 2 {
			t.Fatalf("reply %x, %v", reply, err)
		}
	})
}

// failWrites fails its writes.
type failWrites struct{ net.Conn }

func (failWrites) Write([]byte) (int, error) { return 0, errFail }

func TestTLSServerFailures(t *testing.T) {
	pki := tlstest.New(t)
	probe := rpc.AppendRecord(nil, encodeCall(t, 7, 2, tlsProg, 1, 0, rpc.OpaqueAuth{Flavor: rpc.AUTH_TLS}, nil), 0)
	tests := []struct {
		name  string
		wrap  func(net.Conn) net.Conn
		after func(net.Conn)
		want  error
	}{
		{"reply fails", func(nc net.Conn) net.Conn { return failWrites{nc} }, func(net.Conn) {}, errFail},
		{"handshake fails", func(nc net.Conn) net.Conn { return nc }, func(nc net.Conn) {
			if _, err := rpc.ReadRecord(nc, 1024); err != nil {
				t.Error(err)
			}
			_, _ = nc.Write([]byte("not a ClientHello"))
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := rpc.NewServer()
			t.Cleanup(func() { _ = s.Close() })
			s.SetTLS(pki.ServerConfig(tls.NoClientCert))
			cli, srv := net.Pipe()
			defer cli.Close()
			conn := s.ServeConn(tt.wrap(srv))
			if _, err := cli.Write(probe); err != nil {
				t.Fatal(err)
			}
			tt.after(cli)
			<-conn.Done()
			if err := conn.Err(); !errors.Is(err, rpc.ErrClosed) || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestClientTLS(t *testing.T) {
	pki := tlstest.New(t)
	starttls := rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE, Body: []byte("STARTTLS")}
	reply := func(t *testing.T, xid uint32, verf rpc.OpaqueAuth) []byte {
		m := rpc.RpcMsg{Xid: xid, Body: rpc.RpcMsgBody{Mtype: rpc.REPLY, Rbody: &rpc.ReplyBody{
			Rstat:  rpc.MSG_ACCEPTED,
			Areply: &rpc.AcceptedReply{Verf: verf, ReplyData: rpc.AcceptedReplyData{Stat: rpc.PROG_UNAVAIL}},
		}}}
		return marshal(t, &m)
	}
	tests := []struct {
		name string
		// peer acts on the probe it read, nil to close at once.
		peer func(t *testing.T, nc net.Conn, xid uint32, cancel context.CancelFunc)
		want error
		text string
	}{
		{"write fails", nil, nil, "probe:"},
		{"peer closes", func(t *testing.T, nc net.Conn, _ uint32, _ context.CancelFunc) {}, nil, "probe reply"},
		{"cancelled", func(t *testing.T, nc net.Conn, _ uint32, cancel context.CancelFunc) {
			cancel()
		}, context.Canceled, ""},
		{"wrong xid", func(t *testing.T, nc net.Conn, xid uint32, _ context.CancelFunc) {
			_, _ = nc.Write(rpc.AppendRecord(nil, reply(t, xid+1, starttls), 0))
		}, rpc.ErrBadReply, ""},
		{"denied", func(t *testing.T, nc net.Conn, xid uint32, _ context.CancelFunc) {
			_, _ = nc.Write(rpc.AppendRecord(nil, deniedMsg(t, xid, rpc.RejectedReply{Rstat: rpc.AUTH_ERROR, Astat: rpc.AUTH_REJECTEDCRED}), 0))
		}, rpc.ErrTLSUnsupported, ""},
		{"no STARTTLS", func(t *testing.T, nc net.Conn, xid uint32, _ context.CancelFunc) {
			_, _ = nc.Write(rpc.AppendRecord(nil, reply(t, xid, rpc.OpaqueAuth{}), 0))
		}, rpc.ErrTLSUnsupported, ""},
		// RFC 9289 section 4.1: STARTTLS whatever the accept_stat.
		{"handshake fails", func(t *testing.T, nc net.Conn, xid uint32, _ context.CancelFunc) {
			_, _ = nc.Write(rpc.AppendRecord(nil, reply(t, xid, starttls), 0))
		}, nil, "tls handshake"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cli, srv := net.Pipe()
			defer cli.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer srv.Close()
				if tt.peer == nil {
					return
				}
				msg, err := rpc.ReadRecord(srv, 1024)
				if err != nil {
					t.Error(err)
					return
				}
				var m rpc.RpcMsg
				if err := xdr.Unmarshal(msg, &m); err != nil || m.Body.Cbody.Cred.Flavor != rpc.AUTH_TLS || m.Body.Cbody.Prog != tlsProg {
					t.Errorf("probe %+v, %v", m.Body.Cbody, err)
				}
				tt.peer(t, srv, m.Xid, cancel)
			}()
			if tt.peer == nil {
				<-done
			}
			_, err := rpc.ClientTLS(ctx, cli, pki.ClientConfig(false), tlsProg, 1)
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.text) {
				t.Fatalf("got %v", err)
			}
			_ = cli.Close()
			<-done
		})
	}
}
