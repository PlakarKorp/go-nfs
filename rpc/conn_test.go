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
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

var errFail = errors.New("injected failure")

// serveListeners serves s on l and pc until the test ends.
func serveListeners(t *testing.T, s *rpc.Server, l net.Listener, pc net.PacketConn) {
	t.Helper()
	var wg sync.WaitGroup
	if l != nil {
		wg.Go(func() {
			if err := s.Serve(l); !errors.Is(err, rpc.ErrClosed) {
				t.Errorf("serve: %v", err)
			}
		})
	}
	if pc != nil {
		wg.Go(func() {
			if err := s.ServePacket(pc); !errors.Is(err, rpc.ErrClosed) {
				t.Errorf("serve packet: %v", err)
			}
		})
	}
	t.Cleanup(func() {
		_ = s.Close() // checked by the server's own cleanup
		wg.Wait()
		if l != nil {
			_ = l.Close() // the server may have closed before serving it
		}
		if pc != nil {
			_ = pc.Close()
		}
	})
}

// serve serves s on loopback TCP and UDP until the test ends.
func serve(t *testing.T, s *rpc.Server) (tcp, udp string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveListeners(t, s, l, pc)
	return l.Addr().String(), pc.LocalAddr().String()
}

// dialConn opens an rpc.Conn to addr, closed when the test ends.
func dialConn(t *testing.T, network, addr string, o *rpc.ConnOptions) *rpc.Conn {
	t.Helper()
	nc, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	var c *rpc.Conn
	if network == "udp" {
		c = rpc.NewDatagramConn(nc, o)
	} else {
		c = rpc.NewStreamConn(nc, o)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// closedAddr returns a loopback address nothing listens on.
func closedAddr(t *testing.T, network string) string {
	t.Helper()
	var addr string
	if network == "udp" {
		pc, err := net.ListenPacket(network, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = pc.LocalAddr().String()
		_ = pc.Close() // only its port was wanted
	} else {
		l, err := net.Listen(network, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		_ = l.Close() // only its port was wanted
	}
	return addr
}

// flaky fails its next reads or writes.
type flaky struct {
	net.Conn
	failReads, failWrites atomic.Int32
}

func (f *flaky) Read(b []byte) (int, error) {
	if f.failReads.Add(-1) >= 0 {
		return 0, errFail
	}
	return f.Conn.Read(b)
}

func (f *flaky) Write(b []byte) (int, error) {
	if f.failWrites.Add(-1) >= 0 {
		return 0, errFail
	}
	return f.Conn.Write(b)
}

func TestErrorStrings(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{&rpc.AcceptError{Stat: rpc.PROG_MISMATCH, Low: 1, High: 3}, "rpc: PROG_MISMATCH (versions 1-3)"},
		{&rpc.AcceptError{Stat: rpc.SYSTEM_ERR}, "rpc: SYSTEM_ERR"},
		{&rpc.RPCMismatchError{Low: 2, High: 2}, "rpc: RPC_MISMATCH (versions 2-2)"},
		{&rpc.AuthError{Stat: rpc.AUTH_BADCRED}, "rpc: AUTH_BADCRED"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Fatalf("got %q", got)
			}
		})
	}
}

// rawPeer accepts one stream connection and answers each call record
// with the messages answer returns, as records.
func rawPeer(t *testing.T, answer func(xid uint32) [][]byte) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		nc, err := l.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		for {
			msg, err := rpc.ReadRecord(nc, 1<<20)
			if err != nil {
				return
			}
			var out []byte
			for _, m := range answer(binary.BigEndian.Uint32(msg)) {
				out = rpc.AppendRecord(out, m, 0)
			}
			if _, err := nc.Write(out); err != nil {
				return
			}
		}
	})
	t.Cleanup(func() {
		_ = l.Close() // no more peers
		wg.Wait()
	})
	return l.Addr().String()
}

func marshal(t *testing.T, m xdr.Marshaler) []byte {
	t.Helper()
	b, err := xdr.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func acceptedMsg(t *testing.T, xid uint32, stat rpc.AcceptStat, mm rpc.MismatchInfo, res ...byte) []byte {
	m := rpc.RpcMsg{Xid: xid, Body: rpc.RpcMsgBody{Mtype: rpc.REPLY, Rbody: &rpc.ReplyBody{
		Rstat:  rpc.MSG_ACCEPTED,
		Areply: &rpc.AcceptedReply{ReplyData: rpc.AcceptedReplyData{Stat: stat, Mismatch: &mm}},
	}}}
	return append(marshal(t, &m), res...)
}

func deniedMsg(t *testing.T, xid uint32, rr rpc.RejectedReply) []byte {
	m := rpc.RpcMsg{Xid: xid, Body: rpc.RpcMsgBody{Mtype: rpc.REPLY, Rbody: &rpc.ReplyBody{Rstat: rpc.MSG_DENIED, Rreply: &rr}}}
	return marshal(t, &m)
}

func TestReplies(t *testing.T) {
	be := binary.BigEndian
	tests := []struct {
		name   string
		answer func(xid uint32) [][]byte
		res    xdr.Unmarshaler
		check  func(error) bool
	}{
		{
			name: "noise around the reply",
			answer: func(xid uint32) [][]byte {
				return [][]byte{
					{1, 2}, // too short to route
					be.AppendUint32(be.AppendUint32(nil, xid), 5),                         // neither call nor reply
					encodeCall(t, 77, 2, testProg, 1, 0, rpc.OpaqueAuth{}, nil),           // a call, and no handler
					acceptedMsg(t, xid+1000, rpc.SUCCESS, rpc.MismatchInfo{}, 0, 0, 0, 1), // nobody's reply
					acceptedMsg(t, xid, rpc.SUCCESS, rpc.MismatchInfo{}, 0, 0, 0, 42),
					acceptedMsg(t, xid, rpc.SUCCESS, rpc.MismatchInfo{}, 0, 0, 0, 43), // a duplicate
				}
			},
			res:   new(u32),
			check: func(err error) bool { return err == nil },
		},
		{
			name: "truncated reply",
			answer: func(xid uint32) [][]byte {
				return [][]byte{be.AppendUint32(be.AppendUint32(nil, xid), uint32(rpc.REPLY))}
			},
			check: func(err error) bool { return errors.Is(err, rpc.ErrBadReply) },
		},
		{
			name: "rpc mismatch",
			answer: func(xid uint32) [][]byte {
				return [][]byte{deniedMsg(t, xid, rpc.RejectedReply{Rstat: rpc.RPC_MISMATCH, Mismatch: &rpc.MismatchInfo{Low: 3, High: 4}})}
			},
			check: func(err error) bool {
				var me *rpc.RPCMismatchError
				return errors.As(err, &me) && me.Low == 3 && me.High == 4
			},
		},
		{
			name: "auth error",
			answer: func(xid uint32) [][]byte {
				return [][]byte{deniedMsg(t, xid, rpc.RejectedReply{Rstat: rpc.AUTH_ERROR, Astat: rpc.AUTH_BADVERF})}
			},
			check: func(err error) bool {
				var ae *rpc.AuthError
				return errors.As(err, &ae) && ae.Stat == rpc.AUTH_BADVERF
			},
		},
		{
			name: "prog mismatch",
			answer: func(xid uint32) [][]byte {
				return [][]byte{acceptedMsg(t, xid, rpc.PROG_MISMATCH, rpc.MismatchInfo{Low: 2, High: 5})}
			},
			check: func(err error) bool {
				var ae *rpc.AcceptError
				return errors.As(err, &ae) && ae.Stat == rpc.PROG_MISMATCH && ae.Low == 2 && ae.High == 5
			},
		},
		{
			name: "results too short",
			answer: func(xid uint32) [][]byte {
				return [][]byte{acceptedMsg(t, xid, rpc.SUCCESS, rpc.MismatchInfo{}, 0, 0)}
			},
			res:   new(u32),
			check: func(err error) bool { return errors.Is(err, rpc.ErrBadReply) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dialConn(t, "tcp", rawPeer(t, tt.answer), nil)
			err := c.Call(context.Background(), nil, testProg, 1, 1, nil, tt.res)
			if !tt.check(err) {
				t.Fatalf("unexpected %v", err)
			}
			if c.Err() != nil {
				t.Fatalf("connection failed: %v", c.Err())
			}
		})
	}
}

// badAuth fails at one step of a call's authentication.
type badAuth struct {
	fail       string
	cred, verf rpc.OpaqueAuth
}

func (a *badAuth) step(name string) error {
	if a.fail == name {
		return errFail
	}
	return nil
}

func (a *badAuth) NewCall() (rpc.CallAuth, error)      { return a, a.step("newcall") }
func (a *badAuth) Cred() (rpc.OpaqueAuth, error)       { return a.cred, a.step("cred") }
func (a *badAuth) Verf([]byte) (rpc.OpaqueAuth, error) { return a.verf, a.step("verf") }
func (a *badAuth) WrapArgs(b []byte) ([]byte, error)   { return b, a.step("wrap") }
func (a *badAuth) CheckVerf(rpc.OpaqueAuth) error      { return a.step("check") }
func (a *badAuth) UnwrapResults(b []byte) ([]byte, error) {
	return b, a.step("unwrap")
}

func TestCallFailures(t *testing.T) {
	s := newTestServer(t)
	tcp, _ := serve(t, s)
	c := dialConn(t, "tcp", tcp, nil)
	big := rpc.OpaqueAuth{Body: make([]byte, rpc.MaxAuthBytes+1)}
	in := u32(1)
	tests := []struct {
		name string
		auth rpc.ClientAuth
		args xdr.Marshaler
		res  xdr.Unmarshaler
		err  error
	}{
		{name: "new call", auth: &badAuth{fail: "newcall"}, err: errFail},
		{name: "credential", auth: &badAuth{fail: "cred"}, err: errFail},
		{name: "credential above 400 bytes", auth: &badAuth{cred: big}, err: xdr.ErrTooLong},
		{name: "verifier", auth: &badAuth{fail: "verf"}, err: errFail},
		{name: "verifier above 400 bytes", auth: &badAuth{verf: big}, err: xdr.ErrTooLong},
		{name: "wrap arguments", auth: &badAuth{fail: "wrap"}, err: errFail},
		{name: "unencodable arguments", args: failMarshal{}, err: errFail},
		{name: "reply verifier", auth: &badAuth{fail: "check"}, err: errFail},
		{name: "unwrap results", auth: &badAuth{fail: "unwrap"}, err: errFail},
		{name: "void results", res: new(u32), err: rpc.ErrBadReply},
		{name: "sys machine name of 256", auth: &rpc.AuthSys{MachineName: strings.Repeat("m", 256)}, err: xdr.ErrTooLong},
		{name: "sys 17 gids", auth: &rpc.AuthSys{GIDs: make([]uint32, 17)}, err: xdr.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			if args == nil {
				args = &in
			}
			proc := uint32(1)
			if tt.res != nil {
				proc = 0
			}
			err := c.Call(context.Background(), tt.auth, testProg, 1, proc, args, tt.res)
			if !errors.Is(err, tt.err) {
				t.Fatalf("got %v, want %v", err, tt.err)
			}
		})
	}
	if err := c.Err(); err != nil {
		t.Fatalf("a failed call broke the connection: %v", err)
	}
}
