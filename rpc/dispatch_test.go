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
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

const (
	procDrop = iota + 3
	procAuthErr
	procPanic
	procBadResults
	procCount
	procBlock
	procWaitCtx
	procBig
)

// opaque encodes as its raw bytes.
type opaque []byte

func (o opaque) MarshalXDR(e *xdr.Encoder) error { return e.PutFixedOpaque(o) }

// failMarshal is a result that cannot be encoded.
type failMarshal struct{}

func (failMarshal) MarshalXDR(*xdr.Encoder) error { return errFail }

// scriptFlavor is a flavor whose credential body says what Accept does.
const scriptFlavor = rpc.AuthFlavor(0x7f000002)

type scriptAuth struct{}

func (scriptAuth) Accept(_ context.Context, call *rpc.Call, _ []byte, _ rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	acc := &rpc.Accepted{Info: rpc.AuthInfo{Flavor: scriptFlavor}, Verf: rpc.OpaqueAuth{Flavor: scriptFlavor}, Args: body}
	switch string(call.Cred.Body) {
	case "fail":
		return nil, errors.New("not an auth error")
	case "results":
		acc.Results = []byte{0, 0, 0, 7}
	case "wrap":
		acc.Wrap = func(res []byte) ([]byte, error) { return append([]byte{0, 0, 0, 9}, res...), nil }
	case "wrapfail":
		acc.Wrap = func([]byte) ([]byte, error) { return nil, errors.New("cannot wrap") }
	}
	return acc, nil
}

// dispatchServer serves testProg with procedures for each outcome a
// procedure can have. count counts procCount executions; procBlock
// signals started and waits for release or cancellation, procWaitCtx signals started and
// waits for the server to cancel it, then sets cancelled.
type dispatchServer struct {
	*rpc.Server
	count     atomic.Int32
	cancelled atomic.Bool
	started   chan struct{}
	release   chan struct{}
	once      sync.Once
}

// unblock releases the procBlock calls, now and to come.
func (ds *dispatchServer) unblock() { ds.once.Do(func() { close(ds.release) }) }

func newDispatchServer(t *testing.T) *dispatchServer {
	t.Helper()
	ds := &dispatchServer{Server: newTestServer(t), started: make(chan struct{}, 8), release: make(chan struct{})}
	ds.SetAuth(scriptFlavor, scriptAuth{})
	ds.Register(testProg, 2, map[uint32]rpc.Procedure{
		procDrop: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return nil, rpc.ErrDrop
		},
		procAuthErr: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return nil, &rpc.AuthError{Stat: rpc.AUTH_TOOWEAK}
		},
		procPanic: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			var m map[string]int
			m["x"] = 1 // a nil map write, the kind of bug a server survives
			return nil, nil
		},
		procBadResults: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return failMarshal{}, nil
		},
		procCount: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			v := u32(ds.count.Add(1))
			return &v, nil
		},
		procBlock: func(ctx context.Context, _ *rpc.Call, _ *xdr.Decoder) (xdr.Marshaler, error) {
			ds.started <- struct{}{}
			select {
			case <-ds.release:
			case <-ctx.Done(): // the server closes
				return nil, ctx.Err()
			}
			v := u32(ds.count.Add(1))
			return &v, nil
		},
		procWaitCtx: func(ctx context.Context, _ *rpc.Call, _ *xdr.Decoder) (xdr.Marshaler, error) {
			ds.started <- struct{}{}
			<-ctx.Done()
			ds.cancelled.Store(true)
			return nil, ctx.Err()
		},
		procBig: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return opaque(make([]byte, rpc.MaxDatagram)), nil
		},
	})
	return ds
}

// encodeCall encodes a call the way a peer would, cred included as is.
func encodeCall(t *testing.T, xid, rpcvers, prog, vers, proc uint32, cred rpc.OpaqueAuth, args []byte) []byte {
	t.Helper()
	var e xdr.Encoder
	for _, v := range []uint32{xid, uint32(rpc.CALL), rpcvers, prog, vers, proc, uint32(cred.Flavor)} {
		e.PutUint32(v)
	}
	// Not cred.MarshalXDR: some tests need bodies above the limit.
	if err := e.PutOpaque(cred.Body, 1<<20); err != nil {
		t.Fatal(err)
	}
	e.PutUint32(uint32(rpc.AUTH_NONE))
	e.PutUint32(0)
	return append(e.Bytes(), args...)
}

func sysCred(t *testing.T, p rpc.AuthsysParms) rpc.OpaqueAuth {
	t.Helper()
	b, err := xdr.Marshal(&p)
	if err != nil {
		t.Fatal(err)
	}
	return rpc.OpaqueAuth{Flavor: rpc.AUTH_SYS, Body: b}
}

// rawSysCred encodes an authsys_parms past the limits the encoder
// enforces.
func rawSysCred(machine string, gids int, trailing int) rpc.OpaqueAuth {
	var e xdr.Encoder
	e.PutUint32(1)
	e.PutString(machine, 1<<20)
	e.PutUint32(0)
	e.PutUint32(0)
	e.PutArrayLen(gids, 1<<20)
	for range gids {
		e.PutUint32(0)
	}
	b := append(e.Bytes(), make([]byte, trailing)...)
	return rpc.OpaqueAuth{Flavor: rpc.AUTH_SYS, Body: b}
}

// reply is what a test expects of a reply message.
type reply struct {
	drop   bool
	denied bool
	reject rpc.RejectStat
	astat  rpc.AuthStat
	stat   rpc.AcceptStat
	low    uint32
	high   uint32
	res    []byte
}

func checkReply(t *testing.T, xid uint32, b []byte, want reply) {
	t.Helper()
	if want.drop {
		if b != nil {
			t.Fatalf("got a reply, want none: %x", b)
		}
		return
	}
	d := xdr.NewDecoder(b)
	var m rpc.RpcMsg
	if err := m.UnmarshalXDR(d); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if m.Xid != xid || m.Body.Mtype != rpc.REPLY {
		t.Fatalf("xid %d type %v, want %d REPLY", m.Xid, m.Body.Mtype, xid)
	}
	rb := m.Body.Rbody
	if want.denied {
		if rb.Rstat != rpc.MSG_DENIED {
			t.Fatalf("rstat %v, want MSG_DENIED", rb.Rstat)
		}
		rr := rb.Rreply
		if rr.Rstat != want.reject {
			t.Fatalf("reject %v, want %v", rr.Rstat, want.reject)
		}
		if want.reject == rpc.AUTH_ERROR && rr.Astat != want.astat {
			t.Fatalf("auth stat %v, want %v", rr.Astat, want.astat)
		}
		if want.reject == rpc.RPC_MISMATCH && (rr.Mismatch.Low != want.low || rr.Mismatch.High != want.high) {
			t.Fatalf("mismatch %d-%d, want %d-%d", rr.Mismatch.Low, rr.Mismatch.High, want.low, want.high)
		}
		if d.Len() != 0 {
			t.Fatalf("%d bytes after a denied reply", d.Len())
		}
		return
	}
	if rb.Rstat != rpc.MSG_ACCEPTED {
		t.Fatalf("rstat %v, want MSG_ACCEPTED", rb.Rstat)
	}
	rd := rb.Areply.ReplyData
	if rd.Stat != want.stat {
		t.Fatalf("stat %v, want %v", rd.Stat, want.stat)
	}
	if want.stat == rpc.PROG_MISMATCH && (rd.Mismatch.Low != want.low || rd.Mismatch.High != want.high) {
		t.Fatalf("mismatch %d-%d, want %d-%d", rd.Mismatch.Low, rd.Mismatch.High, want.low, want.high)
	}
	if !bytes.Equal(d.Rest(), want.res) {
		t.Fatalf("results %x, want %x", d.Rest(), want.res)
	}
}

func request(msg []byte) *rpc.Request {
	return &rpc.Request{Msg: msg, Network: "udp", Remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 700}}
}

func TestDispatch(t *testing.T) {
	ds := newDispatchServer(t)
	none := rpc.OpaqueAuth{}
	script := func(s string) rpc.OpaqueAuth { return rpc.OpaqueAuth{Flavor: scriptFlavor, Body: []byte(s)} }
	arg := []byte{0, 0, 0, 41}
	maxSys := rpc.AuthsysParms{Machinename: strings.Repeat("m", 255), Uid: 1000, Gids: make([]uint32, 16)}

	var replyMsg xdr.Encoder
	replyMsg.PutUint32(1)
	replyMsg.PutUint32(uint32(rpc.REPLY))

	tests := []struct {
		name string
		msg  []byte
		want reply
	}{
		{"truncated header", []byte{0, 0, 0, 1, 0, 0}, reply{drop: true}},
		{"a reply", replyMsg.Bytes(), reply{drop: true}},
		{"rpc version 3", encodeCall(t, 1, 3, testProg, 1, 1, none, arg), reply{denied: true, reject: rpc.RPC_MISMATCH, low: 2, high: 2}},
		{"rpc version 1", encodeCall(t, 1, 1, testProg, 1, 1, none, arg), reply{denied: true, reject: rpc.RPC_MISMATCH, low: 2, high: 2}},
		{"unknown flavor", encodeCall(t, 1, 2, testProg, 1, 1, rpc.OpaqueAuth{Flavor: rpc.AUTH_DH}, arg), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_REJECTEDCRED}},
		{"credential above 400 bytes", encodeCall(t, 1, 2, testProg, 1, 1, rpc.OpaqueAuth{Flavor: rpc.AUTH_SYS, Body: make([]byte, 401)}, arg), reply{drop: true}},
		{"sys garbage", encodeCall(t, 1, 2, testProg, 1, 1, rpc.OpaqueAuth{Flavor: rpc.AUTH_SYS, Body: []byte{1, 2}}, arg), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_BADCRED}},
		{"sys machine name of 256", encodeCall(t, 1, 2, testProg, 1, 1, rawSysCred(strings.Repeat("m", 256), 0, 0), arg), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_BADCRED}},
		{"sys 17 gids", encodeCall(t, 1, 2, testProg, 1, 1, rawSysCred("m", 17, 0), arg), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_BADCRED}},
		{"sys trailing bytes", encodeCall(t, 1, 2, testProg, 1, 1, rawSysCred("m", 0, 4), arg), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_BADCRED}},
		{"sys at its limits", encodeCall(t, 1, 2, testProg, 1, 1, sysCred(t, maxSys), arg), reply{res: []byte{0, 0, 0x4, 0x12}}},
		{"none", encodeCall(t, 1, 2, testProg, 1, 1, none, arg), reply{res: []byte{0, 0, 0, 42}}},
		{"null procedure", encodeCall(t, 1, 2, testProg, 1, 0, none, nil), reply{}},
		{"prog unavail", encodeCall(t, 1, 2, testProg+1, 1, 0, none, nil), reply{stat: rpc.PROG_UNAVAIL}},
		{"prog mismatch", encodeCall(t, 1, 2, testProg, 9, 0, none, nil), reply{stat: rpc.PROG_MISMATCH, low: 1, high: 3}},
		{"proc unavail", encodeCall(t, 1, 2, testProg, 1, 99, none, nil), reply{stat: rpc.PROC_UNAVAIL}},
		{"garbage args", encodeCall(t, 1, 2, testProg, 1, 1, none, []byte{1}), reply{stat: rpc.GARBAGE_ARGS}},
		{"system err", encodeCall(t, 1, 2, testProg, 1, 2, none, nil), reply{stat: rpc.SYSTEM_ERR}},
		{"procedure drops", encodeCall(t, 1, 2, testProg, 2, procDrop, none, nil), reply{drop: true}},
		{"procedure denies", encodeCall(t, 1, 2, testProg, 2, procAuthErr, none, nil), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_TOOWEAK}},
		{"procedure panics", encodeCall(t, 1, 2, testProg, 2, procPanic, none, nil), reply{stat: rpc.SYSTEM_ERR}},
		{"unencodable results", encodeCall(t, 1, 2, testProg, 2, procBadResults, none, nil), reply{stat: rpc.SYSTEM_ERR}},
		{"accept fails", encodeCall(t, 1, 2, testProg, 1, 1, script("fail"), arg), reply{drop: true}},
		{"accept answers", encodeCall(t, 1, 2, testProg, 1, 1, script("results"), arg), reply{res: []byte{0, 0, 0, 7}}},
		{"results wrapped", encodeCall(t, 1, 2, testProg, 1, 1, script("wrap"), arg), reply{res: []byte{0, 0, 0, 9, 0, 0, 0, 42}}},
		{"wrap fails", encodeCall(t, 1, 2, testProg, 1, 1, script("wrapfail"), arg), reply{stat: rpc.SYSTEM_ERR}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkReply(t, 1, ds.Dispatch(context.Background(), request(tt.msg)), tt.want)
		})
	}
}

func TestPrograms(t *testing.T) {
	s := rpc.NewServer()
	s.Register(7, 3, nil)
	s.Register(7, 1, nil)
	s.Register(5, 2, nil)
	if got, want := s.Programs(), [][2]uint32{{5, 2}, {7, 1}, {7, 3}}; !slices.Equal(got, want) {
		t.Fatalf("programs %v, want %v", got, want)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSetAuthRemoves(t *testing.T) {
	ds := newDispatchServer(t)
	ds.SetAuth(rpc.AUTH_SYS, nil)
	msg := encodeCall(t, 1, 2, testProg, 1, 0, sysCred(t, rpc.AuthsysParms{}), nil)
	checkReply(t, 1, ds.Dispatch(context.Background(), request(msg)), reply{denied: true, reject: rpc.AUTH_ERROR, astat: rpc.AUTH_REJECTEDCRED})
}

func TestReplyCache(t *testing.T) {
	ctx := context.Background()
	count := func(xid uint32) []byte {
		return encodeCall(t, xid, 2, testProg, 2, procCount, rpc.OpaqueAuth{}, nil)
	}
	t.Run("duplicate answered from cache", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(8))
		first := ds.Dispatch(ctx, request(count(1)))
		again := ds.Dispatch(ctx, request(count(1)))
		if !bytes.Equal(first, again) || ds.count.Load() != 1 {
			t.Fatalf("ran %d times, replies %x and %x", ds.count.Load(), first, again)
		}
		checkReply(t, 1, again, reply{res: []byte{0, 0, 0, 1}})
	})
	t.Run("keyed by xid and remote", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(8))
		ds.Dispatch(ctx, request(count(1)))
		ds.Dispatch(ctx, request(count(2)))
		other := request(count(1))
		other.Remote = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 701}
		ds.Dispatch(ctx, other)
		if n := ds.count.Load(); n != 3 {
			t.Fatalf("ran %d times, want 3", n)
		}
	})
	t.Run("evicted", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(0)) // rounded up to one entry
		for _, xid := range []uint32{1, 2, 1} {
			ds.Dispatch(ctx, request(count(xid)))
		}
		if n := ds.count.Load(); n != 3 {
			t.Fatalf("ran %d times, want 3", n)
		}
	})
	t.Run("dropped reply not cached", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(8))
		drop := encodeCall(t, 1, 2, testProg, 2, procDrop, rpc.OpaqueAuth{}, nil)
		for range 2 {
			if r := ds.Dispatch(ctx, request(drop)); r != nil {
				t.Fatalf("reply %x to a dropped call", r)
			}
		}
	})
	t.Run("removed", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(8))
		ds.Dispatch(ctx, request(count(1)))
		ds.SetReplyCache(nil)
		ds.Dispatch(ctx, request(count(1)))
		if n := ds.count.Load(); n != 2 {
			t.Fatalf("ran %d times, want 2", n)
		}
	})
	t.Run("in progress duplicate dropped", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(8))
		msg := encodeCall(t, 1, 2, testProg, 2, procBlock, rpc.OpaqueAuth{}, nil)
		var wg sync.WaitGroup
		var first []byte
		wg.Go(func() { first = ds.Dispatch(ctx, request(msg)) })
		<-ds.started
		if r := ds.Dispatch(ctx, request(msg)); r != nil {
			t.Errorf("reply %x to a call in progress", r)
		}
		ds.unblock()
		wg.Wait()
		checkReply(t, 1, first, reply{res: []byte{0, 0, 0, 1}})
		if r := ds.Dispatch(ctx, request(msg)); !bytes.Equal(r, first) {
			t.Errorf("cached reply %x, want %x", r, first)
		}
	})
	t.Run("evicted while in progress", func(t *testing.T) {
		ds := newDispatchServer(t)
		ds.SetReplyCache(rpc.NewReplyCache(1))
		msg := encodeCall(t, 1, 2, testProg, 2, procBlock, rpc.OpaqueAuth{}, nil)
		var wg sync.WaitGroup
		wg.Go(func() { ds.Dispatch(ctx, request(msg)) })
		<-ds.started
		ds.Dispatch(ctx, request(count(2)))
		ds.unblock()
		wg.Wait()
		// Nothing kept of the evicted call: it runs again.
		ds.Dispatch(ctx, request(msg))
		if n := ds.count.Load(); n != 3 {
			t.Fatalf("ran %d times, want 3", n)
		}
	})
}
