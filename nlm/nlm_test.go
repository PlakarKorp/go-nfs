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

package nlm_test

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/locks"
	"github.com/PlakarKorp/go-nfs/nlm"
	"github.com/PlakarKorp/go-nfs/nsm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// host is an RPC server on 127.0.0.1 over TCP and UDP. Its TCP calls go
// through tap, which reports the procedures served.
type host struct {
	srv      *rpc.Server
	tcp, udp netip.AddrPort
	served   chan uint32
}

type tap struct {
	h *host
}

func (d tap) Dispatch(ctx context.Context, req *rpc.Request) []byte {
	reply := d.h.srv.Dispatch(ctx, req)
	if len(req.Msg) >= 24 {
		proc := uint32(req.Msg[20])<<24 | uint32(req.Msg[21])<<16 | uint32(req.Msg[22])<<8 | uint32(req.Msg[23])
		select {
		case d.h.served <- proc:
		default:
		}
	}
	return reply
}

func newHost(t *testing.T) *host {
	t.Helper()
	h := &host{srv: rpc.NewServer(), served: make(chan uint32, 64)}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.tcp = netip.MustParseAddrPort(l.Addr().String())
	h.udp = netip.MustParseAddrPort(pc.LocalAddr().String())
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []*rpc.Conn
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.srv.ServePacket(pc)
	}()
	go func() {
		defer wg.Done()
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, rpc.NewStreamConn(nc, &rpc.ConnOptions{Handler: tap{h}}))
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		h.srv.Close()
		wg.Wait()
		for _, c := range conns {
			c.Close()
		}
	})
	return h
}

func (h *host) addr(network string) string {
	if network == "udp" {
		return h.udp.String()
	}
	return h.tcp.String()
}

// advertise registers prog at h with a port mapper.
func (h *host) advertise(reg *rpcbind.Registry, prog uint32, vers ...uint32) {
	for _, v := range vers {
		reg.Add(rpcbind.Rpcb{RProg: prog, RVers: v, RNetid: "tcp", RAddr: rpcbind.FormatUaddr(h.tcp)})
		reg.Add(rpcbind.Rpcb{RProg: prog, RVers: v, RNetid: "udp", RAddr: rpcbind.FormatUaddr(h.udp)})
	}
}

func deadPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

// env is a lock manager on a server host, whose port mapper sends the
// calls back to a client host serving cb.
type env struct {
	t       *testing.T
	ctx     context.Context
	srv     *nlm.Server
	status  *nsm.Server
	exports *export.Table
	fh, fh2 []byte
	foreign []byte // in an export this host may not use
	server  *host
	cbHost  *host
	reg     *rpcbind.Registry
	cb      *nlm.CallbackServer
	errs    chan error
}

func setup(t *testing.T, tune func(*env)) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{t: t, ctx: ctx, exports: &export.Table{}, errs: make(chan error, 64), reg: &rpcbind.Registry{}}
	fs := memfs.New(0, 0)
	exp := &export.Export{Path: "/", FS: fs, Squash: export.SquashNone}
	if err := e.exports.Add(exp); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"f", "g"} {
		h, _, err := fs.Create(ctx, fs.Root(), name, vfs.Unchecked, &vfs.SetAttr{}, [8]byte{})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			e.fh = exp.Handle(h)
		} else {
			e.fh2 = exp.Handle(h)
		}
	}
	other := memfs.New(0, 0)
	far := &export.Export{Path: "/far", FS: other, Clients: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if err := e.exports.Add(far); err != nil {
		t.Fatal(err)
	}
	e.foreign = far.Handle(other.Root())

	status, err := nsm.NewServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	e.status = status
	e.server, e.cbHost = newHost(t), newHost(t)
	e.cb = &nlm.CallbackServer{PortmapPort: int(e.server.tcp.Port())}
	e.srv = &nlm.Server{
		Exports:     e.exports,
		Status:      status,
		PortmapPort: int(e.server.tcp.Port()),
		OnError:     func(err error) { e.errs <- err },
	}
	if tune != nil {
		tune(e)
	}
	e.reg.Register(e.server.srv)
	status.Register(e.server.srv)
	e.srv.Register(e.server.srv)
	e.cb.Register(e.cbHost.srv)
	e.cbHost.advertise(e.reg, nlm.NLM_PROG, 1, 3, 4)
	t.Cleanup(func() { e.srv.Close() })
	return e
}

func (e *env) dial(network string) *rpc.Client {
	e.t.Helper()
	c, err := rpc.Dial(e.ctx, network, e.server.addr(network), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

func (e *env) client(name string, vers uint32, network string) *nlm.Client {
	return &nlm.Client{C: e.dial(network), Vers: vers, Name: name, Callback: e.cb}
}

func (e *env) monitored(host string) bool {
	return slices.Contains(e.status.Monitored(), host)
}

// spy reports the procedures called through it, once answered.
type spy struct {
	nlm.Caller
	calls chan uint32
	after func(proc uint32, err error)
}

func watch(c *nlm.Client) *spy {
	s := &spy{Caller: c.C, calls: make(chan uint32, 64)}
	c.C = s
	return s
}

func (s *spy) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	err := s.Caller.Call(ctx, prog, vers, proc, args, res)
	if s.after != nil {
		s.after(proc, err)
	}
	s.calls <- proc
	return err
}

func (s *spy) await(t *testing.T, proc uint32) {
	t.Helper()
	for p := range s.calls {
		if p == proc {
			return
		}
	}
}

func lockOf(fh []byte, owner string, svid int32, off, length uint64) *nlm.Lock {
	return &nlm.Lock{FH: fh, Owner: []byte(owner), Svid: svid, Offset: off, Length: length, Exclusive: true}
}

func TestLockUnlock(t *testing.T) {
	e := setup(t, nil)
	for _, vers := range []uint32{nlm.NLM_VERS, nlm.NLM_VERSX, nlm.NLM4_VERS} {
		for _, network := range []string{"tcp", "udp"} {
			a, b := e.client("alpha", vers, network), e.client("beta", vers, network)
			la, lb := lockOf(e.fh, "a", 1, 10, 10), lockOf(e.fh, "b", 2, 15, 0)
			if h, err := a.Test(e.ctx, la); h != nil || err != nil {
				t.Fatalf("v%d %s test free: %v %v", vers, network, h, err)
			}
			if err := a.Lock(e.ctx, la, nil); err != nil {
				t.Fatalf("v%d %s lock: %v", vers, network, err)
			}
			if err := a.Lock(e.ctx, la, &nlm.LockOptions{}); err != nil {
				t.Fatalf("v%d %s lock again: %v", vers, network, err)
			}
			h, err := b.Test(e.ctx, lb)
			want := nlm.Holder{Exclusive: true, Svid: 1, Owner: []byte("a"), Offset: 10, Length: 10}
			if err != nil || h == nil || h.Exclusive != want.Exclusive || h.Svid != want.Svid || string(h.Owner) != "a" || h.Offset != want.Offset || h.Length != want.Length {
				t.Fatalf("v%d %s test held: %+v %v", vers, network, h, err)
			}
			if err := b.Lock(e.ctx, lb, nil); !errors.Is(err, nlm.ErrDenied) {
				t.Fatalf("v%d %s conflicting lock: %v", vers, network, err)
			}
			wantNM := error(nlm.ErrDenied)
			if vers == nlm.NLM_VERS {
				wantNM = nlm.ErrVersion
			}
			if err := b.Lock(e.ctx, lb, &nlm.LockOptions{Unmonitored: true, Block: true}); !errors.Is(err, wantNM) {
				t.Fatalf("v%d %s nm_lock: %v", vers, network, err)
			}
			if err := a.Unlock(e.ctx, la); err != nil {
				t.Fatalf("v%d %s unlock: %v", vers, network, err)
			}
			if err := b.Lock(e.ctx, lb, nil); err != nil {
				t.Fatalf("v%d %s lock freed: %v", vers, network, err)
			}
			if h, err := a.Test(e.ctx, la); err != nil || h == nil || h.Svid != 2 || h.Length != 0 {
				t.Fatalf("v%d %s test to the end: %+v %v", vers, network, h, err)
			}
			if err := b.Unlock(e.ctx, lb); err != nil {
				t.Fatal(err)
			}
			// Unlocking what one does not hold is fine.
			if err := b.Unlock(e.ctx, lb); err != nil {
				t.Fatal(err)
			}
			if vers != nlm.NLM_VERS {
				if err := b.Lock(e.ctx, lb, &nlm.LockOptions{Unmonitored: true}); err != nil {
					t.Fatalf("v%d %s nm_lock: %v", vers, network, err)
				}
				if err := b.Unlock(e.ctx, lb); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if !e.monitored("alpha") || !e.monitored("beta") {
		t.Fatalf("monitored %v", e.status.Monitored())
	}
}

func TestShares(t *testing.T) {
	e := setup(t, nil)
	for _, vers := range []uint32{nlm.NLM_VERSX, nlm.NLM4_VERS} {
		a, b := e.client("alpha", vers, "tcp"), e.client("beta", vers, "tcp")
		sa := &nlm.Share{FH: e.fh, Owner: []byte("a"), Mode: nlm.FsmDW, Access: nlm.FsaR}
		if err := a.Share(e.ctx, sa, false); err != nil {
			t.Fatalf("v%d share: %v", vers, err)
		}
		for _, s := range []*nlm.Share{
			{FH: e.fh, Owner: []byte("b"), Mode: nlm.FsmDN, Access: nlm.FsaW},
			{FH: e.fh, Owner: []byte("b"), Mode: nlm.FsmDR, Access: nlm.FsaR},
		} {
			if err := b.Share(e.ctx, s, false); !errors.Is(err, nlm.ErrDenied) {
				t.Fatalf("v%d conflicting share %+v: %v", vers, s, err)
			}
		}
		sb := &nlm.Share{FH: e.fh, Owner: []byte("b"), Mode: nlm.FsmDN, Access: nlm.FsaR}
		if err := b.Share(e.ctx, sb, false); err != nil {
			t.Fatalf("v%d compatible share: %v", vers, err)
		}
		// Its own reservation does not stand in the way of a change.
		sa.Mode = nlm.FsmDN
		if err := a.Share(e.ctx, sa, false); err != nil {
			t.Fatalf("v%d own share: %v", vers, err)
		}
		if err := a.Unshare(e.ctx, sa); err != nil {
			t.Fatal(err)
		}
		if err := b.Unshare(e.ctx, sb); err != nil {
			t.Fatal(err)
		}
		if err := b.Share(e.ctx, &nlm.Share{FH: e.fh, Owner: []byte("b"), Mode: nlm.FsmDRW, Access: nlm.FsaRW}, false); err != nil {
			t.Fatalf("v%d share after unshare: %v", vers, err)
		}
		if err := b.Unshare(e.ctx, &nlm.Share{FH: e.fh, Owner: []byte("b")}); err != nil {
			t.Fatal(err)
		}
		stale := error(nlm.ErrStaleFH)
		if vers != nlm.NLM4_VERS {
			stale = nlm.ErrDeniedNoLocks
		}
		if err := a.Share(e.ctx, &nlm.Share{FH: []byte{1}}, false); !errors.Is(err, stale) {
			t.Fatalf("v%d stale share: %v", vers, err)
		}
	}
	v1 := e.client("alpha", nlm.NLM_VERS, "tcp")
	if err := v1.Share(e.ctx, &nlm.Share{FH: e.fh}, false); !errors.Is(err, nlm.ErrVersion) {
		t.Fatalf("v1 share: %v", err)
	}
	if err := v1.Unshare(e.ctx, &nlm.Share{FH: e.fh}); !errors.Is(err, nlm.ErrVersion) {
		t.Fatalf("v1 unshare: %v", err)
	}
	if err := v1.FreeAll(e.ctx, 3); !errors.Is(err, nlm.ErrVersion) {
		t.Fatalf("v1 free_all: %v", err)
	}
}

func TestRanges(t *testing.T) {
	e := setup(t, nil)
	v1 := e.client("beta", nlm.NLM_VERS, "tcp")
	wide := lockOf(e.fh, "b", 2, 1<<32, 1)
	if _, err := v1.Test(e.ctx, wide); !errors.Is(err, nlm.ErrRange) {
		t.Fatalf("v1 test: %v", err)
	}
	if err := v1.Lock(e.ctx, wide, nil); !errors.Is(err, nlm.ErrRange) {
		t.Fatalf("v1 lock: %v", err)
	}
	if err := v1.Cancel(e.ctx, wide); !errors.Is(err, nlm.ErrRange) {
		t.Fatalf("v1 cancel: %v", err)
	}
	if err := v1.Unlock(e.ctx, wide); !errors.Is(err, nlm.ErrRange) {
		t.Fatalf("v1 unlock: %v", err)
	}

	v4 := e.client("alpha", nlm.NLM4_VERS, "tcp")
	for _, l := range []*nlm.Lock{
		lockOf(e.fh, "a", 1, 50, 10),
		lockOf(e.fh, "a", 1, 100, 1<<33),
		lockOf(e.fh2, "a", 1, 1<<33, 10),
	} {
		if err := v4.Lock(e.ctx, l, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		l           *nlm.Lock
		off, length uint64
	}{
		{lockOf(e.fh, "b", 2, 0, 60), 50, 10},
		{lockOf(e.fh, "b", 2, 61, 100), 100, 0},
		{lockOf(e.fh2, "b", 2, 0, 0), math.MaxUint32, 0},
	} {
		h, err := v1.Test(e.ctx, tc.l)
		if err != nil || h == nil || h.Offset != tc.off || h.Length != tc.length {
			t.Fatalf("v1 holder of %d+%d: %+v %v", tc.l.Offset, tc.l.Length, h, err)
		}
	}

	big := lockOf(e.fh, "a", 1, math.MaxUint64-1, 10)
	if _, err := v4.Test(e.ctx, big); !errors.Is(err, nlm.ErrFBig) {
		t.Fatalf("test overflow: %v", err)
	}
	if err := v4.Lock(e.ctx, big, nil); !errors.Is(err, nlm.ErrFBig) {
		t.Fatalf("lock overflow: %v", err)
	}
	if err := v4.Unlock(e.ctx, big); !errors.Is(err, nlm.ErrFBig) {
		t.Fatalf("unlock overflow: %v", err)
	}
	if err := v4.Cancel(e.ctx, big); !errors.Is(err, nlm.ErrFBig) {
		t.Fatalf("cancel overflow: %v", err)
	}
}

func TestBadHandles(t *testing.T) {
	e := setup(t, nil)
	c := e.client("alpha", nlm.NLM4_VERS, "tcp")
	exp, err := e.exports.ByPath("/")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fh   []byte
		want error
	}{
		{[]byte{1}, nlm.ErrStaleFH},
		{exp.Handle(vfs.Handle("gone")), nlm.ErrStaleFH},
		{e.foreign, nlm.ErrFailed},
	} {
		l := lockOf(tc.fh, "a", 1, 0, 0)
		if _, err := c.Test(e.ctx, l); !errors.Is(err, tc.want) {
			t.Fatalf("test %x: %v", tc.fh, err)
		}
		if err := c.Lock(e.ctx, l, nil); !errors.Is(err, tc.want) {
			t.Fatalf("lock %x: %v", tc.fh, err)
		}
	}
	// Versions 1 and 3 have no such statuses.
	v1 := e.client("alpha", nlm.NLM_VERS, "tcp")
	if err := v1.Lock(e.ctx, lockOf(e.foreign, "a", 1, 0, 0), nil); !errors.Is(err, nlm.ErrDeniedNoLocks) {
		t.Fatalf("v1 lock: %v", err)
	}
}

func TestGrace(t *testing.T) {
	e := setup(t, func(e *env) { e.srv.Grace = time.Hour })
	c := e.client("alpha", nlm.NLM4_VERS, "tcp")
	l := lockOf(e.fh, "a", 1, 0, 0)
	if _, err := c.Test(e.ctx, l); !errors.Is(err, nlm.ErrGracePeriod) {
		t.Fatalf("test: %v", err)
	}
	if err := c.Lock(e.ctx, l, nil); !errors.Is(err, nlm.ErrGracePeriod) {
		t.Fatalf("lock: %v", err)
	}
	if err := c.Lock(e.ctx, l, &nlm.LockOptions{Reclaim: true}); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	s := &nlm.Share{FH: e.fh, Owner: []byte("a"), Access: nlm.FsaR}
	if err := c.Share(e.ctx, s, false); !errors.Is(err, nlm.ErrGracePeriod) {
		t.Fatalf("share: %v", err)
	}
	if err := c.Share(e.ctx, s, true); err != nil {
		t.Fatalf("share reclaim: %v", err)
	}

	after := setup(t, nil)
	c = after.client("alpha", nlm.NLM4_VERS, "tcp")
	if err := c.Lock(after.ctx, l, &nlm.LockOptions{Reclaim: true}); !errors.Is(err, nlm.ErrGracePeriod) {
		t.Fatalf("late reclaim: %v", err)
	}
	if err := c.Share(after.ctx, s, true); !errors.Is(err, nlm.ErrGracePeriod) {
		t.Fatalf("late share reclaim: %v", err)
	}
}

// blockOn starts a blocking lock and returns once the server queued it.
func blockOn(t *testing.T, ctx context.Context, c *nlm.Client, l *nlm.Lock) <-chan error {
	t.Helper()
	s := watch(c)
	done := make(chan error, 1)
	go func() { done <- c.Lock(ctx, l, &nlm.LockOptions{Block: true}) }()
	s.await(t, nlm.NLM_LOCK)
	return done
}

func TestBlocking(t *testing.T) {
	e := setup(t, nil)
	for _, vers := range []uint32{nlm.NLM_VERS, nlm.NLM_VERSX, nlm.NLM4_VERS} {
		for _, network := range []string{"tcp", "udp"} {
			a, b := e.client("alpha", vers, network), e.client("beta", vers, network)
			la, lb := lockOf(e.fh, "a", 1, 0, 0), lockOf(e.fh, "b", 2, 5, 5)
			if err := a.Lock(e.ctx, la, nil); err != nil {
				t.Fatal(err)
			}
			done := blockOn(t, e.ctx, b, lb)
			if err := a.Unlock(e.ctx, la); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("v%d %s blocked lock: %v", vers, network, err)
			}
			if h, err := a.Test(e.ctx, la); err != nil || h == nil || h.Svid != 2 {
				t.Fatalf("v%d %s holder: %+v %v", vers, network, h, err)
			}
			if err := b.Unlock(e.ctx, lb); err != nil {
				t.Fatal(err)
			}
			// Free: granted right away.
			if err := b.Lock(e.ctx, lb, &nlm.LockOptions{Block: true}); err != nil {
				t.Fatal(err)
			}
			if err := b.Unlock(e.ctx, lb); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestBlockingCancelled(t *testing.T) {
	e := setup(t, nil)
	a, b := e.client("alpha", 4, "tcp"), e.client("beta", 4, "tcp")
	la, lb := lockOf(e.fh, "a", 1, 0, 0), lockOf(e.fh, "b", 2, 0, 0)
	if err := a.Lock(e.ctx, la, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	s := watch(b)
	done := make(chan error, 1)
	go func() { done <- b.Lock(ctx, lb, &nlm.LockOptions{Block: true}) }()
	s.await(t, nlm.NLM_LOCK)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	s.await(t, nlm.NLM_CANCEL)
	if err := a.Unlock(e.ctx, la); err != nil {
		t.Fatal(err)
	}
	if h, err := a.Test(e.ctx, lockOf(e.fh, "c", 3, 0, 0)); h != nil || err != nil {
		t.Fatalf("cancelled request granted: %+v %v", h, err)
	}
}

// TestGrantRefused: a GRANTED callback nobody waits for is refused, and
// the server gives the lock to the next in line.
func TestGrantRefused(t *testing.T) {
	e := setup(t, nil)
	a, b, c := e.client("alpha", 4, "tcp"), e.client("beta", 4, "tcp"), e.client("gamma", 4, "tcp")
	b.Callback, b.Poll = nil, time.Hour
	la := lockOf(e.fh, "a", 1, 0, 0)
	if err := a.Lock(e.ctx, la, nil); err != nil {
		t.Fatal(err)
	}
	bctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	bdone := blockOn(t, bctx, b, lockOf(e.fh, "b", 2, 0, 0))
	cdone := blockOn(t, e.ctx, c, lockOf(e.fh, "c", 3, 0, 0))
	if err := a.Unlock(e.ctx, la); err != nil {
		t.Fatal(err)
	}
	if err := <-cdone; err != nil {
		t.Fatalf("next in line: %v", err)
	}
	cancel()
	if err := <-bdone; !errors.Is(err, context.Canceled) {
		t.Fatalf("refused: %v", err)
	}
}

func TestGrantUnreachable(t *testing.T) {
	e := setup(t, func(e *env) { e.srv.PortmapPort = deadPort(t) })
	a, b := e.client("alpha", 4, "tcp"), e.client("beta", 4, "tcp")
	la := lockOf(e.fh, "a", 1, 0, 0)
	if err := a.Lock(e.ctx, la, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	done := blockOn(t, ctx, b, lockOf(e.fh, "b", 2, 0, 0))
	if err := a.Unlock(e.ctx, la); err != nil {
		t.Fatal(err)
	}
	if err := <-e.errs; err == nil {
		t.Fatal("no callback error")
	}
	// The lock stays with the client, which may have got it.
	if h, err := a.Test(e.ctx, la); err != nil || h == nil || h.Svid != 2 {
		t.Fatalf("holder: %+v %v", h, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type v4owner struct{}

func (*v4owner) LockOwner() (uint64, []byte) { return 7, []byte("v4") }

// TestForeignLocks: locks taken outside NLM, as NFSv4 does in the shared
// table, conflict and are waited for.
func TestForeignLocks(t *testing.T) {
	e := setup(t, func(e *env) {
		e.srv.Locks = &locks.Table{}
		e.srv.RetryInterval = 5 * time.Millisecond
	})
	o := &v4owner{}
	e.srv.Locks.Set(string(e.fh), locks.Lock{Owner: o, Start: 0, End: math.MaxUint64, Write: true})
	e.srv.Locks.Set(string(e.fh2), locks.Lock{Owner: "plain", Start: 0, End: 9, Write: true})
	b := e.client("beta", 4, "tcp")
	if h, err := b.Test(e.ctx, lockOf(e.fh, "b", 2, 0, 0)); err != nil || h == nil || string(h.Owner) != "v4" || h.Svid != 0 {
		t.Fatalf("v4 holder: %+v %v", h, err)
	}
	if h, err := b.Test(e.ctx, lockOf(e.fh2, "b", 2, 0, 0)); err != nil || h == nil || h.Owner != nil || h.Length != 10 {
		t.Fatalf("plain holder: %+v %v", h, err)
	}
	done := blockOn(t, e.ctx, b, lockOf(e.fh, "b", 2, 0, 0))
	e.srv.Locks.Unlock(string(e.fh), o, 0, math.MaxUint64)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	held := e.srv.Locks.Locks(string(e.fh))
	lo, ok := held[0].Owner.(interface{ LockOwner() (uint64, []byte) })
	if !ok {
		t.Fatalf("owner %T", held[0].Owner)
	}
	if id, name := lo.LockOwner(); len(held) != 1 || id != 0 || string(name) != "b" {
		t.Fatalf("lock owner %d %q", id, name)
	}
}

func TestMaxBlocked(t *testing.T) {
	e := setup(t, func(e *env) { e.srv.MaxBlocked = 1 })
	a, b, c := e.client("alpha", 4, "tcp"), e.client("beta", 4, "tcp"), e.client("gamma", 4, "tcp")
	if err := a.Lock(e.ctx, lockOf(e.fh, "a", 1, 0, 0), nil); err != nil {
		t.Fatal(err)
	}
	b.Poll = time.Millisecond
	ctx, cancel := context.WithCancel(e.ctx)
	s := watch(b)
	done := make(chan error, 1)
	go func() { done <- b.Lock(ctx, lockOf(e.fh, "b", 2, 0, 0), &nlm.LockOptions{Block: true}) }()
	// Asked again, the request is still the one queued.
	s.await(t, nlm.NLM_LOCK)
	s.await(t, nlm.NLM_LOCK)
	if err := c.Lock(e.ctx, lockOf(e.fh, "c", 3, 0, 0), &nlm.LockOptions{Block: true}); !errors.Is(err, nlm.ErrDeniedNoLocks) {
		t.Fatalf("over the limit: %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TestGiveUpGranted: a request cancelled once granted releases the lock.
// The client sees both at once and picks either, so the test repeats.
func TestGiveUpGranted(t *testing.T) {
	e := setup(t, nil)
	a, b := e.client("alpha", 4, "tcp"), e.client("beta", 4, "tcp")
	la, lb := lockOf(e.fh, "a", 1, 0, 0), lockOf(e.fh, "b", 2, 0, 0)
	s := watch(b)
	for range 200 {
		if err := a.Lock(e.ctx, la, nil); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(e.ctx)
		for len(e.cbHost.served) > 0 {
			<-e.cbHost.served
		}
		// The first LOCK is blocked: let the server grant it, then give up.
		s.after = func(proc uint32, err error) {
			s.after = nil
			if err := a.Unlock(e.ctx, la); err != nil {
				t.Error(err)
			}
			for p := range e.cbHost.served {
				if p == nlm.NLM_GRANTED {
					break
				}
			}
			cancel()
		}
		err := b.Lock(ctx, lb, &nlm.LockOptions{Block: true})
		s.after = nil
		cancel()
		if err == nil {
			if err := b.Unlock(e.ctx, lb); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if h, err := a.Test(e.ctx, la); h != nil || err != nil {
			t.Fatalf("still held: %+v %v", h, err)
		}
		return
	}
	t.Fatal("never cancelled after the grant")
}

func TestFreeAll(t *testing.T) {
	e := setup(t, nil)
	a, b, g := e.client("alpha", nlm.NLM_VERSX, "tcp"), e.client("beta", 4, "tcp"), e.client("gamma", 4, "tcp")
	if err := a.Lock(e.ctx, lockOf(e.fh, "a", 1, 0, 10), nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Share(e.ctx, &nlm.Share{FH: e.fh, Owner: []byte("a"), Mode: nlm.FsmDRW, Access: nlm.FsaR}, false); err != nil {
		t.Fatal(err)
	}
	if err := b.Lock(e.ctx, lockOf(e.fh, "b", 2, 20, 10), nil); err != nil {
		t.Fatal(err)
	}
	a2 := e.client("alpha", nlm.NLM_VERSX, "tcp")
	ctx, cancel := context.WithCancel(e.ctx)
	waiting := blockOn(t, ctx, a2, lockOf(e.fh, "a2", 9, 20, 1))
	if !e.monitored("alpha") {
		t.Fatal("alpha not monitored")
	}
	if err := a.FreeAll(e.ctx, 3); err != nil {
		t.Fatal(err)
	}
	if e.monitored("alpha") {
		t.Fatal("alpha still monitored")
	}
	if h, err := g.Test(e.ctx, lockOf(e.fh, "g", 3, 0, 10)); h != nil || err != nil {
		t.Fatalf("lock survived: %+v %v", h, err)
	}
	if err := g.Share(e.ctx, &nlm.Share{FH: e.fh, Owner: []byte("g"), Mode: nlm.FsmDN, Access: nlm.FsaRW}, false); err != nil {
		t.Fatalf("share survived: %v", err)
	}
	if err := b.Unlock(e.ctx, lockOf(e.fh, "b", 2, 20, 10)); err != nil {
		t.Fatal(err)
	}
	if h, err := g.Test(e.ctx, lockOf(e.fh, "g", 3, 20, 1)); h != nil || err != nil {
		t.Fatalf("dropped request granted: %+v %v", h, err)
	}
	cancel()
	if err := <-waiting; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// fakeConn is a connection seen as coming from another address.
type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (c fakeConn) RemoteAddr() net.Addr { return c.remote }

// connCaller makes calls over a connection.
type connCaller struct{ c *rpc.Conn }

func (c connCaller) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	return c.c.Call(ctx, nil, prog, vers, proc, args, res)
}

// from returns a caller whose calls to h come from remote, or from a
// transport without addresses if nil.
func from(t *testing.T, h *host, remote net.Addr) connCaller {
	t.Helper()
	a, b := net.Pipe()
	nc := net.Conn(a)
	if remote != nil {
		nc = fakeConn{a, remote}
	}
	h.srv.ServeConn(nc)
	c := rpc.NewStreamConn(b, nil)
	t.Cleanup(func() { c.Close() })
	return connCaller{c}
}

var remote = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1000}

func TestRemoteFreeAll(t *testing.T) {
	e := setup(t, nil)
	far := &nlm.Client{C: from(t, e.server, remote), Name: "alpha"}
	near := e.client("alpha", 4, "tcp")
	if err := far.Lock(e.ctx, lockOf(e.fh, "a", 1, 0, 10), nil); err != nil {
		t.Fatal(err)
	}
	if err := near.Lock(e.ctx, lockOf(e.fh, "a", 1, 20, 10), nil); err != nil {
		t.Fatal(err)
	}
	// From a remote address, FREE_ALL only covers what came from it.
	if err := far.FreeAll(e.ctx, 3); err != nil {
		t.Fatal(err)
	}
	g := e.client("gamma", 4, "tcp")
	if h, err := g.Test(e.ctx, lockOf(e.fh, "g", 3, 0, 10)); h != nil || err != nil {
		t.Fatalf("remote lock survived: %+v %v", h, err)
	}
	if h, err := g.Test(e.ctx, lockOf(e.fh, "g", 3, 20, 10)); h == nil || err != nil {
		t.Fatalf("local lock dropped: %+v %v", h, err)
	}
	// Over a transport without addresses, the call is local.
	pipe := &nlm.Client{C: from(t, e.server, nil), Name: "alpha"}
	if err := pipe.FreeAll(e.ctx, 3); err != nil {
		t.Fatal(err)
	}
	if h, err := g.Test(e.ctx, lockOf(e.fh, "g", 3, 20, 10)); h != nil || err != nil {
		t.Fatalf("local lock survived: %+v %v", h, err)
	}
}

func TestStatusNotify(t *testing.T) {
	e := setup(t, nil)
	a, g := e.client("alpha", 4, "tcp"), e.client("gamma", 4, "tcp")
	la := lockOf(e.fh, "a", 1, 0, 0)
	free := func() bool {
		t.Helper()
		h, err := g.Test(e.ctx, lockOf(e.fh, "g", 3, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		return h == nil
	}
	if err := a.Lock(e.ctx, la, nil); err != nil {
		t.Fatal(err)
	}
	statd := &nsm.Client{C: e.dial("tcp")}
	if err := statd.Notify(e.ctx, "alpha", 5); err != nil {
		t.Fatal(err)
	}
	if !free() || e.monitored("alpha") {
		t.Fatalf("reboot kept the lock: %v", e.status.Monitored())
	}

	// A local status monitor calls NLMPROC4_SM_NOTIFY.
	if err := a.Lock(e.ctx, la, nil); err != nil {
		t.Fatal(err)
	}
	notice := &nlm.NlmSmStatus{MonName: "alpha", State: 7}
	if err := from(t, e.server, remote).Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_SM_NOTIFY, notice, nil); err != nil || free() {
		t.Fatalf("remote sm_notify: %v", err)
	}
	if err := e.dial("tcp").Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_SM_NOTIFY, notice, nil); err != nil || !free() {
		t.Fatalf("local sm_notify: %v", err)
	}
}

// capture serves the procedures a client host gets for _MSG calls.
type captured struct {
	proc   uint32
	res    nlm.Nlm4Res
	test   nlm.Nlm4Testres
	grant  nlm.Nlm4Testargs
	remote net.Addr
}

func capture(h *host, vers uint32) chan captured {
	ch := make(chan captured, 64)
	procs := map[uint32]rpc.Procedure{}
	for _, proc := range []uint32{nlm.NLM_GRANTED_MSG, nlm.NLM_TEST_RES, nlm.NLM_LOCK_RES, nlm.NLM_CANCEL_RES, nlm.NLM_UNLOCK_RES} {
		procs[proc] = func(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
			got := captured{proc: proc, remote: c.Request.Remote}
			var err error
			switch proc {
			case nlm.NLM_GRANTED_MSG:
				err = got.grant.UnmarshalXDR(d)
			case nlm.NLM_TEST_RES:
				err = got.test.UnmarshalXDR(d)
			default:
				err = got.res.UnmarshalXDR(d)
			}
			if err != nil {
				return nil, rpc.GarbageArgs(err)
			}
			ch <- got
			return nil, nil
		}
	}
	h.srv.Register(nlm.NLM_PROG, vers, procs)
	return ch
}

func (e *env) msg(c nlm.Caller, proc uint32, args xdr.Marshaler) {
	e.t.Helper()
	if err := c.Call(e.ctx, nlm.NLM_PROG, 4, proc, args, nil); err != nil {
		e.t.Fatalf("proc %d: %v", proc, err)
	}
}

func expect(t *testing.T, ch chan captured, proc uint32, stat nlm.Nlm4Stats) captured {
	t.Helper()
	got := <-ch
	st := got.res.Stat.Stat
	if proc == nlm.NLM_TEST_RES {
		st = got.test.TestStat.Stat
	}
	if got.proc != proc || (proc != nlm.NLM_GRANTED_MSG && st != stat) {
		t.Fatalf("got %d %v, want %d %v", got.proc, st, proc, stat)
	}
	return got
}

// unlocked takes the UNLOCK_RES of an UNLOCK_MSG and the GRANTED_MSG
// it causes, which race, and returns the latter.
func unlocked(t *testing.T, ch chan captured) captured {
	t.Helper()
	var g captured
	for range 2 {
		got := <-ch
		switch {
		case got.proc == nlm.NLM_GRANTED_MSG:
			g = got
		case got.proc != nlm.NLM_UNLOCK_RES || got.res.Stat.Stat != nlm.NLM4_GRANTED:
			t.Fatalf("got %d %v", got.proc, got.res.Stat.Stat)
		}
	}
	if g.proc != nlm.NLM_GRANTED_MSG {
		t.Fatal("no GRANTED_MSG")
	}
	return g
}

func TestMessages(t *testing.T) {
	e := setup(t, nil)
	ch := capture(e.cbHost, 4)
	raw := e.dial("tcp")
	lockA := nlm.Nlm4Lock{CallerName: "alpha", Fh: e.fh, Oh: []byte("a"), Svid: 1}
	lockB := nlm.Nlm4Lock{CallerName: "beta", Fh: e.fh, Oh: []byte("b"), Svid: 2}
	cookie := nlm.Netobj("c1")

	e.msg(raw, nlm.NLMPROC4_LOCK_MSG, &nlm.Nlm4Lockargs{Cookie: cookie, Exclusive: true, Alock: lockA})
	if got := expect(t, ch, nlm.NLM_LOCK_RES, nlm.NLM4_GRANTED); string(got.res.Cookie) != "c1" {
		t.Fatalf("cookie %q", got.res.Cookie)
	}
	e.msg(raw, nlm.NLMPROC4_TEST_MSG, &nlm.Nlm4Testargs{Exclusive: true, Alock: lockB})
	if got := expect(t, ch, nlm.NLM_TEST_RES, nlm.NLM4_DENIED); string(got.test.TestStat.Holder.Oh) != "a" {
		t.Fatalf("holder %+v", got.test.TestStat.Holder)
	}

	// A refused GRANTED_MSG releases the lock; an accepted one keeps it.
	for _, answer := range []nlm.Nlm4Stats{nlm.NLM4_DENIED, nlm.NLM4_GRANTED} {
		e.msg(raw, nlm.NLMPROC4_LOCK_MSG, &nlm.Nlm4Lockargs{Block: true, Exclusive: true, Alock: lockB})
		expect(t, ch, nlm.NLM_LOCK_RES, nlm.NLM4_BLOCKED)
		e.msg(raw, nlm.NLMPROC4_UNLOCK_MSG, &nlm.Nlm4Unlockargs{Alock: lockA})
		g := unlocked(t, ch)
		if string(g.grant.Alock.Oh) != "b" {
			t.Fatalf("granted %+v", g.grant)
		}
		res := &nlm.Nlm4Res{Cookie: g.grant.Cookie, Stat: nlm.Nlm4Stat{Stat: answer}}
		// Only the host granted may answer.
		e.msg(from(t, e.server, remote), nlm.NLMPROC4_GRANTED_RES, &nlm.Nlm4Res{Cookie: g.grant.Cookie, Stat: nlm.Nlm4Stat{Stat: nlm.NLM4_DENIED}})
		e.msg(raw, nlm.NLMPROC4_GRANTED_RES, res)
		var r nlm.Nlm4Testres
		if err := raw.Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_TEST, &nlm.Nlm4Testargs{Exclusive: true, Alock: lockA}, &r); err != nil {
			t.Fatal(err)
		}
		if held := r.TestStat.Stat == nlm.NLM4_DENIED; held != (answer == nlm.NLM4_GRANTED) {
			t.Fatalf("answered %v, held %v", answer, held)
		}
		e.msg(raw, nlm.NLMPROC4_LOCK_MSG, &nlm.Nlm4Lockargs{Exclusive: true, Alock: lockA})
		want := nlm.NLM4_GRANTED
		if answer == nlm.NLM4_GRANTED {
			want = nlm.NLM4_DENIED
		}
		expect(t, ch, nlm.NLM_LOCK_RES, want)
	}
	e.msg(raw, nlm.NLMPROC4_CANCEL_MSG, &nlm.Nlm4Cancargs{Block: true, Exclusive: true, Alock: lockA})
	expect(t, ch, nlm.NLM_CANCEL_RES, nlm.NLM4_GRANTED)

	// The server, not being a client, refuses GRANTED.
	var r nlm.Nlm4Res
	if err := raw.Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_GRANTED, &nlm.Nlm4Testargs{Alock: lockA}, &r); err != nil || r.Stat.Stat != nlm.NLM4_DENIED {
		t.Fatalf("granted: %v %v", err, r.Stat.Stat)
	}
	// The _RES procedures of a client are accepted.
	for _, proc := range []uint32{nlm.NLM_TEST_RES, nlm.NLM_LOCK_RES, nlm.NLM_CANCEL_RES, nlm.NLM_UNLOCK_RES} {
		e.msg(raw, proc, nil)
	}
}

func TestGrantedEviction(t *testing.T) {
	for _, max := range []int{1, 0} {
		grantedEviction(t, max)
	}
}

// grantedEviction leaves two GRANTED_MSG unanswered, which the server
// remembers up to MaxBlocked of.
func grantedEviction(t *testing.T, max int) {
	e := setup(t, func(e *env) { e.srv.MaxBlocked = max })
	ch := capture(e.cbHost, 4)
	raw := e.dial("tcp")
	locks := []nlm.Nlm4Lock{
		{CallerName: "alpha", Fh: e.fh, Oh: []byte("a"), Svid: 1},
		{CallerName: "beta", Fh: e.fh, Oh: []byte("b"), Svid: 2},
		{CallerName: "gamma", Fh: e.fh, Oh: []byte("c"), Svid: 3},
	}
	e.msg(raw, nlm.NLMPROC4_LOCK_MSG, &nlm.Nlm4Lockargs{Exclusive: true, Alock: locks[0]})
	expect(t, ch, nlm.NLM_LOCK_RES, nlm.NLM4_GRANTED)
	var cookies []nlm.Netobj
	for i := 1; i < 3; i++ {
		e.msg(raw, nlm.NLMPROC4_LOCK_MSG, &nlm.Nlm4Lockargs{Block: true, Exclusive: true, Alock: locks[i]})
		expect(t, ch, nlm.NLM_LOCK_RES, nlm.NLM4_BLOCKED)
		e.msg(raw, nlm.NLMPROC4_UNLOCK_MSG, &nlm.Nlm4Unlockargs{Alock: locks[i-1]})
		cookies = append(cookies, unlocked(t, ch).grant.Cookie)
	}
	// Beta no longer holds the lock its refusal would release.
	e.msg(raw, nlm.NLMPROC4_GRANTED_RES, &nlm.Nlm4Res{Cookie: cookies[0], Stat: nlm.Nlm4Stat{Stat: nlm.NLM4_DENIED}})
	var r nlm.Nlm4Testres
	if err := raw.Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_TEST, &nlm.Nlm4Testargs{Exclusive: true, Alock: locks[0]}, &r); err != nil || r.TestStat.Stat != nlm.NLM4_DENIED || string(r.TestStat.Holder.Oh) != "c" {
		t.Fatalf("test: %v %+v", err, r.TestStat)
	}
	// Gamma restarts before answering.
	e.msg(raw, nlm.NLMPROC4_FREE_ALL, &nlm.Nlm4Notify{Name: "gamma", State: 3})
	if err := raw.Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_TEST, &nlm.Nlm4Testargs{Exclusive: true, Alock: locks[0]}, &r); err != nil || r.TestStat.Stat != nlm.NLM4_GRANTED {
		t.Fatalf("test after free_all: %v %+v", err, r.TestStat)
	}
}

func TestCallbackErrors(t *testing.T) {
	e := setup(t, func(e *env) { e.srv.PortmapPort = deadPort(t) })
	raw := e.dial("tcp")
	lockA := nlm.Nlm4Lock{CallerName: "alpha", Fh: e.fh, Oh: []byte("a"), Svid: 1}
	lockB := nlm.Nlm4Lock{CallerName: "beta", Fh: e.fh, Oh: []byte("b"), Svid: 2}
	if err := raw.Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_LOCK, &nlm.Nlm4Lockargs{Exclusive: true, Alock: lockA}, &nlm.Nlm4Res{}); err != nil {
		t.Fatal(err)
	}
	e.msg(raw, nlm.NLMPROC4_TEST_MSG, &nlm.Nlm4Testargs{Alock: lockB})
	if err := <-e.errs; err == nil {
		t.Fatal("no answer error")
	}
	e.msg(raw, nlm.NLMPROC4_LOCK_MSG, &nlm.Nlm4Lockargs{Block: true, Exclusive: true, Alock: lockB})
	<-e.errs
	if err := raw.Call(e.ctx, nlm.NLM_PROG, 4, nlm.NLMPROC4_UNLOCK, &nlm.Nlm4Unlockargs{Alock: lockA}, &nlm.Nlm4Res{}); err != nil {
		t.Fatal(err)
	}
	if err := <-e.errs; err == nil {
		t.Fatal("no granted_msg error")
	}

	// A client host whose lock manager is not registered, or not running.
	for _, tc := range []struct {
		name string
		reg  func(e *env)
	}{
		{"unregistered", func(e *env) { e.reg.Remove(nlm.NLM_PROG, 4, "") }},
		{"down", func(e *env) {
			e.reg.Remove(nlm.NLM_PROG, 4, "")
			e.reg.Add(rpcbind.Rpcb{RProg: nlm.NLM_PROG, RVers: 4, RNetid: "tcp", RAddr: rpcbind.FormatUaddr(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(deadPort(t))))})
		}},
	} {
		x := setup(t, nil)
		tc.reg(x)
		x.msg(x.dial("tcp"), nlm.NLMPROC4_TEST_MSG, &nlm.Nlm4Testargs{Alock: lockA})
		if err := <-x.errs; err == nil {
			t.Fatalf("%s: no error", tc.name)
		}
	}

	// Defaults, and a caller without an IP address.
	d := setup(t, func(e *env) { e.srv.PortmapPort = 0 })
	d.msg(from(t, d.server, nil), nlm.NLMPROC4_TEST_MSG, &nlm.Nlm4Testargs{Alock: lockA})
	if err := <-d.errs; err == nil {
		t.Fatal("no error for a caller without address")
	}
}

// TestCallbackShared: a host both serving locks and taking them gets its
// GRANTED callbacks through the server.
func TestCallbackShared(t *testing.T) {
	e := setup(t, func(e *env) { e.srv.Callback = e.cb })
	e.reg.Remove(nlm.NLM_PROG, 4, "")
	e.server.advertise(e.reg, nlm.NLM_PROG, 4)
	a, b := e.client("alpha", 4, "tcp"), e.client("beta", 4, "tcp")
	la := lockOf(e.fh, "a", 1, 0, 0)
	if err := a.Lock(e.ctx, la, nil); err != nil {
		t.Fatal(err)
	}
	done := blockOn(t, e.ctx, b, lockOf(e.fh, "b", 2, 0, 0))
	if err := a.Unlock(e.ctx, la); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// GRANTED_MSG is answered with GRANTED_RES.
	raw := e.dial("tcp")
	e.msg(raw, nlm.NLMPROC4_GRANTED_MSG, &nlm.Nlm4Testargs{Alock: nlm.Nlm4Lock{Fh: e.fh}})
}

func TestGarbage(t *testing.T) {
	e := setup(t, nil)
	raw := e.dial("tcp")
	cb, err := rpc.Dial(e.ctx, "tcp", e.cbHost.addr("tcp"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	procs := []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15}
	for _, vers := range []uint32{1, 3, 4} {
		ps := procs
		if vers != 1 {
			ps = append(ps, 20, 21, 22, 23)
		}
		if vers == 4 {
			ps = append(ps, 16)
		}
		for _, proc := range ps {
			var ae *rpc.AcceptError
			if err := raw.Call(e.ctx, nlm.NLM_PROG, vers, proc, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
				t.Fatalf("v%d proc %d: %v", vers, proc, err)
			}
		}
		for _, proc := range []uint32{5, 10} {
			var ae *rpc.AcceptError
			if err := cb.Call(e.ctx, nlm.NLM_PROG, vers, proc, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
				t.Fatalf("callback v%d proc %d: %v", vers, proc, err)
			}
		}
	}
}

type failCaller struct{}

func (failCaller) Call(context.Context, uint32, uint32, uint32, xdr.Marshaler, xdr.Unmarshaler) error {
	return errors.New("down")
}

func TestClientErrors(t *testing.T) {
	ctx := context.Background()
	c := &nlm.Client{C: failCaller{}, Callback: &nlm.CallbackServer{}}
	l := lockOf([]byte("fh"), "a", 1, 0, 0)
	if _, err := c.Test(ctx, l); err == nil {
		t.Fatal("test")
	}
	if err := c.Lock(ctx, l, &nlm.LockOptions{Block: true}); err == nil {
		t.Fatal("lock")
	}
	if err := c.Cancel(ctx, l); err == nil {
		t.Fatal("cancel")
	}
	if err := c.Unlock(ctx, l); err == nil {
		t.Fatal("unlock")
	}
	if err := c.Share(ctx, &nlm.Share{}, false); err == nil {
		t.Fatal("share")
	}
	if err := c.FreeAll(ctx, 1); err == nil {
		t.Fatal("free_all")
	}
	if err := (&nlm.StatusError{Stat: nlm.NLM4_FBIG}); err.Error() != "nlm: NLM4_FBIG" || errors.Is(err, nlm.ErrDenied) {
		t.Fatalf("status error %q", err)
	}
}

func TestUnmonitored(t *testing.T) {
	e := setup(t, func(e *env) { e.srv.Status = nil })
	if err := e.client("alpha", 4, "tcp").Lock(e.ctx, lockOf(e.fh, "a", 1, 0, 0), nil); err != nil || e.monitored("alpha") {
		t.Fatalf("lock: %v %v", err, e.status.Monitored())
	}
}

// TestBadReplies: results that do not decode.
func TestBadReplies(t *testing.T) {
	h := newHost(t)
	empty := func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) { return nil, nil }
	for _, vers := range []uint32{1, 3} {
		h.srv.Register(nlm.NLM_PROG, vers, map[uint32]rpc.Procedure{nlm.NLM_TEST: empty, nlm.NLM_SHARE: empty})
	}
	ctx := context.Background()
	for _, vers := range []uint32{1, 3} {
		cl, err := rpc.Dial(ctx, "tcp", h.addr("tcp"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		c := &nlm.Client{C: cl, Vers: vers}
		if _, err := c.Test(ctx, lockOf([]byte("fh"), "a", 1, 0, 0)); !errors.Is(err, rpc.ErrBadReply) {
			t.Fatalf("v%d test: %v", vers, err)
		}
		if vers == 3 {
			if err := c.Share(ctx, &nlm.Share{}, false); !errors.Is(err, rpc.ErrBadReply) {
				t.Fatalf("share: %v", err)
			}
		}
	}
}

func TestClose(t *testing.T) {
	if err := (&nlm.Server{}).Close(); err != nil {
		t.Fatal(err)
	}
	e := setup(t, nil)
	if err := e.client("alpha", 4, "tcp").Lock(e.ctx, lockOf(e.fh, "a", 1, 0, 0), nil); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Close(); err != nil || e.monitored("alpha") {
		t.Fatalf("close: %v %v", err, e.status.Monitored())
	}
}
