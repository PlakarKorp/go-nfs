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

package nfs4_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// proxy serves NFSv4 by forwarding each COMPOUND to a real server, so a
// test can fail operations or rewrite requests and replies on the way:
// the server misbehaviours a client must survive.
type proxy struct {
	port  int // the proxy's
	back  int // the real server's
	lease time.Duration
	clock *clock
	rpc   *rpc.Client

	mu     sync.Mutex
	faults []*fault
	pre    func(args *nfs4.COMPOUND4args)
	post   func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res)
}

// fault fails the next n compounds holding op at op, without running op
// or what follows it. only, when set, restricts it to compounds of these
// operations, SEQUENCE aside; when, to the op arguments it accepts.
type fault struct {
	op   nfs4.NfsOpnum4
	st   nfs4.Nfsstat4
	n    int
	only []nfs4.NfsOpnum4
	when func(*nfs4.NfsArgop4) bool
}

// Compound shapes the client sends.
var (
	getattrOps = []nfs4.NfsOpnum4{nfs4.OP_PUTFH, nfs4.OP_GETATTR}
	lookupOps  = []nfs4.NfsOpnum4{nfs4.OP_PUTFH, nfs4.OP_LOOKUP, nfs4.OP_GETFH, nfs4.OP_GETATTR}
)

func newProxy(t *testing.T, srv *nfs4.Server) *proxy {
	t.Helper()
	return newProxyOf(t, srv, memTab())
}

// newProxyOf is newProxy in front of a server of tab.
func newProxyOf(t *testing.T, srv *nfs4.Server, tab *export.Table) *proxy {
	t.Helper()
	p := &proxy{clock: &clock{}}
	if srv.Now == nil {
		srv.Now = p.clock.now
	}
	p.back, _ = serveTab(t, srv, tab, "127.0.0.1:0")
	p.lease = srv.Lease
	c, err := rpc.Dial(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.back)), &rpc.DialOptions{Auth: nfs4.DefaultAuth()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	p.rpc = c
	s := rpc.NewServer()
	s.Register(nfs4.NFS4_PROGRAM, nfs4.NFS_V4, map[uint32]rpc.Procedure{nfs4.NFSPROC4_COMPOUND: p.compound})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	t.Cleanup(func() {
		_ = s.Close()
		<-done
	})
	p.port = l.Addr().(*net.TCPAddr).Port
	return p
}

// fail adds a fault.
func (p *proxy) fail(f *fault) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.faults = append(p.faults, f)
}

func (p *proxy) hooks(pre func(*nfs4.COMPOUND4args), post func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pre, p.post = pre, post
}

func (p *proxy) mount(t *testing.T, o nfs4.Options) *nfs4.FS {
	t.Helper()
	o.Port = p.port
	ctx := context.Background()
	f, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return f
}

// direct mounts the real server, bypassing the proxy.
func (p *proxy) direct(t *testing.T) *nfs4.FS {
	t.Helper()
	return mount(t, target{host: "127.0.0.1", port: p.back, export: "/mem"}, 0)
}

// expire ends the leases of the server's clients: a new client sweeps
// them once the clock is past them.
func (p *proxy) expire(t *testing.T) {
	t.Helper()
	p.clock.advance(2 * p.lease)
	p.direct(t)
}

func opsOf(args *nfs4.COMPOUND4args) []nfs4.NfsOpnum4 {
	var out []nfs4.NfsOpnum4
	for _, op := range args.Argarray {
		if op.Argop != nfs4.OP_SEQUENCE {
			out = append(out, op.Argop)
		}
	}
	return out
}

// match returns the fault applying to args and the index of its op.
// Called with p.mu.
func (p *proxy) match(args *nfs4.COMPOUND4args) (*fault, int) {
	for _, f := range p.faults {
		if f.n == 0 || (f.only != nil && !slices.Equal(opsOf(args), f.only)) {
			continue
		}
		for i := range args.Argarray {
			op := &args.Argarray[i]
			if op.Argop == f.op && (f.when == nil || f.when(op)) {
				f.n--
				return f, i
			}
		}
	}
	return nil, 0
}

func (p *proxy) compound(ctx context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args := &nfs4.COMPOUND4args{}
	if err := args.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	p.mu.Lock()
	pre, post := p.pre, p.post
	f, at := p.match(args)
	p.mu.Unlock()
	if pre != nil {
		pre(args)
	}
	if f == nil {
		res, err := p.forward(ctx, args)
		if err != nil {
			return nil, err
		}
		if post != nil {
			post(args, res)
		}
		return res, nil
	}
	ops := args.Argarray
	res := &nfs4.COMPOUND4res{Tag: args.Tag}
	if at > 0 {
		args.Argarray = ops[:at]
		r, err := p.forward(ctx, args)
		if err != nil || r.Status != nfs4.NFS4_OK {
			return r, err
		}
		res = r
	}
	r, err := errRes(ops[at].Argop, f.st)
	if err != nil {
		return nil, err
	}
	res.Status, res.Resarray = f.st, append(res.Resarray, r)
	return res, nil
}

func (p *proxy) forward(ctx context.Context, args *nfs4.COMPOUND4args) (*nfs4.COMPOUND4res, error) {
	res := &nfs4.COMPOUND4res{}
	if err := p.rpc.Call(ctx, nfs4.NFS4_PROGRAM, nfs4.NFS_V4, nfs4.NFSPROC4_COMPOUND, args, res); err != nil {
		return nil, fmt.Errorf("forward: %w", err)
	}
	return res, nil
}

// errRes returns the result of op failing with st, a status whose result
// has no body.
func errRes(op nfs4.NfsOpnum4, st nfs4.Nfsstat4) (nfs4.NfsResop4, error) {
	var e xdr.Encoder
	var r nfs4.NfsResop4
	if err := e.PutUint32(uint32(op)); err != nil {
		return r, err
	}
	if err := e.PutUint32(uint32(st)); err != nil {
		return r, err
	}
	if op == nfs4.OP_LAYOUTGET && st == nfs4.NFS4ERR_LAYOUTTRYLATER {
		// logr_will_signal_layout_avail.
		if err := e.PutUint32(0); err != nil {
			return r, err
		}
	}
	if op == nfs4.OP_SETATTR {
		// Its attrsset bitmap is there whatever the status: empty.
		if err := e.PutUint32(0); err != nil {
			return r, err
		}
	}
	return r, xdr.Unmarshal(e.Bytes(), &r)
}

// junk makes the attributes of a GETATTR result undecodable.
func junk(r *nfs4.NfsResop4) {
	if r.Opgetattr != nil && r.Opgetattr.Resok4 != nil {
		a := &r.Opgetattr.Resok4.ObjAttributes
		a.AttrVals = append(a.AttrVals, 0, 0, 0, 0)
	}
}

func isOps(args *nfs4.COMPOUND4args, want []nfs4.NfsOpnum4) bool {
	return slices.Equal(opsOf(args), want)
}

func TestDefaultAuth(t *testing.T) {
	a := nfs4.DefaultAuth()
	host, _ := os.Hostname()
	if a.MachineName != host || a.UID != uint32(os.Getuid()) || a.GID != uint32(os.Getgid()) {
		t.Fatalf("%+v", a)
	}
	gids, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	// RFC 5531 caps AUTH_SYS at 16 groups: the first ones are kept.
	want := []uint32{}
	for _, g := range gids[:min(len(gids), 16)] {
		want = append(want, uint32(g))
	}
	if !slices.Equal(append([]uint32{}, a.GIDs...), want) {
		t.Fatalf("gids %v, want %v", a.GIDs, want)
	}
	if _, err := a.NewCall(); err != nil {
		t.Fatalf("credential does not encode: %v", err)
	}
}

// TestDialDefaults dials with no options: the context ends it before
// the default port is reached.
func TestDialDefaults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := nfs4.Dial(ctx, "127.0.0.1", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

// TestDialFailures fails each step of establishing a client ID and a
// session: Dial reports it, except a RECLAIM_COMPLETE already done.
func TestDialFailures(t *testing.T) {
	leaseGetattr := func(op *nfs4.NfsArgop4) bool { return op.Opgetattr.AttrRequest.Has(nfs4.FATTR4_LEASE_TIME) }
	for _, tc := range []struct {
		name  string
		minor uint32
		f     *fault
		junk  bool
		want  nfs4.Nfsstat4
	}{
		{name: "4.0 SETCLIENTID", minor: nfs4.MinorV40, f: &fault{op: nfs4.OP_SETCLIENTID}},
		{name: "4.0 SETCLIENTID_CONFIRM", minor: nfs4.MinorV40, f: &fault{op: nfs4.OP_SETCLIENTID_CONFIRM}},
		{name: "4.0 lease", minor: nfs4.MinorV40, f: &fault{op: nfs4.OP_GETATTR, when: leaseGetattr}},
		{name: "4.0 lease undecodable", minor: nfs4.MinorV40, junk: true},
		{name: "4.2 EXCHANGE_ID", f: &fault{op: nfs4.OP_EXCHANGE_ID}},
		{name: "4.2 CREATE_SESSION", f: &fault{op: nfs4.OP_CREATE_SESSION}},
		{name: "4.2 RECLAIM_COMPLETE", f: &fault{op: nfs4.OP_RECLAIM_COMPLETE}},
		{name: "4.2 RECLAIM_COMPLETE done", f: &fault{op: nfs4.OP_RECLAIM_COMPLETE, st: nfs4.NFS4ERR_COMPLETE_ALREADY}, want: nfs4.NFS4_OK},
		{name: "4.2 lease", f: &fault{op: nfs4.OP_GETATTR, when: leaseGetattr}},
		{name: "4.2 lease undecodable", junk: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			want := tc.want
			if tc.f != nil {
				tc.f.n = 1
				if tc.f.st == 0 {
					tc.f.st, want = nfs4.NFS4ERR_SERVERFAULT, nfs4.NFS4ERR_SERVERFAULT
				}
				p.fail(tc.f)
			}
			if tc.junk {
				p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
					for i := range args.Argarray {
						if args.Argarray[i].Argop == nfs4.OP_GETATTR && leaseGetattr(&args.Argarray[i]) {
							junk(&res.Resarray[i])
						}
					}
				})
			}
			c, err := nfs4.Dial(context.Background(), "127.0.0.1", &nfs4.Options{Port: p.port, Minor: tc.minor})
			if tc.junk {
				if err == nil || nfs4.StatusOf(err) != nfs4.NFS4_OK {
					t.Fatalf("undecodable lease: %v", err)
				}
				return
			}
			if got := nfs4.StatusOf(err); got != want || (err == nil) != (want == nfs4.NFS4_OK) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if err == nil {
				if err := c.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestSession(t *testing.T) {
	port := serve(t, &nfs4.Server{})
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			f := mount(t, target{host: "127.0.0.1", port: port, export: "/mem"}, m.minor)
			if s := f.Client.Session(); (s == nfs4.Sessionid4{}) != (m.want == 0) {
				t.Fatalf("session %x in %s", s, m.name)
			}
		})
	}
}

// TestSessionRecovery loses the session under a call: the client makes
// a new one, with a new client ID if the server forgot it, and runs the
// call again (RFC 8881 2.10.13).
func TestSessionRecovery(t *testing.T) {
	ctx := context.Background()
	badSession := &fault{op: nfs4.OP_SEQUENCE, st: nfs4.NFS4ERR_BADSESSION, n: 1, only: getattrOps}
	for _, tc := range []struct {
		name    string
		expire  bool
		faults  []fault
		want    nfs4.Nfsstat4
		newID   bool
		reclaim int32 // RECLAIM_COMPLETEs sent while recovering
	}{
		{name: "spurious BADSESSION", faults: []fault{*badSession}},
		{name: "BADSESSION again", faults: []fault{{op: nfs4.OP_SEQUENCE, st: nfs4.NFS4ERR_BADSESSION, n: 2, only: getattrOps}}, want: nfs4.NFS4ERR_BADSESSION},
		{name: "EXCHANGE_ID fails", faults: []fault{*badSession, {op: nfs4.OP_EXCHANGE_ID, st: nfs4.NFS4ERR_SERVERFAULT, n: 1}}, want: nfs4.NFS4ERR_SERVERFAULT},
		{name: "CREATE_SESSION fails", faults: []fault{*badSession, {op: nfs4.OP_CREATE_SESSION, st: nfs4.NFS4ERR_SERVERFAULT, n: 1}}, want: nfs4.NFS4ERR_SERVERFAULT},
		{name: "client expired", expire: true, newID: true, reclaim: 1},
		{name: "client expired, reclaim done", expire: true, newID: true, reclaim: 1,
			faults: []fault{{op: nfs4.OP_RECLAIM_COMPLETE, st: nfs4.NFS4ERR_COMPLETE_ALREADY, n: 1}}},
		{name: "client expired, reclaim fails", expire: true, reclaim: 1,
			faults: []fault{{op: nfs4.OP_RECLAIM_COMPLETE, st: nfs4.NFS4ERR_SERVERFAULT, n: 1}}, want: nfs4.NFS4ERR_SERVERFAULT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			f := p.mount(t, nfs4.Options{})
			sess, id := f.Client.Session(), f.Client.ClientID()
			var reclaims atomic.Int32
			p.hooks(func(args *nfs4.COMPOUND4args) {
				if isOps(args, []nfs4.NfsOpnum4{nfs4.OP_RECLAIM_COMPLETE}) {
					reclaims.Add(1)
				}
			}, nil)
			if tc.expire {
				p.expire(t)
			}
			for i := range tc.faults {
				p.fail(&tc.faults[i])
			}
			_, err := f.Stat(ctx, "")
			if got := nfs4.StatusOf(err); got != tc.want || (err == nil) != (tc.want == nfs4.NFS4_OK) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if got := reclaims.Load(); got != tc.reclaim {
				t.Errorf("%d RECLAIM_COMPLETEs, want %d", got, tc.reclaim)
			}
			if err != nil {
				return
			}
			if f.Client.Session() == sess {
				t.Error("session kept")
			}
			if (f.Client.ClientID() != id) != tc.newID {
				t.Errorf("client ID %x, was %x", f.Client.ClientID(), id)
			}
		})
	}
}

// TestClientIDRecovery40 loses the 4.0 client ID under an open file:
// re-establishing it can fail too.
func TestClientIDRecovery40(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{Minor: nfs4.MinorV40})
	file, err := f.Create(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	p.expire(t)
	p.fail(&fault{op: nfs4.OP_SETCLIENTID, st: nfs4.NFS4ERR_SERVERFAULT, n: 1})
	if _, err := file.WriteAt([]byte("x"), 0); nfs4.StatusOf(err) != nfs4.NFS4ERR_SERVERFAULT {
		t.Fatalf("got %v", err)
	}
	if _, err := file.WriteAt([]byte("x"), 0); err != nil {
		t.Fatalf("second try: %v", err)
	}
}

// TestRenewer lets the lease expire under an idle client: its renewer
// finds out and establishes a client ID once (RFC 7530 9.6.3, RFC 8881
// 8.4.2).
func TestRenewer(t *testing.T) {
	for _, m := range minors[:2] {
		t.Run(m.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{Lease: time.Second})
			gate := make(chan struct{})
			var open sync.Once
			t.Cleanup(func() { open.Do(func() { close(gate) }) })
			var establish atomic.Int32
			var failed atomic.Bool
			recovered := make(chan struct{})
			var once sync.Once
			lone := func(args *nfs4.COMPOUND4args) bool {
				return len(args.Argarray) == 1 && (args.Argarray[0].Argop == nfs4.OP_RENEW || args.Argarray[0].Argop == nfs4.OP_SEQUENCE)
			}
			p.hooks(func(args *nfs4.COMPOUND4args) {
				switch {
				case lone(args):
					<-gate
				case args.Argarray[0].Argop == nfs4.OP_SETCLIENTID || args.Argarray[0].Argop == nfs4.OP_EXCHANGE_ID:
					establish.Add(1)
				}
			}, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
				switch {
				case !lone(args):
				case res.Status != nfs4.NFS4_OK:
					failed.Store(true)
				case failed.Load():
					once.Do(func() { close(recovered) })
				}
			})
			f := p.mount(t, nfs4.Options{Minor: m.minor})
			id := f.Client.ClientID()
			p.expire(t)
			open.Do(func() { close(gate) })
			select {
			case <-recovered:
			case <-time.After(10 * time.Second):
				t.Fatal("the renewer did not recover")
			}
			if n := establish.Load(); n != 2 {
				t.Errorf("%d client IDs established, want 2", n)
			}
			if f.Client.ClientID() == id {
				t.Error("client ID kept")
			}
			if _, err := f.Stat(context.Background(), ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestBackoff answers DELAY and GRACE: the client waits and retries
// (RFC 7530 13.1.1.3).
func TestBackoff(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			f := p.mount(t, nfs4.Options{Minor: m.minor})
			var tries atomic.Int32
			p.hooks(func(args *nfs4.COMPOUND4args) {
				if isOps(args, getattrOps) {
					tries.Add(1)
				}
			}, nil)
			p.fail(&fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_DELAY, n: 2, only: getattrOps})
			p.fail(&fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_GRACE, n: 1, only: getattrOps})
			if _, err := f.Stat(context.Background(), ""); err != nil {
				t.Fatal(err)
			}
			if n := tries.Load(); n != 4 {
				t.Fatalf("%d tries, want 4", n)
			}
		})
	}
}

// TestBackoffCancel keeps answering DELAY: the client gives up when its
// context ends.
func TestBackoffCancel(t *testing.T) {
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var tries atomic.Int32
	p.hooks(func(args *nfs4.COMPOUND4args) {
		// The fifth wait is 160ms: cancel inside it.
		if isOps(args, getattrOps) && tries.Add(1) == 5 {
			time.AfterFunc(40*time.Millisecond, cancel)
		}
	}, nil)
	p.fail(&fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_DELAY, n: 1 << 30, only: getattrOps})
	_, err := f.Stat(ctx, "")
	if nfs4.StatusOf(err) != nfs4.NFS4ERR_DELAY && !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

// TestSlots: the client uses the slots the server grants, no more than
// it asked for, and waits for a free one.
func TestSlots(t *testing.T) {
	ctx := context.Background()
	grant := func(n nfs4.Count4) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
		return func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
			for _, r := range res.Resarray {
				if r.Resop == nfs4.OP_CREATE_SESSION && r.OpcreateSession.CsrResok4 != nil {
					r.OpcreateSession.CsrResok4.CsrForeChanAttrs.CaMaxrequests = n
				}
			}
		}
	}
	t.Run("more than asked", func(t *testing.T) {
		p := newProxy(t, &nfs4.Server{})
		var high atomic.Uint32
		p.hooks(func(args *nfs4.COMPOUND4args) {
			if s := args.Argarray[0].Opsequence; s != nil {
				high.Store(max(high.Load(), uint32(s.SaHighestSlotid)))
			}
		}, grant(1<<20))
		f := p.mount(t, nfs4.Options{})
		if _, err := f.Stat(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if h := high.Load(); h >= 16 {
			t.Fatalf("highest slot %d", h)
		}
	})
	t.Run("wait for a slot", func(t *testing.T) {
		p := newProxy(t, &nfs4.Server{})
		entered, release := make(chan struct{}), make(chan struct{})
		p.hooks(func(args *nfs4.COMPOUND4args) {
			for _, op := range args.Argarray {
				if op.Argop == nfs4.OP_LOOKUP && string(op.Oplookup.Objname) == "hold" {
					close(entered)
					<-release
				}
			}
		}, grant(1))
		f := p.mount(t, nfs4.Options{})
		held := make(chan error, 1)
		go func() {
			_, err := f.Stat(ctx, "hold")
			held <- err
		}()
		<-entered
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := f.Stat(cctx, ""); !errors.Is(err, context.Canceled) {
			t.Errorf("waiting for the only slot: %v", err)
		}
		close(release)
		if err := <-held; !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("held call: %v", err)
		}
	})
}

// TestMalformedReplies: a reply whose results do not match the request
// is an error, not a crash.
func TestMalformedReplies(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(res *nfs4.COMPOUND4res)
	}{
		{"missing result", func(res *nfs4.COMPOUND4res) { res.Resarray = res.Resarray[:len(res.Resarray)-1] }},
		{"extra result", func(res *nfs4.COMPOUND4res) { res.Resarray = append(res.Resarray, res.Resarray[len(res.Resarray)-1]) }},
		{"other operation", func(res *nfs4.COMPOUND4res) {
			res.Resarray[len(res.Resarray)-1] = nfs4.NfsResop4{Resop: nfs4.OP_GETFH, Opgetfh: &nfs4.GETFH4res{Resok4: &nfs4.GETFH4resok{}}}
		}},
		{"failed result", func(res *nfs4.COMPOUND4res) {
			r, _ := errRes(nfs4.OP_GETATTR, nfs4.NFS4ERR_IO)
			res.Resarray[len(res.Resarray)-1] = r
		}},
		{"failed early", func(res *nfs4.COMPOUND4res) {
			r, _ := errRes(nfs4.OP_PUTFH, nfs4.NFS4ERR_IO)
			res.Resarray[len(res.Resarray)-2] = r
		}},
		{"status of no result", func(res *nfs4.COMPOUND4res) { res.Status = nfs4.NFS4ERR_IO }},
	} {
		for _, m := range []struct {
			name  string
			minor uint32
		}{{"4.0", nfs4.MinorV40}, {"4.2", 0}} {
			t.Run(tc.name+"/"+m.name, func(t *testing.T) {
				p := newProxy(t, &nfs4.Server{})
				f := p.mount(t, nfs4.Options{Minor: m.minor})
				p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
					if isOps(args, getattrOps) {
						tc.edit(res)
					}
				})
				if _, err := f.Stat(ctx, ""); !errors.Is(err, rpc.ErrBadReply) {
					t.Fatalf("got %v", err)
				}
			})
		}
	}
}

// TestLostState loses the open state of a file with the client's lease:
// the file is reopened, unless it held locks, which are gone too and
// must be reported (RFC 7530 9.6.2), or it can no longer be opened.
func TestLostState(t *testing.T) {
	ctx := context.Background()
	for _, m := range minors {
		for _, tc := range []struct {
			name   string
			lock   bool
			remove bool
			reopen nfs4.Nfsstat4 // the status of the OPEN reopening
		}{
			{"reopen", false, false, 0},
			{"locks lost", true, false, 0},
			{"removed", false, true, 0},
			{"reopen fails", false, false, nfs4.NFS4ERR_ACCESS},
		} {
			t.Run(m.name+"/"+tc.name, func(t *testing.T) {
				p := newProxy(t, &nfs4.Server{})
				f := p.mount(t, nfs4.Options{Minor: m.minor})
				file, err := f.OpenFile(ctx, "f", os.O_RDWR|os.O_CREATE, 0o644)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = file.Close() }()
				if tc.lock {
					if err := file.Lock(ctx, 0, 1, true, false); err != nil {
						t.Fatal(err)
					}
				}
				p.expire(t)
				if tc.remove {
					if err := p.direct(t).Remove(ctx, "f"); err != nil {
						t.Fatal(err)
					}
				}
				if tc.reopen != 0 {
					p.fail(&fault{op: nfs4.OP_OPEN, st: tc.reopen, n: 1})
				}
				_, err = file.WriteAt([]byte("data"), 0)
				switch {
				case tc.reopen != 0:
					if nfs4.StatusOf(err) != tc.reopen {
						t.Fatalf("got %v, want %v", err, tc.reopen)
					}
					return
				case tc.remove:
					if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ESTALE) {
						t.Fatalf("write to a removed file: %v", err)
					}
					return
				case tc.lock:
					if st := nfs4.StatusOf(err); st != nfs4.NFS4ERR_EXPIRED && st != nfs4.NFS4ERR_BAD_STATEID {
						t.Fatalf("write with lost locks: %v", err)
					}
					// Reported once, the file goes on without them.
					if _, err := file.WriteAt([]byte("data"), 0); err != nil {
						t.Fatal(err)
					}
				case err != nil:
					t.Fatal(err)
				}
				if b, err := f.ReadFile(ctx, "f"); err != nil || string(b) != "data" {
					t.Fatalf("%q %v", b, err)
				}
			})
		}
	}
}

// TestFileFaults fails the operation under each File method: the error
// reaches the caller as a *fs.PathError carrying the status.
func TestFileFaults(t *testing.T) {
	ctx := context.Background()
	type env struct {
		f    *nfs4.FS
		file *nfs4.File
	}
	for _, tc := range []struct {
		name  string
		flag  int
		only  string // minor version restriction, "4.0" or "4.1+"
		f     fault
		setup func(e env) error
		run   func(e env) error
	}{
		{name: "read", flag: os.O_RDWR, f: fault{op: nfs4.OP_READ, st: nfs4.NFS4ERR_IO},
			run: func(e env) error { _, err := e.file.ReadAt(make([]byte, 4), 0); return err }},
		{name: "write", flag: os.O_RDWR, f: fault{op: nfs4.OP_WRITE, st: nfs4.NFS4ERR_NOSPC},
			run: func(e env) error {
				n, err := e.file.WriteAt([]byte("data"), 0)
				if n != 0 {
					return fmt.Errorf("wrote %d", n)
				}
				return err
			}},
		{name: "append", flag: os.O_WRONLY | os.O_APPEND, f: fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, only: getattrOps},
			run: func(e env) error { _, err := e.file.Write([]byte("x")); return err }},
		{name: "seek end", flag: os.O_RDWR, f: fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, only: getattrOps},
			run: func(e env) error { _, err := e.file.Seek(0, io.SeekEnd); return err }},
		{name: "stat", flag: os.O_RDWR, f: fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, only: getattrOps},
			run: func(e env) error { _, err := e.file.Stat(); return err }},
		{name: "truncate", flag: os.O_RDWR, f: fault{op: nfs4.OP_SETATTR, st: nfs4.NFS4ERR_IO},
			run: func(e env) error { return e.file.Truncate(1) }},
		{name: "close", flag: os.O_RDWR, f: fault{op: nfs4.OP_CLOSE, st: nfs4.NFS4ERR_IO},
			run: func(e env) error { return e.file.Close() }},
		{name: "read_plus", flag: os.O_RDWR, only: "4.1+", f: fault{op: nfs4.OP_READ_PLUS, st: nfs4.NFS4ERR_IO},
			run: func(e env) error { _, _, err := e.file.ReadPlus(0, 4); return err }},
		{name: "unlock", flag: os.O_RDWR, f: fault{op: nfs4.OP_LOCKU, st: nfs4.NFS4ERR_IO},
			setup: func(e env) error { return e.file.Lock(ctx, 0, 1, true, false) },
			run:   func(e env) error { return e.file.Unlock(ctx, 0, 1) }},
		{name: "unlock on close", flag: os.O_RDWR, f: fault{op: nfs4.OP_LOCKU, st: nfs4.NFS4ERR_IO},
			setup: func(e env) error { return e.file.Lock(ctx, 0, 1, true, false) },
			run:   func(e env) error { return e.file.Close() }},
		// A status out of place is an error, not a conflict to decode.
		{name: "lock denied out of place", flag: os.O_RDWR, f: fault{op: nfs4.OP_PUTFH, st: nfs4.NFS4ERR_DENIED, only: []nfs4.NfsOpnum4{nfs4.OP_PUTFH, nfs4.OP_LOCK}},
			run: func(e env) error { return e.file.Lock(ctx, 0, 1, true, false) }},
		{name: "testlock denied out of place", flag: os.O_RDWR, f: fault{op: nfs4.OP_PUTFH, st: nfs4.NFS4ERR_DENIED, only: []nfs4.NfsOpnum4{nfs4.OP_PUTFH, nfs4.OP_LOCKT}},
			run: func(e env) error { _, err := e.file.TestLock(ctx, 0, 1, true); return err }},
		{name: "open", f: fault{op: nfs4.OP_OPEN, st: nfs4.NFS4ERR_ACCESS},
			run: func(e env) error { _, err := e.f.OpenFile(ctx, "f", os.O_RDWR, 0); return err }},
		{name: "open truncating", f: fault{op: nfs4.OP_SETATTR, st: nfs4.NFS4ERR_IO},
			run: func(e env) error { _, err := e.f.OpenFile(ctx, "f", os.O_RDWR|os.O_TRUNC, 0); return err }},
		{name: "open exclusive", only: "4.0", f: fault{op: nfs4.OP_SETATTR, st: nfs4.NFS4ERR_IO},
			run: func(e env) error {
				_, err := e.f.OpenFile(ctx, "g", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
				return err
			}},
		{name: "open confirm", only: "4.0", f: fault{op: nfs4.OP_OPEN_CONFIRM, st: nfs4.NFS4ERR_IO},
			run: func(e env) error { _, err := e.f.OpenFile(ctx, "f", os.O_RDWR, 0); return err }},
		{name: "readdir", f: fault{op: nfs4.OP_READDIR, st: nfs4.NFS4ERR_IO},
			run: func(e env) error {
				d, err := e.f.Open(ctx, "")
				if err != nil {
					return err
				}
				defer func() { _ = d.Close() }()
				_, err = d.ReadDir(-1)
				return err
			}},
		{name: "readfile", f: fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, only: getattrOps},
			run: func(e env) error { _, err := e.f.ReadFile(ctx, "f"); return err }},
	} {
		for _, m := range []struct {
			name  string
			minor uint32
		}{{"4.0", nfs4.MinorV40}, {"4.2", 0}} {
			if tc.only == "4.0" && m.name != "4.0" || tc.only == "4.1+" && m.name == "4.0" {
				continue
			}
			t.Run(tc.name+"/"+m.name, func(t *testing.T) {
				p := newProxy(t, &nfs4.Server{})
				e := env{f: p.mount(t, nfs4.Options{Minor: m.minor})}
				if err := e.f.WriteFile(ctx, "f", []byte("data"), 0o644); err != nil {
					t.Fatal(err)
				}
				if tc.flag != 0 {
					file, err := e.f.OpenFile(ctx, "f", tc.flag, 0)
					if err != nil {
						t.Fatal(err)
					}
					e.file = file
					defer func() { _ = file.Close() }()
				}
				if tc.setup != nil {
					if err := tc.setup(e); err != nil {
						t.Fatal(err)
					}
				}
				f := tc.f
				f.n = 1
				p.fail(&f)
				err := tc.run(e)
				var pe *fs.PathError
				if nfs4.StatusOf(err) != f.st || !errors.As(err, &pe) {
					t.Fatalf("got %v, want %v", err, f.st)
				}
			})
		}
	}
}

// TestSeqidOnError: a 4.0 lock owner's seqid does not move on a
// stateid error (RFC 7530 9.1.7): the next LOCKU is in sequence.
func TestSeqidOnError(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{Minor: nfs4.MinorV40})
	file, err := f.Create(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := file.Lock(ctx, 0, 10, true, false); err != nil {
		t.Fatal(err)
	}
	for _, st := range []nfs4.Nfsstat4{nfs4.NFS4ERR_BAD_STATEID, nfs4.NFS4ERR_STALE_STATEID, nfs4.NFS4ERR_BAD_SEQID,
		nfs4.NFS4ERR_BADXDR, nfs4.NFS4ERR_RESOURCE, nfs4.NFS4ERR_NOFILEHANDLE, nfs4.NFS4ERR_MOVED} {
		p.fail(&fault{op: nfs4.OP_LOCKU, st: st, n: 1})
		if err := file.Unlock(ctx, 0, 1); nfs4.StatusOf(err) != st {
			t.Fatalf("%v: %v", st, err)
		}
	}
	if err := file.Unlock(ctx, 0, 1); err != nil {
		t.Fatalf("seqid out of step: %v", err)
	}
}

// TestFreeLockState: Close does not report a lock state the server
// already dropped.
func TestFreeLockState(t *testing.T) {
	ctx := context.Background()
	for _, m := range []struct {
		name  string
		minor uint32
		op    nfs4.NfsOpnum4
	}{{"4.0", nfs4.MinorV40, nfs4.OP_RELEASE_LOCKOWNER}, {"4.2", 0, nfs4.OP_FREE_STATEID}} {
		t.Run(m.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			f := p.mount(t, nfs4.Options{Minor: m.minor})
			file, err := f.Create(ctx, "f")
			if err != nil {
				t.Fatal(err)
			}
			if err := file.Lock(ctx, 0, 0, true, false); err != nil {
				t.Fatal(err)
			}
			p.fail(&fault{op: m.op, st: nfs4.NFS4ERR_BAD_STATEID, n: 1})
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFileArgs(t *testing.T) {
	ctx := context.Background()
	f := mount(t, target{host: "127.0.0.1", port: serve(t, &nfs4.Server{}), export: "/mem"}, 0)
	if err := f.MkdirAll(ctx, "d", 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenFile(ctx, "d/f", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	dir, err := f.Open(ctx, "d")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if file.Name() != "d/f" || !bytes.Equal(file.Handle(), mustLookup(t, f, "d/f")) {
		t.Fatalf("name %q handle %x", file.Name(), file.Handle())
	}
	if fi, err := file.Stat(); err != nil || fi.Name() != "f" || fi.Size() != 10 {
		t.Fatalf("Stat %v %v", fi, err)
	}
	einval := map[string]error{
		"ReadAt":   func() error { _, err := file.ReadAt(make([]byte, 1), -1); return err }(),
		"WriteAt":  func() error { _, err := file.WriteAt([]byte("x"), -1); return err }(),
		"Truncate": file.Truncate(-1),
		"Lock":     file.Lock(ctx, -1, 1, true, false),
		"Lock dir": dir.Lock(ctx, 0, 1, true, false),
		"Seek":     func() error { _, err := file.Seek(0, 42); return err }(),
		"Seek <0":  func() error { _, err := file.Seek(-11, io.SeekEnd); return err }(),
	}
	for name, err := range einval {
		if !errors.Is(err, syscall.EINVAL) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := dir.ReadAt(make([]byte, 1), 0); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("ReadAt of a directory: %v", err)
	}
	if _, err := file.ReadDir(-1); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("ReadDir of a file: %v", err)
	}
	for _, tc := range []struct {
		off    int64
		whence int
		want   int64
	}{{3, io.SeekStart, 3}, {2, io.SeekCurrent, 5}, {-1, io.SeekEnd, 9}, {-9, io.SeekCurrent, 0}} {
		if got, err := file.Seek(tc.off, tc.whence); err != nil || got != tc.want {
			t.Errorf("Seek(%d, %d) = %d %v, want %d", tc.off, tc.whence, got, err, tc.want)
		}
	}
	lc := &nfs4.LockConflict{Offset: 1, Length: 2, Owner: []byte{0xab}}
	if msg := lc.Error(); !strings.Contains(msg, "1+2") || !strings.Contains(msg, "ab") {
		t.Errorf("LockConflict message %q", msg)
	}
}

func mustLookup(t *testing.T, f *nfs4.FS, name string) []byte {
	t.Helper()
	h, err := f.Lookup(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestUnstable writes UNSTABLE and commits on Close: data the server
// committed already, or whose write verifier the COMMIT matches, is not
// sent again; a changed verifier means the server lost it, and it is
// (RFC 7530 16.36.4, 16.3.5).
func TestUnstableCommit(t *testing.T) {
	ctx := context.Background()
	v1, v2 := nfs4.Verifier4{1}, nfs4.Verifier4{2}
	for _, tc := range []struct {
		name     string
		writes   []nfs4.Verifier4 // the verifier of each WriteAt, none to commit at once
		commit   nfs4.Verifier4
		resend   bool
		fault    *fault
		wantSync nfs4.Nfsstat4
	}{
		{name: "committed by the server"},
		{name: "verifier kept", writes: []nfs4.Verifier4{v1, v1}, commit: v1},
		{name: "reboot before COMMIT", writes: []nfs4.Verifier4{v1, v1}, commit: v2, resend: true},
		{name: "reboot between writes", writes: []nfs4.Verifier4{v1, v2}, commit: v2, resend: true},
		{name: "COMMIT fails", writes: []nfs4.Verifier4{v1}, commit: v1,
			fault: &fault{op: nfs4.OP_COMMIT, st: nfs4.NFS4ERR_IO, n: 1}, wantSync: nfs4.NFS4ERR_IO},
		{name: "resend fails", writes: []nfs4.Verifier4{v1}, commit: v2,
			fault: &fault{op: nfs4.OP_WRITE, st: nfs4.NFS4ERR_NOSPC, n: 1, when: func(op *nfs4.NfsArgop4) bool {
				return op.Opwrite.Stable == nfs4.FILE_SYNC4
			}}, wantSync: nfs4.NFS4ERR_NOSPC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			f := p.mount(t, nfs4.Options{Unstable: true})
			var mu sync.Mutex
			verf := nfs4.Verifier4{}
			var commits, resent int
			p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
				mu.Lock()
				defer mu.Unlock()
				for i, op := range args.Argarray {
					r := res.Resarray[i]
					switch {
					case op.Argop == nfs4.OP_WRITE && op.Opwrite.Stable == nfs4.FILE_SYNC4:
						resent++
					case op.Argop == nfs4.OP_WRITE && tc.writes != nil:
						r.Opwrite.Resok4.Committed, r.Opwrite.Resok4.Writeverf = nfs4.UNSTABLE4, verf
					case op.Argop == nfs4.OP_COMMIT:
						commits++
						if tc.writes != nil {
							r.Opcommit.Resok4.Writeverf = tc.commit
						}
					}
				}
			})
			file, err := f.Create(ctx, "f")
			if err != nil {
				t.Fatal(err)
			}
			n := max(len(tc.writes), 1)
			for i := range n {
				mu.Lock()
				if tc.writes != nil {
					verf = tc.writes[i]
				}
				mu.Unlock()
				if _, err := file.WriteAt([]byte("ab"), int64(2*i)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.fault != nil {
				p.fail(tc.fault)
			}
			err = file.Sync()
			if st := nfs4.StatusOf(err); st != tc.wantSync {
				t.Fatalf("Sync: %v", err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if tc.fault != nil {
				return
			}
			mu.Lock()
			gotResent, gotCommits := resent, commits
			mu.Unlock()
			if want := map[bool]int{true: n}[tc.resend]; gotResent != want {
				t.Errorf("%d writes resent, want %d", gotResent, want)
			}
			if want := map[bool]int{true: 1}[tc.writes != nil]; gotCommits != want {
				t.Errorf("%d COMMITs, want %d", gotCommits, want)
			}
			if b, err := f.ReadFile(ctx, "f"); err != nil || string(b) != strings.Repeat("ab", n) {
				t.Fatalf("%q %v", b, err)
			}
		})
	}
}

// TestUnstableNoClobber: closing a file written UNSTABLE that the
// server committed at once does not write its data over a later write
// of another client.
func TestUnstableNoClobber(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		ctx := context.Background()
		a := mount(t, tg, minor)
		ua, err := nfs4.Mount(ctx, tg.host, tg.export, &nfs4.Options{Port: tg.port, Minor: minor, Unstable: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ua.Close(ctx) }()
		file, err := ua.Create(ctx, "f")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("aaaa")); err != nil {
			t.Fatal(err)
		}
		if err := a.WriteFile(ctx, "f", []byte("bbbb"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if b, err := a.ReadFile(ctx, "f"); err != nil || string(b) != "bbbb" {
			t.Fatalf("%q %v", b, err)
		}
	})
}

// TestUncommittedBound: past maxUncommitted bytes, WriteAt commits.
func TestUncommittedBound(t *testing.T) {
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{Unstable: true})
	p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		for i, op := range args.Argarray {
			if op.Argop == nfs4.OP_WRITE {
				res.Resarray[i].Opwrite.Resok4.Committed = nfs4.UNSTABLE4
			}
		}
	})
	file, err := f.Create(context.Background(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	p.fail(&fault{op: nfs4.OP_COMMIT, st: nfs4.NFS4ERR_IO, n: 1})
	data := make([]byte, 64<<20+1)
	if n, err := file.WriteAt(data, 0); n != len(data) || nfs4.StatusOf(err) != nfs4.NFS4ERR_IO {
		t.Fatalf("%d %v", n, err)
	}
}

// TestShortWrites: a WRITE may write less than asked (RFC 7530 16.36.4):
// the client sends the rest, and fails on a server writing nothing.
func TestShortWrites(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{})
	var count func(n nfs4.Count4) nfs4.Count4
	var mu sync.Mutex
	p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		mu.Lock()
		defer mu.Unlock()
		for i, op := range args.Argarray {
			if op.Argop == nfs4.OP_WRITE && count != nil {
				ok := res.Resarray[i].Opwrite.Resok4
				ok.Count = count(ok.Count)
			}
		}
	})
	setCount := func(fn func(nfs4.Count4) nfs4.Count4) {
		mu.Lock()
		defer mu.Unlock()
		count = fn
	}
	file, err := f.Create(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	setCount(func(n nfs4.Count4) nfs4.Count4 { return (n + 1) / 2 })
	if n, err := file.WriteAt([]byte("0123456789"), 0); n != 10 || err != nil {
		t.Fatalf("half writes: %d %v", n, err)
	}
	setCount(nil)
	if b, err := f.ReadFile(ctx, "f"); err != nil || string(b) != "0123456789" {
		t.Fatalf("%q %v", b, err)
	}
	setCount(func(nfs4.Count4) nfs4.Count4 { return 0 })
	if _, err := file.WriteAt([]byte("x"), 0); !errors.Is(err, syscall.EIO) {
		t.Fatalf("zero-length writes: %v", err)
	}
}

// TestReadFileShrinking: a file shorter than its size said is read to
// its end.
func TestReadFileShrinking(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{})
	if err := f.WriteFile(ctx, "f", []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	var grow atomic.Bool
	grow.Store(true)
	p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		if !grow.Load() || !isOps(args, getattrOps) {
			return
		}
		r := &res.Resarray[len(res.Resarray)-1]
		a, err := nfs4.DecodeAttrs(&r.Opgetattr.Resok4.ObjAttributes)
		if err != nil {
			return
		}
		if size, ok := nfs4.Get[nfs4.Fattr4Size](a, nfs4.FATTR4_SIZE); ok {
			nfs4.Set(a, nfs4.FATTR4_SIZE, size+100)
			if v, err := a.Encode(); err == nil {
				r.Opgetattr.Resok4.ObjAttributes = v
			}
		}
	})
	b, err := f.ReadFile(ctx, "f")
	grow.Store(false)
	if err != nil || string(b) != "data" {
		t.Fatalf("%q %v", b, err)
	}
}

// TestCreateThroughSymlink: O_CREATE follows a final symlink, creating
// a missing target as open(2) does; with O_EXCL it fails.
func TestCreateThroughSymlink(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		testCreateThroughSymlink(t, mount(t, tg, minor))
	})
}

func testCreateThroughSymlink(t *testing.T, f *nfs4.FS) {
	ctx := context.Background()
	if err := f.WriteFile(ctx, "t", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range [][2]string{{"t", "l"}, {"new", "dangling"}, {"loop2", "loop1"}, {"loop1", "loop2"}} {
		if err := f.Symlink(ctx, l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, link, target string
		flag               int
		want               error
	}{
		{"existing target", "l", "t", os.O_TRUNC, nil},
		{"missing target", "dangling", "new", 0, nil},
		{"exclusive", "l", "", os.O_EXCL, fs.ErrExist},
		{"loop", "loop1", "", 0, syscall.ELOOP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := f.OpenFile(ctx, tc.link, os.O_WRONLY|os.O_CREATE|tc.flag, 0o600)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || file != nil {
					t.Fatalf("got %v %v, want %v", file, err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write([]byte("new")); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if b, err := f.ReadFile(ctx, tc.target); err != nil || string(b) != "new" {
				t.Fatalf("target %q %v", b, err)
			}
			if fi, err := f.Lstat(ctx, tc.link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				t.Fatalf("link replaced: %v %v", fi, err)
			}
		})
	}
}

// userNames names ids with a prefix.
// TestCreateThroughSymlinkFails: creating the missing target of a
// symlink can fail too.
func TestCreateThroughSymlinkFails(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{})
	if err := f.Symlink(ctx, "target", "l"); err != nil {
		t.Fatal(err)
	}
	p.fail(&fault{op: nfs4.OP_OPEN, st: nfs4.NFS4ERR_ACCESS, n: 1, when: func(op *nfs4.NfsArgop4) bool {
		return string(op.Opopen.Claim.File) == "target"
	}})
	if _, err := f.OpenFile(ctx, "l", os.O_WRONLY|os.O_CREATE, 0o644); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("got %v", err)
	}
}

type userNames struct{ user, group string }

func (m userNames) User(uid uint32) string  { return m.user + strconv.Itoa(int(uid)) }
func (m userNames) Group(gid uint32) string { return m.group + strconv.Itoa(int(gid)) }
func (m userNames) UID(name string) (uint32, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(name, m.user))
	return uint32(n), err == nil
}
func (m userNames) GID(name string) (uint32, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(name, m.group))
	return uint32(n), err == nil
}

// TestOwnerNames: owners that are names have the ids the client's
// IDMap gives them, -1 when it has none.
func TestOwnerNames(t *testing.T) {
	ctx := context.Background()
	port := serve(t, &nfs4.Server{IDMap: userNames{"user", "group"}})
	uid, gid := os.Getuid(), os.Getgid()
	for _, tc := range []struct {
		name     string
		idmap    nfs4.IDMapper
		uid, gid int
	}{
		{"numeric", nil, -1, -1},
		{"mapped", userNames{"user", "group"}, uid, gid},
		{"unknown", userNames{"u:", "g:"}, -1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: port, IDMap: tc.idmap})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close(ctx) }()
			fi, err := f.Stat(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			a := fi.Sys().(*nfs4.Attr)
			if a.Owner != "user"+strconv.Itoa(uid) || a.UID != tc.uid || a.GID != tc.gid {
				t.Fatalf("%+v", a)
			}
		})
	}
}

func TestFSPaths(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{})
	if err := f.MkdirAll(ctx, "a/b", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFile(ctx, "a/b/f", []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range [][2]string{{"/a/b/f", "a/b/abs"}, {"b/f", "a/rel"}, {"nowhere", "dangling"}} {
		if err := f.Symlink(ctx, l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
	root := mustLookup(t, f, "")
	for _, tc := range []struct {
		name string
		want []byte
	}{
		{"a/..", root},
		{"..", root},
		{"a/b/../..", root},
		{"a/b/abs", mustLookup(t, f, "a/b/f")},
		{"a/b/../rel", mustLookup(t, f, "a/b/f")},
	} {
		if fi, err := f.Stat(ctx, tc.name); err != nil || !bytes.Equal(fi.Handle, tc.want) {
			t.Errorf("Stat(%q): %v %v", tc.name, fi, err)
		}
	}
	t.Run("modes", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			mode         fs.FileMode
			major, minor uint32
		}{
			{"chr", fs.ModeDevice | fs.ModeCharDevice | 0o600, 1, 3},
			{"blk", fs.ModeDevice | 0o600, 8, 1},
			{"sock", fs.ModeSocket | 0o600, 0, 0},
			{"fifo", fs.ModeNamedPipe | 0o600, 0, 0},
		} {
			if err := f.Mknod(ctx, tc.name, tc.mode, tc.major, tc.minor); err != nil {
				t.Fatal(err)
			}
			fi, err := f.Lstat(ctx, tc.name)
			if err != nil || fi.Mode() != tc.mode {
				t.Fatalf("%s: %v %v", tc.name, fi.Mode(), err)
			}
			if a := fi.Sys().(*nfs4.Attr); a.Major != tc.major || a.Minor != tc.minor {
				t.Fatalf("%s: device %d,%d", tc.name, a.Major, a.Minor)
			}
		}
		special := fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o755
		if err := f.Chmod(ctx, "a/b/f", special); err != nil {
			t.Fatal(err)
		}
		if fi, err := f.Stat(ctx, "a/b/f"); err != nil || fi.Mode() != special {
			t.Fatalf("%v %v", fi.Mode(), err)
		}
	})
	t.Run("MkdirAll", func(t *testing.T) {
		if err := f.MkdirAll(ctx, "a/b", 0o755); err != nil {
			t.Fatalf("existing: %v", err)
		}
		// Made by another client between Stat and Mkdir.
		p.fail(&fault{op: nfs4.OP_LOOKUP, st: nfs4.NFS4ERR_NOENT, n: 1})
		if err := f.MkdirAll(ctx, "a/b", 0o755); err != nil {
			t.Fatalf("made meanwhile: %v", err)
		}
		if err := f.MkdirAll(ctx, "dangling", 0o755); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("over a dangling symlink: %v", err)
		}
		for _, name := range []string{"x", "x/y/z"} {
			p.fail(&fault{op: nfs4.OP_CREATE, st: nfs4.NFS4ERR_ACCESS, n: 1})
			if err := f.MkdirAll(ctx, name, 0o755); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
	t.Run("Lchown", func(t *testing.T) {
		if err := f.Lchown(ctx, "dangling", os.Getuid(), os.Getgid()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("RemoveAll", func(t *testing.T) {
		if err := f.MkdirAll(ctx, "r/s", 0o755); err != nil {
			t.Fatal(err)
		}
		for _, fl := range []fault{
			{op: nfs4.OP_LOOKUP, st: nfs4.NFS4ERR_ACCESS},
			{op: nfs4.OP_READDIR, st: nfs4.NFS4ERR_ACCESS},
			{op: nfs4.OP_REMOVE, st: nfs4.NFS4ERR_ACCESS},
		} {
			fl.n = 1
			p.fail(&fl)
			if err := f.RemoveAll(ctx, "r"); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("%v: %v", fl.op, err)
			}
		}
		if err := f.RemoveAll(ctx, "r"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("faults", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			f    fault
			junk []nfs4.NfsOpnum4
			run  func() error
		}{
			{name: "readlink", f: fault{op: nfs4.OP_READLINK, st: nfs4.NFS4ERR_IO}, run: func() error { _, err := f.Stat(ctx, "a/rel"); return err }},
			{name: "getattr after ..", f: fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, only: getattrOps}, run: func() error { _, err := f.Stat(ctx, "a/.."); return err }},
			{name: "fsstat", f: fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_IO, only: getattrOps}, run: func() error { _, err := f.FsStat(ctx); return err }},
			{name: "listxattrs", f: fault{op: nfs4.OP_LISTXATTRS, st: nfs4.NFS4ERR_IO}, run: func() error { _, err := f.ListXattrs(ctx, "a/b/f"); return err }},
			{name: "rename from the root", run: func() error { return f.Rename(ctx, "/", "x") }},
			{name: "undecodable lookup", junk: lookupOps, run: func() error { _, err := f.Stat(ctx, "a"); return err }},
			{name: "undecodable getattr", junk: getattrOps, run: func() error { _, err := f.Stat(ctx, ""); return err }},
			{name: "undecodable fsstat", junk: getattrOps, run: func() error { _, err := f.FsStat(ctx); return err }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.f.op != 0 {
					tc.f.n = 1
					p.fail(&tc.f)
				}
				if tc.junk != nil {
					p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
						if isOps(args, tc.junk) {
							junk(&res.Resarray[len(res.Resarray)-1])
						}
					})
					defer p.hooks(nil, nil)
				}
				err := tc.run()
				switch {
				case tc.f.op != 0 && nfs4.StatusOf(err) != tc.f.st:
					t.Fatalf("got %v, want %v", err, tc.f.st)
				case err == nil:
					t.Fatal("no error")
				}
			})
		}
	})
}

// TestFSNotOwned: the FS of a client's Open does not close the client.
func TestFSNotOwned(t *testing.T) {
	ctx := context.Background()
	c, err := nfs4.Dial(ctx, "127.0.0.1", &nfs4.Options{Port: serve(t, &nfs4.Server{})})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	f, err := c.Open(ctx, "/mem")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(ctx, ""); err != nil {
		t.Fatalf("client closed with its FS: %v", err)
	}
}

// TestReadDirReplies: a READDIR reply with no entries short of the end
// is refused instead of looping, as are undecodable entries.
func TestReadDirReplies(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(ok *nfs4.READDIR4resok)
		want nfs4.Nfsstat4
	}{
		{"empty page", func(ok *nfs4.READDIR4resok) { ok.Reply = nfs4.Dirlist4{} }, nfs4.NFS4ERR_TOOSMALL},
		{"undecodable entry", func(ok *nfs4.READDIR4resok) {
			ok.Reply.Entries.Attrs.AttrVals = append(ok.Reply.Entries.Attrs.AttrVals, 0, 0, 0, 0)
		}, nfs4.NFS4_OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			f := p.mount(t, nfs4.Options{})
			if err := f.WriteFile(ctx, "f", nil, 0o644); err != nil {
				t.Fatal(err)
			}
			p.hooks(nil, func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
				for i, op := range args.Argarray {
					if op.Argop == nfs4.OP_READDIR {
						tc.edit(res.Resarray[i].Opreaddir.Resok4)
					}
				}
			})
			_, err := f.ReadDir(ctx, "")
			if err == nil || nfs4.StatusOf(err) != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestListXattrsPages lists xattrs a page at a time.
func TestListXattrsPages(t *testing.T) {
	ctx := context.Background()
	p := newProxy(t, &nfs4.Server{})
	f := p.mount(t, nfs4.Options{})
	if err := f.WriteFile(ctx, "f", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	want := []string{"k1", "k2", "k3"}
	for _, k := range want {
		if err := f.SetXattr(ctx, "f", k, []byte("v"), nfs4.XattrCreate); err != nil {
			t.Fatal(err)
		}
	}
	var pages atomic.Int32
	p.hooks(func(args *nfs4.COMPOUND4args) {
		for _, op := range args.Argarray {
			if op.Argop == nfs4.OP_LISTXATTRS {
				pages.Add(1)
				op.Oplistxattrs.LxaMaxcount = 24 // room for one name
			}
		}
	}, nil)
	if names, err := f.ListXattrs(ctx, "f"); err != nil || !slices.Equal(names, want) {
		t.Fatalf("%v %v", names, err)
	}
	if n := pages.Load(); n < 3 {
		t.Fatalf("%d pages", n)
	}
}

func TestIOFSPaths(t *testing.T) {
	ctx := context.Background()
	f := mount(t, target{host: "127.0.0.1", port: serve(t, &nfs4.Server{}), export: "/mem"}, 0)
	if err := f.WriteFile(ctx, "f", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink(ctx, "f", "l"); err != nil {
		t.Fatal(err)
	}
	fsys := f.IOFS(ctx)
	if target, err := fs.ReadLink(fsys, "l"); err != nil || target != "f" {
		t.Fatalf("ReadLink %q %v", target, err)
	}
	if fi, err := fs.Lstat(fsys, "l"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("Lstat %v %v", fi, err)
	}
	invalid := map[string]error{
		"Open":     func() error { _, err := fsys.Open("/f"); return err }(),
		"Stat":     func() error { _, err := fs.Stat(fsys, "../f"); return err }(),
		"ReadFile": func() error { _, err := fs.ReadFile(fsys, "./f"); return err }(),
		"ReadDir":  func() error { _, err := fs.ReadDir(fsys, "/"); return err }(),
		"ReadLink": func() error { _, err := fs.ReadLink(fsys, "../l"); return err }(),
		"Lstat":    func() error { _, err := fs.Lstat(fsys, "/l"); return err }(),
	}
	for name, err := range invalid {
		if !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("%s of an invalid name: %v", name, err)
		}
	}
	if _, err := fs.ReadDir(fsys, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadDir of a missing name: %v", err)
	}
}

func TestAttrsCodec(t *testing.T) {
	// Every attribute of RFC 7530, 8881, 7862 and 8276 decodes as its
	// fattr4_* type.
	for n, v := range map[uint32]any{
		nfs4.FATTR4_SUPPORTED_ATTRS:    new(nfs4.Fattr4SupportedAttrs),
		nfs4.FATTR4_TYPE:               new(nfs4.Fattr4Type),
		nfs4.FATTR4_FH_EXPIRE_TYPE:     new(nfs4.Fattr4FhExpireType),
		nfs4.FATTR4_CHANGE:             new(nfs4.Fattr4Change),
		nfs4.FATTR4_SIZE:               new(nfs4.Fattr4Size),
		nfs4.FATTR4_LINK_SUPPORT:       new(nfs4.Fattr4LinkSupport),
		nfs4.FATTR4_SYMLINK_SUPPORT:    new(nfs4.Fattr4SymlinkSupport),
		nfs4.FATTR4_NAMED_ATTR:         new(nfs4.Fattr4NamedAttr),
		nfs4.FATTR4_FSID:               new(nfs4.Fattr4Fsid),
		nfs4.FATTR4_UNIQUE_HANDLES:     new(nfs4.Fattr4UniqueHandles),
		nfs4.FATTR4_LEASE_TIME:         new(nfs4.Fattr4LeaseTime),
		nfs4.FATTR4_RDATTR_ERROR:       new(nfs4.Fattr4RdattrError),
		nfs4.FATTR4_ACL:                new(nfs4.Fattr4Acl),
		nfs4.FATTR4_ACLSUPPORT:         new(nfs4.Fattr4Aclsupport),
		nfs4.FATTR4_ARCHIVE:            new(nfs4.Fattr4Archive),
		nfs4.FATTR4_CANSETTIME:         new(nfs4.Fattr4Cansettime),
		nfs4.FATTR4_CASE_INSENSITIVE:   new(nfs4.Fattr4CaseInsensitive),
		nfs4.FATTR4_CASE_PRESERVING:    new(nfs4.Fattr4CasePreserving),
		nfs4.FATTR4_CHOWN_RESTRICTED:   new(nfs4.Fattr4ChownRestricted),
		nfs4.FATTR4_FILEHANDLE:         new(nfs4.Fattr4Filehandle),
		nfs4.FATTR4_FILEID:             new(nfs4.Fattr4Fileid),
		nfs4.FATTR4_FILES_AVAIL:        new(nfs4.Fattr4FilesAvail),
		nfs4.FATTR4_FILES_FREE:         new(nfs4.Fattr4FilesFree),
		nfs4.FATTR4_FILES_TOTAL:        new(nfs4.Fattr4FilesTotal),
		nfs4.FATTR4_FS_LOCATIONS:       new(nfs4.Fattr4FsLocations),
		nfs4.FATTR4_HIDDEN:             new(nfs4.Fattr4Hidden),
		nfs4.FATTR4_HOMOGENEOUS:        new(nfs4.Fattr4Homogeneous),
		nfs4.FATTR4_MAXFILESIZE:        new(nfs4.Fattr4Maxfilesize),
		nfs4.FATTR4_MAXLINK:            new(nfs4.Fattr4Maxlink),
		nfs4.FATTR4_MAXNAME:            new(nfs4.Fattr4Maxname),
		nfs4.FATTR4_MAXREAD:            new(nfs4.Fattr4Maxread),
		nfs4.FATTR4_MAXWRITE:           new(nfs4.Fattr4Maxwrite),
		nfs4.FATTR4_MIMETYPE:           new(nfs4.Fattr4Mimetype),
		nfs4.FATTR4_MODE:               new(nfs4.Fattr4Mode),
		nfs4.FATTR4_NO_TRUNC:           new(nfs4.Fattr4NoTrunc),
		nfs4.FATTR4_NUMLINKS:           new(nfs4.Fattr4Numlinks),
		nfs4.FATTR4_OWNER:              new(nfs4.Fattr4Owner),
		nfs4.FATTR4_OWNER_GROUP:        new(nfs4.Fattr4OwnerGroup),
		nfs4.FATTR4_QUOTA_AVAIL_HARD:   new(nfs4.Fattr4QuotaAvailHard),
		nfs4.FATTR4_QUOTA_AVAIL_SOFT:   new(nfs4.Fattr4QuotaAvailSoft),
		nfs4.FATTR4_QUOTA_USED:         new(nfs4.Fattr4QuotaUsed),
		nfs4.FATTR4_RAWDEV:             new(nfs4.Fattr4Rawdev),
		nfs4.FATTR4_SPACE_AVAIL:        new(nfs4.Fattr4SpaceAvail),
		nfs4.FATTR4_SPACE_FREE:         new(nfs4.Fattr4SpaceFree),
		nfs4.FATTR4_SPACE_TOTAL:        new(nfs4.Fattr4SpaceTotal),
		nfs4.FATTR4_SPACE_USED:         new(nfs4.Fattr4SpaceUsed),
		nfs4.FATTR4_SYSTEM:             new(nfs4.Fattr4System),
		nfs4.FATTR4_TIME_ACCESS:        new(nfs4.Fattr4TimeAccess),
		nfs4.FATTR4_TIME_ACCESS_SET:    new(nfs4.Fattr4TimeAccessSet),
		nfs4.FATTR4_TIME_BACKUP:        new(nfs4.Fattr4TimeBackup),
		nfs4.FATTR4_TIME_CREATE:        new(nfs4.Fattr4TimeCreate),
		nfs4.FATTR4_TIME_DELTA:         new(nfs4.Fattr4TimeDelta),
		nfs4.FATTR4_TIME_METADATA:      new(nfs4.Fattr4TimeMetadata),
		nfs4.FATTR4_TIME_MODIFY:        new(nfs4.Fattr4TimeModify),
		nfs4.FATTR4_TIME_MODIFY_SET:    new(nfs4.Fattr4TimeModifySet),
		nfs4.FATTR4_MOUNTED_ON_FILEID:  new(nfs4.Fattr4MountedOnFileid),
		nfs4.FATTR4_DIR_NOTIF_DELAY:    new(nfs4.Fattr4DirNotifDelay),
		nfs4.FATTR4_DIRENT_NOTIF_DELAY: new(nfs4.Fattr4DirentNotifDelay),
		nfs4.FATTR4_DACL:               new(nfs4.Fattr4Dacl),
		nfs4.FATTR4_SACL:               new(nfs4.Fattr4Sacl),
		nfs4.FATTR4_CHANGE_POLICY:      new(nfs4.Fattr4ChangePolicy),
		nfs4.FATTR4_FS_STATUS:          new(nfs4.Fattr4FsStatus),
		nfs4.FATTR4_FS_LAYOUT_TYPES:    new(nfs4.Fattr4FsLayoutTypes),
		nfs4.FATTR4_LAYOUT_HINT:        new(nfs4.Fattr4LayoutHint),
		nfs4.FATTR4_LAYOUT_TYPES:       new(nfs4.Fattr4LayoutTypes),
		nfs4.FATTR4_LAYOUT_BLKSIZE:     new(nfs4.Fattr4LayoutBlksize),
		nfs4.FATTR4_LAYOUT_ALIGNMENT:   new(nfs4.Fattr4LayoutAlignment),
		nfs4.FATTR4_FS_LOCATIONS_INFO:  new(nfs4.Fattr4FsLocationsInfo),
		nfs4.FATTR4_MDSTHRESHOLD:       new(nfs4.Fattr4Mdsthreshold),
		nfs4.FATTR4_RETENTION_GET:      new(nfs4.Fattr4RetentionGet),
		nfs4.FATTR4_RETENTION_SET:      new(nfs4.Fattr4RetentionSet),
		nfs4.FATTR4_RETENTEVT_GET:      new(nfs4.Fattr4RetentevtGet),
		nfs4.FATTR4_RETENTEVT_SET:      new(nfs4.Fattr4RetentevtSet),
		nfs4.FATTR4_RETENTION_HOLD:     new(nfs4.Fattr4RetentionHold),
		nfs4.FATTR4_MODE_SET_MASKED:    new(nfs4.Fattr4ModeSetMasked),
		nfs4.FATTR4_SUPPATTR_EXCLCREAT: new(nfs4.Fattr4SuppattrExclcreat),
		nfs4.FATTR4_FS_CHARSET_CAP:     new(nfs4.Fattr4FsCharsetCap),
		nfs4.FATTR4_CLONE_BLKSIZE:      new(nfs4.Fattr4CloneBlksize),
		nfs4.FATTR4_SPACE_FREED:        new(nfs4.Fattr4SpaceFreed),
		nfs4.FATTR4_CHANGE_ATTR_TYPE:   new(nfs4.Fattr4ChangeAttrType),
		nfs4.FATTR4_SEC_LABEL:          new(nfs4.Fattr4SecLabel),
		nfs4.FATTR4_XATTR_SUPPORT:      new(nfs4.Fattr4XattrSupport),
	} {
		enc, err := nfs4.Attrs{n: v}.Encode()
		if err != nil {
			t.Errorf("attribute %d: %v", n, err)
			continue
		}
		a, err := nfs4.DecodeAttrs(&enc)
		if err != nil || reflect.TypeOf(a[n]) != reflect.TypeOf(v) {
			t.Errorf("attribute %d: %T %v, want %T", n, a[n], err, v)
			continue
		}
		if again, err := a.Encode(); err != nil || !bytes.Equal(again.AttrVals, enc.AttrVals) {
			t.Errorf("attribute %d does not round-trip: %v", n, err)
		}
	}
	size := nfs4.Attrs{}
	nfs4.Set(size, nfs4.FATTR4_SIZE, nfs4.Fattr4Size(7))
	enc, err := size.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := nfs4.Get[nfs4.Fattr4Mode](size, nfs4.FATTR4_SIZE); ok {
		t.Error("Get of the wrong type")
	}
	if _, ok := nfs4.Get[nfs4.Fattr4Size](size, nfs4.FATTR4_MODE); ok {
		t.Error("Get of a missing attribute")
	}
	var notSupp *nfs4.ErrAttrNotSupp
	for _, tc := range []struct {
		name string
		f    nfs4.Fattr4
		ok   func(error) bool
	}{
		{"unknown attribute", nfs4.Fattr4{Attrmask: nfs4.Bitmap(200)}, func(err error) bool {
			return errors.As(err, &notSupp) && notSupp.Attr == 200 && strings.Contains(err.Error(), "200")
		}},
		{"truncated", nfs4.Fattr4{Attrmask: enc.Attrmask, AttrVals: enc.AttrVals[:4]}, nil},
		{"trailing bytes", nfs4.Fattr4{Attrmask: enc.Attrmask, AttrVals: append(enc.AttrVals, 0, 0, 0, 0)}, nil},
	} {
		_, err := nfs4.DecodeAttrs(&tc.f)
		if err == nil || tc.ok != nil && !tc.ok(err) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	for name, a := range map[string]nfs4.Attrs{
		"not encodable": {nfs4.FATTR4_SIZE: 7},
		"too long":      {nfs4.FATTR4_FILEHANDLE: ptrTo(nfs4.Fattr4Filehandle(make([]byte, nfs4.NFS4_FHSIZE+1)))},
	} {
		if _, err := a.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
}

func ptrTo[T any](v T) *T { return &v }

// lossy relays connections to a server and loses replies.
type lossy struct {
	net.Listener
	mu   sync.Mutex
	left int // replies to let through before losing one, none lost if < 0
}

func newLossy(t *testing.T, addr string) *lossy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := &lossy{Listener: l, left: -1}
	go func() {
		for {
			cl, err := l.Accept()
			if err != nil {
				return
			}
			srv, err := net.Dial("tcp", addr)
			if err != nil {
				_ = cl.Close()
				return
			}
			go func() {
				_, _ = io.Copy(srv, cl)
				_ = srv.Close()
			}()
			go func() {
				defer func() { _ = cl.Close() }()
				for {
					msg, err := rpc.ReadRecord(srv, rpc.DefaultMaxRecord)
					if err != nil || p.lose() {
						return
					}
					if _, err := cl.Write(rpc.AppendRecord(nil, msg, 0)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return p
}

// arm loses the reply that follows the next n.
func (p *lossy) arm(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.left = n
}

func (p *lossy) lose() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.left = max(p.left-1, -2)
	return p.left == -1
}

// lost reports whether a reply was lost since arm.
func (p *lossy) lost() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.left < 0
}

// TestLostReply: over a session, a call whose connection breaks after the
// server ran it succeeds, and is not run twice when that would show.
func TestLostReply(t *testing.T) {
	ctx := context.Background()
	for _, minor := range []uint32{1, 2} {
		t.Run(fmt.Sprint(minor), func(t *testing.T) {
			p := newLossy(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(serve(t, &nfs4.Server{}))))
			f := mount(t, target{host: "127.0.0.1", port: p.Addr().(*net.TCPAddr).Port, export: "/mem"}, minor)
			if err := f.WriteFile(ctx, "file", []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, op := range []struct {
				name string
				run  func(i int) error
			}{
				{"read", func(int) error {
					got, err := f.ReadFile(ctx, "file")
					if err == nil && string(got) != "data" {
						err = fmt.Errorf("read %q", got)
					}
					return err
				}},
				{"readdir", func(int) error { return second(f.ReadDir(ctx, "")) }},
				{"mkdir", func(i int) error { return f.Mkdir(ctx, fmt.Sprint("dir", i), 0o755) }},
				{"write", func(i int) error {
					w, err := f.OpenFile(ctx, fmt.Sprint("new", i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
					if err != nil {
						return err
					}
					_, err = w.Write([]byte("data"))
					return errors.Join(err, w.Close())
				}},
				{"rename", func(i int) error { return f.Rename(ctx, fmt.Sprint("new", i), fmt.Sprint("moved", i)) }},
				{"remove", func(i int) error { return f.Remove(ctx, fmt.Sprint("moved", i)) }},
			} {
				t.Run(op.name, func(t *testing.T) {
					for i := range 20 {
						p.arm(i)
						err := op.run(i)
						if err != nil {
							t.Errorf("without reply %d: %v", i, err)
						}
						if !p.lost() { // past the last reply
							p.arm(-1)
							return
						}
					}
				})
			}
		})
	}
}
