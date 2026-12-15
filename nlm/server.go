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

package nlm

import (
	"context"
	"encoding/binary"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/locks"
	"github.com/PlakarKorp/go-nfs/nsm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Defaults of the Server fields left zero.
const (
	DefaultRetryInterval = time.Second
	DefaultMaxBlocked    = 1024
)

// Server is a lock manager serving NLM versions 1, 3 and 4 over the
// files of an export table. Its state lives in memory.
type Server struct {
	Exports *export.Table
	// Locks holds the byte-range locks, shared with the NFSv4 server so
	// that both see each other's locks; a private table when nil.
	Locks *locks.Table
	// Status, when set, watches the hosts holding locks and shares,
	// which are released when their host reports a reboot.
	Status *nsm.Server
	// Callback receives the GRANTED callbacks addressed to this host as
	// a lock manager client, when it shares the RPC server; they are
	// refused when nil. Set it before Register.
	Callback *CallbackServer
	// Grace is how long after Register only reclaims are granted.
	Grace time.Duration
	// PortmapPort is the port mapper port of client hosts, through which
	// their lock manager is called back, DefaultPortmapPort if 0.
	PortmapPort int
	// CallbackTimeout bounds each call back, DefaultCallbackTimeout if 0.
	CallbackTimeout time.Duration
	// RetryInterval is how often blocked locks are retried, to notice
	// conflicting locks released outside NLM, DefaultRetryInterval if 0.
	RetryInterval time.Duration
	// MaxBlocked bounds the queued blocking requests, DefaultMaxBlocked
	// if 0.
	MaxBlocked int
	// OnError receives the errors of calls back, which have no caller to
	// return them to.
	OnError func(error)

	once   sync.Once
	start  time.Time
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	kick   chan struct{}

	mu       sync.Mutex
	owners   map[ownerKey]*owner
	blocked  []*waiter
	granting map[string]*waiter // GRANTED_MSG sent, by cookie
	cookie   uint64
	shares   map[string][]share
	hosts    map[string]func() // watched hosts, to stop watching
}

// ownerKey identifies a lock owner: a process (svid) and owner handle
// (oh) on a host known by its name and address.
type ownerKey struct {
	host, addr string
	svid       int32
	oh         string
}

type owner struct {
	key   ownerKey
	files map[string]struct{}
}

// LockOwner describes the owner to the NFSv4 clients it conflicts with.
func (o *owner) LockOwner() (uint64, []byte) { return 0, []byte(o.key.oh) }

// waiter is a blocking lock request waiting for the range to be free.
type waiter struct {
	o          *owner
	file       string
	start, end uint64
	write      bool
	msg        bool
	peer       peer
	lock       Nlm4Lock
}

type shareKey struct {
	host, addr, oh string
}

type share struct {
	key    shareKey
	mode   FshMode
	access FshAccess
}

func (srv *Server) setup() {
	srv.once.Do(func() {
		if srv.Locks == nil {
			srv.Locks = &locks.Table{}
		}
		srv.start = time.Now()
		srv.owners = map[ownerKey]*owner{}
		srv.granting = map[string]*waiter{}
		srv.shares = map[string][]share{}
		srv.hosts = map[string]func(){}
		srv.kick = make(chan struct{}, 1)
		srv.ctx, srv.cancel = context.WithCancel(context.Background())
		srv.wg.Add(1)
		go srv.retry()
	})
}

// Register serves NLM versions 1, 3 and 4 on s and starts granting
// blocked locks, until Close.
func (srv *Server) Register(s *rpc.Server) {
	srv.setup()
	for _, vers := range []uint32{NLM_VERS, NLM_VERSX, NLM4_VERS} {
		s.Register(NLM_PROG, vers, srv.procs(vers))
	}
}

// Close stops granting blocked locks and watching hosts.
func (srv *Server) Close() error {
	srv.setup()
	srv.cancel()
	srv.wg.Wait()
	srv.mu.Lock()
	stops := slices.Collect(maps.Values(srv.hosts))
	clear(srv.hosts)
	srv.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
	return nil
}

func ignore(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) { return nil, nil }

func (srv *Server) procs(vers uint32) map[uint32]rpc.Procedure {
	cb := srv.Callback
	if cb == nil {
		cb = &CallbackServer{PortmapPort: srv.PortmapPort, CallbackTimeout: srv.CallbackTimeout, OnError: srv.OnError}
	}
	m := map[uint32]rpc.Procedure{
		NLM_TEST:        srv.testProc(vers, false),
		NLM_LOCK:        srv.lockProc(vers, false, true),
		NLM_CANCEL:      srv.cancelProc(vers, false),
		NLM_UNLOCK:      srv.unlockProc(vers, false),
		NLM_GRANTED:     cb.proc(vers, false),
		NLM_TEST_MSG:    srv.testProc(vers, true),
		NLM_LOCK_MSG:    srv.lockProc(vers, true, true),
		NLM_CANCEL_MSG:  srv.cancelProc(vers, true),
		NLM_UNLOCK_MSG:  srv.unlockProc(vers, true),
		NLM_GRANTED_MSG: cb.proc(vers, true),
		NLM_TEST_RES:    ignore,
		NLM_LOCK_RES:    ignore,
		NLM_CANCEL_RES:  ignore,
		NLM_UNLOCK_RES:  ignore,
		NLM_GRANTED_RES: srv.grantedRes(vers),
	}
	if vers == NLM_VERS {
		return m
	}
	m[NLM_SHARE] = srv.shareProc(vers, true)
	m[NLM_UNSHARE] = srv.shareProc(vers, false)
	m[NLM_NM_LOCK] = srv.lockProc(vers, false, false)
	m[NLM_FREE_ALL] = srv.freeAllProc(vers)
	if v4(vers) {
		m[NLMPROC4_SM_NOTIFY] = srv.smNotify
	}
	return m
}

func (srv *Server) report(err error) {
	if srv.OnError != nil {
		srv.OnError(err)
	}
}

// answer returns the results of a call, or for a _MSG call, which has
// none, sends them to the caller's _RES procedure.
func answer(ctx context.Context, c *rpc.Call, msg bool, proc uint32, r xdr.Marshaler, pmap int, timeout time.Duration, report func(error)) (xdr.Marshaler, error) {
	if !msg {
		return r, nil
	}
	if err := peerOf(c).call(ctx, pmap, timeout, proc, r, nil); err != nil && report != nil {
		report(err)
	}
	return nil, nil
}

func (srv *Server) answer(ctx context.Context, c *rpc.Call, msg bool, proc uint32, r xdr.Marshaler) (xdr.Marshaler, error) {
	return answer(ctx, c, msg, proc, r, srv.PortmapPort, srv.CallbackTimeout, srv.report)
}

func (srv *Server) inGrace() bool {
	return time.Since(srv.start) < srv.Grace
}

func addrOf(c *rpc.Call) string {
	ip, _ := remoteIP(c.Request.Remote)
	return ip.String()
}

func keyOf(c *rpc.Call, l *Nlm4Lock) ownerKey {
	return ownerKey{host: l.CallerName, addr: addrOf(c), svid: l.Svid, oh: string(l.Oh)}
}

// check checks that a handle names a file the caller may lock.
func (srv *Server) check(ctx context.Context, c *rpc.Call, fh []byte) Nlm4Stats {
	exp, h, err := srv.Exports.Resolve(fh)
	if err != nil {
		return NLM4_STALE_FH
	}
	if err := exp.CheckClient(c); err != nil {
		return NLM4_FAILED
	}
	if _, err := exp.FS.GetAttr(export.Context(ctx, exp.Cred(&c.Auth)), h); err != nil {
		return NLM4_STALE_FH
	}
	return NLM4_GRANTED
}

// resolve returns the lock table key and the range of a lock. The key is
// the NFSv3 handle, which is the one the NFSv4 server uses.
func (srv *Server) resolve(ctx context.Context, c *rpc.Call, l *Nlm4Lock) (string, uint64, uint64, Nlm4Stats) {
	if st := srv.check(ctx, c, l.Fh); st != NLM4_GRANTED {
		return "", 0, 0, st
	}
	start, end, ok := locks.Range(l.LOffset, l.LLen)
	if !ok {
		return "", 0, 0, NLM4_FBIG
	}
	return string(l.Fh), start, end, NLM4_GRANTED
}

func holderOf(l *locks.Lock) *Nlm4Holder {
	h := &Nlm4Holder{Exclusive: l.Write, LOffset: l.Start}
	if l.End != ^uint64(0) {
		h.LLen = l.End - l.Start + 1
	}
	switch o := l.Owner.(type) {
	case *owner:
		h.Svid, h.Oh = o.key.svid, []byte(o.key.oh)
	case interface{ LockOwner() (uint64, []byte) }:
		_, h.Oh = o.LockOwner()
	}
	return h
}

func (srv *Server) testProc(vers uint32, msg bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := testArgs(vers, d)
		if err != nil {
			return nil, err
		}
		r := srv.test(ctx, c, a)
		return srv.answer(ctx, c, msg, NLM_TEST_RES, encTestRes(vers, &r))
	}
}

func (srv *Server) test(ctx context.Context, c *rpc.Call, a *Nlm4Testargs) Nlm4Testres {
	r := Nlm4Testres{Cookie: a.Cookie}
	if srv.inGrace() {
		r.TestStat.Stat = NLM4_DENIED_GRACE_PERIOD
		return r
	}
	file, start, end, st := srv.resolve(ctx, c, &a.Alock)
	if st != NLM4_GRANTED {
		r.TestStat.Stat = st
		return r
	}
	srv.mu.Lock()
	o := srv.owners[keyOf(c, &a.Alock)]
	if o == nil {
		o = &owner{} // holds nothing, so conflicts with every lock
	}
	conflict := srv.Locks.Test(file, locks.Lock{Owner: o, Start: start, End: end, Write: a.Exclusive})
	srv.mu.Unlock()
	if conflict != nil {
		r.TestStat = Nlm4Testrply{Stat: NLM4_DENIED, Holder: holderOf(conflict)}
	}
	return r
}

// lockProc serves LOCK, LOCK_MSG and, unmonitored, NM_LOCK.
func (srv *Server) lockProc(vers uint32, msg, monitored bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := lockArgs(vers, d)
		if err != nil {
			return nil, err
		}
		r := srv.lock(ctx, c, a, msg, monitored)
		return srv.answer(ctx, c, msg, NLM_LOCK_RES, encRes(vers, &r))
	}
}

func (srv *Server) lock(ctx context.Context, c *rpc.Call, a *Nlm4Lockargs, msg, monitored bool) Nlm4Res {
	r := Nlm4Res{Cookie: a.Cookie}
	// Reclaims are only valid in the grace period, which is theirs.
	if srv.inGrace() != a.Reclaim {
		r.Stat.Stat = NLM4_DENIED_GRACE_PERIOD
		return r
	}
	file, start, end, st := srv.resolve(ctx, c, &a.Alock)
	if st != NLM4_GRANTED {
		r.Stat.Stat = st
		return r
	}
	srv.mu.Lock()
	o := srv.ownerOf(keyOf(c, &a.Alock))
	w := &waiter{o: o, file: file, start: start, end: end, write: a.Exclusive, msg: msg, peer: peerOf(c), lock: a.Alock}
	r.Stat.Stat = srv.take(w, a.Block && monitored)
	srv.mu.Unlock()
	if monitored && (r.Stat.Stat == NLM4_GRANTED || r.Stat.Stat == NLM4_BLOCKED) {
		srv.monitor(a.Alock.CallerName, c)
	}
	return r
}

func (srv *Server) ownerOf(key ownerKey) *owner {
	o := srv.owners[key]
	if o == nil {
		o = &owner{key: key, files: map[string]struct{}{}}
		srv.owners[key] = o
	}
	return o
}

// take takes a lock or queues the request when block is set. Called
// with srv.mu held.
func (srv *Server) take(w *waiter, block bool) Nlm4Stats {
	if srv.Locks.Set(w.file, locks.Lock{Owner: w.o, Start: w.start, End: w.end, Write: w.write}) == nil {
		w.o.files[w.file] = struct{}{}
		return NLM4_GRANTED
	}
	if !block {
		srv.tidy(w.o)
		return NLM4_DENIED
	}
	for _, q := range srv.blocked {
		if q.same(w) {
			return NLM4_BLOCKED // a retransmission
		}
	}
	if len(srv.blocked) >= srv.maxBlocked() {
		srv.tidy(w.o)
		return NLM4_DENIED_NOLOCKS
	}
	srv.blocked = append(srv.blocked, w)
	return NLM4_BLOCKED
}

func (srv *Server) maxBlocked() int {
	if srv.MaxBlocked <= 0 {
		return DefaultMaxBlocked
	}
	return srv.MaxBlocked
}

func (w *waiter) same(o *waiter) bool {
	return w.o == o.o && w.file == o.file && w.start == o.start && w.end == o.end && w.write == o.write
}

// tidy forgets an owner holding and waiting for nothing. Called with
// srv.mu held.
func (srv *Server) tidy(o *owner) {
	for f := range o.files {
		if !srv.Locks.Held(f, o) {
			delete(o.files, f)
		}
	}
	if len(o.files) > 0 || slices.ContainsFunc(srv.blocked, func(w *waiter) bool { return w.o == o }) {
		return
	}
	if srv.owners[o.key] == o {
		delete(srv.owners, o.key)
	}
}

func (srv *Server) wake() {
	select {
	case srv.kick <- struct{}{}:
	default:
	}
}

func (srv *Server) cancelProc(vers uint32, msg bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := cancArgs(vers, d)
		if err != nil {
			return nil, err
		}
		r := Nlm4Res{Cookie: a.Cookie}
		r.Stat.Stat = srv.cancelBlocked(c, a)
		return srv.answer(ctx, c, msg, NLM_CANCEL_RES, encRes(vers, &r))
	}
}

func (srv *Server) cancelBlocked(c *rpc.Call, a *Nlm4Cancargs) Nlm4Stats {
	start, end, ok := locks.Range(a.Alock.LOffset, a.Alock.LLen)
	if !ok {
		return NLM4_FBIG
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	o := srv.owners[keyOf(c, &a.Alock)]
	if o == nil {
		return NLM4_GRANTED
	}
	w := &waiter{o: o, file: string(a.Alock.Fh), start: start, end: end, write: a.Exclusive}
	srv.blocked = slices.DeleteFunc(srv.blocked, w.same)
	srv.tidy(o)
	return NLM4_GRANTED
}

func (srv *Server) unlockProc(vers uint32, msg bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := unlockArgs(vers, d)
		if err != nil {
			return nil, err
		}
		r := Nlm4Res{Cookie: a.Cookie}
		r.Stat.Stat = srv.unlock(c, &a.Alock)
		return srv.answer(ctx, c, msg, NLM_UNLOCK_RES, encRes(vers, &r))
	}
}

func (srv *Server) unlock(c *rpc.Call, l *Nlm4Lock) Nlm4Stats {
	start, end, ok := locks.Range(l.LOffset, l.LLen)
	if !ok {
		return NLM4_FBIG
	}
	srv.mu.Lock()
	if o := srv.owners[keyOf(c, l)]; o != nil {
		srv.Locks.Unlock(string(l.Fh), o, start, end)
		srv.tidy(o)
	}
	srv.mu.Unlock()
	srv.wake()
	return NLM4_GRANTED
}

// retry grants the blocked locks whose range became free, when an NLM
// lock goes away and every RetryInterval for the others.
func (srv *Server) retry() {
	defer srv.wg.Done()
	interval := srv.RetryInterval
	if interval <= 0 {
		interval = DefaultRetryInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-srv.ctx.Done():
			return
		case <-srv.kick:
		case <-t.C:
		}
		for _, w := range srv.grantable() {
			srv.grant(w)
		}
	}
}

func (srv *Server) grantable() []*waiter {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	var out []*waiter
	srv.blocked = slices.DeleteFunc(srv.blocked, func(w *waiter) bool {
		if srv.Locks.Set(w.file, locks.Lock{Owner: w.o, Start: w.start, End: w.end, Write: w.write}) != nil {
			return false
		}
		w.o.files[w.file] = struct{}{}
		out = append(out, w)
		return true
	})
	return out
}

// grant tells a client its blocked lock is now held. A client that
// refuses it gets it released; one that cannot be reached keeps it, as
// it may have taken it and its next LOCK finds it granted.
func (srv *Server) grant(w *waiter) {
	srv.mu.Lock()
	srv.cookie++
	cookie := binary.BigEndian.AppendUint64(nil, srv.cookie)
	if w.msg {
		for k := range srv.granting {
			if len(srv.granting) < srv.maxBlocked() {
				break
			}
			delete(srv.granting, k)
		}
		srv.granting[string(cookie)] = w
	}
	srv.mu.Unlock()
	args := Nlm4Testargs{Cookie: cookie, Exclusive: w.write, Alock: w.lock}
	var enc xdr.Marshaler = &args
	if !v4(w.peer.vers) {
		enc = &NlmTestargs{Cookie: cookie, Exclusive: w.write, Alock: lock1(&w.lock)}
	}
	if w.msg {
		if err := w.peer.call(srv.ctx, srv.PortmapPort, srv.CallbackTimeout, NLM_GRANTED_MSG, enc, nil); err != nil {
			srv.report(err)
		}
		return
	}
	r := res{vers: w.peer.vers}
	if err := w.peer.call(srv.ctx, srv.PortmapPort, srv.CallbackTimeout, NLM_GRANTED, enc, &r); err != nil {
		srv.report(err)
		return
	}
	if r.Stat.Stat != NLM4_GRANTED {
		srv.release(w)
	}
}

func (srv *Server) release(w *waiter) {
	srv.mu.Lock()
	srv.Locks.Unlock(w.file, w.o, w.start, w.end)
	srv.tidy(w.o)
	srv.mu.Unlock()
	srv.wake()
}

// grantedRes takes a client's answer to GRANTED_MSG.
func (srv *Server) grantedRes(vers uint32) rpc.Procedure {
	return func(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		r := res{vers: vers}
		if err := r.UnmarshalXDR(d); err != nil {
			return nil, rpc.GarbageArgs(err)
		}
		srv.mu.Lock()
		w := srv.granting[string(r.Cookie)]
		if w != nil && addrOf(c) == w.o.key.addr {
			delete(srv.granting, string(r.Cookie))
		} else {
			w = nil
		}
		srv.mu.Unlock()
		if w != nil && r.Stat.Stat != NLM4_GRANTED {
			srv.release(w)
		}
		return nil, nil
	}
}

func (srv *Server) shareProc(vers uint32, set bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := shareArgs(vers, d)
		if err != nil {
			return nil, err
		}
		r := Nlm4Shareres{Cookie: a.Cookie}
		if set {
			r.Stat = srv.share(ctx, c, a)
		} else {
			r.Stat = srv.unshare(c, &a.Share)
		}
		return encShareRes(vers, &r), nil
	}
}

// share takes a DOS share reservation: the access it asks for must not
// be one another holder denies, and it must not deny an access another
// holder has.
func (srv *Server) share(ctx context.Context, c *rpc.Call, a *Nlm4Shareargs) Nlm4Stats {
	if srv.inGrace() != a.Reclaim {
		return NLM4_DENIED_GRACE_PERIOD
	}
	if st := srv.check(ctx, c, a.Share.Fh); st != NLM4_GRANTED {
		return st
	}
	key := shareKey{host: a.Share.CallerName, addr: addrOf(c), oh: string(a.Share.Oh)}
	file := string(a.Share.Fh)
	srv.mu.Lock()
	list := srv.shares[file]
	for _, s := range list {
		if s.key != key && (int32(a.Share.Access)&int32(s.mode) != 0 || int32(a.Share.Mode)&int32(s.access) != 0) {
			srv.mu.Unlock()
			return NLM4_DENIED
		}
	}
	list = slices.DeleteFunc(list, func(s share) bool { return s.key == key })
	srv.shares[file] = append(list, share{key: key, mode: a.Share.Mode, access: a.Share.Access})
	srv.mu.Unlock()
	srv.monitor(a.Share.CallerName, c)
	return NLM4_GRANTED
}

func (srv *Server) unshare(c *rpc.Call, s *Nlm4Share) Nlm4Stats {
	key := shareKey{host: s.CallerName, addr: addrOf(c), oh: string(s.Oh)}
	file := string(s.Fh)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.setShares(file, slices.DeleteFunc(srv.shares[file], func(s share) bool { return s.key == key }))
	return NLM4_GRANTED
}

func (srv *Server) setShares(file string, list []share) {
	if len(list) == 0 {
		delete(srv.shares, file)
	} else {
		srv.shares[file] = list
	}
}

// monitor watches a host holding locks or shares through the status
// monitor, to release them when it reboots.
func (srv *Server) monitor(host string, c *rpc.Call) {
	if srv.Status == nil {
		return
	}
	ip, _ := remoteIP(c.Request.Remote)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if _, ok := srv.hosts[host]; ok {
		return
	}
	srv.hosts[host] = srv.Status.Watch(host, ip, func(string, int32) { srv.FreeAll(host) })
}

// FreeAll releases the locks, shares and blocked requests of a host, as
// when it reboots.
func (srv *Server) FreeAll(host string) {
	srv.free(host, "")
}

// free releases what a host holds from addr, or from any address if
// addr is empty.
func (srv *Server) free(host, addr string) {
	from := func(k ownerKey) bool { return k.host == host && (addr == "" || k.addr == addr) }
	srv.mu.Lock()
	gone := map[*owner]bool{}
	for k, o := range srv.owners {
		if from(k) {
			gone[o] = true
			delete(srv.owners, k)
		}
	}
	srv.Locks.DropOwners(func(x any) bool {
		o, _ := x.(*owner)
		return gone[o]
	})
	srv.blocked = slices.DeleteFunc(srv.blocked, func(w *waiter) bool { return gone[w.o] })
	maps.DeleteFunc(srv.granting, func(_ string, w *waiter) bool { return gone[w.o] })
	for f, list := range srv.shares {
		srv.setShares(f, slices.DeleteFunc(list, func(s share) bool {
			return from(ownerKey{host: s.key.host, addr: s.key.addr})
		}))
	}
	var stop func()
	if addr == "" {
		stop = srv.hosts[host]
		delete(srv.hosts, host)
	}
	srv.mu.Unlock()
	if stop != nil {
		stop()
	}
	srv.wake()
}

// freeAllProc serves FREE_ALL, which a host sends about itself when it
// restarts: only what it holds from the calling address goes, unless the
// call is local.
func (srv *Server) freeAllProc(vers uint32) rpc.Procedure {
	return func(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		n, err := notifyArgs(vers, d)
		if err != nil {
			return nil, err
		}
		addr := addrOf(c)
		if ip, ok := remoteIP(c.Request.Remote); !ok || ip.IsLoopback() {
			addr = ""
		}
		srv.free(n.Name, addr)
		return nil, nil
	}
}

// smNotify serves the call back of a local status monitor watching hosts
// for this lock manager, with my_proc NLMPROC4_SM_NOTIFY.
func (srv *Server) smNotify(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	st, err := decode[NlmSmStatus](d)
	if err != nil {
		return nil, err
	}
	if ip, ok := remoteIP(c.Request.Remote); !ok || ip.IsLoopback() {
		srv.FreeAll(st.MonName)
	}
	return nil, nil
}
