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

package nfs4

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/rpc"
)

// state is the server's client, open and lock state.
type state struct {
	srv   *Server
	mu    sync.Mutex
	boot  uint32
	start time.Time
	next  uint64

	clients map[Clientid4]*client
	// updates are SETCLIENTID callback updates awaiting confirmation.
	updates  map[Clientid4]*client
	stateids map[[NFS4_OTHER_SIZE]byte]*stateid
	shares   map[string][]*stateid // open states by file
	sessions map[Sessionid4]*session

	// grants are the directory delegations and layouts, by stateid and
	// by file; revoked those revoked their clients have yet to free.
	grants  map[[NFS4_OTHER_SIZE]byte]*grant
	byKey   map[string][]*grant
	revoked map[[NFS4_OTHER_SIZE]byte]*grant
	// changing counts the changes under way by file, during which no
	// grant is given.
	changing map[string]int
	// wanted are the files a change waits on a recall for, since when:
	// no grant is given on them before the change is made, or for a
	// lease, lest its holder take it back before the change is retried.
	wanted map[string]time.Time
	// failing are the data server errors clients reported, by file and
	// data server, within a lease.
	failing map[failKey]failure
	// layoutWants are the files whose block layouts were recalled for
	// another client's, by file (blocklayout.go).
	layoutWants map[string]layoutWant
	// fencing counts the preemptions under way by export, fences owns
	// them (blocklayout.go).
	fencing map[*export.Export]int
	fences  sync.WaitGroup
}

func newState(srv *Server) *state {
	// The boot verifier tells this instance's client IDs and stateids
	// from those of an earlier one, even started in the same second.
	var b [4]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails
	return &state{
		srv:      srv,
		boot:     binary.BigEndian.Uint32(b[:]) | 1,
		start:    srv.now(),
		clients:  map[Clientid4]*client{},
		updates:  map[Clientid4]*client{},
		stateids: map[[NFS4_OTHER_SIZE]byte]*stateid{},
		shares:   map[string][]*stateid{},
		sessions: map[Sessionid4]*session{},
		grants:   map[[NFS4_OTHER_SIZE]byte]*grant{},
		byKey:    map[string][]*grant{},
		revoked:  map[[NFS4_OTHER_SIZE]byte]*grant{},
		changing: map[string]int{},
		wanted:   map[string]time.Time{},
		failing:  map[failKey]failure{},
	}
}

func (st *state) inGrace() bool {
	return st.srv.now().Sub(st.start) < st.srv.Grace
}

// client is a client record, from SETCLIENTID or EXCHANGE_ID.
type client struct {
	st        *state
	id        Clientid4
	owner     string
	verf      Verifier4
	principal string
	confirmed bool
	minor     uint32

	// renewed is the last lease renewal, in Unix nanoseconds; revoked
	// is set once its state was dropped for an expired lease.
	renewed atomic.Int64
	revoked atomic.Bool
	// revokedN counts its revoked grants not freed yet.
	revokedN atomic.Int32

	// 4.0
	confirm Verifier4
	cb      CbClient4
	cbIdent Uint32T

	// 4.1
	seq       Sequenceid4
	csReply   *CREATESESSION4res
	sessions  map[Sessionid4]*session
	reclaimed bool
	enforce   Bitmap4 // SP4_MACH_CRED operations
	ds        bool    // uses the server as a pNFS data server

	openOwners map[string]*owner
	lockOwners map[string]*owner
}

func (cl *client) renew() { cl.renewed.Store(cl.st.srv.now().UnixNano()) }

func (cl *client) expired() bool {
	return cl.st.srv.now().Sub(time.Unix(0, cl.renewed.Load())) > cl.st.srv.Lease
}

// owner is an open or lock owner.
type owner struct {
	cl   *client
	name []byte
	lock bool
	// 4.0 sequencing: the last seqid and the reply it got.
	seqid     uint32
	started   bool
	last      *NfsResop4
	confirmed bool
	states    []*stateid
	// closed is the last state this 4.0 owner closed, see stateid.closed.
	closed *stateid
}

// Expired implements locks.Expirer: the locks of a client whose lease
// expired are broken on conflict, which revokes the client's state.
func (o *owner) Expired() bool {
	if !o.cl.expired() {
		return false
	}
	o.cl.revoked.Store(true)
	return true
}

// LockOwner describes the owner to clients denied a lock.
func (o *owner) LockOwner() (uint64, []byte) { return uint64(o.cl.id), o.name }

// stateid is an open or lock state.
type stateid struct {
	other [NFS4_OTHER_SIZE]byte
	seq   uint32
	owner *owner
	file  string

	// open states
	access, deny         uint32
	accessSeen, denySeen uint8
	locks                []*stateid

	// lock states
	open *stateid

	// closed marks a 4.0 open state kept after CLOSE until its owner's
	// next operation, to answer a retransmitted CLOSE.
	closed bool
}

func (s *stateid) wire() Stateid4 { return Stateid4{Seqid: Uint32T(s.seq), Other: s.other} }

// bump advances the seqid, wrapping past 0 to 1 (RFC 8881 8.2.2).
func (s *stateid) bump() { s.seq = s.seq%NFS4_UINT32_MAX + 1 }

// newOther returns a new stateid "other" of cl: the boot verifier, the
// client ID and a counter, so that a stateid of a client gone is told
// from a bad one.
func (st *state) newOther(cl *client) [NFS4_OTHER_SIZE]byte {
	st.next++
	var o [NFS4_OTHER_SIZE]byte
	binary.BigEndian.PutUint32(o[:], st.boot)
	binary.BigEndian.PutUint32(o[4:], uint32(cl.id))
	binary.BigEndian.PutUint32(o[8:], uint32(st.next))
	return o
}

func (st *state) newClientID() Clientid4 {
	st.next++
	return Clientid4(uint64(st.boot)<<32 | st.next&0xffffffff)
}

// principal names the caller for client records.
func principal(call *rpc.Call) string {
	switch {
	case call.Auth.Principal != "":
		return "gss:" + call.Auth.Principal
	case call.Auth.Sys != nil:
		return fmt.Sprintf("sys:%d", call.Auth.Sys.Uid)
	}
	return "none"
}

func randomVerifier() Verifier4 {
	var v Verifier4
	_, _ = rand.Read(v[:]) // crypto/rand.Read never fails
	return v
}

// lookupClient returns the client of a clientid. Called with st.mu.
func (st *state) lookupClient(id Clientid4, confirmed bool) (*client, Nfsstat4) {
	cl, ok := st.clients[id]
	switch {
	case !ok && uint32(id>>32) != st.boot:
		return nil, NFS4ERR_STALE_CLIENTID
	case !ok && confirmed:
		// A client of this instance whose lease expired.
		return nil, NFS4ERR_EXPIRED
	case !ok, confirmed && !cl.confirmed:
		return nil, NFS4ERR_STALE_CLIENTID
	case cl.revoked.Load():
		return nil, NFS4ERR_EXPIRED
	}
	return cl, NFS4_OK
}

// purge drops a client and its state. Called with st.mu.
func (st *state) purge(cl *client) {
	for _, owners := range []map[string]*owner{cl.openOwners, cl.lockOwners} {
		for _, o := range owners {
			for _, s := range o.states {
				st.dropState(s)
			}
		}
	}
	st.srv.Locks.DropOwners(func(o any) bool {
		ow, ok := o.(*owner)
		return ok && ow.cl == cl
	})
	for _, o := range cl.openOwners {
		if o.closed != nil {
			delete(st.stateids, o.closed.other)
		}
	}
	for id := range cl.sessions {
		delete(st.sessions, id)
	}
	st.purgeGrants(cl)
	delete(st.clients, cl.id)
}

// sweep purges the clients whose lease expired. Called with st.mu.
func (st *state) sweep() {
	for _, cl := range st.clients {
		if cl.expired() {
			st.purge(cl)
		}
	}
	for key, w := range st.wanted {
		if st.srv.now().Sub(w) >= st.srv.Lease {
			delete(st.wanted, key)
		}
	}
}

// dropState forgets a state. Called with st.mu.
func (st *state) dropState(s *stateid) {
	delete(st.stateids, s.other)
	if s.open == nil {
		shares := st.shares[s.file]
		for i, x := range shares {
			if x == s {
				shares = append(shares[:i], shares[i+1:]...)
				break
			}
		}
		if len(shares) == 0 {
			delete(st.shares, s.file)
		} else {
			st.shares[s.file] = shares
		}
		for _, l := range s.locks {
			st.dropState(l)
		}
	} else {
		o := s.open
		for i, x := range o.locks {
			if x == s {
				o.locks = append(o.locks[:i], o.locks[i+1:]...)
				break
			}
		}
		st.srv.Locks.Unlock(s.file, s.owner, 0, ^uint64(0))
	}
	ow := s.owner
	for i, x := range ow.states {
		if x == s {
			ow.states = append(ow.states[:i], ow.states[i+1:]...)
			break
		}
	}
}

// Special stateids.
var (
	anonOther   [NFS4_OTHER_SIZE]byte
	bypassOther = [NFS4_OTHER_SIZE]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	// invalidStateid is the special stateid CLOSE returns in 4.1.
	invalidStateid = Stateid4{Seqid: NFS4_UINT32_MAX}
)

// resolveSid replaces the 4.1 current stateid by its value.
func (c *compound) resolveSid(sid *Stateid4) (*Stateid4, Nfsstat4) {
	if c.minor > 0 && sid.Seqid == 1 && sid.Other == anonOther {
		if c.curSid == nil {
			return nil, NFS4ERR_BAD_STATEID
		}
		return c.curSid, NFS4_OK
	}
	return sid, NFS4_OK
}

// findState returns the state of a stateid. Called with st.mu.
func (c *compound) findState(sid *Stateid4) (*stateid, Nfsstat4) {
	sid, st := c.resolveSid(sid)
	if st != NFS4_OK {
		return nil, st
	}
	if sid.Other == anonOther || sid.Other == bypassOther {
		// Special stateids carry no state.
		return nil, NFS4ERR_BAD_STATEID
	}
	s, ok := c.srv.st.stateids[sid.Other]
	if !ok && c.minor == 0 {
		boot := binary.BigEndian.Uint32(sid.Other[:])
		id := Clientid4(uint64(boot)<<32 | uint64(binary.BigEndian.Uint32(sid.Other[4:])))
		switch {
		case boot != c.srv.st.boot:
			return nil, NFS4ERR_STALE_STATEID
		case c.srv.st.clients[id] == nil:
			return nil, NFS4ERR_EXPIRED
		}
	}
	if !ok || s.closed {
		return nil, NFS4ERR_BAD_STATEID
	}
	if s.owner.cl.revoked.Load() {
		return nil, NFS4ERR_EXPIRED
	}
	if c.minor > 0 && s.owner.cl != c.cl {
		return nil, NFS4ERR_BAD_STATEID
	}
	if c.minor == 0 || sid.Seqid != 0 {
		switch {
		case uint32(sid.Seqid) > s.seq:
			return nil, NFS4ERR_BAD_STATEID
		case uint32(sid.Seqid) < s.seq:
			return nil, NFS4ERR_OLD_STATEID
		}
	}
	if c.minor == 0 {
		s.owner.cl.renew()
	}
	return s, NFS4_OK
}

// checkIO validates the stateid of a READ, WRITE or SETATTR of size on
// f, and that it allows the access.
func (c *compound) checkIO(sid *Stateid4, f *file, write bool) Nfsstat4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	r, s := c.resolveSid(sid)
	if s != NFS4_OK {
		return s
	}
	if c.cl != nil && c.cl.ds {
		return NFS4_OK
	}
	key := f.key()
	if r.Other == anonOther || r.Other == bypassOther {
		if r.Other == bypassOther && !write {
			return NFS4_OK
		}
		deny := uint32(OPEN4_SHARE_DENY_READ)
		if write {
			deny = OPEN4_SHARE_DENY_WRITE
		}
		for _, o := range st.shares[key] {
			if o.deny&deny != 0 && !o.owner.cl.expired() {
				return NFS4ERR_LOCKED
			}
		}
		return NFS4_OK
	}
	x, s := c.findState(r)
	if s != NFS4_OK {
		return s
	}
	if x.file != key {
		return NFS4ERR_BAD_STATEID
	}
	open := x
	if x.open != nil {
		open = x.open
	}
	if c.minor == 0 && !open.owner.confirmed {
		return NFS4ERR_BAD_STATEID
	}
	// An open always has some access: only writes may lack it.
	if write && open.access&OPEN4_SHARE_ACCESS_WRITE == 0 {
		return NFS4ERR_OPENMODE
	}
	return NFS4_OK
}

// replay returns the reply of a 4.0 retransmission: its stateid is the
// one the request it repeats replaced (RFC 7530 9.1.9). Called with
// st.mu.
func (c *compound) replay(sid *Stateid4, seqid Seqid4, op NfsOpnum4) (NfsResop4, bool) {
	x, ok := c.srv.st.stateids[sid.Other]
	if c.minor > 0 || !ok {
		return NfsResop4{}, false
	}
	o := x.owner
	if !o.started || uint32(seqid) != o.seqid || o.last == nil || o.last.Resop != op {
		return NfsResop4{}, false
	}
	return *o.last, true
}

// seqOp runs a 4.0 seqid-mutating operation of owner o: a retransmission
// of the last one gets its reply again.
func (c *compound) seqOp(o *owner, seqid Seqid4, op NfsOpnum4, fn func() NfsResop4) NfsResop4 {
	if c.minor > 0 {
		return fn()
	}
	n := uint32(seqid)
	if o.started && n == o.seqid && o.last != nil {
		if o.last.Resop != op {
			return errResop(op, NFS4ERR_BAD_SEQID)
		}
		return *o.last
	}
	if o.started && n != o.seqid+1 {
		return errResop(op, NFS4ERR_BAD_SEQID)
	}
	if o.closed != nil {
		delete(c.srv.st.stateids, o.closed.other)
		o.closed = nil
	}
	r := fn()
	switch r.status() {
	case NFS4ERR_STALE_CLIENTID, NFS4ERR_STALE_STATEID, NFS4ERR_BAD_STATEID,
		NFS4ERR_BAD_SEQID, NFS4ERR_BADXDR, NFS4ERR_RESOURCE, NFS4ERR_NOFILEHANDLE, NFS4ERR_MOVED:
		return r
	}
	o.seqid, o.started, o.last = n, true, &r
	return r
}

// setclientid implements SETCLIENTID, RFC 7530 16.33.
func (c *compound) setclientid(a *SETCLIENTID4args) *SETCLIENTID4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweep()
	who := principal(c.call)
	id := string(a.Client.Id)
	var conf, unconf *client
	for _, cl := range st.clients {
		if cl.minor != 0 || cl.owner != id {
			continue
		}
		if cl.confirmed {
			conf = cl
		} else {
			unconf = cl
		}
	}
	if conf != nil && conf.principal != who && hasState(conf) {
		return &SETCLIENTID4res{Status: NFS4ERR_CLID_INUSE, ClientUsing: &Clientaddr4{}}
	}
	if unconf != nil {
		st.purge(unconf)
	}
	cl := &client{st: st, owner: id, verf: a.Client.Verifier, principal: who,
		confirm: randomVerifier(), cb: a.Callback, cbIdent: a.CallbackIdent,
		openOwners: map[string]*owner{}, lockOwners: map[string]*owner{}}
	if conf != nil && conf.verf == a.Client.Verifier {
		cl.id = conf.id // a callback update
	} else {
		cl.id = st.newClientID()
	}
	cl.renew()
	if conf != nil && conf.id == cl.id {
		st.updates[cl.id] = cl
	} else {
		delete(st.updates, conf.idOr0())
		st.clients[cl.id] = cl
	}
	return &SETCLIENTID4res{Status: NFS4_OK, Resok4: &SETCLIENTID4resok{Clientid: cl.id, SetclientidConfirm: cl.confirm}}
}

func (cl *client) idOr0() Clientid4 {
	if cl == nil {
		return 0
	}
	return cl.id
}

func hasState(cl *client) bool {
	if cl.expired() {
		return false
	}
	for _, o := range cl.openOwners {
		if len(o.states) > 0 {
			return true
		}
	}
	return len(cl.sessions) > 0
}

// setclientidConfirm implements SETCLIENTID_CONFIRM.
func (c *compound) setclientidConfirm(a *SETCLIENTIDCONFIRM4args) *SETCLIENTIDCONFIRM4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	who := principal(c.call)
	// A callback update waiting for confirmation.
	if cl, ok := st.updates[a.Clientid]; ok && cl.confirm == a.SetclientidConfirm {
		if cl.principal != who {
			return &SETCLIENTIDCONFIRM4res{Status: NFS4ERR_CLID_INUSE}
		}
		delete(st.updates, a.Clientid)
		old, ok := st.clients[a.Clientid]
		if !ok {
			return &SETCLIENTIDCONFIRM4res{Status: NFS4ERR_STALE_CLIENTID}
		}
		old.cb, old.cbIdent, old.confirm = cl.cb, cl.cbIdent, cl.confirm
		old.renew()
		return &SETCLIENTIDCONFIRM4res{Status: NFS4_OK}
	}
	cl, ok := st.clients[a.Clientid]
	if !ok || cl.minor != 0 {
		return &SETCLIENTIDCONFIRM4res{Status: NFS4ERR_STALE_CLIENTID}
	}
	if cl.principal != who {
		return &SETCLIENTIDCONFIRM4res{Status: NFS4ERR_CLID_INUSE}
	}
	if cl.confirm != a.SetclientidConfirm {
		return &SETCLIENTIDCONFIRM4res{Status: NFS4ERR_STALE_CLIENTID}
	}
	if !cl.confirmed {
		// A client reboot: its previous incarnation's state goes.
		for _, x := range st.clients {
			if x != cl && x.minor == 0 && x.confirmed && x.owner == cl.owner {
				st.purge(x)
			}
		}
		cl.confirmed = true
	}
	cl.renew()
	return &SETCLIENTIDCONFIRM4res{Status: NFS4_OK}
}

// renewOp implements RENEW.
func (c *compound) renewOp(a *RENEW4args) *RENEW4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	cl, s := st.lookupClient(a.Clientid, true)
	if s != NFS4_OK {
		return &RENEW4res{Status: s}
	}
	cl.renew()
	return &RENEW4res{Status: NFS4_OK}
}
