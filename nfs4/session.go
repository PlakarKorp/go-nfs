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
	"cmp"
	"crypto/rand"
	"fmt"
	"os"
	"sync"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Channel limits granted to sessions.
const (
	maxSlots      = 64
	maxSessionOps = 64
	maxCached     = 64 << 10
	maxBackSlots  = 4
	// sizeSlack covers the RPC and COMPOUND overhead around MaxIO.
	sizeSlack = 64 << 10
	// minChannel is the smallest request or response size of a channel:
	// room for SEQUENCE and a small operation.
	minChannel = 128
	// minBackChannel is that of a back channel: CB_SEQUENCE and
	// CB_RECALL.
	minBackChannel = 256
)

// session is an NFSv4.1 session.
type session struct {
	id   Sessionid4
	cl   *client
	fore ChannelAttrs4
	back ChannelAttrs4
	cb   Uint32T

	mu    sync.Mutex
	slots []slot
	conns map[*rpc.Conn]ChannelDirFromServer4
	// cbAuth authenticates callbacks, nil when the server has no flavor
	// the client accepts.
	cbAuth rpc.ClientAuth

	cbMu  sync.Mutex
	cbSeq Sequenceid4
}

type slot struct {
	seq  Sequenceid4
	busy bool
	// reply is the encoded reply of the last request, nil when the
	// client did not ask to cache it.
	reply []byte
}

// encoded is an already encoded COMPOUND4res, sent as is on replay.
type encoded []byte

func (e encoded) MarshalXDR(enc *xdr.Encoder) error {
	enc.PutFixedOpaque(e)
	return nil
}

func (srv *Server) scope() []byte {
	h, _ := os.Hostname() // "" on error
	return []byte(cmp.Or(srv.Scope, h, "go-nfs"))
}

// exchangeID implements EXCHANGE_ID, RFC 8881 18.35.
func (c *compound) exchangeID(a *EXCHANGEID4args) *EXCHANGEID4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	fail := func(s Nfsstat4) *EXCHANGEID4res { return &EXCHANGEID4res{EirStatus: s} }
	known := Uint32T(EXCHGID4_FLAG_SUPP_MOVED_REFER | EXCHGID4_FLAG_SUPP_MOVED_MIGR |
		EXCHGID4_FLAG_BIND_PRINC_STATEID | EXCHGID4_FLAG_MASK_PNFS | EXCHGID4_FLAG_UPD_CONFIRMED_REC_A)
	if c.minor >= 2 {
		known |= EXCHGID4_FLAG_SUPP_FENCE_OPS // RFC 7862 14.1
	}
	if a.EiaFlags&^known != 0 {
		return fail(NFS4ERR_INVAL)
	}
	var enforce Bitmap4
	switch a.EiaStateProtect.SpaHow {
	case SP4_NONE:
	case SP4_MACH_CRED:
		if c.call.Auth.Principal == "" || a.EiaStateProtect.SpaMachOps == nil {
			return fail(NFS4ERR_INVAL)
		}
		enforce = a.EiaStateProtect.SpaMachOps.SpoMustEnforce.And(machOps)
	default:
		return fail(NFS4ERR_ENCR_ALG_UNSUPP)
	}
	st.sweep()
	who := principal(c.call)
	id := string(a.EiaClientowner.CoOwnerid)
	var conf, unconf *client
	for _, cl := range st.clients {
		if cl.minor == 0 || cl.owner != id {
			continue
		}
		if cl.confirmed {
			conf = cl
		} else {
			unconf = cl
		}
	}
	var cl *client
	switch {
	case a.EiaFlags&EXCHGID4_FLAG_UPD_CONFIRMED_REC_A != 0:
		switch {
		case conf == nil:
			return fail(NFS4ERR_NOENT)
		case conf.principal != who:
			return fail(NFS4ERR_PERM)
		case conf.verf != a.EiaClientowner.CoVerifier:
			return fail(NFS4ERR_NOT_SAME)
		}
		cl = conf
	case conf != nil && conf.principal != who && hasState(conf):
		return fail(NFS4ERR_CLID_INUSE)
	case conf != nil && conf.principal == who && conf.verf == a.EiaClientowner.CoVerifier:
		cl = conf
	default:
		if conf != nil && conf.principal != who {
			st.purge(conf)
		}
		if unconf != nil {
			st.purge(unconf)
		}
		cl = &client{st: st, id: st.newClientID(), owner: id, verf: a.EiaClientowner.CoVerifier,
			principal: who, minor: max(c.minor, 1), seq: 1, sessions: map[Sessionid4]*session{},
			openOwners: map[string]*owner{}, lockOwners: map[string]*owner{}}
		st.clients[cl.id] = cl
	}
	cl.renew()
	cl.enforce = enforce
	flags := c.srv.pnfsFlags(a.EiaFlags)
	cl.ds = flags&EXCHGID4_FLAG_USE_PNFS_DS != 0
	if cl.confirmed {
		flags |= EXCHGID4_FLAG_CONFIRMED_R
	}
	sp := StateProtect4R{SprHow: SP4_NONE}
	if a.EiaStateProtect.SpaHow == SP4_MACH_CRED {
		sp = StateProtect4R{SprHow: SP4_MACH_CRED, SprMachOps: &StateProtectOps4{SpoMustEnforce: enforce, SpoMustAllow: machAllow}}
	}
	scope := c.srv.scope()
	return &EXCHANGEID4res{EirStatus: NFS4_OK, EirResok4: &EXCHANGEID4resok{
		EirClientid:     cl.id,
		EirSequenceid:   cl.seq,
		EirFlags:        flags,
		EirStateProtect: sp,
		EirServerOwner:  ServerOwner4{SoMajorId: scope},
		EirServerScope:  scope,
		EirServerImplId: []NfsImplId4{{NiiDomain: Utf8strCis("github.com"), NiiName: Utf8strCs("PlakarKorp/go-nfs")}},
	}}
}

// machOps are the operations SP4_MACH_CRED protects; machAllow those it
// lets other principals run.
var (
	machOps = Bitmap(uint32(OP_BIND_CONN_TO_SESSION), uint32(OP_EXCHANGE_ID), uint32(OP_CREATE_SESSION),
		uint32(OP_DESTROY_SESSION), uint32(OP_DESTROY_CLIENTID))
	machAllow = Bitmap(uint32(OP_CLOSE), uint32(OP_LOCKU), uint32(OP_FREE_STATEID), uint32(OP_TEST_STATEID))
)

// machCred checks SP4_MACH_CRED for op on client cl.
func (c *compound) machCred(cl *client, op NfsOpnum4) Nfsstat4 {
	if cl.enforce.Has(uint32(op)) && principal(c.call) != cl.principal {
		return NFS4ERR_ACCESS
	}
	return NFS4_OK
}

// negotiate clamps a channel's attributes to the server's limits.
func negotiate(a ChannelAttrs4, slots, ops uint32, back bool) ChannelAttrs4 {
	out := ChannelAttrs4{
		CaMaxrequestsize:        min(a.CaMaxrequestsize, MaxIO+sizeSlack),
		CaMaxresponsesize:       min(a.CaMaxresponsesize, MaxIO+sizeSlack),
		CaMaxresponsesizeCached: min(a.CaMaxresponsesizeCached, maxCached),
		CaMaxoperations:         min(a.CaMaxoperations, Count4(ops)),
		CaMaxrequests:           max(min(a.CaMaxrequests, Count4(slots)), 1),
	}
	if back {
		out.CaMaxresponsesizeCached = 0
	}
	return out
}

// createSession implements CREATE_SESSION, RFC 8881 18.36.
func (c *compound) createSession(a *CREATESESSION4args) *CREATESESSION4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	fail := func(s Nfsstat4) *CREATESESSION4res { return &CREATESESSION4res{CsrStatus: s} }
	cl, ok := st.clients[a.CsaClientid]
	if !ok || cl.minor == 0 {
		return fail(NFS4ERR_STALE_CLIENTID)
	}
	if s := c.machCred(cl, OP_CREATE_SESSION); s != NFS4_OK {
		return fail(s)
	}
	switch a.CsaSequence {
	case cl.seq:
	case cl.seq - 1:
		if cl.csReply != nil {
			return cl.csReply
		}
		return fail(NFS4ERR_SEQ_MISORDERED)
	default:
		return fail(NFS4ERR_SEQ_MISORDERED)
	}
	if !cl.confirmed && cl.principal != principal(c.call) {
		return fail(NFS4ERR_CLID_INUSE)
	}
	if !cl.confirmed && cl.expired() {
		// RFC 8881 18.35.4: an unconfirmed record lives one lease.
		delete(st.clients, cl.id)
		return fail(NFS4ERR_STALE_CLIENTID)
	}
	if a.CsaFlags&^(CREATE_SESSION4_FLAG_PERSIST|CREATE_SESSION4_FLAG_CONN_BACK_CHAN|CREATE_SESSION4_FLAG_CONN_RDMA) != 0 {
		return fail(NFS4ERR_INVAL)
	}
	fore, back := a.CsaForeChanAttrs, a.CsaBackChanAttrs
	if fore.CaMaxrequestsize < minChannel || fore.CaMaxresponsesize < minChannel || fore.CaMaxoperations < 2 ||
		back.CaMaxrequestsize < minBackChannel || back.CaMaxresponsesize < minBackChannel || back.CaMaxoperations < 2 {
		return fail(NFS4ERR_TOOSMALL)
	}
	if !cl.confirmed {
		for _, x := range st.clients {
			if x != cl && x.minor > 0 && x.confirmed && x.owner == cl.owner {
				st.purge(x)
			}
		}
		cl.confirmed = true
	}
	s := &session{cl: cl, cb: a.CsaCbProgram, conns: map[*rpc.Conn]ChannelDirFromServer4{}, cbAuth: cbAuthOf(a.CsaSecParms)}
	o := st.newOther(cl)
	copy(s.id[:], o[:])
	_, _ = rand.Read(s.id[len(o):]) // crypto/rand.Read never fails
	s.fore = negotiate(fore, maxSlots, maxSessionOps, false)
	s.back = negotiate(back, maxBackSlots, maxSessionOps, true)
	s.slots = make([]slot, s.fore.CaMaxrequests)
	flags := Uint32T(0)
	if conn := c.call.Request.Conn; conn != nil {
		dir := CDFS4_FORE
		if a.CsaFlags&CREATE_SESSION4_FLAG_CONN_BACK_CHAN != 0 {
			dir = CDFS4_BOTH
			flags |= CREATE_SESSION4_FLAG_CONN_BACK_CHAN
		}
		s.conns[conn] = dir
	}
	st.sessions[s.id] = s
	cl.sessions[s.id] = s
	cl.renew()
	res := &CREATESESSION4res{CsrStatus: NFS4_OK, CsrResok4: &CREATESESSION4resok{
		CsrSessionid: s.id, CsrSequence: a.CsaSequence, CsrFlags: flags,
		CsrForeChanAttrs: s.fore, CsrBackChanAttrs: s.back,
	}}
	cl.csReply = res
	cl.seq++
	return res
}

func (c *compound) destroySession(a *DESTROYSESSION4args) *DESTROYSESSION4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[a.DsaSessionid]
	if !ok {
		return &DESTROYSESSION4res{DsrStatus: NFS4ERR_BADSESSION}
	}
	if x := c.machCred(s.cl, OP_DESTROY_SESSION); x != NFS4_OK {
		return &DESTROYSESSION4res{DsrStatus: x}
	}
	if c.sess == s && c.i != len(c.ops)-1 {
		return &DESTROYSESSION4res{DsrStatus: NFS4ERR_NOT_ONLY_OP}
	}
	delete(st.sessions, s.id)
	delete(s.cl.sessions, s.id)
	return &DESTROYSESSION4res{DsrStatus: NFS4_OK}
}

func (c *compound) destroyClientid(a *DESTROYCLIENTID4args) *DESTROYCLIENTID4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	cl, ok := st.clients[a.DcaClientid]
	if !ok || cl.minor == 0 {
		return &DESTROYCLIENTID4res{DcrStatus: NFS4ERR_STALE_CLIENTID}
	}
	if s := c.machCred(cl, OP_DESTROY_CLIENTID); s != NFS4_OK {
		return &DESTROYCLIENTID4res{DcrStatus: s}
	}
	if len(cl.sessions) > 0 || hasState(cl) {
		return &DESTROYCLIENTID4res{DcrStatus: NFS4ERR_CLIENTID_BUSY}
	}
	st.purge(cl)
	return &DESTROYCLIENTID4res{DcrStatus: NFS4_OK}
}

func (c *compound) bindConn(a *BINDCONNTOSESSION4args) *BINDCONNTOSESSION4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[a.BctsaSessid]
	if !ok {
		return &BINDCONNTOSESSION4res{BctsrStatus: NFS4ERR_BADSESSION}
	}
	if x := c.machCred(s.cl, OP_BIND_CONN_TO_SESSION); x != NFS4_OK {
		return &BINDCONNTOSESSION4res{BctsrStatus: x}
	}
	var dir ChannelDirFromServer4
	switch a.BctsaDir {
	case CDFC4_FORE:
		dir = CDFS4_FORE
	case CDFC4_BACK:
		dir = CDFS4_BACK
	case CDFC4_FORE_OR_BOTH, CDFC4_BACK_OR_BOTH:
		dir = CDFS4_BOTH
	default:
		return &BINDCONNTOSESSION4res{BctsrStatus: NFS4ERR_INVAL}
	}
	conn := c.call.Request.Conn
	if conn == nil {
		return &BINDCONNTOSESSION4res{BctsrStatus: NFS4ERR_INVAL}
	}
	s.mu.Lock()
	s.conns[conn] = dir
	s.mu.Unlock()
	s.cl.renew()
	return &BINDCONNTOSESSION4res{BctsrStatus: NFS4_OK, BctsrResok4: &BINDCONNTOSESSION4resok{BctsrSessid: s.id, BctsrDir: dir}}
}

func (c *compound) backchannelCtl(a *BACKCHANNELCTL4args) *BACKCHANNELCTL4res {
	c.sess.mu.Lock()
	c.sess.cb = a.BcaCbProgram
	c.sess.cbAuth = cbAuthOf(a.BcaSecParms)
	c.sess.mu.Unlock()
	return &BACKCHANNELCTL4res{BcrStatus: NFS4_OK}
}

func (c *compound) reclaimComplete(a *RECLAIMCOMPLETE4args) *RECLAIMCOMPLETE4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if a.RcaOneFs {
		return &RECLAIMCOMPLETE4res{RcrStatus: NFS4_OK}
	}
	if c.cl.reclaimed {
		return &RECLAIMCOMPLETE4res{RcrStatus: NFS4ERR_COMPLETE_ALREADY}
	}
	c.cl.reclaimed = true
	return &RECLAIMCOMPLETE4res{RcrStatus: NFS4_OK}
}

// sequenced runs a compound that starts with SEQUENCE, RFC 8881 18.46.
func (c *compound) sequenced(res *COMPOUND4res, bad *NfsResop4, size int) (xdr.Marshaler, error) {
	a := c.ops[0].Opsequence
	fail := func(s Nfsstat4) (xdr.Marshaler, error) {
		res.Resarray = []NfsResop4{errResop(OP_SEQUENCE, s)}
		res.Status = s
		return res, nil
	}
	st := c.srv.st
	st.mu.Lock()
	s, ok := st.sessions[a.SaSessionid]
	st.mu.Unlock()
	if !ok {
		return fail(NFS4ERR_BADSESSION)
	}
	switch {
	case uint32(a.SaSlotid) >= uint32(len(s.slots)):
		return fail(NFS4ERR_BADSLOT)
	case size > int(s.fore.CaMaxrequestsize):
		return fail(NFS4ERR_REQ_TOO_BIG)
	case len(c.ops) > int(s.fore.CaMaxoperations):
		return fail(NFS4ERR_TOO_MANY_OPS)
	}
	// A reply cannot be smaller than SEQUENCE's alone: refused before
	// the slot is used, as no reply could be sent or cached.
	var me xdr.Encoder
	least := COMPOUND4res{Tag: res.Tag, Resarray: []NfsResop4{c.seqRes(s, a)}}
	_ = least.MarshalXDR(&me) // a tag and SEQUENCE's result encode
	switch {
	case len(me.Bytes()) > int(s.fore.CaMaxresponsesize):
		return fail(NFS4ERR_REP_TOO_BIG)
	case a.SaCachethis && len(me.Bytes()) > int(s.fore.CaMaxresponsesizeCached):
		return fail(NFS4ERR_REP_TOO_BIG_TO_CACHE)
	}
	s.mu.Lock()
	sl := &s.slots[a.SaSlotid]
	switch {
	case a.SaSequenceid == sl.seq+1 && sl.busy:
		// RFC 8881 2.10.6.2: a retry of the request in progress.
		s.mu.Unlock()
		return fail(NFS4ERR_DELAY)
	case a.SaSequenceid == sl.seq && sl.reply != nil:
		reply := sl.reply
		s.mu.Unlock()
		return encoded(reply), nil
	case a.SaSequenceid == sl.seq:
		s.mu.Unlock()
		if len(c.ops) == 1 {
			return fail(NFS4ERR_RETRY_UNCACHED_REP)
		}
		res.Resarray = []NfsResop4{c.seqRes(s, a), errResop(c.ops[1].Argop, NFS4ERR_RETRY_UNCACHED_REP)}
		res.Status = NFS4ERR_RETRY_UNCACHED_REP
		return res, nil
	case a.SaSequenceid != sl.seq+1:
		s.mu.Unlock()
		return fail(NFS4ERR_SEQ_MISORDERED)
	}
	sl.busy = true
	s.mu.Unlock()

	s.cl.renew()
	c.sess, c.cl = s, s.cl
	res.Resarray = []NfsResop4{c.seqRes(s, a)}
	c.run(res, bad, 1)
	c.limitReply(res, int(s.fore.CaMaxresponsesize), NFS4ERR_REP_TOO_BIG)
	cache := a.SaCachethis || len(c.ops) == 1
	if cache {
		c.limitReply(res, int(s.fore.CaMaxresponsesizeCached), NFS4ERR_REP_TOO_BIG_TO_CACHE)
	}
	var e xdr.Encoder
	err := res.MarshalXDR(&e)
	s.mu.Lock()
	// The slot moves on even when the reply cannot be sent: a retry must
	// not run the operations again.
	sl.busy = false
	sl.seq = a.SaSequenceid
	sl.reply = nil
	if cache && err == nil {
		sl.reply = e.Bytes()
	}
	s.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("compound reply: %w", err)
	}
	return encoded(e.Bytes()), nil
}

func (c *compound) seqRes(s *session, a *SEQUENCE4args) NfsResop4 {
	var flags Uint32T
	if s.cl.revoked.Load() {
		flags |= SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED
	}
	if s.cl.revokedN.Load() > 0 {
		flags |= SEQ4_STATUS_RECALLABLE_STATE_REVOKED
	}
	high := Slotid4(len(s.slots) - 1)
	return NfsResop4{Resop: OP_SEQUENCE, Opsequence: &SEQUENCE4res{SrStatus: NFS4_OK, SrResok4: &SEQUENCE4resok{
		SrSessionid: s.id, SrSequenceid: a.SaSequenceid, SrSlotid: a.SaSlotid,
		SrHighestSlotid: high, SrTargetHighestSlotid: high, SrStatusFlags: flags,
	}}}
}

// limitReply replaces the first result that makes the reply larger than
// limit by error st.
func (c *compound) limitReply(res *COMPOUND4res, limit int, st Nfsstat4) {
	var e xdr.Encoder
	// Status, tag and count.
	_ = res.Status.MarshalXDR(&e)
	_ = res.Tag.MarshalXDR(&e)
	e.PutUint32(0)
	for i := range res.Resarray {
		_ = res.Resarray[i].MarshalXDR(&e) // in-memory results encode
		if len(e.Bytes()) > limit && i > 0 {
			res.Resarray = append(res.Resarray[:i], errResop(res.Resarray[i].Resop, st))
			res.Status = st
			return
		}
	}
}
