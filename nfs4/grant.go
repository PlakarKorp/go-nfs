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
	"context"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
)

type grantKind uint8

const (
	dirDeleg grantKind = iota + 1
	layoutGrant
)

// grant is a directory delegation or a layout: recallable state the
// server takes back before another client changes what it covers.
type grant struct {
	kind  grantKind
	other [NFS4_OTHER_SIZE]byte
	seq   uint32
	cl    *client
	// key is the file's key; it is also its protocol handle.
	key string
	exp *export.Export
	// recalled is when the recall went out, zero before.
	recalled time.Time

	// Directory delegations: the notifications granted, and the child
	// attributes they carry.
	notify     Bitmap4
	childAttrs Bitmap4

	// Layouts: their type, the iomodes held, a bit per Layoutiomode4.
	typ     Layouttype4
	iomodes uint32
}

func (g *grant) wire() Stateid4 { return Stateid4{Seqid: Uint32T(g.seq), Other: g.other} }

// addGrant records g. Called with st.mu.
func (st *state) addGrant(g *grant) {
	st.grants[g.other] = g
	st.byKey[g.key] = append(st.byKey[g.key], g)
}

// dropGrant forgets g. Called with st.mu.
func (st *state) dropGrant(g *grant) {
	delete(st.grants, g.other)
	gs := st.byKey[g.key]
	for i, x := range gs {
		if x == g {
			gs = append(gs[:i], gs[i+1:]...)
			break
		}
	}
	if len(gs) == 0 {
		delete(st.byKey, g.key)
	} else {
		st.byKey[g.key] = gs
	}
}

// revokeGrant drops g and remembers it was revoked, until its client
// frees it (RFC 8881 8.11.2). Called with st.mu, g live.
func (st *state) revokeGrant(g *grant) {
	st.fence(g)
	st.dropGrant(g)
	st.revoked[g.other] = g
	g.cl.revokedN.Add(1)
}

// purgeGrants drops the grants of a client being purged. Called with
// st.mu.
func (st *state) purgeGrants(cl *client) {
	for _, g := range st.grants {
		if g.cl == cl {
			st.fence(g)
			st.dropGrant(g)
		}
	}
	for o, g := range st.revoked {
		if g.cl == cl {
			delete(st.revoked, o)
		}
	}
}

// grantOf returns the grant of kind, any if 0, of a stateid of the
// session's client. Called with st.mu.
func (c *compound) grantOf(sid *Stateid4, kind grantKind) (*grant, Nfsstat4) {
	sid, s := c.resolveSid(sid)
	if s != NFS4_OK {
		return nil, s
	}
	g, ok := c.srv.st.grants[sid.Other]
	if !ok {
		if r, ok := c.srv.st.revoked[sid.Other]; ok && r.cl == c.cl && (kind == 0 || r.kind == kind) {
			return nil, NFS4ERR_DELEG_REVOKED
		}
		return nil, NFS4ERR_BAD_STATEID
	}
	if kind != 0 && g.kind != kind || g.cl != c.cl {
		return nil, NFS4ERR_BAD_STATEID
	}
	switch {
	case sid.Seqid == 0:
	case uint32(sid.Seqid) > g.seq:
		return nil, NFS4ERR_BAD_STATEID
	case uint32(sid.Seqid) < g.seq:
		return nil, NFS4ERR_OLD_STATEID
	}
	return g, NFS4_OK
}

// noNotify is a change no notification describes: it recalls.
const noNotify NotifyType4 = -1

// touch is a change about to be made to the file of key: to a directory
// in dir, which holders of its delegation may be told of with
// notification typ instead of a recall, or to a regular file, whose
// layouts it recalls.
type touch struct {
	key  string
	dir  *file
	typ  NotifyType4
	name string
	// old is the name a rename moves to name.
	old string
}

// dirTouch is a change to directory dir.
func dirTouch(dir *file, typ NotifyType4, name, old string) touch {
	return touch{key: dir.key(), dir: dir, typ: typ, name: name, old: old}
}

// changes are changes under way: the grants to notify once made.
type changes struct {
	ts     []touch
	notify []notifiee
}

type notifiee struct {
	g *grant
	t touch
}

// busy reports whether a grant on key may not be given now: a change is
// under way, or waits on a recall. Called with st.mu.
func (st *state) busy(key string) bool {
	w, ok := st.wanted[key] // the sweep forgets the changes not retried
	return st.changing[key] > 0 || ok && st.srv.now().Sub(w) < st.srv.Lease
}

// begin starts changes ts: other clients' grants on what they touch are
// recalled, but for directory delegations holding the notification
// describing the change. It returns NFS4ERR_DELAY until those recalled
// are returned or revoked, RFC 8881 10.9.4 and 12.5.5; otherwise end
// must follow the change.
func (c *compound) begin(ts ...touch) (*changes, Nfsstat4) {
	st := c.srv.st
	st.mu.Lock()
	cs := &changes{ts: ts}
	var recall []*grant
	wait := false
	now := c.srv.now()
	for _, t := range ts {
		for _, g := range append([]*grant(nil), st.byKey[t.key]...) {
			switch {
			case c.cl != nil && g.cl == c.cl && !recallsOwn(g, t):
				// A client knows its own changes.
			case g.cl.expired(), !g.recalled.IsZero() && now.Sub(g.recalled) > c.srv.Lease:
				st.revokeGrant(g)
			case !g.recalled.IsZero():
				wait = true
			case g.kind == dirDeleg && t.typ != noNotify && g.notify.Has(uint32(t.typ)):
				cs.notify = append(cs.notify, notifiee{g, t})
			default:
				g.recalled = now
				if g.kind == layoutGrant {
					g.seq++ // RFC 8881 12.5.3: a recall moves the stateid on
				}
				recall = append(recall, g)
			}
		}
	}
	for _, t := range ts {
		st.changing[t.key]++
	}
	st.mu.Unlock()
	for _, g := range recall {
		c.srv.recall(c.ctx, g)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, g := range recall {
		if st.grants[g.other] == g {
			wait = true
		}
	}
	for _, t := range ts {
		if wait {
			st.wanted[t.key] = now
		} else {
			delete(st.wanted, t.key)
		}
	}
	if wait {
		cs.release(st)
		return nil, NFS4ERR_DELAY
	}
	return cs, NFS4_OK
}

// release ends the changes. Called with st.mu.
func (cs *changes) release(st *state) {
	for _, t := range cs.ts {
		if st.changing[t.key]--; st.changing[t.key] == 0 {
			delete(st.changing, t.key)
		}
	}
}

// end ends changes, telling the holders to notify of them when made.
func (cs *changes) end(c *compound, made bool) {
	if made {
		for _, n := range cs.notify {
			c.notifyOf(n.g, n.t)
		}
	}
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	cs.release(st)
}

// recall sends the recall of g. A client unreachable loses it; one not
// holding it any more drops it.
func (srv *Server) recall(ctx context.Context, g *grant) {
	st := srv.st
	st.mu.Lock()
	op := NfsCbArgop4{Argop: OP_CB_RECALL, Opcbrecall: &CBRECALL4args{Stateid: g.wire(), Fh: NfsFh4(g.key)}}
	gone := NFS4ERR_BAD_STATEID
	if g.kind == layoutGrant {
		gone = NFS4ERR_NOMATCHING_LAYOUT
		op = NfsCbArgop4{Argop: OP_CB_LAYOUTRECALL, Opcblayoutrecall: &CBLAYOUTRECALL4args{
			CloraType: g.typ, CloraIomode: LAYOUTIOMODE4_ANY, CloraChanged: true,
			CloraRecall: Layoutrecall4{LorRecalltype: LAYOUTRECALL4_FILE, LorLayout: &LayoutrecallFile4{
				LorFh: NfsFh4(g.key), LorLength: Length4(NFS4_UINT64_MAX), LorStateid: g.wire()}},
		}}
	}
	st.mu.Unlock()
	status, err := srv.callback(ctx, g.cl, op)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.grants[g.other] != g {
		return // returned meanwhile
	}
	switch {
	case err != nil:
		st.revokeGrant(g)
	case status == gone:
		st.dropGrant(g)
	}
}
