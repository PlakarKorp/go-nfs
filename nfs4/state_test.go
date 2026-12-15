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
	"net"
	"strconv"
	"testing"

	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

const (
	rd   = nfs4.OPEN4_SHARE_ACCESS_READ
	wr   = nfs4.OPEN4_SHARE_ACCESS_WRITE
	both = nfs4.OPEN4_SHARE_ACCESS_BOTH
)

// opener opens files for one open owner, tracking its 4.0 seqid.
type opener struct {
	w     *wire
	owner string
	seq   uint32
}

func (w *wire) owner(name string) *opener { return &opener{w: w, owner: name} }

func (o *opener) args(name string, access, deny uint32, how *nfs4.Createhow4) *nfs4.OPEN4args {
	a := &nfs4.OPEN4args{
		Seqid: nfs4.Seqid4(o.seq), ShareAccess: nfs4.Uint32T(access), ShareDeny: nfs4.Uint32T(deny),
		Owner: nfs4.OpenOwner4{Clientid: o.w.c.ClientID(), Owner: []byte(o.owner)},
		Claim: nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4(name)},
	}
	if how != nil {
		a.Openhow = nfs4.Openflag4{Opentype: nfs4.OPEN4_CREATE, How: how}
	}
	return a
}

// st opens and returns the status, confirming 4.0 opens.
func (o *opener) st(name string, access, deny uint32, how *nfs4.Createhow4) (nfs4.Stateid4, []byte, nfs4.Nfsstat4) {
	o.w.t.Helper()
	res, err := o.w.c.Compound(context.Background(), []nfs4.NfsArgop4{putfh(o.w.root),
		{Argop: nfs4.OP_OPEN, Opopen: o.args(name, access, deny, how)}, getfh()})
	if st := nfs4.StatusOf(err); st != nfs4.NFS4_OK {
		if err != nil && st == nfs4.NFS4_OK {
			o.w.t.Fatal(err)
		}
		if st != nfs4.NFS4ERR_BAD_SEQID && st != nfs4.NFS4ERR_STALE_CLIENTID {
			o.seq++
		}
		return nfs4.Stateid4{}, nil, st
	}
	if err != nil {
		o.w.t.Fatal(err)
	}
	o.seq++
	ok := res.Resarray[1].Opopen.Resok4
	sid, fh := ok.Stateid, res.Resarray[2].Opgetfh.Resok4.Object
	if ok.Rflags&nfs4.OPEN4_RESULT_CONFIRM != 0 {
		r := o.w.ok(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_CONFIRM, OpopenConfirm: &nfs4.OPENCONFIRM4args{OpenStateid: sid, Seqid: nfs4.Seqid4(o.seq)}})
		o.seq++
		sid = r[1].OpopenConfirm.Resok4.OpenStateid
	}
	return sid, fh, nfs4.NFS4_OK
}

func (o *opener) open(name string, access, deny uint32, how *nfs4.Createhow4) (nfs4.Stateid4, []byte) {
	o.w.t.Helper()
	sid, fh, st := o.st(name, access, deny, how)
	if st != nfs4.NFS4_OK {
		o.w.t.Fatalf("open %s: %v", name, st)
	}
	return sid, fh
}

func unchecked() *nfs4.Createhow4 {
	f, _ := nfs4.Attrs{}.Encode()
	return &nfs4.Createhow4{Mode: nfs4.UNCHECKED4, Createattrs: &f}
}

func guarded() *nfs4.Createhow4 {
	f, _ := nfs4.Attrs{}.Encode()
	return &nfs4.Createhow4{Mode: nfs4.GUARDED4, Createattrs: &f}
}

func readOp(sid nfs4.Stateid4, off, n int) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READ, Opread: &nfs4.READ4args{Stateid: sid, Offset: nfs4.Offset4(off), Count: nfs4.Count4(n)}}
}

func writeOp(sid nfs4.Stateid4, off int, data []byte) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_WRITE, Opwrite: &nfs4.WRITE4args{Stateid: sid, Offset: nfs4.Offset4(off), Stable: nfs4.FILE_SYNC4, Data: data}}
}

func closeOp(o *opener, sid nfs4.Stateid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{Seqid: nfs4.Seqid4(o.seq), OpenStateid: sid}}
}

var (
	anonSid   = nfs4.Stateid4{}
	bypassSid = nfs4.Stateid4{Seqid: 0xffffffff, Other: [12]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	bogusSid  = nfs4.Stateid4{Seqid: 1, Other: [12]byte{9, 9, 9}}
)

func TestOpenCreate(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			o := w.owner("o")
			sid, fh := o.open("f", both, 0, unchecked())
			w.ok(putfh(fh), closeOp(o, sid))
			o.seq++
			if _, _, st := o.st("f", both, 0, guarded()); st != nfs4.NFS4ERR_EXIST {
				t.Fatalf("GUARDED on existing: %v", st)
			}
			if _, _, st := o.st("nope", rd, 0, nil); st != nfs4.NFS4ERR_NOENT {
				t.Fatalf("open missing: %v", st)
			}
			w.ok(putfh(w.root), mkdir("d"))
			w.ok(putfh(w.root), symlink("l", "f"))
			if _, _, st := o.st("d", rd, 0, nil); st != nfs4.NFS4ERR_ISDIR {
				t.Fatalf("open dir: %v", st)
			}
			if _, _, st := o.st("l", rd, 0, nil); st != nfs4.NFS4ERR_SYMLINK {
				t.Fatalf("open symlink: %v", st)
			}
			if _, _, st := o.st("x", 0, 0, unchecked()); st != nfs4.NFS4ERR_INVAL {
				t.Fatalf("open without access: %v", st)
			}
			verf := nfs4.Verifier4{1, 2, 3}
			excl := &nfs4.Createhow4{Mode: nfs4.EXCLUSIVE4, Createverf: verf}
			if m.minor != nfs4.MinorV40 {
				f, _ := nfs4.Attrs{}.Encode()
				excl = &nfs4.Createhow4{Mode: nfs4.EXCLUSIVE4_1, ChCreateboth: &nfs4.Creatverfattr{CvaVerf: verf, CvaAttrs: f}}
			}
			sid, fh = o.open("e", both, 0, excl)
			w.ok(putfh(fh), closeOp(o, sid))
			o.seq++
			// The same verifier is a retransmission and succeeds.
			sid, fh = o.open("e", both, 0, excl)
			w.ok(putfh(fh), closeOp(o, sid))
			o.seq++
			excl2 := *excl
			if m.minor != nfs4.MinorV40 {
				cb := *excl.ChCreateboth
				cb.CvaVerf = nfs4.Verifier4{9}
				excl2.ChCreateboth = &cb
			} else {
				excl2.Createverf = nfs4.Verifier4{9}
			}
			if _, _, st := o.st("e", both, 0, &excl2); st != nfs4.NFS4ERR_EXIST {
				t.Fatalf("EXCLUSIVE with another verifier: %v", st)
			}
			// CLAIM_PREVIOUS outside of the grace period.
			a := o.args("", rd, 0, nil)
			a.Claim = nfs4.OpenClaim4{Claim: nfs4.CLAIM_PREVIOUS, DelegateType: nfs4.OPEN_DELEGATE_NONE}
			if st := w.st(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN, Opopen: a}); st != nfs4.NFS4ERR_NO_GRACE {
				t.Fatalf("CLAIM_PREVIOUS: %v", st)
			}
		})
	}
}

func TestShareAndIO(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			a, b := w.owner("a"), w.owner("b")
			// Read first, so that a downgrade back to read is allowed.
			a.open("f", rd, 0, unchecked())
			sa, fh := a.open("f", both, nfs4.OPEN4_SHARE_DENY_WRITE, nil)
			if _, _, st := b.st("f", wr, 0, nil); st != nfs4.NFS4ERR_SHARE_DENIED {
				t.Fatalf("write open against deny write: %v", st)
			}
			if _, _, st := b.st("f", rd, nfs4.OPEN4_SHARE_DENY_READ, nil); st != nfs4.NFS4ERR_SHARE_DENIED {
				t.Fatalf("deny read against a reader: %v", st)
			}
			sb, _ := b.open("f", rd, 0, nil)
			w.ok(putfh(fh), writeOp(sa, 0, []byte("hello")))
			if st := w.st(putfh(fh), writeOp(sb, 0, []byte("x"))); st != nfs4.NFS4ERR_OPENMODE {
				t.Fatalf("write with a read open: %v", st)
			}
			// Anonymous writes are refused by the deny reservation.
			if st := w.st(putfh(fh), writeOp(anonSid, 0, []byte("x"))); st != nfs4.NFS4ERR_LOCKED && st != nfs4.NFS4ERR_SHARE_DENIED {
				t.Fatalf("anonymous write against deny write: %v", st)
			}
			for _, sid := range []nfs4.Stateid4{sb, anonSid, bypassSid} {
				r := w.ok(putfh(fh), readOp(sid, 0, 100))
				if string(r[1].Opread.Resok4.Data) != "hello" || !r[1].Opread.Resok4.Eof {
					t.Fatalf("read: %+v", r[1].Opread.Resok4)
				}
			}
			if st := w.st(putfh(fh), readOp(bogusSid, 0, 1)); st != nfs4.NFS4ERR_BAD_STATEID && st != nfs4.NFS4ERR_STALE_STATEID {
				t.Fatalf("read with a bogus stateid: %v", st)
			}
			old := sa
			old.Seqid += 5
			if st := w.st(putfh(fh), readOp(old, 0, 1)); st != nfs4.NFS4ERR_BAD_STATEID && st != nfs4.NFS4ERR_OLD_STATEID {
				t.Fatalf("read with a future seqid: %v", st)
			}
			if st := w.st(putfh(w.root), readOp(anonSid, 0, 1)); st != nfs4.NFS4ERR_ISDIR {
				t.Fatalf("read of a dir: %v", st)
			}
			if st := w.st(putfh(w.root), nfs4.NfsArgop4{Argop: nfs4.OP_COMMIT, Opcommit: &nfs4.COMMIT4args{}}); st != nfs4.NFS4ERR_ISDIR {
				t.Fatalf("commit of a dir: %v", st)
			}
			w.ok(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_COMMIT, Opcommit: &nfs4.COMMIT4args{}})

			// Downgrade a's open to read, deny none.
			r := w.ok(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_DOWNGRADE, OpopenDowngrade: &nfs4.OPENDOWNGRADE4args{
				OpenStateid: sa, Seqid: nfs4.Seqid4(a.seq), ShareAccess: rd, ShareDeny: 0}})
			a.seq++
			sa = r[1].OpopenDowngrade.Resok4.OpenStateid
			if st := w.st(putfh(fh), writeOp(sa, 0, []byte("x"))); st != nfs4.NFS4ERR_OPENMODE {
				t.Fatalf("write after downgrade: %v", st)
			}
			if st := w.st(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN_DOWNGRADE, OpopenDowngrade: &nfs4.OPENDOWNGRADE4args{
				OpenStateid: sa, Seqid: nfs4.Seqid4(a.seq), ShareAccess: both}}); st != nfs4.NFS4ERR_INVAL {
				t.Fatalf("upgrade by downgrade: %v", st)
			}
			a.seq++
			if _, _, st := b.st("f", wr, 0, nil); st != nfs4.NFS4_OK {
				t.Fatalf("write open after the deny is dropped: %v", st)
			}
			w.ok(putfh(fh), closeOp(a, sa))
			a.seq++
			if st := w.st(putfh(fh), closeOp(a, sa)); st == nfs4.NFS4_OK {
				t.Fatal("second close succeeded")
			}
			if st := w.st(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_DELEGRETURN, Opdelegreturn: &nfs4.DELEGRETURN4args{DelegStateid: bogusSid}}); st != nfs4.NFS4ERR_BAD_STATEID && st != nfs4.NFS4ERR_STALE_STATEID {
				t.Fatalf("DELEGRETURN without a delegation: %v", st)
			}
		})
	}
}

func TestStateid41(t *testing.T) {
	for _, minor := range []uint32{1, 0} {
		w := newWire(t, minor)
		o := w.owner("o")
		sid, fh := o.open("f", both, 0, unchecked())
		r := w.ok(nfs4.NfsArgop4{Argop: nfs4.OP_TEST_STATEID, OptestStateid: &nfs4.TESTSTATEID4args{TsStateids: []nfs4.Stateid4{sid, bogusSid}}})
		codes := r[0].OptestStateid.TsrResok4.TsrStatusCodes
		if len(codes) != 2 || codes[0] != nfs4.NFS4_OK || codes[1] == nfs4.NFS4_OK {
			t.Fatalf("TEST_STATEID: %v", codes)
		}
		if minor == 0 {
			w.ok(putfh(fh), nfs4.NfsArgop4{Argop: nfs4.OP_IO_ADVISE, OpioAdvise: &nfs4.IOADVISE4args{IaaStateid: sid, IaaHints: nfs4.Bitmap(uint32(nfs4.IO_ADVISE4_SEQUENTIAL))}})
		}
		// The current stateid: OPEN then READ with the special stateid.
		cur := nfs4.Stateid4{Seqid: 1}
		res := w.ok(putfh(w.root), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN, Opopen: o.args("f", rd, 0, nil)}, readOp(cur, 0, 1), closeOp(o, cur))
		if res[3].Opclose.OpenStateid.Seqid == 0 && res[3].Opclose.OpenStateid.Other != ([12]byte{}) {
			t.Fatal("CLOSE of the current stateid")
		}
		if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_FREE_STATEID, OpfreeStateid: &nfs4.FREESTATEID4args{FsaStateid: bogusSid}}); st != nfs4.NFS4ERR_BAD_STATEID {
			t.Fatalf("FREE_STATEID bogus: %v", st)
		}
		if st := w.st(putfh(fh), readOp(cur, 0, 1)); st != nfs4.NFS4ERR_BAD_STATEID {
			t.Fatalf("current stateid without one: %v", st)
		}
	}
}

func TestSeqid40(t *testing.T) {
	w := newWire(t, nfs4.MinorV40)
	o := w.owner("o")
	sid, fh := o.open("f", both, 0, unchecked())
	// A replay of the last request gets the same reply.
	o.seq--
	if st := w.st(putfh(fh), closeOp(o, sid)); st == nfs4.NFS4_OK {
		t.Fatal("replay of OPEN_CONFIRM as CLOSE succeeded")
	}
	o.seq += 5
	if st := w.st(putfh(fh), closeOp(o, sid)); st != nfs4.NFS4ERR_BAD_SEQID {
		t.Fatalf("seqid gap: %v", st)
	}
	id := w.c.ClientID()
	w.ok(nfs4.NfsArgop4{Argop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4args{Clientid: id}})
	// A client ID of this instance that is gone has expired; one of
	// another instance is stale.
	if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4args{Clientid: id + 12345}}); st != nfs4.NFS4ERR_EXPIRED {
		t.Fatalf("RENEW of a client gone: %v", st)
	}
	if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4args{Clientid: id ^ 1<<40}}); st != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Fatalf("RENEW of another instance's client: %v", st)
	}
	if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{
		LockOwner: nfs4.LockOwner4{Clientid: id, Owner: []byte("none")}}}); st != nfs4.NFS4_OK {
		t.Fatalf("RELEASE_LOCKOWNER of an unknown owner: %v", st)
	}
	// 4.1 operations are illegal in 4.0.
	if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_RECLAIM_COMPLETE, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4args{}}); st != nfs4.NFS4ERR_OP_ILLEGAL {
		t.Fatalf("RECLAIM_COMPLETE in 4.0: %v", st)
	}
	w41 := newWire(t, 1)
	if st := w41.st(nfs4.NfsArgop4{Argop: nfs4.OP_RENEW, Oprenew: &nfs4.RENEW4args{Clientid: id}}); st != nfs4.NFS4ERR_NOTSUPP {
		t.Fatalf("RENEW in 4.1: %v", st)
	}
	if st := w41.st(nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{}}); st != nfs4.NFS4ERR_NOTSUPP {
		t.Fatalf("SETCLIENTID in 4.1: %v", st)
	}
}

// raw is an RPC client sending COMPOUNDs as they are.
type raw struct {
	t *testing.T
	c *rpc.Client
}

func newRaw(t *testing.T, port int) *raw {
	t.Helper()
	c, err := rpc.Dial(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &rpc.DialOptions{Auth: nfs4.DefaultAuth()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &raw{t: t, c: c}
}

func (r *raw) call(minor uint32, ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	r.t.Helper()
	res := &nfs4.COMPOUND4res{}
	if err := r.c.Call(context.Background(), nfs4.NFS4_PROGRAM, nfs4.NFS_V4, nfs4.NFSPROC4_COMPOUND,
		&nfs4.COMPOUND4args{Tag: nfs4.Utf8strCs("t"), Minorversion: nfs4.Uint32T(minor), Argarray: ops}, res); err != nil {
		r.t.Fatal(err)
	}
	return res
}

// session makes a client ID and a session with n slots.
func (r *raw) session(owner string, n int) nfs4.Sessionid4 {
	r.t.Helper()
	res := r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4args{
		EiaClientowner: nfs4.ClientOwner4{CoOwnerid: []byte(owner)}, EiaStateProtect: nfs4.StateProtect4A{SpaHow: nfs4.SP4_NONE}}})
	if res.Status != nfs4.NFS4_OK {
		r.t.Fatalf("EXCHANGE_ID: %v", res.Status)
	}
	eid := res.Resarray[0].OpexchangeId.EirResok4
	ch := nfs4.ChannelAttrs4{CaMaxrequestsize: 1 << 20, CaMaxresponsesize: 1 << 20, CaMaxresponsesizeCached: 4096, CaMaxoperations: 8, CaMaxrequests: nfs4.Count4(n)}
	res = r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_CREATE_SESSION, OpcreateSession: &nfs4.CREATESESSION4args{
		CsaClientid: eid.EirClientid, CsaSequence: eid.EirSequenceid, CsaForeChanAttrs: ch, CsaBackChanAttrs: ch,
		CsaSecParms: []nfs4.CallbackSecParms4{{CbSecflavor: nfs4.AUTH_NONE}}}})
	if res.Status != nfs4.NFS4_OK {
		r.t.Fatalf("CREATE_SESSION: %v", res.Status)
	}
	return res.Resarray[0].OpcreateSession.CsrResok4.CsrSessionid
}

func seqOp(s nfs4.Sessionid4, slot, seq uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SEQUENCE, Opsequence: &nfs4.SEQUENCE4args{
		SaSessionid: s, SaSequenceid: nfs4.Sequenceid4(seq), SaSlotid: nfs4.Slotid4(slot), SaHighestSlotid: nfs4.Slotid4(slot)}}
}

func seqCached(s nfs4.Sessionid4, slot, seq uint32) nfs4.NfsArgop4 {
	op := seqOp(s, slot, seq)
	op.Opsequence.SaCachethis = true
	return op
}

func TestSessions(t *testing.T) {
	port := serve(t, &nfs4.Server{})
	r := newRaw(t, port)
	s := r.session("sess", 2)
	tests := []struct {
		name string
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"first", []nfs4.NfsArgop4{seqOp(s, 0, 1), putroot()}, nfs4.NFS4_OK},
		{"misordered", []nfs4.NfsArgop4{seqOp(s, 0, 5)}, nfs4.NFS4ERR_SEQ_MISORDERED},
		{"bad slot", []nfs4.NfsArgop4{seqOp(s, 99, 1)}, nfs4.NFS4ERR_BADSLOT},
		{"bad session", []nfs4.NfsArgop4{seqOp(nfs4.Sessionid4{7}, 0, 1)}, nfs4.NFS4ERR_BADSESSION},
		{"sequence not first", []nfs4.NfsArgop4{seqOp(s, 1, 1), seqOp(s, 1, 2)}, nfs4.NFS4ERR_SEQUENCE_POS},
		{"not in session", []nfs4.NfsArgop4{putroot(), getfh()}, nfs4.NFS4ERR_OP_NOT_IN_SESSION},
		{"too many ops", append([]nfs4.NfsArgop4{seqOp(s, 0, 2)}, make9(putroot())...), nfs4.NFS4ERR_TOO_MANY_OPS},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if res := r.call(1, tc.ops...); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	// A retransmission gets the cached reply when caching was asked,
	// NFS4ERR_RETRY_UNCACHED_REP otherwise.
	a := r.call(1, seqCached(s, 0, 2), putroot(), getfh())
	b := r.call(1, seqCached(s, 0, 2), putroot(), getfh())
	ab, _ := xdr.Marshal(a)
	bb, _ := xdr.Marshal(b)
	if a.Status != nfs4.NFS4_OK || !bytes.Equal(ab, bb) {
		t.Fatalf("replay differs: %v %v", a.Status, b.Status)
	}
	r.call(1, seqOp(s, 0, 3), putroot())
	if res := r.call(1, seqOp(s, 0, 3), putroot()); res.Status != nfs4.NFS4ERR_RETRY_UNCACHED_REP {
		t.Fatalf("uncached replay: %v", res.Status)
	}
	// A new connection binds to the session.
	r2 := newRaw(t, port)
	if res := r2.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_BIND_CONN_TO_SESSION, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4args{
		BctsaSessid: s, BctsaDir: nfs4.CDFC4_FORE_OR_BOTH}}); res.Status != nfs4.NFS4_OK {
		t.Fatalf("BIND_CONN_TO_SESSION: %v", res.Status)
	}
	if res := r2.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_BIND_CONN_TO_SESSION, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4args{
		BctsaSessid: nfs4.Sessionid4{7}, BctsaDir: nfs4.CDFC4_FORE}}); res.Status != nfs4.NFS4ERR_BADSESSION {
		t.Fatalf("BIND_CONN_TO_SESSION of a bad session: %v", res.Status)
	}
	if res := r2.call(1, seqOp(s, 1, 2), nfs4.NfsArgop4{Argop: nfs4.OP_BACKCHANNEL_CTL, OpbackchannelCtl: &nfs4.BACKCHANNELCTL4args{
		BcaCbProgram: 0x40000000, BcaSecParms: []nfs4.CallbackSecParms4{{CbSecflavor: nfs4.AUTH_NONE}}}}); res.Status != nfs4.NFS4_OK {
		t.Fatalf("BACKCHANNEL_CTL: %v", res.Status)
	}
	if res := r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_SESSION, OpdestroySession: &nfs4.DESTROYSESSION4args{DsaSessionid: s}}); res.Status != nfs4.NFS4_OK {
		t.Fatalf("DESTROY_SESSION: %v", res.Status)
	}
	if res := r.call(1, seqOp(s, 0, 4)); res.Status != nfs4.NFS4ERR_BADSESSION {
		t.Fatalf("SEQUENCE after DESTROY_SESSION: %v", res.Status)
	}
}

func TestExchangeID(t *testing.T) {
	r := newRaw(t, serve(t, &nfs4.Server{}))
	ex := func(owner string, verf byte, how nfs4.StateProtectHow4) *nfs4.COMPOUND4res {
		a := &nfs4.EXCHANGEID4args{EiaClientowner: nfs4.ClientOwner4{CoVerifier: nfs4.Verifier4{verf}, CoOwnerid: []byte(owner)},
			EiaStateProtect: nfs4.StateProtect4A{SpaHow: how}}
		if how == nfs4.SP4_MACH_CRED {
			a.EiaStateProtect.SpaMachOps = &nfs4.StateProtectOps4{SpoMustEnforce: nfs4.Bitmap(uint32(nfs4.OP_DESTROY_SESSION))}
		}
		if how == nfs4.SP4_SSV {
			a.EiaStateProtect.SpaSsvParms = &nfs4.SsvSpParms4{}
		}
		return r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: a})
	}
	// An unconfirmed record is replaced, a confirmed one is kept.
	a := ex("x", 1, nfs4.SP4_NONE)
	b := ex("x", 1, nfs4.SP4_NONE)
	if a.Status != nfs4.NFS4_OK || b.Status != nfs4.NFS4_OK {
		t.Fatal(a.Status, b.Status)
	}
	if a.Resarray[0].OpexchangeId.EirResok4.EirClientid == b.Resarray[0].OpexchangeId.EirResok4.EirClientid {
		t.Fatal("unconfirmed record kept its client ID")
	}
	r.session("y", 1)
	y1, y2 := ex("y", 0, nfs4.SP4_NONE), ex("y", 0, nfs4.SP4_NONE)
	if y1.Resarray[0].OpexchangeId.EirResok4.EirClientid != y2.Resarray[0].OpexchangeId.EirResok4.EirClientid {
		t.Fatal("confirmed record: new client ID")
	}
	c := ex("x", 2, nfs4.SP4_NONE)
	// Machine credentials need an RPCSEC_GSS principal.
	if m := ex("m", 1, nfs4.SP4_MACH_CRED); m.Status != nfs4.NFS4ERR_INVAL {
		t.Fatalf("SP4_MACH_CRED with AUTH_SYS: %v", m.Status)
	}
	if s := ex("s", 1, nfs4.SP4_SSV); s.Status != nfs4.NFS4ERR_ENCR_ALG_UNSUPP {
		t.Fatalf("SP4_SSV: %v", s.Status)
	}
	// CREATE_SESSION for an unknown client.
	ch := nfs4.ChannelAttrs4{CaMaxrequestsize: 4096, CaMaxresponsesize: 4096, CaMaxoperations: 8, CaMaxrequests: 1}
	if res := r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_CREATE_SESSION, OpcreateSession: &nfs4.CREATESESSION4args{
		CsaClientid: 0xdead, CsaForeChanAttrs: ch, CsaBackChanAttrs: ch}}); res.Status != nfs4.NFS4ERR_STALE_CLIENTID {
		t.Fatalf("CREATE_SESSION of an unknown client: %v", res.Status)
	}
	id := c.Resarray[0].OpexchangeId.EirResok4
	cs := func(seq nfs4.Sequenceid4) nfs4.Nfsstat4 {
		return r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_CREATE_SESSION, OpcreateSession: &nfs4.CREATESESSION4args{
			CsaClientid: id.EirClientid, CsaSequence: seq, CsaForeChanAttrs: ch, CsaBackChanAttrs: ch}}).Status
	}
	if st := cs(id.EirSequenceid); st != nfs4.NFS4_OK {
		t.Fatalf("CREATE_SESSION: %v", st)
	}
	if st := cs(id.EirSequenceid); st != nfs4.NFS4_OK {
		t.Fatalf("CREATE_SESSION replay: %v", st)
	}
	if st := cs(id.EirSequenceid + 7); st != nfs4.NFS4ERR_SEQ_MISORDERED {
		t.Fatalf("CREATE_SESSION misordered: %v", st)
	}
	if res := r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_DESTROY_CLIENTID, OpdestroyClientid: &nfs4.DESTROYCLIENTID4args{DcaClientid: id.EirClientid}}); res.Status != nfs4.NFS4ERR_CLIENTID_BUSY {
		t.Fatalf("DESTROY_CLIENTID with a session: %v", res.Status)
	}
}

func TestCompoundFraming(t *testing.T) {
	r := newRaw(t, serve(t, &nfs4.Server{}))
	if res := r.call(3, putroot()); res.Status != nfs4.NFS4ERR_MINOR_VERS_MISMATCH || len(res.Resarray) != 0 {
		t.Fatalf("minor 3: %v", res.Status)
	}
	if res := r.call(0, putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_ILLEGAL}); res.Status != nfs4.NFS4ERR_OP_ILLEGAL || res.Resarray[1].Resop != nfs4.OP_ILLEGAL {
		t.Fatalf("OP_ILLEGAL: %v", res.Status)
	}
	for _, minor := range []uint32{0, 1, 2} {
		res := &nfs4.COMPOUND4res{}
		if err := r.c.Call(context.Background(), nfs4.NFS4_PROGRAM, nfs4.NFS_V4, nfs4.NFSPROC4_COMPOUND, words{0, minor, 1, 9999}, res); err != nil {
			t.Fatal(err)
		}
		if res.Status != nfs4.NFS4ERR_OP_ILLEGAL || len(res.Resarray) != 1 || res.Resarray[0].Resop != nfs4.OP_ILLEGAL {
			t.Fatalf("minor %d unknown opnum: %v", minor, res.Status)
		}
	}
	// Arguments that end inside an operation.
	res := &nfs4.COMPOUND4res{}
	if err := r.c.Call(context.Background(), nfs4.NFS4_PROGRAM, nfs4.NFS_V4, nfs4.NFSPROC4_COMPOUND, words{0, 0, 1, uint32(nfs4.OP_PUTFH)}, res); err != nil {
		t.Fatal(err)
	}
	if res.Status != nfs4.NFS4ERR_BADXDR {
		t.Fatalf("truncated op: %v", res.Status)
	}
	if res := r.call(0, make129(putroot())...); res.Status != nfs4.NFS4ERR_RESOURCE {
		t.Fatalf("too many ops in 4.0: %v", res.Status)
	}
	if res := r.call(0); res.Status != nfs4.NFS4_OK || string(res.Tag) != "t" {
		t.Fatalf("empty compound: %v %q", res.Status, res.Tag)
	}
	if res := r.call(1, nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{}}); res.Status != nfs4.NFS4ERR_OP_NOT_IN_SESSION {
		t.Fatalf("SETCLIENTID without a session: %v", res.Status)
	}
}

func make9(op nfs4.NfsArgop4) []nfs4.NfsArgop4 {
	out := make([]nfs4.NfsArgop4, 9)
	for i := range out {
		out[i] = op
	}
	return out
}

func make129(op nfs4.NfsArgop4) []nfs4.NfsArgop4 {
	out := make([]nfs4.NfsArgop4, 129)
	for i := range out {
		out[i] = op
	}
	return out
}

// words encodes raw XDR words.
type words []uint32

func (w words) MarshalXDR(e *xdr.Encoder) error {
	for _, v := range w {
		if err := e.PutUint32(v); err != nil {
			return err
		}
	}
	return nil
}
