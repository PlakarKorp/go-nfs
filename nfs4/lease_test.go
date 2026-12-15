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
	"sync/atomic"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/nfs4"
)

// clock is a fake time source moved by tests.
type clock struct{ off atomic.Int64 }

func (c *clock) now() time.Time          { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *clock) advance(d time.Duration) { c.off.Add(int64(d)) }
func newWireAt(t *testing.T, port int, minor uint32) *wire {
	t.Helper()
	f := mount(t, target{host: "127.0.0.1", port: port, export: "/mem"}, minor)
	return &wire{t: t, c: f.Client, root: f.Root()}
}

func lockOp(o *opener, open nfs4.Stateid4, write bool, off, n uint64) nfs4.NfsArgop4 {
	t := nfs4.READ_LT
	if write {
		t = nfs4.WRITE_LT
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOCK, Oplock: &nfs4.LOCK4args{Locktype: t, Offset: nfs4.Offset4(off), Length: nfs4.Length4(n),
		Locker: nfs4.Locker4{NewLockOwner: true, OpenOwner: &nfs4.OpenToLockOwner4{OpenSeqid: nfs4.Seqid4(o.seq), OpenStateid: open,
			LockOwner: nfs4.LockOwner4{Clientid: o.w.c.ClientID(), Owner: []byte(o.owner + "/lock")}}}}}
}

func lockExisting(sid nfs4.Stateid4, seq uint32, write bool, off, n uint64) nfs4.NfsArgop4 {
	t := nfs4.READ_LT
	if write {
		t = nfs4.WRITE_LT
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOCK, Oplock: &nfs4.LOCK4args{Locktype: t, Offset: nfs4.Offset4(off), Length: nfs4.Length4(n),
		Locker: nfs4.Locker4{LockOwner: &nfs4.ExistLockOwner4{LockStateid: sid, LockSeqid: nfs4.Seqid4(seq)}}}}
}

func locku(sid nfs4.Stateid4, seq uint32, off, n uint64) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOCKU, Oplocku: &nfs4.LOCKU4args{Locktype: nfs4.WRITE_LT, Seqid: nfs4.Seqid4(seq), LockStateid: sid,
		Offset: nfs4.Offset4(off), Length: nfs4.Length4(n)}}
}

func lockt(w *wire, owner string, write bool, off, n uint64) nfs4.NfsArgop4 {
	t := nfs4.READ_LT
	if write {
		t = nfs4.WRITE_LT
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOCKT, Oplockt: &nfs4.LOCKT4args{Locktype: t, Offset: nfs4.Offset4(off), Length: nfs4.Length4(n),
		Owner: nfs4.LockOwner4{Clientid: w.c.ClientID(), Owner: []byte(owner)}}}
}

func TestLockOps(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			o := w.owner("o")
			osid, fh := o.open("f", both, 0, unchecked())
			res := w.ok(putfh(fh), lockOp(o, osid, true, 0, 10))
			o.seq++
			lsid := res[1].Oplock.Resok4.LockStateid
			lseq := uint32(1)
			// Same owner: an upgrade, a downgrade and a split are fine.
			res = w.ok(putfh(fh), lockExisting(lsid, lseq, false, 0, 5))
			lseq++
			lsid = res[1].Oplock.Resok4.LockStateid
			res = w.ok(putfh(fh), locku(lsid, lseq, 2, 1))
			lseq++
			lsid = *res[1].Oplocku.LockStateid
			if st := w.st(putfh(fh), lockt(w, "other", true, 0, 1)); st != nfs4.NFS4ERR_DENIED {
				t.Fatalf("LOCKT against a lock: %v", st)
			}
			if st := w.st(putfh(fh), lockt(w, "other", false, 0, 1)); st != nfs4.NFS4_OK {
				t.Fatalf("read LOCKT against a read lock: %v", st)
			}
			if st := w.st(putfh(fh), lockt(w, "other", true, 2, 1)); st != nfs4.NFS4_OK {
				t.Fatalf("LOCKT in the unlocked hole: %v", st)
			}
			if st := w.st(putfh(w.root), lockt(w, "other", true, 0, 1)); st != nfs4.NFS4ERR_ISDIR {
				t.Fatalf("LOCKT of a dir: %v", st)
			}
			bad := []struct {
				name string
				op   func() nfs4.NfsArgop4
				want nfs4.Nfsstat4
			}{
				{"zero length", func() nfs4.NfsArgop4 { return lockExisting(lsid, lseq, true, 0, 0) }, nfs4.NFS4ERR_INVAL},
				{"overflow", func() nfs4.NfsArgop4 { return lockExisting(lsid, lseq, true, 1<<63, 1<<63+5) }, nfs4.NFS4ERR_INVAL},
				{"locku zero length", func() nfs4.NfsArgop4 { return locku(lsid, lseq, 0, 0) }, nfs4.NFS4ERR_INVAL},
				{"lockt zero length", func() nfs4.NfsArgop4 { return lockt(w, "x", true, 0, 0) }, nfs4.NFS4ERR_INVAL},
				{"bogus lock stateid", func() nfs4.NfsArgop4 { return lockExisting(bogusSid, 0, true, 0, 1) }, nfs4.NFS4ERR_BAD_STATEID},
			}
			for _, tc := range bad {
				t.Run(tc.name, func(t *testing.T) {
					op := tc.op()
					st := w.st(putfh(fh), op)
					if st != tc.want && !(tc.want == nfs4.NFS4ERR_BAD_STATEID && st == nfs4.NFS4ERR_STALE_STATEID) {
						t.Fatalf("got %v, want %v", st, tc.want)
					}
					if m.minor == nfs4.MinorV40 && op.Argop != nfs4.OP_LOCKT && st != nfs4.NFS4ERR_BAD_STATEID && st != nfs4.NFS4ERR_STALE_STATEID {
						lseq++
					}
				})
			}
			// A read-only open cannot take a write lock.
			r := w.owner("r")
			rsid, _ := r.open("f", rd, 0, nil)
			if st := w.st(putfh(fh), lockOp(r, rsid, true, 50, 1)); st != nfs4.NFS4ERR_OPENMODE {
				t.Fatalf("write lock on a read open: %v", st)
			}
			r.seq++
			// Closing or releasing with locks held.
			if m.minor == nfs4.MinorV40 {
				if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{
					LockOwner: nfs4.LockOwner4{Clientid: w.c.ClientID(), Owner: []byte("o/lock")}}}); st != nfs4.NFS4ERR_LOCKS_HELD {
					t.Fatalf("RELEASE_LOCKOWNER with locks: %v", st)
				}
			} else {
				if st := w.st(nfs4.NfsArgop4{Argop: nfs4.OP_FREE_STATEID, OpfreeStateid: &nfs4.FREESTATEID4args{FsaStateid: lsid}}); st != nfs4.NFS4ERR_LOCKS_HELD {
					t.Fatalf("FREE_STATEID with locks: %v", st)
				}
				if st := w.st(putfh(fh), closeOp(o, osid)); st != nfs4.NFS4ERR_LOCKS_HELD {
					t.Fatalf("CLOSE with locks: %v", st)
				}
			}
			res = w.ok(putfh(fh), locku(lsid, lseq, 0, 0xffffffffffffffff))
			lseq++
			lsid = *res[1].Oplocku.LockStateid
			if m.minor == nfs4.MinorV40 {
				w.ok(nfs4.NfsArgop4{Argop: nfs4.OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4args{
					LockOwner: nfs4.LockOwner4{Clientid: w.c.ClientID(), Owner: []byte("o/lock")}}})
			} else {
				w.ok(nfs4.NfsArgop4{Argop: nfs4.OP_FREE_STATEID, OpfreeStateid: &nfs4.FREESTATEID4args{FsaStateid: lsid}})
			}
			w.ok(putfh(fh), closeOp(o, osid))
		})
	}
}

// TestLeaseExpiry: the state of a client that stopped renewing is kept
// until another client conflicts with it.
func TestLeaseExpiry(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			var c clock
			port := serve(t, &nfs4.Server{Lease: time.Hour, Now: c.now})
			a, b := newWireAt(t, port, m.minor), newWireAt(t, port, m.minor)
			oa, ob := a.owner("a"), b.owner("b")
			sa, fh := oa.open("f", both, nfs4.OPEN4_SHARE_DENY_BOTH, unchecked())
			g := a.owner("g")
			gsid, gfh := g.open("g", both, 0, unchecked())
			a.ok(putfh(gfh), lockOp(g, gsid, true, 0, 10))
			if _, _, st := ob.st("f", rd, 0, nil); st != nfs4.NFS4ERR_SHARE_DENIED {
				t.Fatalf("open against a live deny: %v", st)
			}
			c.advance(2 * time.Hour)
			if _, _, st := ob.st("f", rd, 0, nil); st != nfs4.NFS4_OK {
				t.Fatalf("open against an expired deny: %v", st)
			}
			hsid, _ := ob.open("g", both, 0, nil)
			if st := b.st(putfh(gfh), lockOp(ob, hsid, true, 0, 1)); st != nfs4.NFS4_OK {
				t.Fatalf("lock against an expired lock: %v", st)
			}
			// a's state is gone.
			if st := a.st(putfh(fh), readOp(sa, 0, 1)); st == nfs4.NFS4_OK {
				t.Fatal("read with a revoked stateid")
			}
		})
	}
}

// TestGrace: during the grace period only reclaims are accepted.
func TestGrace(t *testing.T) {
	var c clock
	port := serve(t, &nfs4.Server{Grace: time.Minute, Now: c.now})
	r := newRaw(t, port)
	s := r.session("g", 1)
	seq := uint32(0)
	call := func(ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
		seq++
		return r.call(1, append([]nfs4.NfsArgop4{seqOp(s, 0, seq)}, ops...)...)
	}
	open := func(claim nfs4.OpenClaim4) nfs4.Nfsstat4 {
		res := call(putroot(), lookup("mem"), nfs4.NfsArgop4{Argop: nfs4.OP_OPEN, Opopen: &nfs4.OPEN4args{
			ShareAccess: both, Owner: nfs4.OpenOwner4{Owner: []byte("o")}, Claim: claim,
			Openhow: nfs4.Openflag4{Opentype: nfs4.OPEN4_CREATE, How: unchecked()}}})
		return res.Status
	}
	if st := open(nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("f")}); st != nfs4.NFS4ERR_GRACE {
		t.Fatalf("OPEN in grace: %v", st)
	}
	if res := call(nfs4.NfsArgop4{Argop: nfs4.OP_RECLAIM_COMPLETE, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4args{}}); res.Status != nfs4.NFS4_OK {
		t.Fatalf("RECLAIM_COMPLETE: %v", res.Status)
	}
	if res := call(nfs4.NfsArgop4{Argop: nfs4.OP_RECLAIM_COMPLETE, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4args{}}); res.Status != nfs4.NFS4ERR_COMPLETE_ALREADY {
		t.Fatalf("second RECLAIM_COMPLETE: %v", res.Status)
	}
	c.advance(2 * time.Minute)
	if st := open(nfs4.OpenClaim4{Claim: nfs4.CLAIM_NULL, File: nfs4.Component4("f")}); st != nfs4.NFS4_OK {
		t.Fatalf("OPEN after grace: %v", st)
	}
}
