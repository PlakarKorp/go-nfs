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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

func dirNames(t *testing.T, f *nfs4.FS, dir string) []string {
	t.Helper()
	ents, err := f.ReadDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

// TestDirDelegations has a client keep a delegated directory while
// another changes it: what the server tells of shows in the cache, what
// it recalls leaves it.
func TestDirDelegations(t *testing.T) {
	ctx := context.Background()
	port := serve(t, &nfs4.Server{})
	for _, m := range minors[1:] {
		t.Run(m.name, func(t *testing.T) {
			dir := "d" + m.name
			a, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: port, Minor: m.minor, DirDelegations: true, ClientID: "a" + m.name})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = a.Close(ctx) }()
			b := mount(t, target{host: "127.0.0.1", port: port, export: "/mem"}, m.minor)
			if err := a.Mkdir(ctx, dir, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := a.WriteFile(ctx, dir+"/old", nil, 0o644); err != nil {
				t.Fatal(err)
			}
			dirNames(t, a, dir)
			hits := a.Client.Stats().DirHits

			steps := []struct {
				name   string
				change func() error
				want   []string
				recall bool
			}{
				{"create", func() error { return b.WriteFile(ctx, dir+"/new", nil, 0o644) }, []string{"new", "old"}, false},
				{"mkdir", func() error { return b.Mkdir(ctx, dir+"/sub", 0o755) }, []string{"new", "old", "sub"}, false},
				{"link", func() error { return b.Link(ctx, dir+"/new", dir+"/hard") }, []string{"hard", "new", "old", "sub"}, false},
				{"remove", func() error { return b.Remove(ctx, dir+"/hard") }, []string{"new", "old", "sub"}, false},
				{"rename", func() error { return b.Rename(ctx, dir+"/old", dir+"/renamed") }, []string{"new", "renamed", "sub"}, false},
				{"setattr", func() error { return b.Chmod(ctx, dir, 0o700) }, []string{"new", "renamed", "sub"}, true},
			}
			for _, s := range steps {
				notes, recalls := a.Client.Stats().Notifications, a.Client.Stats().Recalls
				if err := s.change(); err != nil {
					t.Fatalf("%s: %v", s.name, err)
				}
				st := a.Client.Stats()
				switch {
				case s.recall && st.Recalls != recalls+1:
					t.Fatalf("%s: %d recalls, want %d", s.name, st.Recalls, recalls+1)
				case !s.recall && st.Notifications != notes+1:
					t.Fatalf("%s: %d notifications, want %d", s.name, st.Notifications, notes+1)
				}
				if got := dirNames(t, a, dir); !slices.Equal(got, s.want) {
					t.Fatalf("%s: %v, want %v", s.name, got, s.want)
				}
				if !s.recall && a.Client.Stats().DirHits == hits {
					t.Fatalf("%s: READDIR not answered from the cache", s.name)
				}
				hits = a.Client.Stats().DirHits
			}
			if _, err := a.Stat(ctx, dir+"/old"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("Stat of a removed entry: %v", err)
			}
			if _, err := a.Stat(ctx, dir+"/new"); err != nil {
				t.Fatal(err)
			}
			// Its own changes leave the cache to the next READDIR.
			if err := a.Remove(ctx, dir+"/new"); err != nil {
				t.Fatal(err)
			}
			if got := dirNames(t, a, dir); !slices.Equal(got, []string{"renamed", "sub"}) {
				t.Fatalf("after own remove: %v", got)
			}
		})
	}
}

// dirLab is a cbLab with a directory d to delegate, and a session b
// making changes to it directly: a change waiting on a recall fails
// with NFS4ERR_DELAY instead of being retried.
type dirLab struct {
	*cbLab
	b  *sess
	d  []byte
	sc nfs4.NfsArgop4 // PUTFH of the export
}

func newDirLab(t *testing.T, srv *nfs4.Server) *dirLab {
	t.Helper()
	lab := newCBLab(t, srv)
	b := lab.session(me, "b", 1, defChan).ready()
	root := putfh(lab.fhOf(me, "mem"))
	fifo := nfs4.Createtype4{Type: nfs4.NF4FIFO}
	if res := b.run(root, mkdir("d"), savefh(), create("f", fifo), restore(), create("g", fifo), root, mkdir("o"), root, create("x", fifo)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	return &dirLab{cbLab: lab, b: b, d: lab.fhOf(me, "mem", "d"), sc: root}
}

func (l *dirLab) mem(names ...string) nfs4.NfsArgop4 {
	return putfh(l.fhOf(me, append([]string{"mem"}, names...)...))
}

// TestDirDelegationRecall: each change another client makes to a
// directory recalls a delegation without notifications, and waits for
// it to be returned (RFC 8881 10.9.4).
func TestDirDelegationRecall(t *testing.T) {
	tests := []struct {
		name string
		ops  func(l *dirLab) []nfs4.NfsArgop4
	}{
		{"create", func(l *dirLab) []nfs4.NfsArgop4 { return []nfs4.NfsArgop4{putfh(l.d), mkdir("n")} }},
		{"symlink", func(l *dirLab) []nfs4.NfsArgop4 { return []nfs4.NfsArgop4{putfh(l.d), symlink("n", "t")} }},
		{"link", func(l *dirLab) []nfs4.NfsArgop4 {
			return []nfs4.NfsArgop4{l.mem("x"), savefh(), putfh(l.d), linkOp("n")}
		}},
		{"remove", func(l *dirLab) []nfs4.NfsArgop4 { return []nfs4.NfsArgop4{putfh(l.d), removeOp("f")} }},
		{"rename", func(l *dirLab) []nfs4.NfsArgop4 { return []nfs4.NfsArgop4{putfh(l.d), savefh(), renameOp("f", "n")} }},
		{"rename over", func(l *dirLab) []nfs4.NfsArgop4 { return []nfs4.NfsArgop4{putfh(l.d), savefh(), renameOp("f", "g")} }},
		{"rename out", func(l *dirLab) []nfs4.NfsArgop4 {
			return []nfs4.NfsArgop4{putfh(l.d), savefh(), l.mem("o"), renameOp("f", "n")}
		}},
		{"rename in", func(l *dirLab) []nfs4.NfsArgop4 {
			return []nfs4.NfsArgop4{l.sc, savefh(), putfh(l.d), renameOp("x", "n")}
		}},
		{"open create", func(l *dirLab) []nfs4.NfsArgop4 {
			return []nfs4.NfsArgop4{putfh(l.d), open41("n", nfs4.OPEN4_SHARE_ACCESS_BOTH, 0, createWith(nfs4.UNCHECKED4, nil))}
		}},
		{"setattr", func(l *dirLab) []nfs4.NfsArgop4 {
			mode := nfs4.Fattr4Mode(0o700)
			return []nfs4.NfsArgop4{putfh(l.d), setattr(attrs(nfs4.FATTR4_MODE, &mode))}
		}},
		{"remove itself", func(l *dirLab) []nfs4.NfsArgop4 {
			l.d = l.fhOf(me, "mem", "o")
			return []nfs4.NfsArgop4{l.sc, removeOp("o")}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDirLab(t, &nfs4.Server{})
			ops := tc.ops(l)
			h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
			if st := h.gdd(l.d); st != nfs4.NFS4_OK {
				t.Fatal(st)
			}
			if res := l.b.run(ops...); res.Status != nfs4.NFS4ERR_DELAY {
				t.Fatalf("got %v, want NFS4ERR_DELAY", res.Status)
			}
			if got := <-h.got; got.args.Argarray[1].Argop != nfs4.OP_CB_RECALL {
				t.Fatalf("callback %v, want CB_RECALL", got.args.Argarray[1].Argop)
			}
			// Recalled, it is not given again until returned.
			if st := l.holder(t, "h2", answerWith(nfs4.NFS4_OK)).gdd(l.d); st != nfs4.NFS4ERR_DELAY {
				t.Fatalf("GET_DIR_DELEGATION while recalled: %v", st)
			}
			if res := l.b.run(ops...); res.Status != nfs4.NFS4ERR_DELAY {
				t.Fatalf("again: %v, want NFS4ERR_DELAY", res.Status)
			}
			if st := h.giveBack(); st != nfs4.NFS4_OK {
				t.Fatal(st)
			}
			if res := l.b.run(ops...); res.Status != nfs4.NFS4_OK {
				t.Fatalf("once returned: %v", res.Status)
			}
		})
	}
}

// TestDirDelegationAnswers: what the server does with what a holder
// answers to a notification or a recall (RFC 8881 10.9, 8.11.2).
func TestDirDelegationAnswers(t *testing.T) {
	notify := []uint32{uint32(nfs4.NOTIFY4_ADD_ENTRY)}
	returning := func(h *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
		if st := h.giveBack(); st != nfs4.NFS4_OK {
			return nil, fmt.Errorf("DELEGRETURN: %v", st)
		}
		return cbReply(a, nfs4.NFS4_OK), nil
	}
	reply := func(f func(r *nfs4.CBCOMPOUND4res)) answer {
		return func(_ *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
			r := cbReply(a, nfs4.NFS4_OK)
			f(r)
			return r, nil
		}
	}
	tests := []struct {
		name   string
		notify []uint32
		answer answer
		cb     nfs4.NfsCbOpnum4
		// back is what returning the delegation then gives.
		back nfs4.Nfsstat4
	}{
		{"notified", notify, answerWith(nfs4.NFS4_OK), nfs4.OP_CB_NOTIFY, nfs4.NFS4_OK},
		{"notified of nothing held", notify, answerWith(nfs4.NFS4ERR_BAD_STATEID), nfs4.OP_CB_NOTIFY, nfs4.NFS4ERR_BAD_STATEID},
		{"notification failed", notify, answerWith(nfs4.NFS4ERR_SERVERFAULT), nfs4.OP_CB_NOTIFY, nfs4.NFS4ERR_DELEG_REVOKED},
		{"returned when notified", notify, returning, nfs4.OP_CB_NOTIFY, nfs4.NFS4ERR_BAD_STATEID},
		{"recalled, nothing held", nil, answerWith(nfs4.NFS4ERR_BAD_STATEID), nfs4.OP_CB_RECALL, nfs4.NFS4ERR_BAD_STATEID},
		{"returned when recalled", nil, returning, nfs4.OP_CB_RECALL, nfs4.NFS4ERR_BAD_STATEID},
		{"recall failed", nil, func(*holder, *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
			return nil, rpc.GarbageArgs(errors.New("no"))
		}, nfs4.OP_CB_RECALL, nfs4.NFS4ERR_DELEG_REVOKED},
		{"no results", nil, reply(func(r *nfs4.CBCOMPOUND4res) { r.Resarray = nil }), nfs4.OP_CB_RECALL, nfs4.NFS4ERR_DELEG_REVOKED},
		{"misordered", nil, reply(func(r *nfs4.CBCOMPOUND4res) {
			r.Status, r.Resarray = nfs4.NFS4ERR_SEQ_MISORDERED, []nfs4.NfsCbResop4{{Resop: nfs4.OP_CB_SEQUENCE,
				Opcbsequence: &nfs4.CBSEQUENCE4res{CsrStatus: nfs4.NFS4ERR_SEQ_MISORDERED}}}
		}), nfs4.OP_CB_RECALL, nfs4.NFS4ERR_DELEG_REVOKED},
		{"sequence alone", nil, reply(func(r *nfs4.CBCOMPOUND4res) { r.Resarray = r.Resarray[:1] }), nfs4.OP_CB_RECALL, nfs4.NFS4ERR_DELEG_REVOKED},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDirLab(t, &nfs4.Server{})
			h := l.holder(t, "h", tc.answer)
			if st := h.gdd(l.d, tc.notify...); st != nfs4.NFS4_OK {
				t.Fatal(st)
			}
			if res := l.b.run(putfh(l.d), mkdir("n")); res.Status != nfs4.NFS4_OK {
				t.Fatalf("change: %v", res.Status)
			}
			if got := <-h.got; got.args.Argarray[1].Argop != tc.cb {
				t.Fatalf("callback %v, want %v", got.args.Argarray[1].Argop, tc.cb)
			}
			revoked := tc.back == nfs4.NFS4ERR_DELEG_REVOKED
			res, flags := h.runFlags(testStateid(h.sid))
			if got := flags&nfs4.SEQ4_STATUS_RECALLABLE_STATE_REVOKED != 0; got != revoked {
				t.Fatalf("RECALLABLE_STATE_REVOKED %v, want %v", got, revoked)
			}
			if res.Status != nfs4.NFS4_OK || res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0] != tc.back {
				t.Fatalf("TEST_STATEID %v %+v, want %v", res.Status, res.Resarray[0].OptestStateid, tc.back)
			}
			if st := h.giveBack(); st != tc.back {
				t.Fatalf("DELEGRETURN %v, want %v", st, tc.back)
			}
			if !revoked {
				return
			}
			if res := h.run(freeStateidOp(h.sid)); res.Status != nfs4.NFS4_OK {
				t.Fatalf("FREE_STATEID: %v", res.Status)
			}
			if _, flags := h.runFlags(); flags&nfs4.SEQ4_STATUS_RECALLABLE_STATE_REVOKED != 0 {
				t.Fatal("RECALLABLE_STATE_REVOKED once freed")
			}
			if st := h.giveBack(); st != nfs4.NFS4ERR_BAD_STATEID {
				t.Fatalf("DELEGRETURN once freed: %v", st)
			}
		})
	}
}

// TestDirDelegationGrant: when GET_DIR_DELEGATION grants one, and the
// stateid operations on what it granted (RFC 8881 18.39, 18.6, 18.38,
// 18.48).
func TestDirDelegationGrant(t *testing.T) {
	l := newDirLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
	unavail := func(r *nfs4.COMPOUND4res) nfs4.Nfsstat4 {
		if r.Status == nfs4.NFS4_OK && r.Resarray[len(r.Resarray)-1].OpgetDirDelegation.GddrResNonFatal4.GddrnfStatus == nfs4.GDD4_UNAVAIL {
			return nfs4.NFS4ERR_DELAY
		}
		return r.Status
	}
	refused := []struct {
		name string
		run  func() *nfs4.COMPOUND4res
		want nfs4.Nfsstat4
	}{
		{"no back channel", func() *nfs4.COMPOUND4res { return l.b.run(putfh(l.d), gddOp()) }, nfs4.NFS4ERR_DELAY},
		{"pseudo file system", func() *nfs4.COMPOUND4res { return h.run(putroot(), gddOp()) }, nfs4.NFS4ERR_DELAY},
		{"no file handle", func() *nfs4.COMPOUND4res { return h.run(gddOp()) }, nfs4.NFS4ERR_NOFILEHANDLE},
		{"not a directory", func() *nfs4.COMPOUND4res { return h.run(l.mem("x"), gddOp()) }, nfs4.NFS4ERR_NOTDIR},
		{"no attributes", func() *nfs4.COMPOUND4res {
			l.ffs.fail("GetAttr", syscall.EIO, 0)
			defer l.ffs.heal()
			return h.run(putfh(l.d), gddOp())
		}, nfs4.NFS4ERR_IO},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if got := unavail(tc.run()); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	if st := h.gdd(l.d); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	sid := h.sid
	if st := h.gdd(l.d); st != nfs4.NFS4_OK || h.sid != sid {
		t.Fatalf("asked again: %v %v, want %v", st, h.sid, sid)
	}
	if st := h2.gdd(l.d); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	other := func(s nfs4.Stateid4, seq uint32) nfs4.Stateid4 { s.Seqid = nfs4.Uint32T(seq); return s }
	ops := []struct {
		name string
		h    *holder
		ops  []nfs4.NfsArgop4
		want nfs4.Nfsstat4
	}{
		{"return elsewhere", h, []nfs4.NfsArgop4{l.mem("o"), delegreturn(sid)}, nfs4.NFS4ERR_BAD_STATEID},
		{"return another's", h2, []nfs4.NfsArgop4{putfh(l.d), delegreturn(sid)}, nfs4.NFS4ERR_BAD_STATEID},
		{"future seqid", h, []nfs4.NfsArgop4{putfh(l.d), delegreturn(other(sid, 2))}, nfs4.NFS4ERR_BAD_STATEID},
		{"no current stateid", h, []nfs4.NfsArgop4{putfh(l.d), delegreturn(nfs4.Stateid4{Seqid: 1})}, nfs4.NFS4ERR_BAD_STATEID},
		{"freed while held", h, []nfs4.NfsArgop4{freeStateidOp(sid)}, nfs4.NFS4ERR_LOCKS_HELD},
	}
	for _, tc := range ops {
		t.Run(tc.name, func(t *testing.T) {
			if res := tc.h.run(tc.ops...); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
	tests := []struct {
		h    *holder
		want nfs4.Nfsstat4
	}{{h, nfs4.NFS4_OK}, {h2, nfs4.NFS4ERR_BAD_STATEID}}
	for _, tc := range tests {
		if res := tc.h.run(testStateid(sid)); res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0] != tc.want {
			t.Fatalf("TEST_STATEID: %v, want %v", res.Resarray[0].OptestStateid.TsrResok4.TsrStatusCodes[0], tc.want)
		}
	}
	// A seqid of 0 is any; the other holder keeps its own.
	if res := h.run(putfh(l.d), delegreturn(other(sid, 0))); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	if st := h2.giveBack(); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
}

// TestDirDelegationBusy: no delegation is given while a change is under
// way.
func TestDirDelegationBusy(t *testing.T) {
	l := newDirLab(t, &nfs4.Server{})
	h2 := l.holder(t, "h2", answerWith(nfs4.NFS4_OK))
	during := make(chan nfs4.Nfsstat4, 1)
	h := l.holder(t, "h", func(_ *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) {
		during <- h2.gdd(l.d)
		return cbReply(a, nfs4.NFS4_OK), nil
	})
	if st := h.gdd(l.d, uint32(nfs4.NOTIFY4_ADD_ENTRY)); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	if res := l.b.run(putfh(l.d), mkdir("n")); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	if st := <-during; st != nfs4.NFS4ERR_DELAY {
		t.Fatalf("GET_DIR_DELEGATION during a change: %v", st)
	}
	if st := h2.gdd(l.d); st != nfs4.NFS4_OK {
		t.Fatalf("after: %v", st)
	}
}

// TestDirDelegationLease: a recall unanswered for a lease, and a holder
// whose lease expired, lose the delegation (RFC 8881 10.9.4, 8.3).
func TestDirDelegationLease(t *testing.T) {
	const lease = 90 * time.Second
	tests := []struct {
		name string
		run  func(t *testing.T, l *dirLab, clk *clock, h *holder)
	}{
		{"recall unanswered", func(t *testing.T, l *dirLab, clk *clock, h *holder) {
			if res := l.b.run(putfh(l.d), mkdir("n")); res.Status != nfs4.NFS4ERR_DELAY {
				t.Fatalf("got %v, want NFS4ERR_DELAY", res.Status)
			}
			<-h.got
			clk.advance(lease / 2)
			h.run()
			l.b.run()
			clk.advance(lease/2 + time.Second)
		}},
		{"holder expired", func(t *testing.T, l *dirLab, clk *clock, h *holder) {
			clk.advance(lease + time.Second)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clk := &clock{}
			l := newDirLab(t, &nfs4.Server{Now: clk.now, Lease: lease})
			h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
			if st := h.gdd(l.d); st != nfs4.NFS4_OK {
				t.Fatal(st)
			}
			tc.run(t, l, clk, h)
			if res := l.b.run(putfh(l.d), mkdir("n")); res.Status != nfs4.NFS4_OK {
				t.Fatalf("change: %v", res.Status)
			}
			if st := h.giveBack(); st != nfs4.NFS4ERR_DELEG_REVOKED {
				t.Fatalf("DELEGRETURN %v, want NFS4ERR_DELEG_REVOKED", st)
			}
		})
	}
}

// TestDirDelegationBackchannel: callbacks go with the flavor the client
// asked for, and a client that cannot be called back loses what it
// holds; destroying it forgets that.
func TestDirDelegationBackchannel(t *testing.T) {
	l := newDirLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4ERR_BAD_STATEID))
	sys := nfs4.CallbackSecParms4{CbSecflavor: nfs4.AUTH_SYS, CbspSysCred: &nfs4.AuthsysParms{Machinename: "cb", Uid: 1, Gid: 2}}
	if res := h.run(nfs4.NfsArgop4{Argop: nfs4.OP_BACKCHANNEL_CTL, OpbackchannelCtl: &nfs4.BACKCHANNELCTL4args{
		BcaCbProgram: nfs4.NFS4_CALLBACK, BcaSecParms: []nfs4.CallbackSecParms4{sys}}}); res.Status != nfs4.NFS4_OK {
		t.Fatalf("BACKCHANNEL_CTL: %v", res.Status)
	}
	if st := h.gdd(l.d); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	if res := l.b.run(putfh(l.d), mkdir("n")); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	if got := <-h.got; got.flavor != rpc.AUTH_SYS {
		t.Fatalf("callback flavor %v, want AUTH_SYS", got.flavor)
	}

	cut, cut2, kept := l.holder(t, "cut", answerWith(nfs4.NFS4_OK)), l.holder(t, "cut2", answerWith(nfs4.NFS4_OK)), l.holder(t, "kept", answerWith(nfs4.NFS4_OK))
	for _, x := range []*holder{cut, cut2} {
		if st := x.gdd(l.d); st != nfs4.NFS4_OK {
			t.Fatal(st)
		}
	}
	if st := kept.gdd(l.fhOf(me, "mem", "o")); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	for _, x := range []*holder{cut, cut2} {
		if err := x.conn.Close(); err != nil {
			t.Fatal(err)
		}
		<-x.conn.Done()
	}
	if res := l.b.run(putfh(l.d), removeOp("n")); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	if st := cut.giveBack(); st != nfs4.NFS4ERR_DELEG_REVOKED {
		t.Fatalf("DELEGRETURN %v, want NFS4ERR_DELEG_REVOKED", st)
	}
	if res := cut.call(destroySession(cut.id)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	if res := cut.call(destroyClientid(cut.cl)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("DESTROY_CLIENTID: %v", res.Status)
	}
	if st := kept.giveBack(); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
}

// TestDirDelegationNotifyGone: an entry gone before the notification
// went out is told of without attributes.
func TestDirDelegationNotifyGone(t *testing.T) {
	l := newDirLab(t, &nfs4.Server{})
	h := l.holder(t, "h", answerWith(nfs4.NFS4_OK))
	if st := h.gdd(l.d, uint32(nfs4.NOTIFY4_ADD_ENTRY)); st != nfs4.NFS4_OK {
		t.Fatal(st)
	}
	l.ffs.fail("Lookup", syscall.ENOENT, 0)
	res := l.b.run(putfh(l.d), mkdir("n"))
	l.ffs.heal()
	if res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	n := (<-h.got).args.Argarray[1].Opcbnotify.CnaChanges[0]
	var add nfs4.NotifyAdd4
	if err := xdr.Unmarshal(n.NotifyVals, &add); err != nil {
		t.Fatal(err)
	}
	if string(add.NadNewEntry.NeFile) != "n" || len(add.NadNewEntry.NeAttrs.Attrmask) != 0 {
		t.Fatalf("notified %+v", add.NadNewEntry)
	}
}

// dirClient is a client of a dirLab using directory delegations, and the
// server's end of its connection, to call it back as the test wants.
type dirClient struct {
	*nfs4.FS
	t    *testing.T
	l    *dirLab
	conn *rpc.Conn
	seq  nfs4.Sequenceid4
}

func (l *dirLab) client(t *testing.T, export string) *dirClient {
	t.Helper()
	ctx := context.Background()
	f, err := nfs4.Mount(ctx, "127.0.0.1", export, &nfs4.Options{Port: l.port, Minor: 1, DirDelegations: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close(ctx) })
	return &dirClient{FS: f, t: t, l: l, conn: <-l.conns}
}

// cb sends a CB_COMPOUND of ops behind a CB_SEQUENCE of the client's
// session, and returns its result.
func (c *dirClient) cb(ops ...nfs4.NfsCbArgop4) *nfs4.CBCOMPOUND4res {
	c.t.Helper()
	res, err := c.cbRaw(1, append([]nfs4.NfsCbArgop4{c.cbSeq(0, 1)}, ops...)...)
	if err != nil {
		c.t.Fatal(err)
	}
	if len(res.Resarray) > 0 && res.Resarray[0].Opcbsequence != nil && res.Resarray[0].Opcbsequence.CsrStatus == nfs4.NFS4_OK {
		c.seq++
	}
	return res
}

func (c *dirClient) cbSeq(slot nfs4.Slotid4, ahead nfs4.Sequenceid4) nfs4.NfsCbArgop4 {
	c.l.mu.Lock()
	sess := c.l.sess[c.conn]
	c.l.mu.Unlock()
	return nfs4.NfsCbArgop4{Argop: nfs4.OP_CB_SEQUENCE, Opcbsequence: &nfs4.CBSEQUENCE4args{
		CsaSessionid: sess, CsaSequenceid: c.seq + ahead, CsaSlotid: slot}}
}

func (c *dirClient) cbRaw(minor uint32, ops ...nfs4.NfsCbArgop4) (*nfs4.CBCOMPOUND4res, error) {
	res := &nfs4.CBCOMPOUND4res{}
	args := &nfs4.CBCOMPOUND4args{Minorversion: nfs4.Uint32T(minor), Argarray: ops}
	err := c.conn.Call(context.Background(), rpc.AuthNone{}, nfs4.NFS4_CALLBACK, nfs4.NFS_CB, nfs4.CB_COMPOUND, args, res)
	return res, err
}

// deleg returns the handle of directory name and its delegation.
func (c *dirClient) deleg(name string) ([]byte, nfs4.Stateid4) {
	c.t.Helper()
	fh, err := c.Lookup(context.Background(), name)
	if err != nil {
		c.t.Fatal(err)
	}
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	return fh, c.l.delegs[string(fh)]
}

func notifyOp(fh []byte, sid nfs4.Stateid4, changes ...nfs4.Notify4) nfs4.NfsCbArgop4 {
	return nfs4.NfsCbArgop4{Argop: nfs4.OP_CB_NOTIFY, Opcbnotify: &nfs4.CBNOTIFY4args{CnaStateid: sid, CnaFh: fh, CnaChanges: changes}}
}

func notification(t *testing.T, typ nfs4.NotifyType4, v xdr.Marshaler) nfs4.Notify4 {
	t.Helper()
	var e xdr.Encoder
	if err := v.MarshalXDR(&e); err != nil {
		t.Fatal(err)
	}
	return nfs4.Notify4{NotifyMask: nfs4.Bitmap(uint32(typ)), NotifyVals: e.Bytes()}
}

// word is an XDR unsigned int.
type word uint32

func (w word) MarshalXDR(e *xdr.Encoder) error { return e.PutUint32(uint32(w)) }

// TestDirDelegationCallbacks: how a client answers callbacks (RFC 8881
// 20.9.3, 2.10.6).
func TestDirDelegationCallbacks(t *testing.T) {
	l := newDirLab(t, &nfs4.Server{})
	c := l.client(t, "/mem")
	fh, _ := c.deleg("d")
	sid := nfs4.Stateid4{Seqid: 1, Other: [12]byte{9}}
	bad := c.cbSeq(0, 1)
	bad.Opcbsequence.CsaSessionid[0] ^= 0xff
	tests := []struct {
		name  string
		minor uint32
		ops   func() []nfs4.NfsCbArgop4
		want  nfs4.Nfsstat4
	}{
		{"minor version", 2, func() []nfs4.NfsCbArgop4 { return nil }, nfs4.NFS4ERR_MINOR_VERS_MISMATCH},
		{"no CB_SEQUENCE", 1, func() []nfs4.NfsCbArgop4 {
			return []nfs4.NfsCbArgop4{{Argop: nfs4.OP_CB_RECALL_ANY, OpcbrecallAny: &nfs4.CBRECALLANY4args{}}}
		}, nfs4.NFS4ERR_OP_NOT_IN_SESSION},
		{"unknown session", 1, func() []nfs4.NfsCbArgop4 { return []nfs4.NfsCbArgop4{bad} }, nfs4.NFS4ERR_BADSESSION},
		{"bad slot", 1, func() []nfs4.NfsCbArgop4 { return []nfs4.NfsCbArgop4{c.cbSeq(1, 1)} }, nfs4.NFS4ERR_BADSLOT},
		{"misordered", 1, func() []nfs4.NfsCbArgop4 { return []nfs4.NfsCbArgop4{c.cbSeq(0, 2)} }, nfs4.NFS4ERR_SEQ_MISORDERED},
		{"CB_SEQUENCE twice", 1, func() []nfs4.NfsCbArgop4 { return []nfs4.NfsCbArgop4{c.cbSeq(0, 1), c.cbSeq(0, 2)} }, nfs4.NFS4ERR_SEQUENCE_POS},
		{"recall of nothing", 1, func() []nfs4.NfsCbArgop4 {
			return []nfs4.NfsCbArgop4{c.cbSeq(0, 2), {Argop: nfs4.OP_CB_RECALL, Opcbrecall: &nfs4.CBRECALL4args{Stateid: sid, Fh: fh}}}
		}, nfs4.NFS4ERR_BAD_STATEID},
		{"notification of nothing", 1, func() []nfs4.NfsCbArgop4 { return []nfs4.NfsCbArgop4{c.cbSeq(0, 3), notifyOp(fh, sid)} }, nfs4.NFS4ERR_BAD_STATEID},
		{"layout recall", 1, func() []nfs4.NfsCbArgop4 {
			return []nfs4.NfsCbArgop4{c.cbSeq(0, 4), {Argop: nfs4.OP_CB_LAYOUTRECALL, Opcblayoutrecall: &nfs4.CBLAYOUTRECALL4args{
				CloraType: nfs4.LAYOUT4_NFSV4_1_FILES, CloraIomode: nfs4.LAYOUTIOMODE4_ANY, CloraRecall: nfs4.Layoutrecall4{LorRecalltype: nfs4.LAYOUTRECALL4_ALL}}}}
		}, nfs4.NFS4ERR_NOMATCHING_LAYOUT},
		{"recall any", 1, func() []nfs4.NfsCbArgop4 {
			return []nfs4.NfsCbArgop4{c.cbSeq(0, 5), {Argop: nfs4.OP_CB_RECALL_ANY, OpcbrecallAny: &nfs4.CBRECALLANY4args{}}}
		}, nfs4.NFS4_OK},
		{"illegal", 1, func() []nfs4.NfsCbArgop4 { return []nfs4.NfsCbArgop4{c.cbSeq(0, 6), {Argop: nfs4.OP_CB_ILLEGAL}} }, nfs4.NFS4ERR_OP_ILLEGAL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := c.cbRaw(tc.minor, tc.ops()...)
			if err != nil || res.Status != tc.want {
				t.Fatalf("got %v %v, want %v", res.Status, err, tc.want)
			}
		})
	}
	var ae *rpc.AcceptError
	if err := c.conn.Call(context.Background(), rpc.AuthNone{}, nfs4.NFS4_CALLBACK, nfs4.NFS_CB, nfs4.CB_COMPOUND, word(0), &nfs4.CBCOMPOUND4res{}); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
		t.Fatalf("garbage: %v", err)
	}
}

// TestDirDelegationNotifications: what a client makes of the
// notifications of a directory it holds (RFC 8881 20.4).
func TestDirDelegationNotifications(t *testing.T) {
	entry := func(t *testing.T, name string, a nfs4.Attrs) nfs4.NotifyEntry4 {
		fa, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return nfs4.NotifyEntry4{NeFile: nfs4.Component4(name), NeAttrs: fa}
	}
	reg, h := nfs4.Fattr4Type(nfs4.NF4REG), nfs4.Fattr4Filehandle("h")
	full := nfs4.Attrs{nfs4.FATTR4_TYPE: &reg, nfs4.FATTR4_FILEHANDLE: &h}
	typed := nfs4.Attrs{nfs4.FATTR4_TYPE: &reg}
	gone := func(n string) nfs4.NotifyRemove4 {
		return nfs4.NotifyRemove4{NrmOldEntry: nfs4.NotifyEntry4{NeFile: nfs4.Component4(n)}}
	}
	ptr := func(r nfs4.NotifyRemove4) *nfs4.NotifyRemove4 { return &r }
	junk := nfs4.Notify4{NotifyVals: []byte{0, 0, 0, 9}}
	tests := []struct {
		name    string
		changes func(t *testing.T) []nfs4.Notify4
		// cached tells the next READDIR is answered from the cache, with
		// want; else the server's f and g.
		cached bool
		want   []string
	}{
		{"remove", func(t *testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_REMOVE_ENTRY, ptr(gone("f")))}
		}, true, []string{"g"}},
		{"add", func(t *testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_ADD_ENTRY, &nfs4.NotifyAdd4{NadNewEntry: entry(t, "n", full)})}
		}, true, []string{"f", "g", "n"}},
		{"add replacing", func(t *testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_ADD_ENTRY, &nfs4.NotifyAdd4{NadOldEntry: []nfs4.NotifyRemove4{gone("g")}, NadNewEntry: entry(t, "n", full)})}
		}, true, []string{"f", "n"}},
		{"rename", func(t *testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_RENAME_ENTRY, &nfs4.NotifyRename4{NrnOldEntry: gone("f"), NrnNewEntry: nfs4.NotifyAdd4{NadNewEntry: entry(t, "n", full)}})}
		}, true, []string{"g", "n"}},
		{"two changes", func(t *testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_REMOVE_ENTRY, ptr(gone("f"))), notification(t, nfs4.NOTIFY4_REMOVE_ENTRY, ptr(gone("g")))}
		}, true, nil},
		{"add without handle", func(t *testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_ADD_ENTRY, &nfs4.NotifyAdd4{NadNewEntry: entry(t, "n", typed)})}
		}, false, nil},
		{"add with bad attributes", func(t *testing.T) []nfs4.Notify4 {
			e := entry(t, "n", full)
			e.NeAttrs.AttrVals = e.NeAttrs.AttrVals[:4]
			return []nfs4.Notify4{notification(t, nfs4.NOTIFY4_ADD_ENTRY, &nfs4.NotifyAdd4{NadNewEntry: e})}
		}, false, nil},
		{"bad remove", func(*testing.T) []nfs4.Notify4 {
			j := junk
			j.NotifyMask = nfs4.Bitmap(uint32(nfs4.NOTIFY4_REMOVE_ENTRY))
			return []nfs4.Notify4{j}
		}, false, nil},
		{"bad add", func(*testing.T) []nfs4.Notify4 {
			j := junk
			j.NotifyMask = nfs4.Bitmap(uint32(nfs4.NOTIFY4_ADD_ENTRY))
			return []nfs4.Notify4{j}
		}, false, nil},
		{"bad rename", func(*testing.T) []nfs4.Notify4 {
			j := junk
			j.NotifyMask = nfs4.Bitmap(uint32(nfs4.NOTIFY4_RENAME_ENTRY))
			return []nfs4.Notify4{j}
		}, false, nil},
		{"not asked for", func(*testing.T) []nfs4.Notify4 {
			return []nfs4.Notify4{{NotifyMask: nfs4.Bitmap(uint32(nfs4.NOTIFY4_CHANGE_DIR_ATTRS))}}
		}, false, nil},
	}
	ctx := context.Background()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDirLab(t, &nfs4.Server{})
			c := l.client(t, "/mem")
			dirNames(t, c.FS, "d")
			fh, sid := c.deleg("d")
			if res := c.cb(notifyOp(fh, sid, tc.changes(t)...)); res.Status != nfs4.NFS4_OK {
				t.Fatal(res.Status)
			}
			if got := c.Client.Stats().Notifications; got != 1 {
				t.Fatalf("%d notifications", got)
			}
			hits := c.Client.Stats().DirHits
			want := tc.want
			if !tc.cached {
				want = []string{"f", "g"}
			}
			if got := dirNames(t, c.FS, "d"); !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			if hit := c.Client.Stats().DirHits > hits; hit != tc.cached {
				t.Fatalf("answered from the cache: %v, want %v", hit, tc.cached)
			}
			// Read again, the directory is whole in the cache.
			hits = c.Client.Stats().DirHits
			dirNames(t, c.FS, "d")
			if c.Client.Stats().DirHits == hits {
				t.Fatal("not cached once read again")
			}
			if _, err := c.Stat(ctx, "d/f"); (err == nil) != slices.Contains(want, "f") {
				t.Fatalf("Stat of f: %v", err)
			}
		})
	}
}

// TestDirDelegationFill: a callback about a directory while the client
// reads it leaves what it read out of the cache, and a delegation it
// came with is returned.
func TestDirDelegationFill(t *testing.T) {
	ctx := context.Background()
	remove := func(t *testing.T, n string) nfs4.Notify4 {
		return notification(t, nfs4.NOTIFY4_REMOVE_ENTRY, &nfs4.NotifyRemove4{NrmOldEntry: nfs4.NotifyEntry4{NeFile: nfs4.Component4(n)}})
	}
	tests := []struct {
		name string
		// prep readies the client, read reads while held is held.
		prep func(c *dirClient)
		held string
		read func(c *dirClient) error
	}{
		{"delegated with the read", func(*dirClient) {}, "ReadDir", func(c *dirClient) error {
			_, err := c.ReadDir(ctx, "d")
			return err
		}},
		{"read again", func(c *dirClient) {
			dirNames(c.t, c.FS, "d")
			if err := c.Mkdir(ctx, "d/n", 0o755); err != nil {
				c.t.Fatal(err)
			}
		}, "ReadDir", func(c *dirClient) error {
			_, err := c.ReadDir(ctx, "d")
			return err
		}},
		{"lookup", func(c *dirClient) {
			dirNames(c.t, c.FS, ".")
			dirNames(c.t, c.FS, "d")
			if err := c.Mkdir(ctx, "d/n", 0o755); err != nil {
				c.t.Fatal(err)
			}
		}, "Lookup", func(c *dirClient) error {
			_, err := c.Stat(ctx, "d/f")
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newDirLab(t, &nfs4.Server{})
			c := l.client(t, "/mem")
			tc.prep(c)
			fh, sid := c.deleg("d")
			entered, release := l.ffs.hold(tc.held)
			done := make(chan error, 1)
			go func() { done <- tc.read(c) }()
			<-entered
			c.cb(notifyOp(fh, sid, remove(t, "zz")))
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if sid == (nfs4.Stateid4{}) {
				// The delegation came with the read: it is given back.
				for op := range l.seen {
					if op == nfs4.OP_DELEGRETURN {
						break
					}
				}
			}
			// What was read during the callback was not cached: reading
			// again calls the server, then the cache answers.
			var hits []uint64
			for range 3 {
				hits = append(hits, c.Client.Stats().DirHits)
				if err := tc.read(c); err != nil {
					t.Fatal(err)
				}
			}
			if hits[2]-hits[1] <= hits[1]-hits[0] {
				t.Fatal("not cached once read again")
			}
		})
	}
}

// TestDirDelegationUnavailable: a client reads directories the server
// does not delegate as it would without delegations.
func TestDirDelegationUnavailable(t *testing.T) {
	ctx := context.Background()
	noHandle := func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		for _, r := range res.Resarray {
			if r.Opreaddir == nil || r.Opreaddir.Resok4 == nil {
				continue
			}
			for e := r.Opreaddir.Resok4.Reply.Entries; e != nil; e = e.Nextentry {
				a, err := nfs4.DecodeAttrs(&e.Attrs)
				if err != nil {
					t.Error(err)
					return
				}
				delete(a, nfs4.FATTR4_FILEHANDLE)
				if e.Attrs, err = a.Encode(); err != nil {
					t.Error(err)
				}
			}
		}
	}
	// NFS-Ganesha 6.5 answers GET_DIR_DELEGATION as an unknown operation.
	illegal := func(args *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
		for i, op := range args.Argarray {
			if op.Argop == nfs4.OP_GET_DIR_DELEGATION {
				res.Status = nfs4.NFS4ERR_OP_ILLEGAL
				res.Resarray = append(res.Resarray[:i], nfs4.NfsResop4{Resop: nfs4.OP_ILLEGAL, Opillegal: &nfs4.ILLEGAL4res{Status: nfs4.NFS4ERR_OP_ILLEGAL}})
				return
			}
		}
	}
	tests := []struct {
		name  string
		fault *fault
		post  func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res)
		// asks is how many GET_DIR_DELEGATIONs three reads send.
		asks int
	}{
		{"not supported", &fault{op: nfs4.OP_GET_DIR_DELEGATION, st: nfs4.NFS4ERR_NOTSUPP, n: 1}, nil, 1},
		{"failing", &fault{op: nfs4.OP_GET_DIR_DELEGATION, st: nfs4.NFS4ERR_SERVERFAULT, n: 3}, nil, 3},
		{"illegal", nil, illegal, 1},
		{"entries without handles", nil, noHandle, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxy(t, &nfs4.Server{})
			var mu sync.Mutex
			asks := 0
			p.hooks(func(args *nfs4.COMPOUND4args) {
				mu.Lock()
				defer mu.Unlock()
				for _, op := range args.Argarray {
					if op.Argop == nfs4.OP_GET_DIR_DELEGATION {
						asks++
					}
				}
			}, tc.post)
			if tc.fault != nil {
				p.fail(tc.fault)
			}
			f := p.mount(t, nfs4.Options{Minor: 1, DirDelegations: true})
			if err := f.Mkdir(ctx, "d", 0o755); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if got := dirNames(t, f, "."); !slices.Equal(got, []string{"d"}) {
					t.Fatalf("got %v", got)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if asks != tc.asks || f.Client.Stats().DirHits != 0 {
				t.Fatalf("%d GET_DIR_DELEGATIONs, %d hits; want %d, 0", asks, f.Client.Stats().DirHits, tc.asks)
			}
		})
	}
	t.Run("pseudo file system", func(t *testing.T) {
		l := newDirLab(t, &nfs4.Server{})
		c := l.client(t, "/")
		for range 2 {
			if got := dirNames(t, c.FS, "."); !slices.Equal(got, []string{"mem"}) {
				t.Fatalf("got %v", got)
			}
		}
		if hits := c.Client.Stats().DirHits; hits != 0 {
			t.Fatalf("%d hits", hits)
		}
	})
}
