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
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// cbLab is a server reached over TCP by clients taking callbacks, and
// directly by sessions whose compounds must not be retried. A front
// sees the compounds that come over TCP.
type cbLab struct {
	*direct
	ffs  *faultFS
	port int
	// conns are the server ends of the connections accepted.
	conns chan *rpc.Conn

	mu sync.Mutex
	// sess are the sessions used over each connection.
	sess map[*rpc.Conn]nfs4.Sessionid4
	// delegs are the directory delegations granted, by handle; layouts
	// the layouts.
	delegs, layouts map[string]nfs4.Stateid4
	// seen are the operations run, SEQUENCE aside.
	seen chan nfs4.NfsOpnum4
}

// compound records what goes by and has the server run it.
func (lab *cbLab) compound(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	var args nfs4.COMPOUND4args
	if err := args.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	dec := xdr.NewDecoder(lab.s.Dispatch(ctx, call.Request))
	var m rpc.RpcMsg
	res := &nfs4.COMPOUND4res{}
	if err := m.UnmarshalXDR(dec); err != nil {
		return nil, err
	}
	if err := res.UnmarshalXDR(dec); err != nil {
		return nil, err
	}
	lab.mu.Lock()
	defer lab.mu.Unlock()
	var fh []byte
	for i, op := range args.Argarray {
		switch {
		case op.Opsequence != nil:
			lab.sess[call.Request.Conn] = op.Opsequence.SaSessionid
			continue
		case op.Opputfh != nil:
			fh = op.Opputfh.Object
		case i < len(res.Resarray) && res.Resarray[i].OpgetDirDelegation != nil:
			if nf := res.Resarray[i].OpgetDirDelegation.GddrResNonFatal4; nf != nil && nf.GddrnfResok4 != nil {
				lab.delegs[string(fh)] = nf.GddrnfResok4.GddrStateid
			}
		case i < len(res.Resarray) && res.Resarray[i].Oplayoutget != nil && res.Resarray[i].Oplayoutget.LogrResok4 != nil:
			lab.layouts[string(fh)] = res.Resarray[i].Oplayoutget.LogrResok4.LogrStateid
		}
		select {
		case lab.seen <- op.Argop:
		default:
		}
	}
	return res, nil
}

func newCBLab(t *testing.T, srv *nfs4.Server) *cbLab {
	t.Helper()
	return newCBLabOf(t, srv, &export.Export{Path: "/mem", FS: newFaultFS(), Squash: export.SquashNone})
}

// newCBLabOf is newCBLab serving exps, the first on a faultFS.
func newCBLabOf(t *testing.T, srv *nfs4.Server, exps ...*export.Export) *cbLab {
	t.Helper()
	ffs := exps[0].FS.(*faultFS)
	d := newDirect(t, srv, table(t, exps...))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lab := &cbLab{direct: d, ffs: ffs, port: l.Addr().(*net.TCPAddr).Port, conns: make(chan *rpc.Conn, 16),
		sess: map[*rpc.Conn]nfs4.Sessionid4{}, delegs: map[string]nfs4.Stateid4{}, layouts: map[string]nfs4.Stateid4{}, seen: make(chan nfs4.NfsOpnum4, 256)}
	front := rpc.NewServer()
	front.Register(nfs4.NFS4_PROGRAM, nfs4.NFS_V4, map[uint32]rpc.Procedure{nfs4.NFSPROC4_COMPOUND: lab.compound})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			nc, err := l.Accept()
			if err != nil {
				return // closed by cleanup
			}
			c := front.ServeConn(nc)
			select {
			case lab.conns <- c:
			default:
			}
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		<-done
		_ = front.Close()
		_ = d.s.Close()
	})
	return lab
}

func (lab *cbLab) addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(lab.port)) }

// answer answers a CB_COMPOUND to h.
type answer func(h *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error)

// cbGot is a callback a holder answered.
type cbGot struct {
	args   *nfs4.CBCOMPOUND4args
	flavor rpc.AuthFlavor
}

// holder is a 4.1 client over TCP answering callbacks as told.
type holder struct {
	t      *testing.T
	rpc    *rpc.Client
	conn   *rpc.Conn // the server's end
	id     nfs4.Sessionid4
	cl     nfs4.Clientid4
	answer answer
	// got receives the callbacks, answered.
	got chan cbGot
	// dir and sid are the directory delegated and its stateid.
	dir []byte
	sid nfs4.Stateid4

	mu  sync.Mutex
	seq uint32
}

func (lab *cbLab) holder(t *testing.T, owner string, a answer) *holder {
	t.Helper()
	h := &holder{t: t, answer: a, got: make(chan cbGot, 16)}
	cb := rpc.NewServer()
	cb.Register(nfs4.NFS4_CALLBACK, nfs4.NFS_CB, map[uint32]rpc.Procedure{nfs4.CB_COMPOUND: h.callback})
	c, err := rpc.Dial(context.Background(), "tcp", lab.addr(), &rpc.DialOptions{ConnOptions: rpc.ConnOptions{Handler: cb}, Auth: nfs4.DefaultAuth(), Reconnect: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	h.rpc = c
	res := h.call(exchangeID(owner, 1, 0))
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("EXCHANGE_ID: %v", res.Status)
	}
	h.conn = <-lab.conns
	eid := res.Resarray[0].OpexchangeId.EirResok4
	cs := createSession(eid.EirClientid, eid.EirSequenceid, nfs4.CREATE_SESSION4_FLAG_CONN_BACK_CHAN, defChan, defChan)
	cs.OpcreateSession.CsaCbProgram = nfs4.NFS4_CALLBACK
	res = h.call(cs)
	if res.Status != nfs4.NFS4_OK {
		t.Fatalf("CREATE_SESSION: %v", res.Status)
	}
	h.id, h.cl = res.Resarray[0].OpcreateSession.CsrResok4.CsrSessionid, eid.EirClientid
	if res := h.run(reclaimComplete(false)); res.Status != nfs4.NFS4_OK {
		t.Fatalf("RECLAIM_COMPLETE: %v", res.Status)
	}
	return h
}

func (h *holder) callback(_ context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	var args nfs4.CBCOMPOUND4args
	if err := args.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	res, err := h.answer(h, &args)
	h.got <- cbGot{&args, call.Cred.Flavor}
	return res, err
}

func (h *holder) call(ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	h.t.Helper()
	res := &nfs4.COMPOUND4res{}
	args := &nfs4.COMPOUND4args{Minorversion: 1, Argarray: ops}
	if err := h.rpc.Call(context.Background(), nfs4.NFS4_PROGRAM, nfs4.NFS_V4, nfs4.NFSPROC4_COMPOUND, args, res); err != nil {
		h.t.Fatal(err)
	}
	return res
}

// run runs ops behind a SEQUENCE, whose result it strips.
func (h *holder) run(ops ...nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	h.t.Helper()
	res, _ := h.runFlags(ops...)
	return res
}

// runFlags is run returning the SEQUENCE status flags too.
func (h *holder) runFlags(ops ...nfs4.NfsArgop4) (*nfs4.COMPOUND4res, uint32) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	res := h.call(append([]nfs4.NfsArgop4{seqOp(h.id, 0, h.seq)}, ops...)...)
	var flags uint32
	if len(res.Resarray) > 0 && res.Resarray[0].Opsequence.SrResok4 != nil {
		flags = uint32(res.Resarray[0].Opsequence.SrResok4.SrStatusFlags)
	}
	if len(res.Resarray) > 0 {
		res.Resarray = res.Resarray[1:]
	}
	return res, flags
}

// gdd asks for the delegation of directory fh with notifications, and
// returns GDD4_UNAVAIL as NFS4ERR_DELAY.
func (h *holder) gdd(fh []byte, notify ...uint32) nfs4.Nfsstat4 {
	h.t.Helper()
	res := h.run(putfh(fh), gddOp(notify...))
	if res.Status != nfs4.NFS4_OK {
		return res.Status
	}
	nf := res.Resarray[1].OpgetDirDelegation.GddrResNonFatal4
	if nf.GddrnfStatus != nfs4.GDD4_OK {
		return nfs4.NFS4ERR_DELAY
	}
	h.dir, h.sid = fh, nf.GddrnfResok4.GddrStateid
	return nfs4.NFS4_OK
}

// giveBack returns the delegation.
func (h *holder) giveBack() nfs4.Nfsstat4 {
	h.t.Helper()
	return h.run(putfh(h.dir), delegreturn(h.sid)).Status
}

func gddOp(notify ...uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GET_DIR_DELEGATION, OpgetDirDelegation: &nfs4.GETDIRDELEGATION4args{
		GddaNotificationTypes: nfs4.Bitmap(notify...), GddaChildAttributes: nfs4.Bitmap(nfs4.FATTR4_TYPE, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_TIME_ACCESS_SET)}}
}

func freeStateidOp(sid nfs4.Stateid4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_FREE_STATEID, OpfreeStateid: &nfs4.FREESTATEID4args{FsaStateid: sid}}
}

// cbReply answers the operation after CB_SEQUENCE with status st.
func cbReply(a *nfs4.CBCOMPOUND4args, st nfs4.Nfsstat4) *nfs4.CBCOMPOUND4res {
	seq := a.Argarray[0].Opcbsequence
	res := &nfs4.CBCOMPOUND4res{Tag: a.Tag, Status: st, Resarray: []nfs4.NfsCbResop4{{Resop: nfs4.OP_CB_SEQUENCE,
		Opcbsequence: &nfs4.CBSEQUENCE4res{CsrStatus: nfs4.NFS4_OK, CsrResok4: &nfs4.CBSEQUENCE4resok{
			CsrSessionid: seq.CsaSessionid, CsrSequenceid: seq.CsaSequenceid}}}}}
	for _, op := range a.Argarray[1:] {
		res.Resarray = append(res.Resarray, cbStatus(op.Argop, st))
	}
	return res
}

// cbStatus is the result of callback op, whose body is its status.
func cbStatus(op nfs4.NfsCbOpnum4, st nfs4.Nfsstat4) nfs4.NfsCbResop4 {
	var e xdr.Encoder
	var r nfs4.NfsCbResop4
	_ = e.PutUint32(uint32(op))
	_ = e.PutUint32(uint32(st))
	_ = xdr.Unmarshal(e.Bytes(), &r)
	return r
}

func answerWith(st nfs4.Nfsstat4) answer {
	return func(_ *holder, a *nfs4.CBCOMPOUND4args) (*nfs4.CBCOMPOUND4res, error) { return cbReply(a, st), nil }
}
