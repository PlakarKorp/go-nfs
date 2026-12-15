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
	"sync/atomic"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Stats counts what a client's delegations and layouts saved or cost.
type Stats struct {
	// DirHits are lookups and directory reads a directory delegation
	// answered without a call.
	DirHits uint64
	// Notifications are the directory changes the server told of.
	Notifications uint64
	// Recalls are the directory delegations and layouts recalled.
	Recalls uint64
	// LayoutIO are the READs, WRITEs and COMMITs sent to data servers,
	// LayoutFallbacks those that failed there and went to the server.
	LayoutIO, LayoutFallbacks uint64
}

type stats struct {
	dirHits, notifications, recalls, layoutIO, layoutFallbacks atomic.Uint64
}

// Stats returns the client's counters.
func (c *Client) Stats() Stats {
	s := &c.stats
	return Stats{DirHits: s.dirHits.Load(), Notifications: s.notifications.Load(), Recalls: s.recalls.Load(),
		LayoutIO: s.layoutIO.Load(), LayoutFallbacks: s.layoutFallbacks.Load()}
}

// callbacks returns the server of the calls the NFS server makes back
// over the client's connection, RFC 8881 20.
func (c *Client) callbacks() *rpc.Server {
	s := rpc.NewServer()
	s.Register(NFS4_CALLBACK, NFS_CB, map[uint32]rpc.Procedure{CB_COMPOUND: c.cbCompound})
	return s
}

func (c *Client) cbCompound(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	var args CBCOMPOUND4args
	if err := args.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	res := &CBCOMPOUND4res{Tag: args.Tag}
	if uint32(args.Minorversion) != c.minor {
		res.Status = NFS4ERR_MINOR_VERS_MISMATCH
		return res, nil
	}
	for i := range args.Argarray {
		r, st := c.cbOp(i, &args.Argarray[i])
		res.Resarray = append(res.Resarray, r)
		if st != NFS4_OK {
			res.Status = st
			break
		}
	}
	return res, nil
}

// cbOp runs callback operation i and returns its result and status.
func (c *Client) cbOp(i int, a *NfsCbArgop4) (NfsCbResop4, Nfsstat4) {
	seq := func(st Nfsstat4) (NfsCbResop4, Nfsstat4) {
		return NfsCbResop4{Resop: OP_CB_SEQUENCE, Opcbsequence: &CBSEQUENCE4res{CsrStatus: st}}, st
	}
	illegal := func(st Nfsstat4) (NfsCbResop4, Nfsstat4) {
		return NfsCbResop4{Resop: OP_CB_ILLEGAL, Opcbillegal: &CBILLEGAL4res{Status: st}}, st
	}
	switch {
	case i == 0 && a.Argop != OP_CB_SEQUENCE:
		return illegal(NFS4ERR_OP_NOT_IN_SESSION)
	case i > 0 && a.Argop == OP_CB_SEQUENCE:
		return seq(NFS4ERR_SEQUENCE_POS)
	}
	switch a.Argop {
	case OP_CB_SEQUENCE:
		s := a.Opcbsequence
		c.mu.Lock()
		defer c.mu.Unlock()
		switch {
		case s.CsaSessionid != c.sess:
			return seq(NFS4ERR_BADSESSION)
		case s.CsaSlotid != 0:
			return seq(NFS4ERR_BADSLOT)
		case s.CsaSequenceid != c.cbSeq+1:
			return seq(NFS4ERR_SEQ_MISORDERED)
		}
		c.cbSeq++
		return NfsCbResop4{Resop: OP_CB_SEQUENCE, Opcbsequence: &CBSEQUENCE4res{CsrStatus: NFS4_OK, CsrResok4: &CBSEQUENCE4resok{
			CsrSessionid: s.CsaSessionid, CsrSequenceid: s.CsaSequenceid}}}, NFS4_OK
	case OP_CB_RECALL:
		st := c.dirRecalled(a.Opcbrecall)
		return NfsCbResop4{Resop: OP_CB_RECALL, Opcbrecall: &CBRECALL4res{Status: st}}, st
	case OP_CB_NOTIFY:
		st := c.dirNotified(a.Opcbnotify)
		return NfsCbResop4{Resop: OP_CB_NOTIFY, Opcbnotify: &CBNOTIFY4res{CnrStatus: st}}, st
	case OP_CB_LAYOUTRECALL:
		st := c.layoutRecalled(a.Opcblayoutrecall)
		return NfsCbResop4{Resop: OP_CB_LAYOUTRECALL, Opcblayoutrecall: &CBLAYOUTRECALL4res{ClorrStatus: st}}, st
	case OP_CB_RECALL_ANY:
		// Nothing is held that the server could want back but what it
		// recalls by name.
		return NfsCbResop4{Resop: OP_CB_RECALL_ANY, OpcbrecallAny: &CBRECALLANY4res{CrarStatus: NFS4_OK}}, NFS4_OK
	}
	return illegal(NFS4ERR_OP_ILLEGAL)
}

// later queues fn for the worker: what a callback asks of the client
// runs once it is answered. Called with c.mu.
func (c *Client) later(fn func(ctx context.Context)) {
	c.queue = append(c.queue, fn)
	if len(c.queue) == 1 {
		// The worker took the last signal before emptying the queue.
		c.wake <- struct{}{}
	}
}

// worker runs what callbacks queued, until Close.
func (c *Client) worker(ctx context.Context) {
	defer c.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		}
		c.mu.Lock()
		q := c.queue
		c.queue = nil
		c.mu.Unlock()
		for _, fn := range q {
			fn(ctx)
		}
	}
}
