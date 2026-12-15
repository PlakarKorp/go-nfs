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
	"errors"
	"fmt"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
)

// ErrNoBackchannel is a callback to a client without a usable back
// channel: no connection bound to it, or no flavor to call it with.
var ErrNoBackchannel = errors.New("nfs4: no back channel")

// maxCallbackWait bounds a callback: the operation waiting on it is
// another client's.
const maxCallbackWait = 5 * time.Second

// cbAuthOf returns the authentication of the callbacks of a session, nil
// when the client offered only RPCSEC_GSS, which the server cannot use.
func cbAuthOf(parms []CallbackSecParms4) rpc.ClientAuth {
	for _, p := range parms {
		switch {
		case p.CbSecflavor == AUTH_NONE:
			return rpc.AuthNone{}
		case p.CbSecflavor == AUTH_SYS && p.CbspSysCred != nil:
			s := p.CbspSysCred
			return &rpc.AuthSys{Stamp: s.Stamp, MachineName: s.Machinename, UID: s.Uid, GID: s.Gid, GIDs: s.Gids}
		}
	}
	return nil
}

// backConn returns a live connection of the session's back channel.
func (s *session) backConn() *rpc.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn, dir := range s.conns {
		if dir != CDFS4_FORE && conn.Err() == nil {
			return conn
		}
	}
	return nil
}

// callback runs op on client cl over the back channel of one of its
// sessions, RFC 8881 2.10.3.1, and returns its status.
func (srv *Server) callback(ctx context.Context, cl *client, op NfsCbArgop4) (Nfsstat4, error) {
	st := srv.st
	st.mu.Lock()
	var sessions []*session
	for _, s := range cl.sessions {
		sessions = append(sessions, s)
	}
	st.mu.Unlock()
	for _, s := range sessions {
		s.mu.Lock()
		auth := s.cbAuth
		s.mu.Unlock()
		if conn := s.backConn(); conn != nil && auth != nil {
			return s.call(ctx, conn, auth, cl.minor, op)
		}
	}
	return 0, ErrNoBackchannel
}

// call sends one CB_COMPOUND on slot 0, the only one the server uses:
// callbacks of a session go one at a time.
func (s *session) call(ctx context.Context, conn *rpc.Conn, auth rpc.ClientAuth, minor uint32, op NfsCbArgop4) (Nfsstat4, error) {
	s.cbMu.Lock()
	defer s.cbMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, maxCallbackWait)
	defer cancel()
	s.cbSeq++
	s.mu.Lock()
	prog := s.cb
	s.mu.Unlock()
	args := &CBCOMPOUND4args{Minorversion: Uint32T(minor), Argarray: []NfsCbArgop4{
		{Argop: OP_CB_SEQUENCE, Opcbsequence: &CBSEQUENCE4args{CsaSessionid: s.id, CsaSequenceid: s.cbSeq}},
		op,
	}}
	var res CBCOMPOUND4res
	if err := conn.Call(ctx, auth, uint32(prog), NFS_CB, CB_COMPOUND, args, &res); err != nil {
		return 0, fmt.Errorf("callback %v: %w", op.Argop, err)
	}
	if len(res.Resarray) == 0 || res.Resarray[0].Opcbsequence == nil {
		return 0, fmt.Errorf("callback %v: %w: %v", op.Argop, ErrNoBackchannel, res.Status)
	}
	if st := res.Resarray[0].Opcbsequence.CsrStatus; st != NFS4_OK {
		if st == NFS4ERR_SEQ_MISORDERED {
			// The client did not run it: the slot stays where it was.
			s.cbSeq--
		}
		return 0, fmt.Errorf("callback %v: CB_SEQUENCE: %w", op.Argop, &Error{Op: OP_SEQUENCE, Status: st})
	}
	if len(res.Resarray) < 2 || res.Resarray[1].Resop != op.Argop {
		return 0, fmt.Errorf("callback %v: %w: %v", op.Argop, rpc.ErrBadReply, res.Status)
	}
	// The compound's status is that of its last operation.
	return res.Status, nil
}
