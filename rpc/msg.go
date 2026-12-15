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

//go:generate go run ../cmd/xdrgen -pkg rpc -o msg_gen.go rpc.x

// Package rpc implements ONC RPC version 2 (RFC 5531) over streams with
// record marking and over datagrams, for clients and servers.
package rpc

import (
	"fmt"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// RPCVersion is the version of the RPC protocol itself.
const RPCVersion = 2

// encodeCall encodes a call message for one transmission.
func encodeCall(xid, prog, vers, proc uint32, ca CallAuth, args xdr.Marshaler) ([]byte, error) {
	cred, err := ca.Cred()
	if err != nil {
		return nil, fmt.Errorf("credential: %w", err)
	}
	var e xdr.Encoder
	e.PutUint32(xid)
	e.PutInt32(int32(CALL))
	e.PutUint32(RPCVersion)
	e.PutUint32(prog)
	e.PutUint32(vers)
	e.PutUint32(proc)
	if err := cred.MarshalXDR(&e); err != nil {
		return nil, fmt.Errorf("credential: %w", err)
	}
	verf, err := ca.Verf(e.Bytes())
	if err != nil {
		return nil, fmt.Errorf("verifier: %w", err)
	}
	if err := verf.MarshalXDR(&e); err != nil {
		return nil, fmt.Errorf("verifier: %w", err)
	}
	var a xdr.Encoder
	if args != nil {
		if err := args.MarshalXDR(&a); err != nil {
			return nil, fmt.Errorf("arguments: %w", err)
		}
	}
	body, err := ca.WrapArgs(a.Bytes())
	if err != nil {
		return nil, fmt.Errorf("wrap arguments: %w", err)
	}
	return append(e.Bytes(), body...), nil
}

// decodeReply parses a reply and returns the encoded results of a
// successful call.
func decodeReply(msg []byte, ca CallAuth) ([]byte, error) {
	d := xdr.NewDecoder(msg)
	var m RpcMsg
	if err := m.UnmarshalXDR(d); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadReply, err)
	}
	rb := m.Body.Rbody
	if rb.Rstat == MSG_DENIED {
		rr := rb.Rreply
		if rr.Rstat == RPC_MISMATCH {
			return nil, &RPCMismatchError{Low: rr.Mismatch.Low, High: rr.Mismatch.High}
		}
		return nil, &AuthError{Stat: rr.Astat}
	}
	ar := rb.Areply
	switch ar.ReplyData.Stat {
	case SUCCESS:
	case PROG_MISMATCH:
		return nil, &AcceptError{Stat: PROG_MISMATCH, Low: ar.ReplyData.Mismatch.Low, High: ar.ReplyData.Mismatch.High}
	default:
		return nil, &AcceptError{Stat: ar.ReplyData.Stat}
	}
	if err := ca.CheckVerf(ar.Verf); err != nil {
		return nil, fmt.Errorf("reply verifier: %w", err)
	}
	res, err := ca.UnwrapResults(d.Rest())
	if err != nil {
		return nil, fmt.Errorf("unwrap results: %w", err)
	}
	return res, nil
}

// peekMsg returns the xid and type of a message.
func peekMsg(msg []byte) (xid uint32, mtype MsgType, ok bool) {
	d := xdr.NewDecoder(msg)
	x, err1 := d.Uint32()
	t, err2 := d.Int32()
	return x, MsgType(t), err1 == nil && err2 == nil
}
