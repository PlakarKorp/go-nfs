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

package rpc

import (
	"errors"
	"fmt"
)

var (
	// ErrClosed is returned for calls on a closed connection.
	ErrClosed = errors.New("rpc: connection closed")
	// ErrRecordTooLarge is returned for a record above the size limit.
	ErrRecordTooLarge = errors.New("rpc: record too large")
	// ErrBadReply is returned for a reply that does not parse.
	ErrBadReply = errors.New("rpc: malformed reply")
	// ErrTimeout is returned when a datagram call gets no reply.
	ErrTimeout = errors.New("rpc: call timed out")
)

// AcceptError is a reply accepted with a status other than SUCCESS.
type AcceptError struct {
	Stat AcceptStat
	// Low and High are the supported versions, for PROG_MISMATCH.
	Low, High uint32
}

func (e *AcceptError) Error() string {
	if e.Stat == PROG_MISMATCH {
		return fmt.Sprintf("rpc: %s (versions %d-%d)", e.Stat, e.Low, e.High)
	}
	return "rpc: " + e.Stat.String()
}

// RPCMismatchError is a call denied for its RPC version.
type RPCMismatchError struct {
	Low, High uint32
}

func (e *RPCMismatchError) Error() string {
	return fmt.Sprintf("rpc: RPC_MISMATCH (versions %d-%d)", e.Low, e.High)
}

// AuthError is a call denied for its authentication.
type AuthError struct {
	Stat AuthStat
}

func (e *AuthError) Error() string {
	return "rpc: " + e.Stat.String()
}
