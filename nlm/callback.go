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

package nlm

import (
	"context"
	"sync"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// CallbackServer receives the GRANTED callbacks a lock manager sends
// when a blocked lock of a Client is granted. A program serves it on an
// RPC server registered with its host's port mapper as NLM_PROG, where
// the server looks it up.
type CallbackServer struct {
	// PortmapPort is the port mapper port of the server hosts, through
	// which GRANTED_MSG is answered, DefaultPortmapPort if 0.
	PortmapPort int
	// CallbackTimeout bounds the GRANTED_RES answers,
	// DefaultCallbackTimeout if 0.
	CallbackTimeout time.Duration
	// OnError receives the errors of the GRANTED_RES answers.
	OnError func(error)

	mu      sync.Mutex
	waiting map[*expected]struct{}
}

// expected is a blocked lock waiting for its GRANTED callback.
type expected struct {
	fh, oh      string
	svid        int32
	off, length uint64
	granted     chan struct{}
}

// Register serves GRANTED and GRANTED_MSG of NLM versions 1, 3 and 4 on
// s; the _RES procedures are accepted and ignored.
func (cb *CallbackServer) Register(s *rpc.Server) {
	for _, vers := range []uint32{NLM_VERS, NLM_VERSX, NLM4_VERS} {
		s.Register(NLM_PROG, vers, map[uint32]rpc.Procedure{
			NLM_GRANTED:     cb.proc(vers, false),
			NLM_GRANTED_MSG: cb.proc(vers, true),
			NLM_TEST_RES:    ignore,
			NLM_LOCK_RES:    ignore,
			NLM_CANCEL_RES:  ignore,
			NLM_UNLOCK_RES:  ignore,
			NLM_GRANTED_RES: ignore,
		})
	}
}

func (cb *CallbackServer) proc(vers uint32, msg bool) rpc.Procedure {
	return func(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
		a, err := testArgs(vers, d)
		if err != nil {
			return nil, err
		}
		r := Nlm4Res{Cookie: a.Cookie, Stat: Nlm4Stat{Stat: NLM4_DENIED}}
		if cb.grant(&a.Alock) {
			r.Stat.Stat = NLM4_GRANTED
		}
		return answer(ctx, c, msg, NLM_GRANTED_RES, encRes(vers, &r), cb.PortmapPort, cb.CallbackTimeout, cb.OnError)
	}
}

// grant wakes the request a GRANTED callback is for, and reports false
// when none waits for it: the server then releases the lock.
func (cb *CallbackServer) grant(l *Nlm4Lock) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	for e := range cb.waiting {
		if e.fh == string(l.Fh) && e.oh == string(l.Oh) && e.svid == l.Svid && e.off == l.LOffset && e.length == l.LLen {
			delete(cb.waiting, e)
			close(e.granted)
			return true
		}
	}
	return false
}

func (cb *CallbackServer) expect(l *Nlm4Lock) *expected {
	e := &expected{fh: string(l.Fh), oh: string(l.Oh), svid: l.Svid, off: l.LOffset, length: l.LLen, granted: make(chan struct{})}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.waiting == nil {
		cb.waiting = map[*expected]struct{}{}
	}
	cb.waiting[e] = struct{}{}
	return e
}

// forget stops waiting and reports whether the lock was granted.
func (cb *CallbackServer) forget(e *expected) bool {
	if e == nil {
		return false
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	delete(cb.waiting, e)
	select {
	case <-e.granted:
		return true
	default:
		return false
	}
}
