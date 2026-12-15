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
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// DefaultPoll is how often a Client asks again for a blocked lock.
const DefaultPoll = 30 * time.Second

// ErrVersion is the error of a request the protocol version lacks.
var ErrVersion = errors.New("nlm: not in this protocol version")

// Client is a lock manager client.
type Client struct {
	C Caller
	// Vers is the protocol version: 4 if 0, or 3 or 1. Versions 1 and 3
	// carry 32-bit ranges, version 1 has no shares, NM_LOCK or FREE_ALL.
	Vers uint32
	// Name is the caller name: the name the server's status monitor
	// knows this host by.
	Name string
	// Callback receives the GRANTED callbacks of blocked locks; without
	// it they are only noticed by asking again every Poll.
	Callback *CallbackServer
	// Poll is how often a blocked lock is asked for again, DefaultPoll if
	// 0: a GRANTED callback can be lost.
	Poll time.Duration

	cookie atomic.Uint64
}

// Lock is a byte-range lock.
type Lock struct {
	// FH is the file's NFS handle.
	FH []byte
	// Owner and Svid identify the owner on this host, Svid usually being
	// a process id.
	Owner []byte
	Svid  int32
	// Offset and Length delimit the range, a zero Length meaning to the
	// end of the file.
	Offset, Length uint64
	Exclusive      bool
}

// LockOptions tune Client.Lock.
type LockOptions struct {
	// Block waits for the lock instead of failing with ErrDenied, until
	// the context ends.
	Block bool
	// Reclaim takes back a lock held before the server restarted.
	Reclaim bool
	// State is this host's status monitor state.
	State int32
	// Unmonitored takes the lock with NM_LOCK: the server does not watch
	// this host, and does not block.
	Unmonitored bool
}

// Holder is the holder of a conflicting lock.
type Holder struct {
	Exclusive      bool
	Svid           int32
	Owner          []byte
	Offset, Length uint64
}

// Share is a DOS share reservation.
type Share struct {
	FH, Owner []byte
	Mode      FshMode
	Access    FshAccess
}

func (c *Client) vers() uint32 {
	if c.Vers == 0 {
		return NLM4_VERS
	}
	return c.Vers
}

func (c *Client) newCookie() Netobj {
	var b [8]byte
	n := c.cookie.Add(1)
	for i := range b {
		b[i] = byte(n >> (56 - 8*i))
	}
	return b[:]
}

func (c *Client) alock(l *Lock) Nlm4Lock {
	return Nlm4Lock{CallerName: c.Name, Fh: l.FH, Oh: l.Owner, Svid: l.Svid, LOffset: l.Offset, LLen: l.Length}
}

func (c *Client) call(ctx context.Context, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler, what string) error {
	if err := c.C.Call(ctx, NLM_PROG, c.vers(), proc, args, res); err != nil {
		return fmt.Errorf("nlm: %s: %w", what, err)
	}
	return nil
}

// Test returns the holder of a lock conflicting with l, nil if l could
// be taken.
func (c *Client) Test(ctx context.Context, l *Lock) (*Holder, error) {
	args, err := encTestArgs(c.vers(), &Nlm4Testargs{Cookie: c.newCookie(), Exclusive: l.Exclusive, Alock: c.alock(l)})
	if err != nil {
		return nil, err
	}
	r := testRes{vers: c.vers()}
	if err := c.call(ctx, NLM_TEST, args, &r, "test"); err != nil {
		return nil, err
	}
	if h := r.TestStat.Holder; r.TestStat.Stat == NLM4_DENIED {
		return &Holder{Exclusive: h.Exclusive, Svid: h.Svid, Owner: h.Oh, Offset: h.LOffset, Length: h.LLen}, nil
	}
	return nil, statusErr(r.TestStat.Stat)
}

func (c *Client) lock(ctx context.Context, l *Lock, o *LockOptions, block bool) error {
	proc := uint32(NLM_LOCK)
	if o.Unmonitored {
		if c.vers() == NLM_VERS {
			return ErrVersion
		}
		proc = NLM_NM_LOCK
	}
	args, err := encLockArgs(c.vers(), &Nlm4Lockargs{Cookie: c.newCookie(), Block: block, Exclusive: l.Exclusive, Alock: c.alock(l), Reclaim: o.Reclaim, State: o.State})
	if err != nil {
		return err
	}
	r := res{vers: c.vers()}
	if err := c.call(ctx, proc, args, &r, "lock"); err != nil {
		return err
	}
	return statusErr(r.Stat.Stat)
}

// Lock takes a lock. A blocking request waits for the server's GRANTED
// callback, asking again every Poll; when ctx ends first it is
// cancelled, or the lock released if it was granted meanwhile.
func (c *Client) Lock(ctx context.Context, l *Lock, o *LockOptions) error {
	if o == nil {
		o = &LockOptions{}
	}
	if !o.Block || o.Unmonitored {
		return c.lock(ctx, l, o, false)
	}
	var e *expected
	var granted <-chan struct{}
	if c.Callback != nil {
		alock := c.alock(l)
		e = c.Callback.expect(&alock)
		granted = e.granted
	}
	poll := c.Poll
	if poll <= 0 {
		poll = DefaultPoll
	}
	for {
		err := c.lock(ctx, l, o, true)
		if !errors.Is(err, ErrBlocked) {
			c.Callback.forget(e)
			return err
		}
		t := time.NewTimer(poll)
		select {
		case <-granted:
			t.Stop()
			c.Callback.forget(e)
			return nil
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return c.giveUp(ctx, l, e)
		}
	}
}

func (c *Client) giveUp(ctx context.Context, l *Lock, e *expected) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultCallbackTimeout)
	defer cancel()
	var err error
	if c.Callback.forget(e) {
		err = c.Unlock(cctx, l)
	} else {
		err = c.Cancel(cctx, l)
	}
	return errors.Join(ctx.Err(), err)
}

// Cancel cancels a blocked lock request.
func (c *Client) Cancel(ctx context.Context, l *Lock) error {
	args, err := encCancArgs(c.vers(), &Nlm4Cancargs{Cookie: c.newCookie(), Block: true, Exclusive: l.Exclusive, Alock: c.alock(l)})
	if err != nil {
		return err
	}
	r := res{vers: c.vers()}
	if err := c.call(ctx, NLM_CANCEL, args, &r, "cancel"); err != nil {
		return err
	}
	return statusErr(r.Stat.Stat)
}

// Unlock releases a range.
func (c *Client) Unlock(ctx context.Context, l *Lock) error {
	args, err := encUnlockArgs(c.vers(), &Nlm4Unlockargs{Cookie: c.newCookie(), Alock: c.alock(l)})
	if err != nil {
		return err
	}
	r := res{vers: c.vers()}
	if err := c.call(ctx, NLM_UNLOCK, args, &r, "unlock"); err != nil {
		return err
	}
	return statusErr(r.Stat.Stat)
}

func (c *Client) share(ctx context.Context, proc uint32, s *Share, reclaim bool, what string) error {
	if c.vers() == NLM_VERS {
		return ErrVersion
	}
	a := &Nlm4Shareargs{Cookie: c.newCookie(), Share: Nlm4Share{CallerName: c.Name, Fh: s.FH, Oh: s.Owner, Mode: s.Mode, Access: s.Access}, Reclaim: reclaim}
	r := shareRes{vers: c.vers()}
	if err := c.call(ctx, proc, encShareArgs(c.vers(), a), &r, what); err != nil {
		return err
	}
	return statusErr(r.Stat)
}

// Share takes a share reservation.
func (c *Client) Share(ctx context.Context, s *Share, reclaim bool) error {
	return c.share(ctx, NLM_SHARE, s, reclaim, "share")
}

// Unshare releases a share reservation.
func (c *Client) Unshare(ctx context.Context, s *Share) error {
	return c.share(ctx, NLM_UNSHARE, s, false, "unshare")
}

// FreeAll tells the server this host restarted with a new state: it
// releases what the host held.
func (c *Client) FreeAll(ctx context.Context, state int32) error {
	if c.vers() == NLM_VERS {
		return ErrVersion
	}
	return c.call(ctx, NLM_FREE_ALL, encNotifyArgs(c.vers(), &Nlm4Notify{Name: c.Name, State: state}), nil, "free_all")
}
