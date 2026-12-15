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
	"errors"
	"math"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Versions 1 and 3 carry 32-bit ranges and fewer statuses; both sides
// work on the version 4 types and convert at the edges.

// ErrRange is the error of a range versions 1 and 3 cannot carry.
var ErrRange = errors.New("nlm: range does not fit in 32 bits")

func v4(vers uint32) bool { return vers == NLM4_VERS }

func decode[T any, P interface {
	*T
	xdr.Unmarshaler
}](d *xdr.Decoder) (*T, error) {
	v := P(new(T))
	if err := v.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	return v, nil
}

func lockFrom1(l *NlmLock) Nlm4Lock {
	return Nlm4Lock{CallerName: l.CallerName, Fh: l.Fh, Oh: l.Oh, Svid: l.Svid, LOffset: uint64(l.LOffset), LLen: uint64(l.LLen)}
}

func lockTo1(l *Nlm4Lock) (NlmLock, error) {
	if l.LOffset > math.MaxUint32 || l.LLen > math.MaxUint32 {
		return NlmLock{}, ErrRange
	}
	return lock1(l), nil
}

// lock1 truncates a lock to 32 bits, for one that came in 32 bits.
func lock1(l *Nlm4Lock) NlmLock {
	return NlmLock{CallerName: l.CallerName, Fh: l.Fh, Oh: l.Oh, Svid: l.Svid, LOffset: uint32(l.LOffset), LLen: uint32(l.LLen)}
}

func statTo1(s Nlm4Stats) NlmStats {
	if s > NLM4_DEADLCK {
		return NlmDeniedNolocks
	}
	return NlmStats(s)
}

// holderTo1 clamps a holder to 32 bits: a lock reaching past them is
// reported as reaching the end of the file.
func holderTo1(h *Nlm4Holder) *NlmHolder {
	out := &NlmHolder{Exclusive: h.Exclusive, Svid: h.Svid, Oh: h.Oh}
	switch {
	case h.LOffset > math.MaxUint32:
		out.LOffset = math.MaxUint32
	case h.LLen == 0 || h.LLen > math.MaxUint32+1-h.LOffset:
		out.LOffset = uint32(h.LOffset)
	default:
		out.LOffset, out.LLen = uint32(h.LOffset), uint32(h.LLen)
	}
	return out
}

func holderFrom1(h *NlmHolder) *Nlm4Holder {
	return &Nlm4Holder{Exclusive: h.Exclusive, Svid: h.Svid, Oh: h.Oh, LOffset: uint64(h.LOffset), LLen: uint64(h.LLen)}
}

func testArgs(vers uint32, d *xdr.Decoder) (*Nlm4Testargs, error) {
	if v4(vers) {
		return decode[Nlm4Testargs](d)
	}
	a, err := decode[NlmTestargs](d)
	if err != nil {
		return nil, err
	}
	return &Nlm4Testargs{Cookie: a.Cookie, Exclusive: a.Exclusive, Alock: lockFrom1(&a.Alock)}, nil
}

func encTestArgs(vers uint32, a *Nlm4Testargs) (xdr.Marshaler, error) {
	if v4(vers) {
		return a, nil
	}
	l, err := lockTo1(&a.Alock)
	if err != nil {
		return nil, err
	}
	return &NlmTestargs{Cookie: a.Cookie, Exclusive: a.Exclusive, Alock: l}, nil
}

func lockArgs(vers uint32, d *xdr.Decoder) (*Nlm4Lockargs, error) {
	if v4(vers) {
		return decode[Nlm4Lockargs](d)
	}
	a, err := decode[NlmLockargs](d)
	if err != nil {
		return nil, err
	}
	return &Nlm4Lockargs{Cookie: a.Cookie, Block: a.Block, Exclusive: a.Exclusive, Alock: lockFrom1(&a.Alock), Reclaim: a.Reclaim, State: a.State}, nil
}

func encLockArgs(vers uint32, a *Nlm4Lockargs) (xdr.Marshaler, error) {
	if v4(vers) {
		return a, nil
	}
	l, err := lockTo1(&a.Alock)
	if err != nil {
		return nil, err
	}
	return &NlmLockargs{Cookie: a.Cookie, Block: a.Block, Exclusive: a.Exclusive, Alock: l, Reclaim: a.Reclaim, State: a.State}, nil
}

func cancArgs(vers uint32, d *xdr.Decoder) (*Nlm4Cancargs, error) {
	if v4(vers) {
		return decode[Nlm4Cancargs](d)
	}
	a, err := decode[NlmCancargs](d)
	if err != nil {
		return nil, err
	}
	return &Nlm4Cancargs{Cookie: a.Cookie, Block: a.Block, Exclusive: a.Exclusive, Alock: lockFrom1(&a.Alock)}, nil
}

func encCancArgs(vers uint32, a *Nlm4Cancargs) (xdr.Marshaler, error) {
	if v4(vers) {
		return a, nil
	}
	l, err := lockTo1(&a.Alock)
	if err != nil {
		return nil, err
	}
	return &NlmCancargs{Cookie: a.Cookie, Block: a.Block, Exclusive: a.Exclusive, Alock: l}, nil
}

func unlockArgs(vers uint32, d *xdr.Decoder) (*Nlm4Unlockargs, error) {
	if v4(vers) {
		return decode[Nlm4Unlockargs](d)
	}
	a, err := decode[NlmUnlockargs](d)
	if err != nil {
		return nil, err
	}
	return &Nlm4Unlockargs{Cookie: a.Cookie, Alock: lockFrom1(&a.Alock)}, nil
}

func encUnlockArgs(vers uint32, a *Nlm4Unlockargs) (xdr.Marshaler, error) {
	if v4(vers) {
		return a, nil
	}
	l, err := lockTo1(&a.Alock)
	if err != nil {
		return nil, err
	}
	return &NlmUnlockargs{Cookie: a.Cookie, Alock: l}, nil
}

func shareArgs(vers uint32, d *xdr.Decoder) (*Nlm4Shareargs, error) {
	if v4(vers) {
		return decode[Nlm4Shareargs](d)
	}
	a, err := decode[NlmShareargs](d)
	if err != nil {
		return nil, err
	}
	return &Nlm4Shareargs{Cookie: a.Cookie, Share: Nlm4Share(a.Share), Reclaim: a.Reclaim}, nil
}

func encShareArgs(vers uint32, a *Nlm4Shareargs) xdr.Marshaler {
	if v4(vers) {
		return a
	}
	return &NlmShareargs{Cookie: a.Cookie, Share: NlmShare(a.Share), Reclaim: a.Reclaim}
}

func notifyArgs(vers uint32, d *xdr.Decoder) (*Nlm4Notify, error) {
	if v4(vers) {
		return decode[Nlm4Notify](d)
	}
	a, err := decode[NlmNotify](d)
	if err != nil {
		return nil, err
	}
	return &Nlm4Notify{Name: a.Name, State: a.State}, nil
}

func encNotifyArgs(vers uint32, a *Nlm4Notify) xdr.Marshaler {
	if v4(vers) {
		return a
	}
	return &NlmNotify{Name: a.Name, State: a.State}
}

func encTestRes(vers uint32, r *Nlm4Testres) xdr.Marshaler {
	if v4(vers) {
		return r
	}
	out := &NlmTestres{Cookie: r.Cookie, TestStat: NlmTestrply{Stat: statTo1(r.TestStat.Stat)}}
	if r.TestStat.Holder != nil {
		out.TestStat.Holder = holderTo1(r.TestStat.Holder)
	}
	return out
}

// testRes decodes TEST results into the version 4 form.
type testRes struct {
	vers uint32
	Nlm4Testres
}

func (r *testRes) UnmarshalXDR(d *xdr.Decoder) error {
	if v4(r.vers) {
		return r.Nlm4Testres.UnmarshalXDR(d)
	}
	var v NlmTestres
	if err := v.UnmarshalXDR(d); err != nil {
		return err
	}
	r.Cookie, r.TestStat.Stat = v.Cookie, Nlm4Stats(v.TestStat.Stat)
	if v.TestStat.Holder != nil {
		r.TestStat.Holder = holderFrom1(v.TestStat.Holder)
	}
	return nil
}

func encRes(vers uint32, r *Nlm4Res) xdr.Marshaler {
	if v4(vers) {
		return r
	}
	return &NlmRes{Cookie: r.Cookie, Stat: NlmStat{Stat: statTo1(r.Stat.Stat)}}
}

// res decodes the results of LOCK, CANCEL, UNLOCK and GRANTED, or the
// arguments of their _RES calls.
type res struct {
	vers uint32
	Nlm4Res
}

func (r *res) UnmarshalXDR(d *xdr.Decoder) error {
	if v4(r.vers) {
		return r.Nlm4Res.UnmarshalXDR(d)
	}
	var v NlmRes
	if err := v.UnmarshalXDR(d); err != nil {
		return err
	}
	r.Cookie, r.Stat.Stat = v.Cookie, Nlm4Stats(v.Stat.Stat)
	return nil
}

func encShareRes(vers uint32, r *Nlm4Shareres) xdr.Marshaler {
	if v4(vers) {
		return r
	}
	return &NlmShareres{Cookie: r.Cookie, Stat: statTo1(r.Stat), Sequence: r.Sequence}
}

type shareRes struct {
	vers uint32
	Nlm4Shareres
}

func (r *shareRes) UnmarshalXDR(d *xdr.Decoder) error {
	if v4(r.vers) {
		return r.Nlm4Shareres.UnmarshalXDR(d)
	}
	var v NlmShareres
	if err := v.UnmarshalXDR(d); err != nil {
		return err
	}
	r.Cookie, r.Stat, r.Sequence = v.Cookie, Nlm4Stats(v.Stat), v.Sequence
	return nil
}
