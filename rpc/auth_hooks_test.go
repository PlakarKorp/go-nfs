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

package rpc_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/PlakarKorp/go-nfs/rpc"
)

const fakeFlavor = rpc.AuthFlavor(0x7f000001)

var fakeCred = rpc.OpaqueAuth{Flavor: fakeFlavor, Body: []byte("cred")}

// fakeServerAuth denies the first deny calls, then answers with stat.
type fakeServerAuth struct {
	deny  int32
	stat  rpc.AcceptStat
	calls atomic.Int32
}

func (f *fakeServerAuth) Accept(_ context.Context, _ *rpc.Call, _ []byte, _ rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	if f.calls.Add(1) <= f.deny {
		return nil, &rpc.AuthError{Stat: rpc.RPCSEC_GSS_CREDPROBLEM}
	}
	verf := rpc.OpaqueAuth{Flavor: fakeFlavor, Body: []byte("verf")}
	return &rpc.Accepted{Info: rpc.AuthInfo{Flavor: fakeFlavor}, Verf: verf, Args: body, Stat: f.stat}, nil
}

// fakeAuth is a client auth of the fake flavor.
type fakeAuth struct{ verf rpc.OpaqueAuth }

func (a *fakeAuth) NewCall() (rpc.CallAuth, error)         { return a, nil }
func (a *fakeAuth) Cred() (rpc.OpaqueAuth, error)          { return fakeCred, nil }
func (a *fakeAuth) Verf([]byte) (rpc.OpaqueAuth, error)    { return rpc.OpaqueAuth{}, nil }
func (a *fakeAuth) WrapArgs(b []byte) ([]byte, error)      { return b, nil }
func (a *fakeAuth) CheckVerf(v rpc.OpaqueAuth) error       { a.verf = v; return nil }
func (a *fakeAuth) UnwrapResults(b []byte) ([]byte, error) { return b, nil }

// refresher is a fakeAuth that agrees to refresh, or not.
type refresher struct {
	fakeAuth
	ok        bool
	refreshes atomic.Int32
}

func (r *refresher) NewCall() (rpc.CallAuth, error) { return &r.fakeAuth, nil }
func (r *refresher) Refresh(stat rpc.AuthStat) bool {
	r.refreshes.Add(1)
	return r.ok && stat == rpc.RPCSEC_GSS_CREDPROBLEM
}

func TestRefresher(t *testing.T) {
	tests := []struct {
		name      string
		deny      int32
		refresh   bool
		plain     bool
		attempts  int32
		refreshes int32
		denied    bool
	}{
		{name: "refreshed", deny: 1, refresh: true, attempts: 2, refreshes: 1},
		{name: "declined", deny: 1, attempts: 1, refreshes: 1, denied: true},
		{name: "denied again", deny: 5, refresh: true, attempts: 2, refreshes: 1, denied: true},
		{name: "not a refresher", deny: 1, plain: true, attempts: 1, denied: true},
		{name: "accepted", refresh: true, attempts: 1},
	}
	for _, tt := range tests {
		s := newTestServer(t)
		fa := &fakeServerAuth{deny: tt.deny}
		s.SetAuth(fakeFlavor, fa)
		for name, c := range dialBoth(t, s) {
			fa.calls.Store(0)
			r := &refresher{ok: tt.refresh}
			var auth rpc.ClientAuth = r
			if tt.plain {
				auth = &r.fakeAuth
			}
			in, out := u32(1), u32(0)
			err := c.Call(context.Background(), auth, testProg, 1, 1, &in, &out)
			var ae *rpc.AuthError
			if denied := errors.As(err, &ae); denied != tt.denied || (!denied && (err != nil || out != 2)) {
				t.Errorf("%s %s: %v %d", tt.name, name, err, out)
			}
			if n := fa.calls.Load(); n != tt.attempts {
				t.Errorf("%s %s: %d attempts", tt.name, name, n)
			}
			if n := r.refreshes.Load(); n != tt.refreshes {
				t.Errorf("%s %s: %d refreshes", tt.name, name, n)
			}
		}
	}
}

func TestAcceptedStat(t *testing.T) {
	s := newTestServer(t)
	s.SetAuth(fakeFlavor, &fakeServerAuth{stat: rpc.GARBAGE_ARGS})
	for name, c := range dialBoth(t, s) {
		a := &fakeAuth{}
		in := u32(1)
		var ae *rpc.AcceptError
		if err := c.Call(context.Background(), a, testProg, 1, 1, &in, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
			t.Errorf("%s: %v", name, err)
		}
	}
}
