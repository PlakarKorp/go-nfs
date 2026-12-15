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
	"context"
	"fmt"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// AuthCaller makes calls with a given authentication: an *Client.
type AuthCaller interface {
	CallAuth(ctx context.Context, auth ClientAuth, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

// Binder is a ClientAuth making calls of its own, as RPCSEC_GSS does to
// set its context up: Dial binds it to the client it authenticates.
type Binder interface {
	Bind(c AuthCaller)
}

// Refresher is a ClientAuth whose credentials a server may reject as
// stale: Refresh reports whether the call is worth one more try.
type Refresher interface {
	Refresh(stat AuthStat) bool
}

// ClientAuth produces the credentials of the calls a client makes.
type ClientAuth interface {
	// NewCall starts the authentication of one call, kept across its
	// retransmissions.
	NewCall() (CallAuth, error)
}

// CallAuth authenticates one call and checks its reply.
type CallAuth interface {
	// Cred returns the credential of the next transmission of the call.
	Cred() (OpaqueAuth, error)
	// Verf returns the verifier of a transmission given its encoded
	// header, from the xid through the credential.
	Verf(header []byte) (OpaqueAuth, error)
	// WrapArgs protects the encoded arguments of the last transmission.
	WrapArgs(args []byte) ([]byte, error)
	// CheckVerf checks the verifier of an accepted reply.
	CheckVerf(verf OpaqueAuth) error
	// UnwrapResults returns the encoded results of a successful reply.
	UnwrapResults(res []byte) ([]byte, error)
}

// AuthNone is the AUTH_NONE flavor.
type AuthNone struct{}

var noneAuth = OpaqueAuth{Flavor: AUTH_NONE}

// NewCall implements ClientAuth.
func (AuthNone) NewCall() (CallAuth, error) { return plainCall{noneAuth}, nil }

// AuthSys is the AUTH_SYS flavor: an unverified assertion of identity.
type AuthSys struct {
	Stamp       uint32
	MachineName string
	UID         uint32
	GID         uint32
	GIDs        []uint32
}

// NewCall implements ClientAuth.
func (a *AuthSys) NewCall() (CallAuth, error) {
	p := AuthsysParms{
		Stamp:       a.Stamp,
		Machinename: a.MachineName,
		Uid:         a.UID,
		Gid:         a.GID,
		Gids:        a.GIDs,
	}
	body, err := xdr.Marshal(&p)
	if err != nil {
		return nil, fmt.Errorf("auth_sys credential: %w", err)
	}
	return plainCall{OpaqueAuth{Flavor: AUTH_SYS, Body: body}}, nil
}

// MaxAuthBytes is the largest credential or verifier body, RFC 5531.
const MaxAuthBytes = 400

// plainCall is a call authenticated by a fixed credential and a null
// verifier.
type plainCall struct {
	cred OpaqueAuth
}

func (p plainCall) Cred() (OpaqueAuth, error)            { return p.cred, nil }
func (plainCall) Verf([]byte) (OpaqueAuth, error)        { return noneAuth, nil }
func (plainCall) WrapArgs(b []byte) ([]byte, error)      { return b, nil }
func (plainCall) CheckVerf(OpaqueAuth) error             { return nil }
func (plainCall) UnwrapResults(b []byte) ([]byte, error) { return b, nil }
