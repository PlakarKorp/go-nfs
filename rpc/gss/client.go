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

package gss

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-krb5/krb5/client"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Caller makes calls with a given authentication: an *rpc.Client.
type Caller = rpc.AuthCaller

// ClientConfig configures a ClientAuth.
type ClientConfig struct {
	// Krb5 holds the initiator's credentials: a client logged in from a
	// keytab or a password, or loaded from a credentials cache.
	Krb5 *client.Client
	// Service is the acceptor's principal, "nfs/server.example.com".
	Service string
	// Protection is the service of the calls, RpcGssSvcNone if zero.
	Protection rpc.RpcGssServiceT
	// Prog and Vers are the program the context is established with.
	Prog, Vers uint32
	// Timeout bounds a context establishment that NewCall starts, one
	// minute if zero. Call and Establish use their context instead.
	Timeout time.Duration
}

var (
	// ErrClosed is returned for calls after Close.
	ErrClosed = errors.New("gss: closed")
	// ErrUnbound is returned when a context is needed before Bind.
	ErrUnbound = errors.New("gss: no caller bound")
	errVerf    = errors.New("gss: bad reply verifier")
	errSeq     = errors.New("gss: sequence number mismatch")
)

// ClientAuth is the RPCSEC_GSS flavor with the Kerberos V5 mechanism.
// It establishes its context on first use through the Caller it is bound
// to, and once more when the server reports the context lost.
type ClientAuth struct {
	cfg ClientConfig

	mu     sync.Mutex
	caller Caller
	cur    *clientContext
	closed bool
}

type clientContext struct {
	mech   *mech
	handle []byte
	window uint32
	seq    atomic.Uint32
}

// NewClientAuth returns the authentication of cfg. Bind it to the client
// it authenticates before its first call.
func NewClientAuth(cfg ClientConfig) (*ClientAuth, error) {
	if cfg.Krb5 == nil || cfg.Krb5.Credentials == nil || cfg.Service == "" {
		return nil, errors.New("gss: credentials and service required")
	}
	switch cfg.Protection {
	case 0:
		cfg.Protection = rpc.RpcGssSvcNone
	case rpc.RpcGssSvcNone, rpc.RpcGssSvcIntegrity, rpc.RpcGssSvcPrivacy:
	default:
		return nil, fmt.Errorf("gss: protection %v", cfg.Protection)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = time.Minute
	}
	return &ClientAuth{cfg: cfg}, nil
}

// Bind sets the caller contexts are established and destroyed through.
func (a *ClientAuth) Bind(c Caller) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.caller = c
}

// Establish establishes the context unless it already is.
func (a *ClientAuth) Establish(ctx context.Context) error {
	_, err := a.context(ctx)
	return err
}

func (a *ClientAuth) context(ctx context.Context) (*clientContext, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.closed:
		return nil, ErrClosed
	case a.cur != nil:
		return a.cur, nil
	case a.caller == nil:
		return nil, ErrUnbound
	}
	c, err := a.establish(ctx)
	if err != nil {
		return nil, err
	}
	a.cur = c
	return c, nil
}

// establish runs RPCSEC_GSS_INIT. Kerberos completes in one round trip,
// a server asking to continue is in error.
func (a *ClientAuth) establish(ctx context.Context) (*clientContext, error) {
	tkt, key, err := a.cfg.Krb5.GetServiceTicket(a.cfg.Service)
	if err != nil {
		return nil, fmt.Errorf("gss: service ticket for %s: %w", a.cfg.Service, err)
	}
	in, tok, err := newInitiator(a.cfg.Krb5.Credentials, tkt, key)
	if err != nil {
		return nil, fmt.Errorf("gss: %w", err)
	}
	ctl := &controlAuth{cred: credential(rpc.RPCSEC_GSS_INIT, 0, a.cfg.Protection, nil)}
	var res rpc.RpcGssInitRes
	if err := a.caller.CallAuth(ctx, ctl, a.cfg.Prog, a.cfg.Vers, 0, opaque(tok), &res); err != nil {
		return nil, fmt.Errorf("gss: init: %w", err)
	}
	if res.GssMajor != 0 {
		return nil, fmt.Errorf("gss: init: major %#x minor %#x", res.GssMajor, res.GssMinor)
	}
	if len(res.Handle) == 0 || res.SeqWindow == 0 {
		return nil, fmt.Errorf("%w: init without handle or window", errToken)
	}
	m, err := in.complete(res.GssToken)
	if err != nil {
		return nil, err
	}
	if ctl.verf.Flavor != rpc.RPCSEC_GSS || m.verifyMIC(be32(res.SeqWindow), ctl.verf.Body) != nil {
		return nil, fmt.Errorf("%w: init", errVerf)
	}
	return &clientContext{mech: m, handle: res.Handle, window: res.SeqWindow}, nil
}

// drop forgets c, for the next call to establish a new context.
func (a *ClientAuth) drop(c *clientContext) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cur == c {
		a.cur = nil
	}
}

// NewCall implements rpc.ClientAuth.
func (a *ClientAuth) NewCall() (rpc.CallAuth, error) {
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Timeout)
	defer cancel()
	c, err := a.context(ctx)
	if err != nil {
		return nil, err
	}
	return &callAuth{a: a, c: c, proc: rpc.RPCSEC_GSS_DATA}, nil
}

// Call makes a call through the bound caller, establishing the context
// under ctx first. It makes a ClientAuth an nfs3 or mount Caller.
func (a *ClientAuth) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	if _, err := a.context(ctx); err != nil {
		return err
	}
	return a.caller.CallAuth(ctx, a, prog, vers, proc, args, res)
}

// Refresh implements rpc.Refresher: a server that lost the context
// makes the next call establish a new one.
func (a *ClientAuth) Refresh(stat rpc.AuthStat) bool {
	if stat != rpc.RPCSEC_GSS_CREDPROBLEM && stat != rpc.RPCSEC_GSS_CTXPROBLEM {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cur = nil
	return !a.closed
}

// Close destroys the context on the server; calls fail afterwards.
func (a *ClientAuth) Close(ctx context.Context) error {
	a.mu.Lock()
	c, caller := a.cur, a.caller
	a.cur, a.closed = nil, true
	a.mu.Unlock()
	if c == nil {
		return nil
	}
	ca := &callAuth{a: a, c: c, proc: rpc.RPCSEC_GSS_DESTROY}
	if err := caller.CallAuth(ctx, fixedAuth{ca}, a.cfg.Prog, a.cfg.Vers, 0, nil, nil); err != nil {
		return fmt.Errorf("gss: destroy: %w", err)
	}
	return nil
}

func be32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func credential(proc rpc.RpcGssProcT, seq uint32, svc rpc.RpcGssServiceT, handle []byte) rpc.OpaqueAuth {
	var e xdr.Encoder
	c := rpc.RpcGssCredT{Version: rpc.RPCSEC_GSS_VERS_1, RpcGssCredVers1: &rpc.RpcGssCredVers1T{
		GssProc: proc, SeqNum: seq, Service: svc, Handle: handle,
	}}
	_ = c.MarshalXDR(&e) // a known version and an unbounded handle
	return rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: e.Bytes()}
}

// opaque is the argument of a control call: a context token.
type opaque []byte

func (o opaque) MarshalXDR(e *xdr.Encoder) error {
	return e.PutOpaque(o, maxToken)
}

// controlAuth authenticates INIT: a null verifier, and the reply's
// verifier kept for checking once the context is known.
type controlAuth struct {
	cred rpc.OpaqueAuth
	verf rpc.OpaqueAuth
}

func (c *controlAuth) NewCall() (rpc.CallAuth, error) { return c, nil }
func (c *controlAuth) Cred() (rpc.OpaqueAuth, error)  { return c.cred, nil }
func (c *controlAuth) Verf([]byte) (rpc.OpaqueAuth, error) {
	return rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}, nil
}
func (c *controlAuth) WrapArgs(b []byte) ([]byte, error)      { return b, nil }
func (c *controlAuth) UnwrapResults(b []byte) ([]byte, error) { return b, nil }
func (c *controlAuth) CheckVerf(v rpc.OpaqueAuth) error       { c.verf = v; return nil }

// fixedAuth hands out one CallAuth.
type fixedAuth struct{ ca rpc.CallAuth }

func (f fixedAuth) NewCall() (rpc.CallAuth, error) { return f.ca, nil }

// callAuth authenticates one call over an established context. Each
// transmission takes a new sequence number; the reply answers any.
type callAuth struct {
	a    *ClientAuth
	c    *clientContext
	proc rpc.RpcGssProcT
	seqs []uint32
	seq  uint32
}

func (ca *callAuth) Cred() (rpc.OpaqueAuth, error) {
	seq := ca.c.seq.Add(1)
	if seq >= rpc.MAXSEQ {
		ca.a.drop(ca.c)
		return rpc.OpaqueAuth{}, errors.New("gss: sequence numbers exhausted")
	}
	ca.seqs = append(ca.seqs, seq)
	return credential(ca.proc, seq, ca.a.cfg.Protection, ca.c.handle), nil
}

func (ca *callAuth) Verf(header []byte) (rpc.OpaqueAuth, error) {
	tok, err := ca.c.mech.getMIC(header)
	if err != nil {
		return rpc.OpaqueAuth{}, err
	}
	return rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: tok}, nil
}

// WrapArgs protects the arguments; like Linux, context destruction is
// sent and answered unwrapped.
func (ca *callAuth) WrapArgs(args []byte) ([]byte, error) {
	if ca.proc != rpc.RPCSEC_GSS_DATA {
		return args, nil
	}
	return wrapBody(ca.c.mech, ca.a.cfg.Protection, ca.seqs[len(ca.seqs)-1], args)
}

func (ca *callAuth) CheckVerf(v rpc.OpaqueAuth) error {
	if v.Flavor == rpc.RPCSEC_GSS {
		for _, seq := range ca.seqs {
			if ca.c.mech.verifyMIC(be32(seq), v.Body) == nil {
				ca.seq = seq
				return nil
			}
		}
	}
	return errVerf
}

func (ca *callAuth) UnwrapResults(res []byte) ([]byte, error) {
	if ca.proc != rpc.RPCSEC_GSS_DATA {
		return res, nil
	}
	return unwrapBody(ca.c.mech, ca.a.cfg.Protection, ca.seq, res)
}

// wrapBody protects the arguments or results of the call seq.
func wrapBody(m *mech, svc rpc.RpcGssServiceT, seq uint32, body []byte) ([]byte, error) {
	if svc == rpc.RpcGssSvcNone {
		return body, nil
	}
	data := append(be32(seq), body...)
	var e xdr.Encoder
	if svc == rpc.RpcGssSvcIntegrity {
		mic, err := m.getMIC(data)
		if err != nil {
			return nil, err
		}
		_ = e.PutOpaque(data, xdr.Unbounded) // cannot exceed
		_ = e.PutOpaque(mic, xdr.Unbounded)
		return e.Bytes(), nil
	}
	tok, err := m.wrap(data)
	if err != nil {
		return nil, err
	}
	_ = e.PutOpaque(tok, xdr.Unbounded)
	return e.Bytes(), nil
}

// unwrapBody checks and strips the protection of the call seq.
func unwrapBody(m *mech, svc rpc.RpcGssServiceT, seq uint32, body []byte) ([]byte, error) {
	if svc == rpc.RpcGssSvcNone {
		return body, nil
	}
	d := xdr.NewDecoder(body)
	data, err := d.Opaque(xdr.Unbounded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errToken, err)
	}
	if svc == rpc.RpcGssSvcIntegrity {
		mic, err := d.Opaque(xdr.Unbounded)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errToken, err)
		}
		if err := m.verifyMIC(data, mic); err != nil {
			return nil, err
		}
	} else if data, err = m.unwrap(data); err != nil {
		return nil, err
	}
	if len(data) < 4 || [4]byte(data) != [4]byte(be32(seq)) {
		return nil, errSeq
	}
	return data[4:], nil
}
