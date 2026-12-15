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
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
	"github.com/go-krb5/x/encoding/asn1"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// tamperer edits what a ServerAuth accepts.
type tamperer struct {
	*ServerAuth
	edit func(*rpc.RpcGssCredVers1T, *rpc.Accepted)
}

func (t tamperer) Accept(ctx context.Context, call *rpc.Call, header []byte, verf rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	acc, err := t.ServerAuth.Accept(ctx, call, header, verf, body)
	if err != nil {
		return nil, err
	}
	var c rpc.RpcGssCredT
	_ = xdr.Unmarshal(call.Cred.Body, &c)
	t.edit(c.RpcGssCredVers1, acc)
	return acc, nil
}

func tamper(f func(*ServerAuth, *rpc.RpcGssCredVers1T, *rpc.Accepted)) func(*ServerAuth) rpc.ServerAuth {
	return func(sa *ServerAuth) rpc.ServerAuth {
		return tamperer{sa, func(c *rpc.RpcGssCredVers1T, acc *rpc.Accepted) { f(sa, c, acc) }}
	}
}

// initRes rewrites the INIT results.
func initRes(f func(*rpc.RpcGssInitRes, *rpc.Accepted)) func(*ServerAuth) rpc.ServerAuth {
	return tamper(func(_ *ServerAuth, c *rpc.RpcGssCredVers1T, acc *rpc.Accepted) {
		if c.GssProc == rpc.RPCSEC_GSS_INIT {
			var res rpc.RpcGssInitRes
			_ = xdr.Unmarshal(acc.Results, &res)
			f(&res, acc)
			acc.Results, _ = xdr.Marshal(&res)
		}
	})
}

// setupWith connects a krb5i client to a server with a given keytab.
func setupWith(t *testing.T, kt *keytab.Keytab, cl *client.Client, tamper func(*ServerAuth) rpc.ServerAuth) *env {
	t.Helper()
	sa, err := NewServerAuth(ServerConfig{Keytab: kt})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, tamper(sa))
	ca, _ := NewClientAuth(ClientConfig{Krb5: cl, Service: service, Protection: rpc.RpcGssSvcIntegrity, Prog: prog, Vers: vers})
	c, err := rpc.Dial(context.Background(), "tcp", addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ca.Bind(c)
	return &env{sa: sa, auth: ca, rpc: c, addr: addr}
}

func sessionKey(t *testing.T, cl *client.Client) types.EncryptionKey {
	t.Helper()
	_, key, err := cl.GetServiceTicket(service)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// forgeAPRep builds an AP-REP around an encrypted part.
func forgeAPRep(t *testing.T, key types.EncryptionKey, part []byte) []byte {
	t.Helper()
	ed, err := crypto.GetEncryptedData(part, key, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := asn1.Marshal(apRep{PVNO: 5, MsgType: 15, EncPart: ed})
	if err != nil {
		t.Fatal(err)
	}
	return frame(tokAPRep, asn1tools.AddASNAppTag(b, asn1apptag.APREP))
}

func shortAPRep(t *testing.T) []byte {
	t.Helper()
	b, err := asn1.Marshal(apRep{PVNO: 5, MsgType: 15, EncPart: types.EncryptedData{EType: 18, Cipher: []byte{1}}})
	if err != nil {
		t.Fatal(err)
	}
	return frame(tokAPRep, asn1tools.AddASNAppTag(b, asn1apptag.APREP))
}

// encPart is an EncAPRepPart, with a subkey when it is set.
func encPart(t *testing.T, ctime time.Time, cusec int, subkey types.EncryptionKey) []byte {
	t.Helper()
	b, err := asn1.Marshal(messages.EncAPRepPart{CTime: ctime.UTC().Truncate(time.Second), Cusec: cusec, Subkey: subkey, SequenceNumber: 1})
	if err != nil {
		t.Fatal(err)
	}
	return asn1tools.AddASNAppTag(b, asn1apptag.EncAPRepPart)
}

func frameError(t *testing.T) []byte {
	t.Helper()
	e := messages.NewKRBError(types.PrincipalName{}, realm, 41, "nope")
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return frame(tokError, b)
}

func TestInitTampered(t *testing.T) {
	kt := serviceKeytab(t, service)
	cl := krb5Client(t, kt, service, 18)
	skey := sessionKey(t, cl)
	other := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}
	tokens := map[string][]byte{
		"garbage":       {1, 2},
		"mic token":     frame(tokMIC, nil),
		"krb error":     frameError(t),
		"bad krb error": frame(tokError, []byte{1}),
		"bad ap-rep":    frame(tokAPRep, []byte{1}),
		"foreign key":   forgeAPRep(t, other, encPart(t, time.Now(), 0, types.EncryptionKey{})),
		"bad enc part":  forgeAPRep(t, skey, []byte{1}),
		"short ap-rep":  shortAPRep(t),
		"old ap-rep":    forgeAPRep(t, skey, encPart(t, time.Unix(1, 0), 0, types.EncryptionKey{})),
	}
	tests := []struct {
		name string
		f    func(*rpc.RpcGssInitRes, *rpc.Accepted)
		want string
	}{
		{"major", func(r *rpc.RpcGssInitRes, _ *rpc.Accepted) { r.GssMajor = 1 }, "major"},
		{"no handle", func(r *rpc.RpcGssInitRes, _ *rpc.Accepted) { r.Handle = nil }, "without handle"},
		{"no window", func(r *rpc.RpcGssInitRes, _ *rpc.Accepted) { r.SeqWindow = 0 }, "without handle"},
		{"window", func(r *rpc.RpcGssInitRes, _ *rpc.Accepted) { r.SeqWindow = 64 }, "verifier"},
		{"null verifier", func(_ *rpc.RpcGssInitRes, a *rpc.Accepted) { a.Verf = rpc.OpaqueAuth{} }, "verifier"},
		{"garbage", nil, "malformed"},
		{"mic token", nil, "token id"},
		{"krb error", nil, "acceptor"},
		{"bad krb error", nil, "KRB-ERROR"},
		{"bad ap-rep", nil, "AP-REP"},
		{"foreign key", nil, "AP-REP"},
		{"bad enc part", nil, "AP-REP"},
		{"short ap-rep", nil, "AP-REP"},
		{"old ap-rep", nil, "does not answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.f
			if f == nil {
				tok := tokens[tt.name]
				f = func(r *rpc.RpcGssInitRes, _ *rpc.Accepted) { r.GssToken = tok }
			}
			e := setupWith(t, kt, cl, initRes(f))
			if err := e.auth.Establish(context.Background()); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

type callerFunc func(context.Context, rpc.ClientAuth, uint32, uint32, uint32, xdr.Marshaler, xdr.Unmarshaler) error

func (f callerFunc) CallAuth(ctx context.Context, a rpc.ClientAuth, p, v, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	return f(ctx, a, p, v, proc, args, res)
}

// An MIT acceptor asserts a subkey of its own in its AP-REP.
func TestAcceptorSubkey(t *testing.T) {
	kt := serviceKeytab(t, service)
	cl := krb5Client(t, kt, service, 18)
	skey := sessionKey(t, cl)
	sub := types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{7}, 16)}
	var rep []byte
	e := setupWith(t, kt, cl, initRes(func(r *rpc.RpcGssInitRes, a *rpc.Accepted) {
		r.GssToken = rep
		m, _ := newMech(sub, true, true)
		a.Verf.Body, _ = m.getMIC(be32(r.SeqWindow))
	}))
	// The AP-REQ is built before the call: answer it from a hook.
	e.auth.Bind(callerFunc(func(ctx context.Context, auth rpc.ClientAuth, p, v, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
		b, _ := xdr.Marshal(args)
		tok, _ := xdr.NewDecoder(b).Opaque(maxToken)
		_, msg, _ := unframe(tok)
		var req messages.APReq
		_ = req.Unmarshal(msg)
		if ok, err := req.Verify(kt, time.Minute, types.HostAddress{}, nil); !ok {
			return err
		}
		rep = forgeAPRep(t, skey, encPart(t, req.Authenticator.CTime, req.Authenticator.Cusec, sub))
		return e.rpc.CallAuth(ctx, auth, p, v, proc, args, res)
	}))
	if err := e.auth.Establish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m := e.auth.cur.mech; !m.acceptorSubkey || m.key.KeyType != 17 {
		t.Fatalf("context key %+v", m.key)
	}
}

func TestReplyTampered(t *testing.T) {
	rewrap := func(g func([]byte) []byte) func(*ServerAuth, *rpc.RpcGssCredVers1T, *rpc.Accepted) {
		return func(_ *ServerAuth, c *rpc.RpcGssCredVers1T, acc *rpc.Accepted) {
			if w := acc.Wrap; w != nil {
				acc.Wrap = func(b []byte) ([]byte, error) {
					b, err := w(b)
					return g(b), err
				}
			}
		}
	}
	// otherSeq protects the results under the next sequence number.
	otherSeq := func(sa *ServerAuth, c *rpc.RpcGssCredVers1T, acc *rpc.Accepted) {
		if acc.Wrap != nil {
			m := sa.ctxs[string(c.Handle)].mech
			acc.Wrap = func(b []byte) ([]byte, error) { return wrapBody(m, c.Service, c.SeqNum+1, b) }
		}
	}
	verf := func(f func(*rpc.OpaqueAuth)) func(*ServerAuth, *rpc.RpcGssCredVers1T, *rpc.Accepted) {
		return func(_ *ServerAuth, c *rpc.RpcGssCredVers1T, acc *rpc.Accepted) {
			if c.GssProc == rpc.RPCSEC_GSS_DATA {
				f(&acc.Verf)
			}
		}
	}
	tests := []struct {
		name string
		p    rpc.RpcGssServiceT
		f    func(*ServerAuth, *rpc.RpcGssCredVers1T, *rpc.Accepted)
		want error
	}{
		{"verifier", rpc.RpcGssSvcNone, verf(func(v *rpc.OpaqueAuth) { v.Body = bytes.Clone(v.Body); v.Body[20] ^= 1 }), errVerf},
		{"flavor", rpc.RpcGssSvcNone, verf(func(v *rpc.OpaqueAuth) { v.Flavor = rpc.AUTH_NONE }), errVerf},
		{"integ body", rpc.RpcGssSvcIntegrity, rewrap(func(b []byte) []byte { b[6] ^= 1; return b }), errMIC},
		{"integ short", rpc.RpcGssSvcIntegrity, rewrap(func(b []byte) []byte { return b[:2] }), errToken},
		{"integ no mic", rpc.RpcGssSvcIntegrity, rewrap(func(b []byte) []byte {
			return b[:4+(binary.BigEndian.Uint32(b)+3)&^3]
		}), errToken},
		{"integ seq", rpc.RpcGssSvcIntegrity, otherSeq, errSeq},
		{"priv short", rpc.RpcGssSvcPrivacy, rewrap(func(b []byte) []byte { return b[:2] }), errToken},
		{"priv body", rpc.RpcGssSvcPrivacy, rewrap(func(b []byte) []byte { b[30] ^= 1; return b }), errMIC},
		{"priv header", rpc.RpcGssSvcPrivacy, rewrap(func(b []byte) []byte { b[6] ^= 1; return b }), errToken},
		{"priv seq", rpc.RpcGssSvcPrivacy, otherSeq, errSeq},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := setup(t, 18, tt.p, tamper(tt.f))
			if _, err := e.echo(t, e.auth, "hello"); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

// A server that lost the context makes the client establish a new one,
// through an rpc.Client holding the auth as through Call.
func TestReestablish(t *testing.T) {
	for _, stat := range []rpc.AuthStat{rpc.RPCSEC_GSS_CREDPROBLEM, rpc.RPCSEC_GSS_CTXPROBLEM} {
		e := setup(t, 18, rpc.RpcGssSvcIntegrity, nil)
		for _, via := range []caller{e.rpc, e.auth} {
			if _, err := e.echo(t, via, "a"); err != nil {
				t.Fatal(err)
			}
			e.sa.mu.Lock()
			clear(e.sa.ctxs)
			e.sa.mu.Unlock()
			if stat == rpc.RPCSEC_GSS_CTXPROBLEM {
				// The context is known but expired.
				e.sa.mu.Lock()
				e.sa.ctxs[string(e.auth.cur.handle)] = &serverContext{expiry: time.Now().Add(-time.Hour)}
				e.sa.mu.Unlock()
			}
			old := e.auth.cur
			if got, err := e.echo(t, via, "b"); err != nil || !strings.HasSuffix(got, "|b") || e.auth.cur == old {
				t.Fatalf("%v: %q, %v", stat, got, err)
			}
		}
	}
	// A second denial is returned.
	e := setup(t, 18, rpc.RpcGssSvcNone, func(sa *ServerAuth) rpc.ServerAuth {
		return denier{sa}
	})
	var ae *rpc.AuthError
	if _, err := e.echo(t, e.rpc, "a"); !errors.As(err, &ae) || ae.Stat != rpc.RPCSEC_GSS_CTXPROBLEM {
		t.Fatalf("denied twice: %v", err)
	}
	if err := e.auth.Establish(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.auth.cur.seq.Store(rpc.MAXSEQ - 1)
	if _, err := e.echo(t, e.auth, "a"); err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("exhausted: %v", err)
	}
	if e.auth.Refresh(rpc.AUTH_TOOWEAK) {
		t.Fatal("refreshed for AUTH_TOOWEAK")
	}
	_ = e.auth.Close(context.Background())
	if e.auth.Refresh(rpc.RPCSEC_GSS_CREDPROBLEM) {
		t.Fatal("refreshed after close")
	}
}

// corrupter damages the protected arguments of calls over a context.
type corrupter struct{ *ServerAuth }

func (c corrupter) Accept(ctx context.Context, call *rpc.Call, header []byte, verf rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	if len(body) > 8 && len(call.Cred.Body) > 20 {
		body = bytes.Clone(body)
		body[len(body)-1] ^= 1
	}
	return c.ServerAuth.Accept(ctx, call, header, verf, body)
}

// Arguments whose protection does not verify are GARBAGE_ARGS, answered.
func TestGarbageArgs(t *testing.T) {
	for _, p := range []rpc.RpcGssServiceT{rpc.RpcGssSvcIntegrity, rpc.RpcGssSvcPrivacy} {
		e := setup(t, 18, p, func(sa *ServerAuth) rpc.ServerAuth { return corrupter{sa} })
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var res blob
		err := e.rpc.Call(ctx, prog, vers, 1, blob("hello"), &res)
		cancel()
		var ae *rpc.AcceptError
		if !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
			t.Fatalf("%v: %v", p, err)
		}
	}
}

// denier accepts contexts and denies every call made over them.
type denier struct{ *ServerAuth }

func (d denier) Accept(ctx context.Context, call *rpc.Call, header []byte, verf rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	acc, err := d.ServerAuth.Accept(ctx, call, header, verf, body)
	if err == nil && acc.Results == nil {
		return nil, &rpc.AuthError{Stat: rpc.RPCSEC_GSS_CTXPROBLEM}
	}
	return acc, err
}
