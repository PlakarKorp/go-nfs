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
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// request is a call crafted over the client's context of an env.
type request struct {
	proc   rpc.RpcGssProcT
	svc    rpc.RpcGssServiceT
	seq    uint32
	handle []byte
	rproc  uint32
	cred   []byte // raw credential body when set
	verf   func(header []byte) rpc.OpaqueAuth
	body   []byte
}

func (e *env) send(t *testing.T, r request) (*rpc.Accepted, error) {
	t.Helper()
	cc := e.auth.cur
	if r.svc == 0 {
		r.svc = rpc.RpcGssSvcNone
	}
	cred := credential(r.proc, r.seq, r.svc, r.handle)
	if r.cred != nil {
		cred.Body = r.cred
	}
	var h xdr.Encoder
	for _, v := range []uint32{1, 0, 2, prog, vers, r.rproc} {
		_ = h.PutUint32(v)
	}
	_ = cred.MarshalXDR(&h)
	verf := rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}
	switch {
	case r.verf != nil:
		verf = r.verf(h.Bytes())
	case cc != nil:
		tok, _ := cc.mech.getMIC(h.Bytes())
		verf = rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: tok}
	}
	call := &rpc.Call{Prog: prog, Vers: vers, Proc: r.rproc, Cred: cred,
		Request: &rpc.Request{Remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}}
	return e.sa.Accept(context.Background(), call, h.Bytes(), verf, r.body)
}

func authStat(err error) rpc.AuthStat {
	var ae *rpc.AuthError
	if errors.As(err, &ae) {
		return ae.Stat
	}
	return 0
}

func TestServerDenials(t *testing.T) {
	e := setup(t, 18, rpc.RpcGssSvcIntegrity, nil)
	if err := e.auth.Establish(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := e.auth.cur.handle
	tok, _ := xdr.Marshal(opaque([]byte{1, 2, 3}))
	tests := []struct {
		name string
		r    request
		stat rpc.AuthStat
		drop bool
		args bool
	}{
		{name: "cred", r: request{cred: []byte{0, 0, 0, 9}}, stat: rpc.AUTH_BADCRED},
		{name: "service", r: request{svc: 9, handle: h}, stat: rpc.AUTH_BADCRED},
		{name: "continue", r: request{proc: rpc.RPCSEC_GSS_CONTINUE_INIT, handle: h}, stat: rpc.RPCSEC_GSS_CREDPROBLEM},
		{name: "init handle", r: request{proc: rpc.RPCSEC_GSS_INIT, handle: h, body: tok}, stat: rpc.AUTH_BADCRED},
		{name: "init proc", r: request{proc: rpc.RPCSEC_GSS_INIT, rproc: 1, body: tok}, stat: rpc.AUTH_BADCRED},
		{name: "init garbage", r: request{proc: rpc.RPCSEC_GSS_INIT, body: []byte{1}}, args: true},
		{name: "unknown handle", r: request{seq: 1, handle: []byte("nope")}, stat: rpc.RPCSEC_GSS_CREDPROBLEM},
		{name: "verifier", r: request{seq: 1, handle: h, verf: func([]byte) rpc.OpaqueAuth {
			return rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: make([]byte, 28)}
		}}, stat: rpc.RPCSEC_GSS_CREDPROBLEM},
		{name: "null verifier", r: request{seq: 1, handle: h, verf: func([]byte) rpc.OpaqueAuth {
			return rpc.OpaqueAuth{}
		}}, stat: rpc.RPCSEC_GSS_CREDPROBLEM},
		{name: "first", r: request{seq: 1000, handle: h, svc: rpc.RpcGssSvcNone}},
		{name: "replay", r: request{seq: 1000, handle: h, svc: rpc.RpcGssSvcNone}, drop: true},
		{name: "below window", r: request{seq: 1000 - Window, handle: h, svc: rpc.RpcGssSvcNone}, drop: true},
		{name: "integ garbage", r: request{seq: 999, handle: h, svc: rpc.RpcGssSvcIntegrity, body: []byte{0, 0, 0, 4, 1}}, args: true},
		{name: "maxseq", r: request{seq: rpc.MAXSEQ, handle: h}, stat: rpc.RPCSEC_GSS_CTXPROBLEM},
		{name: "after maxseq", r: request{seq: 1001, handle: h}, stat: rpc.RPCSEC_GSS_CREDPROBLEM},
	}
	for _, tt := range tests {
		acc, err := e.send(t, tt.r)
		switch {
		case tt.stat != 0:
			if authStat(err) != tt.stat {
				t.Errorf("%s: %v, want %v", tt.name, err, tt.stat)
			}
		case tt.drop:
			if !errors.Is(err, rpc.ErrDrop) {
				t.Errorf("%s: %v, want a drop", tt.name, err)
			}
		case tt.args:
			if err != nil || acc.Stat != rpc.GARBAGE_ARGS {
				t.Errorf("%s: %v, want GARBAGE_ARGS", tt.name, err)
			}
		case err != nil:
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestServerExpiry(t *testing.T) {
	e := setup(t, 18, rpc.RpcGssSvcNone, nil)
	if _, err := e.echo(t, e.auth, "a"); err != nil {
		t.Fatal(err)
	}
	// Two hours later the first context and authenticator go when a
	// second context is stored, which is itself past its ticket.
	e.clock.advance(2 * time.Hour)
	e.auth.drop(e.auth.cur)
	if err := e.auth.Establish(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.sa.mu.Lock()
	n, r := len(e.sa.ctxs), len(e.sa.replay)
	e.sa.mu.Unlock()
	if n != 1 || r != 1 {
		t.Fatalf("%d contexts, %d authenticators", n, r)
	}
	if _, err := e.send(t, request{seq: 1, handle: e.auth.cur.handle}); authStat(err) != rpc.RPCSEC_GSS_CTXPROBLEM {
		t.Fatalf("expired: %v", err)
	}
	if n := e.contexts(); n != 0 {
		t.Fatalf("%d contexts", n)
	}
}

func TestServerEviction(t *testing.T) {
	kt := serviceKeytab(t, service)
	sa, _ := NewServerAuth(ServerConfig{Keytab: kt, MaxContexts: 2})
	addr := serve(t, sa)
	var auths []*ClientAuth
	for range 3 {
		ca, _ := NewClientAuth(ClientConfig{Krb5: krb5Client(t, kt, service, 17), Service: service, Prog: prog, Vers: vers})
		c, err := rpc.Dial(context.Background(), "tcp", addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		ca.Bind(c)
		if _, err := (&env{}).echo(t, ca, "x"); err != nil {
			t.Fatal(err)
		}
		auths = append(auths, ca)
	}
	sa.mu.Lock()
	n := len(sa.ctxs)
	_, first := sa.ctxs[string(auths[0].cur.handle)]
	sa.mu.Unlock()
	if n != 2 || first {
		t.Fatalf("%d contexts, first kept %v", n, first)
	}
	// The evicted client recovers.
	if _, err := (&env{}).echo(t, auths[0], "y"); err != nil {
		t.Fatal(err)
	}
}

// apReq builds an AP-REQ token like newInitiator, with knobs.
func apReq(t *testing.T, kt *keytab.Keytab, et int32, mutual, cksum bool, subkey int32) []byte {
	t.Helper()
	tkt, key := ticket(t, kt, service, et, time.Now().Add(time.Hour))
	auth, err := types.NewAuthenticator(realm, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	if cksum {
		c := make([]byte, 24)
		binary.LittleEndian.PutUint32(c, 16)
		auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: c}
	}
	if subkey != 0 {
		auth.SubKey = types.EncryptionKey{KeyType: subkey, KeyValue: make([]byte, 16)}
	}
	req, err := messages.NewAPReq(tkt, key, auth)
	if err != nil {
		t.Fatal(err)
	}
	if mutual {
		types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
	}
	b, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return frame(tokAPReq, b)
}

// shortTicket truncates the ticket of an AP-REQ token.
func shortTicket(t *testing.T, tok []byte) []byte {
	t.Helper()
	_, msg, _ := unframe(tok)
	var req messages.APReq
	if err := req.Unmarshal(msg); err != nil {
		t.Fatal(err)
	}
	req.Ticket.EncPart.Cipher = []byte{1}
	b, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return frame(tokAPReq, b)
}

func TestServerAcceptReasons(t *testing.T) {
	kt := serviceKeytab(t, service)
	otherKT := keytab.New()
	_ = otherKT.AddEntry(service, realm, "another secret", time.Now(), 1, 18)
	replayed := apReq(t, kt, 18, true, true, 0)
	des3 := keytab.New()
	_ = des3.AddEntry(service, realm, "s", time.Now(), 1, 16)
	tests := []struct {
		name       string
		principals []string
		tok        []byte
		want       string
	}{
		{"framing", nil, []byte{0x60}, "malformed"},
		{"token id", nil, frame(tokAPRep, nil), "token id"},
		{"ap-req", nil, frame(tokAPReq, []byte{1}), "AP-REQ"},
		{"principal", []string{"nfs/other"}, apReq(t, kt, 18, true, true, 0), "not accepted"},
		{"key", nil, apReq(t, otherKT, 18, true, true, 0), "AP-REQ"},
		{"not mutual", nil, apReq(t, kt, 18, false, true, 0), ""},
		{"checksum", nil, apReq(t, kt, 18, true, false, 0), "checksum"},
		{"ticket enctype", nil, apReq(t, des3, 16, true, true, 0), "encryption type"},
		{"short ticket", nil, shortTicket(t, apReq(t, kt, 18, true, true, 0)), "malformed"},
		{"subkey enctype", nil, apReq(t, kt, 18, true, true, 16), "encryption type"},
		{"session key", nil, apReq(t, kt, 17, true, true, 0), ""},
		{"replayed", nil, replayed, ""},
		{"replayed", nil, replayed, "replayed"},
	}
	var reason error
	sa, _ := NewServerAuth(ServerConfig{Keytab: kt, OnReject: func(err error) { reason = err }})
	e := &env{sa: sa, auth: &ClientAuth{}}
	for _, tt := range tests {
		reason = nil
		sa.cfg.Principals = tt.principals
		body, _ := xdr.Marshal(opaque(tt.tok))
		acc, err := e.send(t, request{proc: rpc.RPCSEC_GSS_INIT, body: body})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		var res rpc.RpcGssInitRes
		if err := xdr.Unmarshal(acc.Results, &res); err != nil {
			t.Fatal(err)
		}
		if tt.want == "" {
			if reason != nil || res.GssMajor != 0 || acc.Info.Principal != "alice@"+realm {
				t.Errorf("%s: %v %+v", tt.name, reason, acc.Info)
			}
			continue
		}
		if res.GssMajor != gssFailure || reason == nil || !strings.Contains(reason.Error(), tt.want) {
			t.Errorf("%s: major %#x, %v, want %q", tt.name, res.GssMajor, reason, tt.want)
		}
	}
	// Over TCP, and with no request at all.
	for _, r := range []*rpc.Request{{Remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}, nil} {
		body, _ := xdr.Marshal(opaque(apReq(t, kt, 18, true, true, 0)))
		cred := credential(rpc.RPCSEC_GSS_INIT, 0, rpc.RpcGssSvcNone, nil)
		acc, err := sa.Accept(context.Background(), &rpc.Call{Cred: cred, Request: r}, nil, rpc.OpaqueAuth{}, body)
		if err != nil || acc.Info.Principal == "" {
			t.Fatalf("%v: %v", r, err)
		}
	}
}

func TestWindow(t *testing.T) {
	tests := []struct {
		seqs []uint32
		want []bool
	}{
		{[]uint32{0, 0, 1, 1}, []bool{true, false, true, false}},
		{[]uint32{10, 5, 5, 11, 5}, []bool{true, true, false, true, false}},
		{[]uint32{200, 200 - Window, 200 - Window + 1, 200 - Window + 1}, []bool{true, false, true, false}},
		{[]uint32{1, 100, 1, 70, 70}, []bool{true, true, false, true, false}},
		{[]uint32{1, 1000, 999, 1}, []bool{true, true, true, false}},
		{[]uint32{65, 1, 64, 2, 1}, []bool{true, true, true, true, false}},
	}
	for _, tt := range tests {
		var w window
		for i, s := range tt.seqs {
			if got := w.accept(s); got != tt.want[i] {
				t.Errorf("%v: seq %d accepted %v", tt.seqs, s, got)
			}
		}
	}
}

func TestUnframe(t *testing.T) {
	long := frame(tokAPReq, make([]byte, 300))
	tests := []struct {
		name string
		b    []byte
	}{
		{"empty", nil},
		{"tag", []byte{0x30, 0}},
		{"zero length bytes", []byte{0x60, 0x80}},
		{"four length bytes", []byte{0x60, 0x84, 0, 0, 0, 1}},
		{"truncated length", []byte{0x60, 0x82, 1}},
		{"length", long[:len(long)-1]},
		{"oid", append([]byte{0x60, 0x0d, 0x06, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9}, 1, 0)},
		{"no token id", append([]byte{0x60, 0x0c}, append(bytes.Clone(krb5OID), 1)...)},
		{"huge", make([]byte, maxToken+1)},
	}
	for _, tt := range tests {
		if _, _, err := unframe(tt.b); !errors.Is(err, errToken) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
	for _, n := range []int{0, 100, 300, 70000} {
		id, msg, err := unframe(frame(tokWrap, make([]byte, n)))
		if err != nil && n < maxToken || err == nil && (id != tokWrap || len(msg) != n) {
			t.Errorf("%d bytes: %#x %d %v", n, id, len(msg), err)
		}
	}
}

func mechPair(t *testing.T, key types.EncryptionKey, subkey bool) (*mech, *mech) {
	t.Helper()
	i, err := newMech(key, false, subkey)
	if err != nil {
		t.Fatal(err)
	}
	a, err := newMech(key, true, subkey)
	if err != nil {
		t.Fatal(err)
	}
	return i, a
}

func TestTokens(t *testing.T) {
	for _, et := range etypes {
		e, _ := enctype(et)
		key := types.EncryptionKey{KeyType: et, KeyValue: bytes.Repeat([]byte{3}, keySize(e))}
		for _, subkey := range []bool{false, true} {
			i, a := mechPair(t, key, subkey)
			msg := []byte("the quick brown fox")
			for _, pair := range [][2]*mech{{i, a}, {a, i}} {
				from, to := pair[0], pair[1]
				mic, err := from.getMIC(msg)
				if err != nil || to.verifyMIC(msg, mic) != nil {
					t.Fatalf("%d mic: %v", et, err)
				}
				if from.verifyMIC(msg, mic) == nil {
					t.Fatalf("%d: own mic accepted as the peer's", et)
				}
				if !errors.Is(to.verifyMIC(msg, mic[:20]), errToken) {
					t.Fatalf("%d: short mic", et)
				}
				tok, err := from.wrap(msg)
				if err != nil {
					t.Fatal(err)
				}
				for _, rrc := range []int{0, 5, 28, 1000} {
					rot := rotate(tok, rrc)
					if got, err := to.unwrap(rot); err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("%d rrc %d: %q %v", et, rrc, got, err)
					}
				}
			}
		}
	}
}

// rotate moves the ciphertext right by rrc bytes, as RFC 4121 4.2.5.
func rotate(tok []byte, rrc int) []byte {
	ct := tok[16:]
	n := rrc % len(ct)
	out := append(bytes.Clone(tok[:16]), ct[len(ct)-n:]...)
	out = append(out, ct[:len(ct)-n]...)
	binary.BigEndian.PutUint16(out[6:], uint16(rrc))
	return out
}

func TestUnwrapErrors(t *testing.T) {
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{3}, 32)}
	i, a := mechPair(t, key, false)
	tok, _ := i.wrap([]byte("payload"))
	// A sealed token whose trailer is shorter than its filler count.
	ec := bytes.Clone(tok)
	ec[5] = 200
	pt := append([]byte("x"), tok[:16]...)
	_, ct, _ := a.et.EncryptMessage(key.KeyValue, pt[:10], usageInitiatorSeal)
	short := append(bytes.Clone(tok[:16]), ct...)
	// A sealed token whose encrypted header differs from its own.
	hdr := bytes.Clone(tok[:16])
	hdr[15]++
	_, ct, _ = i.et.EncryptMessage(key.KeyValue, append([]byte("payload"), hdr...), usageInitiatorSeal)
	trailer := append(bytes.Clone(tok[:16]), ct...)
	tests := map[string][]byte{
		"trailer":   trailer,
		"short":     tok[:10],
		"id":        append([]byte{4, 4}, tok[2:]...),
		"filler":    append(bytes.Clone(tok[:3]), append([]byte{0}, tok[4:]...)...),
		"empty":     tok[:16],
		"ec":        ec,
		"plaintext": short,
	}
	for name, b := range tests {
		if _, err := a.unwrap(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestMechErrors(t *testing.T) {
	if _, err := newMech(types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 5)}, false, false); !errors.Is(err, errEnctype) {
		t.Fatalf("short key: %v", err)
	}
	if _, err := newMech(types.EncryptionKey{KeyType: 99}, false, false); !errors.Is(err, errEnctype) {
		t.Fatalf("unknown etype: %v", err)
	}
	// A context whose key does not fit its enctype fails every operation.
	good, _ := newMech(types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}, false, false)
	bad := &mech{key: types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 5)}, et: good.et}
	if _, err := bad.getMIC(nil); err == nil {
		t.Error("getMIC")
	}
	if _, err := bad.wrap(nil); err == nil {
		t.Error("wrap")
	}
	mic, _ := good.getMIC(nil)
	bad.acceptor = true
	if err := bad.verifyMIC(nil, mic); err == nil {
		t.Error("verifyMIC")
	}
	for _, svc := range []rpc.RpcGssServiceT{rpc.RpcGssSvcIntegrity, rpc.RpcGssSvcPrivacy} {
		if _, err := wrapBody(bad, svc, 1, nil); err == nil {
			t.Errorf("wrapBody %v", svc)
		}
	}
	ca := &callAuth{c: &clientContext{mech: bad}}
	if _, err := ca.Verf(nil); err == nil {
		t.Error("Verf")
	}
}

func TestNewInitiatorErrors(t *testing.T) {
	creds := krb5Client(t, serviceKeytab(t, service), service, 18).Credentials
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, service)
	tests := []struct {
		name  string
		realm string
		key   types.EncryptionKey
	}{
		{"enctype", realm, types.EncryptionKey{KeyType: 16, KeyValue: make([]byte, 24)}},
		{"session key", realm, types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 5)}},
		{"ticket", "r\u00e9alm", types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tkt := messages.Ticket{TktVNO: 5, Realm: tt.realm, SName: sname}
			if _, _, err := newInitiator(creds, tkt, tt.key); err == nil {
				t.Error("AP-REQ built")
			}
		})
	}
}
