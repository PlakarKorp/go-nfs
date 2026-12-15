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
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
	"github.com/go-krb5/x/encoding/asn1"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

const (
	realm   = "GONFS.TEST"
	service = "nfs/server.gonfs.test"
	prog    = 400100
	vers    = 1
)

// blob is an XDR opaque argument or result.
type blob []byte

func (b blob) MarshalXDR(e *xdr.Encoder) error { return e.PutOpaque(b, xdr.Unbounded) }
func (b *blob) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Opaque(xdr.Unbounded)
	*b = v
	return err
}

var etypes = []int32{17, 18, 19, 20}

func serviceKeytab(t *testing.T, spn string) *keytab.Keytab {
	t.Helper()
	kt := keytab.New()
	for _, e := range etypes {
		if err := kt.AddEntry(spn, realm, "service secret", time.Now(), 1, e); err != nil {
			t.Fatal(err)
		}
	}
	return kt
}

// ticket mints a ticket for alice, as a KDC would. messages.NewTicket
// draws 24-byte session keys for enctype 20, which takes 32.
func ticket(t *testing.T, kt *keytab.Keytab, spn string, et int32, end time.Time) (messages.Ticket, types.EncryptionKey) {
	t.Helper()
	e, err := crypto.GetEtype(et)
	if err != nil {
		t.Fatal(err)
	}
	key := types.EncryptionKey{KeyType: et, KeyValue: make([]byte, keySize(e))}
	_, _ = rand.Read(key.KeyValue)
	now := time.Now()
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spn)
	b, err := asn1.Marshal(messages.EncTicketPart{
		Flags: types.NewKrbFlags(), Key: key, CRealm: realm,
		CName:    types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"),
		AuthTime: now, StartTime: now.Add(-time.Minute), EndTime: end, RenewTill: end,
	}, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	if err != nil {
		t.Fatal(err)
	}
	skey, _, err := kt.GetEncryptionKey(sname, realm, 1, et)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := crypto.GetEncryptedData(asn1tools.AddASNAppTag(b, asn1apptag.EncTicketPart), skey, keyusage.KDC_REP_TICKET, 1)
	if err != nil {
		t.Fatal(err)
	}
	return messages.Ticket{TktVNO: 5, Realm: realm, SName: sname, EncPart: ed}, key
}

// krb5Client returns alice's client holding a service ticket, loaded from
// a credentials cache written here: no KDC is involved.
func krb5Client(t *testing.T, kt *keytab.Keytab, spn string, et int32) *client.Client {
	t.Helper()
	tgtKT := serviceKeytab(t, "krbtgt/"+realm)
	end := time.Now().Add(time.Hour)
	tgt, tgtKey := ticket(t, tgtKT, "krbtgt/"+realm, 18, end)
	svc, svcKey := ticket(t, kt, spn, et, end)

	var b bytes.Buffer
	u16 := func(v int) { _ = binary.Write(&b, binary.BigEndian, uint16(v)) }
	u32 := func(v int) { _ = binary.Write(&b, binary.BigEndian, uint32(v)) }
	data := func(d []byte) { u32(len(d)); b.Write(d) }
	princ := func(p types.PrincipalName) {
		u32(int(p.NameType))
		u32(len(p.NameString))
		data([]byte(realm))
		for _, s := range p.NameString {
			data([]byte(s))
		}
	}
	alice := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	cred := func(tkt messages.Ticket, key types.EncryptionKey) {
		raw, err := tkt.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		princ(alice)
		princ(tkt.SName)
		u16(int(key.KeyType))
		data(key.KeyValue)
		now := time.Now()
		for _, ts := range []time.Time{now, now.Add(-time.Minute), end, end} {
			u32(int(ts.Unix()))
		}
		b.WriteByte(0) // is_skey
		u32(0)         // flags
		u32(0)         // addresses
		u32(0)         // authdata
		data(raw)
		data(nil)
	}
	b.Write([]byte{5, 4})
	u16(0)
	princ(alice)
	cred(tgt, tgtKey)
	cred(svc, svcKey)

	var cc credentials.CCache
	if err := cc.Unmarshal(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	cfg := config.New()
	cfg.LibDefaults.DNSLookupKDC = false
	cl, err := client.NewFromCCache(&cc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// echo answers with the caller's identity and its arguments.
func echo(_ context.Context, call *rpc.Call, args *xdr.Decoder) (xdr.Marshaler, error) {
	var in blob
	if err := in.UnmarshalXDR(args); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	return blob(call.Auth.Principal + "|" + call.Auth.Service.String() + "|" + string(in)), nil
}

func serve(t *testing.T, auth rpc.ServerAuth) string {
	t.Helper()
	srv := rpc.NewServer()
	srv.SetAuth(rpc.RPCSEC_GSS, auth)
	srv.Register(prog, vers, map[uint32]rpc.Procedure{1: echo})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(l) // ends with Close
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
	return l.Addr().String()
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type env struct {
	sa    *ServerAuth
	auth  *ClientAuth
	rpc   *rpc.Client
	clock *clock
	addr  string
}

func (e *env) contexts() int {
	e.sa.mu.Lock()
	defer e.sa.mu.Unlock()
	return len(e.sa.ctxs)
}

// setup connects a client with protection p to a server, through tamper
// when set.
func setup(t *testing.T, et int32, p rpc.RpcGssServiceT, tamper func(*ServerAuth) rpc.ServerAuth) *env {
	t.Helper()
	kt := serviceKeytab(t, service)
	ck := &clock{now: time.Now()}
	sa, err := NewServerAuth(ServerConfig{Keytab: kt, Principals: []string{service}, Now: ck.Now})
	if err != nil {
		t.Fatal(err)
	}
	var auth rpc.ServerAuth = sa
	if tamper != nil {
		auth = tamper(sa)
	}
	addr := serve(t, auth)
	ca, err := NewClientAuth(ClientConfig{Krb5: krb5Client(t, kt, service, et), Service: service, Protection: p, Prog: prog, Vers: vers})
	if err != nil {
		t.Fatal(err)
	}
	c, err := rpc.Dial(context.Background(), "tcp", addr, &rpc.DialOptions{Auth: ca})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ca.Bind(c)
	return &env{sa: sa, auth: ca, rpc: c, clock: ck, addr: addr}
}

type caller interface {
	Call(context.Context, uint32, uint32, uint32, xdr.Marshaler, xdr.Unmarshaler) error
}

func (e *env) echo(t *testing.T, via caller, msg string) (string, error) {
	t.Helper()
	var res blob
	err := via.Call(context.Background(), prog, vers, 1, blob(msg), &res)
	return string(res), err
}

func TestRoundTrip(t *testing.T) {
	for _, et := range etypes {
		for _, p := range []rpc.RpcGssServiceT{0, rpc.RpcGssSvcNone, rpc.RpcGssSvcIntegrity, rpc.RpcGssSvcPrivacy} {
			e := setup(t, et, p, nil)
			want := "alice@" + realm + "|" + e.auth.cfg.Protection.String() + "|hello"
			for _, via := range []caller{e.rpc, e.auth, e.rpc} {
				got, err := e.echo(t, via, "hello")
				if err != nil || got != want {
					t.Fatalf("etype %d %v: got %q, %v; want %q", et, p, got, err, want)
				}
			}
			if n := e.contexts(); n != 1 {
				t.Fatalf("%d contexts", n)
			}
			if err := e.auth.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			if n := e.contexts(); n != 0 {
				t.Fatalf("%d contexts after destroy", n)
			}
			if _, err := e.echo(t, e.auth, "x"); !errors.Is(err, ErrClosed) {
				t.Fatalf("after close: %v", err)
			}
			if err := e.auth.Close(context.Background()); err != nil {
				t.Fatalf("second close: %v", err)
			}
		}
	}
}

func TestCloseError(t *testing.T) {
	e := setup(t, 18, rpc.RpcGssSvcNone, nil)
	if err := e.auth.Establish(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = e.rpc.Close()
	if err := e.auth.Close(context.Background()); err == nil {
		t.Fatal("destroy over a closed client succeeded")
	}
}

func TestConfig(t *testing.T) {
	kt := serviceKeytab(t, service)
	cl := krb5Client(t, kt, service, 18)
	for _, cfg := range []ClientConfig{
		{},
		{Krb5: cl},
		{Krb5: &client.Client{}, Service: service},
		{Krb5: cl, Service: service, Protection: 7},
	} {
		if _, err := NewClientAuth(cfg); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
	a, err := NewClientAuth(ClientConfig{Krb5: cl, Service: service})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.NewCall(); !errors.Is(err, ErrUnbound) {
		t.Fatalf("unbound: %v", err)
	}
	if _, err := NewServerAuth(ServerConfig{}); err == nil {
		t.Fatal("server without keytab")
	}
}

// failing fails every call.
type failing struct{}

func (failing) CallAuth(context.Context, rpc.ClientAuth, uint32, uint32, uint32, xdr.Marshaler, xdr.Unmarshaler) error {
	return errors.New("unreachable")
}

func TestEstablishErrors(t *testing.T) {
	kt := serviceKeytab(t, service)

	// No ticket in the cache and no KDC to ask.
	a, _ := NewClientAuth(ClientConfig{Krb5: krb5Client(t, kt, service, 18), Service: "nfs/elsewhere"})
	a.Bind(failing{})
	if err := a.Establish(context.Background()); err == nil || !strings.Contains(err.Error(), "service ticket") {
		t.Fatalf("no ticket: %v", err)
	}

	// An enctype without RFC 4121 tokens.
	kt3 := keytab.New()
	if err := kt3.AddEntry(service, realm, "s", time.Now(), 1, 16); err != nil {
		t.Fatal(err)
	}
	a, _ = NewClientAuth(ClientConfig{Krb5: krb5Client(t, kt3, service, 16), Service: service})
	a.Bind(failing{})
	if err := a.Establish(context.Background()); !errors.Is(err, errEnctype) {
		t.Fatalf("des3: %v", err)
	}

	a, _ = NewClientAuth(ClientConfig{Krb5: krb5Client(t, kt, service, 18), Service: service})
	a.Bind(failing{})
	if err := a.Establish(context.Background()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("transport: %v", err)
	}
}
