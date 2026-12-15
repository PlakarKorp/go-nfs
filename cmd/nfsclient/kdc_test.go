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

package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
	"github.com/go-krb5/x/encoding/asn1"
)

const (
	realm = "GONFS.TEST"
	aes   = 18 // aes256-cts-hmac-sha1-96, the only enctype in use
)

// kdc answers AS and TGS requests for one client, as a Kerberos KDC
// would, without checking them.
type kdc struct {
	client, service *keytab.Keytab
	tgt             types.EncryptionKey

	mu      sync.Mutex
	session types.EncryptionKey // of the last TGT issued
}

func newKey() types.EncryptionKey {
	k := types.EncryptionKey{KeyType: aes, KeyValue: make([]byte, 32)}
	_, _ = rand.Read(k.KeyValue) // crypto/rand.Read never fails
	return k
}

// realmLab is a KDC with alice and the service principal spn, a keytab
// file for alice and a krb5.conf naming the KDC.
type realmLab struct {
	keytab, conf string
	service      *keytab.Keytab
}

func startKDC(t *testing.T, spn string) *realmLab {
	t.Helper()
	k := &kdc{client: keytab.New(), service: keytab.New(), tgt: newKey()}
	if err := k.client.AddEntry("alice", realm, "alice secret", time.Now(), 1, aes); err != nil {
		t.Fatal(err)
	}
	if err := k.service.AddEntry(spn, realm, "service secret", time.Now(), 1, aes); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				if err := k.serve(c); err != nil {
					t.Error(err)
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})

	dir := t.TempDir()
	rl := &realmLab{keytab: filepath.Join(dir, "alice.keytab"), conf: filepath.Join(dir, "krb5.conf"), service: k.service}
	b, err := k.client.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rl.keytab, b, 0o600); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf(`[libdefaults]
	default_realm = %[1]s
	dns_lookup_kdc = false
	udp_preference_limit = 1
	default_tkt_enctypes = aes256-cts-hmac-sha1-96
	default_tgs_enctypes = aes256-cts-hmac-sha1-96
	permitted_enctypes = aes256-cts-hmac-sha1-96
[realms]
	%[1]s = {
		kdc = %[2]s
	}
`, realm, l.Addr())
	if err := os.WriteFile(rl.conf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return rl
}

// serve answers one request framed as RFC 4120 7.2.2 says.
func (k *kdc) serve(c net.Conn) error {
	var n uint32
	if err := binary.Read(c, binary.BigEndian, &n); err != nil {
		return err
	}
	req := make([]byte, min(n, 1<<16))
	if _, err := io.ReadFull(c, req); err != nil {
		return err
	}
	var rep []byte
	var as messages.ASReq
	var tgs messages.TGSReq
	var err error
	if as.Unmarshal(req) == nil {
		rep, err = k.as(&as)
	} else if tgs.Unmarshal(req) == nil {
		rep, err = k.tgs(&tgs)
	} else {
		err = errors.New("kdc: not an AS-REQ nor a TGS-REQ")
	}
	if err != nil {
		return err
	}
	if err := binary.Write(c, binary.BigEndian, uint32(len(rep))); err != nil {
		return err
	}
	_, err = c.Write(rep)
	return err
}

// ticket returns a ticket for alice to sname, sealed with key.
func ticket(sname types.PrincipalName, key, session types.EncryptionKey) (messages.Ticket, error) {
	now := time.Now()
	b, err := asn1.Marshal(messages.EncTicketPart{
		Flags: types.NewKrbFlags(), Key: session, CRealm: realm,
		CName:    types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"),
		AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(time.Hour),
	}, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	if err != nil {
		return messages.Ticket{}, err
	}
	ed, err := crypto.GetEncryptedData(asn1tools.AddASNAppTag(b, asn1apptag.EncTicketPart), key, keyusage.KDC_REP_TICKET, 1)
	return messages.Ticket{TktVNO: 5, Realm: realm, SName: sname, EncPart: ed}, err
}

// reply seals the encrypted part of a KDC reply with key.
func reply(tkt messages.Ticket, session types.EncryptionKey, nonce int, key types.EncryptionKey, usage uint32) (types.EncryptedData, error) {
	now := time.Now()
	part := messages.EncKDCRepPart{
		Key: session, LastReqs: []messages.LastReq{{LRValue: now}}, Nonce: nonce, Flags: types.NewKrbFlags(),
		AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(time.Hour),
		SRealm: realm, SName: tkt.SName,
	}
	b, err := part.Marshal()
	if err != nil {
		return types.EncryptedData{}, err
	}
	return crypto.GetEncryptedData(b, key, usage, 1)
}

func (k *kdc) as(req *messages.ASReq) ([]byte, error) {
	ckey, _, err := k.client.GetEncryptionKey(req.ReqBody.CName, realm, 1, aes)
	if err != nil {
		return nil, err
	}
	session := newKey()
	tkt, err := ticket(req.ReqBody.SName, k.tgt, session)
	if err != nil {
		return nil, err
	}
	enc, err := reply(tkt, session, req.ReqBody.Nonce, ckey, keyusage.AS_REP_ENCPART)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.session = session
	k.mu.Unlock()
	rep := messages.ASRep{KDCRepFields: messages.KDCRepFields{PVNO: 5, MsgType: msgtype.KRB_AS_REP, CRealm: realm, CName: req.ReqBody.CName, Ticket: tkt, EncPart: enc}}
	return rep.Marshal()
}

func (k *kdc) tgs(req *messages.TGSReq) ([]byte, error) {
	skey, _, err := k.service.GetEncryptionKey(req.ReqBody.SName, realm, 1, aes)
	if err != nil {
		return nil, err
	}
	session := newKey()
	tkt, err := ticket(req.ReqBody.SName, skey, session)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	tgtSession := k.session
	k.mu.Unlock()
	enc, err := reply(tkt, session, req.ReqBody.Nonce, tgtSession, keyusage.TGS_REP_ENCPART_SESSION_KEY)
	if err != nil {
		return nil, err
	}
	rep := messages.TGSRep{KDCRepFields: messages.KDCRepFields{PVNO: 5, MsgType: msgtype.KRB_TGS_REP, CRealm: realm, CName: req.ReqBody.CName, Ticket: tkt, EncPart: enc}}
	return rep.Marshal()
}
