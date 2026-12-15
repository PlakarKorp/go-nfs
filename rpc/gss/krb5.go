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
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
	"github.com/go-krb5/x/encoding/asn1"
)

// The Kerberos V5 mechanism, RFC 1964 framing and RFC 4121 tokens.

// krb5OID is the DER encoding of the mechanism OID 1.2.840.113554.1.2.2.
var krb5OID = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}

const (
	tokAPReq = 0x0100
	tokAPRep = 0x0200
	tokError = 0x0300
	tokMIC   = 0x0404
	tokWrap  = 0x0504

	flagSentByAcceptor = 0x01
	flagSealed         = 0x02
	flagAcceptorSubkey = 0x04

	usageAcceptorSeal  = 22
	usageAcceptorSign  = 23
	usageInitiatorSeal = 24
	usageInitiatorSign = 25

	// GSS flags of the authenticator checksum, RFC 4121 4.1.1.1.
	gssMutual = 0x02
	gssConf   = 0x10
	gssInteg  = 0x20

	// maxToken caps the context tokens a peer sends: tickets with a
	// large PAC stay well below.
	maxToken = 64 << 10
)

var (
	errToken   = errors.New("gss: malformed token")
	errMIC     = errors.New("gss: bad checksum")
	errEnctype = errors.New("gss: unsupported encryption type")
)

// enctype returns an encryption type using RFC 4121 tokens: the AES
// families of RFC 3962 and RFC 8009. The RFC 1964 ones are not
// implemented.
func enctype(id int32) (etype.EType, error) {
	et, err := crypto.GetEtype(id)
	if err != nil || id < 17 || id > 20 {
		return nil, fmt.Errorf("%w: %d", errEnctype, id)
	}
	return et, nil
}

// short reports whether ct is too short to decrypt with et: go-krb5
// slices ciphertext before checking its length.
func short(et etype.EType, ct []byte) bool {
	return len(ct) < et.GetConfounderByteSize()+et.GetHMACBitLength()/8
}

// keySize returns the key length of et: go-krb5 reports 24 bytes for
// aes256-cts-hmac-sha384-192, whose keys are 32, RFC 8009 2.
func keySize(et etype.EType) int {
	if et.GetETypeID() == 20 {
		return 32
	}
	return et.GetKeyByteSize()
}

// frame wraps a mechanism message in an InitialContextToken, RFC 2743 3.1.
func frame(tokID uint16, msg []byte) []byte {
	b := append([]byte{0x60}, asn1tools.MarshalLengthBytes(len(krb5OID)+2+len(msg))...)
	b = append(b, krb5OID...)
	b = binary.BigEndian.AppendUint16(b, tokID)
	return append(b, msg...)
}

// unframe parses an InitialContextToken of the krb5 mechanism.
func unframe(b []byte) (uint16, []byte, error) {
	if len(b) < 2 || len(b) > maxToken || b[0] != 0x60 {
		return 0, nil, errToken
	}
	n, rest := int(b[1]), b[2:]
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(rest) < k {
			return 0, nil, errToken
		}
		n = 0
		for _, c := range rest[:k] {
			n = n<<8 | int(c)
		}
		rest = rest[k:]
	}
	if n != len(rest) || !bytes.HasPrefix(rest, krb5OID) || len(rest) < len(krb5OID)+2 {
		return 0, nil, errToken
	}
	rest = rest[len(krb5OID):]
	return binary.BigEndian.Uint16(rest), rest[2:], nil
}

// mech is an established krb5 security context.
type mech struct {
	key            types.EncryptionKey
	et             etype.EType
	acceptor       bool
	acceptorSubkey bool
	seq            atomic.Uint64
}

func newMech(key types.EncryptionKey, acceptor, acceptorSubkey bool) (*mech, error) {
	et, err := enctype(key.KeyType)
	if err != nil {
		return nil, err
	}
	if len(key.KeyValue) != keySize(et) {
		return nil, fmt.Errorf("%w: %d-byte key", errEnctype, len(key.KeyValue))
	}
	return &mech{key: key, et: et, acceptor: acceptor, acceptorSubkey: acceptorSubkey}, nil
}

// flags returns the token flags of a sender.
func (m *mech) flags(fromAcceptor bool) byte {
	var f byte
	if fromAcceptor {
		f |= flagSentByAcceptor
	}
	if m.acceptorSubkey {
		f |= flagAcceptorSubkey
	}
	return f
}

func (m *mech) usage(fromAcceptor, seal bool) uint32 {
	switch {
	case fromAcceptor && seal:
		return usageAcceptorSeal
	case fromAcceptor:
		return usageAcceptorSign
	case seal:
		return usageInitiatorSeal
	}
	return usageInitiatorSign
}

func (m *mech) header(id uint16, f byte) []byte {
	h := make([]byte, 16)
	binary.BigEndian.PutUint16(h, id)
	h[2] = f
	if id == tokMIC {
		copy(h[3:8], []byte{0xff, 0xff, 0xff, 0xff, 0xff})
	} else {
		h[3] = 0xff
	}
	binary.BigEndian.PutUint64(h[8:], m.seq.Add(1)-1)
	return h
}

func (m *mech) checksum(msg, hdr []byte, fromAcceptor bool) ([]byte, error) {
	b := make([]byte, 0, len(msg)+len(hdr))
	b = append(append(b, msg...), hdr...)
	sum, err := m.et.GetChecksumHash(m.key.KeyValue, b, m.usage(fromAcceptor, false))
	if err != nil {
		return nil, fmt.Errorf("gss checksum: %w", err)
	}
	return sum, nil
}

// getMIC returns a MIC token of msg, RFC 4121 4.2.6.1.
func (m *mech) getMIC(msg []byte) ([]byte, error) {
	hdr := m.header(tokMIC, m.flags(m.acceptor))
	sum, err := m.checksum(msg, hdr, m.acceptor)
	if err != nil {
		return nil, err
	}
	return append(hdr, sum...), nil
}

// verifyMIC checks a MIC token of msg from the peer. RPCSEC_GSS does its
// own replay detection, the token sequence number is not checked.
func (m *mech) verifyMIC(msg, tok []byte) error {
	peer := !m.acceptor
	if len(tok) != 16+m.et.GetHMACBitLength()/8 ||
		binary.BigEndian.Uint16(tok) != tokMIC || tok[2] != m.flags(peer) ||
		!bytes.Equal(tok[3:8], []byte{0xff, 0xff, 0xff, 0xff, 0xff}) {
		return errToken
	}
	sum, err := m.checksum(msg, tok[:16], peer)
	if err != nil {
		return err
	}
	if !hmac.Equal(sum, tok[16:]) {
		return errMIC
	}
	return nil
}

// wrap returns a sealed Wrap token of msg, RFC 4121 4.2.6.2, with no
// filler and no rotation.
func (m *mech) wrap(msg []byte) ([]byte, error) {
	hdr := m.header(tokWrap, m.flags(m.acceptor)|flagSealed)
	pt := make([]byte, 0, len(msg)+16)
	pt = append(append(pt, msg...), hdr...)
	_, ct, err := m.et.EncryptMessage(m.key.KeyValue, pt, m.usage(m.acceptor, true))
	if err != nil {
		return nil, fmt.Errorf("gss wrap: %w", err)
	}
	return append(hdr, ct...), nil
}

// unwrap returns the message of a sealed Wrap token from the peer.
func (m *mech) unwrap(tok []byte) ([]byte, error) {
	peer := !m.acceptor
	if len(tok) < 16 || binary.BigEndian.Uint16(tok) != tokWrap ||
		tok[2] != m.flags(peer)|flagSealed || tok[3] != 0xff {
		return nil, errToken
	}
	ec := int(binary.BigEndian.Uint16(tok[4:]))
	ct := tok[16:]
	if len(ct) > 0 {
		// The sender rotated the ciphertext right by RRC bytes.
		rrc := int(binary.BigEndian.Uint16(tok[6:])) % len(ct)
		ct = append(append([]byte(nil), ct[rrc:]...), ct[:rrc]...)
	}
	if short(m.et, ct) {
		return nil, errToken
	}
	pt, err := m.et.DecryptMessage(m.key.KeyValue, ct, m.usage(peer, true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMIC, err)
	}
	if len(pt) < ec+16 {
		return nil, errToken
	}
	trailer := pt[len(pt)-16:]
	if !bytes.Equal(trailer[:6], tok[:6]) || trailer[6] != 0 || trailer[7] != 0 || !bytes.Equal(trailer[8:], tok[8:16]) {
		return nil, errToken
	}
	return pt[:len(pt)-16-ec], nil
}

// initiator is the client half of a context being established.
type initiator struct {
	et         etype.EType
	sessionKey types.EncryptionKey
	subkey     types.EncryptionKey
	ctime      time.Time
	cusec      int
}

// newInitiator returns the AP-REQ token of a mutually authenticated
// context over a service ticket.
func newInitiator(creds *credentials.Credentials, tkt messages.Ticket, sessionKey types.EncryptionKey) (*initiator, []byte, error) {
	et, err := enctype(sessionKey.KeyType)
	if err != nil {
		return nil, nil, err
	}
	auth, _ := types.NewAuthenticator(creds.Domain(), creds.CName()) // fails only if crypto/rand does
	cksum := make([]byte, 24)
	binary.LittleEndian.PutUint32(cksum, 16) // zero channel bindings follow
	binary.LittleEndian.PutUint32(cksum[20:], gssMutual|gssConf|gssInteg)
	auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: cksum}
	_ = auth.GenerateSeqNumberAndSubKey(sessionKey.KeyType, keySize(et)) // fails only if crypto/rand does
	req, err := messages.NewAPReq(tkt, sessionKey, auth)
	if err != nil {
		return nil, nil, fmt.Errorf("AP-REQ: %w", err)
	}
	types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
	b, err := req.Marshal()
	if err != nil {
		return nil, nil, fmt.Errorf("AP-REQ: %w", err)
	}
	in := &initiator{et: et, sessionKey: sessionKey, subkey: auth.SubKey, ctime: auth.CTime, cusec: auth.Cusec}
	return in, frame(tokAPReq, b), nil
}

// complete checks the acceptor's AP-REP and returns the context.
func (in *initiator) complete(tok []byte) (*mech, error) {
	id, msg, err := unframe(tok)
	if err != nil {
		return nil, err
	}
	switch id {
	case tokAPRep:
	case tokError:
		var e messages.KRBError
		if err := e.Unmarshal(msg); err != nil {
			return nil, fmt.Errorf("%w: KRB-ERROR: %w", errToken, err)
		}
		return nil, fmt.Errorf("gss: acceptor: %w", e)
	default:
		return nil, fmt.Errorf("%w: token id %#04x", errToken, id)
	}
	var rep messages.APRep
	if err := rep.Unmarshal(msg); err != nil {
		return nil, fmt.Errorf("%w: AP-REP: %w", errToken, err)
	}
	if short(in.et, rep.EncPart.Cipher) {
		return nil, fmt.Errorf("%w: AP-REP", errToken)
	}
	b, err := crypto.DecryptEncPart(rep.EncPart, in.sessionKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, fmt.Errorf("gss: AP-REP: %w", err)
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(b); err != nil {
		return nil, fmt.Errorf("%w: AP-REP: %w", errToken, err)
	}
	if part.CTime.Unix() != in.ctime.Unix() || part.Cusec != in.cusec {
		return nil, errors.New("gss: AP-REP does not answer our AP-REQ")
	}
	if part.Subkey.KeyType != 0 {
		return newMech(part.Subkey, false, true)
	}
	return newMech(in.subkey, false, false)
}

// accepted is the outcome of an AP-REQ an acceptor verified.
type accepted struct {
	mech      *mech
	principal string
	expiry    time.Time
	token     []byte
}

// encAPRepPart is EncAPRepPart without a subkey: the acceptor uses the
// initiator's.
type encAPRepPart struct {
	CTime          time.Time `asn1:"generalized,explicit,tag:0"`
	Cusec          int       `asn1:"explicit,tag:1"`
	SequenceNumber int64     `asn1:"optional,explicit,tag:3"`
}

type apRep struct {
	PVNO    int                 `asn1:"explicit,tag:0"`
	MsgType int                 `asn1:"explicit,tag:1"`
	EncPart types.EncryptedData `asn1:"explicit,tag:2"`
}

// apRepToken answers a verified AP-REQ: its session key decrypted the
// authenticator, so it encrypts.
func apRepToken(req *messages.APReq) []byte {
	var seq [4]byte
	_, _ = rand.Read(seq[:]) // never fails
	part := encAPRepPart{
		CTime:          req.Authenticator.CTime,
		Cusec:          req.Authenticator.Cusec,
		SequenceNumber: int64(binary.BigEndian.Uint32(seq[:])&0x3fffffff) + 1,
	}
	b, _ := asn1.Marshal(part) // a time read from GeneralizedTime encodes
	ed, _ := crypto.GetEncryptedData(asn1tools.AddASNAppTag(b, asn1apptag.EncAPRepPart),
		req.Ticket.DecryptedEncPart.Key, keyusage.AP_REP_ENCPART, 0)
	b, _ = asn1.Marshal(apRep{PVNO: 5, MsgType: msgtype.KRB_AP_REP, EncPart: ed}) // fixed shape
	return frame(tokAPRep, asn1tools.AddASNAppTag(b, asn1apptag.APREP))
}
