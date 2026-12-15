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
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Window is the sequence window of the server's contexts.
const Window = 128

// gssFailure is GSS_S_FAILURE, the major status of a refused context.
const gssFailure = 13 << 16

// ServerConfig configures a ServerAuth.
type ServerConfig struct {
	// Keytab holds the keys of the service principals.
	Keytab *keytab.Keytab
	// Principals are the service principals accepted, "nfs/host"; any
	// in the keytab if empty.
	Principals []string
	// MaxContexts bounds the context table, 4096 if zero: the least
	// recently used context goes when it is full.
	MaxContexts int
	// MaxClockSkew is the clock skew tolerated, five minutes if zero.
	MaxClockSkew time.Duration
	// Now is the clock, time.Now if nil.
	Now func() time.Time
	// OnReject, if set, receives the reason of each refused context.
	OnReject func(error)
}

// ServerAuth authenticates RPCSEC_GSS calls with the Kerberos V5
// mechanism.
type ServerAuth struct {
	cfg ServerConfig

	mu     sync.Mutex
	ctxs   map[string]*serverContext
	replay map[replayKey]time.Time
}

type serverContext struct {
	mech      *mech
	principal string
	expiry    time.Time

	mu       sync.Mutex
	lastUsed time.Time
	win      window
}

type replayKey struct {
	client string
	ctime  int64
	cusec  int
}

// NewServerAuth returns the authenticator of cfg, to install with
// rpc.Server.SetAuth(rpc.RPCSEC_GSS, ...).
func NewServerAuth(cfg ServerConfig) (*ServerAuth, error) {
	if cfg.Keytab == nil {
		return nil, errors.New("gss: keytab required")
	}
	if cfg.MaxContexts <= 0 {
		cfg.MaxContexts = 4096
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = 5 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ServerAuth{cfg: cfg, ctxs: map[string]*serverContext{}, replay: map[replayKey]time.Time{}}, nil
}

// Accept implements rpc.ServerAuth.
func (s *ServerAuth) Accept(_ context.Context, call *rpc.Call, header []byte, verf rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	var cred rpc.RpcGssCredT
	if err := xdr.Unmarshal(call.Cred.Body, &cred); err != nil {
		return nil, &rpc.AuthError{Stat: rpc.AUTH_BADCRED}
	}
	c := cred.RpcGssCredVers1
	switch c.Service {
	case rpc.RpcGssSvcNone, rpc.RpcGssSvcIntegrity, rpc.RpcGssSvcPrivacy:
	default:
		return nil, &rpc.AuthError{Stat: rpc.AUTH_BADCRED}
	}
	switch c.GssProc {
	case rpc.RPCSEC_GSS_INIT:
		return s.init(call, c, body)
	case rpc.RPCSEC_GSS_DATA, rpc.RPCSEC_GSS_DESTROY:
		return s.data(c, header, verf, body)
	}
	// Kerberos contexts complete at INIT: there is nothing to continue.
	return nil, &rpc.AuthError{Stat: rpc.RPCSEC_GSS_CREDPROBLEM}
}

func (s *ServerAuth) init(call *rpc.Call, c *rpc.RpcGssCredVers1T, body []byte) (*rpc.Accepted, error) {
	if call.Proc != 0 || len(c.Handle) != 0 {
		return nil, &rpc.AuthError{Stat: rpc.AUTH_BADCRED}
	}
	info := rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Service: c.Service}
	tok, err := xdr.NewDecoder(body).Opaque(maxToken)
	if err != nil {
		return &rpc.Accepted{Info: info, Verf: rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}, Stat: rpc.GARBAGE_ARGS}, nil
	}
	var remote net.Addr
	if call.Request != nil {
		remote = call.Request.Remote
	}
	acc, err := s.accept(tok, remote)
	if err != nil {
		if s.cfg.OnReject != nil {
			s.cfg.OnReject(err)
		}
		res, _ := xdr.Marshal(&rpc.RpcGssInitRes{GssMajor: gssFailure}) // fixed size
		return &rpc.Accepted{Info: info, Verf: rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}, Results: res}, nil
	}
	handle := make([]byte, 16)
	_, _ = rand.Read(handle) // never fails
	// newMech checked the key: getMIC does not fail.
	mic, _ := acc.mech.getMIC(be32(Window))
	now := s.cfg.Now()
	s.store(string(handle), &serverContext{mech: acc.mech, principal: acc.principal, expiry: acc.expiry, lastUsed: now}, now)
	res, _ := xdr.Marshal(&rpc.RpcGssInitRes{Handle: handle, SeqWindow: Window, GssToken: acc.token}) // unbounded
	info.Principal = acc.principal
	return &rpc.Accepted{Info: info, Verf: rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: mic}, Results: res}, nil
}

// accept verifies an AP-REQ token, RFC 4121 4.1.
func (s *ServerAuth) accept(tok []byte, remote net.Addr) (*accepted, error) {
	id, msg, err := unframe(tok)
	if err != nil {
		return nil, err
	}
	if id != tokAPReq {
		return nil, fmt.Errorf("%w: token id %#04x", errToken, id)
	}
	var req messages.APReq
	if err := req.Unmarshal(msg); err != nil {
		return nil, fmt.Errorf("%w: AP-REQ: %w", errToken, err)
	}
	if sname := req.Ticket.SName.PrincipalNameString(); len(s.cfg.Principals) > 0 && !slices.Contains(s.cfg.Principals, sname) {
		return nil, fmt.Errorf("gss: service principal %s not accepted", sname)
	}
	for _, ed := range []types.EncryptedData{req.Ticket.EncPart, req.EncryptedAuthenticator} {
		et, err := enctype(ed.EType)
		if err != nil {
			return nil, err
		}
		if short(et, ed.Cipher) {
			return nil, fmt.Errorf("%w: AP-REQ", errToken)
		}
	}
	var addr types.HostAddress
	if ta, ok := remote.(*net.TCPAddr); ok {
		addr = types.HostAddressFromNetIP(ta.IP)
	} else if ua, ok := remote.(*net.UDPAddr); ok {
		addr = types.HostAddressFromNetIP(ua.IP)
	}
	if ok, err := req.Verify(s.cfg.Keytab, s.cfg.MaxClockSkew, addr, nil); !ok {
		return nil, fmt.Errorf("gss: AP-REQ: %w", err)
	}
	a := req.Authenticator
	if a.Cksum.CksumType != chksumtype.GSSAPI || len(a.Cksum.Checksum) < 24 || binary.LittleEndian.Uint32(a.Cksum.Checksum) != 16 {
		return nil, errors.New("gss: AP-REQ without a GSS checksum")
	}
	principal := a.CName.PrincipalNameString() + "@" + a.CRealm
	if !s.fresh(replayKey{principal, a.CTime.Unix(), a.Cusec}) {
		return nil, errors.New("gss: AP-REQ replayed")
	}
	key := req.Ticket.DecryptedEncPart.Key
	if a.SubKey.KeyType != 0 {
		key = a.SubKey
	}
	m, err := newMech(key, true, false)
	if err != nil {
		return nil, err
	}
	// Like MIT, answer with an AP-REP only when asked: rpc.gssd does not
	// ask. types.IsFlagSet indexes the peer's bit string unchecked.
	var out []byte
	if o := req.APOptions.Bytes; len(o) > 0 && o[0]&(0x80>>flags.APOptionMutualRequired) != 0 {
		out = apRepToken(&req)
	}
	return &accepted{mech: m, principal: principal, expiry: req.Ticket.DecryptedEncPart.EndTime, token: out}, nil
}

// fresh records an authenticator and reports whether it is new. Entries
// live as long as the clock skew admits the authenticator.
func (s *ServerAuth) fresh(k replayKey) bool {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.replay[k]; ok {
		return false
	}
	for r, exp := range s.replay {
		if now.After(exp) {
			delete(s.replay, r)
		}
	}
	s.replay[k] = now.Add(2 * s.cfg.MaxClockSkew)
	return true
}

func (s *ServerAuth) store(h string, c *serverContext, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, x := range s.ctxs {
		if now.After(x.expiry) {
			delete(s.ctxs, k)
		}
	}
	if len(s.ctxs) >= s.cfg.MaxContexts {
		var lru string
		var oldest time.Time
		for k, x := range s.ctxs {
			x.mu.Lock()
			used := x.lastUsed
			x.mu.Unlock()
			if lru == "" || used.Before(oldest) {
				lru, oldest = k, used
			}
		}
		delete(s.ctxs, lru)
	}
	s.ctxs[h] = c
}

func (s *ServerAuth) remove(h string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ctxs, h)
}

// data authenticates a call over an established context, RFC 2203
// 5.3.3.1: unknown contexts and bad verifiers are credential problems,
// replays and calls below the window are dropped.
func (s *ServerAuth) data(c *rpc.RpcGssCredVers1T, header []byte, verf rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	s.mu.Lock()
	sc := s.ctxs[string(c.Handle)]
	s.mu.Unlock()
	if sc == nil {
		return nil, &rpc.AuthError{Stat: rpc.RPCSEC_GSS_CREDPROBLEM}
	}
	now := s.cfg.Now()
	if now.After(sc.expiry) || c.SeqNum >= rpc.MAXSEQ {
		s.remove(string(c.Handle))
		return nil, &rpc.AuthError{Stat: rpc.RPCSEC_GSS_CTXPROBLEM}
	}
	if verf.Flavor != rpc.RPCSEC_GSS || sc.mech.verifyMIC(header, verf.Body) != nil {
		return nil, &rpc.AuthError{Stat: rpc.RPCSEC_GSS_CREDPROBLEM}
	}
	sc.mu.Lock()
	fresh := sc.win.accept(c.SeqNum)
	sc.lastUsed = now
	sc.mu.Unlock()
	if !fresh {
		return nil, rpc.ErrDrop
	}
	mic, _ := sc.mech.getMIC(be32(c.SeqNum))
	acc := &rpc.Accepted{
		Info: rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Principal: sc.principal, Service: c.Service},
		Verf: rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: mic},
	}
	if c.GssProc == rpc.RPCSEC_GSS_DESTROY {
		s.remove(string(c.Handle))
		acc.Results = []byte{}
		return acc, nil
	}
	args, err := unwrapBody(sc.mech, c.Service, c.SeqNum, body)
	if err != nil {
		acc.Stat = rpc.GARBAGE_ARGS
		return acc, nil
	}
	acc.Args = args
	if c.Service != rpc.RpcGssSvcNone {
		seq, svc := c.SeqNum, c.Service
		acc.Wrap = func(res []byte) ([]byte, error) { return wrapBody(sc.mech, svc, seq, res) }
	}
	return acc, nil
}

// window is the sequence window of a context: bit i of seen is top-i.
type window struct {
	started bool
	top     uint32
	seen    [Window / 64]uint64
}

func (w *window) accept(seq uint32) bool {
	switch {
	case !w.started:
		w.started, w.top = true, seq
	case seq > w.top:
		w.shift(seq - w.top)
		w.top = seq
	default:
		d := w.top - seq
		if d >= Window || w.seen[d/64]&(1<<(d%64)) != 0 {
			return false
		}
		w.seen[d/64] |= 1 << (d % 64)
		return true
	}
	w.seen[0] |= 1
	return true
}

// shift ages the window by n sequence numbers.
func (w *window) shift(n uint32) {
	if n >= Window {
		w.seen = [Window / 64]uint64{}
		return
	}
	for ; n > 0; n-- {
		for i := len(w.seen) - 1; i > 0; i-- {
			w.seen[i] = w.seen[i]<<1 | w.seen[i-1]>>63
		}
		w.seen[0] <<= 1
	}
}
