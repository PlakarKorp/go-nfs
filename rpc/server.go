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
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// ErrDrop makes a server send no reply to a call.
var ErrDrop = errors.New("rpc: drop call")

// Procedure serves one procedure: it decodes its arguments from args and
// returns its results, nil for void. An *AcceptError or *AuthError
// becomes the matching reply, ErrDrop sends none, and any other error
// becomes SYSTEM_ERR.
type Procedure func(ctx context.Context, call *Call, args *xdr.Decoder) (xdr.Marshaler, error)

// AuthInfo is the identity a call was authenticated with.
type AuthInfo struct {
	Flavor AuthFlavor
	// Sys holds the AUTH_SYS credential.
	Sys *AuthsysParms
	// Principal is the RPCSEC_GSS initiator name.
	Principal string
	// Service is the RPCSEC_GSS protection.
	Service RpcGssServiceT
}

// Call is a call being served.
type Call struct {
	Xid, Prog, Vers, Proc uint32
	Cred                  OpaqueAuth
	Auth                  AuthInfo
	Request               *Request
}

// Accepted is the outcome of authenticating a call.
type Accepted struct {
	Info AuthInfo
	Verf OpaqueAuth
	// Args are the encoded arguments, unwrapped.
	Args []byte
	// Wrap protects the encoded results, nil for none.
	Wrap func(res []byte) ([]byte, error)
	// Results, when non-nil, answers the call without dispatching it:
	// RPCSEC_GSS control messages.
	Results []byte
	// Stat, when not SUCCESS, answers the call with it and Verf without
	// dispatching it: RPCSEC_GSS arguments failing their protection.
	Stat AcceptStat
}

// ServerAuth authenticates the calls of one flavor.
type ServerAuth interface {
	// Accept authenticates call. header is the encoded call from the xid
	// through the credential, body what follows the verifier. An
	// *AuthError denies the call, ErrDrop discards it.
	Accept(ctx context.Context, call *Call, header []byte, verf OpaqueAuth, body []byte) (*Accepted, error)
}

// Server dispatches calls to registered programs.
type Server struct {
	mu       sync.RWMutex
	progs    map[uint32]map[uint32]map[uint32]Procedure
	auths    map[AuthFlavor]ServerAuth
	cache    *ReplyCache
	conns    map[*Conn]struct{}
	lns      map[net.Listener]struct{}
	pcs      map[net.PacketConn]struct{}
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup
	connOpts ConnOptions
	tls      *tls.Config
}

// NewServer returns a server accepting AUTH_NONE and AUTH_SYS.
func NewServer() *Server {
	return &Server{
		progs: map[uint32]map[uint32]map[uint32]Procedure{},
		auths: map[AuthFlavor]ServerAuth{
			AUTH_NONE: noneServerAuth{},
			AUTH_SYS:  sysServerAuth{},
		},
		conns: map[*Conn]struct{}{},
		lns:   map[net.Listener]struct{}{},
		pcs:   map[net.PacketConn]struct{}{},
		done:  make(chan struct{}),
	}
}

// SetConnOptions sets the options of the connections the server accepts.
// Their Handler is always the server.
func (s *Server) SetConnOptions(o ConnOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connOpts = o
}

// SetTLS makes the stream connections answer AUTH_TLS probes and switch
// to TLS with cfg (RFC 9289), or not when nil. The server asks clients
// for a certificate; cfg's ClientAuth and ClientCAs decide whether it
// must be given and how it is verified.
func (s *Server) SetTLS(cfg *tls.Config) {
	if cfg != nil {
		cfg = tlsConfig(cfg)
		// RFC 9289 section 5.2: servers request the peer's identity.
		cfg.ClientAuth = max(cfg.ClientAuth, tls.RequestClientCert)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tls = cfg
}

// SetAuth installs the authenticator of a flavor, or removes the flavor
// when a is nil.
func (s *Server) SetAuth(f AuthFlavor, a ServerAuth) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a == nil {
		delete(s.auths, f)
	} else {
		s.auths[f] = a
	}
}

// SetReplyCache installs a duplicate request cache, nil to remove it.
func (s *Server) SetReplyCache(c *ReplyCache) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache = c
}

// Register serves version vers of program prog. Procedure 0 answers
// with no results unless procs defines it.
func (s *Server) Register(prog, vers uint32, procs map[uint32]Procedure) {
	m := map[uint32]Procedure{0: func(context.Context, *Call, *xdr.Decoder) (xdr.Marshaler, error) { return nil, nil }}
	for n, p := range procs {
		m[n] = p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.progs[prog] == nil {
		s.progs[prog] = map[uint32]map[uint32]Procedure{}
	}
	s.progs[prog][vers] = m
}

// Programs returns the registered program and version pairs.
func (s *Server) Programs() [][2]uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out [][2]uint32
	for p, vs := range s.progs {
		for v := range vs {
			out = append(out, [2]uint32{p, v})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i][0] != out[j][0] {
			return out[i][0] < out[j][0]
		}
		return out[i][1] < out[j][1]
	})
	return out
}

func (s *Server) lookup(prog, vers, proc uint32) (Procedure, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vs, ok := s.progs[prog]
	if !ok {
		return nil, &AcceptError{Stat: PROG_UNAVAIL}
	}
	procs, ok := vs[vers]
	if !ok {
		e := &AcceptError{Stat: PROG_MISMATCH, Low: ^uint32(0)}
		for v := range vs {
			e.Low = min(e.Low, v)
			e.High = max(e.High, v)
		}
		return nil, e
	}
	p, ok := procs[proc]
	if !ok {
		return nil, &AcceptError{Stat: PROC_UNAVAIL}
	}
	return p, nil
}

func encodeAccepted(xid uint32, verf OpaqueAuth, stat AcceptStat, mm MismatchInfo, results []byte) []byte {
	m := RpcMsg{Xid: xid, Body: RpcMsgBody{Mtype: REPLY, Rbody: &ReplyBody{
		Rstat: MSG_ACCEPTED,
		Areply: &AcceptedReply{Verf: verf, ReplyData: AcceptedReplyData{
			Stat:     stat,
			Mismatch: &mm,
		}},
	}}}
	var e xdr.Encoder
	_ = m.MarshalXDR(&e) // fixed-size fields and a verifier we produced
	return append(e.Bytes(), results...)
}

func encodeDenied(xid uint32, rr RejectedReply) []byte {
	m := RpcMsg{Xid: xid, Body: RpcMsgBody{Mtype: REPLY, Rbody: &ReplyBody{
		Rstat:  MSG_DENIED,
		Rreply: &rr,
	}}}
	var e xdr.Encoder
	_ = m.MarshalXDR(&e) // fixed-size fields only
	return e.Bytes()
}

// Dispatch implements Dispatcher.
func (s *Server) Dispatch(ctx context.Context, req *Request) []byte {
	d := xdr.NewDecoder(req.Msg)
	var m RpcMsg
	if err := m.UnmarshalXDR(d); err != nil || m.Body.Mtype != CALL {
		// Not even a header to answer to.
		return nil
	}
	cb := m.Body.Cbody
	if cb.Rpcvers != RPCVersion {
		return encodeDenied(m.Xid, RejectedReply{Rstat: RPC_MISMATCH, Mismatch: &MismatchInfo{Low: RPCVersion, High: RPCVersion}})
	}
	call := &Call{Xid: m.Xid, Prog: cb.Prog, Vers: cb.Vers, Proc: cb.Proc, Cred: cb.Cred, Request: req}

	s.mu.RLock()
	auth := s.auths[cb.Cred.Flavor]
	cache := s.cache
	s.mu.RUnlock()
	if auth == nil {
		return encodeDenied(m.Xid, RejectedReply{Rstat: AUTH_ERROR, Astat: AUTH_REJECTEDCRED})
	}
	// The header the verifier covers ends with the credential.
	hdrLen := 4*6 + 8 + len(cb.Cred.Body) + (4-len(cb.Cred.Body)&3)&3
	acc, err := auth.Accept(ctx, call, req.Msg[:hdrLen], cb.Verf, d.Rest())
	var ae *AuthError
	switch {
	case errors.As(err, &ae):
		return encodeDenied(m.Xid, RejectedReply{Rstat: AUTH_ERROR, Astat: ae.Stat})
	case err != nil:
		return nil
	}
	call.Auth = acc.Info
	if acc.Stat != SUCCESS {
		return encodeAccepted(m.Xid, acc.Verf, acc.Stat, MismatchInfo{}, nil)
	}
	if acc.Results != nil {
		return encodeAccepted(m.Xid, acc.Verf, SUCCESS, MismatchInfo{}, acc.Results)
	}

	var key cacheKey
	if cache != nil {
		key = cacheKey{remote: req.Remote.String(), xid: m.Xid, prog: cb.Prog, vers: cb.Vers, proc: cb.Proc}
		if reply, inProgress := cache.lookup(key); reply != nil || inProgress {
			return reply
		}
	}
	reply := s.run(ctx, call, acc)
	if cache != nil {
		cache.store(key, reply)
	}
	return reply
}

func (s *Server) run(ctx context.Context, call *Call, acc *Accepted) []byte {
	proc, err := s.lookup(call.Prog, call.Vers, call.Proc)
	var res xdr.Marshaler
	if err == nil {
		res, err = protect(ctx, proc, call, acc.Args)
	}
	var ae *AcceptError
	var aue *AuthError
	switch {
	case errors.Is(err, ErrDrop):
		return nil
	case errors.As(err, &aue):
		return encodeDenied(call.Xid, RejectedReply{Rstat: AUTH_ERROR, Astat: aue.Stat})
	case errors.As(err, &ae):
		return encodeAccepted(call.Xid, acc.Verf, ae.Stat, MismatchInfo{Low: ae.Low, High: ae.High}, nil)
	case err != nil:
		return encodeAccepted(call.Xid, acc.Verf, SYSTEM_ERR, MismatchInfo{}, nil)
	}
	var e xdr.Encoder
	if res != nil {
		if err := res.MarshalXDR(&e); err != nil {
			return encodeAccepted(call.Xid, acc.Verf, SYSTEM_ERR, MismatchInfo{}, nil)
		}
	}
	body := e.Bytes()
	if acc.Wrap != nil {
		if body, err = acc.Wrap(body); err != nil {
			return encodeAccepted(call.Xid, acc.Verf, SYSTEM_ERR, MismatchInfo{}, nil)
		}
	}
	return encodeAccepted(call.Xid, acc.Verf, SUCCESS, MismatchInfo{}, body)
}

// ErrPanic is the error of a procedure that panicked: the call fails
// with SYSTEM_ERR and the server keeps serving the others.
var ErrPanic = errors.New("rpc: procedure panicked")

func protect(ctx context.Context, proc Procedure, call *Call, args []byte) (res xdr.Marshaler, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = nil, fmt.Errorf("%w: %v", ErrPanic, r)
		}
	}()
	return proc(ctx, call, xdr.NewDecoder(args))
}

// GarbageArgs is the error a procedure returns for undecodable arguments.
func GarbageArgs(err error) error {
	return fmt.Errorf("%w: %w", &AcceptError{Stat: GARBAGE_ARGS}, err)
}

type noneServerAuth struct{}

func (noneServerAuth) Accept(_ context.Context, _ *Call, _ []byte, _ OpaqueAuth, body []byte) (*Accepted, error) {
	return &Accepted{Info: AuthInfo{Flavor: AUTH_NONE}, Verf: noneAuth, Args: body}, nil
}

type sysServerAuth struct{}

func (sysServerAuth) Accept(_ context.Context, call *Call, _ []byte, _ OpaqueAuth, body []byte) (*Accepted, error) {
	var p AuthsysParms
	if err := xdr.Unmarshal(call.Cred.Body, &p); err != nil {
		return nil, &AuthError{Stat: AUTH_BADCRED}
	}
	return &Accepted{Info: AuthInfo{Flavor: AUTH_SYS, Sys: &p}, Verf: noneAuth, Args: body}, nil
}

// Serve accepts stream connections on l until it fails or the server
// closes.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		// Close may have run before Serve: l is ours to close.
		return errors.Join(ErrClosed, l.Close())
	}
	s.lns[l] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.lns, l)
		s.mu.Unlock()
	}()
	var backoff time.Duration
	for {
		nc, err := l.Accept()
		if err != nil {
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed {
				return ErrClosed
			}
			if !transient(err) {
				return fmt.Errorf("accept: %w", err)
			}
			// Running out of descriptors or memory passes: wait instead
			// of stopping the listener for good.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			t := time.NewTimer(backoff)
			select {
			case <-t.C:
			case <-s.done:
				t.Stop()
				return ErrClosed
			}
			continue
		}
		backoff = 0
		s.ServeConn(nc)
	}
}

// transient reports whether an accept error may pass.
func transient(err error) bool {
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// ServeConn serves calls arriving on a stream connection and returns it,
// for the server to call back over.
func (s *Server) ServeConn(nc net.Conn) *Conn {
	s.mu.Lock()
	o := s.connOpts
	o.Handler = s
	c := newStreamConn(nc, &o, s.tls)
	if s.closed {
		s.mu.Unlock()
		_ = c.Close() // never served
		return c
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		<-c.Done()
		_ = c.Close() // the peer went away or the server closed
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	return c
}

// ServePacket serves datagram calls on pc until it fails or the server
// closes.
func (s *Server) ServePacket(pc net.PacketConn) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.Join(ErrClosed, pc.Close())
	}
	s.pcs[pc] = struct{}{}
	inflight := s.connOpts.MaxInflight
	// Close waits for the calls in flight.
	s.wg.Add(1)
	defer s.wg.Done()
	s.mu.Unlock()
	if inflight <= 0 {
		inflight = 64
	}
	sem := make(chan struct{}, inflight)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		s.mu.Lock()
		delete(s.pcs, pc)
		s.mu.Unlock()
	}()
	buf := make([]byte, MaxDatagram)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed {
				return ErrClosed
			}
			return fmt.Errorf("read: %w", err)
		}
		req := &Request{Msg: append([]byte(nil), buf[:n]...), Network: pc.LocalAddr().Network(), Local: pc.LocalAddr(), Remote: addr}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if reply := s.Dispatch(ctx, req); reply != nil && len(reply) <= MaxDatagram {
				// A lost reply is a lost datagram: the client retransmits.
				_, _ = pc.WriteTo(reply, addr)
			}
		}()
	}
}

// Close stops the listeners and connections and waits for them.
func (s *Server) Close() error {
	s.mu.Lock()
	if !s.closed {
		close(s.done)
	}
	s.closed = true
	var errs []error
	// A listener its owner closed already is no error.
	closed := func(err error) error {
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
	for l := range s.lns {
		errs = append(errs, closed(l.Close()))
	}
	for pc := range s.pcs {
		errs = append(errs, closed(pc.Close()))
	}
	conns := make([]*Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		errs = append(errs, c.Close())
	}
	s.wg.Wait()
	return errors.Join(errs...)
}
