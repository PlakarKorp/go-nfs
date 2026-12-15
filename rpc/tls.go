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
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// ErrTLSUnsupported is returned by Dial when the server does not answer
// the AUTH_TLS probe with STARTTLS.
var ErrTLSUnsupported = errors.New("rpc: server does not support RPC-with-TLS")

// startTLSVerf is the verifier of the reply to an AUTH_TLS probe, RFC 9289
// section 4.1.
var startTLSVerf = OpaqueAuth{Flavor: AUTH_NONE, Body: []byte("STARTTLS")}

// maxProbeReply bounds the reply to an AUTH_TLS probe: a header and a
// verifier.
const maxProbeReply = 1024

// tlsConfig applies what RFC 9289 section 5 requires: TLS 1.3 at least
// and the "sunrpc" ALPN identifier.
func tlsConfig(cfg *tls.Config) *tls.Config {
	c := cfg.Clone()
	c.MinVersion = max(c.MinVersion, tls.VersionTLS13)
	c.NextProtos = []string{"sunrpc"}
	return c
}

// isTLSProbe reports whether msg is an AUTH_TLS NULL call.
func isTLSProbe(msg []byte) bool {
	var m RpcMsg
	if err := m.UnmarshalXDR(xdr.NewDecoder(msg)); err != nil {
		return false
	}
	return m.Body.Cbody.Cred.Flavor == AUTH_TLS && m.Body.Cbody.Proc == 0
}

// bufferedConn reads what the record reader buffered before the socket.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// startTLS answers an AUTH_TLS probe with STARTTLS and runs the server
// side of the handshake. Writes wait for it: a reply sent in between
// would reach a client expecting the ServerHello.
func (c *Conn) startTLS(xid uint32) error {
	t := c.t.(*streamTransport)
	if c.tls.Load() != nil || len(c.sem) > 0 {
		// RFC 9289 section 4.1 for a probe within TLS; with calls in
		// flight, their replies would cross the switch.
		return t.writeMsg(encodeDenied(xid, RejectedReply{Rstat: AUTH_ERROR, Astat: AUTH_BADCRED}))
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	reply := encodeAccepted(xid, startTLSVerf, SUCCESS, MismatchInfo{}, nil)
	if _, err := t.nc.Write(AppendRecord(nil, reply, t.frag)); err != nil {
		return err
	}
	tc := tls.Server(bufferedConn{t.raw, t.br}, c.starttls)
	if err := tc.HandshakeContext(c.ctx); err != nil {
		return fmt.Errorf("tls handshake: %w", err)
	}
	st := tc.ConnectionState()
	c.tls.Store(&st)
	t.nc, t.br = tc, bufio.NewReader(tc)
	return nil
}

// clientTLS sends the AUTH_TLS probe for the NULL procedure of prog and
// vers over nc and, answered with STARTTLS, runs the TLS handshake.
func clientTLS(ctx context.Context, nc net.Conn, cfg *tls.Config, prog, vers uint32) (*tls.Conn, error) {
	// The probe's read and write have no context of their own.
	stop := context.AfterFunc(ctx, func() { _ = nc.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	xid := rand.Uint32()
	// An empty credential and no arguments always encode.
	call, _ := encodeCall(xid, prog, vers, 0, plainCall{OpaqueAuth{Flavor: AUTH_TLS}}, nil)
	if _, err := nc.Write(AppendRecord(nil, call, 0)); err != nil {
		return nil, fmt.Errorf("probe: %w", errors.Join(err, ctx.Err()))
	}
	// Unbuffered: what follows the reply belongs to TLS.
	msg, err := ReadRecord(nc, maxProbeReply)
	if err != nil {
		return nil, fmt.Errorf("probe reply: %w", errors.Join(err, ctx.Err()))
	}
	var m RpcMsg
	if err := m.UnmarshalXDR(xdr.NewDecoder(msg)); err != nil || m.Xid != xid || m.Body.Mtype != REPLY {
		return nil, fmt.Errorf("probe reply: %w", ErrBadReply)
	}
	// RFC 9289 section 4.1: the verifier decides, whatever the
	// accept_stat.
	rb := m.Body.Rbody
	if rb.Rstat != MSG_ACCEPTED || rb.Areply.Verf.Flavor != AUTH_NONE || !bytes.Equal(rb.Areply.Verf.Body, startTLSVerf.Body) {
		return nil, ErrTLSUnsupported
	}
	tc := tls.Client(nc, cfg)
	// A cancellation after the handshake has set the deadline.
	if err := tc.HandshakeContext(ctx); err != nil || !stop() {
		return nil, fmt.Errorf("tls handshake: %w", errors.Join(err, ctx.Err()))
	}
	return tc, nil
}
