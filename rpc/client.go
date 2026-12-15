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
	"sync"
	"syscall"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// DialOptions tunes Dial. The zero value is usable.
type DialOptions struct {
	ConnOptions
	// Auth authenticates calls, AUTH_NONE if nil.
	Auth ClientAuth
	// ReservedPort binds the local end to a port below 1024, which
	// servers exporting with "secure" require. It needs privileges.
	ReservedPort bool
	// Reconnect redials and retransmits when a stream connection breaks,
	// up to Reconnect times per call.
	Reconnect int
	// Dialer dials the transport, a zero net.Dialer if nil.
	Dialer *net.Dialer
	// OnConnect runs on each new connection before calls go through it,
	// to re-establish per-connection state such as a backchannel.
	OnConnect func(ctx context.Context, c *Conn) error
	// TLS protects each stream connection with RPC-with-TLS (RFC 9289):
	// the AUTH_TLS probe, then the handshake, before any call. Its
	// certificates authenticate the client to servers requiring mutual
	// TLS. ServerName defaults to the host dialed.
	TLS *tls.Config
	// TLSProgram and TLSVersion are the program and version whose NULL
	// procedure the AUTH_TLS probe calls: those the client is for.
	TLSProgram, TLSVersion uint32
}

// Client is a connection to an RPC server that reconnects as configured.
type Client struct {
	network, addr string
	opts          DialOptions

	mu     sync.Mutex
	conn   *Conn
	closed bool
}

// Dial connects to an RPC server over "tcp", "tcp4", "tcp6", "udp",
// "udp4" or "udp6".
func Dial(ctx context.Context, network, addr string, opts *DialOptions) (*Client, error) {
	c := &Client{network: network, addr: addr}
	if opts != nil {
		c.opts = *opts
	}
	if c.opts.TLS != nil {
		if c.datagram() {
			return nil, fmt.Errorf("dial %s %s: RPC-with-TLS needs a stream transport", network, addr)
		}
		c.opts.TLS = tlsConfig(c.opts.TLS)
		if c.opts.TLS.ServerName == "" {
			c.opts.TLS.ServerName, _, _ = net.SplitHostPort(addr)
		}
	}
	if b, ok := c.opts.Auth.(Binder); ok {
		b.Bind(c)
	}
	if _, err := c.connect(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) datagram() bool {
	switch c.network {
	case "udp", "udp4", "udp6", "unixgram":
		return true
	}
	return false
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := c.opts.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	if !c.opts.ReservedPort {
		return d.DialContext(ctx, c.network, c.addr)
	}
	var last error
	for port := 1023; port >= 600; port-- {
		dd := *d
		if c.datagram() {
			dd.LocalAddr = &net.UDPAddr{Port: port}
		} else {
			dd.LocalAddr = &net.TCPAddr{Port: port}
		}
		nc, err := dd.DialContext(ctx, c.network, c.addr)
		if err == nil {
			return nc, nil
		}
		last = err
		if !errors.Is(err, syscall.EADDRINUSE) && !errors.Is(err, syscall.EADDRNOTAVAIL) {
			break
		}
	}
	return nil, fmt.Errorf("dial from a reserved port: %w", last)
}

// connect returns the live connection, dialing one if needed.
func (c *Client) connect(ctx context.Context) (*Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if c.conn != nil && c.conn.Err() == nil {
		return c.conn, nil
	}
	nc, err := c.dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial %s %s: %w", c.network, c.addr, err)
	}
	if c.opts.TLS != nil {
		tc, err := clientTLS(ctx, nc, c.opts.TLS, c.opts.TLSProgram, c.opts.TLSVersion)
		if err != nil {
			_ = nc.Close() // the TLS error is the one reported
			return nil, fmt.Errorf("rpc-with-tls %s: %w", c.addr, err)
		}
		nc = tc
	}
	var conn *Conn
	if c.datagram() {
		conn = NewDatagramConn(nc, &c.opts.ConnOptions)
	} else {
		conn = NewStreamConn(nc, &c.opts.ConnOptions)
	}
	if c.opts.OnConnect != nil {
		if err := c.opts.OnConnect(ctx, conn); err != nil {
			_ = conn.Close() // the setup error is the one reported
			return nil, err
		}
	}
	if c.conn != nil {
		_ = c.conn.Close() // already broken
	}
	c.conn = conn
	return conn, nil
}

// Conn returns the current connection.
func (c *Client) Conn() *Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

// Call makes a call with the client's authentication, see Conn.Call.
func (c *Client) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	return c.CallAuth(ctx, c.opts.Auth, prog, vers, proc, args, res)
}

// CallAuth makes a call with the given authentication. When the
// connection breaks under it, the call is sent again on a new one if
// Reconnect allows: a server's reply cache absorbs the duplicate.
func (c *Client) CallAuth(ctx context.Context, auth ClientAuth, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	for attempt := 0; ; attempt++ {
		conn, err := c.connect(ctx)
		if err != nil {
			return err
		}
		err = conn.Call(ctx, auth, prog, vers, proc, args, res)
		if err == nil || !errors.Is(err, ErrClosed) || attempt >= c.opts.Reconnect || ctx.Err() != nil {
			return err
		}
	}
}

// Close closes the connection; calls fail afterwards.
func (c *Client) Close() error {
	c.mu.Lock()
	conn := c.conn
	c.conn, c.closed = nil, true
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}
