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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// MaxDatagram is the largest message sent or received over a datagram
// transport.
const MaxDatagram = 65535

// Request is an incoming call handed to a Dispatcher.
type Request struct {
	Msg     []byte
	Network string // "tcp", "udp", ...
	Local   net.Addr
	Remote  net.Addr
	// Conn is the connection the call came in on, nil for a datagram
	// server. A server calls back over it (the NFSv4.1 backchannel).
	Conn *Conn
	// TLS is the TLS session of the connection, nil without RPC-with-TLS.
	// Its VerifiedChains hold the client certificate that was verified.
	TLS *tls.ConnectionState
}

// Dispatcher turns an incoming call message into a reply message, or nil
// to send nothing.
type Dispatcher interface {
	Dispatch(ctx context.Context, req *Request) []byte
}

// ConnOptions tunes a connection. The zero value is usable.
type ConnOptions struct {
	// MaxRecord bounds an incoming stream record, DefaultMaxRecord if 0.
	MaxRecord int
	// MaxFragment bounds an outgoing stream fragment, unbounded if 0.
	MaxFragment int
	// Retransmit is the first retransmission timeout of a datagram call,
	// doubled up to MaxRetransmitInterval at each retransmission. One
	// second if 0. Stream calls are never retransmitted on a live
	// connection.
	Retransmit time.Duration
	// MaxRetransmitInterval caps the retransmission timeout, 30s if 0.
	MaxRetransmitInterval time.Duration
	// MaxRetransmits is the number of datagram retransmissions before
	// ErrTimeout, 5 if 0, none if negative.
	MaxRetransmits int
	// Handler serves the calls the peer makes over this connection.
	// Calls are dropped when nil.
	Handler Dispatcher
	// MaxInflight bounds the incoming calls served at once, 64 if 0.
	MaxInflight int
}

type transport interface {
	readMsg() ([]byte, error)
	writeMsg([]byte) error
	close() error
	network() string
	localAddr() net.Addr
	remoteAddr() net.Addr
}

type streamTransport struct {
	raw net.Conn
	// nc is raw, or the TLS session over it: written under wmu.
	nc   net.Conn
	br   *bufio.Reader
	max  int
	frag int
	wmu  sync.Mutex
}

func (t *streamTransport) readMsg() ([]byte, error) { return ReadRecord(t.br, t.max) }
func (t *streamTransport) writeMsg(m []byte) error {
	buf := AppendRecord(nil, m, t.frag)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_, err := t.nc.Write(buf)
	return err
}
func (t *streamTransport) close() error         { return t.raw.Close() }
func (t *streamTransport) network() string      { return t.raw.LocalAddr().Network() }
func (t *streamTransport) localAddr() net.Addr  { return t.raw.LocalAddr() }
func (t *streamTransport) remoteAddr() net.Addr { return t.raw.RemoteAddr() }

type datagramTransport struct {
	nc  net.Conn
	buf []byte
}

func (t *datagramTransport) readMsg() ([]byte, error) {
	n, err := t.nc.Read(t.buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), t.buf[:n]...), nil
}
func (t *datagramTransport) writeMsg(m []byte) error {
	if len(m) > MaxDatagram {
		return fmt.Errorf("%w: %d byte datagram", ErrRecordTooLarge, len(m))
	}
	_, err := t.nc.Write(m)
	if errors.Is(err, syscall.EMSGSIZE) {
		// The system's limit is lower, as macOS's 9216 bytes: a
		// retransmission cannot help.
		return fmt.Errorf("%w: %w", ErrRecordTooLarge, err)
	}
	return err
}
func (t *datagramTransport) close() error         { return t.nc.Close() }
func (t *datagramTransport) network() string      { return t.nc.LocalAddr().Network() }
func (t *datagramTransport) localAddr() net.Addr  { return t.nc.LocalAddr() }
func (t *datagramTransport) remoteAddr() net.Addr { return t.nc.RemoteAddr() }

// Conn is an RPC connection carrying calls both ways. Its reader
// goroutine runs until Close or a transport error.
type Conn struct {
	t        transport
	datagram bool
	opts     ConnOptions
	xid      atomic.Uint32
	// starttls answers AUTH_TLS probes, on the accepting side.
	starttls *tls.Config
	tls      atomic.Pointer[tls.ConnectionState]

	mu      sync.Mutex
	pending map[uint32]chan []byte
	err     error

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	wg     sync.WaitGroup
	sem    chan struct{}
}

// NewStreamConn starts an RPC connection over a stream with record
// marking. Over a *tls.Conn whose handshake is complete, the calls it
// serves carry its TLS session.
func NewStreamConn(nc net.Conn, opts *ConnOptions) *Conn {
	return newStreamConn(nc, opts, nil)
}

func newStreamConn(nc net.Conn, opts *ConnOptions, starttls *tls.Config) *Conn {
	o := withDefaults(opts)
	c := newConn(&streamTransport{raw: nc, nc: nc, br: bufio.NewReader(nc), max: o.MaxRecord, frag: o.MaxFragment}, false, o)
	c.starttls = starttls
	if tc, ok := nc.(*tls.Conn); ok {
		if st := tc.ConnectionState(); st.HandshakeComplete {
			c.tls.Store(&st)
		}
	}
	c.start()
	return c
}

// NewDatagramConn starts an RPC connection over a connected datagram
// socket.
func NewDatagramConn(nc net.Conn, opts *ConnOptions) *Conn {
	c := newConn(&datagramTransport{nc: nc, buf: make([]byte, MaxDatagram)}, true, withDefaults(opts))
	c.start()
	return c
}

func withDefaults(opts *ConnOptions) ConnOptions {
	var o ConnOptions
	if opts != nil {
		o = *opts
	}
	if o.MaxRecord <= 0 {
		o.MaxRecord = DefaultMaxRecord
	}
	if o.Retransmit <= 0 {
		o.Retransmit = time.Second
	}
	if o.MaxRetransmitInterval <= 0 {
		o.MaxRetransmitInterval = 30 * time.Second
	}
	if o.MaxRetransmits == 0 {
		o.MaxRetransmits = 5
	}
	if o.MaxInflight <= 0 {
		o.MaxInflight = 64
	}
	return o
}

func newConn(t transport, datagram bool, o ConnOptions) *Conn {
	c := &Conn{
		t:        t,
		datagram: datagram,
		opts:     o,
		pending:  map[uint32]chan []byte{},
		done:     make(chan struct{}),
		sem:      make(chan struct{}, o.MaxInflight),
	}
	c.xid.Store(rand.Uint32())
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func (c *Conn) start() {
	c.wg.Add(1)
	go c.readLoop()
}

// TLS returns the TLS session of the connection, nil without one.
func (c *Conn) TLS() *tls.ConnectionState { return c.tls.Load() }

// LocalAddr returns the local address.
func (c *Conn) LocalAddr() net.Addr { return c.t.localAddr() }

// RemoteAddr returns the peer address.
func (c *Conn) RemoteAddr() net.Addr { return c.t.remoteAddr() }

// Done is closed when the connection is no longer usable.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err returns why the connection stopped, nil while it runs.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close stops the connection and waits for its goroutines.
func (c *Conn) Close() error {
	c.fail(ErrClosed)
	err := c.t.close()
	c.wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return err
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = err
	c.cancel()
	close(c.done)
}

func (c *Conn) readLoop() {
	defer c.wg.Done()
	for {
		msg, err := c.t.readMsg()
		if err != nil {
			select {
			case <-c.done:
				return
			default:
			}
			if c.datagram && !errors.Is(err, net.ErrClosed) {
				// ICMP errors surface on connected sockets; the call
				// retransmits or times out.
				continue
			}
			c.fail(fmt.Errorf("%w: %w", ErrClosed, err))
			_ = c.t.close() // the read error is the one reported
			return
		}
		xid, mtype, ok := peekMsg(msg)
		if !ok {
			continue
		}
		switch mtype {
		case REPLY:
			// A call takes one reply: a duplicate finds it gone.
			c.mu.Lock()
			ch := c.pending[xid]
			delete(c.pending, xid)
			c.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
		case CALL:
			if c.starttls != nil && isTLSProbe(msg) {
				if err := c.startTLS(xid); err != nil {
					c.fail(fmt.Errorf("%w: %w", ErrClosed, err))
					_ = c.t.close() // the TLS error is the one reported
					return
				}
				continue
			}
			c.serve(msg)
		}
	}
}

func (c *Conn) serve(msg []byte) {
	h := c.opts.Handler
	if h == nil {
		return
	}
	select {
	case c.sem <- struct{}{}:
	case <-c.done:
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() { <-c.sem }()
		req := &Request{Msg: msg, Network: c.t.network(), Local: c.t.localAddr(), Remote: c.t.remoteAddr(), Conn: c, TLS: c.tls.Load()}
		if reply := h.Dispatch(c.ctx, req); reply != nil {
			if err := c.t.writeMsg(reply); err != nil && !c.datagram {
				c.fail(fmt.Errorf("%w: %w", ErrClosed, err))
				_ = c.t.close() // the write error is the one reported
			}
		}
	}()
}

// Call makes a call and decodes its results into res, which may be nil
// for a procedure without results.
func (c *Conn) Call(ctx context.Context, auth ClientAuth, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	err := c.call(ctx, auth, prog, vers, proc, args, res)
	var ae *AuthError
	if r, ok := auth.(Refresher); ok && errors.As(err, &ae) && r.Refresh(ae.Stat) {
		err = c.call(ctx, auth, prog, vers, proc, args, res)
	}
	return err
}

func (c *Conn) call(ctx context.Context, auth ClientAuth, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	// Once sent, a reply already in may win the select over ctx.Done.
	if err := ctx.Err(); err != nil {
		return err
	}
	if auth == nil {
		auth = AuthNone{}
	}
	ca, err := auth.NewCall()
	if err != nil {
		return err
	}
	xid := c.xid.Add(1)
	ch := make(chan []byte, 1)
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	c.pending[xid] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, xid)
		c.mu.Unlock()
	}()

	timeout := c.opts.Retransmit
	for tries := 0; ; tries++ {
		msg, err := encodeCall(xid, prog, vers, proc, ca, args)
		if err != nil {
			return err
		}
		// Retransmission covers a transient datagram send failure.
		if err := c.t.writeMsg(msg); err != nil && (!c.datagram || errors.Is(err, ErrRecordTooLarge) || errors.Is(err, net.ErrClosed)) {
			if errors.Is(err, ErrRecordTooLarge) {
				return fmt.Errorf("send: %w", err)
			}
			// The connection is gone: callers may redial.
			err = fmt.Errorf("%w: send: %w", ErrClosed, err)
			c.fail(err)
			return err
		}
		var timer <-chan time.Time
		if c.datagram {
			timer = time.After(timeout)
		}
		select {
		case reply := <-ch:
			b, err := decodeReply(reply, ca)
			if err != nil {
				return err
			}
			if res == nil {
				return nil
			}
			if err := res.UnmarshalXDR(xdr.NewDecoder(b)); err != nil {
				return fmt.Errorf("%w: results: %w", ErrBadReply, err)
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
			return c.Err()
		case <-timer:
			if c.opts.MaxRetransmits < 0 || tries >= c.opts.MaxRetransmits {
				return ErrTimeout
			}
			timeout = min(2*timeout, c.opts.MaxRetransmitInterval)
		}
	}
}
