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

package nlm

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Defaults of the fields left zero.
const (
	DefaultPortmapPort     = 111
	DefaultCallbackTimeout = 5 * time.Second
)

// StatusError is an NLM status other than granted.
type StatusError struct {
	Stat Nlm4Stats
}

func (e *StatusError) Error() string { return "nlm: " + e.Stat.String() }

// Is matches the StatusError of the same status.
func (e *StatusError) Is(target error) bool {
	t, ok := target.(*StatusError)
	return ok && t.Stat == e.Stat
}

// The statuses as errors, to match with errors.Is.
var (
	ErrDenied        = &StatusError{NLM4_DENIED}
	ErrDeniedNoLocks = &StatusError{NLM4_DENIED_NOLOCKS}
	ErrBlocked       = &StatusError{NLM4_BLOCKED}
	ErrGracePeriod   = &StatusError{NLM4_DENIED_GRACE_PERIOD}
	ErrDeadlock      = &StatusError{NLM4_DEADLCK}
	ErrROFS          = &StatusError{NLM4_ROFS}
	ErrStaleFH       = &StatusError{NLM4_STALE_FH}
	ErrFBig          = &StatusError{NLM4_FBIG}
	ErrFailed        = &StatusError{NLM4_FAILED}
)

func statusErr(s Nlm4Stats) error {
	if s == NLM4_GRANTED {
		return nil
	}
	return &StatusError{s}
}

// Caller makes RPC calls: an *rpc.Client.
type Caller interface {
	Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

func remoteIP(a net.Addr) (netip.Addr, bool) {
	switch a := a.(type) {
	case *net.TCPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		return ip.Unmap(), ok
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		return ip.Unmap(), ok
	}
	return netip.Addr{}, false
}

// peer is how to reach the lock manager of the host a call came from.
type peer struct {
	addr    net.Addr
	network string
	vers    uint32
}

func peerOf(c *rpc.Call) peer {
	return peer{addr: c.Request.Remote, network: c.Request.Network, vers: c.Vers}
}

// machineName names this host in AUTH_SYS credentials; lock managers
// accept an empty name when the host has none.
var machineName, _ = os.Hostname()

// call calls a peer's lock manager, found through its port mapper.
func (p peer) call(ctx context.Context, pmap int, timeout time.Duration, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	if pmap <= 0 {
		pmap = DefaultPortmapPort
	}
	if timeout <= 0 {
		timeout = DefaultCallbackTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ip, ok := remoteIP(p.addr)
	if !ok {
		return fmt.Errorf("nlm: call back %s: not an IP address", p.addr)
	}
	network, prot := "tcp", uint32(rpcbind.IPPROTO_TCP)
	if strings.HasPrefix(p.network, "udp") {
		network, prot = "udp", rpcbind.IPPROTO_UDP
	}
	err := func() error {
		pc, err := rpc.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(pmap)), nil)
		if err != nil {
			return err
		}
		defer func() { _ = pc.Close() }() // only the call's outcome matters
		port, err := (&rpcbind.Client{C: pc}).GetPort(ctx, NLM_PROG, p.vers, prot)
		if err != nil {
			return err
		}
		c, err := rpc.Dial(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), &rpc.DialOptions{Auth: &rpc.AuthSys{MachineName: machineName}})
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }() // only the call's outcome matters
		return c.Call(ctx, NLM_PROG, p.vers, proc, args, res)
	}()
	if err != nil {
		return fmt.Errorf("nlm: call back %s: %w", ip, err)
	}
	return nil
}
