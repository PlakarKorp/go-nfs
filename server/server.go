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

// Package server runs a complete NFS server: NFSv3 with MOUNT, NLM and
// NSM, NFSv4.0 to 4.2, and a port mapper, over TCP and optionally UDP.
package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-krb5/krb5/keytab"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/locks"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs2"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/nlm"
	"github.com/PlakarKorp/go-nfs/nsm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpc/gss"
	"github.com/PlakarKorp/go-nfs/rpcbind"
)

// Config describes the server.
type Config struct {
	Exports *export.Table
	// Addr is the address every program is served on, ":2049" when
	// empty.
	Addr string
	// PortmapAddr is where the port mapper is also served, none when
	// empty. NFSv3 clients need one, usually ":111".
	PortmapAddr string
	// UDP also serves the programs over UDP.
	UDP bool
	// Keytab enables RPCSEC_GSS with the service keys it holds.
	Keytab *keytab.Keytab
	// TLS enables RPC-with-TLS on TCP, see rpc.Server.SetTLS; exports
	// require it with export.Export.Xprtsec.
	TLS *tls.Config
	// Grace is the NFSv4 and NLM grace period, none when zero.
	Grace time.Duration
	// Lease is the NFSv4 lease, 90 seconds when zero.
	Lease time.Duration
	// DataServer serves NFSv4.1 as a pNFS data server, see
	// nfs4.Server.DataServer.
	DataServer bool
	// StateDir keeps the NSM state number across restarts, so that
	// clients reclaim their locks; not kept when empty.
	StateDir string
	// OnError receives the errors that reach no caller: failed callbacks
	// and closed listeners.
	OnError func(error)
}

// Server is a running server.
type Server struct {
	rpc  *rpc.Server
	nlm  *nlm.Server
	addr net.Addr
	pmap net.Addr

	closers []func() error
	wg      sync.WaitGroup
}

// Start listens and serves until Close.
func Start(cfg Config) (*Server, error) {
	if cfg.Exports == nil {
		return nil, errors.New("server: no exports")
	}
	if cfg.Addr == "" {
		cfg.Addr = ":2049"
	}
	var store nsm.StateStore
	if cfg.StateDir != "" {
		store = stateFile(filepath.Join(cfg.StateDir, "nsm.state"))
	}
	status, err := nsm.NewServer(store)
	if err != nil {
		return nil, fmt.Errorf("nsm state: %w", err)
	}
	status.OnError = cfg.OnError

	s := &Server{rpc: rpc.NewServer()}
	s.rpc.SetReplyCache(rpc.NewReplyCache(4096))
	s.rpc.SetTLS(cfg.TLS)
	if cfg.Keytab != nil {
		sa, _ := gss.NewServerAuth(gss.ServerConfig{Keytab: cfg.Keytab}) // fails only without a keytab
		s.rpc.SetAuth(rpc.RPCSEC_GSS, sa)
	}
	lt := &locks.Table{}
	(&mount.Server{Exports: cfg.Exports}).Register(s.rpc)
	(&nfs2.Server{Exports: cfg.Exports}).Register(s.rpc)
	(&nfs3.Server{Exports: cfg.Exports}).Register(s.rpc)
	(&nfs4.Server{Exports: cfg.Exports, Locks: lt, Grace: cfg.Grace, Lease: cfg.Lease, DataServer: cfg.DataServer}).Register(s.rpc)
	status.Register(s.rpc)
	s.nlm = &nlm.Server{Exports: cfg.Exports, Locks: lt, Status: status, Grace: cfg.Grace, OnError: cfg.OnError}
	s.nlm.Register(s.rpc)
	s.closers = append(s.closers, s.nlm.Close)
	reg := &rpcbind.Registry{}
	reg.Register(s.rpc)

	if err := s.listen(cfg.Addr, cfg.UDP, cfg.OnError, &s.addr); err != nil {
		_ = s.Close() // the listen error is the one reported
		return nil, err
	}
	port := s.addr.(*net.TCPAddr).Port
	for _, pv := range s.rpc.Programs() {
		if pv[0] == rpcbind.PMAP_PROG {
			continue
		}
		register(reg, pv[0], pv[1], port, cfg.UDP)
	}
	if cfg.PortmapAddr != "" {
		if err := s.listen(cfg.PortmapAddr, cfg.UDP, cfg.OnError, &s.pmap); err != nil {
			_ = s.Close() // the listen error is the one reported
			return nil, err
		}
		pport := s.pmap.(*net.TCPAddr).Port
		for _, v := range []uint32{2, 3, 4} {
			register(reg, rpcbind.PMAP_PROG, v, pport, cfg.UDP)
		}
	}
	return s, nil
}

func register(reg *rpcbind.Registry, prog, vers uint32, port int, udp bool) {
	p := "." + strconv.Itoa(port>>8) + "." + strconv.Itoa(port&0xff)
	nets := []string{"tcp", "tcp6"}
	if udp {
		nets = append(nets, "udp", "udp6")
	}
	for _, n := range nets {
		host := "0.0.0.0"
		if strings.HasSuffix(n, "6") {
			host = "::"
		}
		reg.Add(rpcbind.Rpcb{RProg: prog, RVers: vers, RNetid: n, RAddr: host + p, ROwner: "go-nfs"})
	}
}

func (s *Server) listen(addr string, udp bool, onError func(error), bound *net.Addr) error {
	l, pc, err := listenPair(addr, udp)
	if err != nil {
		return err
	}
	s.closers = append(s.closers, l.Close)
	*bound = l.Addr()
	s.serve(func() error { return s.rpc.Serve(l) }, onError)
	if pc != nil {
		s.closers = append(s.closers, pc.Close)
		s.serve(func() error { return s.rpc.ServePacket(pc) }, onError)
	}
	return nil
}

var listenTCP = net.Listen

// listenPair listens on TCP and, with udp, on UDP on the same port, as
// clients expect. A port the system picked may be taken for UDP: another
// is picked then.
func listenPair(addr string, udp bool) (net.Listener, net.PacketConn, error) {
	_, port, _ := net.SplitHostPort(addr)
	for try := 1; ; try++ {
		l, err := listenTCP("tcp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("listen %s: %w", addr, err)
		}
		if !udp {
			return l, nil, nil
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		if err == nil {
			return l, pc, nil
		}
		_ = l.Close()
		if port != "0" || try == 10 {
			return nil, nil, fmt.Errorf("listen udp %s: %w", addr, err)
		}
	}
}

func (s *Server) serve(run func() error, onError func(error)) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := run(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, rpc.ErrClosed) && onError != nil {
			onError(err)
		}
	}()
}

// Addr is the address the programs are served on.
func (s *Server) Addr() net.Addr { return s.addr }

// PortmapAddr is the address of the port mapper, nil when none.
func (s *Server) PortmapAddr() net.Addr { return s.pmap }

// Close stops the listeners and waits for them.
func (s *Server) Close() error {
	var errs []error
	for _, c := range s.closers {
		if err := c(); !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, s.rpc.Close())
	s.wg.Wait()
	return errors.Join(errs...)
}

// stateFile keeps the NSM state number in a file.
type stateFile string

func (f stateFile) Load() (int32, error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", f, err)
	}
	return int32(n), nil
}

func (f stateFile) Save(state int32) error {
	tmp := string(f) + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(int(state))+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, string(f))
}
