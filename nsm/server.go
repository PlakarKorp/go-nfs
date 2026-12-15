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

package nsm

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// StateStore keeps the state number across restarts.
type StateStore interface {
	// Load returns the last state saved, 0 for none.
	Load() (int32, error)
	Save(state int32) error
}

// Defaults of the Server fields left zero.
const (
	DefaultPortmapPort     = 111
	DefaultCallbackTimeout = 5 * time.Second
	DefaultMaxMonitors     = 4096
)

// Server is a status monitor: it answers SM_STAT, keeps the hosts local
// programs ask it to monitor and calls those programs back when a
// monitored host reports, with SM_NOTIFY, that it rebooted.
type Server struct {
	// PortmapPort is the port of the local port mapper the programs to
	// call back are looked up with, DefaultPortmapPort if 0.
	PortmapPort int
	// CallbackTimeout bounds each call back, DefaultCallbackTimeout if 0.
	CallbackTimeout time.Duration
	// MaxMonitors bounds the SM_MON registrations, DefaultMaxMonitors
	// if 0.
	MaxMonitors int
	// OnError receives the errors of calls back, which have no caller to
	// return them to.
	OnError func(error)

	store StateStore

	mu        sync.Mutex
	state     int32
	mons      map[MonId][16]byte
	watches   map[uint64]*watch
	nextWatch uint64
}

type watch struct {
	host     string
	addr     netip.Addr
	rebooted func(host string, state int32)
}

// NewServer returns a status monitor whose state follows the one store
// last saved, or starts at 1 when store is nil.
func NewServer(store StateStore) (*Server, error) {
	s := &Server{store: store, state: 1, mons: map[MonId][16]byte{}, watches: map[uint64]*watch{}}
	if store == nil {
		return s, nil
	}
	last, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("nsm: load state: %w", err)
	}
	if err := s.advance(last); err != nil {
		return nil, err
	}
	return s, nil
}

// advance moves the state to the odd number after last, a host that is
// up having an odd state.
func (s *Server) advance(last int32) error {
	next := last + 1
	if next%2 == 0 {
		next++
	}
	if next <= 0 {
		next = 1
	}
	if s.store != nil {
		if err := s.store.Save(next); err != nil {
			return fmt.Errorf("nsm: save state: %w", err)
		}
	}
	s.state = next
	return nil
}

// State returns the state number.
func (s *Server) State() int32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Watch calls rebooted when host, known by its name or by addr if
// valid, reports a reboot. The returned function stops watching.
func (s *Server) Watch(host string, addr netip.Addr, rebooted func(host string, state int32)) (stop func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextWatch++
	id := s.nextWatch
	s.watches[id] = &watch{host: host, addr: addr.Unmap(), rebooted: rebooted}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.watches, id)
	}
}

// Monitored returns the hosts monitored for SM_MON callers and watchers.
func (s *Server) Monitored() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for id := range s.mons {
		add(id.MonName)
	}
	for _, w := range s.watches {
		add(w.host)
	}
	return out
}

// Register serves the status monitor on s.
func (s *Server) Register(srv *rpc.Server) {
	srv.Register(SM_PROG, SM_VERS, map[uint32]rpc.Procedure{
		SM_STAT:       s.stat,
		SM_MON:        s.mon,
		SM_UNMON:      s.unmon,
		SM_UNMON_ALL:  s.unmonAll,
		SM_SIMU_CRASH: s.simuCrash,
		SM_NOTIFY:     s.notify,
	})
}

func decode[T any, P interface {
	*T
	xdr.Unmarshaler
}](d *xdr.Decoder) (*T, error) {
	v := P(new(T))
	if err := v.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	return v, nil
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

// local reports whether a call comes from this host: only local programs
// may change what is monitored, as they are the ones called back.
func local(c *rpc.Call) bool {
	ip, ok := remoteIP(c.Request.Remote)
	return !ok || ip.IsLoopback()
}

func (s *Server) stat(_ context.Context, _ *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	if _, err := decode[SmName](d); err != nil {
		return nil, err
	}
	return &SmStatRes{ResStat: StatSucc, State: s.State()}, nil
}

func (s *Server) mon(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	m, err := decode[Mon](d)
	if err != nil {
		return nil, err
	}
	limit := s.MaxMonitors
	if limit <= 0 {
		limit = DefaultMaxMonitors
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.mons[m.MonId]; !local(c) || m.MonId.MonName == "" || (!ok && len(s.mons) >= limit) {
		return &SmStatRes{ResStat: StatFail, State: s.state}, nil
	}
	s.mons[m.MonId] = m.Priv
	return &SmStatRes{ResStat: StatSucc, State: s.state}, nil
}

func (s *Server) unmon(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	id, err := decode[MonId](d)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if local(c) {
		delete(s.mons, *id)
	}
	return &SmStat{State: s.state}, nil
}

func (s *Server) unmonAll(_ context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	my, err := decode[MyId](d)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if local(c) {
		for id := range s.mons {
			if id.MyId == *my {
				delete(s.mons, id)
			}
		}
	}
	return &SmStat{State: s.state}, nil
}

// simuCrash behaves as a restart: the state moves on and the SM_MON
// registrations, which a restart loses, are dropped.
func (s *Server) simuCrash(_ context.Context, c *rpc.Call, _ *xdr.Decoder) (xdr.Marshaler, error) {
	if !local(c) {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.advance(s.state); err != nil {
		return nil, err
	}
	clear(s.mons)
	return nil, nil
}

func matches(name string, addr netip.Addr, monName string, from netip.Addr) bool {
	if strings.EqualFold(name, monName) {
		return true
	}
	if !addr.IsValid() {
		addr, _ = netip.ParseAddr(name)
	}
	return addr.IsValid() && addr.Unmap() == from
}

func (s *Server) notify(ctx context.Context, c *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	sc, err := decode[StatChge](d)
	if err != nil {
		return nil, err
	}
	from, _ := remoteIP(c.Request.Remote)
	var hooks []*watch
	var calls []Status
	var targets []MyId
	s.mu.Lock()
	for _, w := range s.watches {
		if matches(w.host, w.addr, sc.MonName, from) {
			hooks = append(hooks, w)
		}
	}
	for id, priv := range s.mons {
		if matches(id.MonName, netip.Addr{}, sc.MonName, from) {
			calls = append(calls, Status{MonName: id.MonName, State: sc.State, Priv: priv})
			targets = append(targets, id.MyId)
		}
	}
	s.mu.Unlock()
	for _, w := range hooks {
		w.rebooted(w.host, sc.State)
	}
	for i := range calls {
		if err := s.callBack(ctx, targets[i], &calls[i]); err != nil && s.OnError != nil {
			s.OnError(err)
		}
	}
	return nil, nil
}

// callBack calls the program a monitor registration names, on this host
// whatever my_name says, as the registration came from this host.
func (s *Server) callBack(ctx context.Context, my MyId, st *Status) error {
	timeout := s.CallbackTimeout
	if timeout <= 0 {
		timeout = DefaultCallbackTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pmap := s.PortmapPort
	if pmap <= 0 {
		pmap = DefaultPortmapPort
	}
	prog, vers, proc := uint32(my.MyProg), uint32(my.MyVers), uint32(my.MyProc)
	err := func() error {
		pc, err := rpc.Dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(pmap)), nil)
		if err != nil {
			return err
		}
		defer func() { _ = pc.Close() }() // only the call's outcome matters
		port, err := (&rpcbind.Client{C: pc}).GetPort(ctx, prog, vers, rpcbind.IPPROTO_TCP)
		if err != nil {
			return err
		}
		cc, err := rpc.Dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), nil)
		if err != nil {
			return err
		}
		defer func() { _ = cc.Close() }() // only the call's outcome matters
		return cc.Call(ctx, prog, vers, proc, st, nil)
	}()
	if err != nil {
		return fmt.Errorf("nsm: notify %d/%d/%d of %s: %w", prog, vers, proc, st.MonName, err)
	}
	return nil
}
