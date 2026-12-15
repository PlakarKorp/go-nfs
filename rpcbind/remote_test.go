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

package rpcbind_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
)

// The remote tests talk to a Linux rpcbind serving nfsd: set
// RPCBIND_TEST_REMOTE to its address, with mountd on port 32767.
const (
	nfsProg   = 100003
	mountProg = 100005
	nlmProg   = 100021
	nsmProg   = 100024
	mountPort = 32767
	// privateProg is in the range RFC 5531 leaves to local use.
	privateProg = 0x2fffff01
)

func TestRemote(t *testing.T) {
	addr := os.Getenv("RPCBIND_TEST_REMOTE")
	if addr == "" {
		t.Skip("RPCBIND_TEST_REMOTE not set")
	}
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rc, err := rpc.Dial(ctx, network, addr, &rpc.DialOptions{ConnOptions: rpc.ConnOptions{Retransmit: 200 * time.Millisecond}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rc.Close() })
			pm := &rpcbind.Client{C: rc}
			checkRemote(ctx, t, rc, pm, network)
		})
	}
}

func checkRemote(ctx context.Context, t *testing.T, rc *rpc.Client, pm *rpcbind.Client, network string) {
	prot := uint32(rpcbind.IPPROTO_TCP)
	if network == "udp" {
		prot = rpcbind.IPPROTO_UDP
	}
	t.Run("null", func(t *testing.T) {
		for _, vers := range []uint32{2, 3, 4} {
			if err := rc.Call(ctx, rpcbind.PMAP_PROG, vers, 0, nil, nil); err != nil {
				t.Errorf("version %d: %v", vers, err)
			}
		}
	})
	t.Run("getport", func(t *testing.T) {
		if p, err := pm.GetPort(ctx, mountProg, 3, prot); err != nil || p != mountPort {
			t.Errorf("mountd: %d, %v", p, err)
		}
		if p, err := pm.GetPort(ctx, nfsProg, 3, prot); err != nil || p != 2049 {
			t.Errorf("nfs: %d, %v", p, err)
		}
		if _, err := pm.GetPort(ctx, privateProg, 1, prot); !errors.Is(err, rpcbind.ErrNotRegistered) {
			t.Errorf("unregistered: %v", err)
		}
	})
	t.Run("dump", func(t *testing.T) {
		ms, err := pm.Dump(ctx)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[uint32]bool{}
		for _, m := range ms {
			seen[m.Prog] = true
		}
		for _, p := range []uint32{rpcbind.PMAP_PROG, nfsProg, mountProg, nlmProg, nsmProg} {
			if !seen[p] {
				t.Errorf("program %d missing from %v", p, ms)
			}
		}
		rs, err := pm.DumpV4(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// rpcbind owns its own registrations as "superuser", the owner
		// our Registry gives uid 0.
		for _, r := range rs {
			if r.RProg == rpcbind.PMAP_PROG && r.ROwner != "superuser" {
				t.Errorf("rpcbind registered by %q", r.ROwner)
			}
		}
	})
	t.Run("getaddr", func(t *testing.T) {
		ua, err := pm.GetAddr(ctx, mountProg, 3, network)
		if err != nil {
			t.Fatal(err)
		}
		if ap, err := rpcbind.ParseUaddr(ua); err != nil || ap.Port() != mountPort || ap.Addr().IsUnspecified() {
			t.Errorf("mountd at %q: %v", ua, err)
		}
		// RFC 1833: r_netid is ignored for the transport's. nlockmgr
		// listens on different TCP and UDP ports.
		want, err := pm.GetAddr(ctx, nlmProg, 4, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, netid := range []string{"tcp", "udp"} {
			if ua, err := pm.GetAddr(ctx, nlmProg, 4, netid); err != nil || ua != want {
				t.Errorf("nlockmgr over %s for %s: %q %v, want %q", network, netid, ua, err, want)
			}
		}
		// GETADDR answers for another version, GETVERSADDR does not.
		q := rpcbind.Rpcb{RProg: mountProg, RVers: 99, RNetid: network}
		var other, exact rpcbind.RpcbString
		if err := rc.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC4_GETADDR, &q, &other); err != nil || other == "" {
			t.Errorf("getaddr of a missing version: %q, %v", other, err)
		}
		if err := rc.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_GETVERSADDR, &q, &exact); err != nil || exact != "" {
			t.Errorf("getversaddr of a missing version: %q, %v", exact, err)
		}
	})
	t.Run("gettime", func(t *testing.T) {
		now, err := pm.GetTime(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(time.Unix(int64(now), 0)); d > time.Hour || d < -time.Hour {
			t.Errorf("remote time %d is %v away", now, d)
		}
	})
	t.Run("taddr", func(t *testing.T) {
		// Our netbuf layout is Linux's sockaddr_in. Linux reads netbufs
		// for the family of the transport, IPv4 here.
		const ua = "127.0.0.1.0.111"
		var nb rpcbind.Netbuf
		s := rpcbind.RpcbString(ua)
		if err := rc.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC4_UADDR2TADDR, &s, &nb); err != nil {
			t.Fatal(err)
		}
		ours := rpcbind.TaddrOf(netip.MustParseAddrPort("127.0.0.1:111"))
		if !bytes.Equal(nb.Buf, ours.Buf) || nb.Maxlen != ours.Maxlen {
			t.Errorf("uaddr2taddr %+v, ours %+v", nb, ours)
		}
		var back rpcbind.RpcbString
		if err := rc.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC4_TADDR2UADDR, &ours, &back); err != nil || back != ua {
			t.Errorf("taddr2uaddr %q, %v", back, err)
		}
	})
	t.Run("getaddrlist", func(t *testing.T) {
		var l rpcbind.RpcbEntryListPtr
		q := rpcbind.Rpcb{RProg: mountProg, RVers: 3}
		if err := rc.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_GETADDRLIST, &q, &l); err != nil {
			t.Fatal(err)
		}
		sem := map[string]uint32{"tcp": 3, "udp": 1}
		n := 0
		for e := l.List; e != nil; e = e.RpcbEntryNext {
			m := e.RpcbEntryMap
			if m.RNcSemantics != sem[m.RNcNetid] || m.RNcProto != m.RNcNetid || m.RNcProtofmly != "inet" {
				t.Errorf("entry %+v", m)
			}
			n++
		}
		if n == 0 {
			t.Error("no address for mountd")
		}
	})
	t.Run("getstat", func(t *testing.T) {
		var st rpcbind.RpcbStatByvers
		if err := rc.Call(ctx, rpcbind.RPCBPROG, rpcbind.RPCBVERS4, rpcbind.RPCBPROC_GETSTAT, nil, &st); err != nil {
			t.Fatal(err)
		}
		// Our NULL and GETPORT calls, and this one, are counted.
		v2, v4 := st[rpcbind.RPCBVERS_2_STAT].Info, st[rpcbind.RPCBVERS_4_STAT].Info
		if v2[rpcbind.PMAPPROC_NULL] == 0 || v2[rpcbind.PMAPPROC_GETPORT] == 0 || v4[rpcbind.RPCBPROC_GETSTAT] == 0 {
			t.Errorf("stat %+v", st)
		}
	})
	t.Run("set", func(t *testing.T) {
		// Linux denies SET and UNSET from a non-local caller, and the
		// container sees us through its gateway.
		var ae *rpc.AuthError
		r := rpcbind.Rpcb{RProg: privateProg, RVers: 1, RNetid: network, RAddr: "127.0.0.1.3.232"}
		switch err := pm.SetV4(ctx, r); {
		case err == nil:
			t.Log("set accepted: caller is local")
			if err := pm.UnsetV4(ctx, rpcbind.Rpcb{RProg: privateProg, RVers: 1}); err != nil {
				t.Errorf("unset: %v", err)
			}
		case errors.As(err, &ae) && ae.Stat == rpc.AUTH_TOOWEAK:
		default:
			t.Errorf("set: %v", err)
		}
		switch err := pm.Set(ctx, rpcbind.Mapping{Prog: privateProg, Vers: 1, Prot: prot, Port: 1000}); {
		case err == nil:
			if err := pm.Unset(ctx, privateProg, 1); err != nil {
				t.Errorf("unset: %v", err)
			}
		case errors.As(err, &ae) && ae.Stat == rpc.AUTH_TOOWEAK:
		default:
			t.Errorf("pmap set: %v", err)
		}
		if _, err := pm.GetPort(ctx, privateProg, 1, prot); !errors.Is(err, rpcbind.ErrNotRegistered) {
			t.Errorf("private program left registered: %v", err)
		}
	})
}
