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

package server_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-krb5/krb5/keytab"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/internal/tlstest"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/nsm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/server"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

func exports() *export.Table {
	t := &export.Table{}
	_ = t.Add(&export.Export{Path: "/mem", FS: memfs.New(uint32(os.Getuid()), uint32(os.Getgid())), Squash: export.SquashNone})
	return t
}

func start(t *testing.T, cfg server.Config) *server.Server {
	t.Helper()
	s, err := server.Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func dial(t *testing.T, network string, a net.Addr) *rpc.Client {
	t.Helper()
	c, err := rpc.Dial(context.Background(), network, a.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func port(a net.Addr) int { return a.(*net.TCPAddr).Port }

// TestServer serves every program and finds them through the port
// mapper, as a kernel client does.
func TestServer(t *testing.T) {
	ctx := context.Background()
	s := start(t, server.Config{Exports: exports(), Addr: "127.0.0.1:0", PortmapAddr: "127.0.0.1:0", UDP: true, StateDir: t.TempDir()})
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			pm := &rpcbind.Client{C: dial(t, network, s.PortmapAddr())}
			proto := uint32(rpcbind.IPPROTO_TCP)
			if network == "udp" {
				proto = rpcbind.IPPROTO_UDP
			}
			for _, pv := range [][2]uint32{{mount.MOUNT_PROGRAM, 3}, {nfs4.NFS4_PROGRAM, 3}, {nfs4.NFS4_PROGRAM, 4}, {nsm.SM_PROG, 1}, {100021, 4}, {rpcbind.PMAP_PROG, 2}} {
				prog := pv[0]
				p, err := pm.GetPort(ctx, prog, pv[1], proto)
				want := port(s.Addr())
				if prog == rpcbind.PMAP_PROG {
					want = port(s.PortmapAddr())
				}
				if err != nil || int(p) != want {
					t.Errorf("GETPORT %d: %d %v, want %d", prog, p, err, want)
				}
			}
			// The wildcard address is answered with the one called.
			ua, err := pm.GetAddr(ctx, nfs4.NFS4_PROGRAM, 4, network+"6")
			ap, perr := rpcbind.ParseUaddr(ua)
			if err != nil || perr != nil || int(ap.Port()) != port(s.Addr()) {
				t.Errorf("GETADDR over %s6: %q %v %v", network, ua, err, perr)
			}
		})
	}
	f3, err := nfs3.Mount(ctx, "127.0.0.1", "/mem", &nfs3.Options{RpcbindPort: port(s.PortmapAddr())})
	if err != nil {
		t.Fatal(err)
	}
	if err := f3.WriteFile(ctx, "f", []byte("v3"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = f3.Close(ctx)
	f4, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: port(s.Addr())})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := f4.ReadFile(ctx, "f"); err != nil || string(b) != "v3" {
		t.Fatalf("v4 read of a v3 write: %q %v", b, err)
	}
	_ = f4.Close(ctx)
}

// TestRestart keeps the NSM state across restarts: clients see a new,
// higher, state and reclaim their locks.
func TestRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stat := func() int32 {
		s := start(t, server.Config{Exports: exports(), Addr: "127.0.0.1:0", StateDir: dir})
		defer s.Close()
		st, err := (&nsm.Client{C: dial(t, "tcp", s.Addr())}).Stat(ctx, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	first, second := stat(), stat()
	if first%2 != 1 || second <= first {
		t.Fatalf("states %d then %d", first, second)
	}
	if err := os.WriteFile(filepath.Join(dir, "nsm.state"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Start(server.Config{Exports: exports(), Addr: "127.0.0.1:0", StateDir: dir}); err == nil {
		t.Fatal("start with a corrupt state")
	}
	if _, err := server.Start(server.Config{Exports: exports(), Addr: "127.0.0.1:0", StateDir: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("start with a state directory missing")
	}
	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, "nsm.state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Start(server.Config{Exports: exports(), Addr: "127.0.0.1:0", StateDir: unreadable}); err == nil {
		t.Fatal("start with an unreadable state")
	}
}

// TestDefaultAddr serves on :2049 when no address is given.
func TestDefaultAddr(t *testing.T) {
	s, err := server.Start(server.Config{Exports: exports()})
	if err != nil {
		if !strings.Contains(err.Error(), "listen :2049") {
			t.Fatalf("start: %v, want :2049 tried", err)
		}
		return
	}
	defer s.Close()
	if p := port(s.Addr()); p != 2049 {
		t.Fatalf("serving on port %d, want 2049", p)
	}
}

func TestErrors(t *testing.T) {
	s := start(t, server.Config{Exports: exports(), Addr: "127.0.0.1:0", UDP: true})
	if s.PortmapAddr() != nil {
		t.Fatal("port mapper without PortmapAddr")
	}
	busy := s.Addr().String()
	var reported []error
	for name, cfg := range map[string]server.Config{
		"no exports":    {Addr: "127.0.0.1:0"},
		"address taken": {Exports: exports(), Addr: busy},
		"bad address":   {Exports: exports(), Addr: "nowhere:x"},
		"portmap taken": {Exports: exports(), Addr: "127.0.0.1:0", PortmapAddr: busy},
		"udp taken":     {Exports: exports(), Addr: "127.0.0.1:0", PortmapAddr: "127.0.0.1:0", UDP: true, OnError: func(err error) { reported = append(reported, err) }},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "udp taken" {
				// The UDP port of the port mapper is the one in use.
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				l, err := net.Listen("tcp", pc.LocalAddr().String())
				if err != nil {
					t.Skip("TCP port of the UDP one taken")
				}
				_ = l.Close()
				cfg.PortmapAddr = pc.LocalAddr().String()
			}
			if s, err := server.Start(cfg); err == nil {
				_ = s.Close()
				t.Fatal("started")
			}
		})
	}
	if _, err := server.Start(server.Config{Exports: exports(), Addr: "127.0.0.1:0", Keytab: keytab.New()}); err != nil {
		t.Fatalf("empty keytab: %v", err)
	}
	if len(reported) != 0 {
		t.Fatalf("errors reported: %v", reported)
	}
}

// TestUDPPortTaken: when the TCP port the system picked is taken for UDP,
// Start picks another, and gives up when every pick is.
func TestUDPPortTaken(t *testing.T) {
	// taken listens on TCP on a port whose UDP side is held.
	// Another socket may hold the TCP side of the UDP port picked: retry.
	taken := func(network, _ string) (l net.Listener, err error) {
		for range 10 {
			var pc net.PacketConn
			if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
				return nil, err
			}
			t.Cleanup(func() { _ = pc.Close() })
			if l, err = net.Listen(network, pc.LocalAddr().String()); err == nil {
				return l, nil
			}
		}
		return nil, err
	}
	for _, tc := range []struct {
		name   string
		taken  int
		failed bool
	}{
		{"once", 1, false},
		{"always", 100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			restore := server.SetListenTCP(func(network, addr string) (net.Listener, error) {
				calls++
				if calls <= tc.taken {
					return taken(network, addr)
				}
				return net.Listen(network, addr)
			})
			defer restore()
			s, err := server.Start(server.Config{Exports: exports(), Addr: "127.0.0.1:0", UDP: true})
			if tc.failed {
				if err == nil {
					_ = s.Close()
					t.Fatal("started with every UDP port taken")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			// A real collision may cost one more.
			if calls <= tc.taken {
				t.Fatalf("%d listens, want more than %d", calls, tc.taken)
			}
			if pc, err := net.ListenPacket("udp", s.Addr().String()); err == nil {
				_ = pc.Close()
				t.Fatal("UDP not served on the port of TCP")
			}
		})
	}
}

// TestTLS mounts exports requiring each transport security with clients
// of each: MOUNT stays in the clear, NFS calls are refused.
func TestTLS(t *testing.T) {
	ctx := context.Background()
	pki := tlstest.New(t)
	tab := &export.Table{}
	for p, x := range map[string][]export.Xprtsec{
		"/any":  nil,
		"/none": {export.XprtsecNone},
		"/tls":  {export.XprtsecTLS},
		"/mtls": {export.XprtsecMTLS},
	} {
		if err := tab.Add(&export.Export{Path: p, FS: memfs.New(uint32(os.Getuid()), uint32(os.Getgid())), Xprtsec: x}); err != nil {
			t.Fatal(err)
		}
	}
	s := start(t, server.Config{Exports: tab, Addr: "127.0.0.1:0", TLS: pki.ServerConfig(tls.VerifyClientCertIfGiven)})
	clients := map[string]*tls.Config{"none": nil, "tls": pki.ClientConfig(false), "mtls": pki.ClientConfig(true)}
	for client, cfg := range clients {
		for _, exp := range []string{"/any", "/none", "/tls", "/mtls"} {
			allowed := exp == "/any" || exp == "/"+client
			t.Run(client+exp+"/v3", func(t *testing.T) {
				f, err := nfs3.Mount(ctx, "127.0.0.1", exp, &nfs3.Options{NFSPort: port(s.Addr()), MountPort: port(s.Addr()), TLS: cfg})
				var ae *rpc.AuthError
				switch {
				case allowed && err != nil:
					t.Fatal(err)
				case allowed:
					_ = f.Close(ctx)
				case !errors.As(err, &ae) || ae.Stat != rpc.AUTH_TOOWEAK:
					t.Fatalf("got %v, want AUTH_TOOWEAK", err)
				}
			})
			t.Run(client+exp+"/v4", func(t *testing.T) {
				f, err := nfs4.Mount(ctx, "127.0.0.1", exp, &nfs4.Options{Port: port(s.Addr()), TLS: cfg})
				var ne *nfs4.Error
				switch {
				case allowed && err != nil:
					t.Fatal(err)
				case allowed:
					_ = f.Close(ctx)
				case !errors.As(err, &ne) || ne.Status != nfs4.NFS4ERR_WRONGSEC:
					t.Fatalf("got %v, want NFS4ERR_WRONGSEC", err)
				}
			})
		}
	}
}
