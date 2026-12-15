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

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-krb5/krb5/keytab"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/internal/tlstest"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/nsm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/server"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

func TestParseExport(t *testing.T) {
	dir := t.TempDir()
	e, err := parseExport("/d=" + dir + ",ro,secure,squash=all,anon=7:8,sec=sys:krb5:krb5i:krb5p:none,clients=10.0.0.0/8+192.168.1.2,xprtsec=none:tls:mtls,refer=a:/x+b:2050:/y,ds=h1:2050+h2:2050,stripe=65536,layout=flexfiles+files,mirrors=2,dsvers=4.2")
	if err != nil {
		t.Fatal(err)
	}
	want := export.Export{Path: "/d", ReadOnly: true, Secure: true, Squash: export.SquashAll, AnonUID: 7, AnonGID: 8, AnonSet: true,
		Flavors:     []export.Flavor{export.FlavorSys, export.FlavorKrb5, export.FlavorKrb5i, export.FlavorKrb5p, export.FlavorNone},
		Clients:     []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.1.2/32")},
		Xprtsec:     []export.Xprtsec{export.XprtsecNone, export.XprtsecTLS, export.XprtsecMTLS},
		Refer:       []export.Location{{Server: "a", Path: "/x"}, {Server: "b:2050", Path: "/y"}},
		DataServers: []string{"h1:2050", "h2:2050"}, StripeUnit: 65536,
		Layouts: []export.Layout{export.LayoutFlexFiles, export.LayoutFiles}, Mirrors: 2, DataServerVersion: export.Version{Major: 4, Minor: 2}}
	e.FS = nil
	if !reflect.DeepEqual(*e, want) {
		t.Fatalf("got %+v\nwant %+v", *e, want)
	}
	if e, err := parseExport("/m=mem,squash=none,squash=root"); err != nil || e.Squash != export.SquashRoot || e.FS == nil {
		t.Fatalf("mem: %+v %v", e, err)
	}
	for _, bad := range []string{
		"mem", "m=mem", "/m", "/d=" + filepath.Join(dir, "missing"),
		"/m=mem,squash=some", "/m=mem,anon=x:1", "/m=mem,anon=1", "/m=mem,sec=krb6",
		"/m=mem,clients=nope", "/m=mem,what", "/m=mem,xprtsec=ssl", "/m=mem,refer=a", "/m=mem,refer=:/x", "/m=mem,refer=a:x", "/m=mem,stripe=x",
		"/m=mem,layout=osd", "/m=mem,mirrors=x", "/m=mem,dsvers=4.0",
	} {
		if _, err := parseExport(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestAnon checks that anon= sets the identity squashed users get,
// root included, and that it defaults to 65534.
func TestAnon(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want vfs.Cred
	}{
		{"/m=mem,squash=all", vfs.Cred{UID: 65534, GID: 65534}},
		{"/m=mem,squash=all,anon=0:0", vfs.Cred{UID: 0, GID: 0}},
		{"/m=mem,squash=all,anon=0:5", vfs.Cred{UID: 0, GID: 5}},
	} {
		t.Run(tc.spec, func(t *testing.T) {
			e, err := parseExport(tc.spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := (&export.Table{}).Add(e); err != nil {
				t.Fatal(err)
			}
			if got := e.Cred(&rpc.AuthInfo{Sys: &rpc.AuthsysParms{Uid: 1000, Gid: 1000}}); !reflect.DeepEqual(*got, tc.want) {
				t.Fatalf("squashed to %+v, want %+v", *got, tc.want)
			}
		})
	}
}

// syncBuffer is a bytes.Buffer the server's goroutines can write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// gssInit is an RPCSEC_GSS INIT call, RFC 2203 5.2.2, with no context
// handle yet.
type gssInit struct{}

func (gssInit) NewCall() (rpc.CallAuth, error) { return gssInit{}, nil }

func (gssInit) Cred() (rpc.OpaqueAuth, error) {
	b, err := xdr.Marshal(&rpc.RpcGssCredT{Version: rpc.RPCSEC_GSS_VERS_1, RpcGssCredVers1: &rpc.RpcGssCredVers1T{GssProc: rpc.RPCSEC_GSS_INIT, Service: rpc.RpcGssSvcNone}})
	return rpc.OpaqueAuth{Flavor: rpc.RPCSEC_GSS, Body: b}, err
}

func (gssInit) Verf([]byte) (rpc.OpaqueAuth, error) {
	return rpc.OpaqueAuth{Flavor: rpc.AUTH_NONE}, nil
}
func (gssInit) WrapArgs(b []byte) ([]byte, error)      { return b, nil }
func (gssInit) CheckVerf(rpc.OpaqueAuth) error         { return nil }
func (gssInit) UnwrapResults(b []byte) ([]byte, error) { return b, nil }

type token []byte

func (tok token) MarshalXDR(e *xdr.Encoder) error { return e.PutOpaque(tok, xdr.Unbounded) }

// initWithBadToken sends an INIT carrying a token that is no AP-REQ.
func initWithBadToken(ctx context.Context, s *server.Server) (*rpc.RpcGssInitRes, error) {
	c, err := rpc.Dial(ctx, "tcp", s.Addr().String(), &rpc.DialOptions{Auth: gssInit{}})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var res rpc.RpcGssInitRes
	return &res, c.Call(ctx, nfs4.NFS4_PROGRAM, 3, 0, token("not an AP-REQ"), &res)
}

// TestRunServes runs the server and checks what its flags enable.
func TestRunServes(t *testing.T) {
	dir := t.TempDir()
	kt := keytab.New()
	if err := kt.AddEntry("nfs/localhost", "TEST", "secret", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ktPath := filepath.Join(dir, "nfs.keytab")
	if err := os.WriteFile(ktPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pki := tlstest.New(t)
	pem := pki.WriteFiles(t, dir)
	// mount mounts exp over NFSv4 with RPC-with-TLS, with the client
	// certificate when cert is true.
	mount := func(ctx context.Context, s *server.Server, exp string, cert bool) error {
		f, err := nfs4.Mount(ctx, "127.0.0.1", exp, &nfs4.Options{Port: s.Addr().(*net.TCPAddr).Port, TLS: pki.ClientConfig(cert)})
		if err != nil {
			return err
		}
		return f.Close(ctx)
	}
	for _, tc := range []struct {
		name   string
		args   []string
		check  func(context.Context, *server.Server) error
		stderr string
	}{
		{"keytab enables RPCSEC_GSS", []string{"-keytab", ktPath}, func(ctx context.Context, s *server.Server) error {
			res, err := initWithBadToken(ctx, s)
			if err != nil || res.GssMajor == 0 || len(res.Handle) != 0 {
				return fmt.Errorf("INIT with a bad token: %+v %v, want a GSS failure", res, err)
			}
			return nil
		}, ""},
		{"tls", []string{"-tlscert", pem.Cert, "-tlskey", pem.Key, "/t=mem,xprtsec=tls"}, func(ctx context.Context, s *server.Server) error {
			return mount(ctx, s, "/t", false)
		}, ""},
		{"mtls", []string{"-tlscert", pem.Cert, "-tlskey", pem.Key, "-tlsclientca", pem.CA, "/t=mem,xprtsec=mtls"}, func(ctx context.Context, s *server.Server) error {
			var ne *nfs4.Error
			if err := mount(ctx, s, "/t", false); !errors.As(err, &ne) || ne.Status != nfs4.NFS4ERR_WRONGSEC {
				return fmt.Errorf("mtls export without a client certificate: %v", err)
			}
			return mount(ctx, s, "/t", true)
		}, ""},
		{"no tls", nil, func(ctx context.Context, s *server.Server) error {
			if err := mount(ctx, s, "/mem", false); !errors.Is(err, rpc.ErrTLSUnsupported) {
				return fmt.Errorf("TLS without a certificate: %v", err)
			}
			return nil
		}, ""},
		{"no keytab, no RPCSEC_GSS", nil, func(ctx context.Context, s *server.Server) error {
			var ae *rpc.AuthError
			if _, err := initWithBadToken(ctx, s); !errors.As(err, &ae) {
				return fmt.Errorf("INIT without a keytab: %v, want an auth error", err)
			}
			return nil
		}, ""},
		{"failed callbacks reported", nil, func(ctx context.Context, s *server.Server) error {
			c, err := rpc.Dial(ctx, "tcp", s.Addr().String(), nil)
			if err != nil {
				return err
			}
			defer c.Close()
			sm := &nsm.Client{C: c}
			my := nsm.MyId{MyName: "localhost", MyProg: 0x40000777, MyVers: 1, MyProc: 1}
			if _, err := sm.Mon(ctx, &nsm.Mon{MonId: nsm.MonId{MonName: "127.0.0.1", MyId: my}}); err != nil {
				return err
			}
			// The callback has no program to reach.
			return sm.Notify(ctx, "127.0.0.1", 3)
		}, "nsm: notify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stderr syncBuffer
			args := append([]string{"-listen", "127.0.0.1:0", "-portmap", ""}, tc.args...)
			code := run(ctx, append(args, "/mem=mem"), &stderr, func(s *server.Server) {
				if err := tc.check(ctx, s); err != nil {
					t.Error(err)
				}
				cancel()
			})
			if code != 0 || !strings.Contains(stderr.String(), tc.stderr) {
				t.Fatalf("exit %d, want 0 and %q: %s", code, tc.stderr, stderr.String())
			}
		})
	}
}

// TestRunPNFS serves a directory through two data servers and checks
// that the client's I/O goes to them.
func TestRunPNFS(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	// serve runs nfsserver with args and returns its address.
	serve := func(args ...string) string {
		addr := make(chan string, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var stderr syncBuffer
			args = append([]string{"-listen", "127.0.0.1:0", "-portmap", ""}, args...)
			if code := run(ctx, args, &stderr, func(s *server.Server) { addr <- s.Addr().String() }); code != 0 {
				t.Errorf("%v: exit %d: %s", args, code, stderr.String())
				close(addr)
			}
		}()
		return <-addr
	}
	ds1, ds2 := serve("-ds", "/d="+dir+",squash=none"), serve("-ds", "/d="+dir+",squash=none")
	mds := serve("/d=" + dir + ",squash=none,ds=" + ds1 + "+" + ds2 + ",stripe=65536")
	_, port, _ := net.SplitHostPort(mds)
	p, _ := strconv.Atoi(port)
	f, err := nfs4.Mount(ctx, "127.0.0.1", "/d", &nfs4.Options{Port: p})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close(ctx)
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<14)
	if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes, %v", len(got), err)
	}
	if st := f.Client.Stats(); st.LayoutIO == 0 || st.LayoutFallbacks != 0 {
		t.Fatalf("stats %+v, want I/O on the data servers", st)
	}
}

func TestRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var stderr bytes.Buffer
	done := make(chan int)
	go func() {
		done <- run(ctx, []string{"-listen", "127.0.0.1:0", "-portmap", "", "-udp", "-lease", "30s", "-state", t.TempDir(), "/mem=mem,squash=none"}, &stderr, func(s *server.Server) {
			f, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: int(s.Addr().(interface{ AddrPort() netip.AddrPort }).AddrPort().Port())})
			if err != nil {
				t.Error(err)
			} else {
				_ = f.Close(ctx)
			}
			cancel()
		})
	}()
	if code := <-done; code != 0 || !strings.Contains(stderr.String(), "serving on") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	kt := filepath.Join(dir, "bad.keytab")
	if err := os.WriteFile(kt, []byte("not a keytab"), 0o600); err != nil {
		t.Fatal(err)
	}
	pem := tlstest.New(t).WriteFiles(t, dir)
	listen := []string{"-listen", "127.0.0.1:0", "-portmap", ""}
	tlsArgs := func(args ...string) []string {
		return append(append(append([]string{}, listen...), args...), "/x=mem")
	}
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"bad flag":    {[]string{"-nope"}, 2},
		"no export":   {[]string{}, 2},
		"bad export":  {[]string{"/x=mem,what"}, 2},
		"dup export":  {[]string{"/x=mem", "/x=mem"}, 2},
		"bad stripe":  {[]string{"/x=mem,ds=a:1,stripe=100"}, 2},
		"bad keytab":  {[]string{"-keytab", kt, "/x=mem"}, 1},
		"bad address": {[]string{"-listen", "nowhere:x", "-portmap", "", "/x=mem"}, 1},
		"key missing": {tlsArgs("-tlscert", pem.Cert), 1},
		"CA missing":  {tlsArgs("-tlscert", pem.Cert, "-tlskey", pem.Key, "-tlsclientca", filepath.Join(dir, "none.pem")), 1},
		"CA empty":    {tlsArgs("-tlscert", pem.Cert, "-tlskey", pem.Key, "-tlsclientca", kt), 1},
	} {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := run(context.Background(), tc.args, &stderr, nil); code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, stderr.String())
			}
		})
	}
}
