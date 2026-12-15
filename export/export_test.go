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

package export_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

func TestAdd(t *testing.T) {
	var tb export.Table
	fs := memfs.New(0, 0)

	if err := tb.Add(&export.Export{Path: "/nofs"}); err == nil {
		t.Fatal("Add without a file system succeeded")
	}
	if err := tb.Add(&export.Export{Path: "/striped", FS: fs, DataServers: []string{"ds:2049"}, StripeUnit: 100}); err == nil {
		t.Fatal("Add with a stripe unit not a multiple of 64 succeeded")
	}

	e := &export.Export{Path: "data/../srv/", FS: fs}
	if err := tb.Add(e); err != nil {
		t.Fatal(err)
	}
	if e.Path != "/srv" {
		t.Errorf("Path = %q, want /srv", e.Path)
	}
	if e.AnonUID != 65534 || e.AnonGID != 65534 {
		t.Errorf("anonymous identity = %d:%d, want 65534:65534", e.AnonUID, e.AnonGID)
	}
	if !slices.Equal(e.Flavors, []export.Flavor{export.FlavorSys}) {
		t.Errorf("Flavors = %v, want AUTH_SYS", e.Flavors)
	}

	if err := tb.Add(&export.Export{Path: "/srv/", FS: fs}); err == nil {
		t.Fatal("Add of an exported path succeeded")
	}

	e2 := &export.Export{Path: "/other", FS: fs, AnonUID: 99, Flavors: []export.Flavor{export.FlavorKrb5}}
	if err := tb.Add(e2); err != nil {
		t.Fatal(err)
	}
	if e2.AnonUID != 99 || e2.AnonGID != 0 {
		t.Errorf("anonymous identity = %d:%d, want 99:0", e2.AnonUID, e2.AnonGID)
	}
	if !slices.Equal(e2.Flavors, []export.Flavor{export.FlavorKrb5}) {
		t.Errorf("Flavors = %v, want krb5", e2.Flavors)
	}
	if e.ID() == 0 || e2.ID() == 0 || e.ID() == e2.ID() {
		t.Errorf("IDs %d and %d are not distinct and non-zero", e.ID(), e2.ID())
	}

	all := tb.All()
	if len(all) != 2 || all[0] != e || all[1] != e2 {
		t.Fatalf("All = %v", all)
	}
	all[0] = nil
	if tb.All()[0] != e {
		t.Fatal("All shares its slice with the table")
	}
}

// TestLayouts: the pNFS settings Add accepts, and their defaults.
func TestLayouts(t *testing.T) {
	files, flex := export.LayoutFiles, export.LayoutFlexFiles
	two := []string{"a:1", "b:1"}
	for _, tc := range []struct {
		name string
		in   export.Export
		// want are the settings once added, nil if refused.
		want *export.Export
	}{
		{"none", export.Export{}, &export.Export{}},
		{"files by default", export.Export{DataServers: two},
			&export.Export{DataServers: two, Layouts: []export.Layout{files}, Mirrors: 1, DataServerVersion: export.Version{Major: 3}}},
		{"both, mirrored over 4.2", export.Export{DataServers: two, Layouts: []export.Layout{flex, files}, Mirrors: 2, DataServerVersion: export.Version{Major: 4, Minor: 2}},
			&export.Export{DataServers: two, Layouts: []export.Layout{flex, files}, Mirrors: 2, DataServerVersion: export.Version{Major: 4, Minor: 2}}},
		{"4.1", export.Export{DataServers: two, Layouts: []export.Layout{flex}, DataServerVersion: export.Version{Major: 4, Minor: 1}},
			&export.Export{DataServers: two, Layouts: []export.Layout{flex}, Mirrors: 1, DataServerVersion: export.Version{Major: 4, Minor: 1}}},
		{"unknown layout", export.Export{DataServers: two, Layouts: []export.Layout{2}}, nil},
		{"layouts without data servers", export.Export{Layouts: []export.Layout{flex}}, nil},
		{"4.0", export.Export{DataServers: two, DataServerVersion: export.Version{Major: 4}}, nil},
		{"version 2", export.Export{DataServers: two, DataServerVersion: export.Version{Major: 2}}, nil},
		{"more mirrors than servers", export.Export{DataServers: two, Mirrors: 3}, nil},
		{"uneven mirrors", export.Export{DataServers: []string{"a:1", "b:1", "c:1"}, Mirrors: 2}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.in
			e.Path, e.FS = "/x", memfs.New(0, 0)
			err := (&export.Table{}).Add(&e)
			if (err == nil) != (tc.want != nil) {
				t.Fatalf("Add: %v", err)
			}
			if tc.want != nil && (!slices.Equal(e.Layouts, tc.want.Layouts) || e.Mirrors != tc.want.Mirrors || e.DataServerVersion != tc.want.DataServerVersion) {
				t.Fatalf("got %v %d %v, want %v %d %v", e.Layouts, e.Mirrors, e.DataServerVersion, tc.want.Layouts, tc.want.Mirrors, tc.want.DataServerVersion)
			}
		})
	}
	for v, want := range map[export.Version]string{{Major: 3}: "3", {Major: 4, Minor: 2}: "4.2"} {
		if got := v.String(); got != want {
			t.Errorf("%#v: %q, want %q", v, got, want)
		}
	}
}

func TestAnonSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  bool
		want vfs.Cred
	}{
		{"zero means unset", false, vfs.Cred{UID: 65534, GID: 65534}},
		{"root set explicitly", true, vfs.Cred{UID: 0, GID: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tb export.Table
			e := &export.Export{Path: "/x", FS: memfs.New(0, 0), Squash: export.SquashAll, AnonSet: tc.set}
			if err := tb.Add(e); err != nil {
				t.Fatal(err)
			}
			got := e.Cred(&rpc.AuthInfo{Sys: &rpc.AuthsysParms{Uid: 1000, Gid: 1000}})
			if !reflect.DeepEqual(*got, tc.want) {
				t.Fatalf("squashed to %+v, want %+v", *got, tc.want)
			}
		})
	}
}

func TestByPath(t *testing.T) {
	var tb export.Table
	e := &export.Export{Path: "/srv/data", FS: memfs.New(0, 0)}
	if err := tb.Add(e); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/srv/data", "srv/data", "/srv/data/", "/srv//data/."} {
		if got, err := tb.ByPath(p); err != nil || got != e {
			t.Errorf("ByPath(%q) = %v, %v", p, got, err)
		}
	}
	for _, p := range []string{"/srv", "/", "/srv/data/x"} {
		if _, err := tb.ByPath(p); !errors.Is(err, export.ErrNoExport) {
			t.Errorf("ByPath(%q) error = %v, want ErrNoExport", p, err)
		}
	}
}

func TestHandle(t *testing.T) {
	var tb export.Table
	fs := memfs.New(0, 0)
	e1 := &export.Export{Path: "/a", FS: fs}
	e2 := &export.Export{Path: "/b", FS: fs}
	for _, e := range []*export.Export{e1, e2} {
		if err := tb.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []*export.Export{e1, e2} {
		for _, h := range []vfs.Handle{fs.Root(), {}} {
			got, fh, err := tb.Resolve(e.Handle(h))
			if err != nil || got != e || !bytes.Equal(fh, h) {
				t.Errorf("Resolve(Handle(%x)) = %v, %x, %v", h, got, fh, err)
			}
		}
	}
	unknown := []byte{0xff, 0xff, 0xff, 0xff, 1}
	for _, h := range [][]byte{nil, {0, 0, 0}, unknown} {
		if _, _, err := tb.Resolve(h); !errors.Is(err, export.ErrBadHandle) {
			t.Errorf("Resolve(%x) error = %v, want ErrBadHandle", h, err)
		}
	}
}

func TestFlavorOf(t *testing.T) {
	tests := []struct {
		info rpc.AuthInfo
		want export.Flavor
	}{
		{rpc.AuthInfo{Flavor: rpc.AUTH_NONE}, export.FlavorNone},
		{rpc.AuthInfo{Flavor: rpc.AUTH_SYS}, export.FlavorSys},
		{rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Service: rpc.RpcGssSvcNone}, export.FlavorKrb5},
		{rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Service: rpc.RpcGssSvcIntegrity}, export.FlavorKrb5i},
		{rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Service: rpc.RpcGssSvcPrivacy}, export.FlavorKrb5p},
	}
	for _, tt := range tests {
		if got := export.FlavorOf(&tt.info); got != tt.want {
			t.Errorf("FlavorOf(%+v) = %d, want %d", tt.info, got, tt.want)
		}
	}
}

func call(remote net.Addr, auth rpc.AuthInfo) *rpc.Call {
	return &rpc.Call{Auth: auth, Request: &rpc.Request{Remote: remote}}
}

func tcp(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

func udp(s string) net.Addr { return net.UDPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

func TestCheckClient(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/8")}
	tests := []struct {
		name    string
		secure  bool
		clients []netip.Prefix
		remote  net.Addr
		want    error
	}{
		{"anyone", false, nil, tcp("203.0.113.1:40000"), nil},
		{"in a prefix", false, lan, tcp("192.168.1.7:40000"), nil},
		{"in an IPv6 prefix", false, lan, udp("[fd00::1]:40000"), nil},
		{"v4-mapped in a v4 prefix", false, lan, tcp("[::ffff:192.168.1.7]:700"), nil},
		{"outside the prefixes", false, lan, tcp("192.168.2.7:700"), export.ErrClient},
		{"outside over UDP", false, lan, udp("10.0.0.1:700"), export.ErrClient},
		{"secure from a reserved port", true, nil, tcp("203.0.113.1:1023"), nil},
		{"secure from 1024", true, nil, udp("203.0.113.1:1024"), export.ErrInsecure},
		{"insecure wins over the client check", true, lan, tcp("10.0.0.1:40000"), export.ErrInsecure},
		{"local transport is trusted", true, lan, &net.UnixAddr{Name: "/tmp/s", Net: "unix"}, nil},
		{"no address is trusted", true, lan, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &export.Export{Secure: tt.secure, Clients: tt.clients}
			if err := e.CheckClient(call(tt.remote, rpc.AuthInfo{})); !errors.Is(err, tt.want) {
				t.Fatalf("CheckClient = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	var tb export.Table
	e := &export.Export{
		Path:    "/srv",
		FS:      memfs.New(0, 0),
		Squash:  export.SquashNone,
		Clients: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}
	if err := tb.Add(e); err != nil {
		t.Fatal(err)
	}
	sys := rpc.AuthInfo{Flavor: rpc.AUTH_SYS, Sys: &rpc.AuthsysParms{Uid: 1000, Gid: 100}}
	tests := []struct {
		name   string
		remote net.Addr
		auth   rpc.AuthInfo
		want   error
	}{
		{"allowed", tcp("10.1.2.3:800"), sys, nil},
		{"client refused", tcp("192.0.2.1:800"), sys, export.ErrClient},
		{"flavor refused", tcp("10.1.2.3:800"), rpc.AuthInfo{Flavor: rpc.AUTH_NONE}, export.ErrFlavor},
		{"gss refused on a sys export", tcp("10.1.2.3:800"), rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Principal: "u@R"}, export.ErrFlavor},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := e.Check(call(tt.remote, tt.auth))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Check error = %v, want %v", err, tt.want)
			}
			if err != nil {
				if c != nil {
					t.Fatalf("Check returned %+v with an error", c)
				}
				return
			}
			if c.UID != 1000 || c.GID != 100 {
				t.Fatalf("Check cred = %+v", c)
			}
		})
	}
}

func TestCred(t *testing.T) {
	sys := func(uid, gid uint32, gids ...uint32) rpc.AuthInfo {
		return rpc.AuthInfo{Flavor: rpc.AUTH_SYS, Sys: &rpc.AuthsysParms{Uid: uid, Gid: gid, Gids: gids}}
	}
	gss := func(p string) rpc.AuthInfo {
		return rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Principal: p}
	}
	mapper := func(p string) (*vfs.Cred, error) {
		switch p {
		case "root@R":
			return &vfs.Cred{UID: 0, GID: 0, GIDs: []uint32{0, 5}}, nil
		case "alice@R":
			return &vfs.Cred{UID: 1000, GID: 100}, nil
		case "nobody@R":
			return nil, nil
		}
		return nil, fmt.Errorf("unknown principal %s", p)
	}
	anon := vfs.Cred{UID: 65534, GID: 65534}
	tests := []struct {
		name   string
		squash export.Squash
		mapper func(string) (*vfs.Cred, error)
		auth   rpc.AuthInfo
		want   vfs.Cred
	}{
		{"root squashed", export.SquashRoot, nil, sys(0, 0, 0, 10), vfs.Cred{UID: 65534, GID: 65534, GIDs: []uint32{65534, 10}}},
		{"root uid only squashed", export.SquashRoot, nil, sys(0, 100), vfs.Cred{UID: 65534, GID: 100}},
		{"root gid only squashed", export.SquashRoot, nil, sys(1000, 0), vfs.Cred{UID: 1000, GID: 65534}},
		{"user kept under root squash", export.SquashRoot, nil, sys(1000, 100, 10, 20), vfs.Cred{UID: 1000, GID: 100, GIDs: []uint32{10, 20}}},
		{"root kept without squash", export.SquashNone, nil, sys(0, 0, 0), vfs.Cred{GIDs: []uint32{0}}},
		{"everyone squashed", export.SquashAll, nil, sys(1000, 100, 10), anon},
		{"AUTH_NONE is anonymous", export.SquashNone, nil, rpc.AuthInfo{Flavor: rpc.AUTH_NONE}, anon},
		{"principal mapped", export.SquashRoot, mapper, gss("alice@R"), vfs.Cred{UID: 1000, GID: 100}},
		{"mapped root squashed", export.SquashRoot, mapper, gss("root@R"), vfs.Cred{UID: 65534, GID: 65534, GIDs: []uint32{65534, 5}}},
		{"mapping failure is anonymous", export.SquashNone, mapper, gss("eve@R"), anon},
		{"nil mapping is anonymous", export.SquashNone, mapper, gss("nobody@R"), anon},
		{"no mapper is anonymous", export.SquashNone, nil, gss("alice@R"), anon},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tb export.Table
			e := &export.Export{Path: "/", FS: memfs.New(0, 0), Squash: tt.squash, MapPrincipal: tt.mapper}
			if err := tb.Add(e); err != nil {
				t.Fatal(err)
			}
			got := e.Cred(&tt.auth)
			if got.UID != tt.want.UID || got.GID != tt.want.GID || !slices.Equal(got.GIDs, tt.want.GIDs) {
				t.Fatalf("Cred = %+v, want %+v", *got, tt.want)
			}
		})
	}
}

func TestCredDoesNotAlias(t *testing.T) {
	t.Run("AUTH_SYS groups", func(t *testing.T) {
		parms := &rpc.AuthsysParms{Uid: 0, Gid: 0, Gids: []uint32{0}}
		e := &export.Export{AnonUID: 7, AnonGID: 7}
		e.Cred(&rpc.AuthInfo{Flavor: rpc.AUTH_SYS, Sys: parms})
		if parms.Gids[0] != 0 {
			t.Fatalf("squashing changed the call's groups to %v", parms.Gids)
		}
	})
	t.Run("mapped identity", func(t *testing.T) {
		shared := &vfs.Cred{UID: 0, GID: 0, GIDs: []uint32{0}}
		e := &export.Export{
			AnonUID: 7, AnonGID: 7,
			MapPrincipal: func(string) (*vfs.Cred, error) { return shared, nil },
		}
		e.Cred(&rpc.AuthInfo{Flavor: rpc.RPCSEC_GSS, Principal: "root@R"})
		if shared.UID != 0 || shared.GID != 0 || shared.GIDs[0] != 0 {
			t.Fatalf("squashing changed MapPrincipal's identity to %+v", *shared)
		}
	})
}

func TestContext(t *testing.T) {
	c := &vfs.Cred{UID: 1000, GID: 100}
	if got := vfs.CredOf(export.Context(context.Background(), c)); got != c {
		t.Fatalf("CredOf(Context) = %+v, want %+v", got, c)
	}
}

func TestConcurrent(t *testing.T) {
	var tb export.Table
	fs := memfs.New(0, 0)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := &export.Export{Path: fmt.Sprintf("/e%d", i), FS: fs}
			if err := tb.Add(e); err != nil {
				t.Error(err)
				return
			}
			if got, err := tb.ByPath(e.Path); err != nil || got != e {
				t.Errorf("ByPath(%s) = %v, %v", e.Path, got, err)
			}
			if got, _, err := tb.Resolve(e.Handle(nil)); err != nil || got != e {
				t.Errorf("Resolve(%s) = %v, %v", e.Path, got, err)
			}
			tb.All()
		}()
	}
	wg.Wait()
	if n := len(tb.All()); n != 16 {
		t.Fatalf("%d exports, want 16", n)
	}
}

func TestXprtsec(t *testing.T) {
	plain := &rpc.Request{Remote: tcp("10.1.2.3:800")}
	anon := &rpc.Request{Remote: tcp("10.1.2.3:800"), TLS: &tls.ConnectionState{}}
	mutual := &rpc.Request{Remote: tcp("10.1.2.3:800"), TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}}
	sys := rpc.AuthInfo{Flavor: rpc.AUTH_SYS, Sys: &rpc.AuthsysParms{}}
	all := []*rpc.Request{plain, anon, mutual}
	tests := []struct {
		name    string
		xprtsec []export.Xprtsec
		allowed []*rpc.Request
	}{
		{"default allows all", nil, all},
		{"none", []export.Xprtsec{export.XprtsecNone}, []*rpc.Request{plain}},
		// As Linux, a verified client is not a "tls" one.
		{"tls", []export.Xprtsec{export.XprtsecTLS}, []*rpc.Request{anon}},
		{"mtls", []export.Xprtsec{export.XprtsecMTLS}, []*rpc.Request{mutual}},
		{"tls:mtls", []export.Xprtsec{export.XprtsecTLS, export.XprtsecMTLS}, []*rpc.Request{anon, mutual}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &export.Export{Xprtsec: tt.xprtsec, Flavors: []export.Flavor{export.FlavorSys}}
			for i, req := range all {
				_, err := e.Check(&rpc.Call{Auth: sys, Request: req})
				var want error
				if !slices.Contains(tt.allowed, req) {
					want = export.ErrXprtsec
				}
				if !errors.Is(err, want) || want != nil && !errors.Is(err, export.ErrFlavor) {
					t.Fatalf("request %d: %v, want %v", i, err, want)
				}
			}
		})
	}
}
