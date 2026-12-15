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

package mount_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

var bg = context.Background()

func as(uid, gid uint32) *rpc.AuthSys {
	return &rpc.AuthSys{MachineName: "go-nfs-test", UID: uid, GID: gid}
}

// serve serves MOUNT on l and returns the server.
func serve(t *testing.T, tab *export.Table, l net.Listener) *rpc.Server {
	t.Helper()
	s := rpc.NewServer()
	(&mount.Server{Exports: tab}).Register(s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	t.Cleanup(func() {
		_ = s.Close()
		<-done
	})
	return s
}

func listen(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func dial(t *testing.T, network, addr string, auth rpc.ClientAuth) *rpc.Client {
	t.Helper()
	c, err := rpc.Dial(bg, network, addr, &rpc.DialOptions{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// target is a MOUNT server: ours, and the one MOUNT_TEST_REMOTE names as
// host:port/export, such as Linux mountd.
type target struct {
	name   string
	addr   string
	export string
	remote bool
}

func targets(t *testing.T, tab *export.Table) []target {
	l := listen(t, "tcp", "127.0.0.1:0")
	serve(t, tab, l)
	out := []target{{name: "go-nfs", addr: l.Addr().String(), export: "/mem"}}
	if r := os.Getenv("MOUNT_TEST_REMOTE"); r != "" {
		addr, exp, _ := strings.Cut(r, "/")
		out = append(out, target{name: "remote", addr: addr, export: "/" + exp, remote: true})
	}
	return out
}

func memTab(t *testing.T) (*export.Table, *memfs.FS) {
	t.Helper()
	tab := &export.Table{}
	fs := memfs.New(0, 0)
	if err := tab.Add(&export.Export{Path: "/mem", FS: fs, Squash: export.SquashNone}); err != nil {
		t.Fatal(err)
	}
	return tab, fs
}

func addExport(t *testing.T, tab *export.Table, e *export.Export) {
	t.Helper()
	if err := tab.Add(e); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t *testing.T, fs vfs.FS, dir vfs.Handle, name string, mode uint32) vfs.Handle {
	t.Helper()
	h, _, err := fs.Mkdir(bg, dir, name, &vfs.SetAttr{Mode: &mode})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestMnt mounts exports and directories below them.
func TestMnt(t *testing.T) {
	tab, fs := memTab(t)
	sub := mustMkdir(t, fs, fs.Root(), "sub", 0o755)
	mustMkdir(t, fs, sub, "deeper", 0o755)
	if _, _, err := fs.Create(bg, fs.Root(), "file", vfs.Unchecked, nil, [8]byte{}); err != nil {
		t.Fatal(err)
	}
	mustMkdir(t, fs, fs.Root(), "private", 0o700)
	for _, tg := range targets(t, tab) {
		t.Run(tg.name, func(t *testing.T) {
			c := &mount.Client{RPC: dial(t, "tcp", tg.addr, as(0, 0))}
			root, flavors, err := c.Mnt(bg, tg.export)
			if err != nil || len(root) == 0 || !slices.Contains(flavors, int32(rpc.AUTH_SYS)) {
				t.Fatalf("Mnt %s: %x %v %v", tg.export, root, flavors, err)
			}
			if err := c.Umnt(bg, tg.export); err != nil {
				t.Error(err)
			}
			var me *mount.Error
			if _, _, err := c.Mnt(bg, tg.export+"/go-nfs-missing"); !errors.As(err, &me) {
				t.Errorf("Mnt of a missing directory: %v", err)
			}
			// The root handle answers NFS calls.
			if tg.remote {
				return
			}
			if !strings.HasPrefix(string(root), string(tab.All()[0].Handle(fs.Root()))) {
				t.Errorf("root handle %x", root)
			}
		})
	}
	// Below an export: what clients may mount, and the statuses of what
	// they may not.
	l := listen(t, "tcp", "127.0.0.1:0")
	serve(t, tab, l)
	tests := []struct {
		name string
		path string
		auth rpc.ClientAuth
		want mount.Mountstat3
		h    vfs.Handle
	}{
		{"export", "/mem", as(0, 0), mount.MNT3_OK, fs.Root()},
		{"unclean", "//mem/./sub/../", as(0, 0), mount.MNT3_OK, fs.Root()},
		{"directory", "/mem/sub/deeper", as(0, 0), mount.MNT3_OK, nil},
		{"no such export", "/memx", as(0, 0), mount.MNT3ERR_NOENT, nil},
		{"climbing out", "/mem/../etc", as(0, 0), mount.MNT3ERR_NOENT, nil},
		{"missing", "/mem/nope", as(0, 0), mount.MNT3ERR_NOENT, nil},
		{"file", "/mem/file", as(0, 0), mount.MNT3ERR_NOTDIR, nil},
		{"below a file", "/mem/file/x", as(0, 0), mount.MNT3ERR_NOTDIR, nil},
		{"no search permission", "/mem/private/x", as(1000, 1000), mount.MNT3ERR_ACCES, nil},
		{"long name", "/mem/" + strings.Repeat("n", 256), as(0, 0), mount.MNT3ERR_NAMETOOLONG, nil},
	}
	for _, tt := range tests {
		c := &mount.Client{RPC: dial(t, "tcp", l.Addr().String(), tt.auth)}
		h, _, err := c.Mnt(bg, tt.path)
		var me *mount.Error
		switch {
		case tt.want == mount.MNT3_OK && err != nil,
			tt.want != mount.MNT3_OK && (!errors.As(err, &me) || me.Status != tt.want || !strings.Contains(err.Error(), tt.want.String())):
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		case tt.h != nil && string(h) != string(tab.All()[0].Handle(tt.h)):
			t.Errorf("%s: handle %x", tt.name, h)
		}
	}
}

// TestMntExports checks which export a path falls in, and exports
// refusing the client.
func TestMntExports(t *testing.T) {
	tab := &export.Table{}
	outer, inner := memfs.New(0, 0), memfs.New(0, 0)
	addExport(t, tab, &export.Export{Path: "/", FS: outer})
	addExport(t, tab, &export.Export{Path: "/a/b", FS: inner})
	addExport(t, tab, &export.Export{Path: "/far", FS: memfs.New(0, 0), Clients: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	mustMkdir(t, outer, mustMkdir(t, outer, outer.Root(), "a", 0o755), "c", 0o755)
	mustMkdir(t, inner, inner.Root(), "d", 0o755)
	l := listen(t, "tcp", "127.0.0.1:0")
	serve(t, tab, l)
	c := &mount.Client{RPC: dial(t, "tcp", l.Addr().String(), as(0, 0))}
	exps := tab.All()
	tests := []struct {
		path string
		exp  *export.Export
		want mount.Mountstat3
	}{
		{"/", exps[0], mount.MNT3_OK},
		{"/a/c", exps[0], mount.MNT3_OK},
		{"/a/b", exps[1], mount.MNT3_OK},
		{"/a/b/d", exps[1], mount.MNT3_OK},
		{"/far", nil, mount.MNT3ERR_ACCES},
	}
	for _, tt := range tests {
		h, _, err := c.Mnt(bg, tt.path)
		var me *mount.Error
		if tt.want != mount.MNT3_OK {
			if !errors.As(err, &me) || me.Status != tt.want {
				t.Errorf("%s: %v", tt.path, err)
			}
			continue
		}
		if err != nil || string(h[:4]) != string(tt.exp.Handle(nil)) {
			t.Errorf("%s: %x %v", tt.path, h, err)
		}
	}
}

// errFS fails Lookup and GetAttr with the errors set.
type errFS struct {
	vfs.FS
	lookup, getattr error
}

func (f *errFS) Lookup(ctx context.Context, dir vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	if f.lookup != nil {
		return nil, nil, f.lookup
	}
	return f.FS.Lookup(ctx, dir, name)
}

func (f *errFS) GetAttr(ctx context.Context, h vfs.Handle) (*vfs.Attr, error) {
	if f.getattr != nil {
		return nil, f.getattr
	}
	return f.FS.GetAttr(ctx, h)
}

// longFS hands out a root handle too long for MOUNT version 1.
type longFS struct{ vfs.FS }

func (longFS) Root() vfs.Handle { return make(vfs.Handle, mount.FHSIZE) }

func TestMntErrors(t *testing.T) {
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/inval", FS: &errFS{FS: memfs.New(0, 0), lookup: syscall.EINVAL}})
	addExport(t, tab, &export.Export{Path: "/io", FS: &errFS{FS: memfs.New(0, 0), lookup: errors.New("broken")}})
	addExport(t, tab, &export.Export{Path: "/stat", FS: &errFS{FS: memfs.New(0, 0), getattr: syscall.ENOENT}})
	addExport(t, tab, &export.Export{Path: "/long", FS: longFS{memfs.New(0, 0)}})
	addExport(t, tab, &export.Export{Path: "/mem", FS: memfs.New(0, 0)})
	l := listen(t, "tcp", "127.0.0.1:0")
	serve(t, tab, l)
	rc := dial(t, "tcp", l.Addr().String(), as(0, 0))
	c := &mount.Client{RPC: rc}
	tests := []struct {
		path string
		want mount.Mountstat3
	}{
		{"/inval/x", mount.MNT3ERR_INVAL},
		{"/io/x", mount.MNT3ERR_IO},
		{"/stat/x", mount.MNT3ERR_NOENT},
	}
	for _, tt := range tests {
		_, _, err := c.Mnt(bg, tt.path)
		var me *mount.Error
		if !errors.As(err, &me) || me.Status != tt.want {
			t.Errorf("%s: %v, want %v", tt.path, err, tt.want)
		}
	}
	// Version 1 answers errnos and 32-byte handles, which some file
	// systems' handles do not fit.
	v1 := []struct {
		path   string
		status uint32
	}{
		{"/mem", 0},
		{"/nope", uint32(syscall.ENOENT)},
		{"/long", uint32(mount.MNT3ERR_NOTSUPP)},
	}
	for _, tt := range v1 {
		p := mount.Dirpath(tt.path)
		var res mount.Fhstatus
		if err := rc.Call(bg, mount.MOUNT_PROGRAM, mount.MOUNT_V1, mount.MOUNTPROC_MNT, &p, &res); err != nil || res.FhsStatus != tt.status {
			t.Errorf("v1 %s: %d %v", tt.path, res.FhsStatus, err)
		}
		if tt.status == 0 && string(res.FhsFhandle[:16]) != string(tab.All()[4].Handle(memfsRoot(tab.All()[4]))) {
			t.Errorf("v1 handle %x", res.FhsFhandle)
		}
	}
	// Arguments that do not decode.
	for _, call := range []struct{ vers, proc uint32 }{
		{mount.MOUNT_V3, mount.MOUNTPROC3_MNT}, {mount.MOUNT_V1, mount.MOUNTPROC_MNT}, {mount.MOUNT_V3, mount.MOUNTPROC3_UMNT},
	} {
		var ae *rpc.AcceptError
		if err := rc.Call(bg, mount.MOUNT_PROGRAM, call.vers, call.proc, nil, nil); !errors.As(err, &ae) || ae.Stat != rpc.GARBAGE_ARGS {
			t.Errorf("v%d proc %d without arguments: %v", call.vers, call.proc, err)
		}
	}
}

func memfsRoot(e *export.Export) vfs.Handle { return e.FS.Root() }

// TestDumpUmnt checks the mount list: who mounted what, by machine name
// or else address, until they unmount.
func TestDumpUmnt(t *testing.T) {
	tab, fs := memTab(t)
	mustMkdir(t, fs, fs.Root(), "sub", 0o755)
	for _, tg := range targets(t, tab) {
		t.Run(tg.name, func(t *testing.T) {
			a := &mount.Client{RPC: dial(t, "tcp", tg.addr, &rpc.AuthSys{MachineName: "host-a"})}
			b := &mount.Client{RPC: dial(t, "tcp", tg.addr, rpc.AuthNone{})}
			for _, p := range []string{tg.export, tg.export, tg.export + "/sub"} {
				if tg.remote && strings.HasSuffix(p, "/sub") {
					continue
				}
				if _, _, err := a.Mnt(bg, p); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := b.Mnt(bg, tg.export); err != nil {
				t.Fatal(err)
			}
			list, err := a.Dump(bg)
			if err != nil {
				t.Fatal(err)
			}
			if tg.remote {
				// mountd keeps its own notion of hosts: only check the
				// call goes through and unmounting is accepted.
				if err := a.Umnt(bg, tg.export); err != nil {
					t.Error(err)
				}
				if err := b.UmntAll(bg); err != nil {
					t.Error(err)
				}
				return
			}
			want := []mount.MountEntry{{"host-a", "/mem"}, {"host-a", "/mem/sub"}, {"127.0.0.1", "/mem"}}
			if !slices.Equal(list, want) {
				t.Errorf("Dump %v, want %v", list, want)
			}
			if err := a.Umnt(bg, "/mem/sub/"); err != nil {
				t.Fatal(err)
			}
			if list, _ := a.Dump(bg); !slices.Equal(list, []mount.MountEntry{want[0], want[2]}) {
				t.Errorf("after Umnt %v", list)
			}
			if err := b.UmntAll(bg); err != nil {
				t.Fatal(err)
			}
			if list, _ := a.Dump(bg); !slices.Equal(list, want[:1]) {
				t.Errorf("after UmntAll %v", list)
			}
		})
	}
	// Over a local socket, a client without a machine name is named by
	// its socket's address.
	sock := filepath.Join(t.TempDir(), "s")
	l := listen(t, "unix", sock)
	serve(t, tab, l)
	c := &mount.Client{RPC: dial(t, "unix", sock, rpc.AuthNone{})}
	if _, _, err := c.Mnt(bg, "/mem"); err != nil {
		t.Fatal(err)
	}
	if list, err := c.Dump(bg); err != nil || len(list) != 1 || list[0].Dir != "/mem" || strings.Contains(list[0].Host, ":") {
		t.Errorf("Dump %v %v", list, err)
	}
}

// TestExports lists the exports and the clients allowed to mount them,
// in both versions.
func TestExports(t *testing.T) {
	tab, _ := memTab(t)
	addExport(t, tab, &export.Export{Path: "/lan", FS: memfs.New(0, 0), Clients: []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.1.0.0/16"),
	}})
	for _, tg := range targets(t, tab) {
		t.Run(tg.name, func(t *testing.T) {
			rc := dial(t, "tcp", tg.addr, as(0, 0))
			exps, err := (&mount.Client{RPC: rc}).Exports(bg)
			if err != nil {
				t.Fatal(err)
			}
			if tg.remote {
				if !slices.ContainsFunc(exps, func(e mount.Export) bool { return e.Dir == tg.export }) {
					t.Errorf("Exports %v lacks %s", exps, tg.export)
				}
				return
			}
			want := []mount.Export{{Dir: "/mem", Groups: []string{"*"}}, {Dir: "/lan", Groups: []string{"192.168.0.0/16", "10.1.0.0/16"}}}
			if len(exps) != 2 || exps[0].Dir != want[0].Dir || !slices.Equal(exps[0].Groups, want[0].Groups) ||
				exps[1].Dir != want[1].Dir || !slices.Equal(exps[1].Groups, want[1].Groups) {
				t.Errorf("Exports %v, want %v", exps, want)
			}
			for _, proc := range []uint32{mount.MOUNTPROC_EXPORT, mount.MOUNTPROC_EXPORTALL} {
				var res mount.Exports
				if err := rc.Call(bg, mount.MOUNT_PROGRAM, mount.MOUNT_V1, proc, nil, &res); err != nil || res.List == nil || res.List.ExDir != "/mem" {
					t.Errorf("v1 proc %d: %+v %v", proc, res.List, err)
				}
			}
			for _, proc := range []uint32{mount.MOUNTPROC_DUMP, mount.MOUNTPROC_UMNTALL} {
				var res mount.Mountlist
				var out xdr.Unmarshaler
				if proc == mount.MOUNTPROC_DUMP {
					out = &res
				}
				if err := rc.Call(bg, mount.MOUNT_PROGRAM, mount.MOUNT_V1, proc, nil, out); err != nil {
					t.Errorf("v1 proc %d: %v", proc, err)
				}
			}
		})
	}
}

// TestNFS3Root checks the handle MNT hands out against NFS3.
func TestNFS3Root(t *testing.T) {
	tab, _ := memTab(t)
	s := rpc.NewServer()
	(&mount.Server{Exports: tab}).Register(s)
	(&nfs3.Server{Exports: tab}).Register(s)
	l := listen(t, "tcp", "127.0.0.1:0")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	t.Cleanup(func() {
		_ = s.Close()
		<-done
	})
	rc := dial(t, "tcp", l.Addr().String(), as(0, 0))
	root, _, err := (&mount.Client{RPC: rc}).Mnt(bg, "/mem")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := (&nfs3.Client{RPC: rc}).GetAttr(bg, root); err != nil || a.Type != nfs3.NF3DIR {
		t.Errorf("GETATTR of the root: %+v %v", a, err)
	}
}

// TestClientErrors checks the errors of calls that do not get through.
func TestClientErrors(t *testing.T) {
	tab, _ := memTab(t)
	l := listen(t, "tcp", "127.0.0.1:0")
	serve(t, tab, l)
	rc := dial(t, "tcp", l.Addr().String(), as(0, 0))
	rc.Close()
	c := &mount.Client{RPC: rc}
	errs := []error{
		second(c.Mnt(bg, "/mem")),
		c.Umnt(bg, "/mem"),
		c.UmntAll(bg),
		second(c.Dump(bg)),
		second(c.Exports(bg)),
	}
	for i, err := range errs {
		if !errors.Is(err, rpc.ErrClosed) {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if s := (&mount.Error{Status: mount.MNT3ERR_ACCES}).Error(); s != "mount: MNT3ERR_ACCES" {
		t.Errorf("Error %q", s)
	}
}

func second(args ...any) error {
	err, _ := args[len(args)-1].(error)
	return err
}
