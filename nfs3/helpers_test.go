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

package nfs3_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/server"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

// otherUID and otherGID are an identity other than root, who makes the
// tests' files.
const (
	otherUID = 4242
	otherGID = 4242
)

func as(uid, gid uint32) *rpc.AuthSys {
	return &rpc.AuthSys{MachineName: "go-nfs-test", UID: uid, GID: gid}
}

var rootAuth = as(0, 0)

func memFS() *memfs.FS { return memfs.New(uint32(os.Getuid()), uint32(os.Getgid())) }

// start serves tab with every program over TCP and UDP and a port
// mapper.
func start(t *testing.T, tab *export.Table) *server.Server {
	t.Helper()
	s, err := server.Start(server.Config{Exports: tab, Addr: "127.0.0.1:0", PortmapAddr: "127.0.0.1:0", UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	// Close may report connections the clients closed first.
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func port(a net.Addr) int { return a.(*net.TCPAddr).Port }

func addExport(t *testing.T, tab *export.Table, e *export.Export) {
	t.Helper()
	if err := tab.Add(e); err != nil {
		t.Fatal(err)
	}
}

// target is a server the tests run against: ours, and the one
// NFS3_TEST_REMOTE names as host:nfsport:mountport/export, such as knfsd.
type target struct {
	name      string
	host      string
	nfsPort   int
	mountPort int
	export    string
	remote    bool
}

// local serves tab, with /mem a memfs export, and returns the target of
// /mem.
func local(t *testing.T, tab *export.Table) target {
	t.Helper()
	addExport(t, tab, &export.Export{Path: "/mem", FS: memFS(), Squash: export.SquashNone})
	p := port(start(t, tab).Addr())
	return target{name: "go-nfs", host: "127.0.0.1", nfsPort: p, mountPort: p, export: "/mem"}
}

func targets(t *testing.T) []target {
	out := []target{local(t, &export.Table{})}
	r := os.Getenv("NFS3_TEST_REMOTE")
	if r == "" {
		return out
	}
	hostports, exp, _ := strings.Cut(r, "/")
	host, ports, ok := strings.Cut(hostports, ":")
	nport, mport, ok2 := strings.Cut(ports, ":")
	n, err1 := strconv.Atoi(nport)
	m, err2 := strconv.Atoi(mport)
	if !ok || !ok2 || err1 != nil || err2 != nil {
		t.Fatalf("NFS3_TEST_REMOTE %q: want host:nfsport:mountport/export", r)
	}
	return append(out, target{name: "remote", host: host, nfsPort: n, mountPort: m, export: "/" + exp, remote: true})
}

func (tg target) opts(auth rpc.ClientAuth) *nfs3.Options {
	return &nfs3.Options{Auth: auth, NFSPort: tg.nfsPort, MountPort: tg.mountPort}
}

// sandbox moves a target into a fresh directory, writable by everyone,
// for one test.
func (tg *target) sandbox(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	f, err := nfs3.Mount(ctx, tg.host, tg.export, tg.opts(rootAuth))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close(ctx)
	dir := "go-nfs-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := f.Mkdir(ctx, dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(ctx, dir, 0o777); err != nil {
		t.Fatal(err)
	}
	exp := tg.export
	t.Cleanup(func() {
		f, err := nfs3.Mount(ctx, tg.host, exp, tg.opts(rootAuth))
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close(ctx)
		if err := f.RemoveAll(ctx, dir); err != nil {
			t.Error(err)
		}
	})
	tg.export = strings.TrimSuffix(exp, "/") + "/" + dir
}

// each runs fn on every target, in a fresh directory.
func each(t *testing.T, fn func(t *testing.T, tg target)) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			tg.sandbox(t)
			fn(t, tg)
		})
	}
}

func mountAs(t *testing.T, tg target, opts *nfs3.Options) *nfs3.FS {
	t.Helper()
	ctx := context.Background()
	f, err := nfs3.Mount(ctx, tg.host, tg.export, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return f
}

// wire makes raw NFS3 calls on a target.
type wire struct {
	*nfs3.Client
	t    *testing.T
	root []byte
}

func dialRPC(t *testing.T, network, host string, port int, auth rpc.ClientAuth) *rpc.Client {
	t.Helper()
	c, err := rpc.Dial(context.Background(), network, net.JoinHostPort(host, strconv.Itoa(port)), &rpc.DialOptions{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (tg target) wire(t *testing.T, network string, auth rpc.ClientAuth) *wire {
	t.Helper()
	mc := &mount.Client{RPC: dialRPC(t, network, tg.host, tg.mountPort, auth)}
	root, _, err := mc.Mnt(context.Background(), tg.export)
	if err != nil {
		t.Fatal(err)
	}
	return &wire{Client: &nfs3.Client{RPC: dialRPC(t, network, tg.host, tg.nfsPort, auth)}, t: t, root: root}
}

// as returns a wire to the same directory with another identity.
func (w *wire) as(tg target, auth rpc.ClientAuth) *wire {
	w2 := tg.wire(w.t, "tcp", auth)
	w2.root = w.root
	return w2
}

var bg = context.Background()

func (w *wire) mkdir(dir []byte, name string, mode uint32) []byte {
	w.t.Helper()
	res, err := w.Mkdir(bg, dir, name, setMode(mode))
	if err != nil {
		w.t.Fatalf("mkdir %s: %v", name, err)
	}
	return res.Obj.Handle.Data
}

func (w *wire) create(dir []byte, name string, mode uint32, data string) []byte {
	w.t.Helper()
	a := setMode(mode)
	res, err := w.Create(bg, dir, name, nfs3.Createhow3{Mode: nfs3.GUARDED, ObjAttributes: &a})
	if err != nil {
		w.t.Fatalf("create %s: %v", name, err)
	}
	h := res.Obj.Handle.Data
	if data != "" {
		if _, err := w.Write(bg, h, 0, []byte(data), nfs3.FILE_SYNC); err != nil {
			w.t.Fatalf("write %s: %v", name, err)
		}
	}
	return h
}

func (w *wire) attr(h []byte) *nfs3.Fattr3 {
	w.t.Helper()
	a, err := w.GetAttr(bg, h)
	if err != nil {
		w.t.Fatalf("getattr: %v", err)
	}
	return a
}

func setMode(mode uint32) nfs3.Sattr3 {
	return nfs3.Sattr3{Mode: nfs3.SetMode3{SetIt: true, Mode: nfs3.Mode3(mode)}}
}

// status returns the NFS3 status of a call's error, NFS3_OK for none.
func status(err error) nfs3.Nfsstat3 {
	var e *nfs3.Error
	switch {
	case err == nil:
		return nfs3.NFS3_OK
	case errors.As(err, &e):
		return e.Status
	}
	return -1
}

// want checks that err carries one of the statuses.
func want(t *testing.T, what string, err error, sts ...nfs3.Nfsstat3) {
	t.Helper()
	got := status(err)
	for _, s := range sts {
		if got == s {
			return
		}
	}
	t.Errorf("%s: %v, want %v", what, err, sts)
}

// faultFS is a file system whose operations fail with the errors set,
// whose writes are unstable, and whose READ and WRITE may be short.
type faultFS struct {
	vfs.FS
	mu    sync.Mutex
	errs  map[string]error
	short int  // bytes a READ or WRITE moves at most, when not 0
	boot  byte // changes the write verifier, as a reboot does
	syncs int  // FILE_SYNC writes
}

func (f *faultFS) set(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs == nil {
		f.errs = map[string]error{}
	}
	f.errs[op] = err
}

func (f *faultFS) setShort(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.short = n
}

func (f *faultFS) reboot() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.boot++
}

func (f *faultFS) fileSyncs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncs
}

func (f *faultFS) err(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.errs[op]
}

func (f *faultFS) cut(p []byte) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.short < 0:
		return p[:0]
	case f.short > 0 && len(p) > f.short:
		return p[:f.short]
	}
	return p
}

func (f *faultFS) Read(ctx context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	if err := f.err("Read"); err != nil {
		return 0, false, err
	}
	return f.FS.Read(ctx, h, f.cut(p), off)
}

func (f *faultFS) ReadDir(ctx context.Context, dir vfs.Handle, cookie uint64, verf [8]byte, n int) ([]vfs.DirEntry, [8]byte, bool, error) {
	if err := f.err("ReadDir"); err != nil {
		return nil, verf, false, err
	}
	return f.FS.ReadDir(ctx, dir, cookie, verf, n)
}

func (f *faultFS) StatFS(ctx context.Context, h vfs.Handle) (*vfs.StatFS, error) {
	if err := f.err("StatFS"); err != nil {
		return nil, err
	}
	return f.FS.StatFS(ctx, h)
}

func (f *faultFS) Commit(ctx context.Context, h vfs.Handle, off, count uint64) error {
	if err := f.err("Commit"); err != nil {
		return err
	}
	return f.FS.Commit(ctx, h, off, count)
}

func (f *faultFS) Write(ctx context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	if err := f.err("Write"); err != nil {
		return 0, 0, err
	}
	f.mu.Lock()
	if how == vfs.FileSync {
		f.syncs++
	}
	f.mu.Unlock()
	n, _, err := f.FS.Write(ctx, h, f.cut(p), off, how)
	return n, vfs.Unstable, err
}

func (f *faultFS) WriteVerifier() [8]byte {
	v := f.FS.WriteVerifier()
	f.mu.Lock()
	defer f.mu.Unlock()
	v[0] += f.boot
	return v
}
