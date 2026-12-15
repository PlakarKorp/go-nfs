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

package nfs2_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs2"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/vfs/osfs"
)

// otherUID and otherGID are an identity other than root.
const (
	otherUID = 4242
	otherGID = 4242
)

func as(uid, gid uint32) *rpc.AuthSys {
	return &rpc.AuthSys{MachineName: "go-nfs-test", UID: uid, GID: gid}
}

var (
	rootAuth = as(0, 0)
	bg       = context.Background()
)

func memFS() *memfs.FS { return memfs.New(uint32(os.Getuid()), uint32(os.Getgid())) }

func addExport(t *testing.T, tab *export.Table, e *export.Export) {
	t.Helper()
	if err := tab.Add(e); err != nil {
		t.Fatal(err)
	}
}

// serve serves MOUNT, NFS2 and a port mapper for tab over TCP and UDP
// on one port, with a reply cache, until the test ends.
func serve(t *testing.T, tab *export.Table) int { return serveNFS(t, tab, true) }

// listenPair listens on TCP and UDP on one port, picking another when the
// TCP port the system chose is taken for UDP.
func listenPair(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	for try := 1; ; try++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		if err == nil {
			return l, pc
		}
		_ = l.Close()
		if try == 10 {
			t.Fatal(err)
		}
	}
}

// serveNFS is serve, without NFS2 when nfs is false.
func serveNFS(t *testing.T, tab *export.Table, nfs bool) int {
	t.Helper()
	s := rpc.NewServer()
	s.SetReplyCache(rpc.NewReplyCache(64))
	(&mount.Server{Exports: tab}).Register(s)
	if nfs {
		(&nfs2.Server{Exports: tab}).Register(s)
	}
	reg := &rpcbind.Registry{}
	reg.Register(s)
	l, pc := listenPair(t)
	port := l.Addr().(*net.TCPAddr).Port
	for _, pv := range s.Programs() {
		for _, n := range []string{"tcp", "udp"} {
			reg.Add(rpcbind.Rpcb{RProg: pv[0], RVers: pv[1], RNetid: n, RAddr: fmt.Sprintf("127.0.0.1.%d.%d", port>>8, port&0xff)})
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = s.Serve(l) }()
	go func() { defer wg.Done(); _ = s.ServePacket(pc) }()
	t.Cleanup(func() {
		_ = l.Close()
		_ = pc.Close()
		_ = s.Close() // may report connections the clients closed first
		wg.Wait()
	})
	return port
}

// target is a server the tests run against: ours on memfs and osfs,
// and the one NFS2_TEST_REMOTE names as host:nfsport:mountport/export,
// such as knfsd.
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
	p := serve(t, tab)
	return target{name: "memfs", host: "127.0.0.1", nfsPort: p, mountPort: p, export: "/mem"}
}

func targets(t *testing.T) []target {
	tab := &export.Table{}
	out := []target{local(t, tab)}
	o, err := osfs.New(t.TempDir(), &osfs.Options{NoChown: os.Getuid() != 0})
	if err != nil {
		t.Fatal(err)
	}
	addExport(t, tab, &export.Export{Path: "/os", FS: o, Squash: export.SquashNone})
	out = append(out, target{name: "osfs", host: out[0].host, nfsPort: out[0].nfsPort, mountPort: out[0].mountPort, export: "/os"})
	r := os.Getenv("NFS2_TEST_REMOTE")
	if r == "" {
		return out
	}
	hostports, exp, _ := strings.Cut(r, "/")
	host, ports, ok := strings.Cut(hostports, ":")
	nport, mport, ok2 := strings.Cut(ports, ":")
	n, err1 := strconv.Atoi(nport)
	m, err2 := strconv.Atoi(mport)
	if !ok || !ok2 || err1 != nil || err2 != nil {
		t.Fatalf("NFS2_TEST_REMOTE %q: want host:nfsport:mountport/export", r)
	}
	return append(out, target{name: "remote", host: host, nfsPort: n, mountPort: m, export: "/" + exp, remote: true})
}

func (tg target) opts(network string, auth rpc.ClientAuth) *nfs2.Options {
	return &nfs2.Options{Network: network, Auth: auth, NFSPort: tg.nfsPort, MountPort: tg.mountPort}
}

// sandbox moves a target into a fresh directory, writable by everyone,
// for one test.
func (tg *target) sandbox(t *testing.T) {
	t.Helper()
	f, err := nfs2.Mount(bg, tg.host, tg.export, tg.opts("tcp", rootAuth))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close(bg)
	dir := "go-nfs-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := f.Mkdir(bg, dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(bg, dir, 0o777); err != nil {
		t.Fatal(err)
	}
	exp := tg.export
	t.Cleanup(func() {
		f, err := nfs2.Mount(bg, tg.host, exp, tg.opts("tcp", rootAuth))
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close(bg)
		if err := f.RemoveAll(bg, dir); err != nil {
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

func mountAs(t *testing.T, tg target, opts *nfs2.Options) *nfs2.FS {
	t.Helper()
	f, err := nfs2.Mount(bg, tg.host, tg.export, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(bg); err != nil {
			t.Error(err)
		}
	})
	return f
}

// wire makes raw NFS2 calls on a target.
type wire struct {
	*nfs2.Client
	t    *testing.T
	root nfs2.Fhandle
}

func dialRPC(t *testing.T, network, host string, port int, auth rpc.ClientAuth) *rpc.Client {
	t.Helper()
	c, err := rpc.Dial(bg, network, net.JoinHostPort(host, strconv.Itoa(port)), &rpc.DialOptions{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// mnt1 returns the version 1 root handle of an export.
func mnt1(t *testing.T, network, host string, port int, path string) nfs2.Fhandle {
	t.Helper()
	var res mount.Fhstatus
	p := mount.Dirpath(path)
	if err := dialRPC(t, network, host, port, rootAuth).Call(bg, mount.MOUNT_PROGRAM, mount.MOUNT_V1, mount.MOUNTPROC_MNT, &p, &res); err != nil {
		t.Fatal(err)
	}
	if res.FhsStatus != 0 {
		t.Fatalf("mount %s: status %d", path, res.FhsStatus)
	}
	return nfs2.Fhandle(res.FhsFhandle)
}

func (tg target) wire(t *testing.T, network string, auth rpc.ClientAuth) *wire {
	t.Helper()
	root := mnt1(t, network, tg.host, tg.mountPort, tg.export)
	return &wire{Client: &nfs2.Client{RPC: dialRPC(t, network, tg.host, tg.nfsPort, auth)}, t: t, root: root}
}

// as returns a wire to the same directory with another identity.
func (w *wire) as(tg target, auth rpc.ClientAuth) *wire {
	w2 := tg.wire(w.t, "tcp", auth)
	w2.root = w.root
	return w2
}

func setMode(mode uint32) nfs2.Sattr {
	a := nfs2.KeepAttr()
	a.Mode = mode
	return a
}

func (w *wire) mkdir(dir nfs2.Fhandle, name string, mode uint32) nfs2.Fhandle {
	w.t.Helper()
	res, err := w.Mkdir(bg, dir, name, setMode(mode))
	if err != nil {
		w.t.Fatalf("mkdir %s: %v", name, err)
	}
	return res.File
}

func (w *wire) create(dir nfs2.Fhandle, name string, mode uint32, data string) nfs2.Fhandle {
	w.t.Helper()
	res, err := w.Create(bg, dir, name, setMode(mode))
	if err != nil {
		w.t.Fatalf("create %s: %v", name, err)
	}
	if data != "" {
		if _, err := w.Write(bg, res.File, 0, []byte(data)); err != nil {
			w.t.Fatalf("write %s: %v", name, err)
		}
	}
	return res.File
}

func (w *wire) attr(h nfs2.Fhandle) *nfs2.Fattr {
	w.t.Helper()
	a, err := w.GetAttr(bg, h)
	if err != nil {
		w.t.Fatalf("getattr: %v", err)
	}
	return a
}

// status returns the NFS2 status of a call's error, NFS_OK for none.
func status(err error) nfs2.Nfsstat {
	var e *nfs2.Error
	switch {
	case err == nil:
		return nfs2.NFS_OK
	case errors.As(err, &e):
		return e.Status
	}
	return -1
}

// want checks that err carries one of the statuses.
func want(t *testing.T, what string, err error, sts ...nfs2.Nfsstat) {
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
// whose writes may be short or unstable, and whose LOOKUP may hand out
// handles longer than its root's.
type faultFS struct {
	vfs.FS
	mu       sync.Mutex
	errs     map[string]error
	skip     map[string]int // calls that succeed before errs applies
	short    int            // bytes a WRITE moves at most, -1 for none
	unstable bool
	long     bool
	commits  int
}

func (f *faultFS) set(op string, skip int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs == nil {
		f.errs, f.skip = map[string]error{}, map[string]int{}
	}
	f.errs[op], f.skip[op] = err, skip
}

func (f *faultFS) err(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.skip[op] > 0 {
		f.skip[op]--
		return nil
	}
	return f.errs[op]
}

func (f *faultFS) GetAttr(ctx context.Context, h vfs.Handle) (*vfs.Attr, error) {
	if err := f.err("GetAttr"); err != nil {
		return nil, err
	}
	return f.FS.GetAttr(ctx, h)
}

func (f *faultFS) Lookup(ctx context.Context, dir vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	h, a, err := f.FS.Lookup(ctx, dir, name)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.long {
		h = append(h, 0)
	}
	return h, a, err
}

func (f *faultFS) Read(ctx context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	if err := f.err("Read"); err != nil {
		return 0, false, err
	}
	return f.FS.Read(ctx, h, p, off)
}

func (f *faultFS) Write(ctx context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	if err := f.err("Write"); err != nil {
		return 0, 0, err
	}
	f.mu.Lock()
	short, unstable := f.short, f.unstable
	f.mu.Unlock()
	switch {
	case short < 0:
		return 0, how, nil
	case short > 0 && len(p) > short:
		p = p[:short]
	}
	n, got, err := f.FS.Write(ctx, h, p, off, how)
	if unstable {
		got = vfs.Unstable
	}
	return n, got, err
}

func (f *faultFS) Commit(ctx context.Context, h vfs.Handle, off, count uint64) error {
	if err := f.err("Commit"); err != nil {
		return err
	}
	f.mu.Lock()
	f.commits++
	f.mu.Unlock()
	return f.FS.Commit(ctx, h, off, count)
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

func (f *faultFS) Readlink(ctx context.Context, h vfs.Handle) (string, error) {
	if err := f.err("Readlink"); err != nil {
		return "", err
	}
	return f.FS.Readlink(ctx, h)
}
