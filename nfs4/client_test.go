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

package nfs4_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

// serve starts an NFSv4 server exporting a memfs at /mem and returns its
// port.
func serve(t *testing.T, srv *nfs4.Server) int {
	t.Helper()
	port, _ := serveTab(t, srv, memTab(), "127.0.0.1:0")
	return port
}

func memTab() *export.Table {
	tab := &export.Table{}
	tab.Add(&export.Export{Path: "/mem", FS: memfs.New(uint32(os.Getuid()), uint32(os.Getgid())), Squash: export.SquashNone})
	return tab
}

// serveTab serves tab at addr and returns the port and a function
// stopping the server, which cleanup also calls.
func serveTab(t *testing.T, srv *nfs4.Server, tab *export.Table, addr string) (int, func()) {
	t.Helper()
	srv.Exports = tab
	s := rpc.NewServer()
	srv.Register(s)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = s.Close()
			<-done
		})
	}
	t.Cleanup(stop)
	return l.Addr().(*net.TCPAddr).Port, stop
}

// target is a server the client tests run against: ours, and the one
// NFS4_TEST_REMOTE names as host:port/export, such as knfsd.
type target struct {
	name   string
	host   string
	port   int
	export string
}

func targets(t *testing.T) []target {
	out := []target{{name: "go-nfs", host: "127.0.0.1", port: serve(t, &nfs4.Server{}), export: "/mem"}}
	if r := os.Getenv("NFS4_TEST_REMOTE"); r != "" {
		hostport, export, _ := strings.Cut(r, "/")
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			t.Fatalf("NFS4_TEST_REMOTE: %v", err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			t.Fatalf("NFS4_TEST_REMOTE: %v", err)
		}
		out = append(out, target{name: "remote", host: host, port: n, export: "/" + export})
	}
	return out
}

// sandbox moves a target into a fresh directory for one test.
func (tg *target) sandbox(t *testing.T) {
	ctx := context.Background()
	f, err := nfs4.Mount(ctx, tg.host, tg.export, &nfs4.Options{Port: tg.port})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close(ctx)
	dir := "go-nfs-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := f.Mkdir(ctx, dir, 0o777); err != nil {
		t.Fatal(err)
	}
	export := tg.export
	t.Cleanup(func() {
		f, err := nfs4.Mount(ctx, tg.host, export, &nfs4.Options{Port: tg.port})
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close(ctx)
		if err := f.RemoveAll(ctx, dir); err != nil {
			t.Error(err)
		}
	})
	tg.export = strings.TrimSuffix(tg.export, "/") + "/" + dir
}

// each runs fn on every target and minor version.
func each(t *testing.T, fn func(t *testing.T, tg target, minor uint32)) {
	for _, tg := range targets(t) {
		for _, m := range minors {
			t.Run(tg.name+"/"+m.name, func(t *testing.T) {
				tg := tg
				tg.sandbox(t)
				fn(t, tg, m.minor)
			})
		}
	}
}

func mount(t *testing.T, tg target, minor uint32) *nfs4.FS {
	t.Helper()
	ctx := context.Background()
	f, err := nfs4.Mount(ctx, tg.host, tg.export, &nfs4.Options{Port: tg.port, Minor: minor})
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

var minors = []struct {
	name  string
	minor uint32
	want  uint32
}{{"4.0", nfs4.MinorV40, 0}, {"4.1", 1, 1}, {"4.2", 0, 2}}

func TestFS(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		{
			ctx := context.Background()
			f := mount(t, tg, minor)
			want := map[uint32]uint32{nfs4.MinorV40: 0, 1: 1, 0: 2}[minor]
			if got := f.Client.Minor(); got != want {
				t.Fatalf("minor %d, want %d", got, want)
			}
			data := bytes.Repeat([]byte("0123456789abcdef"), 300000) // several READs/WRITEs
			if err := f.MkdirAll(ctx, "a/b", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := f.WriteFile(ctx, "a/b/f", data, 0o640); err != nil {
				t.Fatal(err)
			}
			got, err := f.ReadFile(ctx, "a/b/f")
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("ReadFile: %d bytes, %v", len(got), err)
			}
			fi, err := f.Stat(ctx, "a/b/f")
			if err != nil || fi.Size() != int64(len(data)) || fi.Mode().Perm() != 0o640 || fi.IsDir() {
				t.Fatalf("Stat: %+v %v", fi, err)
			}
			if err := f.Symlink(ctx, "b/f", "a/l"); err != nil {
				t.Fatal(err)
			}
			if target, err := f.Readlink(ctx, "a/l"); err != nil || target != "b/f" {
				t.Fatalf("Readlink %q %v", target, err)
			}
			if fi, err := f.Lstat(ctx, "a/l"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				t.Fatalf("Lstat %v %v", fi, err)
			}
			if fi, err := f.Stat(ctx, "a/l"); err != nil || fi.Size() != int64(len(data)) {
				t.Fatalf("Stat through link %v %v", fi, err)
			}
			if err := f.Link(ctx, "a/b/f", "a/h"); err != nil {
				t.Fatal(err)
			}
			if fi, _ := f.Stat(ctx, "a/h"); fi.Sys().(*nfs4.Attr).Nlink != 2 {
				t.Fatalf("nlink %d", fi.Sys().(*nfs4.Attr).Nlink)
			}
			if err := f.Rename(ctx, "a/h", "a/h2"); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Stat(ctx, "a/h"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("renamed: %v", err)
			}
			if err := f.Chmod(ctx, "a/h2", 0o600); err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(ctx, "a/h2", 10); err != nil {
				t.Fatal(err)
			}
			mt := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
			if err := f.Chtimes(ctx, "a/h2", mt, mt); err != nil {
				t.Fatal(err)
			}
			fi, err = f.Stat(ctx, "a/h2")
			if err != nil || fi.Size() != 10 || fi.Mode().Perm() != 0o600 || !fi.ModTime().Equal(mt) {
				t.Fatalf("after setattr: %v %v %v %v", fi.Size(), fi.Mode(), fi.ModTime(), err)
			}
			if err := f.Chown(ctx, "a/h2", os.Getuid(), os.Getgid()); err != nil {
				t.Fatal(err)
			}
			if err := fstest.TestFS(f.IOFS(ctx), "a/b/f", "a/l"); err != nil {
				t.Fatal(err)
			}
			if err := f.Mknod(ctx, "a/fifo", fs.ModeNamedPipe|0o644, 0, 0); err != nil {
				t.Fatal(err)
			}
			ents, err := f.ReadDir(ctx, "a")
			if err != nil || len(ents) != 4 {
				t.Fatalf("ReadDir: %d %v", len(ents), err)
			}
			if fi, err := f.Stat(ctx, "a/fifo"); err != nil || fi.Mode()&fs.ModeNamedPipe == 0 {
				t.Fatalf("fifo %v %v", fi, err)
			}
			if err := f.Remove(ctx, "a"); !errors.Is(err, syscall.ENOTEMPTY) {
				t.Fatalf("Remove non-empty: %v", err)
			}
			if _, err := f.OpenFile(ctx, "a/b/f", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("O_EXCL on existing: %v", err)
			}
			if s, err := f.FsStat(ctx); err != nil || s.TotalBytes == 0 {
				t.Fatalf("FsStat %+v %v", s, err)
			}
			if err := f.RemoveAll(ctx, "a"); err != nil {
				t.Fatal(err)
			}
			if ents, err := f.ReadDir(ctx, ""); err != nil || len(ents) != 0 {
				t.Fatalf("root after RemoveAll: %d %v", len(ents), err)
			}
		}
	})
}

func TestFileIO(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		{
			ctx := context.Background()
			f := mount(t, tg, minor)
			file, err := f.OpenFile(ctx, "x", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(file, "hello "); err != nil {
				t.Fatal(err)
			}
			if _, err := file.WriteAt([]byte("world"), 6); err != nil {
				t.Fatal(err)
			}
			if off, err := file.Seek(0, io.SeekStart); err != nil || off != 0 {
				t.Fatal(off, err)
			}
			b, err := io.ReadAll(file)
			if err != nil || string(b) != "hello world" {
				t.Fatalf("%q %v", b, err)
			}
			if err := file.Truncate(5); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); !errors.Is(err, fs.ErrClosed) {
				t.Fatalf("second Close: %v", err)
			}
			app, err := f.OpenFile(ctx, "x", os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.Write([]byte("!")); err != nil {
				t.Fatal(err)
			}
			if err := app.Close(); err != nil {
				t.Fatal(err)
			}
			if b, _ := f.ReadFile(ctx, "x"); string(b) != "hello!" {
				t.Fatalf("after append %q", b)
			}
			ro, err := f.Open(ctx, "x")
			if err != nil {
				t.Fatal(err)
			}
			defer ro.Close()
			if _, err := ro.Write([]byte("no")); !errors.Is(err, syscall.EBADF) {
				t.Fatalf("write on read-only: %v", err)
			}
		}
	})
}

func second[T any](_ T, err error) error { return err }

// TestExclusiveCreateTimes checks that a file created exclusively does not
// keep the verifier, which servers store in the times.
func TestExclusiveCreateTimes(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		ctx := context.Background()
		f := mount(t, tg, minor)
		file, err := f.OpenFile(ctx, "excl", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		fi, err := f.Stat(ctx, "excl")
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(fi.ModTime()).Abs(); d > time.Hour || fi.Mode() != 0o640 {
			t.Errorf("mtime %v, mode %v", fi.ModTime(), fi.Mode())
		}
	})
}

// TestAt exercises the calls on a name in a directory handle, which
// keep working on that directory whatever happens to its path.
func TestAt(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		ctx := context.Background()
		f := mount(t, tg, minor)
		dir, err := f.MkdirAt(ctx, f.Root(), "dir", 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.MkdirAt(ctx, f.Root(), "dir", 0o755); !errors.Is(err, fs.ErrExist) {
			t.Errorf("MkdirAt existing: %v", err)
		}

		file, err := f.OpenAt(ctx, dir, "f", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("content")); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(ctx, "f", "dir/l"); err != nil {
			t.Fatal(err)
		}

		// The directory moves and a symlink to another takes its name.
		if err := f.Rename(ctx, "dir", "moved"); err != nil {
			t.Fatal(err)
		}
		if err := f.Mkdir(ctx, "other", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(ctx, "other", "dir"); err != nil {
			t.Fatal(err)
		}

		fi, err := f.LookupAt(ctx, dir, "f")
		if err != nil || fi.Name() != "f" || fi.Size() != int64(len("content")) {
			t.Errorf("LookupAt f: %v %v", fi, err)
		}
		if fi, err := f.LookupAt(ctx, dir, "l"); err != nil || fi.Mode().Type() != fs.ModeSymlink {
			t.Errorf("LookupAt l: %v %v", fi, err)
		}
		file, err = f.OpenAt(ctx, dir, "f", os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(file)
		if err != nil || string(got) != "content" {
			t.Errorf("read %q %v", got, err)
		}
		file.Close()
		file, err = f.OpenAt(ctx, dir, "f", os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			t.Fatal(err)
		}
		file.Close()
		if fi, err := f.Stat(ctx, "moved/f"); err != nil || fi.Size() != 0 {
			t.Errorf("truncated: %v %v", fi, err)
		}

		entries, err := f.ReadDirAt(ctx, dir)
		if err != nil || len(entries) != 2 {
			t.Errorf("ReadDirAt: %v %v", entries, err)
		}
		if entries, err := f.ReadDir(ctx, "other"); err != nil || len(entries) != 0 {
			t.Errorf("other: %v %v", entries, err)
		}

		tests := []struct {
			name string
			err  error
			want error
		}{
			{"lookupat missing", second(f.LookupAt(ctx, dir, "nope")), fs.ErrNotExist},
			{"mkdirat below a file", second(f.MkdirAt(ctx, fi.Handle, "x", 0o755)), syscall.ENOTDIR},
			{"openat a symlink", second(f.OpenAt(ctx, dir, "l", os.O_RDONLY, 0)), syscall.ELOOP},
			{"openat creating at a symlink", second(f.OpenAt(ctx, dir, "l", os.O_WRONLY|os.O_CREATE, 0o600)), syscall.ELOOP},
			{"openat a directory for writing", second(f.OpenAt(ctx, f.Root(), "other", os.O_WRONLY, 0)), syscall.EISDIR},
			{"openat missing", second(f.OpenAt(ctx, dir, "nope", os.O_RDONLY, 0)), fs.ErrNotExist},
			{"openat existing exclusively", second(f.OpenAt(ctx, dir, "f", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)), fs.ErrExist},
			{"readdirat a file", second(f.ReadDirAt(ctx, fi.Handle)), syscall.ENOTDIR},
		}
		for _, tt := range tests {
			var pe *fs.PathError
			if !errors.Is(tt.err, tt.want) || !errors.As(tt.err, &pe) {
				t.Errorf("%s: %v, want %v", tt.name, tt.err, tt.want)
			}
		}
	})
}

func TestUnstable(t *testing.T) {
	ctx := context.Background()
	port := serve(t, &nfs4.Server{})
	f, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: port, Unstable: true, WriteSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close(ctx)
	data := bytes.Repeat([]byte{7}, 100000)
	if err := f.WriteFile(ctx, "u", data, 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadFile(ctx, "u"); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("%d %v", len(b), err)
	}
}

func TestLocks(t *testing.T) {
	each(t, func(t *testing.T, tg target, minor uint32) {
		{
			ctx := context.Background()
			a, b := mount(t, tg, minor), mount(t, tg, minor)
			if err := a.WriteFile(ctx, "l", []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			fa, err := a.OpenFile(ctx, "l", os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer fa.Close()
			fb, err := b.OpenFile(ctx, "l", os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer fb.Close()
			if err := fa.Lock(ctx, 0, 10, true, false); err != nil {
				t.Fatal(err)
			}
			err = fb.Lock(ctx, 5, 1, false, false)
			var lc *nfs4.LockConflict
			if !errors.As(err, &lc) || !errors.Is(err, nfs4.ErrLocked) || lc.Offset != 0 || lc.Length != 10 || !lc.Write {
				t.Fatalf("conflicting lock: %v", err)
			}
			if c, err := fb.TestLock(ctx, 0, 0, false); err != nil || c == nil {
				t.Fatalf("TestLock %v %v", c, err)
			}
			if c, err := fb.TestLock(ctx, 20, 1, true); err != nil || c != nil {
				t.Fatalf("TestLock free range %v %v", c, err)
			}
			if err := fb.Lock(ctx, 20, 1, true, false); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- fb.Lock(ctx, 0, 1, true, true) }()
			if err := fa.Unlock(ctx, 0, 10); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("waiting lock: %v", err)
			}
			cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			defer cancel()
			if err := fa.Lock(cctx, 0, 1, true, true); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waiting lock past deadline: %v", err)
			}
			// Closing releases b's locks for a.
			if err := fb.Close(); err != nil {
				t.Fatal(err)
			}
			if err := fa.Lock(ctx, 0, 0, true, false); err != nil {
				t.Fatalf("after close: %v", err)
			}
		}
	})
}

func TestV42(t *testing.T) {
	for _, tg := range targets(t) {
		t.Run(tg.name, func(t *testing.T) {
			tg.sandbox(t)
			testV42(t, mount(t, tg, 0))
		})
	}
}

func testV42(t *testing.T, f *nfs4.FS) {
	ctx := context.Background()
	if err := f.WriteFile(ctx, "s", bytes.Repeat([]byte{1}, 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenFile(ctx, "s", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := file.Allocate(8192, 4096); err != nil {
		t.Fatal(err)
	}
	if err := file.Deallocate(0, 4096); err != nil {
		t.Fatal(err)
	}
	if off, err := file.SeekData(0); err != nil || off != 4096 {
		t.Fatalf("SeekData %d %v", off, err)
	}
	if off, err := file.SeekHole(0); err != nil || off != 0 {
		t.Fatalf("SeekHole %d %v", off, err)
	}
	// Servers may return holes as zeroed data.
	segs, _, err := file.ReadPlus(0, 8192)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 8192)
	for _, sg := range segs {
		if sg.Data != nil {
			copy(got[sg.Offset:], sg.Data)
		}
	}
	if want := append(make([]byte, 4096), bytes.Repeat([]byte{1}, 4096)...); !bytes.Equal(got, want) {
		t.Fatalf("ReadPlus contents differ: %d segments", len(segs))
	}
	dst, err := f.Create(ctx, "d")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if n, err := f.CopyRange(ctx, file, 4096, dst, 0, 4096); err != nil || n != 4096 {
		t.Fatalf("CopyRange %d %v", n, err)
	}
	if err := f.Clone(ctx, file, 0, dst, 4096, 4096); err != nil && nfs4.StatusOf(err) != nfs4.NFS4ERR_NOTSUPP {
		t.Fatalf("Clone %v", err)
	}
	if err := f.SetXattr(ctx, "s", "k", []byte("v"), nfs4.XattrCreate); err != nil {
		t.Fatal(err)
	}
	if err := f.SetXattr(ctx, "s", "k", []byte("v"), nfs4.XattrCreate); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("SetXattr create twice: %v", err)
	}
	if v, err := f.GetXattr(ctx, "s", "k"); err != nil || string(v) != "v" {
		t.Fatalf("GetXattr %q %v", v, err)
	}
	if names, err := f.ListXattrs(ctx, "s"); err != nil || len(names) != 1 || names[0] != "k" {
		t.Fatalf("ListXattrs %v %v", names, err)
	}
	if err := f.RemoveXattr(ctx, "s", "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.GetXattr(ctx, "s", "k"); !errors.Is(err, syscall.ENODATA) {
		t.Fatalf("GetXattr removed: %v", err)
	}
}

func TestMinorFallback(t *testing.T) {
	f := mount(t, target{host: "127.0.0.1", port: serve(t, &nfs4.Server{MinorVersions: []uint32{0}}), export: "/mem"}, 0)
	if f.Client.Minor() != 0 {
		t.Fatalf("minor %d", f.Client.Minor())
	}
}

func TestMountMissing(t *testing.T) {
	ctx := context.Background()
	port := serve(t, &nfs4.Server{})
	if _, err := nfs4.Mount(ctx, "127.0.0.1", "/nope", &nfs4.Options{Port: port}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%v", err)
	}
	if _, err := nfs4.Mount(ctx, "127.0.0.1", "/", &nfs4.Options{Port: 1}); err == nil {
		t.Fatal("dial to a closed port")
	}
}

// TestServerReboot restarts the server under open files: the client
// recovers its client ID or session and reopens the files.
func TestServerReboot(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			ctx := context.Background()
			tab := memTab()
			port, stop := serveTab(t, &nfs4.Server{}, tab, "127.0.0.1:0")
			f := mount(t, target{host: "127.0.0.1", port: port, export: "/mem"}, m.minor)
			file, err := f.Create(ctx, "f")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if _, err := file.Write([]byte("before")); err != nil {
				t.Fatal(err)
			}
			stop()
			serveTab(t, &nfs4.Server{}, tab, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if _, err := file.WriteAt([]byte("after!"), 0); err != nil {
				t.Fatalf("write after reboot: %v", err)
			}
			if b, err := f.ReadFile(ctx, "f"); err != nil || string(b) != "after!" {
				t.Fatalf("read after reboot: %q %v", b, err)
			}
		})
	}
}

// TestErrors runs every path operation on a missing name.
func TestErrors(t *testing.T) {
	ctx := context.Background()
	f := mount(t, target{host: "127.0.0.1", port: serve(t, &nfs4.Server{}), export: "/mem"}, 0)
	if err := f.WriteFile(ctx, "file", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ops := map[string]func(name string) error{
		"Lookup":      func(n string) error { _, err := f.Lookup(ctx, n); return err },
		"Stat":        func(n string) error { _, err := f.Stat(ctx, n); return err },
		"Lstat":       func(n string) error { _, err := f.Lstat(ctx, n); return err },
		"Mkdir":       func(n string) error { return f.Mkdir(ctx, n+"/x", 0o755) },
		"Symlink":     func(n string) error { return f.Symlink(ctx, "t", n+"/x") },
		"Mknod":       func(n string) error { return f.Mknod(ctx, n+"/x", fs.ModeNamedPipe, 0, 0) },
		"Readlink":    func(n string) error { _, err := f.Readlink(ctx, n); return err },
		"Remove":      func(n string) error { return f.Remove(ctx, n) },
		"RenameFrom":  func(n string) error { return f.Rename(ctx, n, "y") },
		"RenameTo":    func(n string) error { return f.Rename(ctx, "file", n+"/y") },
		"LinkFrom":    func(n string) error { return f.Link(ctx, n, "y") },
		"LinkTo":      func(n string) error { return f.Link(ctx, "file", n+"/y") },
		"Chmod":       func(n string) error { return f.Chmod(ctx, n, 0o600) },
		"Chown":       func(n string) error { return f.Chown(ctx, n, -1, -1) },
		"Lchown":      func(n string) error { return f.Lchown(ctx, n, -1, -1) },
		"Chtimes":     func(n string) error { return f.Chtimes(ctx, n, time.Time{}, time.Time{}) },
		"Truncate":    func(n string) error { return f.Truncate(ctx, n, 0) },
		"ReadDir":     func(n string) error { _, err := f.ReadDir(ctx, n); return err },
		"ReadFile":    func(n string) error { _, err := f.ReadFile(ctx, n); return err },
		"WriteFile":   func(n string) error { return f.WriteFile(ctx, n+"/x", nil, 0o644) },
		"Open":        func(n string) error { _, err := f.Open(ctx, n); return err },
		"Create":      func(n string) error { _, err := f.Create(ctx, n+"/x"); return err },
		"GetXattr":    func(n string) error { _, err := f.GetXattr(ctx, n, "a"); return err },
		"SetXattr":    func(n string) error { return f.SetXattr(ctx, n, "a", nil, nfs4.XattrEither) },
		"ListXattrs":  func(n string) error { _, err := f.ListXattrs(ctx, n); return err },
		"RemoveXattr": func(n string) error { return f.RemoveXattr(ctx, n, "a") },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			err := op("missing")
			var pe *fs.PathError
			if !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &pe) {
				t.Fatalf("got %v", err)
			}
		})
	}
	notDir := map[string]error{
		"ReadDir":        func() error { _, err := f.ReadDir(ctx, "file"); return err }(),
		"Mkdir":          f.Mkdir(ctx, "file/x", 0o755),
		"MkdirAll":       f.MkdirAll(ctx, "file", 0o755),
		"MkdirAll below": f.MkdirAll(ctx, "file/x", 0o755),
	}
	for name, err := range notDir {
		if !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("%s under a file: %v", name, err)
		}
	}
	if err := f.Truncate(ctx, "file", -1); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("negative Truncate: %v", err)
	}
	if err := f.Mknod(ctx, "dev", 0, 0, 0); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("Mknod of a regular file: %v", err)
	}
	if err := f.Remove(ctx, "/"); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("Remove of the root: %v", err)
	}
	if err := f.RemoveAll(ctx, "missing"); err != nil {
		t.Errorf("RemoveAll of a missing name: %v", err)
	}
	if _, err := f.OpenFile(ctx, "", os.O_WRONLY, 0); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("open the root for writing: %v", err)
	}
	if err := f.Symlink(ctx, "loop2", "loop1"); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink(ctx, "loop1", "loop2"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(ctx, "loop1"); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("symlink loop: %v", err)
	}
}

func TestErrno(t *testing.T) {
	for st, want := range map[nfs4.Nfsstat4]syscall.Errno{
		nfs4.NFS4ERR_PERM: syscall.EPERM, nfs4.NFS4ERR_NOENT: syscall.ENOENT, nfs4.NFS4ERR_IO: syscall.EIO,
		nfs4.NFS4ERR_NXIO: syscall.ENXIO, nfs4.NFS4ERR_ACCESS: syscall.EACCES, nfs4.NFS4ERR_WRONGSEC: syscall.EACCES,
		nfs4.NFS4ERR_EXIST: syscall.EEXIST, nfs4.NFS4ERR_XDEV: syscall.EXDEV, nfs4.NFS4ERR_NOTDIR: syscall.ENOTDIR,
		nfs4.NFS4ERR_ISDIR: syscall.EISDIR, nfs4.NFS4ERR_INVAL: syscall.EINVAL, nfs4.NFS4ERR_BADNAME: syscall.EINVAL,
		nfs4.NFS4ERR_BADCHAR: syscall.EINVAL, nfs4.NFS4ERR_BADTYPE: syscall.EINVAL, nfs4.NFS4ERR_WRONG_TYPE: syscall.EINVAL,
		nfs4.NFS4ERR_FBIG: syscall.EFBIG, nfs4.NFS4ERR_NOSPC: syscall.ENOSPC, nfs4.NFS4ERR_ROFS: syscall.EROFS,
		nfs4.NFS4ERR_MLINK: syscall.EMLINK, nfs4.NFS4ERR_NAMETOOLONG: syscall.ENAMETOOLONG, nfs4.NFS4ERR_NOTEMPTY: syscall.ENOTEMPTY,
		nfs4.NFS4ERR_DQUOT: syscall.EDQUOT, nfs4.NFS4ERR_STALE: syscall.ESTALE, nfs4.NFS4ERR_FHEXPIRED: syscall.ESTALE,
		nfs4.NFS4ERR_NOTSUPP: syscall.EOPNOTSUPP, nfs4.NFS4ERR_ATTRNOTSUPP: syscall.EOPNOTSUPP, nfs4.NFS4ERR_SYMLINK: syscall.ELOOP,
		nfs4.NFS4ERR_DENIED: syscall.EAGAIN, nfs4.NFS4ERR_LOCKED: syscall.EAGAIN, nfs4.NFS4ERR_SHARE_DENIED: syscall.EAGAIN,
		nfs4.NFS4ERR_NOXATTR: syscall.ENODATA, nfs4.NFS4ERR_XATTR2BIG: syscall.E2BIG, nfs4.NFS4ERR_DELAY: syscall.EAGAIN,
		nfs4.NFS4ERR_GRACE: syscall.EAGAIN, nfs4.NFS4ERR_OPENMODE: syscall.EBADF, nfs4.NFS4ERR_BADXDR: 0,
	} {
		if got := st.Errno(); got != want {
			t.Errorf("%v: %v, want %v", st, got, want)
		}
		err := error(&nfs4.Error{Op: nfs4.OP_LOOKUP, Status: st})
		if want != 0 && !errors.Is(err, want) {
			t.Errorf("%v is not %v", st, want)
		}
		if err.Error() == "" {
			t.Error("empty message")
		}
	}
	err := error(&nfs4.Error{Op: nfs4.OP_LOOKUP, Status: nfs4.NFS4ERR_BADXDR})
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EIO) {
		t.Error("BADXDR maps to an errno")
	}
	if !errors.Is(&nfs4.Error{Status: nfs4.NFS4ERR_ACCESS}, fs.ErrPermission) || !errors.Is(&nfs4.Error{Status: nfs4.NFS4ERR_NOTEMPTY}, fs.ErrExist) {
		t.Error("io/fs errors")
	}
	if errors.Is(&nfs4.Error{Status: nfs4.NFS4ERR_IO}, fs.ErrClosed) {
		t.Error("EIO is ErrClosed")
	}
	if nfs4.StatusOf(errors.New("x")) != nfs4.NFS4_OK {
		t.Error("StatusOf a foreign error")
	}
}
