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
	"io"
	"io/fs"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs2"
	"github.com/PlakarKorp/go-nfs/xdr"
)

func TestStatus(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want nfs2.Nfsstat
	}{
		{nil, nfs2.NFS_OK},
		{syscall.ENOENT, nfs2.NFSERR_NOENT},
		{syscall.ESTALE, nfs2.NFSERR_STALE},
		{syscall.EXDEV, nfs2.NFSERR_ACCES},
		{syscall.EMLINK, nfs2.NFSERR_IO},
		{syscall.EOPNOTSUPP, nfs2.NFSERR_IO},
		{syscall.EAGAIN, nfs2.NFSERR_IO},
		{errors.New("other"), nfs2.NFSERR_IO},
	} {
		if got := nfs2.StatusOf(tt.err); got != tt.want {
			t.Errorf("StatusOf(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
	for _, tt := range []struct {
		st   nfs2.Nfsstat
		want syscall.Errno
	}{
		{nfs2.NFSERR_NOENT, syscall.ENOENT},
		{nfs2.NFSERR_FBIG, syscall.EFBIG},
		{nfs2.NFSERR_WFLUSH, syscall.EIO},
	} {
		if got := tt.st.Errno(); got != tt.want {
			t.Errorf("%v.Errno() = %v", tt.st, got)
		}
	}
	e := &nfs2.Error{Op: "LOOKUP", Status: nfs2.NFSERR_NOENT}
	if e.Error() != "nfs2 LOOKUP: NFSERR_NOENT" || !errors.Is(e, fs.ErrNotExist) || !errors.Is(e, syscall.ENOENT) || errors.Is(e, fs.ErrExist) {
		t.Errorf("%v", e)
	}
}

// closedPort returns a TCP port nothing listens on.
func closedPort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

// TestMount mounts through the port mapper, and fails to.
func TestMount(t *testing.T) {
	tab := &export.Table{}
	tg := local(t, tab)
	for _, network := range []string{"tcp", "udp"} {
		f, err := nfs2.Mount(bg, tg.host, tg.export, &nfs2.Options{Network: network, RpcbindPort: tg.nfsPort})
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if fi, err := f.Stat(bg, "."); err != nil || !fi.IsDir() {
			t.Errorf("%s: stat %v %v", network, fi, err)
		}
		if err := f.Close(bg); err != nil {
			t.Errorf("%s: close %v", network, err)
		}
		if err := f.Close(bg); err == nil {
			t.Errorf("%s: second close", network)
		}
	}
	// The default port mapper, which may or may not answer.
	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	if f, err := nfs2.Mount(ctx, tg.host, "/nope", &nfs2.Options{}); err == nil {
		f.Close(bg)
	}
	bare := serveNFS(t, &export.Table{}, false)
	addExport(t, tab, &export.Export{Path: "/empty", FS: memFS()})
	closed := closedPort(t)
	for _, tt := range []struct {
		name, export string
		opts         nfs2.Options
	}{
		{"no port mapper", tg.export, nfs2.Options{RpcbindPort: closed}},
		{"no mountd", tg.export, nfs2.Options{MountPort: closed}},
		{"no export", "/nope", nfs2.Options{RpcbindPort: tg.nfsPort}},
		{"no NFS2 registered", "/", nfs2.Options{RpcbindPort: bare}},
		{"no nfsd", tg.export, nfs2.Options{MountPort: tg.mountPort, NFSPort: closed}},
	} {
		if tt.name == "no NFS2 registered" {
			tt.opts.MountPort = tg.mountPort
			tt.export = tg.export
		}
		if f, err := nfs2.Mount(bg, tg.host, tt.export, &tt.opts); err == nil {
			f.Close(bg)
			t.Errorf("%s: mounted", tt.name)
		}
	}
}

// fault serves a faultFS and mounts it.
func fault(t *testing.T) (*faultFS, *nfs2.FS, *wire) {
	t.Helper()
	tab := &export.Table{}
	ffs := &faultFS{FS: memFS()}
	addExport(t, tab, &export.Export{Path: "/fault", FS: ffs, Squash: export.SquashNone})
	tg := local(t, tab)
	tg.export = "/fault"
	return ffs, mountAs(t, tg, tg.opts("tcp", rootAuth)), tg.wire(t, "tcp", rootAuth)
}

// TestFaults checks what file system failures become.
func TestFaults(t *testing.T) {
	boom := syscall.EIO
	for _, tt := range []struct {
		name  string
		setup func(f *faultFS)
		fn    func(ffs *faultFS, f *nfs2.FS, w *wire) error
		want  error
	}{
		{"read", func(f *faultFS) { f.set("Read", 0, boom) },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { _, err := f.ReadFile(bg, "f"); return err }, boom},
		{"attributes after read", nil,
			func(ffs *faultFS, _ *nfs2.FS, w *wire) error {
				l, err := w.Lookup(bg, w.root, "f")
				if err != nil {
					return err
				}
				ffs.set("GetAttr", 1, syscall.ESTALE)
				_, err = w.Read(bg, l.File, 0, 1)
				return err
			}, syscall.ESTALE},
		{"write", func(f *faultFS) { f.set("Write", 0, boom) },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { return f.WriteFile(bg, "f", []byte("x"), 0o644) }, boom},
		{"write nothing", func(f *faultFS) { f.short = -1 },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { return f.WriteFile(bg, "f", []byte("x"), 0o644) }, boom},
		{"short writes", func(f *faultFS) { f.short = 3 },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { return f.WriteFile(bg, "f", []byte("0123456789"), 0o644) }, nil},
		{"unstable writes", func(f *faultFS) { f.unstable = true },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { return f.WriteFile(bg, "f", []byte("0123456789"), 0o644) }, nil},
		{"commit", func(f *faultFS) { f.unstable = true; f.set("Commit", 0, boom) },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { return f.WriteFile(bg, "f", []byte("x"), 0o644) }, boom},
		{"readdir", func(f *faultFS) { f.set("ReadDir", 0, boom) },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { _, err := f.ReadDir(bg, "."); return err }, boom},
		{"statfs", func(f *faultFS) { f.set("StatFS", 0, boom) },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { _, err := f.FsStat(bg); return err }, boom},
		{"readlink while resolving", func(f *faultFS) { f.set("Readlink", 0, boom) },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { _, err := f.Stat(bg, "l"); return err }, boom},
		{"handles longer than the root's", func(f *faultFS) { f.long = true },
			func(_ *faultFS, f *nfs2.FS, _ *wire) error { _, err := f.Stat(bg, "f"); return err }, boom},
		{"read a fifo", nil,
			func(_ *faultFS, _ *nfs2.FS, w *wire) error {
				l, err := w.Lookup(bg, w.root, "fifo")
				if err == nil {
					_, err = w.Read(bg, l.File, 0, 1)
				}
				return err
			}, fs.ErrInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ffs, f, w := fault(t)
			if err := f.WriteFile(bg, "f", []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := f.Symlink(bg, "f", "l"); err != nil {
				t.Fatal(err)
			}
			if err := f.Mknod(bg, "fifo", fs.ModeNamedPipe|0o644, 0, 0); err != nil {
				t.Fatal(err)
			}
			if tt.setup != nil {
				tt.setup(ffs)
			}
			err := tt.fn(ffs, f, w)
			if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("%v, want %v", err, tt.want)
			}
			if tt.want == nil {
				if got, err := f.ReadFile(bg, "f"); err != nil || string(got) != "0123456789" {
					t.Errorf("read back %q %v", got, err)
				}
			}
			if tt.name == "unstable writes" && ffs.commits == 0 {
				t.Error("unstable writes not committed")
			}
		})
	}
}

// TestClientFailures checks the path-level API when calls fail midway.
func TestClientFailures(t *testing.T) {
	tg := local(t, &export.Table{})
	tg.sandbox(t)
	root := mountAs(t, tg, tg.opts("tcp", rootAuth))
	other := mountAs(t, tg, tg.opts("tcp", as(otherUID, otherGID)))
	for _, d := range []struct {
		name string
		mode fs.FileMode
	}{{"noread", 0o333}, {"nowrite", 0o555}} {
		if err := root.Mkdir(bg, d.name, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(bg, d.name+"/f", nil, 0o666); err != nil {
			t.Fatal(err)
		}
		if err := root.Chmod(bg, d.name, d.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.WriteFile(bg, "ro", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(bg, "empty", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		fn   func() error
		want error
	}{
		{"removeall unreadable", func() error { return other.RemoveAll(bg, "noread") }, fs.ErrPermission},
		{"removeall unwritable", func() error { return other.RemoveAll(bg, "nowrite") }, fs.ErrPermission},
		{"mkdirall unwritable", func() error { return other.MkdirAll(bg, "nowrite/x/y", 0o755) }, fs.ErrPermission},
		{"truncate on open", func() error { _, err := other.OpenFile(bg, "ro", os.O_WRONLY|os.O_TRUNC, 0); return err }, fs.ErrPermission},
		{"writefile", func() error { return other.WriteFile(bg, "empty", []byte("x"), 0o644) }, fs.ErrPermission},
	} {
		if err := tt.fn(); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}

	// An entry removed after the listing has no type.
	entries, err := root.ReadDir(bg, ".")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Remove(bg, "ro"); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "ro" {
			if e.Type() != 0 {
				t.Errorf("type of a removed entry %v", e.Type())
			}
			if _, err := e.Info(); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("info of a removed entry: %v", err)
			}
		}
	}

	// The export root itself gone.
	sub := tg
	if err := root.Mkdir(bg, "sub", 0o777); err != nil {
		t.Fatal(err)
	}
	sub.export += "/sub"
	gone := mountAs(t, sub, sub.opts("tcp", rootAuth))
	if err := root.Remove(bg, "sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := gone.Stat(bg, "."); !errors.Is(err, syscall.ESTALE) {
		t.Errorf("stat of a removed root: %v", err)
	}
	if _, err := gone.ReadDir(bg, "."); !errors.Is(err, syscall.ESTALE) {
		t.Errorf("readdir of a removed root: %v", err)
	}
}

// fakeRPC answers READDIR with pages of its own and GETATTR with a
// directory, and fails READ.
type fakeRPC struct {
	pages []nfs2.Readdirres
}

func (f *fakeRPC) Call(_ context.Context, _, _, proc uint32, _ xdr.Marshaler, res xdr.Unmarshaler) error {
	var m xdr.Marshaler
	switch proc {
	case nfs2.NFSPROC_READDIR:
		m = &f.pages[0]
		f.pages = f.pages[1:]
	case nfs2.NFSPROC_GETATTR:
		m = &nfs2.Attrstat{Status: nfs2.NFS_OK, Attributes: &nfs2.Fattr{Type: nfs2.NFDIR}}
	case nfs2.NFSPROC_LOOKUP:
		m = &nfs2.Diropres{Status: nfs2.NFS_OK, Ok: &nfs2.Diropokres{Attributes: nfs2.Fattr{Type: nfs2.NFREG, Size: 100000}}}
	default:
		return io.ErrUnexpectedEOF
	}
	b, err := xdr.Marshal(m)
	if err != nil {
		return err
	}
	return res.UnmarshalXDR(xdr.NewDecoder(b))
}

// TestReadDirReplies checks the client against odd READDIR replies.
func TestReadDirReplies(t *testing.T) {
	tg := local(t, &export.Table{})
	f := mountAs(t, tg, tg.opts("tcp", rootAuth))
	real := f.Client
	defer func() { f.Client = real }()
	entry := func(name string, next *nfs2.Entry) *nfs2.Entry {
		return &nfs2.Entry{Fileid: 1, Name: nfs2.Filename(name), Cookie: nfs2.Nfscookie{0, 0, 0, byte(len(name))}, Nextentry: next}
	}
	ok := func(e *nfs2.Entry, eof bool) nfs2.Readdirres {
		return nfs2.Readdirres{Status: nfs2.NFS_OK, Ok: &nfs2.Dirlist{Entries: e, Eof: eof}}
	}
	for _, tt := range []struct {
		name  string
		pages []nfs2.Readdirres
		want  []string
		err   error
	}{
		{"dots skipped", []nfs2.Readdirres{ok(entry(".", entry("..", entry("a", nil))), false), ok(entry("bb", nil), true)}, []string{"a", "bb"}, nil},
		{"no progress", []nfs2.Readdirres{ok(entry("a", nil), false), ok(nil, false)}, nil, syscall.EIO},
		{"failure", []nfs2.Readdirres{ok(entry("a", nil), false), {Status: nfs2.NFSERR_IO}}, nil, syscall.EIO},
	} {
		f.Client = &nfs2.Client{RPC: &fakeRPC{pages: tt.pages}}
		es, err := f.ReadDir(bg, "")
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		if tt.err != nil && !errors.Is(err, tt.err) || tt.err == nil && (err != nil || len(names) != len(tt.want)) {
			t.Errorf("%s: %v %v", tt.name, names, err)
		}
	}
	// READ failing on part of a large read.
	f.Client = &nfs2.Client{RPC: &fakeRPC{}}
	if _, err := f.ReadFile(bg, "x"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("read: %v", err)
	}
}
