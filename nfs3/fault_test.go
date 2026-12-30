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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// faultTarget serves a faultFS at /fault.
func faultTarget(t *testing.T) (target, *faultFS) {
	t.Helper()
	tab := &export.Table{}
	ffs := &faultFS{FS: memFS()}
	addExport(t, tab, &export.Export{Path: "/fault", FS: ffs, Squash: export.SquashNone})
	tg := local(t, tab)
	tg.export = "/fault"
	return tg, ffs
}

// TestUnstableWrites checks that unstable writes survive a server that
// loses them: a changed write verifier, a failed COMMIT, a failed resend.
func TestUnstableWrites(t *testing.T) {
	ctx := context.Background()
	tg, ffs := faultTarget(t)
	f := mountAs(t, tg, &nfs3.Options{Auth: rootAuth, NFSPort: tg.nfsPort, MountPort: tg.mountPort, Unstable: true, WriteSize: 4096, Concurrency: 2})
	data := bytes.Repeat([]byte("unstable"), 2048) // 4 WRITEs
	tests := []struct {
		name    string
		between func() // between the two halves of the data
		before  func() // before Sync
		failing bool   // the first Sync fails
		resent  bool
	}{
		{name: "kept"},
		{name: "reboot between writes", between: ffs.reboot, resent: true},
		{name: "reboot before commit", before: ffs.reboot, resent: true},
		{name: "commit fails", before: func() { ffs.set("Commit", syscall.EIO) }, failing: true, resent: true},
		{name: "resend fails", before: func() { ffs.reboot(); ffs.set("Write", syscall.ENOSPC) }, failing: true, resent: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := f.Create(ctx, "f")
			if err != nil {
				t.Fatal(err)
			}
			half := len(data) / 2
			if _, err := file.WriteAt(data[:half], 0); err != nil {
				t.Fatal(err)
			}
			if tt.between != nil {
				tt.between()
			}
			if _, err := file.WriteAt(data[half:], int64(half)); err != nil {
				t.Fatal(err)
			}
			if tt.before != nil {
				tt.before()
			}
			syncs := ffs.fileSyncs()
			err = file.Sync()
			if (err != nil) != tt.failing {
				t.Fatalf("Sync: %v", err)
			}
			ffs.set("Commit", nil)
			ffs.set("Write", nil)
			// What a failed Sync could not make stable, the next resends.
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if resent := ffs.fileSyncs() > syncs; resent != tt.resent {
				t.Errorf("resent %v", resent)
			}
			if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Errorf("read back %d bytes, %v", len(got), err)
			}
		})
	}
}

// TestUncommittedLimit checks that a file commits once it holds more
// unstable data than it keeps for resending.
func TestUncommittedLimit(t *testing.T) {
	ctx := context.Background()
	tg, ffs := faultTarget(t)
	f := mountAs(t, tg, &nfs3.Options{Auth: rootAuth, NFSPort: tg.nfsPort, MountPort: tg.mountPort, Unstable: true})
	file, err := f.Create(ctx, "big")
	if err != nil {
		t.Fatal(err)
	}
	ffs.set("Commit", syscall.EIO)
	data := make([]byte, 64<<20+1)
	if n, err := file.WriteAt(data, 0); n != len(data) || !errors.Is(err, syscall.EIO) {
		t.Fatalf("WriteAt %d %v, want the COMMIT's error", n, err)
	}
	ffs.set("Commit", nil)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if fi, err := f.Stat(ctx, "big"); err != nil || fi.Size() != int64(len(data)) {
		t.Errorf("Stat %v %v", fi, err)
	}
}

// TestShortTransfers checks READ and WRITE replies moving less than
// asked: the client asks again for the rest, and fails on no progress.
func TestShortTransfers(t *testing.T) {
	ctx := context.Background()
	tg, ffs := faultTarget(t)
	f := mountAs(t, tg, tg.opts(rootAuth))
	data := bytes.Repeat([]byte("short"), 1000)
	ffs.setShort(999)
	if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
		t.Errorf("read back %d bytes, %v", len(got), err)
	}
	ffs.setShort(-1)
	if err := f.WriteFile(ctx, "f", data, 0o644); !errors.Is(err, syscall.EIO) {
		t.Errorf("write moving nothing: %v", err)
	}
	ffs.setShort(0)
	ffs.set("Write", syscall.ENOSPC)
	if err := f.WriteFile(ctx, "g", data, 0o644); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("write failing: %v", err)
	}
}

// TestStaleFile checks the calls on an open file removed meanwhile.
func TestStaleFile(t *testing.T) {
	ctx := context.Background()
	tg := local(t, &export.Table{})
	f := mountAs(t, tg, tg.opts(rootAuth))
	if err := f.WriteFile(ctx, "f", []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.Mkdir(ctx, "d", 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenFile(ctx, "f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := f.Open(ctx, "d")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"f", "d"} {
		if err := f.Remove(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 4)
	tests := []struct {
		name string
		err  error
	}{
		{"stat", second(file.Stat())},
		{"read", second(file.ReadAt(buf, 0))},
		{"write", second(file.WriteAt(buf, 0))},
		{"seek", second(file.Seek(0, io.SeekEnd))},
		{"readdir", second(dir.ReadDir(-1))},
	}
	for _, tt := range tests {
		if !errors.Is(tt.err, syscall.ESTALE) {
			t.Errorf("%s: %v", tt.name, tt.err)
		}
	}
}

// tamper passes calls on and lets fn change their results, or answers
// them itself when instead says so.
type tamper struct {
	nfs3.Caller
	mu      sync.Mutex
	fn      func(proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
	instead func(proc uint32, res xdr.Unmarshaler) bool
}

var errTampered = errors.New("tampered")

func (tp *tamper) Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
	tp.mu.Lock()
	instead := tp.instead
	tp.mu.Unlock()
	if instead != nil && instead(proc, res) {
		return nil
	}
	if err := tp.Caller.Call(ctx, prog, vers, proc, args, res); err != nil {
		return err
	}
	tp.mu.Lock()
	fn := tp.fn
	tp.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(proc, args, res)
}

func (tp *tamper) set(fn func(proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error) {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	tp.fn = fn
}

// failing fails the procedures given.
func failing(procs ...uint32) func(uint32, xdr.Marshaler, xdr.Unmarshaler) error {
	return func(proc uint32, _ xdr.Marshaler, _ xdr.Unmarshaler) error {
		for _, p := range procs {
			if p == proc {
				return errTampered
			}
		}
		return nil
	}
}

// lookupAfterCreate fails the LOOKUPs that follow a CREATE.
func lookupAfterCreate() func(uint32, xdr.Marshaler, xdr.Unmarshaler) error {
	var mu sync.Mutex
	created := false
	return func(proc uint32, _ xdr.Marshaler, _ xdr.Unmarshaler) error {
		mu.Lock()
		defer mu.Unlock()
		created = created || proc == nfs3.NFSPROC3_CREATE
		if created && proc == nfs3.NFSPROC3_LOOKUP {
			return errTampered
		}
		return nil
	}
}

// TestServerOmissions checks the client against a server that leaves
// out what RFC 1813 lets it leave out, or misbehaves.
func TestServerOmissions(t *testing.T) {
	ctx := context.Background()
	tab := &export.Table{}
	tg := local(t, tab)
	mem := tab.All()[0].FS
	// Enough entries for several READDIRPLUS pages.
	for i := range 3000 {
		if _, _, err := mem.Create(ctx, mem.Root(), fmt.Sprintf("%040d", i), vfs.Unchecked, nil, [8]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	f := mountAs(t, tg, tg.opts(rootAuth))
	tp := &tamper{Caller: f.Client.RPC}
	f.Client.RPC = tp
	if err := f.Mkdir(ctx, "d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFile(ctx, "d/f", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink(ctx, "f", "d/l"); err != nil {
		t.Fatal(err)
	}
	d, err := f.Lookup(ctx, "d")
	if err != nil {
		t.Fatal(err)
	}
	// mkdirAt makes m in d and removes it, with RMDIR, which looks
	// nothing up.
	mkdirAt := func() error {
		_, err := f.MkdirAt(ctx, d, "m", 0o755)
		tp.set(nil)
		if rerr := f.Client.Rmdir(ctx, d, "m"); rerr != nil {
			t.Error(rerr)
		}
		return err
	}
	noAttrs := func(proc uint32, _ xdr.Marshaler, res xdr.Unmarshaler) error {
		switch r := res.(type) {
		case *nfs3.LOOKUP3res:
			if r.Resok != nil {
				r.Resok.ObjAttributes = nfs3.PostOpAttr{}
			}
		case *nfs3.CREATE3res:
			if r.Resok != nil {
				r.Resok.Obj = nfs3.PostOpFh3{}
			}
		case *nfs3.MKDIR3res:
			if r.Resok != nil {
				r.Resok.Obj = nfs3.PostOpFh3{}
			}
		case *nfs3.READDIRPLUS3res:
			if r.Resok != nil {
				for e := r.Resok.Reply.Entries; e != nil; e = e.Nextentry {
					e.NameHandle, e.NameAttributes = nfs3.PostOpFh3{}, nfs3.PostOpAttr{}
				}
			}
		}
		return nil
	}
	both := func(a, b func(uint32, xdr.Marshaler, xdr.Unmarshaler) error) func(uint32, xdr.Marshaler, xdr.Unmarshaler) error {
		return func(proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
			if err := a(proc, args, res); err != nil {
				return err
			}
			return b(proc, args, res)
		}
	}
	excl := func() error {
		file, err := f.OpenFile(ctx, "d/excl", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			file.Close()
			err = f.Remove(ctx, "d/excl")
		}
		return err
	}
	open := func(name string, flag int) func() error {
		return func() error {
			file, err := f.OpenFile(ctx, name, flag, 0o644)
			if err == nil {
				file.Close()
			}
			return err
		}
	}
	tests := []struct {
		name   string
		tamper func(uint32, xdr.Marshaler, xdr.Unmarshaler) error
		fn     func() error
		ok     bool
	}{
		{"lookup without attributes", noAttrs, func() error { return second(f.Stat(ctx, "d/l")) }, true},
		{"lookup without attributes nor getattr", both(noAttrs, failing(nfs3.NFSPROC3_GETATTR)), func() error { return second(f.Stat(ctx, "d/f")) }, false},
		{"readlink failing", failing(nfs3.NFSPROC3_READLINK), func() error { return second(f.Stat(ctx, "d/l")) }, false},
		{"getattr failing", failing(nfs3.NFSPROC3_GETATTR), func() error { return second(f.Stat(ctx, "d/..")) }, false},
		{"lookupat without attributes", noAttrs, func() error { return second(f.LookupAt(ctx, d, "l")) }, true},
		{"lookupat without attributes nor getattr", both(noAttrs, failing(nfs3.NFSPROC3_GETATTR)), func() error { return second(f.LookupAt(ctx, d, "f")) }, false},
		{"mkdirat without handle", noAttrs, mkdirAt, true},
		{"mkdirat without handle nor lookup", both(noAttrs, failing(nfs3.NFSPROC3_LOOKUP)), mkdirAt, false},
		{"create without handle", noAttrs, excl, true},
		{"create without handle nor lookup", both(noAttrs, lookupAfterCreate()), open("new", os.O_RDWR|os.O_CREATE), false},
		{"exclusive setattr failing", failing(nfs3.NFSPROC3_SETATTR), excl, false},
		{"append getattr failing", failing(nfs3.NFSPROC3_GETATTR), open("d/f", os.O_RDONLY|os.O_APPEND), false},
		{"truncate failing", failing(nfs3.NFSPROC3_SETATTR), open("d/f", os.O_RDWR|os.O_TRUNC), false},
	}
	for _, tt := range tests {
		tp.set(tt.tamper)
		if err := tt.fn(); (err == nil) != tt.ok || err != nil && !errors.Is(err, errTampered) {
			t.Errorf("%s: %v", tt.name, err)
		}
		tp.set(nil)
	}

	// Entries without attributes are looked up when asked for.
	tp.set(noAttrs)
	entries, err := f.ReadDir(ctx, "d")
	tp.set(nil)
	// f, l, and excl that the failed exclusive open left.
	if err != nil || len(entries) != 3 {
		t.Fatalf("ReadDir %v %v", entries, err)
	}
	for _, e := range entries {
		if fi, err := e.Stat(ctx); err != nil || fi.Name() != e.Name() || e.IsDir() {
			t.Errorf("entry %s: %v %v", e.Name(), fi, err)
		}
	}
	tp.set(noAttrs)
	if entries, err = f.ReadDir(ctx, "d"); err != nil {
		t.Fatal(err)
	}
	tp.set(both(noAttrs, failing(nfs3.NFSPROC3_GETATTR)))
	if _, err := entries[0].Info(); !errors.Is(err, errTampered) || entries[0].Type() != 0 {
		t.Errorf("entry without attributes nor getattr: %v", err)
	}
	tp.set(both(noAttrs, failing(nfs3.NFSPROC3_LOOKUP)))
	if _, err := entries[1].Info(); !errors.Is(err, errTampered) {
		t.Errorf("entry without lookup: %v", err)
	}
	tp.set(nil)

	// The listing of the root, against stale cookies, servers
	// without READDIRPLUS, and servers making no progress.
	var mu sync.Mutex
	staleOnce := func(times int) func(uint32, xdr.Marshaler, xdr.Unmarshaler) error {
		return func(proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
			r, ok := res.(*nfs3.READDIRPLUS3res)
			if !ok || args.(*nfs3.READDIRPLUS3args).Cookie == 0 {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			if times > 0 {
				times--
				r.Status = nfs3.NFS3ERR_BAD_COOKIE
			}
			return nil
		}
	}
	notsupp := func(_ uint32, _ xdr.Marshaler, res xdr.Unmarshaler) error {
		if r, ok := res.(*nfs3.READDIRPLUS3res); ok {
			r.Status = nfs3.NFS3ERR_NOTSUPP
		}
		return nil
	}
	stuck := func(_ uint32, _ xdr.Marshaler, res xdr.Unmarshaler) error {
		switch r := res.(type) {
		case *nfs3.READDIRPLUS3res:
			if r.Resok != nil {
				r.Resok.Reply = nfs3.Dirlistplus3{}
			}
		case *nfs3.READDIR3res:
			r.Resok.Reply = nfs3.Dirlist3{}
		}
		return nil
	}
	dots := func(_ uint32, args xdr.Marshaler, res xdr.Unmarshaler) error {
		if r, ok := res.(*nfs3.READDIRPLUS3res); ok && r.Resok != nil {
			c := args.(*nfs3.READDIRPLUS3args).Cookie
			r.Resok.Reply.Entries = &nfs3.Entryplus3{Fileid: 1, Name: ".", Cookie: c,
				Nextentry: &nfs3.Entryplus3{Fileid: 1, Name: "..", Cookie: c, Nextentry: r.Resok.Reply.Entries}}
		}
		return nil
	}
	listings := []struct {
		name   string
		tamper func(uint32, xdr.Marshaler, xdr.Unmarshaler) error
		want   nfs3.Nfsstat3
	}{
		{"plain", nil, nfs3.NFS3_OK},
		{"stale cookie once", staleOnce(1), nfs3.NFS3_OK},
		{"stale cookie twice", staleOnce(2), nfs3.NFS3ERR_BAD_COOKIE},
		{"no readdirplus", notsupp, nfs3.NFS3_OK},
		{"no progress", stuck, nfs3.NFS3ERR_IO},
		{"no progress without readdirplus", both(notsupp, stuck), nfs3.NFS3ERR_IO},
		{"dot entries", dots, nfs3.NFS3_OK},
		{"readdir failing", both(notsupp, failing(nfs3.NFSPROC3_READDIR)), -1},
	}
	for _, l := range listings {
		tp.set(l.tamper)
		entries, err := f.ReadDir(ctx, "/")
		tp.set(nil)
		if l.want != nfs3.NFS3_OK {
			want(t, l.name, err, l.want)
			continue
		}
		seen := map[string]bool{}
		for _, e := range entries {
			seen[e.Name()] = true
		}
		// The 3000, d, and new that a failed open left.
		if err != nil || len(entries) != 3002 || len(seen) != 3002 {
			t.Errorf("%s: %d entries, %d names, %v", l.name, len(entries), len(seen), err)
		}
	}

	// A server refusing REMOVE on a file with ACCES does not get its
	// error replaced by RMDIR's NOTDIR.
	tp.mu.Lock()
	tp.instead = func(_ uint32, res xdr.Unmarshaler) bool {
		r, ok := res.(*nfs3.REMOVE3res)
		if ok {
			r.Status = nfs3.NFS3ERR_ACCES
		}
		return ok
	}
	tp.mu.Unlock()
	if err := f.Remove(ctx, "d/f"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("remove refused: %v", err)
	}
}

// fakeNFS is an NFS3 server with zero preferred sizes and no
// READDIRPLUS, whose root is a directory holding x.
func fakeNFS(t *testing.T, tab *export.Table) int {
	t.Helper()
	s := rpc.NewServer()
	(&mount.Server{Exports: tab}).Register(s)
	ok := func(res xdr.Marshaler) rpc.Procedure {
		return func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) { return res, nil }
	}
	dir := nfs3.Fattr3{Type: nfs3.NF3DIR, Mode: 0o755}
	s.Register(nfs3.NFS_PROGRAM, nfs3.NFS_V3, map[uint32]rpc.Procedure{
		nfs3.NFSPROC3_FSINFO:      ok(&nfs3.FSINFO3res{Status: nfs3.NFS3_OK, Resok: &nfs3.FSINFO3resok{}}),
		nfs3.NFSPROC3_GETATTR:     ok(&nfs3.GETATTR3res{Status: nfs3.NFS3_OK, Resok: &nfs3.GETATTR3resok{ObjAttributes: dir}}),
		nfs3.NFSPROC3_READDIRPLUS: ok(&nfs3.READDIRPLUS3res{Status: nfs3.NFS3ERR_NOTSUPP, Resfail: &nfs3.READDIRPLUS3resfail{}}),
		nfs3.NFSPROC3_READDIR: ok(&nfs3.READDIR3res{Status: nfs3.NFS3_OK, Resok: &nfs3.READDIR3resok{Reply: nfs3.Dirlist3{
			Entries: &nfs3.Entry3{Fileid: 1, Name: ".", Cookie: 1, Nextentry: &nfs3.Entry3{Fileid: 2, Name: "x", Cookie: 2}},
			Eof:     true,
		}}}),
	})
	return serveRPC(t, s)
}

func serveRPC(t *testing.T, s *rpc.Server) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // returns once Close closes the listener
	}()
	t.Cleanup(func() {
		_ = s.Close()
		<-done
	})
	return port(l.Addr())
}

// TestFakeServer checks the client against a server with zero preferred
// sizes and no READDIRPLUS.
func TestFakeServer(t *testing.T) {
	ctx := context.Background()
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/fake", FS: memFS()})
	p := fakeNFS(t, tab)
	f, err := nfs3.Mount(ctx, "127.0.0.1", "/fake", &nfs3.Options{Auth: rootAuth, NFSPort: p, MountPort: p})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close(ctx)
	entries, err := f.ReadDir(ctx, "")
	if err != nil || len(entries) != 1 || entries[0].Name() != "x" {
		t.Fatalf("ReadDir %v %v", entries, err)
	}
	// Without LOOKUP, the entry's type is unknown.
	if entries[0].Type() != 0 {
		t.Errorf("type %v", entries[0].Type())
	}
	// Transfers fall back to 32 KiB, and fail on the missing READ.
	file, err := f.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var ae *rpc.AcceptError
	if _, err := file.ReadAt(make([]byte, 100000), 0); !errors.As(err, &ae) || ae.Stat != rpc.PROC_UNAVAIL {
		t.Errorf("ReadAt %v", err)
	}
	if _, err := file.WriteAt(make([]byte, 100000), 0); !errors.As(err, &ae) {
		t.Errorf("WriteAt %v", err)
	}
}

func deadPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := port(l.Addr())
	l.Close()
	return p
}

// TestMount mounts through the port mapper and with the default
// identity, and checks every way mounting fails.
func TestMount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tab := &export.Table{}
	addExport(t, tab, &export.Export{Path: "/mem", FS: memFS(), Squash: export.SquashNone})
	s := start(t, tab)
	nfsPort, pmapPort := port(s.Addr()), port(s.PortmapAddr())
	for _, network := range []string{"tcp", "udp"} {
		f, err := nfs3.Mount(ctx, "127.0.0.1", "/mem", &nfs3.Options{Network: network, RpcbindPort: pmapPort})
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		// The default identity is the process's: it owns the root.
		if err := f.Mkdir(ctx, network, 0o755); err != nil {
			t.Errorf("%s: %v", network, err)
		}
		if fi, err := f.Stat(ctx, network); err != nil || fi.Attr.Uid != nfs3.Uid3(os.Getuid()) {
			t.Errorf("%s: %+v %v", network, fi, err)
		}
		if err := f.Close(ctx); err != nil {
			t.Errorf("%s: close: %v", network, err)
		}
	}
	if a := nfs3.DefaultAuth(); a.UID != uint32(os.Getuid()) || a.GID != uint32(os.Getgid()) || len(a.GIDs) > 16 {
		t.Errorf("DefaultAuth %+v", a)
	}

	mountOnly := rpc.NewServer()
	(&mount.Server{Exports: tab}).Register(mountOnly)
	mo := serveRPC(t, mountOnly)
	dead := deadPort(t)
	var noent *mount.Error
	tests := []struct {
		name   string
		export string
		opts   nfs3.Options
		check  func(error) bool
	}{
		{"no port mapper", "/mem", nfs3.Options{RpcbindPort: dead}, func(err error) bool { return strings.Contains(err.Error(), "mount port") }},
		{"no port mapper for nfs", "/mem", nfs3.Options{MountPort: nfsPort, RpcbindPort: dead}, func(err error) bool { return strings.Contains(err.Error(), "nfs port") }},
		{"not a port mapper", "/mem", nfs3.Options{RpcbindPort: mo}, func(err error) bool { return strings.Contains(err.Error(), "mount port") }},
		{"default port mapper", "/mem", nfs3.Options{}, func(err error) bool { return err != nil }},
		{"no mountd", "/mem", nfs3.Options{MountPort: dead}, func(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }},
		{"no export", "/nope", nfs3.Options{MountPort: nfsPort}, func(err error) bool { return errors.As(err, &noent) && noent.Status == mount.MNT3ERR_NOENT }},
		{"no nfsd", "/mem", nfs3.Options{MountPort: nfsPort, NFSPort: dead}, func(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }},
		{"not nfsd", "/mem", nfs3.Options{MountPort: mo, NFSPort: mo}, func(err error) bool {
			var ae *rpc.AcceptError
			return errors.As(err, &ae) && ae.Stat == rpc.PROG_UNAVAIL
		}},
	}
	for _, tt := range tests {
		tt.opts.Auth = rootAuth
		f, err := nfs3.Mount(ctx, "127.0.0.1", tt.export, &tt.opts)
		if err == nil {
			f.Close(ctx)
		}
		if err == nil || !tt.check(err) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

// fakeFlavor is a private flavor standing for RPCSEC_GSS.
const fakeFlavor = rpc.AuthFlavor(0x7f000002)

// fakeAuth authenticates with fakeFlavor; bound reports Dial binding it.
type fakeAuth struct {
	bound bool
}

func (a *fakeAuth) NewCall() (rpc.CallAuth, error)      { return a, nil }
func (a *fakeAuth) Cred() (rpc.OpaqueAuth, error)       { return rpc.OpaqueAuth{Flavor: fakeFlavor}, nil }
func (a *fakeAuth) Verf([]byte) (rpc.OpaqueAuth, error) { return rpc.OpaqueAuth{}, nil }
func (a *fakeAuth) WrapArgs(b []byte) ([]byte, error)   { return b, nil }
func (a *fakeAuth) CheckVerf(rpc.OpaqueAuth) error      { return nil }
func (a *fakeAuth) UnwrapResults(b []byte) ([]byte, error) {
	return b, nil
}

// binderAuth is a fakeAuth that, as RPCSEC_GSS, binds to its client.
type binderAuth struct{ fakeAuth }

func (a *binderAuth) Bind(rpc.AuthCaller) { a.bound = true }

// flavors records the flavor of every call by program, accepting
// AUTH_SYS and fakeFlavor.
type flavors struct {
	mu   sync.Mutex
	seen map[uint32]map[rpc.AuthFlavor]bool
}

func (fl *flavors) Accept(_ context.Context, call *rpc.Call, _ []byte, _ rpc.OpaqueAuth, body []byte) (*rpc.Accepted, error) {
	fl.mu.Lock()
	if fl.seen[call.Prog] == nil {
		fl.seen[call.Prog] = map[rpc.AuthFlavor]bool{}
	}
	fl.seen[call.Prog][call.Cred.Flavor] = true
	fl.mu.Unlock()
	info := rpc.AuthInfo{Flavor: call.Cred.Flavor}
	if call.Cred.Flavor == rpc.AUTH_SYS {
		var p rpc.AuthsysParms
		if err := xdr.Unmarshal(call.Cred.Body, &p); err != nil {
			return nil, &rpc.AuthError{Stat: rpc.AUTH_BADCRED}
		}
		info.Sys = &p
	}
	return &rpc.Accepted{Info: info, Args: body}, nil
}

func (fl *flavors) of(prog uint32) []rpc.AuthFlavor {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	var out []rpc.AuthFlavor
	for f := range fl.seen[prog] {
		out = append(out, f)
	}
	return out
}

// TestMountAuth checks the flavors of the MOUNT and NFS calls: a binding
// flavor such as RPCSEC_GSS, which Linux mountd refuses, is kept for
// NFS, and MOUNT goes out as AUTH_SYS unless told otherwise.
func TestMountAuth(t *testing.T) {
	ctx := context.Background()
	sys := rpc.AuthFlavor(rpc.AUTH_SYS)
	tests := []struct {
		name       string
		auth       rpc.ClientAuth
		mountAuth  rpc.ClientAuth
		mountWants rpc.AuthFlavor
	}{
		{"binder", &binderAuth{}, nil, sys},
		{"binder for mount too", &binderAuth{}, &binderAuth{}, fakeFlavor},
		{"plain", &fakeAuth{}, nil, fakeFlavor},
		{"explicit mount auth", &fakeAuth{}, rootAuth, sys},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tab := &export.Table{}
			addExport(t, tab, &export.Export{Path: "/mem", FS: memfs.New(0, 0), Flavors: []export.Flavor{export.FlavorSys, export.Flavor(fakeFlavor)}})
			fl := &flavors{seen: map[uint32]map[rpc.AuthFlavor]bool{}}
			s := rpc.NewServer()
			s.SetAuth(rpc.AUTH_SYS, fl)
			s.SetAuth(fakeFlavor, fl)
			(&mount.Server{Exports: tab}).Register(s)
			(&nfs3.Server{Exports: tab}).Register(s)
			p := serveRPC(t, s)
			f, err := nfs3.Mount(ctx, "127.0.0.1", "/mem", &nfs3.Options{Auth: tt.auth, MountAuth: tt.mountAuth, NFSPort: p, MountPort: p})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Stat(ctx, ""); err != nil {
				t.Error(err)
			}
			if err := f.Close(ctx); err != nil {
				t.Error(err)
			}
			if got := fl.of(mount.MOUNT_PROGRAM); len(got) != 1 || got[0] != tt.mountWants {
				t.Errorf("MOUNT flavors %v, want %v", got, tt.mountWants)
			}
			if got := fl.of(nfs3.NFS_PROGRAM); len(got) != 1 || got[0] != fakeFlavor {
				t.Errorf("NFS flavors %v", got)
			}
			if b, ok := tt.auth.(*binderAuth); ok && !b.bound {
				t.Error("the NFS client did not bind its flavor")
			}
		})
	}
}

// TestErrors checks the mapping of statuses onto errnos and io/fs
// errors, both ways.
func TestErrors(t *testing.T) {
	statuses := []struct {
		status nfs3.Nfsstat3
		errno  syscall.Errno
	}{
		{nfs3.NFS3ERR_PERM, syscall.EPERM}, {nfs3.NFS3ERR_NOENT, syscall.ENOENT}, {nfs3.NFS3ERR_IO, syscall.EIO},
		{nfs3.NFS3ERR_NXIO, syscall.ENXIO}, {nfs3.NFS3ERR_ACCES, syscall.EACCES}, {nfs3.NFS3ERR_EXIST, syscall.EEXIST},
		{nfs3.NFS3ERR_XDEV, syscall.EXDEV}, {nfs3.NFS3ERR_NODEV, syscall.ENODEV}, {nfs3.NFS3ERR_NOTDIR, syscall.ENOTDIR},
		{nfs3.NFS3ERR_ISDIR, syscall.EISDIR}, {nfs3.NFS3ERR_INVAL, syscall.EINVAL}, {nfs3.NFS3ERR_FBIG, syscall.EFBIG},
		{nfs3.NFS3ERR_NOSPC, syscall.ENOSPC}, {nfs3.NFS3ERR_ROFS, syscall.EROFS}, {nfs3.NFS3ERR_MLINK, syscall.EMLINK},
		{nfs3.NFS3ERR_NAMETOOLONG, syscall.ENAMETOOLONG}, {nfs3.NFS3ERR_NOTEMPTY, syscall.ENOTEMPTY},
		{nfs3.NFS3ERR_DQUOT, syscall.EDQUOT}, {nfs3.NFS3ERR_STALE, syscall.ESTALE}, {nfs3.NFS3ERR_BADHANDLE, syscall.ESTALE},
		{nfs3.NFS3ERR_REMOTE, syscall.EREMOTE}, {nfs3.NFS3ERR_NOTSUPP, syscall.EOPNOTSUPP},
		{nfs3.NFS3ERR_JUKEBOX, syscall.EAGAIN}, {nfs3.NFS3ERR_BADTYPE, syscall.EIO},
	}
	for _, s := range statuses {
		e := &nfs3.Error{Op: "GETATTR", Status: s.status}
		if e.Status.Errno() != s.errno || !errors.Is(e, s.errno) || e.Error() != "nfs3 GETATTR: "+s.status.String() {
			t.Errorf("%v: %v %q", s.status, e.Status.Errno(), e.Error())
		}
		switch s.status {
		case nfs3.NFS3ERR_REMOTE, nfs3.NFS3ERR_BADHANDLE, nfs3.NFS3ERR_BADTYPE:
			continue // not where their errno maps back to
		}
		if got := nfs3.StatusOf(fmt.Errorf("wrapped: %w", s.errno)); got != s.status {
			t.Errorf("StatusOf(%v) = %v, want %v", s.errno, got, s.status)
		}
	}
	ioerrs := []struct {
		err    error
		status nfs3.Nfsstat3
	}{
		{nil, nfs3.NFS3_OK},
		{fs.ErrNotExist, nfs3.NFS3ERR_NOENT},
		{fs.ErrExist, nfs3.NFS3ERR_EXIST},
		{fs.ErrPermission, nfs3.NFS3ERR_ACCES},
		{fs.ErrInvalid, nfs3.NFS3ERR_INVAL},
		{errors.New("other"), nfs3.NFS3ERR_IO},
	}
	for _, e := range ioerrs {
		if got := nfs3.StatusOf(e.err); got != e.status {
			t.Errorf("StatusOf(%v) = %v", e.err, got)
		}
		if e.err != nil && e.status != nfs3.NFS3ERR_IO && !errors.Is(&nfs3.Error{Status: e.status}, e.err) {
			t.Errorf("%v is not %v", e.status, e.err)
		}
	}
}

func TestTimeAndMode(t *testing.T) {
	times := []struct {
		in   time.Time
		want nfs3.Nfstime3
	}{
		{time.Unix(1700000000, 42), nfs3.Nfstime3{Seconds: 1700000000, Nseconds: 42}},
		{time.Unix(-1, 0), nfs3.Nfstime3{}},
		{time.Unix(1<<33, 0), nfs3.Nfstime3{Seconds: 1<<32 - 1, Nseconds: 999999999}},
	}
	for _, tt := range times {
		if got := nfs3.TimeOf(tt.in); got != tt.want {
			t.Errorf("TimeOf(%v) = %+v", tt.in, got)
		}
	}
	if got := (nfs3.Nfstime3{Seconds: 5, Nseconds: 6}).Time(); !got.Equal(time.Unix(5, 6)) {
		t.Errorf("Time %v", got)
	}
	modes := []struct {
		attr nfs3.Fattr3
		want fs.FileMode
	}{
		{nfs3.Fattr3{Type: nfs3.NF3REG, Mode: 0o7644}, 0o644 | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky},
		{nfs3.Fattr3{Type: nfs3.NF3DIR, Mode: 0o755}, 0o755 | fs.ModeDir},
		{nfs3.Fattr3{Type: nfs3.NF3LNK, Mode: 0o777}, 0o777 | fs.ModeSymlink},
		{nfs3.Fattr3{Type: nfs3.NF3BLK}, fs.ModeDevice},
		{nfs3.Fattr3{Type: nfs3.NF3CHR}, fs.ModeDevice | fs.ModeCharDevice},
		{nfs3.Fattr3{Type: nfs3.NF3SOCK}, fs.ModeSocket},
		{nfs3.Fattr3{Type: nfs3.NF3FIFO}, fs.ModeNamedPipe},
	}
	for _, m := range modes {
		if got := nfs3.FileMode(&m.attr); got != m.want {
			t.Errorf("FileMode(%+v) = %v", m.attr, got)
		}
	}
	// Chmod sends the special bits.
	ctx := context.Background()
	tg := local(t, &export.Table{})
	f := mountAs(t, tg, tg.opts(rootAuth))
	if err := f.WriteFile(ctx, "f", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	special := fs.FileMode(0o755) | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	if err := f.Chmod(ctx, "f", special); err != nil {
		t.Fatal(err)
	}
	if fi, err := f.Stat(ctx, "f"); err != nil || fi.Mode() != special {
		t.Errorf("Stat %v %v", fi.Mode(), err)
	}
}

func TestNullFails(t *testing.T) {
	tg := local(t, &export.Table{})
	c := dialRPC(t, "tcp", tg.host, tg.nfsPort, rootAuth)
	c.Close()
	if err := (&nfs3.Client{RPC: c}).Null(bg); !errors.Is(err, rpc.ErrClosed) {
		t.Errorf("Null on a closed client: %v", err)
	}
	if _, err := (&nfs3.Client{RPC: c}).SetAttr(bg, []byte{1}, nfs3.Sattr3{}, nil); !errors.Is(err, rpc.ErrClosed) {
		t.Errorf("SetAttr on a closed client: %v", err)
	}
}
