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

package blockfs_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/internal/blockdev"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/blockfs"
)

const (
	bs  = blockfs.BlockSize
	mib = 1 << 20
)

var errDev = errors.New("device error")

// device is an image file failing the operations it is told to.
type device struct {
	*os.File
	failRead, failWrite, failSync, failClose atomic.Bool
}

func (d *device) ReadAt(p []byte, off int64) (int, error) {
	if d.failRead.Load() {
		return 0, errDev
	}
	return d.File.ReadAt(p, off)
}

func (d *device) WriteAt(p []byte, off int64) (int, error) {
	if d.failWrite.Load() {
		return 0, errDev
	}
	return d.File.WriteAt(p, off)
}

func (d *device) Sync() error {
	if d.failSync.Load() {
		return errDev
	}
	return nil
}

func (d *device) Close() error {
	err := d.File.Close()
	if d.failClose.Load() {
		return errDev
	}
	return err
}

func image(t *testing.T, size int64) (*device, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	d := &device{File: f}
	t.Cleanup(func() { _ = f.Close() })
	return d, path
}

// pr records the reservation commands.
type pr struct {
	calls []string
	fail  string
}

func (p *pr) do(c string) error {
	p.calls = append(p.calls, c)
	if c == p.fail {
		return errDev
	}
	return nil
}

func (p *pr) Register(old, new uint64, ignore bool) error {
	if new == 0 {
		return p.do("unregister")
	}
	return p.do("register")
}
func (p *pr) Reserve(uint64, uint32) error               { return p.do("reserve") }
func (p *pr) Release(uint64, uint32) error               { return p.do("release") }
func (p *pr) Preempt(uint64, uint64, uint32, bool) error { return p.do("preempt") }

func newFS(t *testing.T, size int64, o blockfs.Options) (*blockfs.FS, *device) {
	t.Helper()
	d, _ := image(t, size)
	f, err := blockfs.New(d, uint64(size), o)
	if err != nil {
		t.Fatal(err)
	}
	return f, d
}

func create(t *testing.T, f *blockfs.FS, name string) vfs.Handle {
	t.Helper()
	h, _, err := f.Create(context.Background(), root(t, f), name, vfs.Unchecked, &vfs.SetAttr{}, [8]byte{})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func root(t *testing.T, f *blockfs.FS) vfs.Handle {
	t.Helper()
	return f.Root()
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i*7)
	}
	return b
}

func read(t *testing.T, f *blockfs.FS, h vfs.Handle, off uint64, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	got, _, err := f.Read(context.Background(), h, b, off)
	if err != nil {
		t.Fatal(err)
	}
	return b[:got]
}

func TestNew(t *testing.T) {
	ctx := context.Background()
	t.Run("labels an empty device", func(t *testing.T) {
		d, _ := image(t, 2*mib)
		f, err := blockfs.New(d, 2*mib, blockfs.Options{})
		if err != nil {
			t.Fatal(err)
		}
		info, _ := f.BlockDevice(ctx)
		if info.Size != 2*mib || info.BlockSize != bs || len(info.Signature) != 1 || len(info.Signature[0].Contents) != 32 || info.SCSI != nil {
			t.Fatalf("device %+v", info)
		}
		label := make([]byte, 32)
		if _, err := d.File.ReadAt(label, 0); err != nil || !bytes.Equal(label, info.Signature[0].Contents) {
			t.Fatalf("label %x, %v", label, err)
		}
		// Labelled once, the same signature again.
		g, err := blockfs.New(d, 2*mib, blockfs.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if again, _ := g.BlockDevice(ctx); !bytes.Equal(again.Signature[0].Contents, info.Signature[0].Contents) {
			t.Fatal("relabelled")
		}
		// Another device, another signature.
		h, _ := newFS(t, 2*mib, blockfs.Options{})
		if other, _ := h.BlockDevice(ctx); bytes.Equal(other.Signature[0].Contents, info.Signature[0].Contents) {
			t.Fatal("same signature on two devices")
		}
	})
	tests := []struct {
		name  string
		size  int64
		setup func(d *device)
	}{
		{"too small", mib, nil},
		{"unreadable", 2 * mib, func(d *device) { d.failRead.Store(true) }},
		{"unwritable", 2 * mib, func(d *device) { d.failWrite.Store(true) }},
		{"unsyncable", 2 * mib, func(d *device) { d.failSync.Store(true) }},
		{"holding data", 2 * mib, func(d *device) { _, _ = d.File.WriteAt([]byte{1}, mib-1) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := image(t, tc.size)
			if tc.setup != nil {
				tc.setup(d)
			}
			if _, err := blockfs.New(d, uint64(tc.size), blockfs.Options{}); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

func TestOpen(t *testing.T) {
	ctx := context.Background()
	_, path := image(t, 2*mib)
	f, err := blockfs.Open(path, blockfs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := f.BlockDevice(ctx); info.SCSI != nil || info.Size != 2*mib {
		t.Fatalf("device %+v", info)
	}
	if err := f.Reserve(ctx, 1); !errors.Is(err, vfs.ErrNotSupported) {
		t.Fatalf("reserve without a SCSI name: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Named SCSI, an image file has no reservations.
	name := &vfs.SCSIName{CodeSet: 1, DesignatorType: 3, Designator: []byte{0x60, 1, 2, 3, 4, 5, 6, 7}}
	f, err = blockfs.Open(path, blockfs.Options{SCSI: name})
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := f.BlockDevice(ctx); !bytes.Equal(info.SCSI.Designator, name.Designator) {
		t.Fatalf("device %+v", info)
	}
	if err := f.Reserve(ctx, 1); err == nil {
		t.Fatal("reserved on an image file")
	}
	if err := f.Preempt(ctx, 1, 2); err == nil {
		t.Fatal("preempted on an image file")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{filepath.Join(t.TempDir(), "missing"), smallImage(t)} {
		if _, err := blockfs.Open(p, blockfs.Options{}); err == nil {
			t.Fatalf("opened %s", p)
		}
	}
}

// stale returns the handle of a file removed.
func stale(t *testing.T, f *blockfs.FS) vfs.Handle {
	t.Helper()
	h := create(t, f, "stale")
	if err := f.Remove(context.Background(), root(t, f), "stale"); err != nil {
		t.Fatal(err)
	}
	return h
}

// TestOpenSCSI: a SCSI disk is named from the VPD page the kernel read.
func TestOpenSCSI(t *testing.T) {
	naa := []byte{0x60, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	tests := []struct {
		name string
		page []byte
		want []byte
	}{
		{"NAA", append([]byte{0, 0x83, 0, 20, 1, 3, 0, 16}, naa...), naa},
		{"no name", []byte{0, 0x83, 0, 0}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			old := blockdev.SysRoot
			blockdev.SysRoot = t.TempDir()
			t.Cleanup(func() { blockdev.SysRoot = old })
			_, path := image(t, 2*mib)
			dir := filepath.Join(blockdev.SysRoot, "block", filepath.Base(path), "device")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "vpd_pg83"), tc.page, 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := blockfs.Open(path, blockfs.Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
			info, _ := f.BlockDevice(context.Background())
			if tc.want == nil && info.SCSI != nil || tc.want != nil && (info.SCSI == nil || !bytes.Equal(info.SCSI.Designator, tc.want) || info.SCSI.DesignatorType != 3) {
				t.Fatalf("SCSI name %+v", info.SCSI)
			}
		})
	}
}

func smallImage(t *testing.T) string {
	_, p := image(t, mib)
	return p
}

func TestReservations(t *testing.T) {
	ctx := context.Background()
	name := &vfs.SCSIName{CodeSet: 1, DesignatorType: 3, Designator: []byte{1}}
	tests := []struct {
		name      string
		fail      string
		closeFail bool
		want      []string
		reserve   bool
		close     bool
	}{
		{"reserved", "", false, []string{"register", "reserve", "preempt", "release", "unregister"}, true, true},
		{"register fails", "register", false, []string{"register"}, false, true},
		{"reserve fails", "reserve", false, []string{"register", "reserve"}, false, true},
		{"preempt fails", "preempt", false, []string{"register", "reserve", "preempt", "release", "unregister"}, true, true},
		{"release fails", "release", false, []string{"register", "reserve", "preempt", "release", "unregister"}, true, false},
		{"close fails", "", true, []string{"register", "reserve", "preempt", "release", "unregister"}, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := &pr{fail: tc.fail}
			f, d := newFS(t, 2*mib, blockfs.Options{SCSI: name, PR: p})
			d.failClose.Store(tc.closeFail)
			if err := f.Reserve(ctx, 7); (err == nil) != tc.reserve {
				t.Fatalf("reserve: %v", err)
			}
			if tc.reserve {
				if err := f.Preempt(ctx, 7, 8); (err == nil) != (tc.fail != "preempt") {
					t.Fatalf("preempt: %v", err)
				}
			}
			if err := f.Close(); (err == nil) != tc.close {
				t.Fatalf("close: %v", err)
			}
			if !slices.Equal(p.calls, tc.want) {
				t.Fatalf("calls %v, want %v", p.calls, tc.want)
			}
		})
	}
	f, _ := newFS(t, 2*mib, blockfs.Options{})
	if err := f.Preempt(ctx, 1, 2); !errors.Is(err, vfs.ErrNotSupported) {
		t.Fatalf("preempt without reservations: %v", err)
	}
}

func TestReadWrite(t *testing.T) {
	ctx := context.Background()
	f, d := newFS(t, 4*mib, blockfs.Options{})
	h := create(t, f, "f")
	data := pattern(3*bs+100, 1)
	tests := []struct {
		name string
		off  uint64
		data []byte
	}{
		{"aligned", 0, data[:2*bs]},
		{"inside a written block", 10, data[:20]},
		{"across written blocks", bs - 5, data[:bs+10]},
		{"past the end", 3*bs + 100, data[:bs]},
		{"after a hole", 8 * bs, data},
		{"ends in a written block", 8*bs - 50, data[:60]},
		{"in a single block", 8*bs + 30, data[:3]},
	}
	want := []byte{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, st, err := f.Write(ctx, h, tc.data, tc.off, vfs.FileSync)
			if err != nil || n != len(tc.data) || st != vfs.FileSync {
				t.Fatalf("write: %d %v %v", n, st, err)
			}
			if end := int(tc.off) + len(tc.data); end > len(want) {
				want = append(want, make([]byte, end-len(want))...)
			}
			copy(want[tc.off:], tc.data)
			if got := read(t, f, h, 0, len(want)+10); !bytes.Equal(got, want) {
				t.Fatal("read back differs")
			}
		})
	}
	a, err := f.GetAttr(ctx, h)
	if err != nil || a.Size != uint64(len(want)) || a.Used != 10*bs {
		t.Fatalf("attr %+v %v", a, err)
	}
	if _, eof, err := f.Read(ctx, h, make([]byte, 10), a.Size); !eof || err != nil {
		t.Fatalf("read at the end: %v %v", eof, err)
	}
	if n, eof, err := f.Read(ctx, h, nil, 0); n != 0 || eof || err != nil {
		t.Fatalf("empty read: %d %v %v", n, eof, err)
	}
	if n, _, err := f.Write(ctx, h, nil, 0, vfs.FileSync); n != 0 || err != nil {
		t.Fatalf("empty write: %d %v", n, err)
	}
	if n, st, err := f.Write(ctx, h, data[:1], 0, vfs.Unstable); n != 1 || st != vfs.Unstable || err != nil {
		t.Fatalf("unstable write: %d %v %v", n, st, err)
	}
	if err := f.Commit(ctx, h, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Write(ctx, h, data, 1<<62, vfs.FileSync); !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("write past the limit: %v", err)
	}

	t.Run("errors", func(t *testing.T) {
		dir, _, err := f.Mkdir(ctx, root(t, f), "d", &vfs.SetAttr{})
		if err != nil {
			t.Fatal(err)
		}
		link, _, err := f.Symlink(ctx, root(t, f), "l", "f", &vfs.SetAttr{})
		if err != nil {
			t.Fatal(err)
		}
		stale := stale(t, f)
		for _, c := range []struct {
			h    vfs.Handle
			want error
		}{{dir, syscall.EISDIR}, {link, syscall.EINVAL}, {stale, vfs.ErrStale}} {
			if _, _, err := f.Read(ctx, c.h, make([]byte, 1), 0); !errors.Is(err, c.want) {
				t.Fatalf("read: %v, want %v", err, c.want)
			}
			if _, _, err := f.Write(ctx, c.h, data, 0, vfs.FileSync); !errors.Is(err, c.want) {
				t.Fatalf("write: %v, want %v", err, c.want)
			}
		}
		if err := f.Commit(ctx, stale, 0, 0); !errors.Is(err, vfs.ErrStale) {
			t.Fatalf("commit: %v", err)
		}
		for _, c := range []struct {
			name              string
			fail              *atomic.Bool
			off               uint64
			n                 int
			writes, reads, cm bool
		}{
			{"read", &d.failRead, 0, bs, true, false, true},
			{"read of the head", &d.failRead, 10, 10, false, false, true},
			{"read of the tail", &d.failRead, bs, 10, false, false, true},
			{"read of the last block", &d.failRead, 0, bs + 10, false, false, true},
			{"write", &d.failWrite, 0, bs, false, true, true},
			{"sync", &d.failSync, 0, bs, false, true, false},
		} {
			c.fail.Store(true)
			_, _, werr := f.Write(ctx, h, data[:c.n], c.off, vfs.FileSync)
			_, _, rerr := f.Read(ctx, h, make([]byte, 10), 0)
			cerr := f.Commit(ctx, h, 0, 0)
			c.fail.Store(false)
			if (werr == nil) != c.writes || (rerr == nil) != c.reads || (cerr == nil) != c.cm {
				t.Fatalf("%s: write %v, read %v, commit %v", c.name, werr, rerr, cerr)
			}
		}
	})
}

func TestSpace(t *testing.T) {
	ctx := context.Background()
	// 2 MiB, 1 reserved: 256 blocks.
	f, _ := newFS(t, 2*mib, blockfs.Options{})
	free := func() uint64 {
		t.Helper()
		s, err := f.StatFS(ctx, root(t, f))
		if err != nil {
			t.Fatal(err)
		}
		if s.TotalBytes != mib || s.AvailBytes != s.FreeBytes {
			t.Fatalf("statfs %+v", s)
		}
		return s.FreeBytes / bs
	}
	if got := free(); got != 256 {
		t.Fatalf("%d blocks free", got)
	}
	hs := map[string]vfs.Handle{}
	for _, n := range []string{"a", "b", "c", "d"} {
		hs[n] = create(t, f, n)
		if _, _, err := f.Write(ctx, hs[n], pattern(10*bs, n[0]), 0, vfs.FileSync); err != nil {
			t.Fatal(err)
		}
	}
	// Free b and d around c, then a: fragments coalesce.
	if err := f.Remove(ctx, root(t, f), "b"); err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(ctx, root(t, f), "c", root(t, f), "d"); err != nil {
		t.Fatal(err)
	}
	if got := free(); got != 236 {
		t.Fatalf("%d blocks free after removing two files", got)
	}
	// A link keeps the blocks.
	if err := f.Link(ctx, hs["a"], root(t, f), "a2"); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(ctx, root(t, f), "a"); err != nil {
		t.Fatal(err)
	}
	if got := free(); got != 236 {
		t.Fatalf("%d blocks free after removing a link", got)
	}
	// The next file spans the holes.
	e := create(t, f, "e")
	if _, _, err := f.Write(ctx, e, pattern(200*bs, 'e'), 0, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f, e, 0, 200*bs); !bytes.Equal(got, pattern(200*bs, 'e')) {
		t.Fatal("fragmented file reads back differently")
	}
	if got := read(t, f, hs["a"], 0, 10*bs); !bytes.Equal(got, pattern(10*bs, 'a')) {
		t.Fatal("neighbour changed")
	}
	if _, _, err := f.Write(ctx, e, pattern(40*bs, 'x'), 200*bs, vfs.FileSync); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("write past the space: %v", err)
	}
	if _, err := f.MapBlocks(ctx, e, 200*bs, 40*bs, true); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("map past the space: %v", err)
	}
	if err := f.Remove(ctx, root(t, f), "a2"); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(ctx, root(t, f), "e"); err != nil {
		t.Fatal(err)
	}
	if got := free(); got != 246 {
		t.Fatalf("%d blocks free in the end", got)
	}
	for _, err := range []error{
		f.Remove(ctx, root(t, f), "missing"),
		f.Rename(ctx, root(t, f), "missing", root(t, f), "x"),
	} {
		if !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("on a missing name: %v", err)
		}
	}
	if err := f.Rename(ctx, root(t, f), "d", root(t, f), "z"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.StatFS(ctx, stale(t, f)); err == nil {
		t.Fatal("statfs of a stale handle")
	}
}

func TestTruncate(t *testing.T) {
	ctx := context.Background()
	f, d := newFS(t, 4*mib, blockfs.Options{})
	h := create(t, f, "f")
	data := pattern(4*bs, 3)
	if _, _, err := f.Write(ctx, h, data, 0, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	size := func(n uint64) *vfs.SetAttr { return &vfs.SetAttr{Size: &n} }
	tests := []struct {
		name string
		size uint64
		used uint64
	}{
		{"into a block", bs + 10, 2 * bs},
		{"grown again", 3 * bs, 2 * bs},
		{"to a boundary", bs, bs},
		{"to zero", 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := f.SetAttr(ctx, h, size(tc.size), nil)
			if err != nil || a.Size != tc.size || a.Used != tc.used {
				t.Fatalf("attr %+v %v", a, err)
			}
		})
	}
	// The tail of the block cut into reads as zeros when grown again.
	if _, _, err := f.Write(ctx, h, data, 0, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	if _, err := f.SetAttr(ctx, h, size(10), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.SetAttr(ctx, h, size(bs), nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f, h, 0, bs); !bytes.Equal(got[:10], data[:10]) || !bytes.Equal(got[10:], make([]byte, bs-10)) {
		t.Fatal("old data past the truncation")
	}
	// Create with a size truncates as SETATTR does.
	if _, _, err := f.Create(ctx, root(t, f), "f", vfs.Unchecked, size(0), [8]byte{}); err != nil {
		t.Fatal(err)
	}
	if a, _ := f.GetAttr(ctx, h); a.Size != 0 || a.Used != 0 {
		t.Fatalf("created again: %+v", a)
	}
	if _, _, err := f.Create(ctx, root(t, f), "f", vfs.Guarded, nil, [8]byte{}); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("guarded create: %v", err)
	}
	t.Run("errors", func(t *testing.T) {
		if _, err := f.SetAttr(ctx, stale(t, f), size(0), nil); !errors.Is(err, vfs.ErrStale) {
			t.Fatalf("stale: %v", err)
		}
		dir, _, _ := f.Mkdir(ctx, root(t, f), "d", &vfs.SetAttr{})
		if _, err := f.SetAttr(ctx, dir, size(0), nil); err == nil {
			t.Fatal("truncated a directory")
		}
		for _, fail := range []*atomic.Bool{&d.failRead, &d.failWrite} {
			if _, _, err := f.Write(ctx, h, data, 0, vfs.FileSync); err != nil {
				t.Fatal(err)
			}
			fail.Store(true)
			_, serr := f.SetAttr(ctx, h, size(10), nil)
			_, _, cerr := f.Create(ctx, root(t, f), "f", vfs.Unchecked, size(5), [8]byte{})
			fail.Store(false)
			if serr == nil || cerr == nil {
				t.Fatalf("setattr %v, create %v", serr, cerr)
			}
		}
	})
}

func TestAttributes(t *testing.T) {
	ctx := context.Background()
	f, _ := newFS(t, 2*mib, blockfs.Options{UID: 7, GID: 8})
	h := create(t, f, "f")
	if _, _, err := f.Write(ctx, h, pattern(bs+1, 0), 0, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	if a, err := f.GetAttr(ctx, root(t, f)); err != nil || a.UID != 7 || a.GID != 8 {
		t.Fatalf("root %+v %v", a, err)
	}
	if _, a, err := f.Lookup(ctx, root(t, f), "f"); err != nil || a.Used != 2*bs {
		t.Fatalf("lookup %+v %v", a, err)
	}
	ents, _, _, err := f.ReadDir(ctx, root(t, f), 0, [8]byte{}, 10)
	if err != nil || len(ents) != 1 || ents[0].Attr.Used != 2*bs {
		t.Fatalf("readdir %+v %v", ents, err)
	}
	for _, err := range []error{
		func() error { _, err := f.GetAttr(ctx, stale(t, f)); return err }(),
		func() error { _, _, err := f.Lookup(ctx, root(t, f), "missing"); return err }(),
		func() error { _, _, _, err := f.ReadDir(ctx, stale(t, f), 0, [8]byte{}, 10); return err }(),
	} {
		if err == nil {
			t.Fatal("no error")
		}
	}
}

func TestMapBlocks(t *testing.T) {
	ctx := context.Background()
	f, _ := newFS(t, 4*mib, blockfs.Options{})
	h := create(t, f, "f")
	if _, _, err := f.Write(ctx, h, pattern(bs, 1), bs, vfs.FileSync); err != nil {
		t.Fatal(err)
	}
	states := func(xs []vfs.Extent) []vfs.ExtentState {
		var out []vfs.ExtentState
		for _, x := range xs {
			out = append(out, x.State)
		}
		return out
	}
	xs, err := f.MapBlocks(ctx, h, 10, 3*bs, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []vfs.ExtentState{vfs.ExtentHole, vfs.ExtentWritten, vfs.ExtentHole}
	if !slices.Equal(states(xs), want) || xs[0].FileOffset != 0 || xs[2].FileOffset != 2*bs || xs[2].Length != 2*bs {
		t.Fatalf("read map %+v", xs)
	}
	xs, err = f.MapBlocks(ctx, h, 0, 4*bs, true)
	if err != nil {
		t.Fatal(err)
	}
	want = []vfs.ExtentState{vfs.ExtentUnwritten, vfs.ExtentWritten, vfs.ExtentUnwritten}
	if !slices.Equal(states(xs), want) {
		t.Fatalf("write map %+v", xs)
	}
	// Written through the device, committed.
	if err := f.CommitBlocks(ctx, h, []vfs.Extent{{FileOffset: xs[2].FileOffset, Length: bs}}, 3*bs+6); err != nil {
		t.Fatal(err)
	}
	if a, _ := f.GetAttr(ctx, h); a.Size != 3*bs+6 {
		t.Fatalf("size %d after the commit", a.Size)
	}
	if err := f.CommitBlocks(ctx, h, []vfs.Extent{{FileOffset: 0, Length: bs}}, 1); err != nil {
		t.Fatal(err)
	}
	if a, _ := f.GetAttr(ctx, h); a.Size != 3*bs+6 {
		t.Fatalf("size %d after a commit inside", a.Size)
	}
	xs, _ = f.MapBlocks(ctx, h, 0, 4*bs, false)
	want = []vfs.ExtentState{vfs.ExtentWritten, vfs.ExtentWritten, vfs.ExtentWritten, vfs.ExtentUnwritten}
	if !slices.Equal(states(xs), want) {
		t.Fatalf("map once committed %+v", xs)
	}
	tests := []struct {
		name   string
		h      vfs.Handle
		ranges []vfs.Extent
		want   error
	}{
		{"unaligned", h, []vfs.Extent{{FileOffset: 1, Length: bs}}, syscall.EINVAL},
		{"partial", h, []vfs.Extent{{FileOffset: 0, Length: 10}}, syscall.EINVAL},
		{"empty", h, []vfs.Extent{{FileOffset: 0, Length: 0}}, syscall.EINVAL},
		{"unallocated", h, []vfs.Extent{{FileOffset: 0, Length: bs}, {FileOffset: 8 * bs, Length: bs}}, syscall.EINVAL},
		{"stale", stale(t, f), nil, vfs.ErrStale},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := f.CommitBlocks(ctx, tc.h, tc.ranges, 0); !errors.Is(err, tc.want) {
				t.Fatalf("commit: %v, want %v", err, tc.want)
			}
		})
	}
	for _, c := range []struct {
		h      vfs.Handle
		off, n uint64
		want   error
	}{{h, 0, 0, syscall.EINVAL}, {h, 1 << 62, 1, syscall.EINVAL}, {stale(t, f), 0, 1, vfs.ErrStale}} {
		if _, err := f.MapBlocks(ctx, c.h, c.off, c.n, false); !errors.Is(err, c.want) {
			t.Fatalf("map %d+%d: %v, want %v", c.off, c.n, err, c.want)
		}
	}
}
