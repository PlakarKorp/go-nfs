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
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/xdr"
)

var errDevice = errors.New("device error")

// volLab is a /dev and /sys holding the image of a blockfs as Linux
// shows disks: sdb by signature, by-id/wwn-0x... by SCSI name.
type volLab struct {
	dev, sys string

	mu        sync.Mutex
	registers []string
	regErr    error

	failRead, failWrite, failSync atomic.Bool
}

// imgDevice is a device of a volLab.
type imgDevice struct {
	nfs4.Device
	lab *volLab
}

func (d *imgDevice) ReadAt(p []byte, off int64) (int, error) {
	if d.lab.failRead.Load() {
		return 0, errDevice
	}
	return d.Device.ReadAt(p, off)
}

func (d *imgDevice) WriteAt(p []byte, off int64) (int, error) {
	if d.lab.failWrite.Load() {
		return 0, errDevice
	}
	return d.Device.WriteAt(p, off)
}

func (d *imgDevice) Sync() error {
	if d.lab.failSync.Load() {
		return errDevice
	}
	return d.Device.Sync()
}

func (d *imgDevice) Register(old, new uint64, ignore bool) error {
	d.lab.mu.Lock()
	defer d.lab.mu.Unlock()
	d.lab.registers = append(d.lab.registers, fmt.Sprintf("%#x->%#x", old, new))
	return d.lab.regErr
}

func (v *volLab) calls() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.registers)
}

// newVolLab shows img as disk sdb named wwn-0x<wwn>, next to an empty
// disk and a disk without a device node, until the test ends.
func newVolLab(t *testing.T, img string, wwn []byte) *volLab {
	t.Helper()
	root := t.TempDir()
	v := &volLab{dev: filepath.Join(root, "dev"), sys: filepath.Join(root, "sys")}
	for _, d := range []string{"sda", "sdb", "sdc"} {
		if err := os.MkdirAll(filepath.Join(v.sys, "block", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	byID := filepath.Join(v.dev, "disk", "by-id")
	if err := os.MkdirAll(byID, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v.dev, "sda"), make([]byte, 2<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{filepath.Join(v.dev, "sdb"), filepath.Join(byID, "wwn-0x"+hex.EncodeToString(wwn))} {
		if err := os.Symlink(img, l); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(nfs4.SetVolumes(v.dev, v.sys, func(path string, write bool) (nfs4.Device, error) {
		d, err := nfs4.OpenDevice(path, write)
		if err != nil {
			return nil, err
		}
		return &imgDevice{Device: d, lab: v}, nil
	}))
	return v
}

var wwn = []byte{0x60, 1, 2, 3, 4, 5, 6, 7}

// blockProxy is a proxy in front of a server whose /mem is a blockfs
// serving layouts of type layout, its device found through a volLab.
func blockProxy(t *testing.T, layout export.Layout) (*proxy, *volLab, *blockFault) {
	t.Helper()
	var pr *prLog
	if layout == export.LayoutSCSI {
		pr = &prLog{}
	}
	bf := newBlockFS(t, 8<<20, pr)
	p := newProxyOf(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: bf, Squash: export.SquashNone, Layouts: []export.Layout{layout}}))
	return p, newVolLab(t, bf.img, wwn), bf
}

// blockServer is a server whose /mem is a blockfs serving layouts of
// type layout, its device found through a volLab; it returns a client of
// minor version 1 and one without layouts.
func blockServer(t *testing.T, layout export.Layout) (f, plain *nfs4.FS, vols *volLab) {
	t.Helper()
	var pr *prLog
	if layout == export.LayoutSCSI {
		pr = &prLog{}
	}
	bf := newBlockFS(t, 8<<20, pr)
	vols = newVolLab(t, bf.img, wwn)
	port, _ := serveTab(t, &nfs4.Server{}, table(t, &export.Export{Path: "/mem", FS: bf, Squash: export.SquashNone, Layouts: []export.Layout{layout}}), "127.0.0.1:0")
	tg := target{host: "127.0.0.1", port: port, export: "/mem"}
	return mount(t, tg, 1), mount(t, tg, nfs4.MinorV40), vols
}

func payload(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i*31+i/4096)
	}
	return b
}

// TestBlockClient: a client reading and writing files on the device of
// block and SCSI layouts.
func TestBlockClient(t *testing.T) {
	ctx := context.Background()
	for _, layout := range []export.Layout{export.LayoutBlock, export.LayoutSCSI} {
		t.Run(fmt.Sprint(layout), func(t *testing.T) {
			f, plain, vols := blockServer(t, layout)
			data := payload(5*blk+100, 1)
			if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := plain.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("on the server: %d bytes, %v", len(got), err)
			}
			if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("read back: %d bytes, %v", len(got), err)
			}
			if st := f.Client.Stats(); st.LayoutIO < 2 || st.LayoutFallbacks != 0 {
				t.Fatalf("stats %+v", st)
			}
			if layout == export.LayoutSCSI && len(vols.calls()) != 1 {
				t.Fatalf("registrations %v", vols.calls())
			}

			// Writes inside blocks, across them, past a hole.
			want := slices.Clone(data)
			rw, err := f.OpenFile(ctx, "f", os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rw.Close() }()
			for _, w := range []struct {
				off int
				n   int
			}{{10, 5}, {blk - 3, 7}, {2 * blk, blk}, {12*blk + 7, 2*blk + 1}, {12*blk + 100, 10}} {
				b := payload(w.n, byte(w.off))
				if _, err := rw.WriteAt(b, int64(w.off)); err != nil {
					t.Fatal(err)
				}
				if end := w.off + w.n; end > len(want) {
					want = append(want, make([]byte, end-len(want))...)
				}
				copy(want[w.off:], b)
			}
			for _, fs := range []*nfs4.FS{f, plain} {
				if got, err := fs.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("after the writes: %d bytes, %v", len(got), err)
				}
			}
			buf := make([]byte, 100)
			if n, err := rw.ReadAt(buf, int64(len(want))); n != 0 || err == nil {
				t.Fatalf("read at the end: %d %v", n, err)
			}

			// Grown by another client: the hole reads as zeros.
			if err := plain.Truncate(ctx, "f", int64(len(want)+3*blk)); err != nil {
				t.Fatal(err)
			}
			want = append(want, make([]byte, 3*blk)...)
			if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("grown: %d bytes, %v", len(got), err)
			}
			if st := f.Client.Stats(); st.LayoutFallbacks != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

// TestBlockClientFailures: I/O the device fails goes to the server, and
// the device is looked up again.
func TestBlockClientFailures(t *testing.T) {
	ctx := context.Background()
	p, vols, _ := blockProxy(t, export.LayoutSCSI)
	f := p.mount(t, nfs4.Options{Minor: 1})
	plain := p.mount(t, nfs4.Options{NoLayouts: true})
	data := payload(3*blk, 2)
	if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		fail  func()
		write bool
	}{
		{"write", func() { vols.failWrite.Store(true) }, true},
		{"sync", func() { vols.failSync.Store(true) }, true},
		{"read of a partial block", func() { vols.failRead.Store(true) }, true},
		{"read of the last block", func() { vols.failRead.Store(true) }, true},
		{"read", func() { vols.failRead.Store(true) }, false},
		{"commit", func() {
			p.fail(&fault{op: nfs4.OP_LAYOUTCOMMIT, st: nfs4.NFS4ERR_SERVERFAULT, n: 1})
		}, true},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			file, err := f.OpenFile(ctx, "f", os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if _, err := file.ReadAt(make([]byte, blk), 0); err != nil { // the layout first
				t.Fatal(err)
			}
			st := f.Client.Stats()
			regs := len(vols.calls())
			tc.fail()
			b := payload(blk+10, byte(10+i))[:blk]
			off := int64(blk)
			switch tc.name {
			case "read of a partial block":
				b, off = b[:10], 5
			case "read of the last block":
				b, off = b[:blk+10:blk+10], 0
			}
			if tc.write {
				if _, err := file.WriteAt(b, off); err != nil {
					t.Fatal(err)
				}
				copy(data[off:], b)
			} else if _, err := file.ReadAt(make([]byte, blk), 0); err != nil {
				t.Fatal(err)
			}
			vols.failRead.Store(false)
			vols.failWrite.Store(false)
			vols.failSync.Store(false)
			if got := f.Client.Stats(); got.LayoutFallbacks != st.LayoutFallbacks+1 {
				t.Fatalf("stats %+v", got)
			}
			if got, err := plain.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("on the server: %d bytes, %v", len(got), err)
			}
			// The device back, the next I/O uses it again.
			if _, err := file.WriteAt(data[:blk], 0); err != nil {
				t.Fatal(err)
			}
			if got := f.Client.Stats(); got.LayoutIO == st.LayoutIO {
				t.Fatalf("stats %+v", got)
			}
			if tc.name != "commit" && len(vols.calls()) != regs+2 { // unregistered, registered again
				t.Fatalf("registrations %v", vols.calls())
			}
		})
	}

	t.Run("two files", func(t *testing.T) {
		var files []*nfs4.File
		for _, n := range []string{"a", "b"} {
			file, err := f.OpenFile(ctx, n, os.O_RDWR|os.O_CREATE, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if _, err := file.WriteAt(data[:blk], 0); err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
		st := f.Client.Stats()
		vols.failWrite.Store(true)
		for _, file := range files {
			if _, err := file.WriteAt(data[:blk], 0); err != nil {
				t.Fatal(err)
			}
		}
		vols.failWrite.Store(false)
		if got := f.Client.Stats(); got.LayoutFallbacks != st.LayoutFallbacks+2 {
			t.Fatalf("stats %+v", got)
		}
	})

	t.Run("size unknown", func(t *testing.T) {
		file, err := f.Open(ctx, "f")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		if _, err := file.ReadAt(make([]byte, blk), 0); err != nil {
			t.Fatal(err)
		}
		if err := plain.WriteFile(ctx, "f", append(slices.Clone(data), data...), 0o644); err != nil {
			t.Fatal(err)
		}
		data = append(data, data...)
		p.fail(&fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_SERVERFAULT, n: 1, only: getattrOps})
		got := make([]byte, 2*blk)
		if n, err := file.ReadAt(got, int64(len(data)/2)); n != len(got) || err != nil || !bytes.Equal(got, data[len(data)/2:][:2*blk]) {
			t.Fatalf("read past the size known: %d %v", n, err)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		file, err := f.Open(cctx, "f")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		if _, err := file.ReadAt(make([]byte, blk), 0); err != nil {
			t.Fatal(err)
		}
		vols.failRead.Store(true)
		cancel()
		_, err = file.ReadAt(make([]byte, blk), 0)
		vols.failRead.Store(false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("read once cancelled: %v", err)
		}
	})
}

// TestBlockClientRecall: a layout recalled for another client's change is
// given back.
func TestBlockClientRecall(t *testing.T) {
	ctx := context.Background()
	f, other, _ := blockServer(t, export.LayoutBlock)
	data := payload(4*blk, 3)
	if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenFile(ctx, "f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.WriteAt(data[:blk], 0); err != nil {
		t.Fatal(err)
	}
	if err := other.Truncate(ctx, "f", blk); err != nil {
		t.Fatal(err)
	}
	if st := f.Client.Stats(); st.Recalls != 1 {
		t.Fatalf("stats %+v", st)
	}
	if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data[:blk]) {
		t.Fatalf("after the truncation: %d bytes, %v", len(got), err)
	}
}

// TestBlockClientExtents: layouts read, then written, keep the extents
// the client has.
func TestBlockClientExtents(t *testing.T) {
	ctx := context.Background()
	p, _, _ := blockProxy(t, export.LayoutBlock)
	var gets atomic.Int64
	p.hooks(func(args *nfs4.COMPOUND4args) {
		for _, op := range args.Argarray {
			if op.Argop == nfs4.OP_LAYOUTGET {
				gets.Add(1)
			}
		}
	}, nil)
	f := p.mount(t, nfs4.Options{Minor: 1})
	data := payload(3*blk, 4)
	if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
		t.Fatal(err)
	}
	file, err := f.OpenFile(ctx, "f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.ReadAt(make([]byte, 3*blk), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt(data[:blk], blk); err != nil {
		t.Fatal(err)
	}
	n := gets.Load()
	for _, off := range []int64{0, 2 * blk} {
		if _, err := file.ReadAt(make([]byte, blk), off); err != nil {
			t.Fatal(err)
		}
	}
	if got := gets.Load(); got != n {
		t.Fatalf("%d more LAYOUTGETs", got-n)
	}
}

// TestBlockClientShortLayout: what a layout does not cover is read from
// and written to the server.
func TestBlockClientShortLayout(t *testing.T) {
	ctx := context.Background()
	p, _, _ := blockProxy(t, export.LayoutBlock)
	f := p.mount(t, nfs4.Options{Minor: 1})
	data := payload(3*blk, 8)
	if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
		t.Fatal(err)
	}
	// shorten cuts the layouts of mode to their first block.
	shorten := func(mode nfs4.Layoutiomode4) {
		p.hooks(nil, func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
			for _, r := range res.Resarray {
				if r.Oplayoutget == nil || r.Oplayoutget.LogrResok4 == nil || r.Oplayoutget.LogrResok4.LogrLayout[0].LoIomode != mode {
					continue
				}
				lo := &r.Oplayoutget.LogrResok4.LogrLayout[0]
				var bl nfs4.PnfsBlockLayout4
				_ = xdr.Unmarshal(lo.LoContent.LocBody, &bl)
				bl.BloExtents = bl.BloExtents[:1]
				bl.BloExtents[0].BexLength = blk
				lo.LoLength = blk
				lo.LoContent.LocBody, _ = xdr.Marshal(&bl)
			}
		})
	}
	shorten(nfs4.LAYOUTIOMODE4_READ)
	file, err := f.Open(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	io := f.Client.Stats().LayoutIO
	got := make([]byte, len(data))
	if n, err := file.ReadAt(got, 0); n != len(data) || (err != nil && n != len(data)) || !bytes.Equal(got, data) {
		t.Fatalf("read: %d %v", n, err)
	}
	if st := f.Client.Stats(); st.LayoutIO != io {
		t.Fatalf("stats %+v", st)
	}

	shorten(nfs4.LAYOUTIOMODE4_RW)
	if err := f.WriteFile(ctx, "g", data, 0o644); err != nil {
		t.Fatal(err)
	}
	p.hooks(nil, nil)
	if got, err := f.ReadFile(ctx, "g"); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes, %v", len(got), err)
	}
	if st := f.Client.Stats(); st.LayoutIO != io+1 {
		t.Fatalf("stats %+v, want the read back only on the device", st)
	}
}

// TestBlockClientUnusable: layouts and devices the client cannot use
// leave the I/O on the server.
func TestBlockClientUnusable(t *testing.T) {
	ctx := context.Background()
	onLayout := func(fn func(*nfs4.PnfsBlockLayout4)) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
		return func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
			for _, r := range res.Resarray {
				if r.Oplayoutget == nil || r.Oplayoutget.LogrResok4 == nil {
					continue
				}
				lo := &r.Oplayoutget.LogrResok4.LogrLayout[0]
				var bl nfs4.PnfsBlockLayout4
				_ = xdr.Unmarshal(lo.LoContent.LocBody, &bl)
				fn(&bl)
				lo.LoContent.LocBody, _ = xdr.Marshal(&bl)
			}
		}
	}
	onDevice := func(body []byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
		return func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
			for _, r := range res.Resarray {
				if r.Opgetdeviceinfo != nil && r.Opgetdeviceinfo.GdirResok4 != nil {
					r.Opgetdeviceinfo.GdirResok4.GdirDeviceAddr.DaAddrBody = body
				}
			}
		}
	}
	sigs := func(cs ...nfs4.PnfsBlockSigComponent4) []byte {
		b, _ := xdr.Marshal(&nfs4.PnfsBlockDeviceaddr4{BdaVolumes: []nfs4.PnfsBlockVolume4{{Type: nfs4.PNFS_BLOCK_VOLUME_SIMPLE,
			BvSimpleInfo: &nfs4.PnfsBlockSimpleVolumeInfo4{BsvDs: cs}}}})
		return b
	}
	scsi := func(codeSet nfs4.PnfsScsiCodeSet, typ nfs4.PnfsScsiDesignatorType, id []byte) []byte {
		b, _ := xdr.Marshal(&nfs4.PnfsScsiDeviceaddr4{SdaVolumes: []nfs4.PnfsScsiVolume4{{Type: nfs4.PNFS_SCSI_VOLUME_BASE,
			SvSimpleInfo: &nfs4.PnfsScsiBaseVolumeInfo4{SbvCodeSet: codeSet, SbvDesignatorType: typ, SbvDesignator: id, SbvPrKey: 7}}}})
		return b
	}
	ext := func(fn func(e *nfs4.PnfsBlockExtent4)) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
		return onLayout(func(bl *nfs4.PnfsBlockLayout4) { fn(&bl.BloExtents[0]) })
	}
	tests := []struct {
		name   string
		layout export.Layout
		// post rewrites results, given the device label; setup the lab.
		post  func(label []byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res)
		setup func(v *volLab)
		used  bool
		fault *fault
	}{
		{"device unknown", export.LayoutBlock, nil, nil, false, &fault{op: nfs4.OP_GETDEVICEINFO, st: nfs4.NFS4ERR_NOENT, n: 1}},
		{"label from the end", export.LayoutBlock, func(l []byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(sigs(nfs4.PnfsBlockSigComponent4{BscSigOffset: -8 << 20, BscContents: l}))
		}, nil, true, nil},
		{"no signature", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) { return onDevice(sigs()) }, nil, false, nil},
		{"another signature", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(sigs(nfs4.PnfsBlockSigComponent4{BscContents: []byte("other")}))
		}, nil, false, nil},
		{"past the end", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(sigs(nfs4.PnfsBlockSigComponent4{BscSigOffset: 8 << 20, BscContents: []byte("x")}))
		}, nil, false, nil},
		{"before the start", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(sigs(nfs4.PnfsBlockSigComponent4{BscSigOffset: -9 << 20, BscContents: []byte("x")}))
		}, nil, false, nil},
		{"signature too long", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(sigs(nfs4.PnfsBlockSigComponent4{BscContents: make([]byte, 5000)}))
		}, nil, false, nil},
		{"no disks", export.LayoutBlock, nil, func(v *volLab) { _ = os.RemoveAll(filepath.Join(v.sys, "block")) }, false, nil},
		{"garbled device", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) { return onDevice([]byte{1}) }, nil, false, nil},
		{"garbled SCSI device", export.LayoutSCSI, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) { return onDevice([]byte{1}) }, nil, false, nil},
		{"EUI-64", export.LayoutSCSI, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(scsi(nfs4.PS_CODE_SET_BINARY, nfs4.PS_DESIGNATOR_EUI64, wwn))
		}, nil, true, nil},
		{"ASCII name", export.LayoutSCSI, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(scsi(nfs4.PS_CODE_SET_ASCII, nfs4.PS_DESIGNATOR_NAA, wwn))
		}, nil, false, nil},
		{"NAA of 12 bytes", export.LayoutSCSI, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(scsi(nfs4.PS_CODE_SET_BINARY, nfs4.PS_DESIGNATOR_NAA, make([]byte, 12)))
		}, nil, false, nil},
		{"no such disk", export.LayoutSCSI, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onDevice(scsi(nfs4.PS_CODE_SET_BINARY, nfs4.PS_DESIGNATOR_NAA, make([]byte, 16)))
		}, nil, false, nil},
		{"not registered", export.LayoutSCSI, nil, func(v *volLab) { v.regErr = errDevice }, false, nil},
		{"copy on write", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return ext(func(e *nfs4.PnfsBlockExtent4) { e.BexState = nfs4.PNFS_BLOCK_READ_DATA })
		}, nil, false, nil},
		{"misaligned", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return ext(func(e *nfs4.PnfsBlockExtent4) { e.BexStorageOffset++ })
		}, nil, false, nil},
		{"out of order", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return onLayout(func(bl *nfs4.PnfsBlockLayout4) { bl.BloExtents = append(bl.BloExtents, bl.BloExtents[0]) })
		}, nil, false, nil},
		{"garbled layout", export.LayoutBlock, func([]byte) func(*nfs4.COMPOUND4args, *nfs4.COMPOUND4res) {
			return func(_ *nfs4.COMPOUND4args, res *nfs4.COMPOUND4res) {
				for _, r := range res.Resarray {
					if r.Oplayoutget != nil && r.Oplayoutget.LogrResok4 != nil {
						r.Oplayoutget.LogrResok4.LogrLayout[0].LoContent.LocBody = []byte{1}
					}
				}
			}
		}, nil, false, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, vols, bf := blockProxy(t, tc.layout)
			dev, _ := bf.BlockDevice(ctx)
			if tc.post != nil {
				p.hooks(nil, tc.post(dev.Signature[0].Contents))
			}
			if tc.setup != nil {
				tc.setup(vols)
			}
			if tc.fault != nil {
				p.fail(tc.fault)
			}
			f := p.mount(t, nfs4.Options{Minor: 1})
			data := payload(2*blk, 5)
			if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := p.mount(t, nfs4.Options{NoLayouts: true}).ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("on the server: %d bytes, %v", len(got), err)
			}
			if used := f.Client.Stats().LayoutIO > 0; used != tc.used {
				t.Fatalf("stats %+v", f.Client.Stats())
			}
		})
	}
}

// TestBlockClientTypes: the client asks for the layout type the export
// serves, files layouts where it finds no devices.
func TestBlockClientTypes(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		volumes bool
		layouts []nfs4.Layouttype4
		fault   *fault
		used    bool
	}{
		{"devices", true, nil, nil, true},
		{"no devices", false, nil, nil, false},
		// Asked for where it finds no devices.
		{"no devices, block asked for", false, []nfs4.Layouttype4{nfs4.LAYOUT4_BLOCK_VOLUME}, nil, false},
		{"layout types unknown", true, nil, &fault{op: nfs4.OP_GETATTR, st: nfs4.NFS4ERR_SERVERFAULT, n: 1, only: getattrOps,
			when: func(op *nfs4.NfsArgop4) bool { return op.Opgetattr.AttrRequest.Has(nfs4.FATTR4_FS_LAYOUT_TYPES) }}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := blockProxy(t, export.LayoutBlock)
			if !tc.volumes {
				t.Cleanup(nfs4.SetVolumes("", "", nil))
			}
			if tc.fault != nil {
				p.fail(tc.fault)
			}
			f := p.mount(t, nfs4.Options{Minor: 1, Layouts: tc.layouts})
			if err := f.WriteFile(ctx, "f", payload(blk, 6), 0o644); err != nil {
				t.Fatal(err)
			}
			if used := f.Client.Stats().LayoutIO > 0; used != tc.used {
				t.Fatalf("stats %+v", f.Client.Stats())
			}
		})
	}
	// A server serving files layouts only.
	l := newPNFSLab(t, &nfs4.Server{})
	newVolLab(t, filepath.Join(t.TempDir(), "none"), wwn)
	f := mountExport(t, l.port, "/mem")
	if err := f.WriteFile(ctx, "f", payload(blk, 7), 0o644); err != nil {
		t.Fatal(err)
	}
	if st := f.Client.Stats(); st.LayoutIO == 0 {
		t.Fatalf("stats %+v", st)
	}
}

// TestOpenDevice: the devices the client opens.
func TestOpenDevice(t *testing.T) {
	img := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(img, make([]byte, blk), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := nfs4.OpenDevice(img, false)
	if err != nil {
		t.Fatal(err)
	}
	if d.Size() != blk {
		t.Fatalf("size %d", d.Size())
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := nfs4.OpenDevice(filepath.Join(t.TempDir(), "missing"), false); err == nil {
		t.Fatal("opened a missing device")
	}
}

// TestBlockClientCallbacks: CB_LAYOUTRECALL of block layouts, RFC 8881
// 20.3.
func TestBlockClientCallbacks(t *testing.T) {
	ctx := context.Background()
	l := newBlockLab(t, &nfs4.Server{})
	newVolLab(t, l.blk.img, wwn)
	f, err := nfs4.Mount(ctx, "127.0.0.1", "/blk", &nfs4.Options{Port: l.port, Minor: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(ctx) }()
	c := &dirClient{FS: f, t: t, l: &dirLab{cbLab: l.cbLab}, conn: <-l.conns}
	file, err := f.OpenFile(ctx, "f", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.WriteAt(payload(blk, 9), 0); err != nil {
		t.Fatal(err)
	}
	recall := func(typ nfs4.Layouttype4) nfs4.NfsCbArgop4 {
		return nfs4.NfsCbArgop4{Argop: nfs4.OP_CB_LAYOUTRECALL, Opcblayoutrecall: &nfs4.CBLAYOUTRECALL4args{
			CloraType: typ, CloraIomode: nfs4.LAYOUTIOMODE4_ANY, CloraRecall: nfs4.Layoutrecall4{LorRecalltype: nfs4.LAYOUTRECALL4_ALL}}}
	}
	tests := []struct {
		name string
		typ  nfs4.Layouttype4
		want nfs4.Nfsstat4
	}{
		{"unknown type", 99, nfs4.NFS4ERR_NOMATCHING_LAYOUT},
		{"another type", nfs4.LAYOUT4_SCSI, nfs4.NFS4ERR_NOMATCHING_LAYOUT},
		{"its type", nfs4.LAYOUT4_BLOCK_VOLUME, nfs4.NFS4_OK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if res := c.cb(recall(tc.typ)); res.Status != tc.want {
				t.Fatalf("got %v, want %v", res.Status, tc.want)
			}
		})
	}
}
