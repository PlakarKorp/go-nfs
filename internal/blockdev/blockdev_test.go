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

package blockdev_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/internal/blockdev"
)

func image(t *testing.T, size int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
	return path
}

func open(t *testing.T, path string, write bool) *blockdev.Device {
	t.Helper()
	d, err := blockdev.Open(path, write)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestIO(t *testing.T) {
	path := image(t, 4*blockdev.Align)
	d := open(t, path, true)
	if d.Size() != 4*blockdev.Align || d.Name() != path {
		t.Fatalf("%s of %d bytes", d.Name(), d.Size())
	}
	t.Logf("direct I/O: %v", d.Direct())
	big := make([]byte, 3*blockdev.Align+1)
	for i := range big {
		big[i] = byte(i * 13)
	}
	tests := []struct {
		name string
		p    []byte
		off  int64
	}{
		{"aligned or not", big[:2*blockdev.Align], 0},
		{"unaligned memory", big[1 : 1+blockdev.Align], 2 * blockdev.Align},
		{"nothing", nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if n, err := d.WriteAt(tc.p, tc.off); n != len(tc.p) || err != nil {
				t.Fatalf("write: %d %v", n, err)
			}
			if err := d.Sync(); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(tc.p)+1)[1:] // unaligned too
			if n, err := d.ReadAt(got, tc.off); n != len(tc.p) || err != nil || !bytes.Equal(got, tc.p) {
				t.Fatalf("read: %d %v", n, err)
			}
			raw, _ := os.ReadFile(path)
			if !bytes.Equal(raw[tc.off:tc.off+int64(len(tc.p))], tc.p) {
				t.Fatal("not on the device")
			}
		})
	}
	for _, c := range []struct {
		n   int
		off int64
	}{{blockdev.Align, 1}, {1, 0}, {blockdev.Align, -blockdev.Align}} {
		if _, err := d.ReadAt(make([]byte, c.n), c.off); !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("read of %d at %d: %v", c.n, c.off, err)
		}
		if _, err := d.WriteAt(make([]byte, c.n), c.off); !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("write of %d at %d: %v", c.n, c.off, err)
		}
	}
	if _, err := d.ReadAt(make([]byte, blockdev.Align), 4*blockdev.Align); err == nil {
		t.Fatal("read past the end")
	}
	ro := open(t, path, false)
	if _, err := ro.WriteAt(make([]byte, blockdev.Align), 0); err == nil {
		t.Fatal("wrote a device opened read only")
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ro.Close(); err == nil {
		t.Fatal("closed twice")
	}
	if err := ro.Sync(); err == nil {
		t.Fatal("synced once closed")
	}
}

func TestOpen(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(t.TempDir(), "missing"), fifo} {
		if d, err := blockdev.Open(p, true); err == nil {
			_ = d.Close()
			t.Fatalf("opened %s", p)
		}
	}
}

func TestLUName(t *testing.T) {
	naa := []byte{0x60, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	eui := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	desc := func(codeSet, assocType byte, id []byte) []byte {
		return append([]byte{codeSet, assocType, 0, byte(len(id))}, id...)
	}
	page := func(descs ...[]byte) []byte {
		body := bytes.Join(descs, nil)
		return append([]byte{0, 0x83, byte(len(body) >> 8), byte(len(body))}, body...)
	}
	tests := []struct {
		name string
		page []byte
		want *blockdev.Designator
	}{
		{"NAA", page(desc(1, 3, naa)), &blockdev.Designator{CodeSet: 1, Type: 3, ID: naa}},
		{"NAA first", page(desc(1, 2, eui), desc(2, 8, []byte("naa.x")), desc(1, 3, naa)), &blockdev.Designator{CodeSet: 1, Type: 3, ID: naa}},
		{"EUI-64", page(desc(1, 0x12, naa), desc(1, 2, eui)), &blockdev.Designator{CodeSet: 1, Type: 2, ID: eui}},
		{"of the target port", page(desc(1, 0x13, naa)), nil},
		{"ASCII", page(desc(2, 3, naa)), nil},
		{"truncated", page(desc(1, 3, naa))[:10], nil},
		{"short", []byte{0, 0x83}, nil},
		{"another page", []byte{0, 0x80, 0, 0}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := blockdev.LUName(tc.page)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("got %+v", got)
				}
				return
			}
			if err != nil || got.CodeSet != tc.want.CodeSet || got.Type != tc.want.Type || !bytes.Equal(got.ID, tc.want.ID) {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
	if _, err := blockdev.LUName(page()); !errors.Is(err, blockdev.ErrNoDesignator) {
		t.Fatalf("empty page: %v", err)
	}
}

func TestVPD83(t *testing.T) {
	old := blockdev.SysRoot
	blockdev.SysRoot = t.TempDir()
	t.Cleanup(func() { blockdev.SysRoot = old })
	dir := filepath.Join(blockdev.SysRoot, "block", "sdz", "device")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0x83, 0, 0}
	if err := os.WriteFile(filepath.Join(dir, "vpd_pg83"), want, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(blockdev.SysRoot, "block", "sdd"), 0o755); err != nil {
		t.Fatal(err)
	}
	// vpd_pg83 a directory: opens, does not read.
	if err := os.MkdirAll(filepath.Join(blockdev.SysRoot, "block", "sdy", "device", "vpd_pg83"), 0o755); err != nil {
		t.Fatal(err)
	}
	devs := t.TempDir()
	link := filepath.Join(devs, "wwn-0x60")
	if err := os.Symlink("sdz", link); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"sdz", "sdd", "sdy"} {
		if err := os.WriteFile(filepath.Join(devs, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := blockdev.VPD83(link)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%x %v", got, err)
	}
	for _, p := range []string{filepath.Join(devs, "missing"), filepath.Join(devs, "sdd"), filepath.Join(devs, "sdy")} {
		if _, err := blockdev.VPD83(p); err == nil {
			t.Fatalf("read the page of %s", p)
		}
	}
}
