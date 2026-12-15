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

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/server"
	"github.com/PlakarKorp/go-nfs/vfs/blockfs"
)

// image returns an empty image file of 4 MiB.
func image(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, 4<<20); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseBlockExport(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		opts   string
		layout export.Layout
		wwn    []byte
	}{
		{"block", ",layout=block", export.LayoutBlock, nil},
		{"scsi", ",layout=scsi,wwn=0x6001405f1e2a3b4c5d4e6f8a9b0c1d2f", export.LayoutSCSI,
			[]byte{0x60, 0x01, 0x40, 0x5f, 0x1e, 0x2a, 0x3b, 0x4c, 0x5d, 0x4e, 0x6f, 0x8a, 0x9b, 0x0c, 0x1d, 0x2f}},
		{"wwn of 8 bytes", ",layout=scsi,wwn=6001405f1e2a3b4c", export.LayoutSCSI, []byte{0x60, 0x01, 0x40, 0x5f, 0x1e, 0x2a, 0x3b, 0x4c}},
		{"no layout", "", 0, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, err := parseExport("/b=dev:" + image(t) + tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeFS(e) })
			if tc.layout != 0 && !slices.Equal(e.Layouts, []export.Layout{tc.layout}) || tc.layout == 0 && e.Layouts != nil {
				t.Fatalf("layouts %v", e.Layouts)
			}
			dev, err := e.FS.(*blockfs.FS).BlockDevice(ctx)
			if err != nil || dev.Size != 4<<20 {
				t.Fatalf("device %+v %v", dev, err)
			}
			if tc.wwn != nil && (dev.SCSI == nil || !bytes.Equal(dev.SCSI.Designator, tc.wwn) || dev.SCSI.DesignatorType != 3) {
				t.Fatalf("SCSI name %+v", dev.SCSI)
			}
		})
	}
	for _, bad := range []string{
		"/b=dev:" + filepath.Join(t.TempDir(), "missing"),
		"/b=dev:" + image(t) + ",wwn=xyz",
		"/b=dev:" + image(t) + ",wwn=6001405f1e2a3b4",
		"/b=dev:" + image(t) + ",what",
	} {
		if _, err := parseExport(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestRunBlock serves an image file with block layouts.
func TestRunBlock(t *testing.T) {
	img := image(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	code := run(ctx, []string{"-listen", "127.0.0.1:0", "-portmap", "", "/b=dev:" + img + ",squash=none,layout=block"}, &stderr, func(s *server.Server) {
		defer cancel()
		f, err := nfs4.Mount(ctx, "127.0.0.1", "/b", &nfs4.Options{Port: s.Addr().(*net.TCPAddr).Port, Minor: 1})
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close(ctx) }()
		data := bytes.Repeat([]byte("blockfs!"), 1<<13)
		if err := f.WriteFile(ctx, "f", data, 0o644); err != nil {
			t.Error(err)
		}
		if got, err := f.ReadFile(ctx, "f"); err != nil || !bytes.Equal(got, data) {
			t.Errorf("read back %d bytes, %v", len(got), err)
		}
	})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	// Closed with the server: the image opens again.
	fs, err := blockfs.Open(img, blockfs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = fs.Close()

	for _, args := range [][]string{
		{"/b=dev:" + img + ",layout=flexfiles"},
		{"/b=dev:" + img + ",layout=scsi", "/x=mem,what"},
	} {
		if code := run(context.Background(), append([]string{"-listen", "127.0.0.1:0", "-portmap", ""}, args...), &stderr, nil); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}
