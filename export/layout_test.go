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

package export_test

import (
	"context"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

// blockFS maps blocks, and has no reservations.
type blockFS struct{ vfs.FS }

func (blockFS) BlockDevice(context.Context) (*vfs.BlockDevice, error) { return &vfs.BlockDevice{}, nil }
func (blockFS) MapBlocks(context.Context, vfs.Handle, uint64, uint64, bool) ([]vfs.Extent, error) {
	return nil, nil
}
func (blockFS) CommitBlocks(context.Context, vfs.Handle, []vfs.Extent, uint64) error { return nil }

// scsiFS has reservations too.
type scsiFS struct{ blockFS }

func (scsiFS) Reserve(context.Context, uint64) error         { return nil }
func (scsiFS) Preempt(context.Context, uint64, uint64) error { return nil }

func TestBlockLayouts(t *testing.T) {
	mem := memfs.New(0, 0)
	block, scsi := export.LayoutBlock, export.LayoutSCSI
	tests := []struct {
		name    string
		fs      vfs.FS
		layouts []export.Layout
		ds      []string
		ok      bool
	}{
		{"block", blockFS{mem}, []export.Layout{block}, nil, true},
		{"scsi", scsiFS{blockFS{mem}}, []export.Layout{scsi}, nil, true},
		{"block and files", blockFS{mem}, []export.Layout{export.LayoutFiles, block}, []string{"ds:2049"}, false},
		{"block and scsi", scsiFS{blockFS{mem}}, []export.Layout{scsi, block}, nil, false},
		{"block with data servers", blockFS{mem}, []export.Layout{block}, []string{"ds:2049"}, false},
		{"block without a device", mem, []export.Layout{block}, nil, false},
		{"scsi without reservations", blockFS{mem}, []export.Layout{scsi}, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tb export.Table
			err := tb.Add(&export.Export{Path: "/e", FS: tc.fs, Layouts: tc.layouts, DataServers: tc.ds, StripeUnit: 64})
			if (err == nil) != tc.ok {
				t.Fatalf("Add: %v", err)
			}
		})
	}
}
