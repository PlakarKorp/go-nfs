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

package vfs

import "context"

// ExtentState is what a range of a file holds on a block device.
type ExtentState uint8

// Extent states, those of pNFS block layouts (RFC 5663 2.3.1).
const (
	// ExtentWritten is storage holding the file's data.
	ExtentWritten ExtentState = iota + 1
	// ExtentUnwritten is storage allocated but never written: it reads
	// as zeros, and becomes ExtentWritten once committed.
	ExtentUnwritten
	// ExtentHole is no storage: it reads as zeros.
	ExtentHole
)

// Extent maps a range of a file onto a block device.
type Extent struct {
	FileOffset uint64
	Length     uint64
	// StorageOffset is where the range is on the device, unless it is
	// a hole.
	StorageOffset uint64
	State         ExtentState
}

// SignatureComponent is bytes found on a device: at Offset, from the end
// of the device when negative.
type SignatureComponent struct {
	Offset   int64
	Contents []byte
}

// SCSIName names a SCSI logical unit, from its Device Identification VPD
// page (SPC-4 7.8.6).
type SCSIName struct {
	CodeSet        uint8
	DesignatorType uint8
	Designator     []byte
}

// BlockDevice describes the device of a BlockLayouts file system.
type BlockDevice struct {
	// Size is the size of the device in bytes, BlockSize its allocation
	// unit: a power of two from 512 to 4096.
	Size      uint64
	BlockSize uint32
	// Signature tells the device from others, all components matching.
	Signature []SignatureComponent
	// SCSI is the name of the device if it is a SCSI logical unit, nil
	// otherwise.
	SCSI *SCSIName
}

// BlockLayouts is implemented by file systems keeping the data of their
// regular files in extents of a block device, which servers let clients
// read and write directly with pNFS block and SCSI layouts (RFC 5663,
// RFC 8154). Clients write whole blocks; the data they write into
// unwritten extents reads as zeros until committed.
type BlockLayouts interface {
	// BlockDevice describes the device.
	BlockDevice(ctx context.Context) (*BlockDevice, error)
	// MapBlocks returns the extents of a regular file covering length
	// bytes at off, both rounded out to whole blocks, in file order.
	// With write, it allocates the holes, as unwritten extents.
	MapBlocks(ctx context.Context, h Handle, off, length uint64, write bool) ([]Extent, error)
	// CommitBlocks marks the ranges of a file clients wrote, block
	// aligned and allocated, written, and grows the file to size if it
	// is larger. Only FileOffset and Length of the ranges are used.
	CommitBlocks(ctx context.Context, h Handle, ranges []Extent, size uint64) error
}

// PersistentReservations is implemented by BlockLayouts file systems on
// SCSI devices, whose persistent reservations fence clients off (RFC
// 8154 2.4.10).
type PersistentReservations interface {
	// Reserve registers key and holds the reservation "Exclusive
	// Access - Registrants Only" with it: only initiators registered
	// may then access the device.
	Reserve(ctx context.Context, key uint64) error
	// Preempt removes the registration of key victim, aborting its
	// commands, with the reservation held with key.
	Preempt(ctx context.Context, key, victim uint64) error
}
