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

// Package blockdev reads and writes block devices and image files
// past the page cache where the system allows it (O_DIRECT on Linux):
// with pNFS block layouts, clients and the server write the same device
// and a cached copy would be stale. It also issues SCSI persistent
// reservations, with the block PR ioctls of Linux (linux/pr.h), and
// reads the names of SCSI logical units.
package blockdev

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

// Align is the alignment of every I/O: offsets, lengths and, for direct
// I/O, memory.
const Align = 4096

// Reservation types of linux/pr.h.
const (
	// ExclusiveAccessRegOnly lets only registered initiators access the
	// device: SPC-4 "Exclusive Access - Registrants Only".
	ExclusiveAccessRegOnly = 4
)

// Device is an open block device or image file.
type Device struct {
	f    *os.File
	size uint64
	// direct is set when the page cache is bypassed.
	direct bool
}

// Open opens the device or image file at path, for writing too if write
// is set.
func Open(path string, write bool) (*Device, error) {
	f, direct, err := openFile(path, write)
	if err != nil {
		return nil, fmt.Errorf("blockdev: %w", err)
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close() // the seek error says more
		return nil, fmt.Errorf("blockdev: %s: %w", path, err)
	}
	return &Device{f: f, size: uint64(size), direct: direct}, nil
}

// Name returns the path the device was opened with.
func (d *Device) Name() string { return d.f.Name() }

// Size returns the size of the device in bytes.
func (d *Device) Size() uint64 { return d.size }

// Direct reports whether I/O bypasses the page cache.
func (d *Device) Direct() bool { return d.direct }

// aligned returns a buffer of n bytes whose address is a multiple of
// Align.
func aligned(n int) []byte {
	b := make([]byte, n+Align)
	skip := (Align - int(uintptr(unsafe.Pointer(&b[0]))%Align)) % Align
	return b[skip : skip+n : skip+n]
}

// check rejects I/O that is not aligned.
func check(p []byte, off int64) error {
	if off < 0 || off%Align != 0 || len(p)%Align != 0 {
		return fmt.Errorf("blockdev: unaligned I/O of %d bytes at %d: %w", len(p), off, syscall.EINVAL)
	}
	return nil
}

// buffer returns p if direct I/O can use it as is, a copy otherwise.
func buffer(p []byte) []byte {
	if len(p) == 0 || uintptr(unsafe.Pointer(&p[0]))%Align == 0 {
		return p
	}
	return aligned(len(p))
}

// ReadAt reads p at off, both multiples of Align.
func (d *Device) ReadAt(p []byte, off int64) (int, error) {
	if err := check(p, off); err != nil {
		return 0, err
	}
	b := buffer(p)
	n, err := d.f.ReadAt(b, off)
	copy(p, b[:n])
	if err != nil {
		return n, fmt.Errorf("blockdev: read %s at %d: %w", d.Name(), off, err)
	}
	return n, nil
}

// WriteAt writes p at off, both multiples of Align.
func (d *Device) WriteAt(p []byte, off int64) (int, error) {
	if err := check(p, off); err != nil {
		return 0, err
	}
	b := buffer(p)
	copy(b, p)
	n, err := d.f.WriteAt(b, off)
	if err != nil {
		return n, fmt.Errorf("blockdev: write %s at %d: %w", d.Name(), off, err)
	}
	return n, nil
}

// Sync flushes the device's write cache.
func (d *Device) Sync() error {
	if err := d.f.Sync(); err != nil {
		return fmt.Errorf("blockdev: sync %s: %w", d.Name(), err)
	}
	return nil
}

// Close closes the device.
func (d *Device) Close() error {
	if err := d.f.Close(); err != nil {
		return fmt.Errorf("blockdev: close: %w", err)
	}
	return nil
}

// Errors of the persistent reservation commands.
var (
	// ErrConflict is a RESERVATION CONFLICT status: the initiator is
	// not registered, or another holds the reservation.
	ErrConflict = errors.New("blockdev: reservation conflict")
	// ErrUnsupported is a system or device without persistent
	// reservations.
	ErrUnsupported = fmt.Errorf("blockdev: persistent reservations: %w", errors.ErrUnsupported)
)

// Register replaces the registration of key old by new for this
// initiator; with ignore, whatever key it had. A zero new unregisters.
func (d *Device) Register(old, new uint64, ignore bool) error {
	return d.register(old, new, ignore)
}

// Reserve takes the reservation of type typ with key, registered.
func (d *Device) Reserve(key uint64, typ uint32) error { return d.reserve(key, typ) }

// Release gives the reservation of type typ held with key back.
func (d *Device) Release(key uint64, typ uint32) error { return d.release(key, typ) }

// Preempt removes the registration of key victim with the reservation
// of type typ held with key, aborting its commands if abort is set.
func (d *Device) Preempt(key, victim uint64, typ uint32, abort bool) error {
	return d.preempt(key, victim, typ, abort)
}
