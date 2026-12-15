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

// Package blockfs is a vfs.FS keeping the data of its regular files in
// extents of a block device or image file, which pNFS block and SCSI
// layouts let clients read and write directly (vfs.BlockLayouts).
//
// The namespace and the attributes are kept in memory, as vfs/memfs
// keeps them, and so is the map of extents: all of it, and with it the
// data, is lost when the process exits. Only the label in the first
// block of the device, which clients find it by, outlives it.
package blockfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/internal/blockdev"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

// BlockSize is the allocation unit.
const BlockSize = 4096

// reserved is the start of the device the label lives in and no file
// gets: where partition tables and other labels are looked for, so that
// nothing mistakes the device for something else.
const reserved = 1 << 20

// magic starts the label, followed by 16 random bytes naming the device.
var magic = []byte("go-nfs blockfs\x00\x01")

// labelSize is the size of the label, the signature clients find the
// device by.
const labelSize = 32

// Device is where an FS stores its data: an image file or a block
// device, read and written in whole blocks.
type Device interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Sync() error
	Close() error
}

// Reservations issues the SCSI persistent reservation commands of a
// device, as the block PR ioctls of Linux do (linux/pr.h).
type Reservations interface {
	Register(old, new uint64, ignore bool) error
	Reserve(key uint64, typ uint32) error
	Release(key uint64, typ uint32) error
	Preempt(key, victim uint64, typ uint32, abort bool) error
}

// Options are the settings of New.
type Options struct {
	// SCSI names the device if it is a SCSI logical unit, whose
	// persistent reservations PR issues.
	SCSI *vfs.SCSIName
	PR   Reservations
	// UID and GID own the root directory.
	UID, GID uint32
}

// namespace is the file system of names and attributes FS keeps the
// data of.
type namespace = vfs.FS

// FS is a file system on a block device.
type FS struct {
	namespace
	dev  Device
	pr   Reservations
	info vfs.BlockDevice

	mu    sync.RWMutex
	files map[string]extents
	space space
	// key is the reservation key held, 0 for none.
	key uint64
}

// Open opens the device or image file at path, with O_DIRECT on Linux,
// and makes a file system on it as New does. A SCSI disk is named from
// its VPD page 0x83 when the options do not name it.
func Open(path string, o Options) (*FS, error) {
	d, err := blockdev.Open(path, true)
	if err != nil {
		return nil, err
	}
	if o.SCSI == nil {
		if page, err := blockdev.VPD83(path); err == nil {
			if n, err := blockdev.LUName(page); err == nil {
				o.SCSI = &vfs.SCSIName{CodeSet: n.CodeSet, DesignatorType: n.Type, Designator: n.ID}
			}
		}
	}
	if o.SCSI != nil && o.PR == nil {
		o.PR = d
	}
	f, err := New(d, d.Size(), o)
	if err != nil {
		_ = d.Close() // New's error says more
		return nil, err
	}
	return f, nil
}

// New returns an empty file system on dev of size bytes. It labels a
// device whose first MiB is zero, and reuses one it labelled before; it
// refuses any other rather than overwrite what may be someone's data.
func New(dev Device, size uint64, o Options) (*FS, error) {
	if size < reserved+BlockSize {
		return nil, fmt.Errorf("blockfs: device of %d bytes: too small", size)
	}
	head := make([]byte, reserved)
	if _, err := dev.ReadAt(head, 0); err != nil {
		return nil, fmt.Errorf("blockfs: reading the label: %w", err)
	}
	label := head[:BlockSize]
	switch {
	case bytes.HasPrefix(label, magic):
	case bytes.Count(head, []byte{0}) == len(head):
		copy(label, magic)
		_, _ = rand.Read(label[len(magic):labelSize]) // crypto/rand never fails
		if _, err := dev.WriteAt(label, 0); err != nil {
			return nil, fmt.Errorf("blockfs: writing the label: %w", err)
		}
		if err := dev.Sync(); err != nil {
			return nil, fmt.Errorf("blockfs: writing the label: %w", err)
		}
	default:
		return nil, errors.New("blockfs: the device holds data: zero its first MiB to use it")
	}
	blocks := size / BlockSize
	first := uint64(reserved / BlockSize)
	return &FS{
		namespace: memfs.New(o.UID, o.GID),
		dev:       dev,
		pr:        o.PR,
		info: vfs.BlockDevice{Size: blocks * BlockSize, BlockSize: BlockSize, SCSI: o.SCSI,
			Signature: []vfs.SignatureComponent{{Offset: 0, Contents: bytes.Clone(label[:labelSize])}}},
		files: map[string]extents{},
		space: space{runs: []run{{first, blocks - first}}, free: blocks - first},
	}, nil
}

// Close gives up the reservation held, and closes the device.
func (f *FS) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var err error
	if f.key != 0 {
		err = errors.Join(f.pr.Release(f.key, blockdev.ExclusiveAccessRegOnly), f.pr.Register(f.key, 0, false))
		f.key = 0
	}
	if cerr := f.dev.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		return fmt.Errorf("blockfs: close: %w", err)
	}
	return nil
}

// regular returns the attributes of the regular file h.
func (f *FS) regular(ctx context.Context, h vfs.Handle) (*vfs.Attr, error) {
	a, err := f.namespace.GetAttr(ctx, h)
	switch {
	case err != nil:
		return nil, err
	case a.Type == vfs.TypeDirectory:
		return nil, syscall.EISDIR
	case a.Type != vfs.TypeRegular:
		return nil, syscall.EINVAL
	}
	return a, nil
}

// used fills in the storage of a. Called with f.mu.
func (f *FS) used(h vfs.Handle, a *vfs.Attr) *vfs.Attr {
	if a.Type == vfs.TypeRegular {
		a.Used = f.files[string(h)].blocks() * BlockSize
	}
	return a
}

// GetAttr implements vfs.FS.
func (f *FS) GetAttr(ctx context.Context, h vfs.Handle) (*vfs.Attr, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	a, err := f.namespace.GetAttr(ctx, h)
	if err != nil {
		return nil, err
	}
	return f.used(h, a), nil
}

// Lookup implements vfs.FS.
func (f *FS) Lookup(ctx context.Context, dir vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	h, a, err := f.namespace.Lookup(ctx, dir, name)
	if err != nil {
		return nil, nil, err
	}
	return h, f.used(h, a), nil
}

// ReadDir implements vfs.FS.
func (f *FS) ReadDir(ctx context.Context, dir vfs.Handle, cookie uint64, verf [8]byte, max int) ([]vfs.DirEntry, [8]byte, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ents, v, eof, err := f.namespace.ReadDir(ctx, dir, cookie, verf, max)
	for _, e := range ents {
		if e.Attr != nil {
			f.used(e.Handle, e.Attr)
		}
	}
	return ents, v, eof, err
}

// StatFS implements vfs.FS: the files of the namespace, the bytes of the
// device.
func (f *FS) StatFS(ctx context.Context, h vfs.Handle) (*vfs.StatFS, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	s, err := f.namespace.StatFS(ctx, h)
	if err != nil {
		return nil, err
	}
	s.TotalBytes = f.info.Size - reserved
	s.FreeBytes = f.space.free * BlockSize
	s.AvailBytes = s.FreeBytes
	return s, nil
}

// SetAttr implements vfs.FS: shrinking a file frees its blocks past the
// new end.
func (f *FS) SetAttr(ctx context.Context, h vfs.Handle, s *vfs.SetAttr, guard *time.Time) (*vfs.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var old uint64
	if s.Size != nil {
		a, err := f.namespace.GetAttr(ctx, h)
		if err != nil {
			return nil, err
		}
		old = a.Size
	}
	a, err := f.namespace.SetAttr(ctx, h, s, guard)
	if err != nil {
		return nil, err
	}
	if s.Size != nil && *s.Size < old {
		if err := f.cut(h, *s.Size); err != nil {
			return nil, err
		}
	}
	return f.used(h, a), nil
}

// cut frees the blocks of file h past size, and zeros the rest of its
// last block (RFC 8154 2.4.8) lest growing the file again show old
// data. Called with f.mu.
func (f *FS) cut(h vfs.Handle, size uint64) error {
	es := f.files[string(h)]
	if tail := size % BlockSize; tail != 0 {
		if ps := es.pieces(size/BlockSize, 1); ps[0].e != nil && ps[0].e.written {
			p := ps[0]
			pos := int64(p.e.dblk+p.fblk-p.e.fblk) * BlockSize
			b := make([]byte, BlockSize)
			if _, err := f.dev.ReadAt(b, pos); err != nil {
				return fmt.Errorf("blockfs: truncate: %w", err)
			}
			clear(b[tail:])
			if _, err := f.dev.WriteAt(b, pos); err != nil {
				return fmt.Errorf("blockfs: truncate: %w", err)
			}
		}
	}
	f.files[string(h)] = es.truncate(&f.space, (size+BlockSize-1)/BlockSize)
	return nil
}

// Create implements vfs.FS.
func (f *FS) Create(ctx context.Context, dir vfs.Handle, name string, mode vfs.CreateMode, s *vfs.SetAttr, verf [8]byte) (vfs.Handle, *vfs.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, a, err := f.namespace.Create(ctx, dir, name, mode, s, verf)
	if err != nil {
		return nil, nil, err
	}
	if s != nil && s.Size != nil {
		if err := f.cut(h, *s.Size); err != nil {
			return nil, nil, err
		}
	}
	return h, f.used(h, a), nil
}

// gone frees the blocks of file h if it was removed. Called with f.mu.
func (f *FS) gone(ctx context.Context, h vfs.Handle) {
	if _, err := f.namespace.GetAttr(ctx, h); !errors.Is(err, vfs.ErrStale) {
		return
	}
	for _, e := range f.files[string(h)] {
		f.space.release(run{e.dblk, e.n})
	}
	delete(f.files, string(h))
}

// Remove implements vfs.FS: the blocks go with the last link.
func (f *FS) Remove(ctx context.Context, dir vfs.Handle, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, _, lerr := f.namespace.Lookup(ctx, dir, name)
	if err := f.namespace.Remove(ctx, dir, name); err != nil {
		return err
	}
	if lerr == nil {
		f.gone(ctx, h)
	}
	return nil
}

// Rename implements vfs.FS: the blocks of a file it replaces go with its
// last link.
func (f *FS) Rename(ctx context.Context, fromDir vfs.Handle, fromName string, toDir vfs.Handle, toName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, _, lerr := f.namespace.Lookup(ctx, toDir, toName)
	if err := f.namespace.Rename(ctx, fromDir, fromName, toDir, toName); err != nil {
		return err
	}
	if lerr == nil {
		f.gone(ctx, h)
	}
	return nil
}

// span is a piece of a file's I/O on the device: the bytes from lo to hi
// of the file, in the whole blocks from bstart to bend, the first of
// them at pos on the device.
type span struct {
	lo, hi, bstart, bend uint64
	pos                  int64
}

func spanOf(p piece, off, end uint64) span {
	lo, hi := max(p.fblk*BlockSize, off), min((p.fblk+p.n)*BlockSize, end)
	s := span{lo: lo, hi: hi, bstart: lo / BlockSize * BlockSize, bend: (hi + BlockSize - 1) / BlockSize * BlockSize}
	if p.e != nil {
		s.pos = int64(p.e.dblk+s.bstart/BlockSize-p.e.fblk) * BlockSize
	}
	return s
}

// Read implements vfs.FS: unwritten storage and holes read as zeros.
func (f *FS) Read(ctx context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	a, err := f.regular(ctx, h)
	if err != nil {
		return 0, false, err
	}
	if off >= a.Size || len(p) == 0 {
		return 0, off >= a.Size, nil
	}
	n := min(uint64(len(p)), a.Size-off)
	end := off + n
	first := off / BlockSize
	for _, pc := range f.files[string(h)].pieces(first, (end+BlockSize-1)/BlockSize-first) {
		s := spanOf(pc, off, end)
		dst := p[s.lo-off : s.hi-off]
		if pc.e == nil || !pc.e.written {
			clear(dst)
			continue
		}
		b := make([]byte, s.bend-s.bstart)
		if _, err := f.dev.ReadAt(b, s.pos); err != nil {
			return 0, false, fmt.Errorf("blockfs: read: %w", err)
		}
		copy(dst, b[s.lo-s.bstart:])
	}
	return int(n), end >= a.Size, nil
}

// Write implements vfs.FS, allocating the holes it fills. Writes as
// stable as asked for are synced to the device.
func (f *FS) Write(ctx context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.regular(ctx, h)
	if err != nil {
		return 0, 0, err
	}
	end := off + uint64(len(p))
	if end < off || end > 1<<62 {
		return 0, 0, syscall.EFBIG
	}
	if len(p) > 0 {
		if err := f.write(h, p, off, end); err != nil {
			return 0, 0, err
		}
	}
	f.grow(ctx, h, a, end)
	if how == vfs.Unstable {
		return len(p), vfs.Unstable, nil
	}
	if err := f.dev.Sync(); err != nil {
		return 0, 0, fmt.Errorf("blockfs: write: %w", err)
	}
	return len(p), vfs.FileSync, nil
}

// write writes p at off up to end, in whole blocks: what a block held,
// zeros if unwritten, fills the rest of those written in part. Called
// with f.mu.
func (f *FS) write(h vfs.Handle, p []byte, off, end uint64) error {
	first, n := off/BlockSize, (end+BlockSize-1)/BlockSize-off/BlockSize
	es, err := f.files[string(h)].fill(&f.space, first, n)
	f.files[string(h)] = es
	if err != nil {
		return err
	}
	for _, pc := range es.pieces(first, n) {
		s := spanOf(pc, off, end)
		b := make([]byte, s.bend-s.bstart)
		if pc.e.written && s.lo != s.bstart {
			if _, err := f.dev.ReadAt(b[:BlockSize], s.pos); err != nil {
				return fmt.Errorf("blockfs: write: %w", err)
			}
		}
		if last := len(b) - BlockSize; pc.e.written && s.hi != s.bend && (last > 0 || s.lo == s.bstart) {
			if _, err := f.dev.ReadAt(b[last:], s.pos+int64(last)); err != nil {
				return fmt.Errorf("blockfs: write: %w", err)
			}
		}
		copy(b[s.lo-s.bstart:], p[s.lo-off:s.hi-off])
		if _, err := f.dev.WriteAt(b, s.pos); err != nil {
			return fmt.Errorf("blockfs: write: %w", err)
		}
	}
	f.files[string(h)] = es.write(first, n)
	return nil
}

// grow marks regular file h, of attributes a, modified, ending at end at
// least. Called with f.mu.
func (f *FS) grow(ctx context.Context, h vfs.Handle, a *vfs.Attr, end uint64) {
	s := &vfs.SetAttr{MtimeNow: true}
	if end > a.Size {
		s.Size = &end
	}
	_, _ = f.namespace.SetAttr(ctx, h, s, nil) // h is a regular file, and f.mu keeps it
}

// Commit implements vfs.FS.
func (f *FS) Commit(ctx context.Context, h vfs.Handle, _, _ uint64) error {
	if _, err := f.GetAttr(ctx, h); err != nil {
		return err
	}
	if err := f.dev.Sync(); err != nil {
		return fmt.Errorf("blockfs: commit: %w", err)
	}
	return nil
}

// BlockDevice implements vfs.BlockLayouts.
func (f *FS) BlockDevice(context.Context) (*vfs.BlockDevice, error) {
	d := f.info
	return &d, nil
}

// blockRange returns the blocks of length bytes at off.
func blockRange(off, length uint64) (first, n uint64, err error) {
	end := off + length
	if length == 0 || end < off || end > 1<<62 {
		return 0, 0, syscall.EINVAL
	}
	first = off / BlockSize
	return first, (end+BlockSize-1)/BlockSize - first, nil
}

// MapBlocks implements vfs.BlockLayouts.
func (f *FS) MapBlocks(ctx context.Context, h vfs.Handle, off, length uint64, write bool) ([]vfs.Extent, error) {
	first, n, err := blockRange(off, length)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.regular(ctx, h); err != nil {
		return nil, err
	}
	es := f.files[string(h)]
	if write {
		if es, err = es.fill(&f.space, first, n); err != nil {
			return nil, err
		}
		f.files[string(h)] = es
	}
	var out []vfs.Extent
	for _, p := range es.pieces(first, n) {
		x := vfs.Extent{FileOffset: p.fblk * BlockSize, Length: p.n * BlockSize, State: vfs.ExtentHole}
		if p.e != nil {
			x.StorageOffset = (p.e.dblk + p.fblk - p.e.fblk) * BlockSize
			x.State = vfs.ExtentUnwritten
			if p.e.written {
				x.State = vfs.ExtentWritten
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// CommitBlocks implements vfs.BlockLayouts: ranges not block aligned or
// not allocated fail with EINVAL, and none is committed.
func (f *FS) CommitBlocks(ctx context.Context, h vfs.Handle, ranges []vfs.Extent, size uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.regular(ctx, h)
	if err != nil {
		return err
	}
	es := f.files[string(h)]
	for _, r := range ranges {
		first, n, err := blockRange(r.FileOffset, r.Length)
		if err != nil || r.FileOffset%BlockSize != 0 || r.Length%BlockSize != 0 || !es.allocated(first, n) {
			return syscall.EINVAL
		}
	}
	for _, r := range ranges {
		es = es.write(r.FileOffset/BlockSize, r.Length/BlockSize)
	}
	f.files[string(h)] = es
	f.grow(ctx, h, a, size)
	return nil
}

// Reserve implements vfs.PersistentReservations.
func (f *FS) Reserve(_ context.Context, key uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pr == nil {
		return vfs.ErrNotSupported
	}
	if err := f.pr.Register(0, key, true); err != nil {
		return fmt.Errorf("blockfs: register: %w", err)
	}
	if err := f.pr.Reserve(key, blockdev.ExclusiveAccessRegOnly); err != nil {
		return fmt.Errorf("blockfs: reserve: %w", err)
	}
	f.key = key
	return nil
}

// Preempt implements vfs.PersistentReservations.
func (f *FS) Preempt(_ context.Context, key, victim uint64) error {
	if f.pr == nil {
		return vfs.ErrNotSupported
	}
	if err := f.pr.Preempt(key, victim, blockdev.ExclusiveAccessRegOnly, true); err != nil {
		return fmt.Errorf("blockfs: preempt: %w", err)
	}
	return nil
}
