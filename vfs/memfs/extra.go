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

package memfs

import (
	"context"
	"slices"
	"sort"
	"syscall"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// MaxXattrSize bounds an extended attribute value.
const MaxXattrSize = 64 << 10

// GetXattr implements vfs.Xattrs.
func (f *FS) GetXattr(_ context.Context, h vfs.Handle, name string) ([]byte, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	v, ok := ino.xattrs[name]
	if !ok {
		return nil, syscall.ENODATA
	}
	return slices.Clone(v), nil
}

// SetXattr implements vfs.Xattrs.
func (f *FS) SetXattr(_ context.Context, h vfs.Handle, name string, value []byte, create, replace bool) error {
	if name == "" || len(name) > MaxName {
		return syscall.EINVAL
	}
	if len(value) > MaxXattrSize {
		return syscall.E2BIG
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return err
	}
	_, ok := ino.xattrs[name]
	switch {
	case create && ok:
		return syscall.EEXIST
	case replace && !ok:
		return syscall.ENODATA
	}
	if ino.xattrs == nil {
		ino.xattrs = map[string][]byte{}
	}
	ino.xattrs[name] = slices.Clone(value)
	f.touch(ino, false)
	return nil
}

// ListXattrs implements vfs.Xattrs.
func (f *FS) ListXattrs(_ context.Context, h vfs.Handle) ([]string, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(ino.xattrs))
	for n := range ino.xattrs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

// RemoveXattr implements vfs.Xattrs.
func (f *FS) RemoveXattr(_ context.Context, h vfs.Handle, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return err
	}
	if _, ok := ino.xattrs[name]; !ok {
		return syscall.ENODATA
	}
	delete(ino.xattrs, name)
	f.touch(ino, false)
	return nil
}

// GetACL implements vfs.ACLs.
func (f *FS) GetACL(_ context.Context, h vfs.Handle) ([]vfs.ACE, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	return slices.Clone(ino.attr.ACL), nil
}

// SetACL implements vfs.ACLs: the permission bits follow the ACL as RFC
// 8881 6.4.1.2 requires, and a nil ACL leaves the mode alone in charge.
func (f *FS) SetACL(_ context.Context, h vfs.Handle, acl []vfs.ACE) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return err
	}
	if named(ino) {
		return syscall.EINVAL
	}
	ino.attr.ACL = slices.Clone(acl)
	if acl != nil {
		ino.attr.Mode = ino.attr.Mode&^0o777 | vfs.ModeOfACL(acl)
	}
	f.touch(ino, false)
	return nil
}

func (f *FS) regularFile(h vfs.Handle) (*inode, error) {
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	return ino, regular(ino)
}

// Allocate implements vfs.Sparse.
func (f *FS) Allocate(_ context.Context, h vfs.Handle, off, length uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.regularFile(h)
	if err != nil {
		return err
	}
	end := off + length
	if end < off || end > 1<<62 {
		return syscall.EFBIG
	}
	for b := off / blockSize; b*blockSize < end; b++ {
		if _, ok := ino.blocks[b]; ok {
			continue
		}
		if f.used+blockSize > f.MaxBytes {
			return syscall.ENOSPC
		}
		f.used += blockSize
		ino.blocks[b] = make([]byte, blockSize)
	}
	ino.attr.Size = max(ino.attr.Size, end)
	f.touch(ino, true)
	return nil
}

// Deallocate implements vfs.Sparse: whole blocks become holes, partial
// ones are zeroed.
func (f *FS) Deallocate(_ context.Context, h vfs.Handle, off, length uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.regularFile(h)
	if err != nil {
		return err
	}
	end := min(off+length, ino.attr.Size)
	if off+length < off {
		end = ino.attr.Size
	}
	for pos := off; pos < end; {
		b, bo := pos/blockSize, pos%blockSize
		k := min(end-pos, blockSize-bo)
		if data, ok := ino.blocks[b]; ok {
			if k == blockSize {
				delete(ino.blocks, b)
				f.used -= blockSize
			} else {
				clear(data[bo : bo+k])
			}
		}
		pos += k
	}
	f.touch(ino, true)
	return nil
}

// Seek implements vfs.Sparse.
func (f *FS) Seek(_ context.Context, h vfs.Handle, off uint64, hole bool) (uint64, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ino, err := f.regularFile(h)
	if err != nil {
		return 0, err
	}
	if off >= ino.attr.Size {
		return 0, syscall.ENXIO
	}
	for pos := off; pos < ino.attr.Size; pos = (pos/blockSize + 1) * blockSize {
		_, data := ino.blocks[pos/blockSize]
		if data != hole {
			return pos, nil
		}
	}
	if hole {
		// The end of the file is an implicit hole.
		return ino.attr.Size, nil
	}
	return 0, syscall.ENXIO
}

// Clone implements vfs.Cloner, by copy: memory has no sharing.
func (f *FS) Clone(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) error {
	_, err := f.Copy(ctx, src, srcOff, dst, dstOff, count)
	return err
}

// Copy implements vfs.Cloner; count 0 copies to the end of the source.
func (f *FS) Copy(_ context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, err := f.regularFile(src)
	if err != nil {
		return 0, err
	}
	d, err := f.regularFile(dst)
	if err != nil {
		return 0, err
	}
	if srcOff >= s.attr.Size {
		return 0, nil
	}
	if count == 0 || srcOff+count > s.attr.Size || srcOff+count < srcOff {
		count = s.attr.Size - srcOff
	}
	buf := make([]byte, 0, min(count, 1<<20))
	var done uint64
	for done < count {
		n := min(count-done, 1<<20)
		buf = buf[:n]
		for i := uint64(0); i < n; {
			pos := srcOff + done + i
			b, bo := pos/blockSize, pos%blockSize
			k := min(n-i, blockSize-bo)
			if data, ok := s.blocks[b]; ok {
				copy(buf[i:i+k], data[bo:])
			} else {
				clear(buf[i : i+k])
			}
			i += k
		}
		if err := f.writeLocked(d, buf, dstOff+done); err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}

// AttrDir implements vfs.NamedAttrs.
func (f *FS) AttrDir(_ context.Context, h vfs.Handle, create bool) (vfs.Handle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	if named(ino) {
		return nil, syscall.EINVAL
	}
	if ad := f.inodes[ino.attrs]; ad != nil {
		return handleOf(ad), nil
	}
	switch {
	case !create:
		return nil, syscall.ENOENT
	case uint64(len(f.inodes)) >= f.MaxFiles:
		return nil, syscall.ENOSPC
	}
	ad := f.alloc(vfs.TypeAttrDir, 0, ino.attr.UID, ino.attr.GID)
	ad.parent = ino.attr.FileID
	ino.attrs = ad.attr.FileID
	return handleOf(ad), nil
}
