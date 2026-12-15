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

package osfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// MaxXattrSize bounds an extended attribute value, and the list of
// names.
const MaxXattrSize = 64 << 10

var (
	_ vfs.Xattrs = (*FS)(nil)
	_ vfs.Sparse = (*FS)(nil)
	_ vfs.Cloner = (*FS)(nil)
)

// meta resolves a handle and opens the file for its extended
// attributes.
func (f *FS) meta(h vfs.Handle) (int, error) {
	l, err := f.resolve(h)
	if err != nil {
		return -1, err
	}
	defer l.close()
	switch l.st.typ() {
	case vfs.TypeRegular, vfs.TypeDirectory:
	default:
		// Linux keeps user attributes off other files; so do we
		// everywhere, rather than open devices and fifos.
		return -1, syscall.EPERM
	}
	return openLoc(l, metaFlags)
}

func checkXattr(name string) error {
	if name == "" || len(name) > MaxName || strings.IndexByte(name, 0) >= 0 {
		return syscall.EINVAL
	}
	return nil
}

func xattrErr(op, name string, err error) error {
	if errors.Is(err, unix.ERANGE) {
		err = syscall.E2BIG
	}
	return wrap(op, name, noattr(err))
}

// GetXattr implements vfs.Xattrs.
func (f *FS) GetXattr(_ context.Context, h vfs.Handle, name string) ([]byte, error) {
	if err := checkXattr(name); err != nil {
		return nil, err
	}
	fd, err := f.meta(h)
	if err != nil {
		return nil, err
	}
	defer closeFD(fd)
	buf := make([]byte, MaxXattrSize)
	n, err := fgetxattr(fd, xattrPrefix+name, buf)
	if err != nil {
		return nil, xattrErr("getxattr", name, err)
	}
	return slices.Clone(buf[:n]), nil
}

// SetXattr implements vfs.Xattrs.
func (f *FS) SetXattr(_ context.Context, h vfs.Handle, name string, value []byte, create, replace bool) error {
	if err := checkXattr(name); err != nil {
		return err
	}
	if len(value) > MaxXattrSize {
		return syscall.E2BIG
	}
	fd, err := f.meta(h)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	flags := 0
	if create {
		flags |= unix.XATTR_CREATE
	}
	if replace {
		flags |= unix.XATTR_REPLACE
	}
	return xattrErr("setxattr", name, fsetxattr(fd, xattrPrefix+name, value, flags))
}

// ListXattrs implements vfs.Xattrs.
func (f *FS) ListXattrs(_ context.Context, h vfs.Handle) ([]string, error) {
	fd, err := f.meta(h)
	if err != nil {
		return nil, err
	}
	defer closeFD(fd)
	buf := make([]byte, MaxXattrSize)
	n, err := sys.flistxattr(fd, buf)
	if err != nil {
		return nil, xattrErr("listxattr", "", err)
	}
	names := []string{}
	for _, b := range bytes.Split(buf[:n], []byte{0}) {
		if s, ok := strings.CutPrefix(string(b), xattrPrefix); ok && s != "" {
			names = append(names, s)
		}
	}
	slices.Sort(names)
	return names, nil
}

// RemoveXattr implements vfs.Xattrs.
func (f *FS) RemoveXattr(_ context.Context, h vfs.Handle, name string) error {
	if err := checkXattr(name); err != nil {
		return err
	}
	fd, err := f.meta(h)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	return xattrErr("removexattr", name, fremovexattr(fd, xattrPrefix+name))
}

// span converts a range to offsets the system takes, clamping its end.
func span(off, length uint64) (int64, int64, error) {
	if off > math.MaxInt64 {
		return 0, 0, syscall.EFBIG
	}
	return int64(off), int64(min(length, math.MaxInt64-off)), nil
}

// Allocate implements vfs.Sparse.
func (f *FS) Allocate(_ context.Context, h vfs.Handle, off, length uint64) error {
	if off > math.MaxInt64 || length > math.MaxInt64-off {
		return syscall.EFBIG
	}
	fd, _, err := f.file(h, unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	if length == 0 {
		return nil
	}
	return wrap("allocate", "", allocate(fd, int64(off), int64(length)))
}

// Deallocate implements vfs.Sparse: whole blocks become holes, partial
// ones are zeroed.
func (f *FS) Deallocate(_ context.Context, h vfs.Handle, off, length uint64) error {
	o, n, err := span(off, length)
	if err != nil {
		return err
	}
	fd, st, err := f.file(h, unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	n = min(n, int64(st.size)-o)
	if n <= 0 {
		return nil
	}
	return wrap("deallocate", "", punch(fd, o, n))
}

// Seek implements vfs.Sparse.
func (f *FS) Seek(_ context.Context, h vfs.Handle, off uint64, hole bool) (uint64, error) {
	fd, _, err := f.file(h, unix.O_RDONLY)
	if err != nil {
		return 0, err
	}
	defer closeFD(fd)
	if off > math.MaxInt64 {
		return 0, syscall.ENXIO
	}
	whence := unix.SEEK_DATA
	if hole {
		whence = unix.SEEK_HOLE
	}
	n, err := unix.Seek(fd, int64(off), whence)
	if err != nil {
		return 0, wrap("seek", "", err)
	}
	return uint64(n), nil
}

// pair opens the source and destination of a copy, the source range
// clamped to its size, count 0 meaning to its end.
func (f *FS) pair(src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) (sfd, dfd int, n int64, err error) {
	sfd, st, err := f.file(src, unix.O_RDONLY)
	if err != nil {
		return -1, -1, 0, err
	}
	dfd, _, err = f.file(dst, unix.O_WRONLY)
	if err != nil {
		_ = unix.Close(sfd)
		return -1, -1, 0, err
	}
	if srcOff >= st.size {
		return sfd, dfd, 0, nil
	}
	n = int64(st.size - srcOff)
	if count != 0 && count < uint64(n) {
		n = int64(count)
	}
	if dstOff > math.MaxInt64-uint64(n) {
		_ = unix.Close(sfd)
		_ = unix.Close(dfd)
		return -1, -1, 0, syscall.EFBIG
	}
	return sfd, dfd, n, nil
}

// Clone implements vfs.Cloner, sharing storage where the system can and
// copying where it cannot.
func (f *FS) Clone(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) error {
	sfd, dfd, n, err := f.pair(src, srcOff, dst, dstOff, count)
	if err != nil {
		return err
	}
	defer closeFD(sfd)
	defer closeFD(dfd)
	if n == 0 {
		return nil
	}
	return clone(ctx, sfd, int64(srcOff), dfd, int64(dstOff), n)
}

// Copy implements vfs.Cloner; count 0 copies to the end of the source.
func (f *FS) Copy(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) (uint64, error) {
	sfd, dfd, n, err := f.pair(src, srcOff, dst, dstOff, count)
	if err != nil {
		return 0, err
	}
	defer closeFD(sfd)
	defer closeFD(dfd)
	done, err := copyRange(ctx, sfd, int64(srcOff), dfd, int64(dstOff), n)
	return uint64(done), err
}

// copyData copies n bytes by reading and writing them.
func copyData(ctx context.Context, sfd int, soff int64, dfd int, doff int64, n int64) (int64, error) {
	buf := make([]byte, min(n, 1<<20))
	var done int64
	for done < n {
		if err := ctx.Err(); err != nil {
			return done, fmt.Errorf("osfs: copy: %w", err)
		}
		m, err := sys.pread(sfd, buf[:min(n-done, int64(len(buf)))], soff+done)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return done, fmt.Errorf("osfs: copy: %w", err)
		}
		if m == 0 {
			// The source shrank under us.
			break
		}
		if err := writeAt(dfd, buf[:m], doff+done); err != nil {
			return done, err
		}
		done += int64(m)
	}
	return done, nil
}
