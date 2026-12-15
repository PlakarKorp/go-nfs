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
	"context"
	"errors"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// Only the user namespace is open to clients.
const xattrPrefix = "user."

// An O_PATH descriptor needs no permission on the file itself.
const metaFlags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC

const (
	utimeNow  = unix.UTIME_NOW
	utimeOmit = unix.UTIME_OMIT
)

const statxMask = unix.STATX_BASIC_STATS | unix.STATX_BTIME

func statxTime(t unix.StatxTimestamp) time.Time {
	return time.Unix(t.Sec, int64(t.Nsec))
}

func fromStatx(x *unix.Statx_t) stat {
	st := stat{
		dev:    unix.Mkdev(x.Dev_major, x.Dev_minor),
		ino:    x.Ino,
		rdev:   unix.Mkdev(x.Rdev_major, x.Rdev_minor),
		mode:   uint32(x.Mode),
		nlink:  x.Nlink,
		uid:    x.Uid,
		gid:    x.Gid,
		size:   x.Size,
		blocks: x.Blocks,
		atime:  statxTime(x.Atime),
		mtime:  statxTime(x.Mtime),
		ctime:  statxTime(x.Ctime),
	}
	if x.Mask&unix.STATX_BTIME != 0 {
		st.btime = statxTime(x.Btime)
		st.gen = st.btime.UnixNano()
	}
	return st
}

func statAt(dirfd int, name string) (stat, error) {
	var x unix.Statx_t
	if err := unix.Statx(dirfd, name, unix.AT_SYMLINK_NOFOLLOW, statxMask, &x); err != nil {
		return stat{}, err
	}
	return fromStatx(&x), nil
}

func fstat(fd int) (stat, error) {
	var x unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, statxMask, &x); err != nil {
		return stat{}, err
	}
	return fromStatx(&x), nil
}

func procPath(fd int) string {
	return "/proc/self/fd/" + strconv.Itoa(fd)
}

// lchmodat changes a mode without following a symlink. Linux ignores
// the mode of a symlink and cannot change it, so that succeeds doing
// nothing, as on knfsd. fchmodat follows symlinks, so the file is pinned
// with O_PATH and changed through its /proc link, as glibc does.
func lchmodat(dirfd int, name string, st *stat, mode uint32) error {
	if st.typ() == vfs.TypeSymlink {
		return nil
	}
	fd, err := sys.openat(dirfd, name, metaFlags, 0)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	cur, err := sys.fstat(fd)
	if err != nil {
		return err
	}
	if cur.key() != st.key() {
		return vfs.ErrStale
	}
	return unix.Chmod(procPath(fd), mode)
}

func mknodat(dirfd int, name string, mode uint32, dev uint64) error {
	return unix.Mknodat(dirfd, name, mode, int(dev))
}

func datasync(fd int) error { return unix.Fdatasync(fd) }

func fullsync(fd int) error { return unix.Fsync(fd) }

func statfs(fd int) (*vfs.StatFS, error) {
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return nil, err
	}
	unit := uint64(s.Frsize)
	return &vfs.StatFS{
		TotalBytes: s.Blocks * unit, FreeBytes: s.Bfree * unit, AvailBytes: s.Bavail * unit,
		TotalFiles: s.Files, FreeFiles: s.Ffree, AvailFiles: s.Ffree,
	}, nil
}

func noattr(err error) error { return err }

// The xattr calls go through /proc since an O_PATH descriptor refuses
// them.
func fgetxattr(fd int, name string, buf []byte) (int, error) {
	return unix.Getxattr(procPath(fd), name, buf)
}

func fsetxattr(fd int, name string, value []byte, flags int) error {
	return unix.Setxattr(procPath(fd), name, value, flags)
}

func flistxattr(fd int, buf []byte) (int, error) {
	return unix.Listxattr(procPath(fd), buf)
}

func fremovexattr(fd int, name string) error {
	return unix.Removexattr(procPath(fd), name)
}

func allocate(fd int, off, length int64) error {
	return unix.Fallocate(fd, 0, off, length)
}

func punch(fd int, off, length int64) error {
	return unix.Fallocate(fd, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, off, length)
}

// unsupported reports the errors of a file system that cannot clone or
// copy a range in the kernel, or not across these two files.
func unsupported(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTTY)
}

func clone(ctx context.Context, sfd int, soff int64, dfd int, doff int64, n int64) error {
	err := unix.IoctlFileCloneRange(dfd, &unix.FileCloneRange{
		Src_fd: int64(sfd), Src_offset: uint64(soff), Src_length: uint64(n), Dest_offset: uint64(doff),
	})
	if err == nil {
		return nil
	}
	if !unsupported(err) {
		return wrap("clone", "", err)
	}
	_, err = copyRange(ctx, sfd, soff, dfd, doff, n)
	return err
}

// copyFileRange is replaced by tests to inject faults.
var copyFileRange = unix.CopyFileRange

func copyRange(ctx context.Context, sfd int, soff int64, dfd int, doff int64, n int64) (int64, error) {
	var done int64
	for done < n {
		if err := ctx.Err(); err != nil {
			return done, wrap("copy", "", err)
		}
		so, do := soff+done, doff+done
		m, err := copyFileRange(sfd, &so, dfd, &do, int(min(n-done, 1<<30)), 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil && unsupported(err) {
			m2, err := copyData(ctx, sfd, soff+done, dfd, doff+done, n-done)
			return done + m2, err
		}
		if err != nil {
			return done, wrap("copy", "", err)
		}
		if m == 0 {
			break
		}
		done += int64(m)
	}
	return done, nil
}
