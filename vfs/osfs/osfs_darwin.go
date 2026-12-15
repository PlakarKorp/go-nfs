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
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// macOS has no attribute namespaces.
const xattrPrefix = ""

// An O_EVTONLY descriptor does not keep the volume busy. It needs read
// permission, which macOS asks for extended attributes anyway.
const metaFlags = unix.O_EVTONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

// The utimensat special values of <sys/stat.h>, which x/sys lacks.
const (
	utimeNow  = -1
	utimeOmit = -2
)

func fromStat(s *unix.Stat_t) stat {
	return stat{
		dev:    uint64(uint32(s.Dev)),
		ino:    s.Ino,
		rdev:   uint64(uint32(s.Rdev)),
		mode:   uint32(s.Mode),
		nlink:  uint32(s.Nlink),
		uid:    s.Uid,
		gid:    s.Gid,
		size:   uint64(s.Size),
		blocks: uint64(s.Blocks),
		atime:  time.Unix(s.Atim.Unix()),
		mtime:  time.Unix(s.Mtim.Unix()),
		ctime:  time.Unix(s.Ctim.Unix()),
		btime:  time.Unix(s.Btim.Unix()),
		gen:    int64(s.Gen),
	}
}

func statAt(dirfd int, name string) (stat, error) {
	var s unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &s, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return stat{}, err
	}
	return fromStat(&s), nil
}

func fstat(fd int) (stat, error) {
	var s unix.Stat_t
	if err := unix.Fstat(fd, &s); err != nil {
		return stat{}, err
	}
	return fromStat(&s), nil
}

func lchmodat(dirfd int, name string, _ *stat, mode uint32) error {
	return unix.Fchmodat(dirfd, name, mode, unix.AT_SYMLINK_NOFOLLOW)
}

// mknodat creates a node relative to dirfd. macOS has mknodat and
// mkfifoat in libc only, built on a per-thread working directory: so is
// this.
func mknodat(dirfd int, name string, mode uint32, dev uint64) error {
	runtime.LockOSThread()
	// No libSystem wrapper exists for __pthread_fchdir.
	if _, _, e := unix.Syscall(unix.SYS___PTHREAD_FCHDIR, uintptr(dirfd), 0, 0); e != 0 { //nolint:staticcheck
		runtime.UnlockOSThread()
		return e
	}
	var err error
	if mode&unix.S_IFMT == unix.S_IFIFO {
		err = unix.Mkfifo(name, mode&0o7777)
	} else {
		err = unix.Mknod(name, mode, int(dev))
	}
	// -1 returns the thread to the process directory; a thread stuck
	// elsewhere stays locked so the runtime retires it with the
	// goroutine.
	if _, _, e := unix.Syscall(unix.SYS___PTHREAD_FCHDIR, ^uintptr(0), 0, 0); e == 0 { //nolint:staticcheck
		runtime.UnlockOSThread()
	}
	return err
}

// fullsync flushes the drive cache too, which fsync does not on macOS.
func fullsync(fd int) error {
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0); err == nil {
		return nil
	}
	return unix.Fsync(fd)
}

func datasync(fd int) error { return fullsync(fd) }

func statfs(fd int) (*vfs.StatFS, error) {
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return nil, err
	}
	unit := uint64(s.Bsize)
	return &vfs.StatFS{
		TotalBytes: s.Blocks * unit, FreeBytes: s.Bfree * unit, AvailBytes: s.Bavail * unit,
		TotalFiles: s.Files, FreeFiles: s.Ffree, AvailFiles: s.Ffree,
	}, nil
}

func noattr(err error) error {
	if errors.Is(err, unix.ENOATTR) {
		return syscall.ENODATA
	}
	return err
}

func fgetxattr(fd int, name string, buf []byte) (int, error) {
	return unix.Fgetxattr(fd, name, buf)
}

// fsetxattr checks the create and replace flags itself: x/sys drops
// them on the floor.
func fsetxattr(fd int, name string, value []byte, flags int) error {
	if flags != 0 {
		_, err := unix.Fgetxattr(fd, name, nil)
		switch {
		case err == nil && flags&unix.XATTR_CREATE != 0:
			return syscall.EEXIST
		case errors.Is(err, unix.ENOATTR) && flags&unix.XATTR_REPLACE != 0:
			return err
		case err != nil && !errors.Is(err, unix.ENOATTR):
			return err
		}
	}
	return unix.Fsetxattr(fd, name, value, 0)
}

func flistxattr(fd int, buf []byte) (int, error) {
	return unix.Flistxattr(fd, buf)
}

func fremovexattr(fd int, name string) error {
	return unix.Fremovexattr(fd, name)
}

// allocate is not supported: F_PREALLOCATE only grows a file at its
// end, it cannot fill the holes the range may hold.
func allocate(int, int64, int64) error { return vfs.ErrNotSupported }

// punch zeroes the partial blocks at the ends of the range and punches
// the whole ones between, F_PUNCHHOLE taking only aligned ranges.
func punch(fd int, off, length int64) error {
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return err
	}
	bs := int64(max(s.Bsize, 1))
	end := off + length
	start, stop := (off+bs-1)/bs*bs, end/bs*bs
	if start >= stop {
		return writeAt(fd, make([]byte, length), off)
	}
	if err := writeAt(fd, make([]byte, start-off), off); err != nil {
		return err
	}
	if err := writeAt(fd, make([]byte, end-stop), stop); err != nil {
		return err
	}
	// Fstore_t starts as the fpunchhole_t F_PUNCHHOLE reads: flags,
	// a reserved word, offset and length.
	return unix.FcntlFstore(uintptr(fd), unix.F_PUNCHHOLE, &unix.Fstore_t{Offset: start, Length: stop - start})
}

// clone is not supported: clonefile shares whole files only.
func clone(context.Context, int, int64, int, int64, int64) error { return vfs.ErrNotSupported }

func copyRange(ctx context.Context, sfd int, soff int64, dfd int, doff int64, n int64) (int64, error) {
	return copyData(ctx, sfd, soff, dfd, doff, n)
}
