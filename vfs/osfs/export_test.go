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
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// Fault runs fail before every call to the system call op until the test
// ends, failing the call with the error it returns. name is the path the
// call takes, "" for a call on a descriptor.
func Fault(t testing.TB, op string, fail func(name string) error) {
	saved := sys
	t.Cleanup(func() { sys = saved })
	switch op {
	case "statAt":
		sys.statAt = func(fd int, name string) (stat, error) {
			if err := fail(name); err != nil {
				return stat{}, err
			}
			return saved.statAt(fd, name)
		}
	case "fstat":
		sys.fstat = func(fd int) (stat, error) {
			if err := fail(""); err != nil {
				return stat{}, err
			}
			return saved.fstat(fd)
		}
	case "openat":
		sys.openat = func(fd int, name string, flags int, mode uint32) (int, error) {
			if err := fail(name); err != nil {
				return -1, err
			}
			return saved.openat(fd, name, flags, mode)
		}
	case "readdirnames":
		sys.readdirnames = func(d *os.File, n int) ([]string, error) {
			if err := fail(""); err != nil {
				return nil, err
			}
			return saved.readdirnames(d, n)
		}
	case "pread":
		sys.pread = func(fd int, p []byte, off int64) (int, error) {
			if err := fail(""); err != nil {
				return 0, err
			}
			return saved.pread(fd, p, off)
		}
	case "pwrite":
		sys.pwrite = func(fd int, p []byte, off int64) (int, error) {
			if err := fail(""); err != nil {
				return 0, err
			}
			return saved.pwrite(fd, p, off)
		}
	case "ftruncate":
		sys.ftruncate = func(fd int, n int64) error {
			if err := fail(""); err != nil {
				return err
			}
			return saved.ftruncate(fd, n)
		}
	case "fchownat":
		sys.fchownat = func(fd int, name string, uid, gid, flags int) error {
			if err := fail(name); err != nil {
				return err
			}
			return saved.fchownat(fd, name, uid, gid, flags)
		}
	case "utimesNanoAt":
		sys.utimesNanoAt = func(fd int, name string, ts []unix.Timespec, flags int) error {
			if err := fail(name); err != nil {
				return err
			}
			return saved.utimesNanoAt(fd, name, ts, flags)
		}
	case "readlinkat":
		sys.readlinkat = func(fd int, name string, buf []byte) (int, error) {
			if err := fail(name); err != nil {
				return 0, err
			}
			return saved.readlinkat(fd, name, buf)
		}
	case "fullsync":
		sys.fullsync = func(fd int) error {
			if err := fail(""); err != nil {
				return err
			}
			return saved.fullsync(fd)
		}
	case "statfs":
		sys.statfs = func(fd int) (*vfs.StatFS, error) {
			if err := fail(""); err != nil {
				return nil, err
			}
			return saved.statfs(fd)
		}
	case "flistxattr":
		sys.flistxattr = func(fd int, buf []byte) (int, error) {
			if err := fail(""); err != nil {
				return 0, err
			}
			return saved.flistxattr(fd, buf)
		}
	default:
		t.Fatalf("no system call %s", op)
	}
}

func Fstat(fd int) error {
	_, err := fstat(fd)
	return err
}

func Statfs(fd int) error {
	_, err := statfs(fd)
	return err
}

var (
	CopyData = copyData
	WriteAt  = writeAt
)
