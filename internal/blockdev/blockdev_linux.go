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

package blockdev

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openFile opens path with O_DIRECT, or without on file systems that
// refuse it, such as tmpfs: only devices shared with clients need it.
func openFile(path string, write bool) (*os.File, bool, error) {
	flag := os.O_RDONLY
	if write {
		flag = os.O_RDWR
	}
	f, err := openFlags(path, flag|unix.O_DIRECT, 0)
	if errors.Is(err, unix.EINVAL) {
		f, err = openFlags(path, flag, 0)
		return f, false, err
	}
	return f, err == nil, err
}

// openFlags opens files, replaced by the tests.
var openFlags = os.OpenFile

// The PR ioctls and their arguments, linux/pr.h.
type prRegistration struct {
	oldKey, newKey uint64
	flags, _       uint32
}

type prReservation struct {
	key        uint64
	typ, flags uint32
}

type prPreempt struct {
	oldKey, newKey uint64
	typ, flags     uint32
}

const prFlIgnoreKey = 1

// iow is _IOW('p', nr, size) of asm-generic/ioctl.h.
func iow(nr, size uintptr) uintptr { return 1<<30 | size<<16 | 'p'<<8 | nr }

var (
	iocPrRegister     = iow(200, unsafe.Sizeof(prRegistration{}))
	iocPrReserve      = iow(201, unsafe.Sizeof(prReservation{}))
	iocPrRelease      = iow(202, unsafe.Sizeof(prReservation{}))
	iocPrPreempt      = iow(203, unsafe.Sizeof(prPreempt{}))
	iocPrPreemptAbort = iow(204, unsafe.Sizeof(prPreempt{}))
)

// ioctl issues a PR command; the kernel returns a PR status as a
// positive result.
func (d *Device) ioctl(op string, req uintptr, arg unsafe.Pointer) error {
	conn, _ := d.f.SyscallConn() // fails on a nil *os.File only
	var st uintptr
	var errno unix.Errno
	if cerr := conn.Control(func(fd uintptr) {
		st, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, req, uintptr(arg))
	}); cerr != nil {
		return fmt.Errorf("blockdev: %s: %w", op, cerr)
	}
	return ioctlError(op+" "+d.Name(), st, errno)
}

// ioctlError returns the error of a PR ioctl returning st and errno.
func ioctlError(op string, st uintptr, errno unix.Errno) error {
	switch {
	case errno == unix.ENOTTY || errno == unix.EOPNOTSUPP:
		return fmt.Errorf("%s: %w", op, ErrUnsupported)
	case errno != 0:
		return fmt.Errorf("blockdev: %s: %w", op, errno)
	}
	return prStatus(op, st)
}

func (d *Device) register(old, new uint64, ignore bool) error {
	r := prRegistration{oldKey: old, newKey: new}
	if ignore {
		r.flags = prFlIgnoreKey
	}
	return d.ioctl("register", iocPrRegister, unsafe.Pointer(&r))
}

func (d *Device) reserve(key uint64, typ uint32) error {
	r := prReservation{key: key, typ: typ}
	return d.ioctl("reserve", iocPrReserve, unsafe.Pointer(&r))
}

func (d *Device) release(key uint64, typ uint32) error {
	r := prReservation{key: key, typ: typ}
	return d.ioctl("release", iocPrRelease, unsafe.Pointer(&r))
}

func (d *Device) preempt(key, victim uint64, typ uint32, abort bool) error {
	p := prPreempt{oldKey: key, newKey: victim, typ: typ}
	req := iocPrPreempt
	if abort {
		req = iocPrPreemptAbort
	}
	return d.ioctl("preempt", req, unsafe.Pointer(&p))
}

// prStatus returns the error of a status of linux/pr.h, nil for success.
func prStatus(op string, st uintptr) error {
	switch st {
	case 0:
		return nil
	case 0x18:
		return fmt.Errorf("%s: %w", op, ErrConflict)
	}
	return fmt.Errorf("blockdev: %s: status %#x", op, st)
}
