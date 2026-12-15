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

package osfs_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs/osfs"
)

func TestMknodatBadDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	file, err := os.Create(filepath.Join(dir, "file"))
	must(t, err)
	defer func() { _ = file.Close() }()
	err = osfs.Mknodat(int(file.Fd()), "fifo", unix.S_IFIFO|0o600, 0)
	wantErr(t, err, syscall.ENOTDIR)
	if _, err := os.Lstat(filepath.Join(dir, "fifo")); !os.IsNotExist(err) {
		t.Fatalf("node made in the working directory: %v", err)
	}
}

func TestFullsyncFallback(t *testing.T) {
	var p [2]int
	must(t, unix.Pipe(p[:]))
	defer func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) }()
	// A pipe has no drive cache to flush: fsync answers.
	want := unix.Fsync(p[1])
	if err := osfs.Fullsync(p[1]); err != want {
		t.Fatalf("fullsync %v, fsync %v", err, want)
	}
}

func TestPunchErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	must(t, os.WriteFile(path, make([]byte, 1<<16), 0o600))
	fd, err := unix.Open(path, unix.O_RDONLY, 0)
	must(t, err)
	defer func() { _ = unix.Close(fd) }()
	var s unix.Statfs_t
	must(t, unix.Fstatfs(fd, &s))
	bs := int64(s.Bsize)
	for _, tt := range []struct {
		name        string
		fd          int
		off, length int64
	}{
		{"bad descriptor", -1, 0, 1},
		{"unaligned start", fd, 10, 2 * bs},
		{"unaligned end", fd, bs, bs + 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantErr(t, osfs.Punch(tt.fd, tt.off, tt.length), syscall.EBADF)
		})
	}
}

func TestXattrNameTooLong(t *testing.T) {
	f, _ := newFS(t)
	h := create(t, f, f.Root(), "file", "")
	// macOS stores names of 127 bytes at most.
	name := strings.Repeat("x", 200)
	for _, create := range []bool{false, true} {
		err := f.SetXattr(ctx, h, name, []byte("v"), create, false)
		wantErr(t, err, syscall.ENAMETOOLONG)
	}
}
