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

package vfs_test

import (
	"context"
	"io/fs"
	"syscall"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/vfs"
)

func ptr[T any](v T) *T { return &v }

func TestSetAttrEmpty(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		s    *vfs.SetAttr
		want bool
	}{
		{"nil", nil, true},
		{"zero", &vfs.SetAttr{}, true},
		{"mode", &vfs.SetAttr{Mode: ptr(uint32(0))}, false},
		{"uid", &vfs.SetAttr{UID: ptr(uint32(0))}, false},
		{"gid", &vfs.SetAttr{GID: ptr(uint32(0))}, false},
		{"size", &vfs.SetAttr{Size: ptr(uint64(0))}, false},
		{"atime", &vfs.SetAttr{Atime: &now}, false},
		{"mtime", &vfs.SetAttr{Mtime: &now}, false},
		{"atime now", &vfs.SetAttr{AtimeNow: true}, false},
		{"mtime now", &vfs.SetAttr{MtimeNow: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.Empty(); got != tt.want {
				t.Fatalf("Empty() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestInGroup(t *testing.T) {
	c := &vfs.Cred{UID: 1000, GID: 100, GIDs: []uint32{10, 20}}
	for gid, want := range map[uint32]bool{100: true, 10: true, 20: true, 0: false, 1000: false} {
		if got := c.InGroup(gid); got != want {
			t.Errorf("InGroup(%d) = %v, want %v", gid, got, want)
		}
	}
}

func TestCred(t *testing.T) {
	if c := vfs.CredOf(context.Background()); c == nil || c.UID != 0 || c.GID != 0 {
		t.Fatalf("CredOf(no cred) = %+v, want root", c)
	}
	want := &vfs.Cred{UID: 1000, GID: 100}
	if got := vfs.CredOf(vfs.WithCred(context.Background(), want)); got != want {
		t.Fatalf("CredOf = %+v, want %+v", got, want)
	}
}

func TestErrors(t *testing.T) {
	if vfs.ErrNotSync.Error() != "vfs: not sync" || vfs.ErrBadCookie.Error() != "vfs: bad cookie" {
		t.Fatalf("Errno messages: %q, %q", vfs.ErrNotSync, vfs.ErrBadCookie)
	}
	if vfs.ErrStale != syscall.ESTALE || vfs.ErrNotSupported != syscall.EOPNOTSUPP {
		t.Fatal("ErrStale or ErrNotSupported is not its errno")
	}
}

func TestFileMode(t *testing.T) {
	tests := []struct {
		t    vfs.Type
		mode uint32
		want fs.FileMode
	}{
		{vfs.TypeRegular, 0o644, 0o644},
		{vfs.TypeRegular, 0o4755, fs.ModeSetuid | 0o755},
		{vfs.TypeRegular, 0o2755, fs.ModeSetgid | 0o755},
		{vfs.TypeDirectory, 0o1777, fs.ModeDir | fs.ModeSticky | 0o777},
		{vfs.TypeSymlink, 0o777, fs.ModeSymlink | 0o777},
		{vfs.TypeBlock, 0o600, fs.ModeDevice | 0o600},
		{vfs.TypeChar, 0o600, fs.ModeDevice | fs.ModeCharDevice | 0o600},
		{vfs.TypeSocket, 0o755, fs.ModeSocket | 0o755},
		{vfs.TypeFIFO, 0o600, fs.ModeNamedPipe | 0o600},
	}
	for _, tt := range tests {
		a := &vfs.Attr{Type: tt.t, Mode: tt.mode}
		if got := a.FileMode(); got != tt.want {
			t.Errorf("FileMode(%d, %o) = %v, want %v", tt.t, tt.mode, got, tt.want)
		}
	}
}

var (
	root  = &vfs.Cred{}
	owner = &vfs.Cred{UID: 1000, GID: 1000}
	group = &vfs.Cred{UID: 2000, GID: 2000, GIDs: []uint32{100}}
	other = &vfs.Cred{UID: 3000, GID: 3000}
)

func TestAllowed(t *testing.T) {
	file := func(mode uint32) *vfs.Attr {
		return &vfs.Attr{Type: vfs.TypeRegular, Mode: mode, UID: 1000, GID: 100}
	}
	dir := &vfs.Attr{Type: vfs.TypeDirectory, Mode: 0o000, UID: 1000, GID: 100}
	tests := []struct {
		name string
		c    *vfs.Cred
		a    *vfs.Attr
		want uint32
		ok   bool
	}{
		{"owner reads", owner, file(0o400), vfs.MayRead, true},
		{"owner writes without the bit", owner, file(0o477), vfs.MayWrite, false},
		{"owner class only, no fall through", owner, file(0o077), vfs.MayRead, false},
		{"group member reads", group, file(0o040), vfs.MayRead, true},
		{"group class only", group, file(0o407), vfs.MayRead, false},
		{"other reads", other, file(0o004), vfs.MayRead, true},
		{"other denied", other, file(0o770), vfs.MayRead, false},
		{"several bits needs all", owner, file(0o500), vfs.MayRead | vfs.MayWrite, false},
		{"several bits all held", owner, file(0o700), vfs.MayRead | vfs.MayWrite | vfs.MayExec, true},
		{"nothing wanted", other, file(0), 0, true},
		{"root reads anything", root, file(0), vfs.MayRead | vfs.MayWrite, true},
		{"root executes with any x bit", root, file(0o001), vfs.MayExec, true},
		{"root cannot execute without x bit", root, file(0o666), vfs.MayExec, false},
		{"root searches any directory", root, dir, vfs.MayExec, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.Allowed(tt.c, tt.a, tt.want); got != tt.ok {
				t.Fatalf("Allowed = %v, want %v", got, tt.ok)
			}
		})
	}
}

func TestCheckSetAttr(t *testing.T) {
	now := time.Now()
	a := &vfs.Attr{Type: vfs.TypeRegular, Mode: 0o644, UID: 1000, GID: 1000}
	writable := &vfs.Attr{Type: vfs.TypeRegular, Mode: 0o666, UID: 1000, GID: 1000}
	ownerIn100 := &vfs.Cred{UID: 1000, GID: 1000, GIDs: []uint32{100}}
	tests := []struct {
		name string
		c    *vfs.Cred
		a    *vfs.Attr
		s    vfs.SetAttr
		want error
	}{
		{"nothing", other, a, vfs.SetAttr{}, nil},
		{"owner chmod", owner, a, vfs.SetAttr{Mode: ptr(uint32(0o600))}, nil},
		{"root chmod", root, a, vfs.SetAttr{Mode: ptr(uint32(0o600))}, nil},
		{"other chmod", other, a, vfs.SetAttr{Mode: ptr(uint32(0o600))}, syscall.EPERM},
		{"root chown", root, a, vfs.SetAttr{UID: ptr(uint32(5))}, nil},
		{"owner chown away", owner, a, vfs.SetAttr{UID: ptr(uint32(5))}, syscall.EPERM},
		{"owner chown to itself", owner, a, vfs.SetAttr{UID: ptr(uint32(1000))}, nil},
		{"other chown to the owner", other, a, vfs.SetAttr{UID: ptr(uint32(1000))}, nil},
		{"owner chgrp to its group", ownerIn100, a, vfs.SetAttr{GID: ptr(uint32(100))}, nil},
		{"owner chgrp to a foreign group", owner, a, vfs.SetAttr{GID: ptr(uint32(100))}, syscall.EPERM},
		{"other chgrp to its group", group, a, vfs.SetAttr{GID: ptr(uint32(100))}, syscall.EPERM},
		{"root chgrp", root, a, vfs.SetAttr{GID: ptr(uint32(100))}, nil},
		{"chgrp to the same group", other, a, vfs.SetAttr{GID: ptr(uint32(1000))}, nil},
		{"truncate with write", owner, a, vfs.SetAttr{Size: ptr(uint64(0))}, nil},
		{"truncate without write", other, a, vfs.SetAttr{Size: ptr(uint64(0))}, syscall.EACCES},
		{"truncate a writable file", other, writable, vfs.SetAttr{Size: ptr(uint64(0))}, nil},
		{"owner sets times", owner, a, vfs.SetAttr{Atime: &now, Mtime: &now}, nil},
		{"other sets atime", other, writable, vfs.SetAttr{Atime: &now}, syscall.EPERM},
		{"other sets mtime", other, writable, vfs.SetAttr{Mtime: &now}, syscall.EPERM},
		{"other touches a writable file", other, writable, vfs.SetAttr{AtimeNow: true, MtimeNow: true}, nil},
		{"other touches a read-only file", other, a, vfs.SetAttr{MtimeNow: true}, syscall.EACCES},
		{"other touches atime of a read-only file", other, a, vfs.SetAttr{AtimeNow: true}, syscall.EACCES},
		{"owner touches a read-only file", owner, &vfs.Attr{Mode: 0o444, UID: 1000}, vfs.SetAttr{MtimeNow: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.CheckSetAttr(tt.c, tt.a, &tt.s); got != tt.want {
				t.Fatalf("CheckSetAttr = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestClearSetID(t *testing.T) {
	tests := []struct {
		name string
		c    *vfs.Cred
		a    vfs.Attr
		want *uint32
	}{
		{"root keeps the bits", root, vfs.Attr{Type: vfs.TypeRegular, Mode: 0o6755}, nil},
		{"directories keep the bits", owner, vfs.Attr{Type: vfs.TypeDirectory, Mode: 0o2755}, nil},
		{"no bits to clear", owner, vfs.Attr{Type: vfs.TypeRegular, Mode: 0o755}, nil},
		{"setuid and setgid", owner, vfs.Attr{Type: vfs.TypeRegular, Mode: 0o7755}, ptr(uint32(0o1755))},
		{"setgid only", owner, vfs.Attr{Type: vfs.TypeRegular, Mode: 0o2711}, ptr(uint32(0o711))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := vfs.ClearSetID(tt.c, &tt.a)
			if (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
				t.Fatalf("ClearSetID = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCanDelete(t *testing.T) {
	dir := func(mode uint32) *vfs.Attr {
		return &vfs.Attr{Type: vfs.TypeDirectory, Mode: mode, UID: 1000, GID: 100}
	}
	mine := &vfs.Attr{Type: vfs.TypeRegular, UID: 3000}
	theirs := &vfs.Attr{Type: vfs.TypeRegular, UID: 4000}
	tests := []struct {
		name string
		c    *vfs.Cred
		dir  *vfs.Attr
		a    *vfs.Attr
		want bool
	}{
		{"write and search", other, dir(0o777), theirs, true},
		{"write without search", other, dir(0o776), theirs, false},
		{"search without write", other, dir(0o775), theirs, false},
		{"sticky, someone else's file", other, dir(0o1777), theirs, false},
		{"sticky, own file", other, dir(0o1777), mine, true},
		{"sticky, directory owner", owner, dir(0o1777), theirs, true},
		{"sticky, root", root, dir(0o1777), theirs, true},
		{"root needs no bits", root, dir(0o000), theirs, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.CanDelete(tt.c, tt.dir, tt.a); got != tt.want {
				t.Fatalf("CanDelete = %v, want %v", got, tt.want)
			}
		})
	}
}
