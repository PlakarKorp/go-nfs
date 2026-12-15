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

package vfs

import "syscall"

// Permission bits for Allowed.
const (
	MayRead  = 4
	MayWrite = 2
	MayExec  = 1
)

// Allowed reports whether c holds the want bits on a file: with POSIX
// mode semantics, or as Access decides when the file has an ACL. Root
// may do anything but execute a file no one may execute.
func Allowed(c *Cred, a *Attr, want uint32) bool {
	if a.ACL != nil {
		return Access(c, a, accessMask(want, a.Type == TypeDirectory))
	}
	return modeAllowed(c, a, want)
}

func modeAllowed(c *Cred, a *Attr, want uint32) bool {
	if c.UID == 0 {
		if want&MayExec != 0 && a.Type != TypeDirectory && a.Mode&0o111 == 0 {
			return false
		}
		return true
	}
	var bits uint32
	switch {
	case c.UID == a.UID:
		bits = a.Mode >> 6
	case c.InGroup(a.GID):
		bits = a.Mode >> 3
	default:
		bits = a.Mode
	}
	return bits&7&want == want
}

// CheckSetAttr checks that c may make change s to a file, following
// POSIX: the owner or root changes modes and times, root changes owners,
// the owner changes the group to one of its own, and a size change
// needs write permission. An ACL may also grant the mode change
// (ACE4_WRITE_ACL) and the times (ACE4_WRITE_ATTRIBUTES).
func CheckSetAttr(c *Cred, a *Attr, s *SetAttr) error {
	owner := Access(c, a, ACEWriteAttributes)
	if s.Mode != nil && !Access(c, a, ACEWriteACL) {
		return syscall.EPERM
	}
	if s.UID != nil && *s.UID != a.UID && c.UID != 0 {
		return syscall.EPERM
	}
	if s.GID != nil && *s.GID != a.GID && c.UID != 0 && (c.UID != a.UID || !c.InGroup(*s.GID)) {
		return syscall.EPERM
	}
	if s.Size != nil && !Allowed(c, a, MayWrite) {
		return syscall.EACCES
	}
	if (s.Atime != nil || s.Mtime != nil) && !owner {
		return syscall.EPERM
	}
	if (s.AtimeNow || s.MtimeNow) && !owner && !Allowed(c, a, MayWrite) {
		return syscall.EACCES
	}
	return nil
}

// ClearSetID returns the mode change that drops setuid and setgid when a
// non-root caller writes to or chowns a file, nil when there is none.
func ClearSetID(c *Cred, a *Attr) *uint32 {
	if c.UID == 0 || a.Type != TypeRegular || a.Mode&0o6000 == 0 {
		return nil
	}
	m := a.Mode &^ 0o6000
	return &m
}

// CanDelete reports whether c may remove or rename away an entry of
// directory dir for file a: search on dir, write on dir (ACE4_DELETE_CHILD)
// or ACE4_DELETE on a file with an ACL as RFC 8881 6.2.1.3.2 allows, and
// with the sticky bit, ownership of dir or of the file.
func CanDelete(c *Cred, dir, a *Attr) bool {
	if !Access(c, dir, ACEExecute) {
		return false
	}
	if !Access(c, dir, ACEDeleteChild) && (a.ACL == nil || !Access(c, a, ACEDelete)) {
		return false
	}
	if dir.Mode&0o1000 == 0 || c.UID == 0 {
		return true
	}
	return c.UID == dir.UID || c.UID == a.UID
}
