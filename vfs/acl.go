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

import "strconv"

// ACE types of RFC 8881 6.2.1.1.
const (
	ACEAllow uint32 = 0
	ACEDeny  uint32 = 1
	ACEAudit uint32 = 2
	ACEAlarm uint32 = 3
)

// ACE flags of RFC 8881 6.2.1.4.
const (
	ACEFileInherit      uint32 = 0x1
	ACEDirectoryInherit uint32 = 0x2
	ACENoPropagate      uint32 = 0x4
	ACEInheritOnly      uint32 = 0x8
	ACESuccessfulAccess uint32 = 0x10
	ACEFailedAccess     uint32 = 0x20
	ACEIdentifierGroup  uint32 = 0x40
	ACEInherited        uint32 = 0x80
)

// ACE access mask bits of RFC 8881 6.2.1.3.
const (
	ACEReadData        uint32 = 0x1
	ACEWriteData       uint32 = 0x2
	ACEAppendData      uint32 = 0x4
	ACEReadNamedAttrs  uint32 = 0x8
	ACEWriteNamedAttrs uint32 = 0x10
	ACEExecute         uint32 = 0x20
	ACEDeleteChild     uint32 = 0x40
	ACEReadAttributes  uint32 = 0x80
	ACEWriteAttributes uint32 = 0x100
	ACEDelete          uint32 = 0x10000
	ACEReadACL         uint32 = 0x20000
	ACEWriteACL        uint32 = 0x40000
	ACEWriteOwner      uint32 = 0x80000
	ACESynchronize     uint32 = 0x100000

	// The directory meanings of the first three bits.
	ACEListDirectory   = ACEReadData
	ACEAddFile         = ACEWriteData
	ACEAddSubdirectory = ACEAppendData
)

// Special identifiers. Any other Who of a stored ACE is a decimal uid, or
// a gid when ACEIdentifierGroup is set: servers map names to ids on the
// way in and back on the way out, as knfsd does with POSIX ACLs.
const (
	WhoOwner    = "OWNER@"
	WhoGroup    = "GROUP@"
	WhoEveryone = "EVERYONE@"
)

const inheritFlags = ACEFileInherit | ACEDirectoryInherit | ACENoPropagate | ACEInheritOnly

// The masks knfsd gives the mode classes (fs/nfsd/nfs4acl.c): anyone
// reads attributes and the ACL, the owner writes them.
const (
	anyoneRights = ACEReadAttributes | ACEReadACL | ACESynchronize
	ownerRights  = ACEWriteAttributes | ACEWriteACL
)

// Access reports whether c holds every right of mask, ACE access mask
// bits, on a file. A file with an ACL is decided by it in the order of
// RFC 8881 6.2.1: the first ACE matching the caller decides each bit and
// bits no ACE allows are denied. The owner may always read and write the
// attributes and the ACL, as NFS-Ganesha grants. A file without an ACL
// is decided by its mode, deletion of the file itself never allowed.
// Root may do anything but execute a file no one may execute.
func Access(c *Cred, a *Attr, mask uint32) bool {
	if c.UID == 0 {
		return mask&ACEExecute == 0 || a.Type == TypeDirectory || a.Mode&0o111 != 0
	}
	if a.ACL == nil {
		return modeAccess(c, a, mask)
	}
	if c.UID == a.UID {
		mask &^= ACEReadAttributes | ACEReadACL | ownerRights
	}
	var allowed, decided uint32
	for i := range a.ACL {
		e := &a.ACL[i]
		if e.Flags&ACEInheritOnly != 0 || e.Type > ACEDeny || !matches(c, a, e) {
			continue
		}
		bits := e.AccessMask & mask &^ decided
		if e.Type == ACEAllow {
			allowed |= bits
		}
		decided |= bits
	}
	return allowed == mask
}

func matches(c *Cred, a *Attr, e *ACE) bool {
	switch e.Who {
	case WhoOwner:
		return c.UID == a.UID
	case WhoGroup:
		return c.InGroup(a.GID)
	case WhoEveryone:
		return true
	}
	id, err := strconv.ParseUint(e.Who, 10, 32)
	switch {
	case err != nil:
		return false
	case e.Flags&ACEIdentifierGroup != 0:
		return c.InGroup(uint32(id))
	}
	return c.UID == uint32(id)
}

func modeAccess(c *Cred, a *Attr, mask uint32) bool {
	if mask&ACEDelete != 0 {
		return false
	}
	if mask&(ownerRights|ACEWriteOwner) != 0 && c.UID != a.UID {
		return false
	}
	var want uint32
	if mask&(ACEReadData|ACEReadNamedAttrs) != 0 {
		want |= MayRead
	}
	if mask&(ACEWriteData|ACEAppendData|ACEDeleteChild|ACEWriteNamedAttrs) != 0 {
		want |= MayWrite
	}
	if mask&ACEExecute != 0 {
		want |= MayExec
	}
	return modeAllowed(c, a, want)
}

// accessMask returns the ACE bits of Allowed bits: writing a file needs
// ACE4_WRITE_DATA, writing a directory adding and removing entries.
func accessMask(want uint32, dir bool) uint32 {
	var m uint32
	if want&MayRead != 0 {
		m |= ACEReadData
	}
	if want&MayWrite != 0 {
		m |= ACEWriteData
		if dir {
			m |= ACEAppendData | ACEDeleteChild
		}
	}
	if want&MayExec != 0 {
		m |= ACEExecute
	}
	return m
}

// modeMask returns the ACE bits of rwx bits, as knfsd maps them.
func modeMask(rwx uint32, dir bool) uint32 {
	var m uint32
	if rwx&4 != 0 {
		m |= ACEReadData
	}
	if rwx&2 != 0 {
		m |= ACEWriteData | ACEAppendData
		if dir {
			m |= ACEDeleteChild
		}
	}
	if rwx&1 != 0 {
		m |= ACEExecute
	}
	return m
}

func special(who string) bool {
	return who == WhoOwner || who == WhoGroup || who == WhoEveryone
}

// ModeOfACL returns the permission bits of an ACL, computed as RFC 8881
// 6.3.2 says: each class is what the ACL grants its special identifier
// together with EVERYONE@, write needing both write and append.
func ModeOfACL(acl []ACE) uint32 {
	var mode uint32
	for i, who := range []string{WhoOwner, WhoGroup, WhoEveryone} {
		var allowed, decided uint32
		for _, e := range acl {
			if e.Flags&ACEInheritOnly != 0 || e.Type > ACEDeny || e.Who != who && e.Who != WhoEveryone {
				continue
			}
			bits := e.AccessMask &^ decided
			if e.Type == ACEAllow {
				allowed |= bits
			}
			decided |= bits
		}
		var rwx uint32
		if allowed&ACEReadData != 0 {
			rwx |= 4
		}
		if allowed&(ACEWriteData|ACEAppendData) == ACEWriteData|ACEAppendData {
			rwx |= 2
		}
		if allowed&ACEExecute != 0 {
			rwx |= 1
		}
		mode |= rwx << (6 - 3*i)
	}
	return mode
}

// ModeACL returns the ACL equivalent to permission bits.
func ModeACL(mode uint32, dir bool) []ACE {
	return ChmodACL(nil, mode, dir)
}

// ChmodACL returns acl rewritten for new permission bits, as RFC 8881
// 6.4.1.1 requires: OWNER@, GROUP@ and EVERYONE@ ACEs are replaced by
// ones granting the mode, in knfsd's order, with the deny ACEs that keep
// the owner and the group to their class; named ACEs are kept between
// them, their grants of read, write and execute cut to the group bits.
// Inheritable ACEs keep their effect on new files as inherit-only ones,
// audit and alarm ACEs are untouched.
func ChmodACL(acl []ACE, mode uint32, dir bool) []ACE {
	o, g, e := modeMask(mode>>6&7, dir), modeMask(mode>>3&7, dir), modeMask(mode&7, dir)
	strip := modeMask(7, dir) &^ g
	later := g | e
	var named, tail []ACE
	for _, x := range acl {
		if x.Type > ACEDeny || x.Flags&ACEInheritOnly != 0 {
			tail = append(tail, x)
			continue
		}
		if x.Flags&(ACEFileInherit|ACEDirectoryInherit) != 0 {
			y := x
			y.Flags |= ACEInheritOnly
			tail = append(tail, y)
		}
		if special(x.Who) {
			continue
		}
		x.Flags &^= inheritFlags
		if x.Type == ACEAllow {
			x.AccessMask &^= strip
			later |= x.AccessMask
		}
		named = append(named, x)
	}
	out := []ACE{{Type: ACEAllow, AccessMask: o | anyoneRights | ownerRights, Who: WhoOwner}}
	if deny := later & modeMask(7, dir) &^ o; deny != 0 {
		out = append(out, ACE{Type: ACEDeny, AccessMask: deny, Who: WhoOwner})
	}
	out = append(out, named...)
	out = append(out, ACE{Type: ACEAllow, Flags: ACEIdentifierGroup, AccessMask: g | anyoneRights, Who: WhoGroup})
	if deny := e &^ g; deny != 0 {
		out = append(out, ACE{Type: ACEDeny, Flags: ACEIdentifierGroup, AccessMask: deny, Who: WhoGroup})
	}
	out = append(out, ACE{Type: ACEAllow, AccessMask: e | anyoneRights, Who: WhoEveryone})
	return append(out, tail...)
}

// Inherit returns the ACL and the permission bits of a file created in a
// directory whose ACL is parent, following the inheritance flags of RFC
// 8881 6.2.1.4, and false when it inherits nothing. A mode given at
// creation masks the inherited permissions, as POSIX default ACLs are
// masked by the creation mode (6.4.3 leaves this to the server).
func Inherit(parent []ACE, dir bool, mode *uint32) ([]ACE, uint32, bool) {
	var acl []ACE
	for _, x := range parent {
		switch {
		case !dir && x.Flags&ACEFileInherit != 0:
			x.Flags &^= inheritFlags
		case dir && x.Flags&ACEDirectoryInherit != 0 && x.Flags&ACENoPropagate != 0:
			x.Flags &^= inheritFlags
		case dir && x.Flags&ACEDirectoryInherit != 0:
			x.Flags &^= ACEInheritOnly
		case dir && x.Flags&ACEFileInherit != 0 && x.Flags&ACENoPropagate == 0:
			x.Flags |= ACEInheritOnly
		default:
			continue
		}
		acl = append(acl, x)
	}
	if acl == nil {
		return nil, 0, false
	}
	perm := ModeOfACL(acl)
	if mode != nil && perm&^*mode != 0 {
		perm &= *mode
		acl = ChmodACL(acl, perm, dir)
	}
	return acl, perm, true
}
