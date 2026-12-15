/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for anyR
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
	"reflect"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/vfs"
)

const (
	r    = vfs.ACEReadData
	w    = vfs.ACEWriteData
	a    = vfs.ACEAppendData
	x    = vfs.ACEExecute
	dc   = vfs.ACEDeleteChild
	rw   = r | w | a
	anyR = vfs.ACEReadAttributes | vfs.ACEReadACL | vfs.ACESynchronize
	own  = vfs.ACEWriteAttributes | vfs.ACEWriteACL
)

func allow(who string, mask uint32) vfs.ACE {
	return vfs.ACE{Type: vfs.ACEAllow, AccessMask: mask, Who: who}
}
func deny(who string, mask uint32) vfs.ACE {
	return vfs.ACE{Type: vfs.ACEDeny, AccessMask: mask, Who: who}
}
func grp(ace vfs.ACE) vfs.ACE             { ace.Flags |= vfs.ACEIdentifierGroup; return ace }
func flags(ace vfs.ACE, f uint32) vfs.ACE { ace.Flags |= f; return ace }

func withACL(t vfs.Type, mode uint32, acl ...vfs.ACE) *vfs.Attr {
	if acl == nil {
		acl = []vfs.ACE{}
	}
	return &vfs.Attr{Type: t, Mode: mode, UID: 1000, GID: 100, ACL: acl}
}

func TestAccess(t *testing.T) {
	reg := vfs.TypeRegular
	tests := []struct {
		name string
		c    *vfs.Cred
		a    *vfs.Attr
		mask uint32
		ok   bool
	}{
		{"owner allowed", owner, withACL(reg, 0, allow(vfs.WhoOwner, r)), r, true},
		{"owner not listed", owner, withACL(reg, 0, allow(vfs.WhoGroup, r)), r, false},
		{"first match decides", other, withACL(reg, 0, deny(vfs.WhoEveryone, r), allow(vfs.WhoEveryone, r)), r, false},
		{"allow then deny", other, withACL(reg, 0, allow(vfs.WhoEveryone, r), deny(vfs.WhoEveryone, r)), r, true},
		{"bits add up", other, withACL(reg, 0, allow(vfs.WhoEveryone, r), allow("3000", w)), r | w, true},
		{"a bit no ACE allows", other, withACL(reg, 0, allow(vfs.WhoEveryone, r)), r | w, false},
		{"group member", group, withACL(reg, 0, allow(vfs.WhoGroup, r)), r, true},
		{"named user", other, withACL(reg, 0, allow("3000", x)), x, true},
		{"another named user", other, withACL(reg, 0, allow("3001", x)), x, false},
		{"named group", group, withACL(reg, 0, vfs.ACE{Type: vfs.ACEAllow, Flags: vfs.ACEIdentifierGroup, AccessMask: r, Who: "100"}), r, true},
		{"unparsable name", other, withACL(reg, 0, allow("alice@x", r)), r, false},
		{"inherit-only is skipped", other, withACL(reg, 0, flags(allow(vfs.WhoEveryone, r), vfs.ACEInheritOnly)), r, false},
		{"audit is skipped", other, withACL(reg, 0, vfs.ACE{Type: vfs.ACEAudit, AccessMask: r, Who: vfs.WhoEveryone}), r, false},
		{"owner writes its ACL", owner, withACL(reg, 0), vfs.ACEWriteACL | vfs.ACEReadAttributes, true},
		{"others need an ACE for the ACL", other, withACL(reg, 0), vfs.ACEWriteACL, false},
		{"an ACE grants the ACL", other, withACL(reg, 0, allow(vfs.WhoEveryone, vfs.ACEWriteACL)), vfs.ACEWriteACL, true},
		{"empty ACL", other, withACL(reg, 0o777), r, false},
		{"root reads through an empty ACL", root, withACL(reg, 0), r | w, true},
		{"root executes with an x bit", root, withACL(reg, 0o100), x, true},
		{"root cannot execute without", root, withACL(reg, 0o666), x, false},
		{"mode: owner reads", owner, &vfs.Attr{Mode: 0o400, UID: 1000}, r | vfs.ACEReadACL, true},
		{"mode: others cannot set times", other, &vfs.Attr{Mode: 0o777, UID: 1000}, vfs.ACEWriteAttributes, false},
		{"mode: no file deletes itself", owner, &vfs.Attr{Mode: 0o777, UID: 1000}, vfs.ACEDelete, false},
		{"mode: append is write", other, &vfs.Attr{Mode: 0o002, UID: 1000}, a | vfs.ACEWriteNamedAttrs, true},
		{"mode: delete child is write", other, &vfs.Attr{Type: vfs.TypeDirectory, Mode: 0o005, UID: 1000}, dc, false},
		{"mode: execute", other, &vfs.Attr{Mode: 0o001, UID: 1000}, x | vfs.ACEReadNamedAttrs, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.Access(tt.c, tt.a, tt.mask); got != tt.ok {
				t.Fatalf("Access = %v, want %v", got, tt.ok)
			}
		})
	}
}

func TestAllowedACL(t *testing.T) {
	dir := vfs.TypeDirectory
	tests := []struct {
		name string
		a    *vfs.Attr
		want uint32
		ok   bool
	}{
		{"write a file is write data", withACL(vfs.TypeRegular, 0, allow(vfs.WhoEveryone, w)), vfs.MayWrite, true},
		{"read and execute", withACL(vfs.TypeRegular, 0, allow(vfs.WhoEveryone, r|x)), vfs.MayRead | vfs.MayExec, true},
		{"write a directory needs all three", withACL(dir, 0, allow(vfs.WhoEveryone, w|a)), vfs.MayWrite, false},
		{"write a directory", withACL(dir, 0, allow(vfs.WhoEveryone, w|a|dc)), vfs.MayWrite, true},
		{"the ACL wins over the mode", withACL(vfs.TypeRegular, 0o777), vfs.MayRead, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.Allowed(other, tt.a, tt.want); got != tt.ok {
				t.Fatalf("Allowed = %v, want %v", got, tt.ok)
			}
		})
	}
}

func TestCanDeleteACL(t *testing.T) {
	dir := func(acl ...vfs.ACE) *vfs.Attr { return withACL(vfs.TypeDirectory, 0, acl...) }
	file := func(acl ...vfs.ACE) *vfs.Attr { return withACL(vfs.TypeRegular, 0, acl...) }
	plain := &vfs.Attr{Type: vfs.TypeRegular, UID: 4000}
	tests := []struct {
		name string
		dir  *vfs.Attr
		a    *vfs.Attr
		want bool
	}{
		{"delete child", dir(allow(vfs.WhoEveryone, x|dc)), plain, true},
		{"no search", dir(allow(vfs.WhoEveryone, dc)), plain, false},
		{"delete on the file", dir(allow(vfs.WhoEveryone, x)), file(allow(vfs.WhoEveryone, vfs.ACEDelete)), true},
		{"neither", dir(allow(vfs.WhoEveryone, x)), file(allow(vfs.WhoEveryone, r)), false},
		{"a file without ACL", dir(allow(vfs.WhoEveryone, x)), plain, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.CanDelete(other, tt.dir, tt.a); got != tt.want {
				t.Fatalf("CanDelete = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckSetAttrACL(t *testing.T) {
	m := uint32(0o600)
	granted := withACL(vfs.TypeRegular, 0, allow(vfs.WhoEveryone, vfs.ACEWriteACL|vfs.ACEWriteAttributes))
	if err := vfs.CheckSetAttr(other, granted, &vfs.SetAttr{Mode: &m, MtimeNow: true}); err != nil {
		t.Fatalf("ACL granted chmod and times: %v", err)
	}
	if err := vfs.CheckSetAttr(other, withACL(vfs.TypeRegular, 0o777), &vfs.SetAttr{Mode: &m}); err != syscall.EPERM {
		t.Fatalf("chmod without WRITE_ACL: %v", err)
	}
}

func TestModeOfACL(t *testing.T) {
	tests := []struct {
		name string
		acl  []vfs.ACE
		want uint32
	}{
		{"empty", nil, 0},
		{"classes", []vfs.ACE{allow(vfs.WhoOwner, rw|x), allow(vfs.WhoGroup, r|x), allow(vfs.WhoEveryone, r)}, 0o754},
		{"everyone counts for all", []vfs.ACE{allow(vfs.WhoEveryone, r)}, 0o444},
		{"deny first", []vfs.ACE{deny(vfs.WhoOwner, r), allow(vfs.WhoEveryone, r)}, 0o044},
		{"write needs append", []vfs.ACE{allow(vfs.WhoOwner, w)}, 0},
		{"named users do not count", []vfs.ACE{allow("1000", rw)}, 0},
		{"inherit-only does not count", []vfs.ACE{flags(allow(vfs.WhoOwner, r), vfs.ACEInheritOnly)}, 0},
		{"alarm does not count", []vfs.ACE{{Type: vfs.ACEAlarm, AccessMask: r, Who: vfs.WhoOwner}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vfs.ModeOfACL(tt.acl); got != tt.want {
				t.Fatalf("ModeOfACL = %o, want %o", got, tt.want)
			}
		})
	}
}

func TestModeACL(t *testing.T) {
	want := []vfs.ACE{allow(vfs.WhoOwner, rw|anyR|own), grp(allow(vfs.WhoGroup, r|anyR)), allow(vfs.WhoEveryone, r|anyR)}
	if got := vfs.ModeACL(0o644, false); !reflect.DeepEqual(got, want) {
		t.Fatalf("ModeACL(644) = %+v", got)
	}
	// The owner and the group are kept to their class.
	want = []vfs.ACE{allow(vfs.WhoOwner, anyR|own), deny(vfs.WhoOwner, rw|x|dc), grp(allow(vfs.WhoGroup, anyR)),
		grp(deny(vfs.WhoGroup, rw|x|dc)), allow(vfs.WhoEveryone, rw|x|dc|anyR)}
	if got := vfs.ModeACL(0o007, true); !reflect.DeepEqual(got, want) {
		t.Fatalf("ModeACL(007, dir) = %+v", got)
	}
	for mode := uint32(0); mode < 0o1000; mode++ {
		for _, dir := range []bool{false, true} {
			if got := vfs.ModeOfACL(vfs.ModeACL(mode, dir)); got != mode {
				t.Fatalf("ModeOfACL(ModeACL(%o, %v)) = %o", mode, dir, got)
			}
		}
	}
}

func TestChmodACL(t *testing.T) {
	inherit := flags(allow(vfs.WhoEveryone, r), vfs.ACEFileInherit)
	audit := vfs.ACE{Type: vfs.ACEAudit, Flags: vfs.ACESuccessfulAccess, AccessMask: r, Who: vfs.WhoEveryone}
	acl := []vfs.ACE{
		allow(vfs.WhoOwner, rw), inherit, allow("2000", rw|x|vfs.ACEDelete), deny("3000", w),
		flags(allow("4000", x), vfs.ACEInheritOnly|vfs.ACEDirectoryInherit), audit,
	}
	got := vfs.ChmodACL(acl, 0o640, false)
	want := []vfs.ACE{
		allow(vfs.WhoOwner, rw|anyR|own),
		// Named ACEs are cut to the group bits, their inheritance moved
		// to the inherit-only copies.
		allow("2000", r|vfs.ACEDelete), deny("3000", w),
		grp(allow(vfs.WhoGroup, r|anyR)),
		allow(vfs.WhoEveryone, anyR),
		flags(inherit, vfs.ACEInheritOnly),
		flags(allow("4000", x), vfs.ACEInheritOnly|vfs.ACEDirectoryInherit), audit,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ChmodACL =\n%+v\nwant\n%+v", got, want)
	}
	if m := vfs.ModeOfACL(got); m != 0o640 {
		t.Fatalf("mode of the rewritten ACL %o", m)
	}
}

func TestInherit(t *testing.T) {
	fi, di, np, io := vfs.ACEFileInherit, vfs.ACEDirectoryInherit, vfs.ACENoPropagate, vfs.ACEInheritOnly
	parent := []vfs.ACE{
		allow(vfs.WhoOwner, rw),               // not inheritable
		flags(allow("1", r), fi),              // files; dirs pass it on
		flags(allow("2", r), di),              // dirs
		flags(allow("3", r), fi|di|io),        // both, not the parent
		flags(allow("4", r), di|np),           // the next dir only
		flags(allow("5", r), fi|np),           // files only
		flags(allow(vfs.WhoEveryone, rw), fi), // gives the mode
	}
	tests := []struct {
		name string
		dir  bool
		mode *uint32
		acl  []vfs.ACE
		perm uint32
	}{
		{"file", false, nil, []vfs.ACE{allow("1", r), allow("3", r), allow("5", r), allow(vfs.WhoEveryone, rw)}, 0o666},
		{"directory", true, nil, []vfs.ACE{flags(allow("1", r), fi|io), flags(allow("2", r), di), flags(allow("3", r), fi|di),
			allow("4", r), flags(allow(vfs.WhoEveryone, rw), fi|io)}, 0},
		{"a wider mode changes nothing", false, ptr(uint32(0o777)), []vfs.ACE{allow("1", r), allow("3", r), allow("5", r), allow(vfs.WhoEveryone, rw)}, 0o666},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			acl, perm, ok := vfs.Inherit(parent, tt.dir, tt.mode)
			if !ok || perm != tt.perm || !reflect.DeepEqual(acl, tt.acl) {
				t.Fatalf("Inherit = %+v, %o, %v", acl, perm, ok)
			}
		})
	}
	t.Run("a narrower mode masks", func(t *testing.T) {
		acl, perm, ok := vfs.Inherit(parent, false, ptr(uint32(0o640)))
		if !ok || perm != 0o640 || vfs.ModeOfACL(acl) != 0o640 {
			t.Fatalf("Inherit = %+v, %o, %v", acl, perm, ok)
		}
	})
	t.Run("nothing to inherit", func(t *testing.T) {
		if acl, _, ok := vfs.Inherit(parent[:1], false, nil); ok || acl != nil {
			t.Fatalf("Inherit = %+v, %v", acl, ok)
		}
	})
}
