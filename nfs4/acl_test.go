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

package nfs4_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
)

func ace(typ, flag, mask uint32, who string) nfs4.Nfsace4 {
	return nfs4.Nfsace4{Type: nfs4.Acetype4(typ), Flag: nfs4.Aceflag4(flag), AccessMask: nfs4.Acemask4(mask), Who: nfs4.Utf8strMixed(who)}
}

func aclAttr(aces ...nfs4.Nfsace4) nfs4.Attrs {
	return attrs(nfs4.FATTR4_ACL, &[]nfs4.Fattr4Acl{aces}[0])
}

const (
	allowT = nfs4.ACE4_ACCESS_ALLOWED_ACE_TYPE
	denyT  = nfs4.ACE4_ACCESS_DENIED_ACE_TYPE
	gflag  = nfs4.ACE4_IDENTIFIER_GROUP
)

// aclServer serves a memory export whose names map through names{}, with
// a file f and a directory d made by me.
func aclServer(t *testing.T) (*direct, func(names ...string) nfs4.NfsArgop4, *memfs.FS) {
	t.Helper()
	fs := memfs.New(myUID, myGID)
	ctx := vfs.WithCred(context.Background(), &vfs.Cred{UID: myUID, GID: myGID})
	if _, _, err := fs.Create(ctx, fs.Root(), "f", vfs.Guarded, &vfs.SetAttr{Mode: ptrU32(0o644)}, [8]byte{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.Mkdir(ctx, fs.Root(), "d", &vfs.SetAttr{Mode: ptrU32(0o755)}); err != nil {
		t.Fatal(err)
	}
	d := newDirect(t, &nfs4.Server{IDMap: names{}}, table(t, &export.Export{Path: "/mem", FS: fs, Squash: export.SquashNone}))
	mem := func(names ...string) nfs4.NfsArgop4 { return putfh(d.fhOf(me, append([]string{"mem"}, names...)...)) }
	return d, mem, fs
}

func ptrU32(v uint32) *uint32 { return &v }

func TestACLAttribute(t *testing.T) {
	d, mem, _ := aclServer(t)
	alice, staff := sysCred(4242), "group4343@test"
	named := aclAttr(
		ace(allowT, 0, nfs4.ACE4_READ_DATA|nfs4.ACE4_WRITE_DATA|nfs4.ACE4_APPEND_DATA, "OWNER@"),
		ace(allowT, 0, nfs4.ACE4_READ_DATA, "user4242@test"),
		ace(denyT, gflag, nfs4.ACE4_WRITE_DATA, staff),
		ace(allowT, gflag, nfs4.ACE4_READ_DATA, "GROUP@"),
	)
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	runCases(t, d, nil, []opCase{
		{name: "set named principals", ops: ops(mem("f"), setattr(named))},
		{name: "unknown name", ops: ops(mem("f"), setattr(aclAttr(ace(allowT, 0, 1, "nobody@else")))), want: nfs4.NFS4ERR_BADOWNER},
		{name: "unknown group", ops: ops(mem("f"), setattr(aclAttr(ace(allowT, gflag, 1, "user1@test")))), want: nfs4.NFS4ERR_BADOWNER},
		{name: "audit ACEs", ops: ops(mem("f"), setattr(aclAttr(ace(nfs4.ACE4_SYSTEM_AUDIT_ACE_TYPE, 0, 1, "OWNER@")))), want: nfs4.NFS4ERR_ATTRNOTSUPP},
		{name: "audit flags", ops: ops(mem("f"), setattr(aclAttr(ace(allowT, nfs4.ACE4_SUCCESSFUL_ACCESS_ACE_FLAG, 1, "OWNER@")))), want: nfs4.NFS4ERR_INVAL},
		{name: "inheritance on a file", ops: ops(mem("f"), setattr(aclAttr(ace(allowT, nfs4.ACE4_FILE_INHERIT_ACE, 1, "OWNER@")))), want: nfs4.NFS4ERR_INVAL},
		{name: "inheritance on a directory", ops: ops(mem("d"), setattr(aclAttr(ace(allowT, nfs4.ACE4_FILE_INHERIT_ACE|nfs4.ACE4_INHERIT_ONLY_ACE, 1, "OWNER@"))))},
		{name: "not the owner", cred: &alice, ops: ops(mem("f"), setattr(named)), want: nfs4.NFS4ERR_PERM},
		{name: "dacl in 4.0", ops: ops(mem("f"), getattr(nfs4.FATTR4_DACL))},
		{name: "set dacl in 4.0", ops: ops(mem("f"), setattr(attrs(nfs4.FATTR4_DACL, &nfs4.Fattr4Dacl{}))), want: nfs4.NFS4ERR_ATTRNOTSUPP},
		{name: "set dacl", minor: 1, ops: ops(mem("d"), setattr(attrs(nfs4.FATTR4_DACL, &nfs4.Fattr4Dacl{Na41Aces: []nfs4.Nfsace4{ace(allowT, 0, 0x21, "EVERYONE@")}})))},
		{name: "dacl flags", minor: 1, ops: ops(mem("d"), setattr(attrs(nfs4.FATTR4_DACL, &nfs4.Fattr4Dacl{Na41Flag: nfs4.ACL4_PROTECTED}))), want: nfs4.NFS4ERR_INVAL},
		{name: "unknown name in a dacl", minor: 1, ops: ops(mem("d"), setattr(attrs(nfs4.FATTR4_DACL, &nfs4.Fattr4Dacl{Na41Aces: []nfs4.Nfsace4{ace(allowT, 0, 1, "x")}}))), want: nfs4.NFS4ERR_BADOWNER},
		{name: "acl and dacl", minor: 1, ops: ops(mem("d"), setattr(nfs4.Attrs{nfs4.FATTR4_ACL: &nfs4.Fattr4Acl{}, nfs4.FATTR4_DACL: &nfs4.Fattr4Dacl{}})), want: nfs4.NFS4ERR_INVAL},
	})

	res := d.call(me, 0, mem("f"), getattr(nfs4.FATTR4_ACL, nfs4.FATTR4_MODE))
	a := attrsOf(t, res.Resarray[1])
	acl, _ := nfs4.Get[nfs4.Fattr4Acl](a, nfs4.FATTR4_ACL)
	if !reflect.DeepEqual([]nfs4.Nfsace4(acl), []nfs4.Nfsace4(*named[nfs4.FATTR4_ACL].(*nfs4.Fattr4Acl))) {
		t.Fatalf("acl read back %+v", acl)
	}
	// RFC 8881 6.3.2: rw for the owner, r for the group, nothing else.
	if mode, _ := nfs4.Get[nfs4.Fattr4Mode](a, nfs4.FATTR4_MODE); mode != 0o640 {
		t.Fatalf("mode after setting the acl %o", mode)
	}

	s := d.session(me, "dacl", 1, defChan).ready()
	res = s.run(mem("d"), getattr(nfs4.FATTR4_DACL, nfs4.FATTR4_MODE))
	a = attrsOf(t, res.Resarray[2])
	if dacl, _ := nfs4.Get[nfs4.Fattr4Dacl](a, nfs4.FATTR4_DACL); len(dacl.Na41Aces) != 1 || string(dacl.Na41Aces[0].Who) != "EVERYONE@" {
		t.Fatalf("dacl %+v", dacl)
	}
	if mode, _ := nfs4.Get[nfs4.Fattr4Mode](a, nfs4.FATTR4_MODE); mode != 0o555 {
		t.Fatalf("mode after setting the dacl %o", mode)
	}
}

// TestACLOfMode: a file without an ACL shows its mode as one, and a
// chmod rewrites an ACL as RFC 8881 6.4.1.1 says.
func TestACLOfMode(t *testing.T) {
	d, mem, _ := aclServer(t)
	res := d.call(me, 0, mem("f"), getattr(nfs4.FATTR4_ACL))
	acl, _ := nfs4.Get[nfs4.Fattr4Acl](attrsOf(t, res.Resarray[1]), nfs4.FATTR4_ACL)
	if len(acl) != 3 || string(acl[0].Who) != "OWNER@" || string(acl[1].Who) != "GROUP@" || string(acl[2].Who) != "EVERYONE@" ||
		acl[0].AccessMask&nfs4.ACE4_WRITE_DATA == 0 || acl[2].AccessMask&nfs4.ACE4_WRITE_DATA != 0 {
		t.Fatalf("acl of mode 644: %+v", acl)
	}
	named := aclAttr(ace(allowT, 0, nfs4.ACE4_READ_DATA|nfs4.ACE4_EXECUTE, "user4242@test"))
	mode := attrs(nfs4.FATTR4_MODE, ptrMode(0o700))
	if res := d.call(me, 0, mem("f"), setattr(named), setattr(mode), getattr(nfs4.FATTR4_ACL)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	} else {
		acl, _ = nfs4.Get[nfs4.Fattr4Acl](attrsOf(t, res.Resarray[3]), nfs4.FATTR4_ACL)
	}
	for _, a := range acl {
		if string(a.Who) == "user4242@test" && a.Type == allowT && a.AccessMask != 0 {
			t.Fatalf("a chmod to 700 left alice %+v", a)
		}
	}
}

func ptrMode(m uint32) *nfs4.Fattr4Mode { v := nfs4.Fattr4Mode(m); return &v }

// TestACLEnforcement: the ACL decides access, in order, for owners,
// groups, named principals and everyone.
func TestACLEnforcement(t *testing.T) {
	d, mem, fs := aclServer(t)
	alice, bob := sysCred(4242), sysCred(4343)
	rdx := uint32(nfs4.ACE4_LIST_DIRECTORY | nfs4.ACE4_EXECUTE)
	all := uint32(0x1f01ff)
	dirACL := aclAttr(
		ace(allowT, 0, all, "OWNER@"),
		ace(allowT, 0, rdx|nfs4.ACE4_ADD_FILE, "user4242@test"),
		ace(allowT, 0, nfs4.ACE4_EXECUTE, "EVERYONE@"),
	)
	fileACL := aclAttr(
		ace(allowT, 0, all, "OWNER@"),
		ace(denyT, 0, nfs4.ACE4_READ_DATA, "user4242@test"),
		ace(allowT, 0, nfs4.ACE4_READ_DATA|nfs4.ACE4_WRITE_DATA, "EVERYONE@"),
	)
	if res := d.call(me, 0, mem("d"), setattr(dirACL), symlink("l", "f"), mem("d"), mkdir("sub"), mem("f"), setattr(fileACL)); res.Status != nfs4.NFS4_OK {
		t.Fatal(res.Status)
	}
	ctx := vfs.WithCred(context.Background(), &vfs.Cred{UID: myUID, GID: myGID})
	dh, _, _ := fs.Lookup(ctx, fs.Root(), "d")
	if _, _, err := fs.Create(ctx, dh, "g", vfs.Guarded, nil, [8]byte{}); err != nil {
		t.Fatal(err)
	}
	ops := func(o ...nfs4.NfsArgop4) []nfs4.NfsArgop4 { return o }
	rd := uint32(nfs4.OPEN4_SHARE_ACCESS_READ)
	runCases(t, d, nil, []opCase{
		{name: "named user lists", cred: &alice, ops: ops(mem("d"), readdirOp(0, nfs4.Verifier4{}, 4096, 8192))},
		{name: "everyone else cannot list", cred: &bob, ops: ops(mem("d"), readdirOp(0, nfs4.Verifier4{}, 4096, 8192)), want: nfs4.NFS4ERR_ACCESS},
		{name: "everyone searches", cred: &bob, ops: ops(mem("d"), lookup("l"))},
		{name: "add file is not add subdirectory", cred: &alice, ops: ops(mem("d"), mkdir("x")), want: nfs4.NFS4ERR_ACCESS},
		{name: "add file", cred: &alice, ops: ops(mem("d"), symlink("m", "f"))},
		{name: "no delete child", cred: &alice, ops: ops(mem("d"), removeOp("l")), want: nfs4.NFS4ERR_ACCESS},
		{name: "no rename in without add file", cred: &bob, ops: ops(mem("d"), savefh(), mem("d"), renameOp("l", "l2")), want: nfs4.NFS4ERR_ACCESS},
		{name: "deny before allow", cred: &alice, ops: ops(mem("f"), readOp(anonSid, 0, 4)), want: nfs4.NFS4ERR_ACCESS},
		{name: "allowed by everyone", cred: &bob, ops: ops(mem("f"), readOp(anonSid, 0, 4))},
		{name: "write by everyone", cred: &bob, ops: ops(mem("f"), writeOp(anonSid, 0, []byte("x")))},
		{name: "open denied", minor: 1, cred: &alice, ops: ops(mem(), open41("f", rd, 0, nil)), want: nfs4.NFS4ERR_ACCESS},
		{name: "open allowed", minor: 1, cred: &bob, ops: ops(mem(), open41("f", rd, 0, nil))},
		{name: "create a file", minor: 1, cred: &alice, ops: ops(mem("d"), open41("new", rd, 0, guarded()))},
	})

	t.Run("access", func(t *testing.T) {
		want := uint32(nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_MODIFY | nfs4.ACCESS4_EXTEND | nfs4.ACCESS4_DELETE)
		tests := []struct {
			name string
			cred *vfs.Cred
			got  uint32
		}{
			{"owner", nil, want},
			{"named user", &vfs.Cred{UID: 4242}, nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP},
			{"everyone", &vfs.Cred{UID: 4343}, nfs4.ACCESS4_LOOKUP},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cred := me
				if tt.cred != nil {
					cred = sysCred(tt.cred.UID)
				}
				res := d.call(cred, 0, mem("d"), access(want))
				if res.Status != nfs4.NFS4_OK || uint32(res.Resarray[1].Opaccess.Resok4.Access) != tt.got {
					t.Fatalf("ACCESS %v %+v, want %x", res.Status, res.Resarray[len(res.Resarray)-1].Opaccess, tt.got)
				}
			})
		}
	})

	t.Run("delete on the file", func(t *testing.T) {
		del := aclAttr(ace(allowT, 0, nfs4.ACE4_DELETE, "user4242@test"))
		if res := d.call(me, 0, mem("d", "l"), setattr(del)); res.Status != nfs4.NFS4_OK {
			t.Fatal(res.Status)
		}
		if res := d.call(alice, 0, mem("d"), savefh(), mem("d", "sub"), renameOp("l", "l")); res.Status != nfs4.NFS4ERR_ACCESS {
			t.Fatalf("RENAME into a directory without ADD_FILE: %v", res.Status)
		}
		if res := d.call(alice, 0, mem("d"), removeOp("l")); res.Status != nfs4.NFS4_OK {
			t.Fatalf("REMOVE with DELETE on the file: %v", res.Status)
		}
	})

	t.Run("inheritance", func(t *testing.T) {
		inh := aclAttr(
			ace(allowT, nfs4.ACE4_DIRECTORY_INHERIT_ACE, all, "OWNER@"),
			ace(allowT, nfs4.ACE4_FILE_INHERIT_ACE|nfs4.ACE4_INHERIT_ONLY_ACE, nfs4.ACE4_READ_DATA, "user4242@test"),
		)
		res := d.call(me, 0, mem("d", "sub"), setattr(inh), mkdir("child"), getattr(nfs4.FATTR4_ACL, nfs4.FATTR4_MODE))
		if res.Status != nfs4.NFS4_OK {
			t.Fatal(res.Status)
		}
		a := attrsOf(t, res.Resarray[3])
		acl, _ := nfs4.Get[nfs4.Fattr4Acl](a, nfs4.FATTR4_ACL)
		if len(acl) != 2 || acl[0].Flag != nfs4.ACE4_DIRECTORY_INHERIT_ACE || acl[1].Flag != nfs4.ACE4_FILE_INHERIT_ACE|nfs4.ACE4_INHERIT_ONLY_ACE {
			t.Fatalf("inherited acl %+v", acl)
		}
		if mode, _ := nfs4.Get[nfs4.Fattr4Mode](a, nfs4.FATTR4_MODE); mode != 0o700 {
			t.Fatalf("inherited mode %o", mode)
		}
	})
}
