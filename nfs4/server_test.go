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
	"os"
	"testing"

	"github.com/PlakarKorp/go-nfs/nfs4"
)

// wire sends raw operations through a client of a fresh server.
type wire struct {
	t    *testing.T
	c    *nfs4.Client
	root []byte
}

func newWire(t *testing.T, minor uint32) *wire {
	t.Helper()
	f := mount(t, target{host: "127.0.0.1", port: serve(t, &nfs4.Server{}), export: "/mem"}, minor)
	return &wire{t: t, c: f.Client, root: f.Root()}
}

// st runs ops and returns the status of the last one.
func (w *wire) st(ops ...nfs4.NfsArgop4) nfs4.Nfsstat4 {
	w.t.Helper()
	_, err := w.c.Compound(context.Background(), ops)
	if err != nil && nfs4.StatusOf(err) == nfs4.NFS4_OK {
		w.t.Fatal(err)
	}
	return nfs4.StatusOf(err)
}

// ok runs ops that must succeed.
func (w *wire) ok(ops ...nfs4.NfsArgop4) []nfs4.NfsResop4 {
	w.t.Helper()
	res, err := w.c.Compound(context.Background(), ops)
	if err != nil {
		w.t.Fatal(err)
	}
	return res.Resarray
}

func putfh(h []byte) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: h}}
}
func putroot() nfs4.NfsArgop4 { return nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH} }
func getfh() nfs4.NfsArgop4   { return nfs4.NfsArgop4{Argop: nfs4.OP_GETFH} }
func savefh() nfs4.NfsArgop4  { return nfs4.NfsArgop4{Argop: nfs4.OP_SAVEFH} }
func restore() nfs4.NfsArgop4 { return nfs4.NfsArgop4{Argop: nfs4.OP_RESTOREFH} }
func lookupp() nfs4.NfsArgop4 { return nfs4.NfsArgop4{Argop: nfs4.OP_LOOKUPP} }
func readlink() nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READLINK}
}
func lookup(n string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4args{Objname: nfs4.Component4(n)}}
}
func getattr(bits ...uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4args{AttrRequest: nfs4.Bitmap(bits...)}}
}
func getattrMap(m nfs4.Bitmap4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4args{AttrRequest: m}}
}
func setattr(a nfs4.Attrs) nfs4.NfsArgop4 {
	f, _ := a.Encode()
	return nfs4.NfsArgop4{Argop: nfs4.OP_SETATTR, Opsetattr: &nfs4.SETATTR4args{ObjAttributes: f}}
}
func create(name string, t nfs4.Createtype4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_CREATE, Opcreate: &nfs4.CREATE4args{Objtype: t, Objname: nfs4.Component4(name)}}
}
func mkdir(name string) nfs4.NfsArgop4 {
	return create(name, nfs4.Createtype4{Type: nfs4.NF4DIR})
}
func symlink(name, to string) nfs4.NfsArgop4 {
	return create(name, nfs4.Createtype4{Type: nfs4.NF4LNK, Linkdata: nfs4.Linktext4(to)})
}
func verify(a nfs4.Attrs, not bool) nfs4.NfsArgop4 {
	f, _ := a.Encode()
	if not {
		return nfs4.NfsArgop4{Argop: nfs4.OP_NVERIFY, Opnverify: &nfs4.NVERIFY4args{ObjAttributes: f}}
	}
	return nfs4.NfsArgop4{Argop: nfs4.OP_VERIFY, Opverify: &nfs4.VERIFY4args{ObjAttributes: f}}
}
func access(bits uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_ACCESS, Opaccess: &nfs4.ACCESS4args{Access: nfs4.Uint32T(bits)}}
}

func attrsOf(t *testing.T, r nfs4.NfsResop4) nfs4.Attrs {
	t.Helper()
	a, err := nfs4.DecodeAttrs(&r.Opgetattr.Resok4.ObjAttributes)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPseudoFS(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			res := w.ok(putroot(), getattr(nfs4.FATTR4_TYPE, nfs4.FATTR4_FSID, nfs4.FATTR4_FILEID, nfs4.FATTR4_MOUNTED_ON_FILEID), getfh())
			a := attrsOf(t, res[1])
			if v, _ := nfs4.Get[nfs4.Fattr4Type](a, nfs4.FATTR4_TYPE); nfs4.NfsFtype4(v) != nfs4.NF4DIR {
				t.Fatalf("root type %v", v)
			}
			root := res[2].Opgetfh.Resok4.Object
			if w.st(putroot(), lookupp()) != nfs4.NFS4ERR_NOENT {
				t.Fatal("LOOKUPP above the pseudo root")
			}
			res = w.ok(putfh(w.root), lookupp(), getfh())
			if string(res[2].Opgetfh.Resok4.Object) != string(root) {
				t.Fatal("LOOKUPP of the export root is not the pseudo root")
			}
			res = w.ok(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4args{
				Dircount: 4096, Maxcount: 8192, AttrRequest: nfs4.Bitmap(nfs4.FATTR4_TYPE, nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_MOUNTED_ON_FILEID),
			}})
			e := res[1].Opreaddir.Resok4.Reply.Entries
			if e == nil || string(e.Name) != "mem" || e.Nextentry != nil || !res[1].Opreaddir.Resok4.Reply.Eof {
				t.Fatalf("pseudo root entries: %+v", e)
			}
			// Past the last cookie.
			res = w.ok(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4args{
				Cookie: e.Cookie, Dircount: 4096, Maxcount: 8192,
			}})
			if res[1].Opreaddir.Resok4.Reply.Entries != nil {
				t.Fatal("entries past the end")
			}
			if st := w.st(putroot(), lookup("nope")); st != nfs4.NFS4ERR_NOENT {
				t.Fatalf("LOOKUP missing in pseudo: %v", st)
			}
			if st := w.st(putroot(), mkdir("d")); st != nfs4.NFS4ERR_ROFS {
				t.Fatalf("CREATE in pseudo: %v", st)
			}
			mode := nfs4.Attrs{}
			nfs4.Set(mode, nfs4.FATTR4_MODE, nfs4.Fattr4Mode(0o700))
			if st := w.st(putroot(), setattr(mode)); st != nfs4.NFS4ERR_ROFS {
				t.Fatalf("SETATTR in pseudo: %v", st)
			}
			if st := w.st(putroot(), readlink()); st == nfs4.NFS4_OK {
				t.Fatal("READLINK of the pseudo root")
			}
			if st := w.st(putroot(), access(nfs4.ACCESS4_READ|nfs4.ACCESS4_LOOKUP)); st != nfs4.NFS4_OK {
				t.Fatalf("ACCESS on pseudo: %v", st)
			}
		})
	}
}

func TestFilehandles(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			tests := []struct {
				name string
				ops  []nfs4.NfsArgop4
				want nfs4.Nfsstat4
			}{
				{"getfh without fh", []nfs4.NfsArgop4{getfh()}, nfs4.NFS4ERR_NOFILEHANDLE},
				{"savefh without fh", []nfs4.NfsArgop4{savefh()}, nfs4.NFS4ERR_NOFILEHANDLE},
				{"restorefh without saved", []nfs4.NfsArgop4{putroot(), restore()}, nfs4.NFS4ERR_RESTOREFH},
				{"lookupp without fh", []nfs4.NfsArgop4{lookupp()}, nfs4.NFS4ERR_NOFILEHANDLE},
				{"bad handle", []nfs4.NfsArgop4{putfh([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9})}, nfs4.NFS4ERR_STALE},
				{"short handle", []nfs4.NfsArgop4{putfh([]byte{1})}, nfs4.NFS4ERR_BADHANDLE},
				{"empty name", []nfs4.NfsArgop4{putfh(w.root), lookup("")}, nfs4.NFS4ERR_INVAL},
				{"dot", []nfs4.NfsArgop4{putfh(w.root), lookup(".")}, nfs4.NFS4ERR_BADNAME},
				{"dotdot", []nfs4.NfsArgop4{putfh(w.root), lookup("..")}, nfs4.NFS4ERR_BADNAME},
				{"slash", []nfs4.NfsArgop4{putfh(w.root), lookup("a/b")}, nfs4.NFS4ERR_BADCHAR},
				{"long", []nfs4.NfsArgop4{putfh(w.root), lookup(string(make([]byte, 300)))}, nfs4.NFS4ERR_NAMETOOLONG},
			}
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					if st := w.st(tc.ops...); st != tc.want {
						t.Fatalf("got %v, want %v", st, tc.want)
					}
				})
			}
			res := w.ok(putfh(w.root), mkdir("d"), getfh(), savefh(), putroot(), restore(), getfh(), lookupp(), getfh())
			if string(res[2].Opgetfh.Resok4.Object) != string(res[6].Opgetfh.Resok4.Object) {
				t.Fatal("RESTOREFH did not restore")
			}
			if string(res[8].Opgetfh.Resok4.Object) != string(w.root) {
				t.Fatal("LOOKUPP of d is not the root")
			}
			w.ok(putfh(w.root), symlink("l", "d"))
			if st := w.st(putfh(w.root), lookup("l"), lookup("x")); st != nfs4.NFS4ERR_SYMLINK && st != nfs4.NFS4ERR_NOTDIR {
				t.Fatalf("LOOKUP through a symlink: %v", st)
			}
			if st := w.st(putfh(w.root), lookup("l"), lookupp()); st != nfs4.NFS4ERR_NOTDIR && st != nfs4.NFS4ERR_SYMLINK {
				t.Fatalf("LOOKUPP of a symlink: %v", st)
			}
			if st := w.st(putfh(w.root), readlink()); st != nfs4.NFS4ERR_INVAL && st != nfs4.NFS4ERR_WRONG_TYPE && st != nfs4.NFS4ERR_ISDIR {
				t.Fatalf("READLINK of a dir: %v", st)
			}
		})
	}
}

func TestAttributes(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			res := w.ok(putfh(w.root), getattr(nfs4.FATTR4_SUPPORTED_ATTRS))
			sup, _ := nfs4.Get[nfs4.Fattr4SupportedAttrs](attrsOf(t, res[1]), nfs4.FATTR4_SUPPORTED_ATTRS)
			w.ok(putfh(w.root), mkdir("d"))
			w.ok(putfh(w.root), symlink("l", "d"))
			// Write-only attributes cannot be read (RFC 7530 16.7.4).
			wo := map[uint32]bool{nfs4.FATTR4_TIME_ACCESS_SET: true, nfs4.FATTR4_TIME_MODIFY_SET: true, nfs4.FATTR4_MODE_SET_MASKED: true}
			var readable []uint32
			for _, b := range nfs4.Bitmap4(sup).Bits() {
				if wo[b] {
					if st := w.st(putfh(w.root), getattr(b)); st != nfs4.NFS4ERR_INVAL {
						t.Errorf("GETATTR of write-only %d: %v", b, st)
					}
					continue
				}
				readable = append(readable, b)
			}
			all := nfs4.Bitmap(readable...)
			for _, name := range []string{"", "d", "l"} {
				ops := []nfs4.NfsArgop4{putfh(w.root)}
				if name != "" {
					ops = append(ops, lookup(name))
				}
				res := w.ok(append(ops, getattrMap(all))...)
				got := attrsOf(t, res[len(res)-1])
				for _, b := range all.Bits() {
					if _, ok := got[b]; !ok && !wo[b] {
						t.Errorf("%q: supported attribute %d missing", name, b)
					}
				}
			}
			// The pseudo root answers every supported attribute too.
			w.ok(putroot(), getattrMap(all))
			if st := w.st(putfh(w.root), getattr(200)); st != nfs4.NFS4_OK {
				t.Fatalf("GETATTR of an unknown attribute: %v", st)
			}

			res = w.ok(putfh(w.root), lookup("d"), getattr(nfs4.FATTR4_MODE, nfs4.FATTR4_TYPE))
			cur := attrsOf(t, res[2])
			if st := w.st(putfh(w.root), lookup("d"), verify(cur, false)); st != nfs4.NFS4_OK {
				t.Fatalf("VERIFY of current attributes: %v", st)
			}
			if st := w.st(putfh(w.root), lookup("d"), verify(cur, true)); st != nfs4.NFS4ERR_SAME {
				t.Fatalf("NVERIFY of current attributes: %v", st)
			}
			other := nfs4.Attrs{}
			nfs4.Set(other, nfs4.FATTR4_MODE, nfs4.Fattr4Mode(0o1))
			if st := w.st(putfh(w.root), lookup("d"), verify(other, false)); st != nfs4.NFS4ERR_NOT_SAME {
				t.Fatalf("VERIFY of other attributes: %v", st)
			}
			if st := w.st(putfh(w.root), lookup("d"), verify(other, true)); st != nfs4.NFS4_OK {
				t.Fatalf("NVERIFY of other attributes: %v", st)
			}
			rdattr := nfs4.Attrs{}
			nfs4.Set(rdattr, nfs4.FATTR4_RDATTR_ERROR, nfs4.Fattr4RdattrError(nfs4.NFS4_OK))
			if st := w.st(putfh(w.root), verify(rdattr, false)); st != nfs4.NFS4ERR_INVAL {
				t.Fatalf("VERIFY of rdattr_error: %v", st)
			}

			set := []struct {
				name string
				a    func(nfs4.Attrs)
				want nfs4.Nfsstat4
			}{
				{"owner numeric", func(a nfs4.Attrs) {
					nfs4.Set(a, nfs4.FATTR4_OWNER, nfs4.Fattr4Owner(itoa(os.Getuid())))
				}, nfs4.NFS4_OK},
				{"owner at domain", func(a nfs4.Attrs) {
					nfs4.Set(a, nfs4.FATTR4_OWNER_GROUP, nfs4.Fattr4OwnerGroup(itoa(os.Getgid())+"@localdomain"))
				}, nfs4.NFS4_OK},
				{"bad owner", func(a nfs4.Attrs) { nfs4.Set(a, nfs4.FATTR4_OWNER, nfs4.Fattr4Owner("nobody-such")) }, nfs4.NFS4ERR_BADOWNER},
				{"server time", func(a nfs4.Attrs) {
					nfs4.Set(a, nfs4.FATTR4_TIME_MODIFY_SET, nfs4.Fattr4TimeModifySet{SetIt: nfs4.SET_TO_SERVER_TIME4})
					nfs4.Set(a, nfs4.FATTR4_TIME_ACCESS_SET, nfs4.Fattr4TimeAccessSet{SetIt: nfs4.SET_TO_SERVER_TIME4})
				}, nfs4.NFS4_OK},
				{"read-only attribute", func(a nfs4.Attrs) { nfs4.Set(a, nfs4.FATTR4_TYPE, nfs4.Fattr4Type(nfs4.NF4REG)) }, nfs4.NFS4ERR_INVAL},
				{"size of a dir", func(a nfs4.Attrs) { nfs4.Set(a, nfs4.FATTR4_SIZE, nfs4.Fattr4Size(1)) }, nfs4.NFS4ERR_ISDIR},
				{"acl", func(a nfs4.Attrs) {
					nfs4.Set(a, nfs4.FATTR4_ACL, nfs4.Fattr4Acl{{Type: nfs4.ACE4_ACCESS_ALLOWED_ACE_TYPE, AccessMask: nfs4.ACE4_READ_DATA, Who: nfs4.Utf8strMixed("OWNER@")}})
				}, nfs4.NFS4_OK},
			}
			if m.minor != nfs4.MinorV40 {
				set = append(set, struct {
					name string
					a    func(nfs4.Attrs)
					want nfs4.Nfsstat4
				}{"mode masked", func(a nfs4.Attrs) {
					nfs4.Set(a, nfs4.FATTR4_MODE_SET_MASKED, nfs4.Fattr4ModeSetMasked{MmValueToSet: 0o750, MmMaskBits: 0o7000})
				}, nfs4.NFS4_OK})
			}
			for _, tc := range set {
				t.Run(tc.name, func(t *testing.T) {
					a := nfs4.Attrs{}
					tc.a(a)
					if st := w.st(putfh(w.root), lookup("d"), setattr(a)); st != tc.want {
						t.Fatalf("got %v, want %v", st, tc.want)
					}
				})
			}
			res = w.ok(putfh(w.root), lookup("d"), getattr(nfs4.FATTR4_MODE, nfs4.FATTR4_ACL))
			got := attrsOf(t, res[2])
			if m.minor != nfs4.MinorV40 {
				if v, _ := nfs4.Get[nfs4.Fattr4Mode](got, nfs4.FATTR4_MODE); v&0o777 != 0o750 {
					t.Fatalf("mode after mode_set_masked: %o", v)
				}
			}
			if _, ok := got[nfs4.FATTR4_ACL]; !ok {
				t.Fatal("no acl")
			}
		})
	}
}

func TestAccess(t *testing.T) {
	w := newWire(t, 0)
	all := uint32(nfs4.ACCESS4_READ | nfs4.ACCESS4_LOOKUP | nfs4.ACCESS4_MODIFY | nfs4.ACCESS4_EXTEND | nfs4.ACCESS4_DELETE | nfs4.ACCESS4_EXECUTE)
	res := w.ok(putfh(w.root), access(all|nfs4.ACCESS4_XAREAD|nfs4.ACCESS4_XAWRITE|nfs4.ACCESS4_XALIST))
	ok := res[1].Opaccess.Resok4
	// EXECUTE means nothing on a directory, LOOKUP elsewhere.
	if uint32(ok.Supported)&all != all&^nfs4.ACCESS4_EXECUTE || uint32(ok.Access)&nfs4.ACCESS4_LOOKUP == 0 {
		t.Fatalf("ACCESS on the owner's dir: %+v", ok)
	}
	w.ok(putfh(w.root), symlink("l", "t"))
	res = w.ok(putfh(w.root), lookup("l"), access(all))
	if s := uint32(res[2].Opaccess.Resok4.Supported); s&(nfs4.ACCESS4_LOOKUP|nfs4.ACCESS4_DELETE) != 0 || s&nfs4.ACCESS4_EXECUTE == 0 {
		t.Fatalf("ACCESS on a symlink: supported %#x", s)
	}
	if st := w.st(access(all)); st != nfs4.NFS4ERR_NOFILEHANDLE {
		t.Fatalf("ACCESS without fh: %v", st)
	}
}

func TestSecinfo(t *testing.T) {
	for _, m := range minors {
		t.Run(m.name, func(t *testing.T) {
			w := newWire(t, m.minor)
			res := w.ok(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4("mem")}})
			if len(res[1].Opsecinfo.Resok4) == 0 {
				t.Fatal("no flavors")
			}
			// SECINFO consumes the current filehandle from 4.1 on.
			want := nfs4.NFS4ERR_NOFILEHANDLE
			if m.minor == nfs4.MinorV40 {
				want = nfs4.NFS4_OK
			}
			if st := w.st(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4("mem")}}, getfh()); st != want {
				t.Fatalf("GETFH after SECINFO: %v", st)
			}
			if st := w.st(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4("nope")}}); st != nfs4.NFS4ERR_NOENT {
				t.Fatalf("SECINFO of a missing name: %v", st)
			}
			if m.minor == nfs4.MinorV40 {
				return
			}
			for _, style := range []nfs4.SecinfoStyle4{nfs4.SECINFO_STYLE4_CURRENT_FH, nfs4.SECINFO_STYLE4_PARENT} {
				sn := nfs4.SECINFONONAME4args(style)
				res := w.ok(putfh(w.root), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: sn})
				if len(res[1].OpsecinfoNoName.Resok4) == 0 {
					t.Fatalf("style %v: no flavors", style)
				}
			}
			sn := nfs4.SECINFONONAME4args(nfs4.SECINFO_STYLE4_PARENT)
			if st := w.st(putroot(), nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: sn}); st != nfs4.NFS4ERR_NOENT {
				t.Fatalf("parent of the pseudo root: %v", st)
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
