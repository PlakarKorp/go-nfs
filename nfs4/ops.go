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

package nfs4

import (
	"bytes"
	"errors"
	"slices"
	"syscall"
	"unicode/utf8"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
)

func (c *compound) putfh(a *PUTFH4args) *PUTFH4res {
	f, st := c.parseFH(a.Object)
	if st != NFS4_OK {
		return &PUTFH4res{Status: st}
	}
	c.cur, c.curSid = f, nil
	return &PUTFH4res{Status: c.secCheck()}
}

func (c *compound) putrootfh() Nfsstat4 {
	c.cur, c.curSid = c.rootFH(), nil
	return c.secCheck()
}

// secCheck checks the caller's flavor against the handle a put
// filehandle operation just set. RFC 8881 2.6.3.1.1 has the put
// operation fail with NFS4ERR_WRONGSEC, but when the next operation
// looks a name up or asks for the flavors: that one decides.
func (c *compound) secCheck() Nfsstat4 {
	if c.cur.exp == nil {
		return NFS4_OK
	}
	next := c.i + 1
	for next < len(c.ops) && c.ops[next].Argop == OP_SAVEFH {
		next++
	}
	if next == len(c.ops) {
		return NFS4_OK
	}
	switch op := &c.ops[next]; op.Argop {
	case OP_PUTFH, OP_PUTROOTFH, OP_PUTPUBFH, OP_RESTOREFH, OP_LOOKUP, OP_LOOKUPP, OP_SECINFO, OP_SECINFO_NO_NAME:
		return NFS4_OK
	case OP_OPEN:
		if op.Opopen.Claim.Claim == CLAIM_NULL {
			return NFS4_OK
		}
	}
	if !slices.Contains(c.cur.exp.Flavors, export.FlavorOf(&c.call.Auth)) {
		return NFS4ERR_WRONGSEC
	}
	return NFS4_OK
}

func (c *compound) getfh() *GETFH4res {
	if !c.cur.set() {
		return &GETFH4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	if refers(&c.cur) {
		// As knfsd: the handle of an absent file system is no use.
		return &GETFH4res{Status: NFS4ERR_MOVED}
	}
	return &GETFH4res{Status: NFS4_OK, Resok4: &GETFH4resok{Object: slices.Clone(c.cur.raw)}}
}

func (c *compound) savefh() Nfsstat4 {
	if !c.cur.set() {
		return NFS4ERR_NOFILEHANDLE
	}
	c.saved, c.savedSid = c.cur, c.curSid
	return NFS4_OK
}

func (c *compound) restorefh() Nfsstat4 {
	if !c.saved.set() {
		return NFS4ERR_RESTOREFH
	}
	c.cur, c.curSid = c.saved, c.savedSid
	return c.secCheck()
}

// enter checks that the caller's flavor may use f, crossing into it.
func (c *compound) enter(f *fh) Nfsstat4 {
	if f.exp == nil {
		return NFS4_OK
	}
	if _, err := f.exp.Check(c.call); err != nil {
		return statusOf(err)
	}
	return NFS4_OK
}

func (c *compound) lookup(a *LOOKUP4args) Nfsstat4 {
	if !c.cur.set() {
		return NFS4ERR_NOFILEHANDLE
	}
	name, st := checkName(a.Objname)
	if st != NFS4_OK {
		return st
	}
	if c.cur.exp == nil {
		f, st := c.lookupPseudo(c.cur.path, name)
		if st != NFS4_OK {
			return st
		}
		if st := c.enter(&f); st != NFS4_OK {
			return st
		}
		c.cur, c.curSid = f, nil
		return NFS4_OK
	}
	dir, st := c.curFile()
	if st != NFS4_OK {
		return st
	}
	da, st := dir.attr()
	if st != NFS4_OK {
		return st
	}
	if !isDir(da.Type) {
		return c.notDir(da.Type)
	}
	if !vfs.Allowed(dir.cred, da, vfs.MayExec) {
		return NFS4ERR_ACCESS
	}
	if f, ok := c.nested(&c.cur, name); ok {
		if st := c.enter(&f); st != NFS4_OK {
			return st
		}
		c.cur, c.curSid = f, nil
		return NFS4_OK
	}
	h, _, err := dir.fs.Lookup(dir.ctx, dir.h, name)
	if err != nil {
		return statusOf(err)
	}
	c.cur, c.curSid = exportFH(dir.exp, h), nil
	return NFS4_OK
}

func (c *compound) lookupp() Nfsstat4 {
	if !c.cur.set() {
		return NFS4ERR_NOFILEHANDLE
	}
	f, st := c.parentOf(&c.cur)
	if st != NFS4_OK {
		return st
	}
	c.cur, c.curSid = f, nil
	return NFS4_OK
}

func (c *compound) getattr(a *GETATTR4args) *GETATTR4res {
	if !c.cur.set() {
		return &GETATTR4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	if len(a.AttrRequest.And(writeOnly).Bits()) != 0 {
		return &GETATTR4res{Status: NFS4ERR_INVAL}
	}
	at, st := c.attrOf(&c.cur)
	if st != NFS4_OK {
		return &GETATTR4res{Status: st}
	}
	fa, st := c.attrsOf(&c.cur, at, a.AttrRequest, false)
	if st != NFS4_OK {
		return &GETATTR4res{Status: st}
	}
	return &GETATTR4res{Status: NFS4_OK, Resok4: &GETATTR4resok{ObjAttributes: fa}}
}

func (c *compound) setattr(a *SETATTR4args) *SETATTR4res {
	f, st := c.writable()
	if st != NFS4_OK {
		return &SETATTR4res{Status: st}
	}
	na, st := c.decodeSet(&a.ObjAttributes, f.fs)
	if st != NFS4_OK {
		return &SETATTR4res{Status: st}
	}
	cur, st := f.attr()
	if st != NFS4_OK {
		return &SETATTR4res{Status: st}
	}
	if na.set.Size != nil {
		if !isReg(cur.Type) {
			return &SETATTR4res{Status: c.wrongType(cur.Type)}
		}
		if st := c.checkIO(&a.Stateid, f, true); st != NFS4_OK {
			return &SETATTR4res{Status: st}
		}
	}
	if isDir(cur.Type) || na.set.Size != nil {
		// A directory's delegations, a file's layouts on truncation.
		cs, st := c.begin(touch{key: f.key(), typ: noNotify})
		if st != NFS4_OK {
			return &SETATTR4res{Status: st}
		}
		defer cs.end(c, false)
	}
	if st := na.apply(f, cur); st != NFS4_OK {
		return &SETATTR4res{Status: st}
	}
	return &SETATTR4res{Status: NFS4_OK, Attrsset: na.bits}
}

func (c *compound) access(a *ACCESS4args) *ACCESS4res {
	if !c.cur.set() {
		return &ACCESS4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	known := uint32(ACCESS4_READ | ACCESS4_LOOKUP | ACCESS4_MODIFY | ACCESS4_EXTEND | ACCESS4_DELETE | ACCESS4_EXECUTE)
	if c.minor >= 2 {
		known |= ACCESS4_XAREAD | ACCESS4_XAWRITE | ACCESS4_XALIST
	}
	want := uint32(a.Access)
	if want&^known != 0 {
		return &ACCESS4res{Status: NFS4ERR_INVAL}
	}
	if c.cur.exp == nil {
		want &^= ACCESS4_EXECUTE
		got := want & (ACCESS4_READ | ACCESS4_LOOKUP)
		return &ACCESS4res{Status: NFS4_OK, Resok4: &ACCESS4resok{Supported: Uint32T(want), Access: Uint32T(got)}}
	}
	f, st := c.curFile()
	if st != NFS4_OK {
		return &ACCESS4res{Status: st}
	}
	at, st := f.attr()
	if st != NFS4_OK {
		return &ACCESS4res{Status: st}
	}
	// LOOKUP and DELETE mean nothing but on directories, EXECUTE but
	// elsewhere.
	if isDir(at.Type) {
		want &^= ACCESS4_EXECUTE
	} else {
		want &^= ACCESS4_LOOKUP | ACCESS4_DELETE
	}
	// The ACE bits of each access, after NFS-Ganesha's
	// nfs_get_access_mask; extended attributes go with the data, as
	// their operations check.
	modify, extend := uint32(vfs.ACEWriteData), uint32(vfs.ACEAppendData)
	if isDir(at.Type) {
		modify = vfs.ACEAddFile | vfs.ACEDeleteChild
		extend = vfs.ACEAddFile | vfs.ACEAddSubdirectory
	}
	var got uint32
	can := func(bit, mask uint32) {
		if want&bit != 0 && vfs.Access(f.cred, at, mask) {
			got |= bit
		}
	}
	can(ACCESS4_READ, vfs.ACEReadData)
	can(ACCESS4_LOOKUP, vfs.ACEExecute)
	can(ACCESS4_EXECUTE, vfs.ACEExecute)
	_, xattrs := f.fs.(vfs.Xattrs)
	if xattrs {
		can(ACCESS4_XAREAD, vfs.ACEReadData)
		can(ACCESS4_XALIST, vfs.ACEReadData)
	}
	if !f.exp.ReadOnly {
		can(ACCESS4_DELETE, vfs.ACEDeleteChild|vfs.ACEExecute)
		can(ACCESS4_MODIFY, modify)
		can(ACCESS4_EXTEND, extend)
		if xattrs {
			can(ACCESS4_XAWRITE, vfs.ACEWriteData)
		}
	}
	return &ACCESS4res{Status: NFS4_OK, Resok4: &ACCESS4resok{Supported: Uint32T(want), Access: Uint32T(got)}}
}

func (c *compound) readlink() *READLINK4res {
	if !c.cur.set() {
		return &READLINK4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	at, st := c.attrOf(&c.cur)
	if st != NFS4_OK {
		return &READLINK4res{Status: st}
	}
	switch {
	case isDir(at.Type) && c.minor > 0:
		return &READLINK4res{Status: NFS4ERR_ISDIR}
	case at.Type != vfs.TypeSymlink && c.minor > 0:
		return &READLINK4res{Status: NFS4ERR_WRONG_TYPE}
	case at.Type != vfs.TypeSymlink:
		return &READLINK4res{Status: NFS4ERR_INVAL}
	}
	f, _ := c.curFile() // attrOf resolved it
	t, err := f.fs.Readlink(f.ctx, f.h)
	if err != nil {
		return &READLINK4res{Status: statusOf(err)}
	}
	return &READLINK4res{Status: NFS4_OK, Resok4: &READLINK4resok{Link: Linktext4(t)}}
}

// regular resolves the current file for I/O.
func (c *compound) regular() (*file, *vfs.Attr, Nfsstat4) {
	if c.cur.set() && c.cur.exp == nil {
		return nil, nil, NFS4ERR_ISDIR
	}
	f, st := c.curFile()
	if st != NFS4_OK {
		return nil, nil, st
	}
	a, st := f.attr()
	if st != NFS4_OK {
		return nil, nil, st
	}
	if !isReg(a.Type) {
		return nil, nil, c.wrongType(a.Type)
	}
	return f, a, NFS4_OK
}

func (c *compound) ioCheck(sid *Stateid4, f *file, a *vfs.Attr, write bool) Nfsstat4 {
	if write && f.exp.ReadOnly {
		return NFS4ERR_ROFS
	}
	if st := c.checkIO(sid, f, write); st != NFS4_OK {
		return st
	}
	if a.UID == f.cred.UID {
		// The owner may always do I/O on what it opened.
		return NFS4_OK
	}
	if write && !vfs.Allowed(f.cred, a, vfs.MayWrite) ||
		!write && !vfs.Allowed(f.cred, a, vfs.MayRead) && !vfs.Allowed(f.cred, a, vfs.MayExec) {
		return NFS4ERR_ACCESS
	}
	return NFS4_OK
}

// maxReply is the most data a reply may carry.
func (c *compound) maxReply() uint32 {
	if c.sess != nil {
		return min(MaxIO, uint32(c.sess.fore.CaMaxresponsesize)-min(uint32(c.sess.fore.CaMaxresponsesize), 1024))
	}
	return MaxIO
}

func (c *compound) read(a *READ4args) *READ4res {
	f, at, st := c.regular()
	if st != NFS4_OK {
		return &READ4res{Status: st}
	}
	if st := c.ioCheck(&a.Stateid, f, at, false); st != NFS4_OK {
		return &READ4res{Status: st}
	}
	buf := make([]byte, min(uint32(a.Count), c.maxReply()))
	n, eof, err := f.fs.Read(f.ctx, f.h, buf, uint64(a.Offset))
	if err != nil {
		return &READ4res{Status: statusOf(err)}
	}
	return &READ4res{Status: NFS4_OK, Resok4: &READ4resok{Eof: eof, Data: buf[:n]}}
}

func (c *compound) write(a *WRITE4args) *WRITE4res {
	f, at, st := c.regular()
	if st != NFS4_OK {
		return &WRITE4res{Status: st}
	}
	if st := c.ioCheck(&a.Stateid, f, at, true); st != NFS4_OK {
		return &WRITE4res{Status: st}
	}
	if len(a.Data) > MaxIO || a.Stable > FILE_SYNC4 || a.Stable < UNSTABLE4 {
		return &WRITE4res{Status: NFS4ERR_INVAL}
	}
	if uint64(a.Offset)+uint64(len(a.Data)) < uint64(a.Offset) {
		return &WRITE4res{Status: NFS4ERR_FBIG}
	}
	if len(a.Data) == 0 {
		// Nothing is written: the times stay.
		return &WRITE4res{Status: NFS4_OK, Resok4: &WRITE4resok{Committed: FILE_SYNC4, Writeverf: f.fs.WriteVerifier()}}
	}
	done, st := c.blockWrite(f)
	if st != NFS4_OK {
		return &WRITE4res{Status: st}
	}
	defer done()
	n, how, err := f.fs.Write(f.ctx, f.h, a.Data, uint64(a.Offset), vfs.Stability(a.Stable))
	if err != nil {
		return &WRITE4res{Status: statusOf(err)}
	}
	if m := vfs.ClearSetID(f.cred, at); m != nil {
		_, _ = f.fs.SetAttr(f.ctx, f.h, &vfs.SetAttr{Mode: m}, nil) // best effort, as Linux
	}
	return &WRITE4res{Status: NFS4_OK, Resok4: &WRITE4resok{
		Count: Count4(n), Committed: StableHow4(max(how, vfs.Stability(a.Stable))), Writeverf: f.fs.WriteVerifier(),
	}}
}

func (c *compound) commit(a *COMMIT4args) *COMMIT4res {
	f, _, st := c.regular()
	if st != NFS4_OK {
		return &COMMIT4res{Status: st}
	}
	if uint64(a.Offset)+uint64(a.Count) < uint64(a.Offset) {
		return &COMMIT4res{Status: NFS4ERR_INVAL}
	}
	if err := f.fs.Commit(f.ctx, f.h, uint64(a.Offset), uint64(a.Count)); err != nil {
		return &COMMIT4res{Status: statusOf(err)}
	}
	return &COMMIT4res{Status: NFS4_OK, Resok4: &COMMIT4resok{Writeverf: f.fs.WriteVerifier()}}
}

// dirFile resolves the current file as a directory to change with the
// rights of mask.
func (c *compound) dirFile(mask uint32) (*file, *vfs.Attr, Nfsstat4) {
	f, st := c.writable()
	if st != NFS4_OK {
		return nil, nil, st
	}
	a, st := f.dirForChange(c, mask)
	return f, a, st
}

// addMask is the right to add an entry of type t to a directory.
func addMask(t vfs.Type) uint32 {
	if t == vfs.TypeDirectory {
		return vfs.ACEAddSubdirectory | vfs.ACEExecute
	}
	return vfs.ACEAddFile | vfs.ACEExecute
}

func (c *compound) create(a *CREATE4args) *CREATE4res {
	name, st := checkName(a.Objname)
	if st != NFS4_OK {
		return &CREATE4res{Status: st}
	}
	t := vfs.TypeRegular
	if a.Objtype.Type == NF4DIR {
		t = vfs.TypeDirectory
	}
	dir, pre, st := c.dirFile(addMask(t))
	if st != NFS4_OK {
		return &CREATE4res{Status: st}
	}
	na, st := c.decodeSet(&a.Createattrs, dir.fs)
	if st != NFS4_OK {
		return &CREATE4res{Status: st}
	}
	if a.Objtype.Type < NF4REG || a.Objtype.Type > NF4FIFO || a.Objtype.Type == NF4REG {
		return &CREATE4res{Status: NFS4ERR_BADTYPE}
	}
	if a.Objtype.Type == NF4LNK && (!utf8.Valid(a.Objtype.Linkdata) || len(a.Objtype.Linkdata) == 0) {
		return &CREATE4res{Status: NFS4ERR_INVAL}
	}
	cs, st := c.begin(dirTouch(dir, NOTIFY4_ADD_ENTRY, name, ""))
	if st != NFS4_OK {
		return &CREATE4res{Status: st}
	}
	var h vfs.Handle
	var err error
	defer func() { cs.end(c, err == nil) }()
	switch a.Objtype.Type {
	case NF4DIR:
		h, _, err = dir.fs.Mkdir(dir.ctx, dir.h, name, &na.set)
	case NF4LNK:
		h, _, err = dir.fs.Symlink(dir.ctx, dir.h, name, string(a.Objtype.Linkdata), &na.set)
	case NF4BLK, NF4CHR:
		t := vfs.TypeBlock
		if a.Objtype.Type == NF4CHR {
			t = vfs.TypeChar
		}
		d := a.Objtype.Devdata
		h, _, err = dir.fs.Mknod(dir.ctx, dir.h, name, t, uint32(d.Specdata1), uint32(d.Specdata2), &na.set)
	case NF4SOCK:
		h, _, err = dir.fs.Mknod(dir.ctx, dir.h, name, vfs.TypeSocket, 0, 0, &na.set)
	default:
		h, _, err = dir.fs.Mknod(dir.ctx, dir.h, name, vfs.TypeFIFO, 0, 0, &na.set)
	}
	if err != nil {
		return &CREATE4res{Status: statusOf(err)}
	}
	if na.acl != nil || na.masked != nil {
		nf := &file{exp: dir.exp, fs: dir.fs, h: h, ctx: dir.ctx, cred: dir.cred}
		cur, st := nf.attr()
		if st == NFS4_OK {
			st = (&newAttrs{acl: na.acl, masked: na.masked}).apply(nf, cur)
		}
		if st != NFS4_OK {
			return &CREATE4res{Status: st}
		}
	}
	post, _ := dir.attr()
	c.cur, c.curSid = exportFH(dir.exp, h), nil
	return &CREATE4res{Status: NFS4_OK, Resok4: &CREATE4resok{Cinfo: cinfo(pre, post), Attrset: na.bits}}
}

func (c *compound) link(a *LINK4args) *LINK4res {
	name, st := checkName(a.Newname)
	if st != NFS4_OK {
		return &LINK4res{Status: st}
	}
	if !c.saved.set() || !c.cur.set() {
		return &LINK4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	if c.saved.exp == nil || c.cur.exp == nil {
		return &LINK4res{Status: NFS4ERR_ROFS}
	}
	if c.saved.exp != c.cur.exp {
		return &LINK4res{Status: NFS4ERR_XDEV}
	}
	dir, pre, st := c.dirFile(addMask(vfs.TypeRegular))
	if st != NFS4_OK {
		return &LINK4res{Status: st}
	}
	src, _ := c.file(&c.saved) // in the export dirFile resolved
	if sa, st := src.attr(); st != NFS4_OK {
		return &LINK4res{Status: st}
	} else if isDir(sa.Type) {
		return &LINK4res{Status: NFS4ERR_ISDIR}
	}
	cs, st := c.begin(dirTouch(dir, NOTIFY4_ADD_ENTRY, name, ""))
	if st != NFS4_OK {
		return &LINK4res{Status: st}
	}
	err := dir.fs.Link(dir.ctx, src.h, dir.h, name)
	cs.end(c, err == nil)
	if err != nil {
		return &LINK4res{Status: statusOf(err)}
	}
	post, _ := dir.attr()
	return &LINK4res{Status: NFS4_OK, Resok4: &LINK4resok{Cinfo: cinfo(pre, post)}}
}

// unlinkable checks that the caller may remove name from dir, and
// returns the key and attributes of the file.
func unlinkable(dir *file, da *vfs.Attr, name string) (string, *vfs.Attr, Nfsstat4) {
	h, a, err := dir.fs.Lookup(dir.ctx, dir.h, name)
	if err != nil {
		return "", nil, statusOf(err)
	}
	if a == nil {
		return "", nil, NFS4ERR_SERVERFAULT
	}
	if !vfs.CanDelete(dir.cred, da, a) {
		return "", nil, NFS4ERR_ACCESS
	}
	return string(dir.exp.Handle(h)), a, NFS4_OK
}

func (c *compound) remove(a *REMOVE4args) *REMOVE4res {
	name, st := checkName(a.Target)
	if st != NFS4_OK {
		return &REMOVE4res{Status: st}
	}
	dir, pre, st := c.dirFile(vfs.ACEExecute)
	if st != NFS4_OK {
		return &REMOVE4res{Status: st}
	}
	key, at, st := unlinkable(dir, pre, name)
	if st != NFS4_OK {
		return &REMOVE4res{Status: st}
	}
	// The file's own layouts or delegations go with it.
	cs, st := c.begin(dirTouch(dir, NOTIFY4_REMOVE_ENTRY, name, ""), touch{key: key, typ: noNotify})
	if st != NFS4_OK {
		return &REMOVE4res{Status: st}
	}
	var err error
	if at.Type == vfs.TypeDirectory {
		err = dir.fs.Rmdir(dir.ctx, dir.h, name)
	} else {
		err = dir.fs.Remove(dir.ctx, dir.h, name)
	}
	cs.end(c, err == nil)
	if err != nil {
		return &REMOVE4res{Status: statusOf(err)}
	}
	post, _ := dir.attr()
	return &REMOVE4res{Status: NFS4_OK, Resok4: &REMOVE4resok{Cinfo: cinfo(pre, post)}}
}

func (c *compound) rename(a *RENAME4args) *RENAME4res {
	from, st := checkName(a.Oldname)
	if st != NFS4_OK {
		return &RENAME4res{Status: st}
	}
	to, st := checkName(a.Newname)
	if st != NFS4_OK {
		return &RENAME4res{Status: st}
	}
	if !c.saved.set() || !c.cur.set() {
		return &RENAME4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	if c.saved.exp == nil || c.cur.exp == nil {
		return &RENAME4res{Status: NFS4ERR_ROFS}
	}
	if c.saved.exp != c.cur.exp {
		return &RENAME4res{Status: NFS4ERR_XDEV}
	}
	dst, dpre, st := c.dirFile(vfs.ACEExecute)
	if st != NFS4_OK {
		return &RENAME4res{Status: st}
	}
	src, _ := c.file(&c.saved) // in the export dirFile resolved
	spre, st := src.dirForChange(c, vfs.ACEExecute)
	if st != NFS4_OK {
		return &RENAME4res{Status: st}
	}
	_, sa, st := unlinkable(src, spre, from)
	if st != NFS4_OK {
		return &RENAME4res{Status: st}
	}
	if !vfs.Access(dst.cred, dpre, addMask(sa.Type)) {
		return &RENAME4res{Status: NFS4ERR_ACCESS}
	}
	replaced, _, st := unlinkable(dst, dpre, to)
	if st != NFS4_OK && st != NFS4ERR_NOENT {
		return &RENAME4res{Status: st}
	}
	ts := []touch{dirTouch(dst, NOTIFY4_RENAME_ENTRY, to, from)}
	if src.key() != dst.key() {
		ts = []touch{dirTouch(src, NOTIFY4_REMOVE_ENTRY, from, ""), dirTouch(dst, NOTIFY4_ADD_ENTRY, to, "")}
	}
	if replaced != "" {
		ts = append(ts, touch{key: replaced, typ: noNotify})
	}
	cs, st := c.begin(ts...)
	if st != NFS4_OK {
		return &RENAME4res{Status: st}
	}
	err := dst.fs.Rename(dst.ctx, src.h, from, dst.h, to)
	cs.end(c, err == nil)
	if err != nil {
		return &RENAME4res{Status: statusOf(err)}
	}
	spost, _ := src.attr()
	dpost, _ := dst.attr()
	return &RENAME4res{Status: NFS4_OK, Resok4: &RENAME4resok{SourceCinfo: cinfo(spre, spost), TargetCinfo: cinfo(dpre, dpost)}}
}

// Reserved READDIR cookies: 1 and 2 stand for "." and "..".
const cookieBase = 2

func (c *compound) readdir(a *READDIR4args) *READDIR4res {
	if !c.cur.set() {
		return &READDIR4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	if a.Cookie == 1 || a.Cookie == 2 {
		return &READDIR4res{Status: NFS4ERR_BAD_COOKIE}
	}
	if len(a.AttrRequest.And(writeOnly).Bits()) != 0 {
		return &READDIR4res{Status: NFS4ERR_INVAL}
	}
	if a.Maxcount < 8+4+4 {
		// Not even room for the verifier and an empty list.
		return &READDIR4res{Status: NFS4ERR_TOOSMALL}
	}
	maxcount := int(min(uint32(a.Maxcount), c.maxReply()))
	dircount := int(a.Dircount)
	// status, verifier, the end of list and eof.
	budget := maxcount - (4 + 8 + 4 + 4)
	var entries []*Entry4
	fit := func(e *Entry4) bool {
		n := 8 + 4 + (len(e.Name)+3)&^3 + 4 + 4*len(e.Attrs.Attrmask) + 4 + (len(e.Attrs.AttrVals)+3)&^3 + 4
		if budget < n {
			return false
		}
		if dircount > 0 && len(entries) > 0 {
			dircount -= 8 + 4 + (len(e.Name)+3)&^3
			if dircount < 0 {
				return false
			}
		}
		budget -= n
		entries = append(entries, e)
		return true
	}
	var verf Verifier4
	var eof bool
	var st Nfsstat4
	if c.cur.exp == nil {
		eof, st = c.readdirPseudo(uint64(a.Cookie), a.AttrRequest, fit)
	} else {
		verf, eof, st = c.readdirExport(a, fit)
	}
	if st != NFS4_OK {
		return &READDIR4res{Status: st}
	}
	if len(entries) == 0 && !eof {
		return &READDIR4res{Status: NFS4ERR_TOOSMALL}
	}
	var head *Entry4
	for i := len(entries) - 1; i >= 0; i-- {
		entries[i].Nextentry = head
		head = entries[i]
	}
	return &READDIR4res{Status: NFS4_OK, Resok4: &READDIR4resok{Cookieverf: verf, Reply: Dirlist4{Entries: head, Eof: eof}}}
}

func (c *compound) readdirPseudo(cookie uint64, want Bitmap4, fit func(*Entry4) bool) (bool, Nfsstat4) {
	exps := c.visible()
	names := children(exps, c.cur.path)
	start := 0
	if cookie > cookieBase {
		start = int(cookie - cookieBase)
		if start > len(names) {
			return false, NFS4ERR_BAD_COOKIE
		}
	}
	for i := start; i < len(names); i++ {
		f, _ := c.lookupPseudo(c.cur.path, names[i]) // a child of a pseudo directory
		at, st := c.pseudoEntryAttr(&f)
		var fa Fattr4
		if st == NFS4_OK {
			fa, st = c.attrsOf(&f, at, want, true)
		}
		if st != NFS4_OK {
			if !want.Has(FATTR4_RDATTR_ERROR) {
				return false, st
			}
			fa = rdattrError(st)
		}
		if !fit(&Entry4{Cookie: NfsCookie4(cookieBase + i + 1), Name: Component4(names[i]), Attrs: fa}) {
			return false, NFS4_OK
		}
	}
	return true, NFS4_OK
}

// pseudoEntryAttr returns the attributes of an entry of a pseudo
// directory, an export root read with the export's squashed identity.
func (c *compound) pseudoEntryAttr(f *fh) (*vfs.Attr, Nfsstat4) {
	if f.exp == nil {
		return pseudoAttr(f.path), NFS4_OK
	}
	ctx := export.Context(c.ctx, f.exp.Cred(&c.call.Auth))
	a, err := f.exp.FS.GetAttr(ctx, f.h)
	if err != nil {
		return nil, statusOf(err)
	}
	return a, NFS4_OK
}

func rdattrError(st Nfsstat4) Fattr4 {
	a := Attrs{}
	Set(a, FATTR4_RDATTR_ERROR, Fattr4RdattrError(st))
	fa, _ := a.Encode() // a single status encodes
	return fa
}

func (c *compound) readdirExport(a *READDIR4args, fit func(*Entry4) bool) (Verifier4, bool, Nfsstat4) {
	dir, st := c.curFile()
	if st != NFS4_OK {
		return Verifier4{}, false, st
	}
	da, st := dir.attr()
	if st != NFS4_OK {
		return Verifier4{}, false, st
	}
	if !isDir(da.Type) {
		return Verifier4{}, false, c.notDir(da.Type)
	}
	if !vfs.Allowed(dir.cred, da, vfs.MayRead) {
		return Verifier4{}, false, NFS4ERR_ACCESS
	}
	// Referrals mounted in the directory show as absent file systems,
	// other exports as the directory they hide, as before.
	refs := false
	for _, e := range c.visible() {
		refs = refs || len(e.Refer) > 0 && within(dir.exp.Path, e.Path)
	}
	cookie := uint64(0)
	verf := a.Cookieverf
	if a.Cookie > cookieBase {
		cookie = uint64(a.Cookie) - cookieBase
	} else {
		verf = Verifier4{}
	}
	for {
		ents, v, eof, err := dir.fs.ReadDir(dir.ctx, dir.h, cookie, verf, 256)
		if err != nil {
			return verf, false, statusOf(err)
		}
		verf = v
		for i := range ents {
			e := &ents[i]
			h := e.Handle
			if h == nil {
				if h, _, err = dir.fs.Lookup(dir.ctx, dir.h, e.Name); err != nil {
					continue // removed since
				}
			}
			f := exportFH(dir.exp, h)
			at := e.Attr
			if refs {
				if n, ok := c.nested(&c.cur, e.Name); ok && refers(&n) {
					f, at = n, &vfs.Attr{Type: vfs.TypeDirectory}
				}
			}
			var st Nfsstat4 = NFS4_OK
			if at == nil {
				var err error
				if at, err = dir.fs.GetAttr(dir.ctx, h); err != nil {
					st = statusOf(err)
				}
			}
			var fa Fattr4
			if st == NFS4_OK {
				fa, st = c.attrsOf(&f, at, a.AttrRequest, true)
			}
			if st != NFS4_OK {
				if !a.AttrRequest.Has(FATTR4_RDATTR_ERROR) {
					return verf, false, st
				}
				fa = rdattrError(st)
			}
			if !fit(&Entry4{Cookie: NfsCookie4(e.Cookie + cookieBase), Name: Component4(e.Name), Attrs: fa}) {
				return verf, false, NFS4_OK
			}
			cookie = e.Cookie
		}
		if eof || len(ents) == 0 {
			return verf, true, NFS4_OK
		}
	}
}

// krb5OID is the DER encoding of the Kerberos V5 mechanism, 1.2.840.113554.1.2.2.
var krb5OID = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}

func secinfoOf(flavors []export.Flavor) SECINFO4resok {
	var out SECINFO4resok
	for _, f := range flavors {
		var svc RpcGssSvcT
		switch f {
		case export.FlavorKrb5:
			svc = RPC_GSS_SVC_NONE
		case export.FlavorKrb5i:
			svc = RPC_GSS_SVC_INTEGRITY
		case export.FlavorKrb5p:
			svc = RPC_GSS_SVC_PRIVACY
		default:
			out = append(out, Secinfo4{Flavor: Uint32T(f)})
			continue
		}
		out = append(out, Secinfo4{Flavor: RPCSEC_GSS, FlavorInfo: &RpcsecGssInfo{Oid: krb5OID, Service: svc}})
	}
	return out
}

// flavorsOf returns the flavors that may use f: in the pseudo file
// system, any of the exports below.
func (c *compound) flavorsOf(f *fh) []export.Flavor {
	if f.exp != nil {
		return f.exp.Flavors
	}
	var out []export.Flavor
	for _, e := range c.visible() {
		if f.path == "/" || e.Path == f.path || within(f.path, e.Path) {
			for _, fl := range e.Flavors {
				if !slices.Contains(out, fl) {
					out = append(out, fl)
				}
			}
		}
	}
	if len(out) == 0 {
		out = []export.Flavor{export.FlavorSys}
	}
	return out
}

func (c *compound) secinfo(a *SECINFO4args) *SECINFO4res {
	if !c.cur.set() {
		return &SECINFO4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	name, st := checkName(a.Name)
	if st != NFS4_OK {
		return &SECINFO4res{Status: st}
	}
	saved := c.cur
	if st := c.lookup(&LOOKUP4args{Objname: a.Name}); st != NFS4_OK && st != NFS4ERR_WRONGSEC {
		c.cur = saved
		return &SECINFO4res{Status: st}
	}
	_ = name
	target := c.cur
	c.cur = saved
	res := &SECINFO4res{Status: NFS4_OK, Resok4: secinfoOf(c.flavorsOf(&target))}
	if c.minor > 0 {
		c.cur, c.curSid = fh{}, nil
	}
	return res
}

func (c *compound) secinfoNoName(style SECINFONONAME4args) *SECINFONONAME4res {
	if !c.cur.set() {
		return &SECINFONONAME4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	target := c.cur
	switch SecinfoStyle4(style) {
	case SECINFO_STYLE4_CURRENT_FH:
	case SECINFO_STYLE4_PARENT:
		p, st := c.parentOf(&c.cur)
		if st != NFS4_OK {
			return &SECINFONONAME4res{Status: st}
		}
		target = p
	default:
		return &SECINFONONAME4res{Status: NFS4ERR_INVAL}
	}
	c.cur, c.curSid = fh{}, nil
	return &SECINFONONAME4res{Status: NFS4_OK, Resok4: secinfoOf(c.flavorsOf(&target))}
}

// sparse returns the current regular file's Sparse implementation.
func (c *compound) sparse(sid *Stateid4, write bool) (*file, *vfs.Attr, vfs.Sparse, Nfsstat4) {
	f, a, st := c.regular()
	if st != NFS4_OK {
		return nil, nil, nil, st
	}
	if st := c.ioCheck(sid, f, a, write); st != NFS4_OK {
		return nil, nil, nil, st
	}
	sp, _ := f.fs.(vfs.Sparse)
	return f, a, sp, NFS4_OK
}

func (c *compound) allocate(sid *Stateid4, off Offset4, length Length4, dealloc bool) Nfsstat4 {
	f, _, sp, st := c.sparse(sid, true)
	if st != NFS4_OK {
		return st
	}
	if sp == nil {
		return NFS4ERR_NOTSUPP
	}
	if uint64(off)+uint64(length) < uint64(off) {
		return NFS4ERR_FBIG
	}
	var err error
	if dealloc {
		err = sp.Deallocate(f.ctx, f.h, uint64(off), uint64(length))
	} else {
		err = sp.Allocate(f.ctx, f.h, uint64(off), uint64(length))
	}
	return statusOf(err)
}

func (c *compound) seek(a *SEEK4args) *SEEK4res {
	f, at, sp, st := c.sparse(&a.SaStateid, false)
	if st != NFS4_OK {
		return &SEEK4res{SaStatus: st}
	}
	if a.SaWhat != NFS4_CONTENT_DATA && a.SaWhat != NFS4_CONTENT_HOLE {
		return &SEEK4res{SaStatus: NFS4ERR_UNION_NOTSUPP}
	}
	off := uint64(a.SaOffset)
	if off >= at.Size {
		return &SEEK4res{SaStatus: NFS4ERR_NXIO}
	}
	hole := a.SaWhat == NFS4_CONTENT_HOLE
	var got uint64
	if sp == nil {
		got = off
		if hole {
			got = at.Size
		}
	} else {
		var err error
		if got, err = sp.Seek(f.ctx, f.h, off, hole); err != nil {
			return &SEEK4res{SaStatus: statusOf(err)}
		}
	}
	return &SEEK4res{SaStatus: NFS4_OK, Resok4: &SeekRes4{SrEof: got >= at.Size, SrOffset: Offset4(got)}}
}

func (c *compound) readPlus(a *READPLUS4args) *READPLUS4res {
	f, at, sp, st := c.sparse(&a.RpaStateid, false)
	if st != NFS4_OK {
		return &READPLUS4res{RpStatus: st}
	}
	off := uint64(a.RpaOffset)
	end := min(off+uint64(min(uint32(a.RpaCount), c.maxReply())), at.Size)
	res := &ReadPlusRes4{}
	for off < end {
		dataEnd := end
		if sp != nil {
			hole, err := sp.Seek(f.ctx, f.h, off, true)
			if err != nil {
				return &READPLUS4res{RpStatus: statusOf(err)}
			}
			if hole == off {
				data, err := sp.Seek(f.ctx, f.h, off, false)
				if errors.Is(err, syscall.ENXIO) {
					data = at.Size
				} else if err != nil {
					return &READPLUS4res{RpStatus: statusOf(err)}
				}
				n := min(data, end) - off
				res.RprContents = append(res.RprContents, ReadPlusContent{RpcContent: NFS4_CONTENT_HOLE,
					RpcHole: &DataInfo4{DiOffset: Offset4(off), DiLength: Length4(n)}})
				off += n
				continue
			}
			dataEnd = min(hole, end)
		}
		buf := make([]byte, dataEnd-off)
		n, _, err := f.fs.Read(f.ctx, f.h, buf, off)
		if err != nil {
			return &READPLUS4res{RpStatus: statusOf(err)}
		}
		res.RprContents = append(res.RprContents, ReadPlusContent{RpcContent: NFS4_CONTENT_DATA,
			RpcData: &Data4{DOffset: Offset4(off), DData: buf[:n]}})
		if n == 0 {
			break
		}
		off += uint64(n)
	}
	res.RprEof = off >= at.Size
	return &READPLUS4res{RpStatus: NFS4_OK, RpResok4: res}
}

// copyMax bounds a synchronous COPY; the client continues a short copy.
const copyMax = 64 << 20

// copyPair resolves the source (saved) and destination (current) files
// of COPY and CLONE.
func (c *compound) copyPair(src, dst *Stateid4, srcOff, dstOff Offset4, count Length4) (*file, *file, uint64, Nfsstat4) {
	if !c.saved.set() || !c.cur.set() {
		return nil, nil, 0, NFS4ERR_NOFILEHANDLE
	}
	d, da, st := c.regular()
	if st != NFS4_OK {
		return nil, nil, 0, st
	}
	saved := c.cur
	c.cur = c.saved
	s, sa, st := c.regular()
	c.cur = saved
	if st != NFS4_OK {
		return nil, nil, 0, st
	}
	if st := c.ioCheck(src, s, sa, false); st != NFS4_OK {
		return nil, nil, 0, st
	}
	if st := c.ioCheck(dst, d, da, true); st != NFS4_OK {
		return nil, nil, 0, st
	}
	n := uint64(count)
	switch {
	case uint64(srcOff) > sa.Size:
		return nil, nil, 0, NFS4ERR_INVAL
	case n == 0:
		n = sa.Size - uint64(srcOff)
	case uint64(srcOff)+n < uint64(srcOff) || uint64(srcOff)+n > sa.Size:
		return nil, nil, 0, NFS4ERR_INVAL
	}
	if uint64(dstOff)+n < uint64(dstOff) {
		return nil, nil, 0, NFS4ERR_FBIG
	}
	if bytes.Equal(s.exp.Handle(s.h), d.exp.Handle(d.h)) &&
		uint64(srcOff) < uint64(dstOff)+n && uint64(dstOff) < uint64(srcOff)+n {
		return nil, nil, 0, NFS4ERR_INVAL
	}
	return s, d, n, NFS4_OK
}

func (c *compound) copyOp(a *COPY4args) *COPY4res {
	if len(a.CaSourceServer) > 0 {
		return &COPY4res{CrStatus: NFS4ERR_NOTSUPP}
	}
	s, d, n, st := c.copyPair(&a.CaSrcStateid, &a.CaDstStateid, a.CaSrcOffset, a.CaDstOffset, a.CaCount)
	if st != NFS4_OK {
		return &COPY4res{CrStatus: st}
	}
	n = min(n, copyMax)
	var done uint64
	cl, ok := d.fs.(vfs.Cloner)
	if ok && s.fs == d.fs {
		var err error
		if done, err = cl.Copy(d.ctx, s.h, uint64(a.CaSrcOffset), d.h, uint64(a.CaDstOffset), n); err != nil {
			return &COPY4res{CrStatus: statusOf(err)}
		}
	} else {
		buf := make([]byte, min(n, MaxIO))
		for done < n {
			k, _, err := s.fs.Read(s.ctx, s.h, buf[:min(uint64(len(buf)), n-done)], uint64(a.CaSrcOffset)+done)
			if err != nil {
				return &COPY4res{CrStatus: statusOf(err)}
			}
			if k == 0 {
				break
			}
			if _, _, err := d.fs.Write(d.ctx, d.h, buf[:k], uint64(a.CaDstOffset)+done, vfs.Unstable); err != nil {
				return &COPY4res{CrStatus: statusOf(err)}
			}
			done += uint64(k)
		}
	}
	if err := d.fs.Commit(d.ctx, d.h, uint64(a.CaDstOffset), done); err != nil {
		return &COPY4res{CrStatus: statusOf(err)}
	}
	return &COPY4res{CrStatus: NFS4_OK, CrResok4: &COPY4resok{
		CrResponse:     WriteResponse4{WrCount: Length4(done), WrCommitted: FILE_SYNC4, WrWriteverf: d.fs.WriteVerifier()},
		CrRequirements: CopyRequirements4{CrConsecutive: true, CrSynchronous: true},
	}}
}

func (c *compound) clone(a *CLONE4args) *CLONE4res {
	s, d, n, st := c.copyPair(&a.ClSrcStateid, &a.ClDstStateid, a.ClSrcOffset, a.ClDstOffset, a.ClCount)
	if st != NFS4_OK {
		return &CLONE4res{ClStatus: st}
	}
	cl, ok := d.fs.(vfs.Cloner)
	if !ok || s.fs != d.fs {
		return &CLONE4res{ClStatus: NFS4ERR_NOTSUPP}
	}
	if err := cl.Clone(d.ctx, s.h, uint64(a.ClSrcOffset), d.h, uint64(a.ClDstOffset), n); err != nil {
		return &CLONE4res{ClStatus: statusOf(err)}
	}
	return &CLONE4res{ClStatus: NFS4_OK}
}

func (c *compound) ioAdvise(a *IOADVISE4args) *IOADVISE4res {
	f, at, st := c.regular()
	if st != NFS4_OK {
		return &IOADVISE4res{IorStatus: st}
	}
	if st := c.ioCheck(&a.IaaStateid, f, at, false); st != NFS4_OK {
		return &IOADVISE4res{IorStatus: st}
	}
	return &IOADVISE4res{IorStatus: NFS4_OK, Resok4: &IOADVISE4resok{}}
}

// xattrs resolves the current file's extended attributes.
func (c *compound) xattrs(write bool) (*file, vfs.Xattrs, *vfs.Attr, Nfsstat4) {
	var f *file
	var st Nfsstat4
	if write {
		f, st = c.writable()
	} else {
		f, st = c.curFile()
	}
	if st != NFS4_OK {
		return nil, nil, nil, st
	}
	x, ok := f.fs.(vfs.Xattrs)
	if !ok {
		return nil, nil, nil, NFS4ERR_NOTSUPP
	}
	a, st := f.attr()
	if st != NFS4_OK {
		return nil, nil, nil, st
	}
	perm := uint32(vfs.MayRead)
	if write {
		perm = vfs.MayWrite
	}
	if !vfs.Allowed(f.cred, a, perm) {
		return nil, nil, nil, NFS4ERR_ACCESS
	}
	return f, x, a, NFS4_OK
}

// maxXattr bounds an extended attribute value.
const maxXattr = 64 << 10

func xattrName(k Xattrkey4) (string, Nfsstat4) {
	if len(k) == 0 || len(k) > MaxName || !utf8.Valid(k) {
		return "", NFS4ERR_INVAL
	}
	return string(k), NFS4_OK
}

func (c *compound) getxattr(a *GETXATTR4args) *GETXATTR4res {
	name, st := xattrName(a.GxaName)
	if st != NFS4_OK {
		return &GETXATTR4res{GxrStatus: st}
	}
	f, x, _, st := c.xattrs(false)
	if st != NFS4_OK {
		return &GETXATTR4res{GxrStatus: st}
	}
	v, err := x.GetXattr(f.ctx, f.h, name)
	if err != nil {
		return &GETXATTR4res{GxrStatus: statusOf(err)}
	}
	if len(v) > int(c.maxReply()) {
		return &GETXATTR4res{GxrStatus: NFS4ERR_XATTR2BIG}
	}
	return &GETXATTR4res{GxrStatus: NFS4_OK, GxrValue: v}
}

func (c *compound) setxattr(a *SETXATTR4args) *SETXATTR4res {
	name, st := xattrName(a.SxaKey)
	if st != NFS4_OK {
		return &SETXATTR4res{SxrStatus: st}
	}
	if a.SxaOption < SETXATTR4_EITHER || a.SxaOption > SETXATTR4_REPLACE {
		return &SETXATTR4res{SxrStatus: NFS4ERR_INVAL}
	}
	if len(a.SxaValue) > maxXattr {
		return &SETXATTR4res{SxrStatus: NFS4ERR_XATTR2BIG}
	}
	f, x, pre, st := c.xattrs(true)
	if st != NFS4_OK {
		return &SETXATTR4res{SxrStatus: st}
	}
	err := x.SetXattr(f.ctx, f.h, name, a.SxaValue, a.SxaOption == SETXATTR4_CREATE, a.SxaOption == SETXATTR4_REPLACE)
	if err != nil {
		return &SETXATTR4res{SxrStatus: statusOf(err)}
	}
	post, _ := f.attr()
	ci := cinfo(pre, post)
	return &SETXATTR4res{SxrStatus: NFS4_OK, SxrInfo: &ci}
}

func (c *compound) listxattrs(a *LISTXATTRS4args) *LISTXATTRS4res {
	f, x, _, st := c.xattrs(false)
	if st != NFS4_OK {
		return &LISTXATTRS4res{LxrStatus: st}
	}
	names, err := x.ListXattrs(f.ctx, f.h)
	if err != nil {
		return &LISTXATTRS4res{LxrStatus: statusOf(err)}
	}
	slices.Sort(names)
	start := uint64(a.LxaCookie)
	if start > uint64(len(names)) {
		return &LISTXATTRS4res{LxrStatus: NFS4ERR_BAD_COOKIE}
	}
	// cookie, count and eof.
	budget := int(min(uint32(a.LxaMaxcount), c.maxReply())) - 16
	res := &LISTXATTRS4resok{}
	i := int(start)
	for ; i < len(names); i++ {
		n := 4 + (len(names[i])+3)&^3
		if budget < n {
			break
		}
		budget -= n
		res.LxrNames = append(res.LxrNames, Xattrkey4(names[i]))
	}
	if len(res.LxrNames) == 0 && i < len(names) {
		return &LISTXATTRS4res{LxrStatus: NFS4ERR_TOOSMALL}
	}
	res.LxrCookie = NfsCookie4(i)
	res.LxrEof = i == len(names)
	return &LISTXATTRS4res{LxrStatus: NFS4_OK, LxrValue: res}
}

func (c *compound) removexattr(a *REMOVEXATTR4args) *REMOVEXATTR4res {
	name, st := xattrName(a.RxaName)
	if st != NFS4_OK {
		return &REMOVEXATTR4res{RxrStatus: st}
	}
	f, x, pre, st := c.xattrs(true)
	if st != NFS4_OK {
		return &REMOVEXATTR4res{RxrStatus: st}
	}
	if err := x.RemoveXattr(f.ctx, f.h, name); err != nil {
		return &REMOVEXATTR4res{RxrStatus: statusOf(err)}
	}
	post, _ := f.attr()
	ci := cinfo(pre, post)
	return &REMOVEXATTR4res{RxrStatus: NFS4_OK, RxrInfo: &ci}
}
