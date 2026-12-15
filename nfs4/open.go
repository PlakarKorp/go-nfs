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
	"errors"
	"syscall"

	"github.com/PlakarKorp/go-nfs/locks"
	"github.com/PlakarKorp/go-nfs/vfs"
)

// Claim types of RFC 8881 the generated enum lacks names for.
const (
	claimDelegCurFH  OpenClaimType4 = 5
	claimDelegPrevFH OpenClaimType4 = 6
)

func cinfo(pre, post *vfs.Attr) ChangeInfo4 {
	ci := ChangeInfo4{}
	if pre != nil {
		ci.Before = change(pre)
	}
	if post != nil {
		ci.After = change(post)
	}
	return ci
}

// dirForChange returns the attributes of a directory to change, refusing
// callers without the rights of mask.
func (f *file) dirForChange(c *compound, mask uint32) (*vfs.Attr, Nfsstat4) {
	a, st := f.attr()
	if st != NFS4_OK {
		return nil, st
	}
	if !isDir(a.Type) {
		return nil, c.notDir(a.Type)
	}
	if !vfs.Access(f.cred, a, mask) {
		return nil, NFS4ERR_ACCESS
	}
	return a, NFS4_OK
}

// openOwner returns the open or lock owner of a client, created if
// needed. Called with st.mu.
func (cl *client) ownerOf(name []byte, lock bool) *owner {
	m := cl.openOwners
	if lock {
		m = cl.lockOwners
	}
	o, ok := m[string(name)]
	if !ok {
		o = &owner{cl: cl, name: append([]byte(nil), name...), lock: lock, confirmed: cl.minor > 0 || lock}
		m[string(name)] = o
	}
	return o
}

// clientOf returns the client of an owner's clientid: the session's in
// 4.1. Called with st.mu.
func (c *compound) clientOf(id Clientid4) (*client, Nfsstat4) {
	if c.minor > 0 {
		return c.cl, NFS4_OK
	}
	cl, st := c.srv.st.lookupClient(id, true)
	if st == NFS4_OK {
		cl.renew()
	}
	return cl, st
}

func (c *compound) open(a *OPEN4args) NfsResop4 {
	cs, cst := c.openChanges(a)
	r := c.openLocked(a, cst)
	if cs != nil {
		ok := r.Opopen != nil && r.Opopen.Resok4 != nil
		cs.end(c, ok && r.Opopen.Resok4.Cinfo.Before != r.Opopen.Resok4.Cinfo.After)
	}
	return r
}

// openLocked runs OPEN, failing with cst if not NFS4_OK: the status
// consumes a 4.0 seqid as any other.
func (c *compound) openLocked(a *OPEN4args, cst Nfsstat4) NfsResop4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	cl, s := c.clientOf(a.Owner.Clientid)
	if s != NFS4_OK {
		return errResop(OP_OPEN, s)
	}
	o := cl.ownerOf(a.Owner.Owner, false)
	return c.seqOp(o, a.Seqid, OP_OPEN, func() NfsResop4 {
		if cst != NFS4_OK {
			return errResop(OP_OPEN, cst)
		}
		res, s := c.doOpen(a, o)
		if s != NFS4_OK {
			return errResop(OP_OPEN, s)
		}
		return NfsResop4{Resop: OP_OPEN, Opopen: &OPEN4res{Status: NFS4_OK, Resok4: res}}
	})
}

// openChanges begins the change an OPEN creating a file makes to its
// directory, nil if it makes none: doOpen reports what is wrong with it.
func (c *compound) openChanges(a *OPEN4args) (*changes, Nfsstat4) {
	if a.Openhow.Opentype != OPEN4_CREATE || a.Claim.Claim != CLAIM_NULL {
		return nil, NFS4_OK
	}
	name, s := checkName(a.Claim.File)
	if s != NFS4_OK {
		return nil, NFS4_OK
	}
	dir, s := c.curFile()
	if s != NFS4_OK {
		return nil, NFS4_OK
	}
	if _, _, err := dir.fs.Lookup(dir.ctx, dir.h, name); err == nil {
		return nil, NFS4_OK // opened, or refused as existing
	}
	return c.begin(dirTouch(dir, NOTIFY4_ADD_ENTRY, name, ""))
}

// doOpen implements OPEN, RFC 8881 18.16. Called with st.mu.
func (c *compound) doOpen(a *OPEN4args, o *owner) (*OPEN4resok, Nfsstat4) {
	st := c.srv.st
	access, want := uint32(a.ShareAccess)&0xff, uint32(a.ShareAccess)&^0xff
	deny := uint32(a.ShareDeny)
	switch {
	case access == 0 || access > OPEN4_SHARE_ACCESS_BOTH || deny > OPEN4_SHARE_DENY_BOTH:
		return nil, NFS4ERR_INVAL
	case want != 0 && c.minor == 0:
		return nil, NFS4ERR_INVAL
	}
	claim := a.Claim.Claim
	switch {
	case claim == CLAIM_PREVIOUS && (!st.inGrace() || o.cl.reclaimed):
		return nil, NFS4ERR_NO_GRACE
	case claim != CLAIM_PREVIOUS && (st.inGrace() || c.minor > 0 && !o.cl.reclaimed):
		// RFC 8881 18.51.3: no new state before RECLAIM_COMPLETE.
		return nil, NFS4ERR_GRACE
	case claim == CLAIM_DELEGATE_CUR || claim == claimDelegCurFH:
		return nil, NFS4ERR_BAD_STATEID // no delegation was ever granted
	case claim == CLAIM_DELEGATE_PREV || claim == claimDelegPrevFH:
		return nil, NFS4ERR_NOTSUPP
	case claim == CLAIM_FH && c.minor == 0:
		return nil, NFS4ERR_INVAL
	}
	if !c.cur.set() {
		return nil, NFS4ERR_NOFILEHANDLE
	}

	res := &OPEN4resok{Rflags: OPEN4_RESULT_LOCKTYPE_POSIX}
	var target fh
	created := false
	var setAttrs *newAttrs
	if claim == CLAIM_NULL {
		name, s := checkName(a.Claim.File)
		if s != NFS4_OK {
			return nil, s
		}
		if c.cur.exp == nil {
			if a.Openhow.Opentype == OPEN4_CREATE {
				return nil, NFS4ERR_ROFS
			}
			t, s := c.lookupPseudo(c.cur.path, name)
			if s != NFS4_OK {
				return nil, s
			}
			_ = t
			return nil, NFS4ERR_ISDIR
		}
		dir, s := c.curFile()
		if s != NFS4_OK {
			return nil, s
		}
		pre, s := dir.attr()
		if s != NFS4_OK {
			return nil, s
		}
		if !isDir(pre.Type) {
			return nil, c.notDir(pre.Type)
		}
		var h vfs.Handle
		if a.Openhow.Opentype == OPEN4_CREATE {
			h, created, setAttrs, s = c.openCreate(dir, pre, name, a.Openhow.How)
			if s != NFS4_OK {
				return nil, s
			}
		} else {
			if !vfs.Allowed(dir.cred, pre, vfs.MayExec) {
				return nil, NFS4ERR_ACCESS
			}
			x, _, err := dir.fs.Lookup(dir.ctx, dir.h, name)
			if err != nil {
				return nil, statusOf(err)
			}
			h = x
		}
		post, _ := dir.attr()
		res.Cinfo = cinfo(pre, post)
		target = exportFH(dir.exp, h)
	} else {
		target = c.cur
		if target.exp == nil {
			return nil, NFS4ERR_ISDIR
		}
	}

	f, s := c.file(&target)
	if s != NFS4_OK {
		return nil, s
	}
	attr, s := f.attr()
	if s != NFS4_OK {
		return nil, s
	}
	if !isReg(attr.Type) {
		if c.minor == 0 && !isDir(attr.Type) {
			return nil, NFS4ERR_SYMLINK // RFC 7530 16.16.6
		}
		return nil, c.wrongType(attr.Type)
	}
	if access&OPEN4_SHARE_ACCESS_WRITE != 0 && f.exp.ReadOnly {
		return nil, NFS4ERR_ROFS
	}
	if !created {
		if access&OPEN4_SHARE_ACCESS_READ != 0 && !vfs.Allowed(f.cred, attr, vfs.MayRead) && !vfs.Allowed(f.cred, attr, vfs.MayExec) {
			return nil, NFS4ERR_ACCESS
		}
		if access&OPEN4_SHARE_ACCESS_WRITE != 0 && !vfs.Allowed(f.cred, attr, vfs.MayWrite) {
			return nil, NFS4ERR_ACCESS
		}
	}

	key := f.key()
	var mine *stateid
	for _, x := range st.shares[key] {
		if x.owner == o {
			mine = x
		}
		// The owner's own deny applies too (RFC 7530 9.9).
		if x.deny&access != 0 || x.access&deny != 0 {
			if x.owner.cl.expired() {
				x.owner.cl.revoked.Store(true)
				st.purge(x.owner.cl)
				return c.doOpen(a, o)
			}
			return nil, NFS4ERR_SHARE_DENIED
		}
	}
	if setAttrs != nil && !created {
		// UNCHECKED4 of an existing file: only a truncation is applied.
		if setAttrs.set.Size != nil && *setAttrs.set.Size == 0 {
			if s := (&newAttrs{set: vfs.SetAttr{Size: setAttrs.set.Size}}).apply(f, attr); s != NFS4_OK {
				return nil, s
			}
			res.Attrset = Bitmap(FATTR4_SIZE)
		}
	} else if setAttrs != nil {
		res.Attrset = setAttrs.bits
	}
	if mine == nil {
		mine = &stateid{other: st.newOther(o.cl), owner: o, file: key}
		st.stateids[mine.other] = mine
		st.shares[key] = append(st.shares[key], mine)
		o.states = append(o.states, mine)
	}
	mine.access |= access
	mine.deny |= deny
	mine.accessSeen |= 1 << access
	mine.denySeen |= 1 << deny
	mine.bump()
	res.Stateid = mine.wire()
	if !o.confirmed {
		res.Rflags |= OPEN4_RESULT_CONFIRM
	}
	res.Delegation.DelegationType = OPEN_DELEGATE_NONE
	if c.minor > 0 && want&OPEN4_SHARE_ACCESS_WANT_DELEG_MASK != 0 {
		why := WND4_NOT_SUPP_FTYPE
		if want&OPEN4_SHARE_ACCESS_WANT_DELEG_MASK == OPEN4_SHARE_ACCESS_WANT_NO_DELEG {
			why = WND4_NOT_WANTED
		}
		res.Delegation = OpenDelegation4{DelegationType: OPEN_DELEGATE_NONE_EXT, OdWhynone: &OpenNoneDelegation4{OndWhy: why}}
	}
	c.cur = target
	sid := mine.wire()
	c.curSid = &sid
	return res, NFS4_OK
}

// openCreate creates or opens name in dir for OPEN4_CREATE.
func (c *compound) openCreate(dir *file, pre *vfs.Attr, name string, how *Createhow4) (vfs.Handle, bool, *newAttrs, Nfsstat4) {
	if dir.exp.ReadOnly {
		return nil, false, nil, NFS4ERR_ROFS
	}
	var na *newAttrs
	var verf [8]byte
	mode := vfs.Unchecked
	switch how.Mode {
	case UNCHECKED4, GUARDED4:
		if how.Createattrs != nil {
			var s Nfsstat4
			if na, s = c.decodeSet(how.Createattrs, dir.fs); s != NFS4_OK {
				return nil, false, nil, s
			}
		}
		if how.Mode == GUARDED4 {
			mode = vfs.Guarded
		}
	case EXCLUSIVE4:
		mode, verf = vfs.Exclusive, how.Createverf
	case EXCLUSIVE4_1:
		if c.minor == 0 {
			return nil, false, nil, NFS4ERR_INVAL
		}
		mode, verf = vfs.Exclusive, how.ChCreateboth.CvaVerf
		var s Nfsstat4
		if na, s = c.decodeSet(&how.ChCreateboth.CvaAttrs, dir.fs); s != NFS4_OK {
			return nil, false, nil, s
		}
		for _, n := range na.bits.Bits() {
			if !exclcreat.Has(n) {
				return nil, false, nil, NFS4ERR_INVAL
			}
		}
	}
	if mode == vfs.Unchecked {
		h, _, err := dir.fs.Lookup(dir.ctx, dir.h, name)
		if err == nil {
			if !vfs.Allowed(dir.cred, pre, vfs.MayExec) {
				return nil, false, nil, NFS4ERR_ACCESS
			}
			return h, false, na, NFS4_OK
		}
		if !errors.Is(err, syscall.ENOENT) {
			return nil, false, nil, statusOf(err)
		}
	}
	if !vfs.Access(dir.cred, pre, addMask(vfs.TypeRegular)) {
		return nil, false, nil, NFS4ERR_ACCESS
	}
	var set *vfs.SetAttr
	if na != nil {
		set = &na.set
	}
	h, _, err := dir.fs.Create(dir.ctx, dir.h, name, mode, set, verf)
	if err != nil {
		return nil, false, nil, statusOf(err)
	}
	if na != nil && (na.acl != nil || na.masked != nil) {
		f := &file{exp: dir.exp, fs: dir.fs, h: h, ctx: dir.ctx, cred: dir.cred}
		if a, s := f.attr(); s == NFS4_OK {
			extra := &newAttrs{acl: na.acl, masked: na.masked}
			if s := extra.apply(f, a); s != NFS4_OK {
				return nil, false, nil, s
			}
		}
	}
	return h, true, na, NFS4_OK
}

// openState returns the open state of a stateid for the current file.
// Called with st.mu.
func (c *compound) openState(sid *Stateid4) (*stateid, Nfsstat4) {
	f, s := c.curFile()
	if s != NFS4_OK {
		return nil, s
	}
	x, s := c.findState(sid)
	if s != NFS4_OK {
		return nil, s
	}
	if x.open != nil || x.file != f.key() {
		return nil, NFS4ERR_BAD_STATEID
	}
	return x, NFS4_OK
}

func (c *compound) openConfirm(a *OPENCONFIRM4args) NfsResop4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if r, ok := c.replay(&a.OpenStateid, a.Seqid, OP_OPEN_CONFIRM); ok {
		return r
	}
	x, s := c.openState(&a.OpenStateid)
	if s != NFS4_OK {
		return errResop(OP_OPEN_CONFIRM, s)
	}
	return c.seqOp(x.owner, a.Seqid, OP_OPEN_CONFIRM, func() NfsResop4 {
		if x.owner.confirmed {
			return errResop(OP_OPEN_CONFIRM, NFS4ERR_BAD_STATEID)
		}
		x.owner.confirmed = true
		x.bump()
		return NfsResop4{Resop: OP_OPEN_CONFIRM, OpopenConfirm: &OPENCONFIRM4res{Status: NFS4_OK, Resok4: &OPENCONFIRM4resok{OpenStateid: x.wire()}}}
	})
}

func (c *compound) openDowngrade(a *OPENDOWNGRADE4args) NfsResop4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if r, ok := c.replay(&a.OpenStateid, a.Seqid, OP_OPEN_DOWNGRADE); ok {
		return r
	}
	x, s := c.openState(&a.OpenStateid)
	if s != NFS4_OK {
		return errResop(OP_OPEN_DOWNGRADE, s)
	}
	return c.seqOp(x.owner, a.Seqid, OP_OPEN_DOWNGRADE, func() NfsResop4 {
		access, deny := uint32(a.ShareAccess)&0xff, uint32(a.ShareDeny)
		switch {
		case access == 0 || access > OPEN4_SHARE_ACCESS_BOTH || deny > OPEN4_SHARE_DENY_BOTH,
			access&^x.access != 0 || deny&^x.deny != 0,
			x.accessSeen&(1<<access) == 0 || x.denySeen&(1<<deny) == 0:
			return errResop(OP_OPEN_DOWNGRADE, NFS4ERR_INVAL)
		}
		x.access, x.deny = access, deny
		x.bump()
		sid := x.wire()
		c.curSid = &sid
		return NfsResop4{Resop: OP_OPEN_DOWNGRADE, OpopenDowngrade: &OPENDOWNGRADE4res{Status: NFS4_OK, Resok4: &OPENDOWNGRADE4resok{OpenStateid: sid}}}
	})
}

func (c *compound) close(a *CLOSE4args) NfsResop4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if x, ok := st.stateids[a.OpenStateid.Other]; ok && x.closed {
		// A retransmitted CLOSE gets its reply.
		return c.seqOp(x.owner, a.Seqid, OP_CLOSE, func() NfsResop4 {
			return errResop(OP_CLOSE, NFS4ERR_BAD_STATEID)
		})
	}
	x, s := c.openState(&a.OpenStateid)
	if s != NFS4_OK {
		return errResop(OP_CLOSE, s)
	}
	return c.seqOp(x.owner, a.Seqid, OP_CLOSE, func() NfsResop4 {
		for _, l := range x.locks {
			if c.srv.Locks.Held(l.file, l.owner) {
				return errResop(OP_CLOSE, NFS4ERR_LOCKS_HELD)
			}
		}
		x.bump()
		sid := x.wire()
		st.dropState(x)
		if c.minor > 0 {
			sid = invalidStateid
		} else {
			x.closed = true
			x.owner.closed = x
			st.stateids[x.other] = x
		}
		return NfsResop4{Resop: OP_CLOSE, Opclose: &CLOSE4res{Status: NFS4_OK, OpenStateid: &sid}}
	})
}

// lockRange converts a protocol range.
func lockRange(off Offset4, length Length4) (uint64, uint64, Nfsstat4) {
	if length == 0 {
		return 0, 0, NFS4ERR_INVAL
	}
	start, end, ok := locks.Range(uint64(off), uint64(length))
	if !ok {
		return 0, 0, NFS4ERR_INVAL
	}
	return start, end, NFS4_OK
}

func denied(l *locks.Lock) *LOCK4denied {
	d := &LOCK4denied{Offset: Offset4(l.Start), Length: Length4(l.End - l.Start + 1), Locktype: READ_LT}
	if l.End == ^uint64(0) {
		d.Length = Length4(^uint64(0))
	}
	if l.Write {
		d.Locktype = WRITE_LT
	}
	if o, ok := l.Owner.(interface{ LockOwner() (uint64, []byte) }); ok {
		id, name := o.LockOwner()
		d.Owner = LockOwner4{Clientid: Clientid4(id), Owner: name}
	}
	return d
}

func (c *compound) lock(a *LOCK4args) NfsResop4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if a.Locktype < READ_LT || a.Locktype > WRITEW_LT {
		return errResop(OP_LOCK, NFS4ERR_INVAL)
	}
	// Range and grace errors are checked once the seqid is: in 4.0 they
	// consume it (RFC 7530, 9.1.7).
	start, end, rs := lockRange(a.Offset, a.Length)
	switch {
	case rs != NFS4_OK:
	case a.Reclaim && (!st.inGrace() || c.cl != nil && c.cl.reclaimed):
		rs = NFS4ERR_NO_GRACE
	case !a.Reclaim && (st.inGrace() || c.minor > 0 && c.cl != nil && !c.cl.reclaimed):
		rs = NFS4ERR_GRACE
	}
	if a.Locker.NewLockOwner {
		ol := a.Locker.OpenOwner
		open, s := c.openState(&ol.OpenStateid)
		if s != NFS4_OK {
			return errResop(OP_LOCK, s)
		}
		if c.minor == 0 && ol.LockOwner.Clientid != open.owner.cl.id {
			return errResop(OP_LOCK, NFS4ERR_BAD_STATEID)
		}
		return c.seqOp(open.owner, ol.OpenSeqid, OP_LOCK, func() NfsResop4 {
			if rs != NFS4_OK {
				return errResop(OP_LOCK, rs)
			}
			lo := open.owner.cl.ownerOf(ol.LockOwner.Owner, true)
			for _, l := range open.locks {
				if l.owner == lo {
					if c.minor == 0 {
						return errResop(OP_LOCK, NFS4ERR_BAD_SEQID)
					}
					return c.doLock(a, l, start, end)
				}
			}
			lo.seqid, lo.started = uint32(ol.LockSeqid), true
			l := &stateid{other: st.newOther(lo.cl), owner: lo, file: open.file, open: open}
			r := c.doLock(a, l, start, end)
			if r.status() == NFS4_OK {
				st.stateids[l.other] = l
				open.locks = append(open.locks, l)
				lo.states = append(lo.states, l)
			}
			return r
		})
	}
	el := a.Locker.LockOwner
	if r, ok := c.replay(&el.LockStateid, el.LockSeqid, OP_LOCK); ok {
		return r
	}
	f, s := c.curFile()
	if s != NFS4_OK {
		return errResop(OP_LOCK, s)
	}
	l, s := c.findState(&el.LockStateid)
	if s != NFS4_OK {
		return errResop(OP_LOCK, s)
	}
	if l.open == nil || l.file != f.key() {
		return errResop(OP_LOCK, NFS4ERR_BAD_STATEID)
	}
	return c.seqOp(l.owner, el.LockSeqid, OP_LOCK, func() NfsResop4 {
		if rs != NFS4_OK {
			return errResop(OP_LOCK, rs)
		}
		return c.doLock(a, l, start, end)
	})
}

// doLock takes a lock for lock state l. Called with st.mu.
func (c *compound) doLock(a *LOCK4args, l *stateid, start, end uint64) NfsResop4 {
	write := a.Locktype == WRITE_LT || a.Locktype == WRITEW_LT
	need := uint32(OPEN4_SHARE_ACCESS_READ)
	if write {
		need = OPEN4_SHARE_ACCESS_WRITE
	}
	if l.open.access&need == 0 {
		return errResop(OP_LOCK, NFS4ERR_OPENMODE)
	}
	if conflict := c.srv.Locks.Set(l.file, locks.Lock{Owner: l.owner, Start: start, End: end, Write: write}); conflict != nil {
		return NfsResop4{Resop: OP_LOCK, Oplock: &LOCK4res{Status: NFS4ERR_DENIED, Denied: denied(conflict)}}
	}
	l.bump()
	sid := l.wire()
	c.curSid = &sid
	return NfsResop4{Resop: OP_LOCK, Oplock: &LOCK4res{Status: NFS4_OK, Resok4: &LOCK4resok{LockStateid: sid}}}
}

func (c *compound) lockt(a *LOCKT4args) *LOCKT4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if a.Locktype < READ_LT || a.Locktype > WRITEW_LT {
		return &LOCKT4res{Status: NFS4ERR_INVAL}
	}
	start, end, s := lockRange(a.Offset, a.Length)
	if s != NFS4_OK {
		return &LOCKT4res{Status: s}
	}
	f, s := c.curFile()
	if s != NFS4_OK {
		return &LOCKT4res{Status: s}
	}
	a2, s := f.attr()
	if s != NFS4_OK {
		return &LOCKT4res{Status: s}
	}
	if !isReg(a2.Type) {
		return &LOCKT4res{Status: c.wrongType(a2.Type)}
	}
	if st.inGrace() {
		return &LOCKT4res{Status: NFS4ERR_GRACE}
	}
	cl, s := c.clientOf(a.Owner.Clientid)
	if s != NFS4_OK {
		return &LOCKT4res{Status: s}
	}
	var who any = &struct{}{} // matches no lock
	if o, ok := cl.lockOwners[string(a.Owner.Owner)]; ok {
		who = o
	}
	write := a.Locktype == WRITE_LT || a.Locktype == WRITEW_LT
	if conflict := c.srv.Locks.Test(f.key(), locks.Lock{Owner: who, Start: start, End: end, Write: write}); conflict != nil {
		return &LOCKT4res{Status: NFS4ERR_DENIED, Denied: denied(conflict)}
	}
	return &LOCKT4res{Status: NFS4_OK}
}

func (c *compound) locku(a *LOCKU4args) NfsResop4 {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if a.Locktype < READ_LT || a.Locktype > WRITEW_LT {
		return errResop(OP_LOCKU, NFS4ERR_INVAL)
	}
	start, end, rs := lockRange(a.Offset, a.Length)
	if r, ok := c.replay(&a.LockStateid, a.Seqid, OP_LOCKU); ok {
		return r
	}
	f, s := c.curFile()
	if s != NFS4_OK {
		return errResop(OP_LOCKU, s)
	}
	l, s := c.findState(&a.LockStateid)
	if s != NFS4_OK {
		return errResop(OP_LOCKU, s)
	}
	if l.open == nil || l.file != f.key() {
		return errResop(OP_LOCKU, NFS4ERR_BAD_STATEID)
	}
	return c.seqOp(l.owner, a.Seqid, OP_LOCKU, func() NfsResop4 {
		if rs != NFS4_OK {
			return errResop(OP_LOCKU, rs)
		}
		c.srv.Locks.Unlock(l.file, l.owner, start, end)
		l.bump()
		sid := l.wire()
		c.curSid = &sid
		return NfsResop4{Resop: OP_LOCKU, Oplocku: &LOCKU4res{Status: NFS4_OK, LockStateid: &sid}}
	})
}

func (c *compound) releaseLockowner(a *RELEASELOCKOWNER4args) *RELEASELOCKOWNER4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	cl, s := c.clientOf(a.LockOwner.Clientid)
	if s != NFS4_OK {
		return &RELEASELOCKOWNER4res{Status: s}
	}
	o, ok := cl.lockOwners[string(a.LockOwner.Owner)]
	if !ok {
		return &RELEASELOCKOWNER4res{Status: NFS4_OK}
	}
	for _, l := range o.states {
		if c.srv.Locks.Held(l.file, o) {
			return &RELEASELOCKOWNER4res{Status: NFS4ERR_LOCKS_HELD}
		}
	}
	for len(o.states) > 0 {
		st.dropState(o.states[0])
	}
	delete(cl.lockOwners, string(a.LockOwner.Owner))
	return &RELEASELOCKOWNER4res{Status: NFS4_OK}
}

func (c *compound) freeStateid(a *FREESTATEID4args) *FREESTATEID4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if g, ok := st.revoked[a.FsaStateid.Other]; ok && g.cl == c.cl {
		delete(st.revoked, g.other)
		g.cl.revokedN.Add(-1)
		return &FREESTATEID4res{FsrStatus: NFS4_OK}
	}
	if _, s := c.grantOf(&a.FsaStateid, 0); s == NFS4_OK {
		// RFC 8881 18.38.3: a delegation or layout is returned, not freed.
		return &FREESTATEID4res{FsrStatus: NFS4ERR_LOCKS_HELD}
	}
	x, s := c.findState(&a.FsaStateid)
	if s != NFS4_OK {
		return &FREESTATEID4res{FsrStatus: s}
	}
	if x.open == nil || c.srv.Locks.Held(x.file, x.owner) {
		return &FREESTATEID4res{FsrStatus: NFS4ERR_LOCKS_HELD}
	}
	st.dropState(x)
	return &FREESTATEID4res{FsrStatus: NFS4_OK}
}

func (c *compound) testStateid(a *TESTSTATEID4args) *TESTSTATEID4res {
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	codes := make([]Nfsstat4, len(a.TsStateids))
	for i := range a.TsStateids {
		sid := a.TsStateids[i]
		if sid.Other == anonOther || sid.Other == bypassOther {
			codes[i] = NFS4ERR_BAD_STATEID
			continue
		}
		_, live := st.grants[sid.Other]
		_, gone := st.revoked[sid.Other]
		if live || gone {
			_, codes[i] = c.grantOf(&sid, 0)
		} else {
			_, codes[i] = c.findState(&sid)
		}
	}
	return &TESTSTATEID4res{TsrStatus: NFS4_OK, TsrResok4: &TESTSTATEID4resok{TsrStatusCodes: codes}}
}

func (c *compound) delegreturn(a *DELEGRETURN4args) *DELEGRETURN4res {
	if !c.cur.set() {
		return &DELEGRETURN4res{Status: NFS4ERR_NOFILEHANDLE}
	}
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	g, s := c.grantOf(&a.DelegStateid, dirDeleg)
	switch {
	case s == NFS4_OK && g.key != string(c.cur.raw):
		return &DELEGRETURN4res{Status: NFS4ERR_BAD_STATEID}
	case s == NFS4_OK:
		st.dropGrant(g)
		return &DELEGRETURN4res{Status: NFS4_OK}
	case s != NFS4ERR_BAD_STATEID:
		return &DELEGRETURN4res{Status: s}
	}
	if _, s := c.findState(&a.DelegStateid); s != NFS4_OK {
		return &DELEGRETURN4res{Status: s}
	}
	// Files are never delegated: an open or lock stateid is not one.
	return &DELEGRETURN4res{Status: NFS4ERR_BAD_STATEID}
}
