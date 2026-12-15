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

// only40 are the operations NFSv4.1 removed.
func only40(op NfsOpnum4) bool {
	switch op {
	case OP_OPEN_CONFIRM, OP_RENEW, OP_SETCLIENTID, OP_SETCLIENTID_CONFIRM, OP_RELEASE_LOCKOWNER:
		return true
	}
	return false
}

// dispatch runs one operation.
func (c *compound) dispatch(a *NfsArgop4) NfsResop4 {
	op := a.Argop
	r := NfsResop4{Resop: op}
	switch {
	case c.minor > 0 && only40(op):
		return errResop(op, NFS4ERR_NOTSUPP)
	case op == OP_SEQUENCE:
		return errResop(op, NFS4ERR_SEQUENCE_POS)
	}
	switch op {
	case OP_ACCESS:
		r.Opaccess = c.access(a.Opaccess)
	case OP_CLOSE:
		return c.close(a.Opclose)
	case OP_COMMIT:
		r.Opcommit = c.commit(a.Opcommit)
	case OP_CREATE:
		r.Opcreate = c.create(a.Opcreate)
	case OP_DELEGPURGE:
		return errResop(op, NFS4ERR_NOTSUPP)
	case OP_DELEGRETURN:
		r.Opdelegreturn = c.delegreturn(a.Opdelegreturn)
	case OP_GETATTR:
		r.Opgetattr = c.getattr(a.Opgetattr)
	case OP_GETFH:
		r.Opgetfh = c.getfh()
	case OP_LINK:
		r.Oplink = c.link(a.Oplink)
	case OP_LOCK:
		return c.lock(a.Oplock)
	case OP_LOCKT:
		r.Oplockt = c.lockt(a.Oplockt)
	case OP_LOCKU:
		return c.locku(a.Oplocku)
	case OP_LOOKUP:
		r.Oplookup = &LOOKUP4res{Status: c.lookup(a.Oplookup)}
	case OP_LOOKUPP:
		r.Oplookupp = &LOOKUPP4res{Status: c.lookupp()}
	case OP_NVERIFY:
		same, st := c.verify(&a.Opnverify.ObjAttributes)
		if st == NFS4_OK && same {
			st = NFS4ERR_SAME
		}
		r.Opnverify = &NVERIFY4res{Status: st}
	case OP_OPEN:
		return c.open(a.Opopen)
	case OP_OPENATTR:
		r.Opopenattr = &OPENATTR4res{Status: c.openattr(a.Opopenattr)}
	case OP_OPEN_CONFIRM:
		return c.openConfirm(a.OpopenConfirm)
	case OP_OPEN_DOWNGRADE:
		return c.openDowngrade(a.OpopenDowngrade)
	case OP_PUTFH:
		r.Opputfh = c.putfh(a.Opputfh)
	case OP_PUTPUBFH:
		r.Opputpubfh = &PUTPUBFH4res{Status: c.putrootfh()}
	case OP_PUTROOTFH:
		r.Opputrootfh = &PUTROOTFH4res{Status: c.putrootfh()}
	case OP_READ:
		r.Opread = c.read(a.Opread)
	case OP_READDIR:
		r.Opreaddir = c.readdir(a.Opreaddir)
	case OP_READLINK:
		r.Opreadlink = c.readlink()
	case OP_REMOVE:
		r.Opremove = c.remove(a.Opremove)
	case OP_RENAME:
		r.Oprename = c.rename(a.Oprename)
	case OP_RENEW:
		r.Oprenew = c.renewOp(a.Oprenew)
	case OP_RESTOREFH:
		r.Oprestorefh = &RESTOREFH4res{Status: c.restorefh()}
	case OP_SAVEFH:
		r.Opsavefh = &SAVEFH4res{Status: c.savefh()}
	case OP_SECINFO:
		r.Opsecinfo = c.secinfo(a.Opsecinfo)
	case OP_SETATTR:
		r.Opsetattr = c.setattr(a.Opsetattr)
	case OP_SETCLIENTID:
		r.Opsetclientid = c.setclientid(a.Opsetclientid)
	case OP_SETCLIENTID_CONFIRM:
		r.OpsetclientidConfirm = c.setclientidConfirm(a.OpsetclientidConfirm)
	case OP_VERIFY:
		same, st := c.verify(&a.Opverify.ObjAttributes)
		if st == NFS4_OK && !same {
			st = NFS4ERR_NOT_SAME
		}
		r.Opverify = &VERIFY4res{Status: st}
	case OP_WRITE:
		r.Opwrite = c.write(a.Opwrite)
	case OP_RELEASE_LOCKOWNER:
		r.OpreleaseLockowner = c.releaseLockowner(a.OpreleaseLockowner)

	case OP_BACKCHANNEL_CTL:
		r.OpbackchannelCtl = c.backchannelCtl(a.OpbackchannelCtl)
	case OP_BIND_CONN_TO_SESSION:
		r.OpbindConnToSession = c.bindConn(a.OpbindConnToSession)
	case OP_EXCHANGE_ID:
		r.OpexchangeId = c.exchangeID(a.OpexchangeId)
	case OP_CREATE_SESSION:
		r.OpcreateSession = c.createSession(a.OpcreateSession)
	case OP_DESTROY_SESSION:
		r.OpdestroySession = c.destroySession(a.OpdestroySession)
	case OP_FREE_STATEID:
		r.OpfreeStateid = c.freeStateid(a.OpfreeStateid)
	case OP_SECINFO_NO_NAME:
		r.OpsecinfoNoName = c.secinfoNoName(a.OpsecinfoNoName)
	case OP_SET_SSV:
		// SSV state protection is never granted.
		return errResop(op, NFS4ERR_INVAL)
	case OP_TEST_STATEID:
		r.OptestStateid = c.testStateid(a.OptestStateid)
	case OP_DESTROY_CLIENTID:
		r.OpdestroyClientid = c.destroyClientid(a.OpdestroyClientid)
	case OP_RECLAIM_COMPLETE:
		r.OpreclaimComplete = c.reclaimComplete(a.OpreclaimComplete)
	case OP_GET_DIR_DELEGATION:
		r.OpgetDirDelegation = c.getDirDelegation(a.OpgetDirDelegation)
	case OP_LAYOUTGET:
		r.Oplayoutget = c.layoutGet(a.Oplayoutget)
	case OP_LAYOUTRETURN:
		r.Oplayoutreturn = c.layoutReturn(a.Oplayoutreturn)
	case OP_LAYOUTCOMMIT:
		r.Oplayoutcommit = c.layoutCommit(a.Oplayoutcommit)
	case OP_GETDEVICEINFO:
		r.Opgetdeviceinfo = c.getDeviceInfo(a.Opgetdeviceinfo)
	case OP_GETDEVICELIST:
		r.Opgetdevicelist = c.getDeviceList(a.Opgetdevicelist)
	case OP_LAYOUTERROR:
		r.Oplayouterror = c.layoutError(a.Oplayouterror)
	case OP_LAYOUTSTATS:
		r.Oplayoutstats = c.layoutStats(a.Oplayoutstats)

	case OP_ALLOCATE:
		r.Opallocate = &ALLOCATE4res{ArStatus: c.allocate(&a.Opallocate.AaStateid, a.Opallocate.AaOffset, a.Opallocate.AaLength, false)}
	case OP_DEALLOCATE:
		r.Opdeallocate = &DEALLOCATE4res{DrStatus: c.allocate(&a.Opdeallocate.DaStateid, a.Opdeallocate.DaOffset, a.Opdeallocate.DaLength, true)}
	case OP_COPY:
		r.Opcopy = c.copyOp(a.Opcopy)
	case OP_CLONE:
		r.Opclone = c.clone(a.Opclone)
	case OP_IO_ADVISE:
		r.OpioAdvise = c.ioAdvise(a.OpioAdvise)
	case OP_OFFLOAD_CANCEL, OP_OFFLOAD_STATUS:
		// Copies are synchronous: there is never one to act on.
		return errResop(op, NFS4ERR_BAD_STATEID)
	case OP_READ_PLUS:
		r.OpreadPlus = c.readPlus(a.OpreadPlus)
	case OP_SEEK:
		r.Opseek = c.seek(a.Opseek)
	case OP_GETXATTR:
		r.Opgetxattr = c.getxattr(a.Opgetxattr)
	case OP_SETXATTR:
		r.Opsetxattr = c.setxattr(a.Opsetxattr)
	case OP_LISTXATTRS:
		r.Oplistxattrs = c.listxattrs(a.Oplistxattrs)
	case OP_REMOVEXATTR:
		r.Opremovexattr = c.removexattr(a.Opremovexattr)
	default:
		// WANT_DELEGATION, COPY_NOTIFY and WRITE_SAME are optional and
		// unsupported.
		return errResop(op, NFS4ERR_NOTSUPP)
	}
	return r
}
