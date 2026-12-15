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

// errResop returns the result of op failing with st.
func errResop(op NfsOpnum4, st Nfsstat4) NfsResop4 {
	r := NfsResop4{Resop: op}
	switch op {
	case OP_ACCESS:
		r.Opaccess = &ACCESS4res{Status: st}
	case OP_CLOSE:
		r.Opclose = &CLOSE4res{Status: st}
	case OP_COMMIT:
		r.Opcommit = &COMMIT4res{Status: st}
	case OP_CREATE:
		r.Opcreate = &CREATE4res{Status: st}
	case OP_DELEGPURGE:
		r.Opdelegpurge = &DELEGPURGE4res{Status: st}
	case OP_DELEGRETURN:
		r.Opdelegreturn = &DELEGRETURN4res{Status: st}
	case OP_GETATTR:
		r.Opgetattr = &GETATTR4res{Status: st}
	case OP_GETFH:
		r.Opgetfh = &GETFH4res{Status: st}
	case OP_LINK:
		r.Oplink = &LINK4res{Status: st}
	case OP_LOCK:
		r.Oplock = &LOCK4res{Status: st}
	case OP_LOCKT:
		r.Oplockt = &LOCKT4res{Status: st}
	case OP_LOCKU:
		r.Oplocku = &LOCKU4res{Status: st}
	case OP_LOOKUP:
		r.Oplookup = &LOOKUP4res{Status: st}
	case OP_LOOKUPP:
		r.Oplookupp = &LOOKUPP4res{Status: st}
	case OP_NVERIFY:
		r.Opnverify = &NVERIFY4res{Status: st}
	case OP_OPEN:
		r.Opopen = &OPEN4res{Status: st}
	case OP_OPENATTR:
		r.Opopenattr = &OPENATTR4res{Status: st}
	case OP_OPEN_CONFIRM:
		r.OpopenConfirm = &OPENCONFIRM4res{Status: st}
	case OP_OPEN_DOWNGRADE:
		r.OpopenDowngrade = &OPENDOWNGRADE4res{Status: st}
	case OP_PUTFH:
		r.Opputfh = &PUTFH4res{Status: st}
	case OP_PUTPUBFH:
		r.Opputpubfh = &PUTPUBFH4res{Status: st}
	case OP_PUTROOTFH:
		r.Opputrootfh = &PUTROOTFH4res{Status: st}
	case OP_READ:
		r.Opread = &READ4res{Status: st}
	case OP_READDIR:
		r.Opreaddir = &READDIR4res{Status: st}
	case OP_READLINK:
		r.Opreadlink = &READLINK4res{Status: st}
	case OP_REMOVE:
		r.Opremove = &REMOVE4res{Status: st}
	case OP_RENAME:
		r.Oprename = &RENAME4res{Status: st}
	case OP_RENEW:
		r.Oprenew = &RENEW4res{Status: st}
	case OP_RESTOREFH:
		r.Oprestorefh = &RESTOREFH4res{Status: st}
	case OP_SAVEFH:
		r.Opsavefh = &SAVEFH4res{Status: st}
	case OP_SECINFO:
		r.Opsecinfo = &SECINFO4res{Status: st}
	case OP_SETATTR:
		r.Opsetattr = &SETATTR4res{Status: st}
	case OP_SETCLIENTID:
		r.Opsetclientid = &SETCLIENTID4res{Status: st}
	case OP_SETCLIENTID_CONFIRM:
		r.OpsetclientidConfirm = &SETCLIENTIDCONFIRM4res{Status: st}
	case OP_VERIFY:
		r.Opverify = &VERIFY4res{Status: st}
	case OP_WRITE:
		r.Opwrite = &WRITE4res{Status: st}
	case OP_RELEASE_LOCKOWNER:
		r.OpreleaseLockowner = &RELEASELOCKOWNER4res{Status: st}
	case OP_BACKCHANNEL_CTL:
		r.OpbackchannelCtl = &BACKCHANNELCTL4res{BcrStatus: st}
	case OP_BIND_CONN_TO_SESSION:
		r.OpbindConnToSession = &BINDCONNTOSESSION4res{BctsrStatus: st}
	case OP_EXCHANGE_ID:
		r.OpexchangeId = &EXCHANGEID4res{EirStatus: st}
	case OP_CREATE_SESSION:
		r.OpcreateSession = &CREATESESSION4res{CsrStatus: st}
	case OP_DESTROY_SESSION:
		r.OpdestroySession = &DESTROYSESSION4res{DsrStatus: st}
	case OP_FREE_STATEID:
		r.OpfreeStateid = &FREESTATEID4res{FsrStatus: st}
	case OP_GET_DIR_DELEGATION:
		r.OpgetDirDelegation = &GETDIRDELEGATION4res{GddrStatus: st}
	case OP_GETDEVICEINFO:
		r.Opgetdeviceinfo = &GETDEVICEINFO4res{GdirStatus: st}
	case OP_GETDEVICELIST:
		r.Opgetdevicelist = &GETDEVICELIST4res{GdlrStatus: st}
	case OP_LAYOUTCOMMIT:
		r.Oplayoutcommit = &LAYOUTCOMMIT4res{LocrStatus: st}
	case OP_LAYOUTGET:
		r.Oplayoutget = &LAYOUTGET4res{LogrStatus: st}
	case OP_LAYOUTRETURN:
		r.Oplayoutreturn = &LAYOUTRETURN4res{LorrStatus: st}
	case OP_SECINFO_NO_NAME:
		r.OpsecinfoNoName = &SECINFONONAME4res{Status: st}
	case OP_SEQUENCE:
		r.Opsequence = &SEQUENCE4res{SrStatus: st}
	case OP_SET_SSV:
		r.OpsetSsv = &SETSSV4res{SsrStatus: st}
	case OP_TEST_STATEID:
		r.OptestStateid = &TESTSTATEID4res{TsrStatus: st}
	case OP_WANT_DELEGATION:
		r.OpwantDelegation = &WANTDELEGATION4res{WdrStatus: st}
	case OP_DESTROY_CLIENTID:
		r.OpdestroyClientid = &DESTROYCLIENTID4res{DcrStatus: st}
	case OP_RECLAIM_COMPLETE:
		r.OpreclaimComplete = &RECLAIMCOMPLETE4res{RcrStatus: st}
	case OP_ALLOCATE:
		r.Opallocate = &ALLOCATE4res{ArStatus: st}
	case OP_COPY:
		r.Opcopy = &COPY4res{CrStatus: st}
	case OP_COPY_NOTIFY:
		r.OpcopyNotify = &COPYNOTIFY4res{CnrStatus: st}
	case OP_DEALLOCATE:
		r.Opdeallocate = &DEALLOCATE4res{DrStatus: st}
	case OP_IO_ADVISE:
		r.OpioAdvise = &IOADVISE4res{IorStatus: st}
	case OP_LAYOUTERROR:
		r.Oplayouterror = &LAYOUTERROR4res{LerStatus: st}
	case OP_LAYOUTSTATS:
		r.Oplayoutstats = &LAYOUTSTATS4res{LsrStatus: st}
	case OP_OFFLOAD_CANCEL:
		r.OpoffloadCancel = &OFFLOADCANCEL4res{OcrStatus: st}
	case OP_OFFLOAD_STATUS:
		r.OpoffloadStatus = &OFFLOADSTATUS4res{OsrStatus: st}
	case OP_READ_PLUS:
		r.OpreadPlus = &READPLUS4res{RpStatus: st}
	case OP_SEEK:
		r.Opseek = &SEEK4res{SaStatus: st}
	case OP_WRITE_SAME:
		r.OpwriteSame = &WRITESAME4res{WsrStatus: st}
	case OP_CLONE:
		r.Opclone = &CLONE4res{ClStatus: st}
	case OP_GETXATTR:
		r.Opgetxattr = &GETXATTR4res{GxrStatus: st}
	case OP_SETXATTR:
		r.Opsetxattr = &SETXATTR4res{SxrStatus: st}
	case OP_LISTXATTRS:
		r.Oplistxattrs = &LISTXATTRS4res{LxrStatus: st}
	case OP_REMOVEXATTR:
		r.Opremovexattr = &REMOVEXATTR4res{RxrStatus: st}
	default:
		r.Resop = OP_ILLEGAL
		r.Opillegal = &ILLEGAL4res{Status: st}
	}
	return r
}

// status returns the status of a result.
func (r *NfsResop4) status() Nfsstat4 {
	switch r.Resop {
	case OP_ACCESS:
		if r.Opaccess != nil {
			return Nfsstat4(r.Opaccess.Status)
		}
	case OP_CLOSE:
		if r.Opclose != nil {
			return Nfsstat4(r.Opclose.Status)
		}
	case OP_COMMIT:
		if r.Opcommit != nil {
			return Nfsstat4(r.Opcommit.Status)
		}
	case OP_CREATE:
		if r.Opcreate != nil {
			return Nfsstat4(r.Opcreate.Status)
		}
	case OP_DELEGPURGE:
		if r.Opdelegpurge != nil {
			return Nfsstat4(r.Opdelegpurge.Status)
		}
	case OP_DELEGRETURN:
		if r.Opdelegreturn != nil {
			return Nfsstat4(r.Opdelegreturn.Status)
		}
	case OP_GETATTR:
		if r.Opgetattr != nil {
			return Nfsstat4(r.Opgetattr.Status)
		}
	case OP_GETFH:
		if r.Opgetfh != nil {
			return Nfsstat4(r.Opgetfh.Status)
		}
	case OP_LINK:
		if r.Oplink != nil {
			return Nfsstat4(r.Oplink.Status)
		}
	case OP_LOCK:
		if r.Oplock != nil {
			return Nfsstat4(r.Oplock.Status)
		}
	case OP_LOCKT:
		if r.Oplockt != nil {
			return Nfsstat4(r.Oplockt.Status)
		}
	case OP_LOCKU:
		if r.Oplocku != nil {
			return Nfsstat4(r.Oplocku.Status)
		}
	case OP_LOOKUP:
		if r.Oplookup != nil {
			return Nfsstat4(r.Oplookup.Status)
		}
	case OP_LOOKUPP:
		if r.Oplookupp != nil {
			return Nfsstat4(r.Oplookupp.Status)
		}
	case OP_NVERIFY:
		if r.Opnverify != nil {
			return Nfsstat4(r.Opnverify.Status)
		}
	case OP_OPEN:
		if r.Opopen != nil {
			return Nfsstat4(r.Opopen.Status)
		}
	case OP_OPENATTR:
		if r.Opopenattr != nil {
			return Nfsstat4(r.Opopenattr.Status)
		}
	case OP_OPEN_CONFIRM:
		if r.OpopenConfirm != nil {
			return Nfsstat4(r.OpopenConfirm.Status)
		}
	case OP_OPEN_DOWNGRADE:
		if r.OpopenDowngrade != nil {
			return Nfsstat4(r.OpopenDowngrade.Status)
		}
	case OP_PUTFH:
		if r.Opputfh != nil {
			return Nfsstat4(r.Opputfh.Status)
		}
	case OP_PUTPUBFH:
		if r.Opputpubfh != nil {
			return Nfsstat4(r.Opputpubfh.Status)
		}
	case OP_PUTROOTFH:
		if r.Opputrootfh != nil {
			return Nfsstat4(r.Opputrootfh.Status)
		}
	case OP_READ:
		if r.Opread != nil {
			return Nfsstat4(r.Opread.Status)
		}
	case OP_READDIR:
		if r.Opreaddir != nil {
			return Nfsstat4(r.Opreaddir.Status)
		}
	case OP_READLINK:
		if r.Opreadlink != nil {
			return Nfsstat4(r.Opreadlink.Status)
		}
	case OP_REMOVE:
		if r.Opremove != nil {
			return Nfsstat4(r.Opremove.Status)
		}
	case OP_RENAME:
		if r.Oprename != nil {
			return Nfsstat4(r.Oprename.Status)
		}
	case OP_RENEW:
		if r.Oprenew != nil {
			return Nfsstat4(r.Oprenew.Status)
		}
	case OP_RESTOREFH:
		if r.Oprestorefh != nil {
			return Nfsstat4(r.Oprestorefh.Status)
		}
	case OP_SAVEFH:
		if r.Opsavefh != nil {
			return Nfsstat4(r.Opsavefh.Status)
		}
	case OP_SECINFO:
		if r.Opsecinfo != nil {
			return Nfsstat4(r.Opsecinfo.Status)
		}
	case OP_SETATTR:
		if r.Opsetattr != nil {
			return Nfsstat4(r.Opsetattr.Status)
		}
	case OP_SETCLIENTID:
		if r.Opsetclientid != nil {
			return Nfsstat4(r.Opsetclientid.Status)
		}
	case OP_SETCLIENTID_CONFIRM:
		if r.OpsetclientidConfirm != nil {
			return Nfsstat4(r.OpsetclientidConfirm.Status)
		}
	case OP_VERIFY:
		if r.Opverify != nil {
			return Nfsstat4(r.Opverify.Status)
		}
	case OP_WRITE:
		if r.Opwrite != nil {
			return Nfsstat4(r.Opwrite.Status)
		}
	case OP_RELEASE_LOCKOWNER:
		if r.OpreleaseLockowner != nil {
			return Nfsstat4(r.OpreleaseLockowner.Status)
		}
	case OP_BACKCHANNEL_CTL:
		if r.OpbackchannelCtl != nil {
			return Nfsstat4(r.OpbackchannelCtl.BcrStatus)
		}
	case OP_BIND_CONN_TO_SESSION:
		if r.OpbindConnToSession != nil {
			return Nfsstat4(r.OpbindConnToSession.BctsrStatus)
		}
	case OP_EXCHANGE_ID:
		if r.OpexchangeId != nil {
			return Nfsstat4(r.OpexchangeId.EirStatus)
		}
	case OP_CREATE_SESSION:
		if r.OpcreateSession != nil {
			return Nfsstat4(r.OpcreateSession.CsrStatus)
		}
	case OP_DESTROY_SESSION:
		if r.OpdestroySession != nil {
			return Nfsstat4(r.OpdestroySession.DsrStatus)
		}
	case OP_FREE_STATEID:
		if r.OpfreeStateid != nil {
			return Nfsstat4(r.OpfreeStateid.FsrStatus)
		}
	case OP_GET_DIR_DELEGATION:
		if r.OpgetDirDelegation != nil {
			return Nfsstat4(r.OpgetDirDelegation.GddrStatus)
		}
	case OP_GETDEVICEINFO:
		if r.Opgetdeviceinfo != nil {
			return Nfsstat4(r.Opgetdeviceinfo.GdirStatus)
		}
	case OP_GETDEVICELIST:
		if r.Opgetdevicelist != nil {
			return Nfsstat4(r.Opgetdevicelist.GdlrStatus)
		}
	case OP_LAYOUTCOMMIT:
		if r.Oplayoutcommit != nil {
			return Nfsstat4(r.Oplayoutcommit.LocrStatus)
		}
	case OP_LAYOUTGET:
		if r.Oplayoutget != nil {
			return Nfsstat4(r.Oplayoutget.LogrStatus)
		}
	case OP_LAYOUTRETURN:
		if r.Oplayoutreturn != nil {
			return Nfsstat4(r.Oplayoutreturn.LorrStatus)
		}
	case OP_SECINFO_NO_NAME:
		if r.OpsecinfoNoName != nil {
			return Nfsstat4(r.OpsecinfoNoName.Status)
		}
	case OP_SEQUENCE:
		if r.Opsequence != nil {
			return Nfsstat4(r.Opsequence.SrStatus)
		}
	case OP_SET_SSV:
		if r.OpsetSsv != nil {
			return Nfsstat4(r.OpsetSsv.SsrStatus)
		}
	case OP_TEST_STATEID:
		if r.OptestStateid != nil {
			return Nfsstat4(r.OptestStateid.TsrStatus)
		}
	case OP_WANT_DELEGATION:
		if r.OpwantDelegation != nil {
			return Nfsstat4(r.OpwantDelegation.WdrStatus)
		}
	case OP_DESTROY_CLIENTID:
		if r.OpdestroyClientid != nil {
			return Nfsstat4(r.OpdestroyClientid.DcrStatus)
		}
	case OP_RECLAIM_COMPLETE:
		if r.OpreclaimComplete != nil {
			return Nfsstat4(r.OpreclaimComplete.RcrStatus)
		}
	case OP_ALLOCATE:
		if r.Opallocate != nil {
			return Nfsstat4(r.Opallocate.ArStatus)
		}
	case OP_COPY:
		if r.Opcopy != nil {
			return Nfsstat4(r.Opcopy.CrStatus)
		}
	case OP_COPY_NOTIFY:
		if r.OpcopyNotify != nil {
			return Nfsstat4(r.OpcopyNotify.CnrStatus)
		}
	case OP_DEALLOCATE:
		if r.Opdeallocate != nil {
			return Nfsstat4(r.Opdeallocate.DrStatus)
		}
	case OP_IO_ADVISE:
		if r.OpioAdvise != nil {
			return Nfsstat4(r.OpioAdvise.IorStatus)
		}
	case OP_LAYOUTERROR:
		if r.Oplayouterror != nil {
			return Nfsstat4(r.Oplayouterror.LerStatus)
		}
	case OP_LAYOUTSTATS:
		if r.Oplayoutstats != nil {
			return Nfsstat4(r.Oplayoutstats.LsrStatus)
		}
	case OP_OFFLOAD_CANCEL:
		if r.OpoffloadCancel != nil {
			return Nfsstat4(r.OpoffloadCancel.OcrStatus)
		}
	case OP_OFFLOAD_STATUS:
		if r.OpoffloadStatus != nil {
			return Nfsstat4(r.OpoffloadStatus.OsrStatus)
		}
	case OP_READ_PLUS:
		if r.OpreadPlus != nil {
			return Nfsstat4(r.OpreadPlus.RpStatus)
		}
	case OP_SEEK:
		if r.Opseek != nil {
			return Nfsstat4(r.Opseek.SaStatus)
		}
	case OP_WRITE_SAME:
		if r.OpwriteSame != nil {
			return Nfsstat4(r.OpwriteSame.WsrStatus)
		}
	case OP_CLONE:
		if r.Opclone != nil {
			return Nfsstat4(r.Opclone.ClStatus)
		}
	case OP_GETXATTR:
		if r.Opgetxattr != nil {
			return Nfsstat4(r.Opgetxattr.GxrStatus)
		}
	case OP_SETXATTR:
		if r.Opsetxattr != nil {
			return Nfsstat4(r.Opsetxattr.SxrStatus)
		}
	case OP_LISTXATTRS:
		if r.Oplistxattrs != nil {
			return Nfsstat4(r.Oplistxattrs.LxrStatus)
		}
	case OP_REMOVEXATTR:
		if r.Opremovexattr != nil {
			return Nfsstat4(r.Opremovexattr.RxrStatus)
		}
	case OP_ILLEGAL:
		if r.Opillegal != nil {
			return Nfsstat4(r.Opillegal.Status)
		}
	}
	return NFS4ERR_SERVERFAULT
}
