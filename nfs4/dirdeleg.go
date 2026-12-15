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
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// notifyTypes are the directory notifications the server sends, those
// a change of entries makes. Other changes recall the delegation, as
// knfsd's recall-only directory delegations do for every change (Linux
// 6.19, fs/nfsd/nfs4state.c nfsd_get_dir_deleg).
var notifyTypes = Bitmap(uint32(NOTIFY4_REMOVE_ENTRY), uint32(NOTIFY4_ADD_ENTRY), uint32(NOTIFY4_RENAME_ENTRY))

// reachable reports whether the server can call client cl back. Called
// with st.mu.
func (cl *client) reachable() bool {
	for _, s := range cl.sessions {
		s.mu.Lock()
		auth := s.cbAuth
		s.mu.Unlock()
		if auth != nil && s.backConn() != nil {
			return true
		}
	}
	return false
}

// getDirDelegation implements GET_DIR_DELEGATION, RFC 8881 18.39.
func (c *compound) getDirDelegation(a *GETDIRDELEGATION4args) *GETDIRDELEGATION4res {
	unavail := &GETDIRDELEGATION4res{GddrResNonFatal4: &GETDIRDELEGATION4resNonFatal{GddrnfStatus: GDD4_UNAVAIL}}
	if c.cur.set() && c.cur.exp == nil {
		return unavail // the pseudo file system changes with the exports only
	}
	f, s := c.curFile()
	if s != NFS4_OK {
		return &GETDIRDELEGATION4res{GddrStatus: s}
	}
	at, s := f.attr()
	if s != NFS4_OK {
		return &GETDIRDELEGATION4res{GddrStatus: s}
	}
	if at.Type != vfs.TypeDirectory {
		return &GETDIRDELEGATION4res{GddrStatus: c.notDir(at.Type)}
	}
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	key := f.key()
	var g *grant
	for _, x := range st.byKey[key] {
		if x.cl == c.cl {
			g = x
		}
	}
	if g == nil {
		if st.busy(key) || !c.cl.reachable() {
			return unavail
		}
		var attrs []uint32
		for _, n := range a.GddaChildAttributes.And(c.supported(f.fs)).Bits() {
			if !writeOnly.Has(n) {
				attrs = append(attrs, n)
			}
		}
		g = &grant{kind: dirDeleg, other: st.newOther(c.cl), seq: 1, cl: c.cl, key: key, exp: f.exp,
			notify: a.GddaNotificationTypes.And(notifyTypes), childAttrs: Bitmap(attrs...)}
		st.addGrant(g)
	}
	return &GETDIRDELEGATION4res{GddrResNonFatal4: &GETDIRDELEGATION4resNonFatal{GddrnfStatus: GDD4_OK,
		GddrnfResok4: &GETDIRDELEGATION4resok{GddrStateid: g.wire(), GddrNotification: g.notify, GddrChildAttributes: g.childAttrs,
			GddrDirAttributes: Bitmap()}}}
}

// notifyOf sends the holder of g the notification of change t, RFC 8881
// 20.4. A holder that cannot be told loses the delegation: its cache
// would lie.
func (c *compound) notifyOf(g *grant, t touch) {
	var e xdr.Encoder
	switch t.typ {
	case NOTIFY4_REMOVE_ENTRY:
		_ = removedEntry(t.name).MarshalXDR(&e) // in-memory values encode
	case NOTIFY4_ADD_ENTRY:
		_ = c.addedEntry(g, t.dir, t.name).MarshalXDR(&e)
	case NOTIFY4_RENAME_ENTRY:
		_ = (&NotifyRename4{NrnOldEntry: *removedEntry(t.old), NrnNewEntry: *c.addedEntry(g, t.dir, t.name)}).MarshalXDR(&e)
	}
	op := NfsCbArgop4{Argop: OP_CB_NOTIFY, Opcbnotify: &CBNOTIFY4args{CnaStateid: g.wire(), CnaFh: NfsFh4(g.key),
		CnaChanges: []Notify4{{NotifyMask: Bitmap(uint32(t.typ)), NotifyVals: e.Bytes()}}}}
	status, err := c.srv.callback(c.ctx, g.cl, op)
	st := c.srv.st
	st.mu.Lock()
	defer st.mu.Unlock()
	switch {
	case st.grants[g.other] != g:
	case err == nil && status == NFS4_OK:
	case err == nil && status == NFS4ERR_BAD_STATEID:
		st.dropGrant(g) // returned meanwhile
	default:
		st.revokeGrant(g)
	}
}

func removedEntry(name string) *NotifyRemove4 {
	return &NotifyRemove4{NrmOldEntry: NotifyEntry4{NeFile: Component4(name)}}
}

// addedEntry describes entry name of dir with the attributes g asked
// for, none if it went meanwhile.
func (c *compound) addedEntry(g *grant, dir *file, name string) *NotifyAdd4 {
	n := &NotifyAdd4{NadNewEntry: NotifyEntry4{NeFile: Component4(name)}}
	h, _, err := dir.fs.Lookup(dir.ctx, dir.h, name)
	if err != nil {
		return n
	}
	f := exportFH(dir.exp, h)
	if at, s := c.attrOf(&f); s == NFS4_OK {
		n.NadNewEntry.NeAttrs, _ = c.attrsOf(&f, at, g.childAttrs, false)
	}
	return n
}
