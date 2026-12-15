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

	"github.com/PlakarKorp/go-nfs/vfs"
)

// openattr implements OPENATTR, RFC 8881 18.17: the current file becomes
// the named attribute directory of the file. Looking it up takes
// ACE4_READ_NAMED_ATTRS, making it ACE4_WRITE_NAMED_ATTRS (5.3).
func (c *compound) openattr(a *OPENATTR4args) Nfsstat4 {
	if !c.cur.set() {
		return NFS4ERR_NOFILEHANDLE
	}
	if c.cur.exp == nil {
		return NFS4ERR_NOTSUPP
	}
	f, st := c.curFile()
	if st != NFS4_OK {
		return st
	}
	na, ok := f.fs.(vfs.NamedAttrs)
	if !ok {
		return NFS4ERR_NOTSUPP
	}
	at, st := f.attr()
	if st != NFS4_OK {
		return st
	}
	if at.Type == vfs.TypeAttrDir || at.Type == vfs.TypeNamedAttr {
		// Named attributes have none.
		return c.wrongType(vfs.TypeNamedAttr)
	}
	if !vfs.Access(f.cred, at, vfs.ACEReadNamedAttrs) {
		return NFS4ERR_ACCESS
	}
	h, err := na.AttrDir(f.ctx, f.h, false)
	if errors.Is(err, syscall.ENOENT) && a.Createdir {
		switch {
		case f.exp.ReadOnly:
			return NFS4ERR_ROFS
		case !vfs.Access(f.cred, at, vfs.ACEWriteNamedAttrs):
			return NFS4ERR_ACCESS
		}
		h, err = na.AttrDir(f.ctx, f.h, true)
	}
	if err != nil {
		return statusOf(err)
	}
	c.cur, c.curSid = exportFH(f.exp, h), nil
	return NFS4_OK
}

// hasNamedAttrs reports whether a file has a named attribute directory
// that is not empty, the named_attr attribute.
func (c *compound) hasNamedAttrs(fs vfs.FS, h vfs.Handle, a *vfs.Attr) bool {
	na, ok := fs.(vfs.NamedAttrs)
	if !ok || a.Type == vfs.TypeAttrDir || a.Type == vfs.TypeNamedAttr {
		return false
	}
	ad, err := na.AttrDir(c.ctx, h, false)
	if err != nil {
		return false
	}
	ents, _, _, err := fs.ReadDir(c.ctx, ad, 0, [8]byte{}, 1)
	return err == nil && len(ents) > 0
}
