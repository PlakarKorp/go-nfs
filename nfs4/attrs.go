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
	"strconv"
	"strings"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// IDMapper maps user and group ids to and from owner strings.
type IDMapper interface {
	User(uid uint32) string
	Group(gid uint32) string
	UID(name string) (uint32, bool)
	GID(name string) (uint32, bool)
}

// numericIDs maps ids to their decimal form, as Linux does for AUTH_SYS.
type numericIDs struct{}

func (numericIDs) User(uid uint32) string { return strconv.FormatUint(uint64(uid), 10) }
func (numericIDs) Group(gid uint32) string {
	return strconv.FormatUint(uint64(gid), 10)
}
func (numericIDs) UID(name string) (uint32, bool) { return parseID(name) }
func (numericIDs) GID(name string) (uint32, bool) { return parseID(name) }

// parseID parses "1000" or "1000@domain".
func parseID(s string) (uint32, bool) {
	s, _, _ = strings.Cut(s, "@")
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil
}

func (srv *Server) idmap() IDMapper {
	if srv.IDMap != nil {
		return srv.IDMap
	}
	return numericIDs{}
}

// attrsOf40 are the attributes served to 4.0 clients; 4.1 adds
// suppattr_exclcreat and mode_set_masked, 4.2 clone_blksize,
// change_attr_type and xattr_support.
var attrsOf40 = []uint32{
	FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE, FATTR4_FH_EXPIRE_TYPE, FATTR4_CHANGE,
	FATTR4_SIZE, FATTR4_LINK_SUPPORT, FATTR4_SYMLINK_SUPPORT, FATTR4_NAMED_ATTR,
	FATTR4_FSID, FATTR4_UNIQUE_HANDLES, FATTR4_LEASE_TIME, FATTR4_RDATTR_ERROR,
	FATTR4_FILEHANDLE, FATTR4_ACLSUPPORT, FATTR4_CANSETTIME,
	FATTR4_CASE_INSENSITIVE, FATTR4_CASE_PRESERVING, FATTR4_CHOWN_RESTRICTED,
	FATTR4_FILEID, FATTR4_FILES_AVAIL, FATTR4_FILES_FREE, FATTR4_FILES_TOTAL,
	FATTR4_FS_LOCATIONS, FATTR4_HOMOGENEOUS, FATTR4_MAXFILESIZE, FATTR4_MAXLINK,
	FATTR4_MAXNAME, FATTR4_MAXREAD, FATTR4_MAXWRITE, FATTR4_MODE, FATTR4_NO_TRUNC,
	FATTR4_NUMLINKS, FATTR4_OWNER, FATTR4_OWNER_GROUP, FATTR4_RAWDEV,
	FATTR4_SPACE_AVAIL, FATTR4_SPACE_FREE, FATTR4_SPACE_TOTAL, FATTR4_SPACE_USED,
	FATTR4_TIME_ACCESS, FATTR4_TIME_ACCESS_SET, FATTR4_TIME_DELTA,
	FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY, FATTR4_TIME_MODIFY_SET,
	FATTR4_MOUNTED_ON_FILEID,
}

// supported returns the attributes served for a file system.
func (c *compound) supported(fs vfs.FS) Bitmap4 {
	bits := append([]uint32(nil), attrsOf40...)
	_, acls := fs.(vfs.ACLs)
	if acls {
		bits = append(bits, FATTR4_ACL)
	}
	if c.minor >= 1 {
		bits = append(bits, FATTR4_SUPPATTR_EXCLCREAT, FATTR4_MODE_SET_MASKED, FATTR4_FS_LOCATIONS_INFO,
			FATTR4_FS_LAYOUT_TYPES, FATTR4_LAYOUT_BLKSIZE)
		if acls {
			bits = append(bits, FATTR4_DACL)
		}
	}
	if c.minor >= 2 {
		bits = append(bits, FATTR4_CHANGE_ATTR_TYPE)
		if _, ok := fs.(vfs.Cloner); ok {
			bits = append(bits, FATTR4_CLONE_BLKSIZE)
		}
		if _, ok := fs.(vfs.Xattrs); ok {
			bits = append(bits, FATTR4_XATTR_SUPPORT)
		}
	}
	return Bitmap(bits...)
}

// settable are the attributes SETATTR and create accept.
var settable = Bitmap(FATTR4_SIZE, FATTR4_MODE, FATTR4_OWNER, FATTR4_OWNER_GROUP,
	FATTR4_TIME_ACCESS_SET, FATTR4_TIME_MODIFY_SET, FATTR4_ACL, FATTR4_MODE_SET_MASKED, FATTR4_DACL)

// writeOnly are the attributes GETATTR, READDIR and VERIFY refuse.
var writeOnly = Bitmap(FATTR4_TIME_ACCESS_SET, FATTR4_TIME_MODIFY_SET, FATTR4_MODE_SET_MASKED)

// exclcreat are the attributes EXCLUSIVE4_1 sets with the verifier.
var exclcreat = Bitmap(FATTR4_SIZE, FATTR4_MODE, FATTR4_OWNER, FATTR4_OWNER_GROUP,
	FATTR4_TIME_ACCESS_SET, FATTR4_ACL, FATTR4_MODE_SET_MASKED)

func nfstime(t time.Time) Nfstime4 {
	if t.IsZero() {
		return Nfstime4{}
	}
	return Nfstime4{Seconds: Int64T(t.Unix()), Nseconds: Uint32T(t.Nanosecond())}
}

// Time returns the time of t.
func (t Nfstime4) Time() time.Time { return time.Unix(int64(t.Seconds), int64(t.Nseconds)) }

func ftype(t vfs.Type) NfsFtype4 {
	switch t {
	case vfs.TypeDirectory:
		return NF4DIR
	case vfs.TypeBlock:
		return NF4BLK
	case vfs.TypeChar:
		return NF4CHR
	case vfs.TypeSymlink:
		return NF4LNK
	case vfs.TypeSocket:
		return NF4SOCK
	case vfs.TypeFIFO:
		return NF4FIFO
	case vfs.TypeAttrDir:
		return NF4ATTRDIR
	case vfs.TypeNamedAttr:
		return NF4NAMEDATTR
	}
	return NF4REG
}

// change returns the change attribute of a.
func change(a *vfs.Attr) Changeid4 {
	if a.Change != 0 {
		return Changeid4(a.Change)
	}
	return Changeid4(a.Ctime.UnixNano())
}

// absentAttrs are the attributes of an absent file system, RFC 8881
// 11.4.1, those knfsd returns for a refer= export.
var absentAttrs = Bitmap(FATTR4_FSID, FATTR4_RDATTR_ERROR, FATTR4_FS_LOCATIONS,
	FATTR4_MOUNTED_ON_FILEID, FATTR4_FS_LOCATIONS_INFO)

// attrsOf returns the attributes want of file f with attributes a. In a
// READDIR entry, rdattr_error also lets a referral answer what it can.
func (c *compound) attrsOf(f *fh, a *vfs.Attr, want Bitmap4, readdir bool) (Fattr4, Nfsstat4) {
	var fs vfs.FS
	if f.exp != nil {
		fs = f.exp.FS
	}
	sup := Bitmap(attrsOf40...)
	if fs != nil {
		sup = c.supported(fs)
	}
	want = want.And(sup)
	rdattr := Nfsstat4(NFS4_OK)
	if refers(f) {
		// As knfsd's fattr_handle_absent_fs: other attributes make it
		// NFS4ERR_MOVED, reported in rdattr_error when the client asked
		// where the file system went.
		keep := want.And(absentAttrs)
		if len(keep.Bits()) != len(want.Bits()) {
			if !want.Has(FATTR4_FS_LOCATIONS) && !want.Has(FATTR4_FS_LOCATIONS_INFO) &&
				!(readdir && want.Has(FATTR4_RDATTR_ERROR)) {
				return Fattr4{}, NFS4ERR_MOVED
			}
			rdattr = NFS4ERR_MOVED
		}
		want = keep
	}
	out := Attrs{}
	var sfs *vfs.StatFS
	statfs := func() *vfs.StatFS {
		if sfs != nil {
			return sfs
		}
		sfs = &vfs.StatFS{}
		if fs != nil {
			ctx := c.ctx
			if fl, st := c.file(f); st == NFS4_OK {
				ctx = fl.ctx
			}
			if s, err := fs.StatFS(ctx, f.h); err == nil {
				sfs = s
			}
		}
		return sfs
	}
	ids := c.srv.idmap()
	for _, n := range want.Bits() {
		switch n {
		case FATTR4_SUPPORTED_ATTRS:
			Set(out, n, Fattr4SupportedAttrs(sup))
		case FATTR4_TYPE:
			Set(out, n, Fattr4Type(ftype(a.Type)))
		case FATTR4_FH_EXPIRE_TYPE:
			Set(out, n, Fattr4FhExpireType(FH4_PERSISTENT))
		case FATTR4_CHANGE:
			Set(out, n, Fattr4Change(change(a)))
		case FATTR4_SIZE:
			Set(out, n, Fattr4Size(a.Size))
		case FATTR4_LINK_SUPPORT, FATTR4_SYMLINK_SUPPORT, FATTR4_UNIQUE_HANDLES,
			FATTR4_CANSETTIME, FATTR4_CASE_PRESERVING, FATTR4_CHOWN_RESTRICTED,
			FATTR4_HOMOGENEOUS, FATTR4_NO_TRUNC:
			out[n] = boolAttr(n, true)
		case FATTR4_CASE_INSENSITIVE:
			out[n] = boolAttr(n, false)
		case FATTR4_NAMED_ATTR:
			out[n] = boolAttr(n, c.hasNamedAttrs(fs, f.h, a))
		case FATTR4_FSID:
			if f.exp == nil {
				Set(out, n, Fattr4Fsid{})
			} else {
				Set(out, n, Fattr4Fsid{Major: Uint64T(f.exp.ID()), Minor: Uint64T(a.FSID)})
			}
		case FATTR4_LEASE_TIME:
			Set(out, n, Fattr4LeaseTime(c.srv.Lease/time.Second))
		case FATTR4_RDATTR_ERROR:
			Set(out, n, Fattr4RdattrError(rdattr))
		case FATTR4_FILEHANDLE:
			Set(out, n, Fattr4Filehandle(f.raw))
		case FATTR4_ACL, FATTR4_DACL:
			acl, err := fs.(vfs.ACLs).GetACL(c.ctx, f.h)
			if err != nil {
				return Fattr4{}, statusOf(err)
			}
			if acl == nil {
				// knfsd too shows the mode of a file without an ACL.
				acl = vfs.ModeACL(a.Mode, isDir(a.Type))
			}
			if n == FATTR4_ACL {
				Set(out, n, Fattr4Acl(aclToWire(acl, ids)))
			} else {
				Set(out, n, Fattr4Dacl{Na41Aces: aclToWire(acl, ids)})
			}
		case FATTR4_ACLSUPPORT:
			v := Fattr4Aclsupport(0)
			if _, ok := fs.(vfs.ACLs); ok {
				v = ACL4_SUPPORT_ALLOW_ACL | ACL4_SUPPORT_DENY_ACL
			}
			Set(out, n, v)
		case FATTR4_FILEID:
			Set(out, n, Fattr4Fileid(a.FileID))
		case FATTR4_FILES_AVAIL:
			Set(out, n, Fattr4FilesAvail(statfs().AvailFiles))
		case FATTR4_FILES_FREE:
			Set(out, n, Fattr4FilesFree(statfs().FreeFiles))
		case FATTR4_FILES_TOTAL:
			Set(out, n, Fattr4FilesTotal(statfs().TotalFiles))
		case FATTR4_FS_LOCATIONS:
			root := f.path
			if f.exp != nil {
				root = f.exp.Path
			}
			v := Fattr4FsLocations{FsRoot: pathname(root)}
			for _, l := range refer(f) {
				v.Locations = append(v.Locations, FsLocation4{Server: []Utf8strCis{Utf8strCis(l.Server)}, Rootpath: pathname(l.Path)})
			}
			Set(out, n, v)
		case FATTR4_FS_LOCATIONS_INFO:
			root := f.path
			if f.exp != nil {
				root = f.exp.Path
			}
			v := Fattr4FsLocationsInfo{FliFsRoot: pathname(root)}
			for _, l := range refer(f) {
				// A currency of -1 is unknown, RFC 8881 11.17.2.
				srv := FsLocationsServer4{FlsCurrency: -1, FlsServer: Utf8strCis(l.Server)}
				v.FliItems = append(v.FliItems, FsLocationsItem4{FliEntries: []FsLocationsServer4{srv}, FliRootpath: pathname(l.Path)})
			}
			Set(out, n, v)
		case FATTR4_MAXFILESIZE:
			Set(out, n, Fattr4Maxfilesize(MaxFileLen))
		case FATTR4_MAXLINK:
			Set(out, n, Fattr4Maxlink(MaxLink))
		case FATTR4_MAXNAME:
			Set(out, n, Fattr4Maxname(MaxName))
		case FATTR4_MAXREAD:
			Set(out, n, Fattr4Maxread(MaxIO))
		case FATTR4_MAXWRITE:
			Set(out, n, Fattr4Maxwrite(MaxIO))
		case FATTR4_MODE:
			Set(out, n, Fattr4Mode(a.Mode&0o7777))
		case FATTR4_NUMLINKS:
			Set(out, n, Fattr4Numlinks(a.Nlink))
		case FATTR4_OWNER:
			Set(out, n, Fattr4Owner(ids.User(a.UID)))
		case FATTR4_OWNER_GROUP:
			Set(out, n, Fattr4OwnerGroup(ids.Group(a.GID)))
		case FATTR4_RAWDEV:
			Set(out, n, Fattr4Rawdev{Specdata1: Uint32T(a.Major), Specdata2: Uint32T(a.Minor)})
		case FATTR4_SPACE_AVAIL:
			Set(out, n, Fattr4SpaceAvail(statfs().AvailBytes))
		case FATTR4_SPACE_FREE:
			Set(out, n, Fattr4SpaceFree(statfs().FreeBytes))
		case FATTR4_SPACE_TOTAL:
			Set(out, n, Fattr4SpaceTotal(statfs().TotalBytes))
		case FATTR4_SPACE_USED:
			Set(out, n, Fattr4SpaceUsed(a.Used))
		case FATTR4_TIME_ACCESS:
			Set(out, n, Fattr4TimeAccess(nfstime(a.Atime)))
		case FATTR4_TIME_DELTA:
			Set(out, n, Fattr4TimeDelta{Nseconds: 1})
		case FATTR4_TIME_METADATA:
			Set(out, n, Fattr4TimeMetadata(nfstime(a.Ctime)))
		case FATTR4_TIME_MODIFY:
			Set(out, n, Fattr4TimeModify(nfstime(a.Mtime)))
		case FATTR4_MOUNTED_ON_FILEID:
			id := a.FileID
			if isExportRoot(f) && f.exp.Path != "/" {
				id = mountedOn(f.exp)
			}
			Set(out, n, Fattr4MountedOnFileid(id))
		case FATTR4_SUPPATTR_EXCLCREAT:
			Set(out, n, Fattr4SuppattrExclcreat(exclcreat.And(sup)))
		case FATTR4_CHANGE_ATTR_TYPE:
			Set(out, n, Fattr4ChangeAttrType(NFS4_CHANGE_TYPE_IS_MONOTONIC_INCR))
		case FATTR4_CLONE_BLKSIZE:
			Set(out, n, Fattr4CloneBlksize(1))
		case FATTR4_XATTR_SUPPORT:
			Set(out, n, Fattr4XattrSupport(true))
		case FATTR4_FS_LAYOUT_TYPES:
			Set(out, n, layoutTypes(f.exp))
		case FATTR4_LAYOUT_BLKSIZE:
			Set(out, n, Fattr4LayoutBlksize(layoutBlksize(c.ctx, f.exp)))
		}
	}
	v, err := out.Encode()
	if err != nil {
		return Fattr4{}, NFS4ERR_SERVERFAULT
	}
	return v, NFS4_OK
}

func boolAttr(n uint32, v bool) any {
	switch n {
	case FATTR4_LINK_SUPPORT:
		x := Fattr4LinkSupport(v)
		return &x
	case FATTR4_SYMLINK_SUPPORT:
		x := Fattr4SymlinkSupport(v)
		return &x
	case FATTR4_UNIQUE_HANDLES:
		x := Fattr4UniqueHandles(v)
		return &x
	case FATTR4_CANSETTIME:
		x := Fattr4Cansettime(v)
		return &x
	case FATTR4_CASE_PRESERVING:
		x := Fattr4CasePreserving(v)
		return &x
	case FATTR4_CHOWN_RESTRICTED:
		x := Fattr4ChownRestricted(v)
		return &x
	case FATTR4_HOMOGENEOUS:
		x := Fattr4Homogeneous(v)
		return &x
	case FATTR4_NO_TRUNC:
		x := Fattr4NoTrunc(v)
		return &x
	case FATTR4_NAMED_ATTR:
		x := Fattr4NamedAttr(v)
		return &x
	}
	x := Fattr4CaseInsensitive(v)
	return &x
}

func pathname(p string) Pathname4 {
	var out Pathname4
	for _, c := range strings.Split(strings.Trim(p, "/"), "/") {
		if c != "" {
			out = append(out, Component4(c))
		}
	}
	return out
}

func specialWho(who string) bool {
	return who == vfs.WhoOwner || who == vfs.WhoGroup || who == vfs.WhoEveryone
}

// aclToWire names the ids of a stored ACL.
func aclToWire(acl []vfs.ACE, ids IDMapper) []Nfsace4 {
	out := make([]Nfsace4, len(acl))
	for i, a := range acl {
		who := a.Who
		if id, err := strconv.ParseUint(who, 10, 32); err == nil && !specialWho(who) {
			if a.Flags&ACE4_IDENTIFIER_GROUP != 0 {
				who = ids.Group(uint32(id))
			} else {
				who = ids.User(uint32(id))
			}
		}
		out[i] = Nfsace4{Type: Acetype4(a.Type), Flag: Aceflag4(a.Flags), AccessMask: Acemask4(a.AccessMask), Who: Utf8strMixed(who)}
	}
	return out
}

// aceFlags are the flags an ALLOW or DENY ACE may carry.
const aceFlags = ACE4_FILE_INHERIT_ACE | ACE4_DIRECTORY_INHERIT_ACE | ACE4_NO_PROPAGATE_INHERIT_ACE |
	ACE4_INHERIT_ONLY_ACE | ACE4_IDENTIFIER_GROUP | ACE4_INHERITED_ACE

// aclFromWire maps the names of an ACL to ids. Only ALLOW and DENY ACEs
// are supported (RFC 8881 6.2.1.1 wants ATTRNOTSUPP for the others), and
// an unknown name is NFS4ERR_BADOWNER as for owners.
func aclFromWire(acl []Nfsace4, ids IDMapper) ([]vfs.ACE, Nfsstat4) {
	out := make([]vfs.ACE, len(acl))
	for i, a := range acl {
		if a.Type > ACE4_ACCESS_DENIED_ACE_TYPE {
			return nil, NFS4ERR_ATTRNOTSUPP
		}
		if a.Flag&^aceFlags != 0 {
			return nil, NFS4ERR_INVAL
		}
		who := string(a.Who)
		if !specialWho(who) {
			var id uint32
			var ok bool
			if a.Flag&ACE4_IDENTIFIER_GROUP != 0 {
				id, ok = ids.GID(who)
			} else {
				id, ok = ids.UID(who)
			}
			if !ok {
				return nil, NFS4ERR_BADOWNER
			}
			who = strconv.FormatUint(uint64(id), 10)
		}
		out[i] = vfs.ACE{Type: uint32(a.Type), Flags: uint32(a.Flag), AccessMask: uint32(a.AccessMask), Who: who}
	}
	return out, NFS4_OK
}

// newAttrs are the decoded attributes of a SETATTR or a create.
type newAttrs struct {
	set  vfs.SetAttr
	acl  []vfs.ACE
	bits Bitmap4
	// masked is a mode_set_masked to apply over the current mode.
	masked *ModeMasked4
}

// decodeSet decodes the attributes to set, refusing those that cannot
// be set on fs.
func (c *compound) decodeSet(f *Fattr4, fs vfs.FS) (*newAttrs, Nfsstat4) {
	sup := c.supported(fs)
	for _, n := range f.Attrmask.Bits() {
		switch {
		case !sup.Has(n):
			return nil, NFS4ERR_ATTRNOTSUPP
		case !settable.Has(n):
			return nil, NFS4ERR_INVAL
		}
	}
	a, err := DecodeAttrs(f)
	if err != nil {
		return nil, NFS4ERR_BADXDR
	}
	ids := c.srv.idmap()
	out := &newAttrs{bits: f.Attrmask.And(sup)}
	if v, ok := Get[Fattr4Size](a, FATTR4_SIZE); ok {
		s := uint64(v)
		out.set.Size = &s
	}
	if v, ok := Get[Fattr4Mode](a, FATTR4_MODE); ok {
		if v > 0o7777 {
			return nil, NFS4ERR_INVAL
		}
		m := uint32(v)
		out.set.Mode = &m
	}
	if v, ok := Get[Fattr4ModeSetMasked](a, FATTR4_MODE_SET_MASKED); ok {
		if out.set.Mode != nil || v.MmValueToSet > 0o7777 || v.MmMaskBits > 0o7777 {
			return nil, NFS4ERR_INVAL
		}
		mm := ModeMasked4(v)
		out.masked = &mm
	}
	if v, ok := Get[Fattr4Owner](a, FATTR4_OWNER); ok {
		if len(v) == 0 {
			return nil, NFS4ERR_INVAL
		}
		uid, ok := ids.UID(string(v))
		if !ok {
			return nil, NFS4ERR_BADOWNER
		}
		out.set.UID = &uid
	}
	if v, ok := Get[Fattr4OwnerGroup](a, FATTR4_OWNER_GROUP); ok {
		if len(v) == 0 {
			return nil, NFS4ERR_INVAL
		}
		gid, ok := ids.GID(string(v))
		if !ok {
			return nil, NFS4ERR_BADOWNER
		}
		out.set.GID = &gid
	}
	settime := func(v Settime4, t **time.Time, now *bool) Nfsstat4 {
		if v.SetIt == SET_TO_SERVER_TIME4 {
			*now = true
			return NFS4_OK
		}
		if v.Time == nil || v.Time.Nseconds >= 1e9 {
			return NFS4ERR_INVAL
		}
		x := v.Time.Time()
		*t = &x
		return NFS4_OK
	}
	if v, ok := Get[Fattr4TimeAccessSet](a, FATTR4_TIME_ACCESS_SET); ok {
		if st := settime(Settime4(v), &out.set.Atime, &out.set.AtimeNow); st != NFS4_OK {
			return nil, st
		}
	}
	if v, ok := Get[Fattr4TimeModifySet](a, FATTR4_TIME_MODIFY_SET); ok {
		if st := settime(Settime4(v), &out.set.Mtime, &out.set.MtimeNow); st != NFS4_OK {
			return nil, st
		}
	}
	var st Nfsstat4
	if v, ok := Get[Fattr4Acl](a, FATTR4_ACL); ok {
		if out.acl, st = aclFromWire(v, ids); st != NFS4_OK {
			return nil, st
		}
	}
	if v, ok := Get[Fattr4Dacl](a, FATTR4_DACL); ok {
		// Automatic inheritance is not supported: no flag to keep.
		if out.acl != nil || v.Na41Flag != 0 {
			return nil, NFS4ERR_INVAL
		}
		if out.acl, st = aclFromWire(v.Na41Aces, ids); st != NFS4_OK {
			return nil, st
		}
	}
	return out, NFS4_OK
}

// apply applies the attributes to set to f.
func (n *newAttrs) apply(f *file, cur *vfs.Attr) Nfsstat4 {
	s := n.set
	if n.masked != nil {
		// mm_mask_bits are the bits to keep.
		m := cur.Mode&uint32(n.masked.MmMaskBits) | uint32(n.masked.MmValueToSet)&^uint32(n.masked.MmMaskBits)
		s.Mode = &m
	}
	if !s.Empty() {
		if err := vfs.CheckSetAttr(f.cred, cur, &s); err != nil {
			return statusOf(err)
		}
		if s.UID != nil || s.GID != nil {
			if m := vfs.ClearSetID(f.cred, cur); m != nil && s.Mode == nil {
				s.Mode = m
			}
		}
		if _, err := f.fs.SetAttr(f.ctx, f.h, &s, nil); err != nil {
			return statusOf(err)
		}
	}
	if n.acl != nil {
		if !vfs.Access(f.cred, cur, vfs.ACEWriteACL) {
			return NFS4ERR_PERM
		}
		if !isDir(cur.Type) && inherits(n.acl) {
			// Only directories pass ACEs on, as knfsd insists.
			return NFS4ERR_INVAL
		}
		if err := f.fs.(vfs.ACLs).SetACL(f.ctx, f.h, n.acl); err != nil {
			return statusOf(err)
		}
	}
	return NFS4_OK
}

func inherits(acl []vfs.ACE) bool {
	for _, a := range acl {
		if a.Flags&(ACE4_FILE_INHERIT_ACE|ACE4_DIRECTORY_INHERIT_ACE|ACE4_INHERIT_ONLY_ACE) != 0 {
			return true
		}
	}
	return false
}

// verify compares the attributes of a VERIFY or NVERIFY with the file's.
func (c *compound) verify(f *Fattr4) (bool, Nfsstat4) {
	if !c.cur.set() {
		return false, NFS4ERR_NOFILEHANDLE
	}
	if f.Attrmask.Has(FATTR4_RDATTR_ERROR) || len(f.Attrmask.And(writeOnly).Bits()) != 0 {
		return false, NFS4ERR_INVAL
	}
	a, st := c.attrOf(&c.cur)
	if st != NFS4_OK {
		return false, st
	}
	sup := Bitmap(attrsOf40...)
	if c.cur.exp != nil {
		sup = c.supported(c.cur.exp.FS)
	}
	for _, n := range f.Attrmask.Bits() {
		if !sup.Has(n) {
			return false, NFS4ERR_ATTRNOTSUPP
		}
	}
	got, st := c.attrsOf(&c.cur, a, f.Attrmask, false)
	if st != NFS4_OK {
		return false, st
	}
	// Owner strings may be spelled differently: compare decoded.
	want, err := DecodeAttrs(f)
	if err != nil {
		return false, NFS4ERR_BADXDR
	}
	have, err := DecodeAttrs(&got)
	if err != nil {
		return false, NFS4ERR_SERVERFAULT
	}
	for n, w := range want {
		var e1, e2 xdr.Encoder
		_ = w.(xdr.Marshaler).MarshalXDR(&e1)       // decoded values encode
		_ = have[n].(xdr.Marshaler).MarshalXDR(&e2) // ditto
		if !bytes.Equal(e1.Bytes(), e2.Bytes()) {
			return false, NFS4_OK
		}
	}
	return true, NFS4_OK
}

// attrOf returns the attributes of a current or saved file.
func (c *compound) attrOf(f *fh) (*vfs.Attr, Nfsstat4) {
	if f.exp == nil {
		return pseudoAttr(f.path), NFS4_OK
	}
	if refers(f) {
		// Only the absent file system attributes are answered.
		return &vfs.Attr{Type: vfs.TypeDirectory}, c.enter(f)
	}
	fl, st := c.file(f)
	if st != NFS4_OK {
		return nil, st
	}
	return fl.attr()
}

// refers reports whether f is the root of a referral export.
func refers(f *fh) bool { return len(refer(f)) > 0 }

// refer returns the locations of f's export when it is a referral.
func refer(f *fh) []export.Location {
	if f.exp == nil {
		return nil
	}
	return f.exp.Refer
}
