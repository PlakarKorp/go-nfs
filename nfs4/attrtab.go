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

import "github.com/PlakarKorp/go-nfs/xdr"

// attrValue is a decodable and encodable attribute value.
type attrValue interface {
	xdr.Marshaler
	xdr.Unmarshaler
}

// attrTypes makes a value of each attribute's type, by attribute number.
var attrTypes = map[uint32]func() attrValue{
	FATTR4_SUPPORTED_ATTRS:    func() attrValue { return new(Fattr4SupportedAttrs) },
	FATTR4_TYPE:               func() attrValue { return new(Fattr4Type) },
	FATTR4_FH_EXPIRE_TYPE:     func() attrValue { return new(Fattr4FhExpireType) },
	FATTR4_CHANGE:             func() attrValue { return new(Fattr4Change) },
	FATTR4_SIZE:               func() attrValue { return new(Fattr4Size) },
	FATTR4_LINK_SUPPORT:       func() attrValue { return new(Fattr4LinkSupport) },
	FATTR4_SYMLINK_SUPPORT:    func() attrValue { return new(Fattr4SymlinkSupport) },
	FATTR4_NAMED_ATTR:         func() attrValue { return new(Fattr4NamedAttr) },
	FATTR4_FSID:               func() attrValue { return new(Fattr4Fsid) },
	FATTR4_UNIQUE_HANDLES:     func() attrValue { return new(Fattr4UniqueHandles) },
	FATTR4_LEASE_TIME:         func() attrValue { return new(Fattr4LeaseTime) },
	FATTR4_RDATTR_ERROR:       func() attrValue { return new(Fattr4RdattrError) },
	FATTR4_ACL:                func() attrValue { return new(Fattr4Acl) },
	FATTR4_ACLSUPPORT:         func() attrValue { return new(Fattr4Aclsupport) },
	FATTR4_ARCHIVE:            func() attrValue { return new(Fattr4Archive) },
	FATTR4_CANSETTIME:         func() attrValue { return new(Fattr4Cansettime) },
	FATTR4_CASE_INSENSITIVE:   func() attrValue { return new(Fattr4CaseInsensitive) },
	FATTR4_CASE_PRESERVING:    func() attrValue { return new(Fattr4CasePreserving) },
	FATTR4_CHOWN_RESTRICTED:   func() attrValue { return new(Fattr4ChownRestricted) },
	FATTR4_FILEHANDLE:         func() attrValue { return new(Fattr4Filehandle) },
	FATTR4_FILEID:             func() attrValue { return new(Fattr4Fileid) },
	FATTR4_FILES_AVAIL:        func() attrValue { return new(Fattr4FilesAvail) },
	FATTR4_FILES_FREE:         func() attrValue { return new(Fattr4FilesFree) },
	FATTR4_FILES_TOTAL:        func() attrValue { return new(Fattr4FilesTotal) },
	FATTR4_FS_LOCATIONS:       func() attrValue { return new(Fattr4FsLocations) },
	FATTR4_HIDDEN:             func() attrValue { return new(Fattr4Hidden) },
	FATTR4_HOMOGENEOUS:        func() attrValue { return new(Fattr4Homogeneous) },
	FATTR4_MAXFILESIZE:        func() attrValue { return new(Fattr4Maxfilesize) },
	FATTR4_MAXLINK:            func() attrValue { return new(Fattr4Maxlink) },
	FATTR4_MAXNAME:            func() attrValue { return new(Fattr4Maxname) },
	FATTR4_MAXREAD:            func() attrValue { return new(Fattr4Maxread) },
	FATTR4_MAXWRITE:           func() attrValue { return new(Fattr4Maxwrite) },
	FATTR4_MIMETYPE:           func() attrValue { return new(Fattr4Mimetype) },
	FATTR4_MODE:               func() attrValue { return new(Fattr4Mode) },
	FATTR4_NO_TRUNC:           func() attrValue { return new(Fattr4NoTrunc) },
	FATTR4_NUMLINKS:           func() attrValue { return new(Fattr4Numlinks) },
	FATTR4_OWNER:              func() attrValue { return new(Fattr4Owner) },
	FATTR4_OWNER_GROUP:        func() attrValue { return new(Fattr4OwnerGroup) },
	FATTR4_QUOTA_AVAIL_HARD:   func() attrValue { return new(Fattr4QuotaAvailHard) },
	FATTR4_QUOTA_AVAIL_SOFT:   func() attrValue { return new(Fattr4QuotaAvailSoft) },
	FATTR4_QUOTA_USED:         func() attrValue { return new(Fattr4QuotaUsed) },
	FATTR4_RAWDEV:             func() attrValue { return new(Fattr4Rawdev) },
	FATTR4_SPACE_AVAIL:        func() attrValue { return new(Fattr4SpaceAvail) },
	FATTR4_SPACE_FREE:         func() attrValue { return new(Fattr4SpaceFree) },
	FATTR4_SPACE_TOTAL:        func() attrValue { return new(Fattr4SpaceTotal) },
	FATTR4_SPACE_USED:         func() attrValue { return new(Fattr4SpaceUsed) },
	FATTR4_SYSTEM:             func() attrValue { return new(Fattr4System) },
	FATTR4_TIME_ACCESS:        func() attrValue { return new(Fattr4TimeAccess) },
	FATTR4_TIME_ACCESS_SET:    func() attrValue { return new(Fattr4TimeAccessSet) },
	FATTR4_TIME_BACKUP:        func() attrValue { return new(Fattr4TimeBackup) },
	FATTR4_TIME_CREATE:        func() attrValue { return new(Fattr4TimeCreate) },
	FATTR4_TIME_DELTA:         func() attrValue { return new(Fattr4TimeDelta) },
	FATTR4_TIME_METADATA:      func() attrValue { return new(Fattr4TimeMetadata) },
	FATTR4_TIME_MODIFY:        func() attrValue { return new(Fattr4TimeModify) },
	FATTR4_TIME_MODIFY_SET:    func() attrValue { return new(Fattr4TimeModifySet) },
	FATTR4_MOUNTED_ON_FILEID:  func() attrValue { return new(Fattr4MountedOnFileid) },
	FATTR4_DIR_NOTIF_DELAY:    func() attrValue { return new(Fattr4DirNotifDelay) },
	FATTR4_DIRENT_NOTIF_DELAY: func() attrValue { return new(Fattr4DirentNotifDelay) },
	FATTR4_DACL:               func() attrValue { return new(Fattr4Dacl) },
	FATTR4_SACL:               func() attrValue { return new(Fattr4Sacl) },
	FATTR4_CHANGE_POLICY:      func() attrValue { return new(Fattr4ChangePolicy) },
	FATTR4_FS_STATUS:          func() attrValue { return new(Fattr4FsStatus) },
	FATTR4_FS_LAYOUT_TYPES:    func() attrValue { return new(Fattr4FsLayoutTypes) },
	FATTR4_LAYOUT_HINT:        func() attrValue { return new(Fattr4LayoutHint) },
	FATTR4_LAYOUT_TYPES:       func() attrValue { return new(Fattr4LayoutTypes) },
	FATTR4_LAYOUT_BLKSIZE:     func() attrValue { return new(Fattr4LayoutBlksize) },
	FATTR4_LAYOUT_ALIGNMENT:   func() attrValue { return new(Fattr4LayoutAlignment) },
	FATTR4_FS_LOCATIONS_INFO:  func() attrValue { return new(Fattr4FsLocationsInfo) },
	FATTR4_MDSTHRESHOLD:       func() attrValue { return new(Fattr4Mdsthreshold) },
	FATTR4_RETENTION_GET:      func() attrValue { return new(Fattr4RetentionGet) },
	FATTR4_RETENTION_SET:      func() attrValue { return new(Fattr4RetentionSet) },
	FATTR4_RETENTEVT_GET:      func() attrValue { return new(Fattr4RetentevtGet) },
	FATTR4_RETENTEVT_SET:      func() attrValue { return new(Fattr4RetentevtSet) },
	FATTR4_RETENTION_HOLD:     func() attrValue { return new(Fattr4RetentionHold) },
	FATTR4_MODE_SET_MASKED:    func() attrValue { return new(Fattr4ModeSetMasked) },
	FATTR4_SUPPATTR_EXCLCREAT: func() attrValue { return new(Fattr4SuppattrExclcreat) },
	FATTR4_FS_CHARSET_CAP:     func() attrValue { return new(Fattr4FsCharsetCap) },
	FATTR4_CLONE_BLKSIZE:      func() attrValue { return new(Fattr4CloneBlksize) },
	FATTR4_SPACE_FREED:        func() attrValue { return new(Fattr4SpaceFreed) },
	FATTR4_CHANGE_ATTR_TYPE:   func() attrValue { return new(Fattr4ChangeAttrType) },
	FATTR4_SEC_LABEL:          func() attrValue { return new(Fattr4SecLabel) },
	FATTR4_XATTR_SUPPORT:      func() attrValue { return new(Fattr4XattrSupport) },
}
