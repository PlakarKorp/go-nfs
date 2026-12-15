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

/*
 * Extended attributes for NFSv4.2, RFC 8276. The new status codes,
 * operation numbers and operation arms are spliced into nfs7863.x.
 */
typedef component4     xattrkey4;
typedef opaque         xattrvalue4<>;
struct GETXATTR4args {
        /* CURRENT_FH: file */
        xattrkey4     gxa_name;
};
union GETXATTR4res switch (nfsstat4 gxr_status) {
 case NFS4_OK:
        xattrvalue4   gxr_value;
 default:
        void;
};
enum setxattr_option4 {
        SETXATTR4_EITHER      = 0,
        SETXATTR4_CREATE      = 1,
        SETXATTR4_REPLACE     = 2
};
struct SETXATTR4args {
        /* CURRENT_FH: file */
        setxattr_option4 sxa_option;
        xattrkey4        sxa_key;
        xattrvalue4      sxa_value;
};
union SETXATTR4res switch (nfsstat4 sxr_status) {
 case NFS4_OK:
        change_info4      sxr_info;
 default:
        void;
};
struct LISTXATTRS4args {
        /* CURRENT_FH: file */
        nfs_cookie4    lxa_cookie;
        count4         lxa_maxcount;
};
struct LISTXATTRS4resok {
        nfs_cookie4    lxr_cookie;
        xattrkey4      lxr_names<>;
        bool           lxr_eof;
};
union LISTXATTRS4res switch (nfsstat4 lxr_status) {
 case NFS4_OK:
        LISTXATTRS4resok  lxr_value;
 default:
        void;
};
struct REMOVEXATTR4args {
        /* CURRENT_FH: file */
        xattrkey4      rxa_name;
};
union REMOVEXATTR4res switch (nfsstat4 rxr_status) {
 case NFS4_OK:
        change_info4      rxr_info;
 default:
        void;
};
/*
 * ACCESS - Check Access Rights
 */
const ACCESS4_XAREAD    = 0x00000040;
const ACCESS4_XAWRITE   = 0x00000080;
const ACCESS4_XALIST    = 0x00000100;
/*
 * New NFSv4 attribute
 */
typedef bool            fattr4_xattr_support;
/*
 * New RECOMMENDED Attribute
 */
const FATTR4_XATTR_SUPPORT = 82;
/*
 * New NFSv4 operations
 */
/*
 * New cases for Operation arrays
 */
