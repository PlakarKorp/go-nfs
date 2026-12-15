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
 * MOUNT protocol versions 1 (RFC 1094 appendix A) and 3 (RFC 1813
 * appendix I).
 */

const MNTPATHLEN = 1024;
const MNTNAMLEN = 255;
const FHSIZE = 32;
const FHSIZE3 = 64;

typedef opaque fhandle[FHSIZE];
typedef opaque fhandle3<FHSIZE3>;
typedef string dirpath<MNTPATHLEN>;
typedef string name<MNTNAMLEN>;

enum mountstat3 {
	MNT3_OK             = 0,
	MNT3ERR_PERM        = 1,
	MNT3ERR_NOENT       = 2,
	MNT3ERR_IO          = 5,
	MNT3ERR_ACCES       = 13,
	MNT3ERR_NOTDIR      = 20,
	MNT3ERR_INVAL       = 22,
	MNT3ERR_NAMETOOLONG = 63,
	MNT3ERR_NOTSUPP     = 10004,
	MNT3ERR_SERVERFAULT = 10006
};

struct mountres3_ok {
	fhandle3 fhandle;
	int auth_flavors<>;
};

union mountres3 switch (mountstat3 fhs_status) {
case MNT3_OK:
	mountres3_ok mountinfo;
default:
	void;
};

union fhstatus switch (unsigned fhs_status) {
case 0:
	fhandle fhs_fhandle;
default:
	void;
};

struct mountbody {
	name ml_hostname;
	dirpath ml_directory;
	mountbody *ml_next;
};

struct mountlist {
	mountbody *list;
};

struct groupnode {
	name gr_name;
	groupnode *gr_next;
};

struct exportnode {
	dirpath ex_dir;
	groupnode *ex_groups;
	exportnode *ex_next;
};

struct exports {
	exportnode *list;
};

program MOUNT_PROGRAM {
	version MOUNT_V1 {
		void MOUNTPROC_NULL(void) = 0;
		fhstatus MOUNTPROC_MNT(dirpath) = 1;
		mountlist MOUNTPROC_DUMP(void) = 2;
		void MOUNTPROC_UMNT(dirpath) = 3;
		void MOUNTPROC_UMNTALL(void) = 4;
		exports MOUNTPROC_EXPORT(void) = 5;
		exports MOUNTPROC_EXPORTALL(void) = 6;
	} = 1;
	version MOUNT_V3 {
		void MOUNTPROC3_NULL(void) = 0;
		mountres3 MOUNTPROC3_MNT(dirpath) = 1;
		mountlist MOUNTPROC3_DUMP(void) = 2;
		void MOUNTPROC3_UMNT(dirpath) = 3;
		void MOUNTPROC3_UMNTALL(void) = 4;
		exports MOUNTPROC3_EXPORT(void) = 5;
	} = 3;
} = 100005;
