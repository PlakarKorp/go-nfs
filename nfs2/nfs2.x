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
 * NFS version 2, RFC 1094, with the file types Linux added: NFSOCK,
 * NFBAD and NFFIFO, and the status NFSERR_INVAL knfsd sends.
 */

const NFS_MAXDATA = 8192;
const NFS_MAXPATHLEN = 1024;
const NFS_MAXNAMLEN = 255;
const NFS_COOKIESIZE = 4;
const NFS_FHSIZE = 32;

enum nfsstat {
	NFS_OK             = 0,
	NFSERR_PERM        = 1,
	NFSERR_NOENT       = 2,
	NFSERR_IO          = 5,
	NFSERR_NXIO        = 6,
	NFSERR_ACCES       = 13,
	NFSERR_EXIST       = 17,
	NFSERR_NODEV       = 19,
	NFSERR_NOTDIR      = 20,
	NFSERR_ISDIR       = 21,
	NFSERR_INVAL       = 22,
	NFSERR_FBIG        = 27,
	NFSERR_NOSPC       = 28,
	NFSERR_ROFS        = 30,
	NFSERR_NAMETOOLONG = 63,
	NFSERR_NOTEMPTY    = 66,
	NFSERR_DQUOT       = 69,
	NFSERR_STALE       = 70,
	NFSERR_WFLUSH      = 99
};

enum ftype {
	NFNON  = 0,
	NFREG  = 1,
	NFDIR  = 2,
	NFBLK  = 3,
	NFCHR  = 4,
	NFLNK  = 5,
	NFSOCK = 6,
	NFBAD  = 7,
	NFFIFO = 8
};

typedef opaque fhandle[NFS_FHSIZE];
typedef opaque nfscookie[NFS_COOKIESIZE];
typedef string filename<NFS_MAXNAMLEN>;
typedef string nfspath<NFS_MAXPATHLEN>;

struct timeval {
	unsigned int seconds;
	unsigned int useconds;
};

struct fattr {
	ftype type;
	unsigned int mode;
	unsigned int nlink;
	unsigned int uid;
	unsigned int gid;
	unsigned int size;
	unsigned int blocksize;
	unsigned int rdev;
	unsigned int blocks;
	unsigned int fsid;
	unsigned int fileid;
	timeval atime;
	timeval mtime;
	timeval ctime;
};

struct sattr {
	unsigned int mode;
	unsigned int uid;
	unsigned int gid;
	unsigned int size;
	timeval atime;
	timeval mtime;
};

union attrstat switch (nfsstat status) {
case NFS_OK:
	fattr attributes;
default:
	void;
};

struct sattrargs {
	fhandle file;
	sattr attributes;
};

struct diropargs {
	fhandle dir;
	filename name;
};

struct diropokres {
	fhandle file;
	fattr attributes;
};

union diropres switch (nfsstat status) {
case NFS_OK:
	diropokres ok;
default:
	void;
};

union readlinkres switch (nfsstat status) {
case NFS_OK:
	nfspath data;
default:
	void;
};

struct readargs {
	fhandle file;
	unsigned int offset;
	unsigned int count;
	unsigned int totalcount;
};

struct readokres {
	fattr attributes;
	opaque data<NFS_MAXDATA>;
};

union readres switch (nfsstat status) {
case NFS_OK:
	readokres ok;
default:
	void;
};

struct writeargs {
	fhandle file;
	unsigned int beginoffset;
	unsigned int offset;
	unsigned int totalcount;
	opaque data<NFS_MAXDATA>;
};

struct createargs {
	diropargs where;
	sattr attributes;
};

struct renameargs {
	diropargs from;
	diropargs to;
};

struct linkargs {
	fhandle from;
	diropargs to;
};

struct symlinkargs {
	diropargs from;
	nfspath to;
	sattr attributes;
};

struct readdirargs {
	fhandle dir;
	nfscookie cookie;
	unsigned int count;
};

struct entry {
	unsigned int fileid;
	filename name;
	nfscookie cookie;
	entry *nextentry;
};

struct dirlist {
	entry *entries;
	bool eof;
};

union readdirres switch (nfsstat status) {
case NFS_OK:
	dirlist ok;
default:
	void;
};

struct statfsokres {
	unsigned int tsize;
	unsigned int bsize;
	unsigned int blocks;
	unsigned int bfree;
	unsigned int bavail;
};

union statfsres switch (nfsstat status) {
case NFS_OK:
	statfsokres ok;
default:
	void;
};

struct statres {
	nfsstat status;
};

program NFS_PROGRAM {
	version NFS_V2 {
		void NFSPROC_NULL(void) = 0;
		attrstat NFSPROC_GETATTR(fhandle) = 1;
		attrstat NFSPROC_SETATTR(sattrargs) = 2;
		void NFSPROC_ROOT(void) = 3;
		diropres NFSPROC_LOOKUP(diropargs) = 4;
		readlinkres NFSPROC_READLINK(fhandle) = 5;
		readres NFSPROC_READ(readargs) = 6;
		void NFSPROC_WRITECACHE(void) = 7;
		attrstat NFSPROC_WRITE(writeargs) = 8;
		diropres NFSPROC_CREATE(createargs) = 9;
		statres NFSPROC_REMOVE(diropargs) = 10;
		statres NFSPROC_RENAME(renameargs) = 11;
		statres NFSPROC_LINK(linkargs) = 12;
		statres NFSPROC_SYMLINK(symlinkargs) = 13;
		diropres NFSPROC_MKDIR(createargs) = 14;
		statres NFSPROC_RMDIR(diropargs) = 15;
		readdirres NFSPROC_READDIR(readdirargs) = 16;
		statfsres NFSPROC_STATFS(fhandle) = 17;
	} = 2;
} = 100003;
