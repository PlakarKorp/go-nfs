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

//go:generate go run ../cmd/xdrgen -pkg nfs3 -o nfs3_gen.go nfs3.x

// Package nfs3 implements NFS version 3, RFC 1813: a protocol client, a
// path-level client implementing io/fs, and a server over a pluggable
// file system.
package nfs3

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"syscall"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// Caller makes RPC calls: an *rpc.Client.
type Caller interface {
	Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

// Error is an NFS3 status other than NFS3_OK.
type Error struct {
	Op     string
	Status Nfsstat3
}

func (e *Error) Error() string {
	return fmt.Sprintf("nfs3 %s: %s", e.Op, e.Status)
}

// Errno returns the errno of a status.
func (s Nfsstat3) Errno() syscall.Errno {
	switch s {
	case NFS3ERR_PERM:
		return syscall.EPERM
	case NFS3ERR_NOENT:
		return syscall.ENOENT
	case NFS3ERR_IO:
		return syscall.EIO
	case NFS3ERR_NXIO:
		return syscall.ENXIO
	case NFS3ERR_ACCES:
		return syscall.EACCES
	case NFS3ERR_EXIST:
		return syscall.EEXIST
	case NFS3ERR_XDEV:
		return syscall.EXDEV
	case NFS3ERR_NODEV:
		return syscall.ENODEV
	case NFS3ERR_NOTDIR:
		return syscall.ENOTDIR
	case NFS3ERR_ISDIR:
		return syscall.EISDIR
	case NFS3ERR_INVAL:
		return syscall.EINVAL
	case NFS3ERR_FBIG:
		return syscall.EFBIG
	case NFS3ERR_NOSPC:
		return syscall.ENOSPC
	case NFS3ERR_ROFS:
		return syscall.EROFS
	case NFS3ERR_MLINK:
		return syscall.EMLINK
	case NFS3ERR_NAMETOOLONG:
		return syscall.ENAMETOOLONG
	case NFS3ERR_NOTEMPTY:
		return syscall.ENOTEMPTY
	case NFS3ERR_DQUOT:
		return syscall.EDQUOT
	case NFS3ERR_STALE, NFS3ERR_BADHANDLE:
		return syscall.ESTALE
	case NFS3ERR_REMOTE:
		return syscall.EREMOTE
	case NFS3ERR_NOTSUPP:
		return syscall.EOPNOTSUPP
	case NFS3ERR_JUKEBOX:
		return syscall.EAGAIN
	}
	return syscall.EIO
}

// Is maps statuses onto io/fs errors and errnos, as StatusOf maps them
// back.
func (e *Error) Is(target error) bool {
	errno := e.Status.Errno()
	if target == errno || target == fs.ErrInvalid && errno == syscall.EINVAL {
		return true
	}
	return errno.Is(target)
}

// StatusOf returns the NFS3 status of an errno, NFS3ERR_IO for others.
func StatusOf(err error) Nfsstat3 {
	if err == nil {
		return NFS3_OK
	}
	for _, s := range []Nfsstat3{
		NFS3ERR_NOENT, NFS3ERR_EXIST, NFS3ERR_NOTDIR, NFS3ERR_ISDIR,
		NFS3ERR_NOTEMPTY, NFS3ERR_ACCES, NFS3ERR_PERM, NFS3ERR_INVAL,
		NFS3ERR_NAMETOOLONG, NFS3ERR_NOSPC, NFS3ERR_ROFS, NFS3ERR_XDEV,
		NFS3ERR_FBIG, NFS3ERR_MLINK, NFS3ERR_DQUOT, NFS3ERR_STALE,
		NFS3ERR_NXIO, NFS3ERR_NODEV, NFS3ERR_NOTSUPP, NFS3ERR_JUKEBOX,
	} {
		if errors.Is(err, s.Errno()) {
			return s
		}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return NFS3ERR_NOENT
	case errors.Is(err, fs.ErrExist):
		return NFS3ERR_EXIST
	case errors.Is(err, fs.ErrPermission):
		return NFS3ERR_ACCES
	case errors.Is(err, fs.ErrInvalid):
		return NFS3ERR_INVAL
	}
	return NFS3ERR_IO
}

// Client makes NFS3 calls.
type Client struct {
	RPC Caller
}

type result interface {
	xdr.Unmarshaler
	status() Nfsstat3
}

func (c *Client) call(ctx context.Context, proc uint32, args xdr.Marshaler, res result) error {
	if err := c.RPC.Call(ctx, NFS_PROGRAM, NFS_V3, proc, args, res); err != nil {
		return fmt.Errorf("nfs3 %s: %w", procName(proc), err)
	}
	if s := res.status(); s != NFS3_OK {
		return &Error{Op: procName(proc), Status: s}
	}
	return nil
}

var procNames = [...]string{"NULL", "GETATTR", "SETATTR", "LOOKUP", "ACCESS", "READLINK", "READ", "WRITE",
	"CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR", "RENAME", "LINK", "READDIR", "READDIRPLUS",
	"FSSTAT", "FSINFO", "PATHCONF", "COMMIT"}

// procName names a procedure the client calls: always a known one.
func procName(p uint32) string { return procNames[p] }

func (r *GETATTR3res) status() Nfsstat3     { return r.Status }
func (r *SETATTR3res) status() Nfsstat3     { return r.Status }
func (r *LOOKUP3res) status() Nfsstat3      { return r.Status }
func (r *ACCESS3res) status() Nfsstat3      { return r.Status }
func (r *READLINK3res) status() Nfsstat3    { return r.Status }
func (r *READ3res) status() Nfsstat3        { return r.Status }
func (r *WRITE3res) status() Nfsstat3       { return r.Status }
func (r *CREATE3res) status() Nfsstat3      { return r.Status }
func (r *MKDIR3res) status() Nfsstat3       { return r.Status }
func (r *SYMLINK3res) status() Nfsstat3     { return r.Status }
func (r *MKNOD3res) status() Nfsstat3       { return r.Status }
func (r *REMOVE3res) status() Nfsstat3      { return r.Status }
func (r *RMDIR3res) status() Nfsstat3       { return r.Status }
func (r *RENAME3res) status() Nfsstat3      { return r.Status }
func (r *LINK3res) status() Nfsstat3        { return r.Status }
func (r *READDIR3res) status() Nfsstat3     { return r.Status }
func (r *READDIRPLUS3res) status() Nfsstat3 { return r.Status }
func (r *FSSTAT3res) status() Nfsstat3      { return r.Status }
func (r *FSINFO3res) status() Nfsstat3      { return r.Status }
func (r *PATHCONF3res) status() Nfsstat3    { return r.Status }
func (r *COMMIT3res) status() Nfsstat3      { return r.Status }

func fh(b []byte) NfsFh3 { return NfsFh3{Data: b} }

// Null calls procedure 0, to check the server is alive.
func (c *Client) Null(ctx context.Context) error {
	if err := c.RPC.Call(ctx, NFS_PROGRAM, NFS_V3, NFSPROC3_NULL, nil, nil); err != nil {
		return fmt.Errorf("nfs3 NULL: %w", err)
	}
	return nil
}

// GetAttr returns the attributes of a file.
func (c *Client) GetAttr(ctx context.Context, h []byte) (*Fattr3, error) {
	var res GETATTR3res
	if err := c.call(ctx, NFSPROC3_GETATTR, &GETATTR3args{Object: fh(h)}, &res); err != nil {
		return nil, err
	}
	return &res.Resok.ObjAttributes, nil
}

// SetAttr changes the attributes of a file; guard, when non-nil, makes
// the server check the file's ctime first.
func (c *Client) SetAttr(ctx context.Context, h []byte, attr Sattr3, guard *Nfstime3) (*WccData, error) {
	args := SETATTR3args{Object: fh(h), NewAttributes: attr}
	if guard != nil {
		args.Guard = Sattrguard3{Check: true, ObjCtime: guard}
	}
	var res SETATTR3res
	err := c.call(ctx, NFSPROC3_SETATTR, &args, &res)
	if err != nil {
		if res.Resfail != nil {
			return &res.Resfail.ObjWcc, err
		}
		return nil, err
	}
	return &res.Resok.ObjWcc, nil
}

// Lookup returns the handle and attributes of name in dir.
func (c *Client) Lookup(ctx context.Context, dir []byte, name string) (*LOOKUP3resok, error) {
	var res LOOKUP3res
	if err := c.call(ctx, NFSPROC3_LOOKUP, &LOOKUP3args{What: Diropargs3{Dir: fh(dir), Name: Filename3(name)}}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Access returns which of the ACCESS3 bits in mask the caller holds.
func (c *Client) Access(ctx context.Context, h []byte, mask uint32) (uint32, error) {
	var res ACCESS3res
	if err := c.call(ctx, NFSPROC3_ACCESS, &ACCESS3args{Object: fh(h), Access: Uint32(mask)}, &res); err != nil {
		return 0, err
	}
	return uint32(res.Resok.Access), nil
}

// Readlink returns the target of a symbolic link.
func (c *Client) Readlink(ctx context.Context, h []byte) (string, error) {
	var res READLINK3res
	if err := c.call(ctx, NFSPROC3_READLINK, &READLINK3args{Symlink: fh(h)}, &res); err != nil {
		return "", err
	}
	return string(res.Resok.Data), nil
}

// Read reads up to count bytes at offset.
func (c *Client) Read(ctx context.Context, h []byte, offset uint64, count uint32) (*READ3resok, error) {
	var res READ3res
	if err := c.call(ctx, NFSPROC3_READ, &READ3args{File: fh(h), Offset: Offset3(offset), Count: Count3(count)}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Write writes data at offset with the given stability.
func (c *Client) Write(ctx context.Context, h []byte, offset uint64, data []byte, stable StableHow) (*WRITE3resok, error) {
	var res WRITE3res
	args := WRITE3args{File: fh(h), Offset: Offset3(offset), Count: Count3(len(data)), Stable: stable, Data: data}
	if err := c.call(ctx, NFSPROC3_WRITE, &args, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Create creates a regular file.
func (c *Client) Create(ctx context.Context, dir []byte, name string, how Createhow3) (*CREATE3resok, error) {
	var res CREATE3res
	if err := c.call(ctx, NFSPROC3_CREATE, &CREATE3args{Where: Diropargs3{Dir: fh(dir), Name: Filename3(name)}, How: how}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Mkdir creates a directory.
func (c *Client) Mkdir(ctx context.Context, dir []byte, name string, attr Sattr3) (*CREATE3resok, error) {
	var res MKDIR3res
	if err := c.call(ctx, NFSPROC3_MKDIR, &MKDIR3args{Where: Diropargs3{Dir: fh(dir), Name: Filename3(name)}, Attributes: attr}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Symlink creates a symbolic link to target.
func (c *Client) Symlink(ctx context.Context, dir []byte, name, target string, attr Sattr3) (*CREATE3resok, error) {
	var res SYMLINK3res
	args := SYMLINK3args{Where: Diropargs3{Dir: fh(dir), Name: Filename3(name)}, Symlink: Symlinkdata3{SymlinkAttributes: attr, SymlinkData: Nfspath3(target)}}
	if err := c.call(ctx, NFSPROC3_SYMLINK, &args, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Mknod creates a device, socket or FIFO.
func (c *Client) Mknod(ctx context.Context, dir []byte, name string, what Mknoddata3) (*CREATE3resok, error) {
	var res MKNOD3res
	if err := c.call(ctx, NFSPROC3_MKNOD, &MKNOD3args{Where: Diropargs3{Dir: fh(dir), Name: Filename3(name)}, What: what}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Remove removes a non-directory.
func (c *Client) Remove(ctx context.Context, dir []byte, name string) error {
	var res REMOVE3res
	return c.call(ctx, NFSPROC3_REMOVE, &REMOVE3args{Object: Diropargs3{Dir: fh(dir), Name: Filename3(name)}}, &res)
}

// Rmdir removes an empty directory.
func (c *Client) Rmdir(ctx context.Context, dir []byte, name string) error {
	var res RMDIR3res
	return c.call(ctx, NFSPROC3_RMDIR, &RMDIR3args{Object: Diropargs3{Dir: fh(dir), Name: Filename3(name)}}, &res)
}

// Rename renames fromName in fromDir to toName in toDir.
func (c *Client) Rename(ctx context.Context, fromDir []byte, fromName string, toDir []byte, toName string) error {
	var res RENAME3res
	return c.call(ctx, NFSPROC3_RENAME, &RENAME3args{
		From: Diropargs3{Dir: fh(fromDir), Name: Filename3(fromName)},
		To:   Diropargs3{Dir: fh(toDir), Name: Filename3(toName)},
	}, &res)
}

// Link creates a hard link to file named name in dir.
func (c *Client) Link(ctx context.Context, file, dir []byte, name string) error {
	var res LINK3res
	return c.call(ctx, NFSPROC3_LINK, &LINK3args{File: fh(file), Link: Diropargs3{Dir: fh(dir), Name: Filename3(name)}}, &res)
}

// ReadDir reads one page of directory entries after cookie.
func (c *Client) ReadDir(ctx context.Context, dir []byte, cookie uint64, verf Cookieverf3, count uint32) (*READDIR3resok, error) {
	var res READDIR3res
	if err := c.call(ctx, NFSPROC3_READDIR, &READDIR3args{Dir: fh(dir), Cookie: Cookie3(cookie), Cookieverf: verf, Count: Count3(count)}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// ReadDirPlus reads one page of directory entries with their attributes
// and handles.
func (c *Client) ReadDirPlus(ctx context.Context, dir []byte, cookie uint64, verf Cookieverf3, dircount, maxcount uint32) (*READDIRPLUS3resok, error) {
	var res READDIRPLUS3res
	args := READDIRPLUS3args{Dir: fh(dir), Cookie: Cookie3(cookie), Cookieverf: verf, Dircount: Count3(dircount), Maxcount: Count3(maxcount)}
	if err := c.call(ctx, NFSPROC3_READDIRPLUS, &args, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// FsStat returns the space and inode counts of a file system.
func (c *Client) FsStat(ctx context.Context, h []byte) (*FSSTAT3resok, error) {
	var res FSSTAT3res
	if err := c.call(ctx, NFSPROC3_FSSTAT, &FSSTAT3args{Fsroot: fh(h)}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// FsInfo returns the static limits of a file system.
func (c *Client) FsInfo(ctx context.Context, h []byte) (*FSINFO3resok, error) {
	var res FSINFO3res
	if err := c.call(ctx, NFSPROC3_FSINFO, &FSINFO3args{Fsroot: fh(h)}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// PathConf returns the POSIX limits of a file.
func (c *Client) PathConf(ctx context.Context, h []byte) (*PATHCONF3resok, error) {
	var res PATHCONF3res
	if err := c.call(ctx, NFSPROC3_PATHCONF, &PATHCONF3args{Object: fh(h)}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Commit makes unstable writes in a range stable, count 0 meaning to the
// end of the file, and returns the write verifier.
func (c *Client) Commit(ctx context.Context, h []byte, offset uint64, count uint32) (*COMMIT3resok, error) {
	var res COMMIT3res
	if err := c.call(ctx, NFSPROC3_COMMIT, &COMMIT3args{File: fh(h), Offset: Offset3(offset), Count: Count3(count)}, &res); err != nil {
		return nil, err
	}
	return res.Resok, nil
}
