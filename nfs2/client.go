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

//go:generate go run ../cmd/xdrgen -pkg nfs2 -o nfs2_gen.go nfs2.x

// Package nfs2 implements NFS version 2, RFC 1094: a protocol client, a
// path-level client implementing io/fs, and a server over a pluggable
// file system.
package nfs2

import (
	"context"
	"fmt"
	"syscall"

	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Caller makes RPC calls: an *rpc.Client.
type Caller interface {
	Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

// Error is an NFS2 status other than NFS_OK.
type Error struct {
	Op     string
	Status Nfsstat
}

func (e *Error) Error() string {
	return fmt.Sprintf("nfs2 %s: %s", e.Op, e.Status)
}

// Errno returns the errno of a status. Version 3 kept the version 2
// numbers, so its mapping applies.
func (s Nfsstat) Errno() syscall.Errno { return nfs3.Nfsstat3(s).Errno() }

// Is maps statuses onto io/fs errors and errnos, as StatusOf maps them
// back.
func (e *Error) Is(target error) bool {
	return (&nfs3.Error{Status: nfs3.Nfsstat3(e.Status)}).Is(target)
}

// StatusOf returns the NFS2 status of an errno, NFSERR_IO for those
// version 2 has no status for.
func StatusOf(err error) Nfsstat {
	switch s := nfs3.StatusOf(err); s {
	case nfs3.NFS3ERR_XDEV:
		return NFSERR_ACCES // as knfsd's nfsd_map_status
	case nfs3.NFS3ERR_MLINK, nfs3.NFS3ERR_NOTSUPP, nfs3.NFS3ERR_JUKEBOX:
		return NFSERR_IO
	default:
		return Nfsstat(s)
	}
}

// Client makes NFS2 calls.
type Client struct {
	RPC Caller
}

type result interface {
	xdr.Unmarshaler
	status() Nfsstat
}

func (r *Attrstat) status() Nfsstat    { return r.Status }
func (r *Diropres) status() Nfsstat    { return r.Status }
func (r *Readlinkres) status() Nfsstat { return r.Status }
func (r *Readres) status() Nfsstat     { return r.Status }
func (r *Readdirres) status() Nfsstat  { return r.Status }
func (r *Statfsres) status() Nfsstat   { return r.Status }
func (r *Statres) status() Nfsstat     { return r.Status }

var procNames = [...]string{"NULL", "GETATTR", "SETATTR", "ROOT", "LOOKUP", "READLINK", "READ", "WRITECACHE",
	"WRITE", "CREATE", "REMOVE", "RENAME", "LINK", "SYMLINK", "MKDIR", "RMDIR", "READDIR", "STATFS"}

func (c *Client) call(ctx context.Context, proc uint32, args xdr.Marshaler, res result) error {
	if err := c.RPC.Call(ctx, NFS_PROGRAM, NFS_V2, proc, args, res); err != nil {
		return fmt.Errorf("nfs2 %s: %w", procNames[proc], err)
	}
	if s := res.status(); s != NFS_OK {
		return &Error{Op: procNames[proc], Status: s}
	}
	return nil
}

func dirop(dir Fhandle, name string) Diropargs { return Diropargs{Dir: dir, Name: Filename(name)} }

// Null calls procedure 0, to check the server is alive.
func (c *Client) Null(ctx context.Context) error {
	if err := c.RPC.Call(ctx, NFS_PROGRAM, NFS_V2, NFSPROC_NULL, nil, nil); err != nil {
		return fmt.Errorf("nfs2 NULL: %w", err)
	}
	return nil
}

// GetAttr returns the attributes of a file.
func (c *Client) GetAttr(ctx context.Context, h Fhandle) (*Fattr, error) {
	var res Attrstat
	if err := c.call(ctx, NFSPROC_GETATTR, &h, &res); err != nil {
		return nil, err
	}
	return res.Attributes, nil
}

// SetAttr changes the attributes of a file, whose fields set to Unset
// are left alone, and returns the new attributes.
func (c *Client) SetAttr(ctx context.Context, h Fhandle, attr Sattr) (*Fattr, error) {
	var res Attrstat
	if err := c.call(ctx, NFSPROC_SETATTR, &Sattrargs{File: h, Attributes: attr}, &res); err != nil {
		return nil, err
	}
	return res.Attributes, nil
}

// Lookup returns the handle and attributes of name in dir.
func (c *Client) Lookup(ctx context.Context, dir Fhandle, name string) (*Diropokres, error) {
	var res Diropres
	args := dirop(dir, name)
	if err := c.call(ctx, NFSPROC_LOOKUP, &args, &res); err != nil {
		return nil, err
	}
	return res.Ok, nil
}

// Readlink returns the target of a symbolic link.
func (c *Client) Readlink(ctx context.Context, h Fhandle) (string, error) {
	var res Readlinkres
	if err := c.call(ctx, NFSPROC_READLINK, &h, &res); err != nil {
		return "", err
	}
	return string(res.Data), nil
}

// Read reads up to count bytes, at most NFS_MAXDATA, at offset.
func (c *Client) Read(ctx context.Context, h Fhandle, offset, count uint32) (*Readokres, error) {
	var res Readres
	if err := c.call(ctx, NFSPROC_READ, &Readargs{File: h, Offset: offset, Count: count}, &res); err != nil {
		return nil, err
	}
	return res.Ok, nil
}

// Write writes data, at most NFS_MAXDATA bytes, at offset and returns
// the new attributes. The server makes it stable before replying.
func (c *Client) Write(ctx context.Context, h Fhandle, offset uint32, data []byte) (*Fattr, error) {
	var res Attrstat
	if err := c.call(ctx, NFSPROC_WRITE, &Writeargs{File: h, Offset: offset, Data: data}, &res); err != nil {
		return nil, err
	}
	return res.Attributes, nil
}

// Create creates a file, or truncates an existing regular one to the
// size of attr, unless Unset. The type bits of attr's mode create
// devices, FIFOs and sockets, as Linux does.
func (c *Client) Create(ctx context.Context, dir Fhandle, name string, attr Sattr) (*Diropokres, error) {
	var res Diropres
	if err := c.call(ctx, NFSPROC_CREATE, &Createargs{Where: dirop(dir, name), Attributes: attr}, &res); err != nil {
		return nil, err
	}
	return res.Ok, nil
}

// Mkdir creates a directory.
func (c *Client) Mkdir(ctx context.Context, dir Fhandle, name string, attr Sattr) (*Diropokres, error) {
	var res Diropres
	if err := c.call(ctx, NFSPROC_MKDIR, &Createargs{Where: dirop(dir, name), Attributes: attr}, &res); err != nil {
		return nil, err
	}
	return res.Ok, nil
}

// Symlink creates a symbolic link to target. Version 2 returns no
// handle: look the link up for one.
func (c *Client) Symlink(ctx context.Context, dir Fhandle, name, target string, attr Sattr) error {
	return c.call(ctx, NFSPROC_SYMLINK, &Symlinkargs{From: dirop(dir, name), To: Nfspath(target), Attributes: attr}, &Statres{})
}

// Remove removes a non-directory.
func (c *Client) Remove(ctx context.Context, dir Fhandle, name string) error {
	args := dirop(dir, name)
	return c.call(ctx, NFSPROC_REMOVE, &args, &Statres{})
}

// Rmdir removes an empty directory.
func (c *Client) Rmdir(ctx context.Context, dir Fhandle, name string) error {
	args := dirop(dir, name)
	return c.call(ctx, NFSPROC_RMDIR, &args, &Statres{})
}

// Rename renames fromName in fromDir to toName in toDir.
func (c *Client) Rename(ctx context.Context, fromDir Fhandle, fromName string, toDir Fhandle, toName string) error {
	return c.call(ctx, NFSPROC_RENAME, &Renameargs{From: dirop(fromDir, fromName), To: dirop(toDir, toName)}, &Statres{})
}

// Link creates a hard link to file named name in dir.
func (c *Client) Link(ctx context.Context, file, dir Fhandle, name string) error {
	return c.call(ctx, NFSPROC_LINK, &Linkargs{From: file, To: dirop(dir, name)}, &Statres{})
}

// ReadDir reads one page of at most count bytes of directory entries
// after cookie, the zero cookie being the start.
func (c *Client) ReadDir(ctx context.Context, dir Fhandle, cookie Nfscookie, count uint32) (*Dirlist, error) {
	var res Readdirres
	if err := c.call(ctx, NFSPROC_READDIR, &Readdirargs{Dir: dir, Cookie: cookie, Count: count}, &res); err != nil {
		return nil, err
	}
	return res.Ok, nil
}

// StatFS returns the space of the file system holding h.
func (c *Client) StatFS(ctx context.Context, h Fhandle) (*Statfsokres, error) {
	var res Statfsres
	if err := c.call(ctx, NFSPROC_STATFS, &h, &res); err != nil {
		return nil, err
	}
	return res.Ok, nil
}
