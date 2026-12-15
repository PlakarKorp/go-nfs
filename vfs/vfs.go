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

// Package vfs is the file system interface the NFS servers serve, with
// an in-memory and an OS directory implementation.
//
// Files are named by handles, opaque and stable for the life of a file
// across renames, as NFS requires. Errors are syscall.Errno values, or
// wrap them, so that servers map them onto protocol statuses.
package vfs

import (
	"context"
	"io/fs"
	"syscall"
	"time"
)

// MaxHandle is the largest handle an FS may hand out: the NFSv3 limit,
// below the NFSv4 one, minus what servers prepend to route handles.
const MaxHandle = 56

// Handle names a file.
type Handle []byte

// Type is a file type.
type Type uint8

// File types.
const (
	TypeRegular Type = iota + 1
	TypeDirectory
	TypeBlock
	TypeChar
	TypeSymlink
	TypeSocket
	TypeFIFO
	// TypeAttrDir is a named attribute directory and TypeNamedAttr a
	// named attribute in one, see NamedAttrs.
	TypeAttrDir
	TypeNamedAttr
)

// Attr are the attributes of a file.
type Attr struct {
	Type         Type
	Mode         uint32 // permission bits, setuid, setgid and sticky
	Nlink        uint32
	UID, GID     uint32
	Size         uint64
	Used         uint64 // bytes of storage
	Major, Minor uint32 // devices
	FSID         uint64
	FileID       uint64
	Atime        time.Time
	Mtime        time.Time
	Ctime        time.Time
	Btime        time.Time // zero when unknown
	// Change increases on every change of the file's data or attributes.
	Change uint64
	// ACL is the NFSv4 ACL of a file on a file system with ACLs, nil
	// when its mode alone decides access. Access checks follow it, so
	// file systems with ACLs fill it in; they never change a slice they
	// handed out.
	ACL []ACE
}

// SetAttr is a change of attributes; nil fields are left alone.
type SetAttr struct {
	Mode *uint32
	UID  *uint32
	GID  *uint32
	Size *uint64
	// Atime and Mtime set a time; AtimeNow and MtimeNow use the
	// server's clock.
	Atime, Mtime       *time.Time
	AtimeNow, MtimeNow bool
}

// Empty reports whether s changes nothing.
func (s *SetAttr) Empty() bool {
	return s == nil || s.Mode == nil && s.UID == nil && s.GID == nil && s.Size == nil &&
		s.Atime == nil && s.Mtime == nil && !s.AtimeNow && !s.MtimeNow
}

// Cred is the identity of a caller.
type Cred struct {
	UID  uint32
	GID  uint32
	GIDs []uint32
}

// InGroup reports whether the caller is in group gid.
func (c *Cred) InGroup(gid uint32) bool {
	if c.GID == gid {
		return true
	}
	for _, g := range c.GIDs {
		if g == gid {
			return true
		}
	}
	return false
}

type credKey struct{}

// WithCred returns a context carrying the caller's identity.
func WithCred(ctx context.Context, c *Cred) context.Context {
	return context.WithValue(ctx, credKey{}, c)
}

// CredOf returns the caller's identity, root if none.
func CredOf(ctx context.Context) *Cred {
	if c, ok := ctx.Value(credKey{}).(*Cred); ok {
		return c
	}
	return &Cred{}
}

// CreateMode is how Create treats an existing file.
type CreateMode uint8

// Create modes.
const (
	// Unchecked creates the file or opens it as is.
	Unchecked CreateMode = iota
	// Guarded fails with EEXIST if the file exists.
	Guarded
	// Exclusive succeeds on an existing file only if it was created with
	// the same verifier, so that a retransmitted create succeeds.
	Exclusive
)

// DirEntry is a directory entry. Cookie positions the next ReadDir
// after it.
type DirEntry struct {
	Name   string
	FileID uint64
	Cookie uint64
	Handle Handle
	Attr   *Attr
}

// StatFS describes the space of a file system.
type StatFS struct {
	TotalBytes, FreeBytes, AvailBytes uint64
	TotalFiles, FreeFiles, AvailFiles uint64
}

// Stability is how durable a write must be before it returns.
type Stability uint8

// Stabilities.
const (
	Unstable Stability = iota
	DataSync
	FileSync
)

// FS is a file system served over NFS.
type FS interface {
	// Root returns the handle of the root directory.
	Root() Handle
	GetAttr(ctx context.Context, h Handle) (*Attr, error)
	// SetAttr changes attributes; with a non-nil guard it fails with
	// ErrNotSync unless the file's ctime equals the guard.
	SetAttr(ctx context.Context, h Handle, s *SetAttr, guard *time.Time) (*Attr, error)
	// Lookup returns the handle and the attributes of name in dir; the
	// servers rely on both.
	Lookup(ctx context.Context, dir Handle, name string) (Handle, *Attr, error)
	// Parent returns the handle of a directory's parent; the root is
	// its own parent.
	Parent(ctx context.Context, dir Handle) (Handle, error)
	Readlink(ctx context.Context, h Handle) (string, error)
	// Read reads into p at off and reports whether it reached the end.
	Read(ctx context.Context, h Handle, p []byte, off uint64) (n int, eof bool, err error)
	// Write writes p at off and returns how durable it is.
	Write(ctx context.Context, h Handle, p []byte, off uint64, how Stability) (int, Stability, error)
	// Commit makes the writes of a range durable, count 0 meaning to
	// the end.
	Commit(ctx context.Context, h Handle, off, count uint64) error
	// WriteVerifier changes when the server may have lost unstable
	// writes: on each restart.
	WriteVerifier() [8]byte
	Create(ctx context.Context, dir Handle, name string, mode CreateMode, s *SetAttr, verf [8]byte) (Handle, *Attr, error)
	Mkdir(ctx context.Context, dir Handle, name string, s *SetAttr) (Handle, *Attr, error)
	Symlink(ctx context.Context, dir Handle, name, target string, s *SetAttr) (Handle, *Attr, error)
	Mknod(ctx context.Context, dir Handle, name string, t Type, major, minor uint32, s *SetAttr) (Handle, *Attr, error)
	Link(ctx context.Context, h Handle, dir Handle, name string) error
	Remove(ctx context.Context, dir Handle, name string) error
	Rmdir(ctx context.Context, dir Handle, name string) error
	Rename(ctx context.Context, fromDir Handle, fromName string, toDir Handle, toName string) error
	// ReadDir returns entries after cookie, "." and ".." excluded, and
	// whether it reached the end. verf identifies the directory version
	// cookies belong to; a stale one fails with ErrBadCookie.
	ReadDir(ctx context.Context, dir Handle, cookie uint64, verf [8]byte, max int) ([]DirEntry, [8]byte, bool, error)
	StatFS(ctx context.Context, h Handle) (*StatFS, error)
}

// Errors a file system returns besides the errnos.
var (
	// ErrStale is returned for a handle that no longer names a file.
	ErrStale = syscall.ESTALE
	// ErrNotSync is returned by SetAttr when the guard does not match.
	ErrNotSync = &Errno{Name: "not sync"}
	// ErrBadCookie is returned by ReadDir for a stale cookie.
	ErrBadCookie = &Errno{Name: "bad cookie"}
	// ErrNotSupported is returned for an unsupported operation.
	ErrNotSupported = syscall.EOPNOTSUPP
)

// Errno is an error with no errno equivalent.
type Errno struct{ Name string }

func (e *Errno) Error() string { return "vfs: " + e.Name }

// Xattrs is implemented by file systems with extended attributes.
type Xattrs interface {
	GetXattr(ctx context.Context, h Handle, name string) ([]byte, error)
	// SetXattr sets an attribute; create fails if it exists, replace if
	// it does not.
	SetXattr(ctx context.Context, h Handle, name string, value []byte, create, replace bool) error
	ListXattrs(ctx context.Context, h Handle) ([]string, error)
	RemoveXattr(ctx context.Context, h Handle, name string) error
}

// Sparse is implemented by file systems that track holes.
type Sparse interface {
	// Allocate reserves storage for a range.
	Allocate(ctx context.Context, h Handle, off, length uint64) error
	// Deallocate punches a hole in a range.
	Deallocate(ctx context.Context, h Handle, off, length uint64) error
	// Seek returns the offset of the next data (or hole when hole is
	// set) at or after off, and ENXIO past the end.
	Seek(ctx context.Context, h Handle, off uint64, hole bool) (uint64, error)
}

// Cloner is implemented by file systems that copy ranges cheaply.
type Cloner interface {
	// Clone shares a source range with a destination range.
	Clone(ctx context.Context, src Handle, srcOff uint64, dst Handle, dstOff, count uint64) error
	// Copy copies a range and returns how many bytes it copied.
	Copy(ctx context.Context, src Handle, srcOff uint64, dst Handle, dstOff, count uint64) (uint64, error)
}

// ACE is an NFSv4 access control entry.
type ACE struct {
	Type       uint32
	Flags      uint32
	AccessMask uint32
	Who        string
}

// ACLs is implemented by file systems with NFSv4 ACLs.
type ACLs interface {
	GetACL(ctx context.Context, h Handle) ([]ACE, error)
	SetACL(ctx context.Context, h Handle, acl []ACE) error
}

// NamedAttrs is implemented by file systems with the named attributes
// of NFSv4 (RFC 8881 5.3). A file's attribute directory, of type
// TypeAttrDir, holds files of type TypeNamedAttr only, which the FS
// methods serve as regular files: Create makes them, Lookup, ReadDir,
// Remove and Rename within the directory work on them, and Parent of the
// directory is the file. Their access follows the file's.
type NamedAttrs interface {
	// AttrDir returns the handle of a file's attribute directory, made
	// if create is set: ENOENT when there is none, EINVAL for attribute
	// directories and named attributes, which have none.
	AttrDir(ctx context.Context, h Handle, create bool) (Handle, error)
}

// FileMode returns the fs.FileMode of attributes.
func (a *Attr) FileMode() fs.FileMode {
	m := fs.FileMode(a.Mode & 0o777)
	if a.Mode&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if a.Mode&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if a.Mode&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	switch a.Type {
	case TypeDirectory, TypeAttrDir:
		m |= fs.ModeDir
	case TypeSymlink:
		m |= fs.ModeSymlink
	case TypeBlock:
		m |= fs.ModeDevice
	case TypeChar:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case TypeSocket:
		m |= fs.ModeSocket
	case TypeFIFO:
		m |= fs.ModeNamedPipe
	}
	return m
}
