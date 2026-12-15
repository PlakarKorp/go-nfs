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
	"context"
	"errors"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/locks"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Server limits.
const (
	MaxIO      = 1 << 20
	MaxName    = 255
	MaxLink    = 32000
	MaxFileLen = 1<<63 - 1
	// maxOps bounds the operations of a compound outside a session.
	maxOps = 128
)

// Server serves NFSv4.0, 4.1 and 4.2 over the exports of a table, the
// exports' paths joined into a read-only pseudo file system.
type Server struct {
	Exports *export.Table
	// Locks holds byte-range locks, shared with NLM; a private table
	// when nil.
	Locks *locks.Table
	// Lease is the lease time, 90 seconds when zero.
	Lease time.Duration
	// Grace is the time after start during which clients reclaim their
	// state and new locks are refused. Zero disables it: the server keeps
	// no state across restarts, so there is nothing to reclaim.
	Grace time.Duration
	// IDMap maps owner strings, numeric ids when nil.
	IDMap IDMapper
	// MinorVersions are the minor versions served, 0, 1 and 2 when empty.
	MinorVersions []uint32
	// Scope is the server scope of EXCHANGE_ID, the host name when empty.
	Scope string
	// Now returns the time for leases and grace, time.Now when nil.
	Now func() time.Time
	// DataServer makes the server a pNFS data server too, RFC 8881
	// 13.9.1: clients that ask to use it as one read and write with the
	// stateids of a metadata server, which are not checked.
	DataServer bool
	// LayoutErrors, if set, is told of the errors clients met on the
	// data servers of the layout of file fh, which they report with
	// LAYOUTERROR and LAYOUTRETURN (RFC 8435 9.1 and 10).
	LayoutErrors func(fh []byte, e FfIoerr4)

	st *state
}

// Register serves NFSv4 on s.
func (srv *Server) Register(s *rpc.Server) {
	if srv.Locks == nil {
		srv.Locks = &locks.Table{}
	}
	if srv.Lease == 0 {
		srv.Lease = 90 * time.Second
	}
	srv.st = newState(srv)
	s.Register(NFS4_PROGRAM, NFS_V4, map[uint32]rpc.Procedure{
		NFSPROC4_COMPOUND: srv.compound,
	})
}

func (srv *Server) minorOK(m uint32) bool {
	if len(srv.MinorVersions) == 0 {
		return m <= 2
	}
	for _, v := range srv.MinorVersions {
		if v == m {
			return true
		}
	}
	return false
}

// lastOp returns the highest operation of a minor version.
func lastOp(minor uint32) NfsOpnum4 {
	switch minor {
	case 0:
		return OP_RELEASE_LOCKOWNER
	case 1:
		return OP_RECLAIM_COMPLETE
	}
	return OP_REMOVEXATTR
}

// fh is a current or saved file handle.
type fh struct {
	raw []byte
	// exp is nil in the pseudo file system, where path names the node.
	exp  *export.Export
	h    vfs.Handle
	path string
}

func (f *fh) set() bool { return f.raw != nil }

// compound is the state of one COMPOUND.
type compound struct {
	srv   *Server
	ctx   context.Context
	call  *rpc.Call
	minor uint32
	ops   []NfsArgop4
	i     int

	cur, saved       fh
	curSid, savedSid *Stateid4

	sess *session
	cl   *client
}

func (srv *Server) compound(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	size := d.Len()
	var args COMPOUND4args
	if err := args.Tag.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	if err := args.Minorversion.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	n, err := d.ArrayLen(xdr.Unbounded)
	if err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	res := &COMPOUND4res{Tag: args.Tag}
	minor := uint32(args.Minorversion)
	if !srv.minorOK(minor) {
		res.Status = NFS4ERR_MINOR_VERS_MISMATCH
		return res, nil
	}
	if !utf8.Valid(args.Tag) {
		res.Status = NFS4ERR_INVAL
		return res, nil
	}
	// Decode every operation up front: SEQUENCE needs the count, and a
	// bad operation ends the compound there.
	var bad *NfsResop4
	for i := 0; i < n && bad == nil; i++ {
		if d.Len() < 4 {
			r := errResop(OP_ILLEGAL, NFS4ERR_BADXDR)
			bad = &r
			break
		}
		op := NfsOpnum4(int32(uint32(d.Rest()[0])<<24 | uint32(d.Rest()[1])<<16 | uint32(d.Rest()[2])<<8 | uint32(d.Rest()[3])))
		if op < OP_ACCESS || op > lastOp(minor) {
			r := errResop(OP_ILLEGAL, NFS4ERR_OP_ILLEGAL)
			bad = &r
			break
		}
		var a NfsArgop4
		if err := a.UnmarshalXDR(d); err != nil {
			r := errResop(op, NFS4ERR_BADXDR)
			bad = &r
			break
		}
		args.Argarray = append(args.Argarray, a)
	}
	if bad == nil && d.Len() != 0 {
		return nil, rpc.GarbageArgs(xdr.ErrTrailing)
	}

	c := &compound{srv: srv, ctx: ctx, call: call, minor: minor, ops: args.Argarray}
	if minor > 0 && len(c.ops) > 0 && c.ops[0].Argop == OP_SEQUENCE {
		return c.sequenced(res, bad, size)
	}
	if minor > 0 && len(c.ops) > 1 && sessionless(c.ops[:1]) {
		// RFC 8881 18.34.3, 18.35.3, 18.36.3, 18.37.3, 18.50.3.
		r := errResop(c.ops[0].Argop, NFS4ERR_NOT_ONLY_OP)
		res.Resarray, res.Status = []NfsResop4{r}, NFS4ERR_NOT_ONLY_OP
		return res, nil
	}
	if minor > 0 && len(c.ops) > 0 && !sessionless(c.ops) {
		r := errResop(c.ops[0].Argop, NFS4ERR_OP_NOT_IN_SESSION)
		res.Resarray, res.Status = []NfsResop4{r}, NFS4ERR_OP_NOT_IN_SESSION
		return res, nil
	}
	if len(c.ops) > maxOps {
		r := errResop(c.ops[0].Argop, NFS4ERR_RESOURCE)
		res.Resarray, res.Status = []NfsResop4{r}, NFS4ERR_RESOURCE
		return res, nil
	}
	c.run(res, bad, 0)
	return res, nil
}

// sessionless reports whether a 4.1 compound may run without SEQUENCE:
// a single operation that sets up or tears down sessions.
func sessionless(ops []NfsArgop4) bool {
	if len(ops) != 1 {
		// RFC 8881 18.35.3: these must then be the only operation.
		return false
	}
	switch ops[0].Argop {
	case OP_EXCHANGE_ID, OP_CREATE_SESSION, OP_DESTROY_SESSION, OP_DESTROY_CLIENTID, OP_BIND_CONN_TO_SESSION:
		return true
	}
	return false
}

// run executes the operations from index from, stopping at the first
// failure, and appends bad when every operation succeeded.
func (c *compound) run(res *COMPOUND4res, bad *NfsResop4, from int) {
	for c.i = from; c.i < len(c.ops); c.i++ {
		if err := c.ctx.Err(); err != nil {
			r := errResop(c.ops[c.i].Argop, NFS4ERR_DELAY)
			res.Resarray, res.Status = append(res.Resarray, r), NFS4ERR_DELAY
			return
		}
		r := c.dispatch(&c.ops[c.i])
		res.Resarray = append(res.Resarray, r)
		if st := r.status(); st != NFS4_OK {
			res.Status = st
			return
		}
	}
	if bad != nil {
		res.Resarray = append(res.Resarray, *bad)
		res.Status = bad.status()
	}
}

// file is the current file resolved for an operation on an export.
type file struct {
	exp  *export.Export
	fs   vfs.FS
	h    vfs.Handle
	ctx  context.Context
	cred *vfs.Cred
}

// file resolves f, checking the call against its export.
func (c *compound) file(f *fh) (*file, Nfsstat4) {
	if !f.set() {
		return nil, NFS4ERR_NOFILEHANDLE
	}
	if f.exp == nil {
		return nil, NFS4ERR_ROFS
	}
	cred, err := f.exp.Check(c.call)
	if err != nil {
		return nil, statusOf(err)
	}
	if refers(f) {
		return nil, NFS4ERR_MOVED
	}
	return &file{exp: f.exp, fs: f.exp.FS, h: f.h, ctx: export.Context(c.ctx, cred), cred: cred}, NFS4_OK
}

// curFile resolves the current file handle.
func (c *compound) curFile() (*file, Nfsstat4) { return c.file(&c.cur) }

// writable resolves the current file handle for a change.
func (c *compound) writable() (*file, Nfsstat4) {
	f, st := c.curFile()
	if st == NFS4_OK && f.exp.ReadOnly {
		return nil, NFS4ERR_ROFS
	}
	return f, st
}

func (f *file) attr() (*vfs.Attr, Nfsstat4) {
	a, err := f.fs.GetAttr(f.ctx, f.h)
	if err != nil {
		return nil, statusOf(err)
	}
	return a, NFS4_OK
}

// key is the identity of a file in the lock and share tables.
func (f *file) key() string { return string(f.exp.Handle(f.h)) }

// statusOf maps a file system or export error onto a status.
func statusOf(err error) Nfsstat4 {
	var errno syscall.Errno
	switch {
	case err == nil:
		return NFS4_OK
	case errors.Is(err, export.ErrBadHandle):
		return NFS4ERR_BADHANDLE
	case errors.Is(err, export.ErrFlavor):
		return NFS4ERR_WRONGSEC
	case errors.Is(err, export.ErrClient), errors.Is(err, export.ErrInsecure):
		return NFS4ERR_ACCESS
	case errors.Is(err, vfs.ErrBadCookie):
		return NFS4ERR_BAD_COOKIE
	case errors.Is(err, vfs.ErrNotSync):
		return NFS4ERR_NOT_SAME
	case errors.As(err, &errno):
	default:
		return NFS4ERR_SERVERFAULT
	}
	switch errno {
	case syscall.EPERM:
		return NFS4ERR_PERM
	case syscall.ENOENT:
		return NFS4ERR_NOENT
	case syscall.EIO:
		return NFS4ERR_IO
	case syscall.ENXIO:
		return NFS4ERR_NXIO
	case syscall.EACCES:
		return NFS4ERR_ACCESS
	case syscall.EEXIST:
		return NFS4ERR_EXIST
	case syscall.EXDEV:
		return NFS4ERR_XDEV
	case syscall.ENOTDIR:
		return NFS4ERR_NOTDIR
	case syscall.EISDIR:
		return NFS4ERR_ISDIR
	case syscall.EINVAL:
		return NFS4ERR_INVAL
	case syscall.EFBIG:
		return NFS4ERR_FBIG
	case syscall.ENOSPC:
		return NFS4ERR_NOSPC
	case syscall.EROFS:
		return NFS4ERR_ROFS
	case syscall.EMLINK:
		return NFS4ERR_MLINK
	case syscall.ENAMETOOLONG:
		return NFS4ERR_NAMETOOLONG
	case syscall.ENOTEMPTY:
		return NFS4ERR_NOTEMPTY
	case syscall.EDQUOT:
		return NFS4ERR_DQUOT
	case syscall.ESTALE:
		return NFS4ERR_STALE
	case syscall.EBADF:
		return NFS4ERR_BADHANDLE
	case syscall.EOPNOTSUPP, syscall.ENOSYS:
		return NFS4ERR_NOTSUPP
	case syscall.ELOOP:
		return NFS4ERR_SYMLINK
	case syscall.EAGAIN:
		return NFS4ERR_DELAY
	case syscall.ENODATA:
		return NFS4ERR_NOXATTR
	case syscall.E2BIG, syscall.ERANGE:
		return NFS4ERR_XATTR2BIG
	}
	return NFS4ERR_IO
}

// checkName validates a component of a name to look up or create.
func checkName(name Component4) (string, Nfsstat4) {
	switch {
	case len(name) == 0:
		return "", NFS4ERR_INVAL
	case len(name) > MaxName:
		return "", NFS4ERR_NAMETOOLONG
	case !utf8.Valid(name):
		return "", NFS4ERR_INVAL
	}
	s := string(name)
	if s == "." || s == ".." {
		return "", NFS4ERR_BADNAME
	}
	for _, r := range s {
		if r == '/' || r == 0 {
			return "", NFS4ERR_BADCHAR
		}
	}
	return s, NFS4_OK
}

// isDir reports whether t lists names: a directory or a named
// attribute directory.
func isDir(t vfs.Type) bool { return t == vfs.TypeDirectory || t == vfs.TypeAttrDir }

// isReg reports whether t holds data: a regular file or a named
// attribute.
func isReg(t vfs.Type) bool { return t == vfs.TypeRegular || t == vfs.TypeNamedAttr }

// notDir is the status of a directory operation on a file of type t.
func (c *compound) notDir(t vfs.Type) Nfsstat4 {
	if t == vfs.TypeSymlink {
		return NFS4ERR_SYMLINK
	}
	return NFS4ERR_NOTDIR
}

// wrongType is the status of a regular file operation on a file of
// type t.
func (c *compound) wrongType(t vfs.Type) Nfsstat4 {
	switch {
	case isDir(t):
		return NFS4ERR_ISDIR
	case t == vfs.TypeSymlink:
		return NFS4ERR_SYMLINK
	case c.minor > 0:
		return NFS4ERR_WRONG_TYPE
	}
	return NFS4ERR_INVAL
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
