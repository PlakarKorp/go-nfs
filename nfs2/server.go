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

package nfs2

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"syscall"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// MaxFileSize is the largest size version 2's 32-bit sizes and offsets
// reach. The server refuses to describe or grow a file past it with
// NFSERR_FBIG rather than send a size a client would read short.
const MaxFileSize = math.MaxUint32

// Server serves NFS2 over the exports of a table.
//
// A handle is the export's handle zero-padded to 32 bytes, as MOUNT
// version 1 hands out the root's, so an export is served over version 2
// when its file system's handles all have the length of its root's, at
// most 28 bytes: memfs and osfs qualify, other file systems get
// NFSERR_STALE or NFSERR_IO instead of a handle that would not route
// back.
type Server struct {
	Exports *export.Table
}

// Register serves NFS2 on s.
func (srv *Server) Register(s *rpc.Server) {
	void := func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) { return nil, nil }
	s.Register(NFS_PROGRAM, NFS_V2, map[uint32]rpc.Procedure{
		NFSPROC_GETATTR:    srv.getattr,
		NFSPROC_SETATTR:    srv.setattr,
		NFSPROC_ROOT:       void, // obsolete, as knfsd answers it
		NFSPROC_LOOKUP:     srv.lookup,
		NFSPROC_READLINK:   srv.readlink,
		NFSPROC_READ:       srv.read,
		NFSPROC_WRITECACHE: void,
		NFSPROC_WRITE:      srv.write,
		NFSPROC_CREATE:     srv.create,
		NFSPROC_REMOVE:     srv.remove,
		NFSPROC_RENAME:     srv.rename,
		NFSPROC_LINK:       srv.link,
		NFSPROC_SYMLINK:    srv.symlink,
		NFSPROC_MKDIR:      srv.mkdir,
		NFSPROC_RMDIR:      srv.rmdir,
		NFSPROC_READDIR:    srv.readdir,
		NFSPROC_STATFS:     srv.statfs,
	})
}

var errHandle = &vfs.Errno{Name: "handle does not fit NFSv2"}

// statusOf maps a file system or export error onto a status.
func statusOf(err error) Nfsstat {
	switch {
	case errors.Is(err, export.ErrBadHandle), errors.Is(err, syscall.EBADF):
		return NFSERR_STALE // version 2 has no BADHANDLE, knfsd sends STALE
	case errors.Is(err, export.ErrClient), errors.Is(err, export.ErrInsecure):
		return NFSERR_ACCES
	}
	return StatusOf(err)
}

// request is a call resolved to an export, a handle and an identity.
type request struct {
	ctx  context.Context
	exp  *export.Export
	fs   vfs.FS
	h    vfs.Handle
	cred *vfs.Cred
}

// resolve checks a call against the export of handle fh. It returns
// authentication errors as RPC errors and others as a status.
func (srv *Server) resolve(ctx context.Context, call *rpc.Call, fh Fhandle) (*request, Nfsstat, error) {
	exp, h, err := srv.Exports.Resolve(fh[:])
	if err != nil {
		return nil, statusOf(err), nil
	}
	n := len(exp.FS.Root())
	if 4+n > NFS_FHSIZE || slices.ContainsFunc(h[n:], func(b byte) bool { return b != 0 }) {
		return nil, NFSERR_STALE, nil
	}
	cred, err := exp.Check(call)
	if errors.Is(err, export.ErrFlavor) {
		return nil, 0, &rpc.AuthError{Stat: rpc.AUTH_TOOWEAK}
	}
	if err != nil {
		return nil, statusOf(err), nil
	}
	return &request{ctx: export.Context(ctx, cred), exp: exp, fs: exp.FS, h: h[:n], cred: cred}, NFS_OK, nil
}

// fhandle returns the version 2 handle of h.
func (r *request) fhandle(h vfs.Handle) (Fhandle, error) {
	var out Fhandle
	if len(h) != len(r.fs.Root()) {
		return out, errHandle
	}
	copy(out[:], r.exp.Handle(h))
	return out, nil
}

// File type bits of the mode, which version 2 carries.
const (
	sIFMT   = 0o170000
	sIFIFO  = 0o010000
	sIFCHR  = 0o020000
	sIFDIR  = 0o040000
	sIFBLK  = 0o060000
	sIFREG  = 0o100000
	sIFLNK  = 0o120000
	sIFSOCK = 0o140000
)

// fifoDev is the rdev of an NFCHR that is a FIFO, the convention of
// knfsd's nfs_ftypes and of Linux clients.
const fifoDev = math.MaxUint32

var ftypes = map[vfs.Type]struct {
	t   Ftype
	fmt uint32
}{
	vfs.TypeRegular:   {NFREG, sIFREG},
	vfs.TypeDirectory: {NFDIR, sIFDIR},
	vfs.TypeBlock:     {NFBLK, sIFBLK},
	vfs.TypeChar:      {NFCHR, sIFCHR},
	vfs.TypeSymlink:   {NFLNK, sIFLNK},
	vfs.TypeSocket:    {NFSOCK, sIFSOCK},
	vfs.TypeFIFO:      {NFCHR, sIFIFO},
}

// encodeDev and decodeDev are Linux's new_encode_dev and new_decode_dev,
// the rdev encoding knfsd and Linux clients use.
func encodeDev(major, minor uint32) uint32 {
	return minor&0xff | major&0xfff<<8 | (minor&^0xff)<<12
}

func decodeDev(dev uint32) (major, minor uint32) {
	return dev & 0xfff00 >> 8, dev&0xff | dev>>12&0xfff00
}

// fold keeps the low 32 bits of a 32-bit value and mixes in the high
// ones of a larger one, where knfsd truncates.
func fold(x uint64) uint32 { return uint32(x) ^ uint32(x>>32) }

// fattr returns the attributes of a file, EFBIG when its size does not
// fit 32 bits. Blocks are 512-byte ones, as Linux both sends and reads
// them.
func fattr(a *vfs.Attr) (*Fattr, error) {
	if a.Size > MaxFileSize {
		return nil, syscall.EFBIG
	}
	ft := ftypes[a.Type]
	rdev := uint32(fifoDev)
	if a.Type == vfs.TypeBlock || a.Type == vfs.TypeChar {
		rdev = encodeDev(a.Major, a.Minor)
	}
	return &Fattr{
		Type:      ft.t,
		Mode:      ft.fmt | a.Mode&0o7777,
		Nlink:     a.Nlink,
		Uid:       a.UID,
		Gid:       a.GID,
		Size:      uint32(a.Size),
		Blocksize: 512,
		Rdev:      rdev,
		Blocks:    uint32(min((a.Used+511)/512, math.MaxUint32)),
		Fsid:      fold(a.FSID),
		Fileid:    fold(a.FileID),
		Atime:     TimevalOf(a.Atime),
		Mtime:     TimevalOf(a.Mtime),
		Ctime:     TimevalOf(a.Ctime),
	}, nil
}

func attrstat(a *vfs.Attr, err error) *Attrstat {
	var fa *Fattr
	if err == nil {
		fa, err = fattr(a)
	}
	if err != nil {
		return &Attrstat{Status: statusOf(err)}
	}
	return &Attrstat{Status: NFS_OK, Attributes: fa}
}

func (r *request) attrstat(h vfs.Handle) *Attrstat {
	return attrstat(r.fs.GetAttr(r.ctx, h))
}

func (r *request) diropres(h vfs.Handle, a *vfs.Attr, err error) *Diropres {
	var fh Fhandle
	var fa *Fattr
	if err == nil {
		fh, err = r.fhandle(h)
	}
	if err == nil {
		fa, err = fattr(a)
	}
	if err != nil {
		return &Diropres{Status: statusOf(err)}
	}
	return &Diropres{Status: NFS_OK, Ok: &Diropokres{File: fh, Attributes: *fa}}
}

// serverTime in the microseconds of a time asks for the server's clock:
// Linux clients send it for utimes(NULL), knfsd's nfsd_sattr_to_iattr
// honours it.
const serverTime = 1000000

func timeArg(t Timeval) (set *Timeval, now bool, err error) {
	switch {
	case t.Seconds == Unset || t.Useconds == Unset:
		return nil, false, nil
	case t.Useconds == serverTime:
		return nil, true, nil
	case t.Useconds > serverTime:
		return nil, false, syscall.EINVAL
	}
	return &t, false, nil
}

// setAttr returns the change of a sattr, whose Unset fields are left
// alone and whose mode's type bits are ignored.
func setAttr(s *Sattr) (*vfs.SetAttr, error) {
	var v vfs.SetAttr
	field := func(x uint32) *uint32 {
		if x == Unset {
			return nil
		}
		return &x
	}
	if v.Mode = field(s.Mode); v.Mode != nil {
		*v.Mode &= 0o7777
	}
	v.UID, v.GID = field(s.Uid), field(s.Gid)
	if s.Size != Unset {
		z := uint64(s.Size)
		v.Size = &z
	}
	at, atNow, err := timeArg(s.Atime)
	if err != nil {
		return nil, err
	}
	mt, mtNow, err := timeArg(s.Mtime)
	if err != nil {
		return nil, err
	}
	if at != nil {
		t := at.Time()
		v.Atime = &t
	}
	if mt != nil {
		t := mt.Time()
		v.Mtime = &t
	}
	v.AtimeNow, v.MtimeNow = atNow, mtNow
	return &v, nil
}

func decode[T any, P interface {
	*T
	xdr.Unmarshaler
}](d *xdr.Decoder) (*T, error) {
	v := P(new(T))
	if err := v.UnmarshalXDR(d); err != nil {
		return nil, rpc.GarbageArgs(err)
	}
	return v, nil
}

func (srv *Server) getattr(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Fhandle](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, *args)
	if r == nil {
		return &Attrstat{Status: st}, err
	}
	return r.attrstat(r.h), nil
}

func (srv *Server) setattr(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Sattrargs](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, args.File)
	if r == nil {
		return &Attrstat{Status: st}, err
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &Attrstat{Status: statusOf(err)}, nil
	}
	if r.exp.ReadOnly {
		return &Attrstat{Status: NFSERR_ROFS}, nil
	}
	s, err := setAttr(&args.Attributes)
	if err == nil {
		err = vfs.CheckSetAttr(r.cred, pre, s)
	}
	if err != nil {
		return &Attrstat{Status: statusOf(err)}, nil
	}
	if (s.UID != nil || s.GID != nil) && s.Mode == nil {
		s.Mode = vfs.ClearSetID(r.cred, pre)
	}
	return attrstat(r.fs.SetAttr(r.ctx, r.h, s, nil)), nil
}

func (srv *Server) lookup(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Diropargs](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, args.Dir)
	if r == nil {
		return &Diropres{Status: st}, err
	}
	dir, err := r.fs.GetAttr(r.ctx, r.h)
	switch {
	case err != nil:
		return &Diropres{Status: statusOf(err)}, nil
	case dir.Type != vfs.TypeDirectory:
		return &Diropres{Status: NFSERR_NOTDIR}, nil
	case !vfs.Allowed(r.cred, dir, vfs.MayExec):
		return &Diropres{Status: NFSERR_ACCES}, nil
	}
	if args.Name == ".." && string(r.h) == string(r.fs.Root()) {
		// The export root is its own parent: no escaping upward.
		return r.diropres(r.h, dir, nil), nil
	}
	return r.diropres(r.fs.Lookup(r.ctx, r.h, string(args.Name))), nil
}

func (srv *Server) readlink(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Fhandle](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, *args)
	if r == nil {
		return &Readlinkres{Status: st}, err
	}
	t, err := r.fs.Readlink(r.ctx, r.h)
	switch {
	case err != nil:
		return &Readlinkres{Status: statusOf(err)}, nil
	case len(t) > NFS_MAXPATHLEN:
		return &Readlinkres{Status: NFSERR_NAMETOOLONG}, nil
	}
	return &Readlinkres{Status: NFS_OK, Data: Nfspath(t)}, nil
}

// regular checks the caller may read or write (perm) file a: the owner
// may, as an open file descriptor would.
func (r *request) regular(a *vfs.Attr, perm uint32) Nfsstat {
	switch {
	case a.Type == vfs.TypeDirectory:
		return NFSERR_ISDIR
	case a.Type != vfs.TypeRegular:
		return NFSERR_INVAL
	case a.UID == r.cred.UID, vfs.Allowed(r.cred, a, perm):
		return NFS_OK
	case perm == vfs.MayRead && vfs.Allowed(r.cred, a, vfs.MayExec):
		return NFS_OK
	}
	return NFSERR_ACCES
}

func (srv *Server) read(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Readargs](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, args.File)
	if r == nil {
		return &Readres{Status: st}, err
	}
	a, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &Readres{Status: statusOf(err)}, nil
	}
	if st := r.regular(a, vfs.MayRead); st != NFS_OK {
		return &Readres{Status: st}, nil
	}
	buf := make([]byte, min(args.Count, NFS_MAXDATA))
	n, _, err := r.fs.Read(r.ctx, r.h, buf, uint64(args.Offset))
	if err != nil {
		return &Readres{Status: statusOf(err)}, nil
	}
	post := r.attrstat(r.h)
	if post.Status != NFS_OK {
		return &Readres{Status: post.Status}, nil
	}
	return &Readres{Status: NFS_OK, Ok: &Readokres{Attributes: *post.Attributes, Data: buf[:n]}}, nil
}

func (srv *Server) write(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Writeargs](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, args.File)
	if r == nil {
		return &Attrstat{Status: st}, err
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &Attrstat{Status: statusOf(err)}, nil
	}
	st = r.regular(pre, vfs.MayWrite)
	switch {
	case r.exp.ReadOnly:
		st = NFSERR_ROFS
	case st == NFS_OK && uint64(args.Offset)+uint64(len(args.Data)) > MaxFileSize:
		st = NFSERR_FBIG
	case st == NFS_OK:
		st = statusOf(r.writeStable(args.Data, uint64(args.Offset)))
	}
	if st != NFS_OK {
		return &Attrstat{Status: st}, nil
	}
	if m := vfs.ClearSetID(r.cred, pre); m != nil {
		_, _ = r.fs.SetAttr(r.ctx, r.h, &vfs.SetAttr{Mode: m}, nil) // best effort, as Linux
	}
	return r.attrstat(r.h), nil
}

// writeStable writes all of p and makes it stable: version 2 replies
// carry no count and promise the data is on stable storage.
func (r *request) writeStable(p []byte, off uint64) error {
	how := vfs.FileSync
	for done := 0; done < len(p); {
		n, h, err := r.fs.Write(r.ctx, r.h, p[done:], off+uint64(done), vfs.FileSync)
		if err != nil {
			return err
		}
		if n == 0 {
			return syscall.EIO
		}
		done += n
		how = min(how, h)
	}
	if how < vfs.FileSync {
		return r.fs.Commit(r.ctx, r.h, off, uint64(len(p)))
	}
	return nil
}

// dirop checks that the caller may add or remove entries of dir.
func (r *request) dirop(dir *vfs.Attr) Nfsstat {
	switch {
	case r.exp.ReadOnly:
		return NFSERR_ROFS
	case dir.Type != vfs.TypeDirectory:
		return NFSERR_NOTDIR
	case !vfs.Allowed(r.cred, dir, vfs.MayWrite|vfs.MayExec):
		return NFSERR_ACCES
	}
	return NFS_OK
}

// dirReq resolves a directory whose entries a procedure changes, checks
// the caller may, and returns its attributes.
func (srv *Server) dirReq(ctx context.Context, call *rpc.Call, dir Fhandle) (*request, *vfs.Attr, Nfsstat, error) {
	r, st, err := srv.resolve(ctx, call, dir)
	if r == nil {
		return nil, nil, st, err
	}
	pre, st := r.dirAttr()
	if st != NFS_OK {
		return nil, nil, st, nil
	}
	return r, pre, NFS_OK, nil
}

// dirAttr returns the attributes of a directory whose entries the caller
// changes, once it checked the caller may.
func (r *request) dirAttr() (*vfs.Attr, Nfsstat) {
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return nil, statusOf(err)
	}
	return pre, r.dirop(pre)
}

func (srv *Server) create(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Createargs](d)
	if err != nil {
		return nil, err
	}
	r, _, st, err := srv.dirReq(ctx, call, args.Where.Dir)
	if r == nil {
		return &Diropres{Status: st}, err
	}
	s, err := setAttr(&args.Attributes)
	if err != nil {
		return &Diropres{Status: statusOf(err)}, nil
	}
	return r.diropres(r.createNode(string(args.Where.Name), args.Attributes.Mode, s)), nil
}

// createNode creates the file of a CREATE, whose mode's type bits make
// special files as knfsd's nfsd_proc_create does: an NFCHR without a
// size is a FIFO, the size of a device is its rdev.
func (r *request) createNode(name string, mode uint32, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	if mode == Unset {
		mode = 0
	}
	t := vfs.TypeFIFO
	switch mode & sIFMT {
	case 0, sIFREG:
		if s.Size != nil {
			// Truncating an existing file needs write permission on it.
			if _, a, err := r.fs.Lookup(r.ctx, r.h, name); err == nil &&
				a.Type == vfs.TypeRegular && r.regular(a, vfs.MayWrite) != NFS_OK {
				return nil, nil, syscall.EACCES
			}
		}
		return r.fs.Create(r.ctx, r.h, name, vfs.Unchecked, s, [8]byte{})
	case sIFCHR, sIFBLK:
		if s.Size == nil {
			if mode&sIFMT == sIFBLK {
				return nil, nil, syscall.EINVAL
			}
			break // a FIFO
		}
		if r.cred.UID != 0 {
			return nil, nil, syscall.EPERM
		}
		major, minor := decodeDev(uint32(*s.Size))
		s.Size, t = nil, vfs.TypeChar
		if mode&sIFMT == sIFBLK {
			t = vfs.TypeBlock
		}
		return r.fs.Mknod(r.ctx, r.h, name, t, major, minor, s)
	case sIFIFO:
	case sIFSOCK:
		t = vfs.TypeSocket
	default:
		return nil, nil, syscall.EINVAL
	}
	s.Size = nil
	return r.fs.Mknod(r.ctx, r.h, name, t, 0, 0, s)
}

func (srv *Server) mkdir(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Createargs](d)
	if err != nil {
		return nil, err
	}
	r, _, st, err := srv.dirReq(ctx, call, args.Where.Dir)
	if r == nil {
		return &Diropres{Status: st}, err
	}
	s, err := setAttr(&args.Attributes)
	if err != nil {
		return &Diropres{Status: statusOf(err)}, nil
	}
	return r.diropres(r.fs.Mkdir(r.ctx, r.h, string(args.Where.Name), s)), nil
}

func (srv *Server) symlink(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Symlinkargs](d)
	if err != nil {
		return nil, err
	}
	r, _, st, err := srv.dirReq(ctx, call, args.From.Dir)
	if r == nil {
		return &Statres{Status: st}, err
	}
	s, err := setAttr(&args.Attributes)
	if err == nil {
		_, _, err = r.fs.Symlink(r.ctx, r.h, string(args.From.Name), string(args.To), s)
	}
	return &Statres{Status: statusOf(err)}, nil
}

func (srv *Server) removeLike(ctx context.Context, call *rpc.Call, d *xdr.Decoder, dir bool) (xdr.Marshaler, error) {
	args, err := decode[Diropargs](d)
	if err != nil {
		return nil, err
	}
	r, pre, st, err := srv.dirReq(ctx, call, args.Dir)
	if r == nil {
		return &Statres{Status: st}, err
	}
	name := string(args.Name)
	_, a, err := r.fs.Lookup(r.ctx, r.h, name)
	if err == nil && !vfs.CanDelete(r.cred, pre, a) {
		// dirop allowed the directory: the sticky bit refuses, as
		// unlink(2) does with EPERM.
		err = syscall.EPERM
	}
	if err == nil {
		if dir {
			err = r.fs.Rmdir(r.ctx, r.h, name)
		} else {
			err = r.fs.Remove(r.ctx, r.h, name)
		}
	}
	return &Statres{Status: statusOf(err)}, nil
}

func (srv *Server) remove(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	return srv.removeLike(ctx, call, d, false)
}

func (srv *Server) rmdir(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	return srv.removeLike(ctx, call, d, true)
}

func (srv *Server) rename(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Renameargs](d)
	if err != nil {
		return nil, err
	}
	fr, st, err := srv.resolve(ctx, call, args.From.Dir)
	if fr == nil {
		return &Statres{Status: st}, err
	}
	tr, st, err := srv.resolve(ctx, call, args.To.Dir)
	switch {
	case tr == nil:
		return &Statres{Status: st}, err
	case fr.exp != tr.exp:
		return &Statres{Status: NFSERR_ACCES}, nil // EXDEV, as knfsd maps it
	}
	fpre, st := fr.dirAttr()
	if st != NFS_OK {
		return &Statres{Status: st}, nil
	}
	tpre, st := tr.dirAttr()
	if st != NFS_OK {
		return &Statres{Status: st}, nil
	}
	_, a, err := fr.fs.Lookup(fr.ctx, fr.h, string(args.From.Name))
	switch {
	case err != nil:
		return &Statres{Status: statusOf(err)}, nil
	case !vfs.CanDelete(fr.cred, fpre, a):
		return &Statres{Status: NFSERR_PERM}, nil // the sticky bit, as in removeLike
	}
	if _, t, err := tr.fs.Lookup(tr.ctx, tr.h, string(args.To.Name)); err == nil && !vfs.CanDelete(tr.cred, tpre, t) {
		return &Statres{Status: NFSERR_PERM}, nil
	}
	return &Statres{Status: statusOf(fr.fs.Rename(fr.ctx, fr.h, string(args.From.Name), tr.h, string(args.To.Name)))}, nil
}

func (srv *Server) link(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Linkargs](d)
	if err != nil {
		return nil, err
	}
	fr, st, err := srv.resolve(ctx, call, args.From)
	if fr == nil {
		return &Statres{Status: st}, err
	}
	dr, st, err := srv.resolve(ctx, call, args.To.Dir)
	switch {
	case dr == nil:
		return &Statres{Status: st}, err
	case fr.exp != dr.exp:
		return &Statres{Status: NFSERR_ACCES}, nil // EXDEV, as knfsd maps it
	}
	if _, st := dr.dirAttr(); st != NFS_OK {
		return &Statres{Status: st}, nil
	}
	return &Statres{Status: statusOf(dr.fs.Link(dr.ctx, fr.h, dr.h, string(args.To.Name)))}, nil
}

// cookie32 maps a file system cookie onto a 4-byte one, keeping their
// order: small cookies as they are, the others by their top 31 bits.
// Cookies sharing a 4-byte one never straddle two READDIR replies, so
// that resuming after the largest one they stand for, cookie64, skips
// nothing. This needs cookies above 2^31 to grow along the directory,
// as osfs's do.
func cookie32(c uint64) uint32 {
	if c < 1<<31 {
		return uint32(c)
	}
	return 1<<31 | uint32(c>>33)
}

func cookie64(c uint32) uint64 {
	if c < 1<<31 {
		return uint64(c)
	}
	return uint64(c&^(1<<31))<<33 | (1<<33 - 1)
}

// xdrStr is the encoded size of a string of n bytes.
func xdrStr(n int) int { return 4 + (n+3)&^3 }

func (srv *Server) readdir(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Readdirargs](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, args.Dir)
	if r == nil {
		return &Readdirres{Status: st}, err
	}
	dir, err := r.fs.GetAttr(r.ctx, r.h)
	switch {
	case err != nil:
		return &Readdirres{Status: statusOf(err)}, nil
	case dir.Type != vfs.TypeDirectory:
		return &Readdirres{Status: NFSERR_NOTDIR}, nil
	case !vfs.Allowed(r.cred, dir, vfs.MayRead):
		return &Readdirres{Status: NFSERR_ACCES}, nil
	}
	out, eof, err := r.readEntries(cookie64(binary.BigEndian.Uint32(args.Cookie[:])), int(min(args.Count, NFS_MAXDATA))-3*4)
	if err != nil {
		return &Readdirres{Status: statusOf(err)}, nil
	}
	var head *Entry
	for i := len(out) - 1; i >= 0; i-- {
		e := &Entry{Fileid: fold(out[i].FileID), Name: Filename(out[i].Name), Nextentry: head}
		binary.BigEndian.PutUint32(e.Cookie[:], cookie32(out[i].Cookie))
		head = e
	}
	return &Readdirres{Status: NFS_OK, Ok: &Dirlist{Entries: head, Eof: eof}}, nil
}

// readEntries reads the entries after cookie whose encoding fits budget
// bytes, ending between two distinct 4-byte cookies.
func (r *request) readEntries(cookie uint64, budget int) ([]vfs.DirEntry, bool, error) {
	var out []vfs.DirEntry
	for {
		entries, _, eof, err := r.fs.ReadDir(r.ctx, r.h, cookie, [8]byte{}, 256)
		if err != nil {
			return nil, false, err
		}
		for _, e := range entries {
			n := 3*4 + xdrStr(len(e.Name)) // value follows, fileid, cookie
			if budget >= n {
				budget -= n
				out = append(out, e)
				cookie = e.Cookie
				continue
			}
			for len(out) > 0 && cookie32(out[len(out)-1].Cookie) == cookie32(e.Cookie) {
				out = out[:len(out)-1]
			}
			if len(out) == 0 {
				// Nothing fits: an empty reply would have the
				// client ask again forever.
				return nil, false, syscall.EIO
			}
			return out, false, nil
		}
		if eof || len(entries) == 0 {
			return out, true, nil
		}
	}
}

func (srv *Server) statfs(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[Fhandle](d)
	if err != nil {
		return nil, err
	}
	r, st, err := srv.resolve(ctx, call, *args)
	if r == nil {
		return &Statfsres{Status: st}, err
	}
	s, err := r.fs.StatFS(r.ctx, r.h)
	if err != nil {
		return &Statfsres{Status: statusOf(err)}, nil
	}
	// Grow the block size until the counts fit 32 bits.
	bsize := uint64(4096)
	for bsize < 1<<31 && s.TotalBytes/bsize > math.MaxUint32 {
		bsize <<= 1
	}
	blocks := func(b uint64) uint32 { return uint32(min(b/bsize, math.MaxUint32)) }
	return &Statfsres{Status: NFS_OK, Ok: &Statfsokres{
		Tsize: NFS_MAXDATA, Bsize: uint32(bsize),
		Blocks: blocks(s.TotalBytes), Bfree: blocks(s.FreeBytes), Bavail: blocks(s.AvailBytes),
	}}, nil
}
