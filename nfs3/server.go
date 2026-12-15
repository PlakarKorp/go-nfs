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

package nfs3

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Server limits advertised by FSINFO.
const (
	MaxIO      = 1 << 20
	PrefDir    = 64 << 10
	MaxFileLen = 1<<63 - 1
)

// maxUDP is the largest READ, READDIR or WRITE payload over UDP: with
// its headers it must fit a datagram this system sends.
var maxUDP = min(32<<10, uint32(rpc.DatagramLimit()-1024)&^4095)

// maxIO is the largest READ or READDIR reply over the call's transport,
// as FSINFO advertises it.
func maxIO(call *rpc.Call) uint32 {
	if call.Request.Conn == nil {
		return maxUDP
	}
	return MaxIO
}

// Server serves NFS3 over the exports of a table.
type Server struct {
	Exports *export.Table
}

// Register serves NFS3 on s.
func (srv *Server) Register(s *rpc.Server) {
	s.Register(NFS_PROGRAM, NFS_V3, map[uint32]rpc.Procedure{
		NFSPROC3_GETATTR:     srv.getattr,
		NFSPROC3_SETATTR:     srv.setattr,
		NFSPROC3_LOOKUP:      srv.lookup,
		NFSPROC3_ACCESS:      srv.access,
		NFSPROC3_READLINK:    srv.readlink,
		NFSPROC3_READ:        srv.read,
		NFSPROC3_WRITE:       srv.write,
		NFSPROC3_CREATE:      srv.create,
		NFSPROC3_MKDIR:       srv.mkdir,
		NFSPROC3_SYMLINK:     srv.symlink,
		NFSPROC3_MKNOD:       srv.mknod,
		NFSPROC3_REMOVE:      srv.remove,
		NFSPROC3_RMDIR:       srv.rmdir,
		NFSPROC3_RENAME:      srv.rename,
		NFSPROC3_LINK:        srv.link,
		NFSPROC3_READDIR:     srv.readdir,
		NFSPROC3_READDIRPLUS: srv.readdirplus,
		NFSPROC3_FSSTAT:      srv.fsstat,
		NFSPROC3_FSINFO:      srv.fsinfo,
		NFSPROC3_PATHCONF:    srv.pathconf,
		NFSPROC3_COMMIT:      srv.commit,
	})
}

// statusOf maps a file system or export error onto a status.
func statusOf(err error) Nfsstat3 {
	switch {
	case err == nil:
		return NFS3_OK
	case errors.Is(err, export.ErrBadHandle), errors.Is(err, syscall.EBADF):
		return NFS3ERR_BADHANDLE
	case errors.Is(err, vfs.ErrNotSync):
		return NFS3ERR_NOT_SYNC
	case errors.Is(err, vfs.ErrBadCookie):
		return NFS3ERR_BAD_COOKIE
	case errors.Is(err, export.ErrClient), errors.Is(err, export.ErrInsecure):
		return NFS3ERR_ACCES
	case errors.Is(err, syscall.ENODATA):
		return NFS3ERR_IO
	case errors.Is(err, syscall.ENXIO):
		return NFS3ERR_NXIO
	case errors.Is(err, errBadType):
		return NFS3ERR_BADTYPE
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

// resolve checks a call against the export of handle h.
func (srv *Server) resolve(ctx context.Context, call *rpc.Call, h []byte) (*request, error) {
	exp, fh, err := srv.Exports.Resolve(h)
	if err != nil {
		return nil, err
	}
	cred, err := exp.Check(call)
	if errors.Is(err, export.ErrFlavor) {
		return nil, &rpc.AuthError{Stat: rpc.AUTH_TOOWEAK}
	}
	if err != nil {
		return nil, err
	}
	return &request{ctx: export.Context(ctx, cred), exp: exp, fs: exp.FS, h: fh, cred: cred}, nil
}

// rpcErr passes the authentication errors of resolve through as RPC
// errors and turns others into a status.
func rpcErr(err error) (Nfsstat3, error) {
	var ae *rpc.AuthError
	if errors.As(err, &ae) {
		return 0, err
	}
	return statusOf(err), nil
}

func (r *request) handle(h vfs.Handle) []byte { return r.exp.Handle(h) }

func typeOf(t vfs.Type) Ftype3 {
	switch t {
	case vfs.TypeDirectory:
		return NF3DIR
	case vfs.TypeBlock:
		return NF3BLK
	case vfs.TypeChar:
		return NF3CHR
	case vfs.TypeSymlink:
		return NF3LNK
	case vfs.TypeSocket:
		return NF3SOCK
	case vfs.TypeFIFO:
		return NF3FIFO
	}
	return NF3REG
}

// Fattr returns the NFS3 attributes of a file.
func Fattr(a *vfs.Attr) Fattr3 {
	return Fattr3{
		Type:   typeOf(a.Type),
		Mode:   Mode3(a.Mode & 0o7777),
		Nlink:  Uint32(a.Nlink),
		Uid:    Uid3(a.UID),
		Gid:    Gid3(a.GID),
		Size:   Size3(a.Size),
		Used:   Size3(a.Used),
		Rdev:   Specdata3{Specdata1: Uint32(a.Major), Specdata2: Uint32(a.Minor)},
		Fsid:   Uint64(a.FSID),
		Fileid: Fileid3(a.FileID),
		Atime:  TimeOf(a.Atime),
		Mtime:  TimeOf(a.Mtime),
		Ctime:  TimeOf(a.Ctime),
	}
}

func postOp(a *vfs.Attr) PostOpAttr {
	if a == nil {
		return PostOpAttr{}
	}
	f := Fattr(a)
	return PostOpAttr{AttributesFollow: true, Attributes: &f}
}

func preOp(a *vfs.Attr) PreOpAttr {
	return PreOpAttr{AttributesFollow: true, Attributes: &WccAttr{Size: Size3(a.Size), Mtime: TimeOf(a.Mtime), Ctime: TimeOf(a.Ctime)}}
}

// attrs returns the attributes of h, nil when they cannot be read.
func (r *request) attrs(h vfs.Handle) *vfs.Attr {
	a, err := r.fs.GetAttr(r.ctx, h)
	if err != nil {
		return nil
	}
	return a
}

func (r *request) wcc(pre *vfs.Attr, h vfs.Handle) WccData {
	return WccData{Before: preOp(pre), After: postOp(r.attrs(h))}
}

func sattr(s *Sattr3) *vfs.SetAttr {
	var v vfs.SetAttr
	if s.Mode.SetIt {
		m := uint32(s.Mode.Mode)
		v.Mode = &m
	}
	if s.Uid.SetIt {
		u := uint32(s.Uid.Uid)
		v.UID = &u
	}
	if s.Gid.SetIt {
		g := uint32(s.Gid.Gid)
		v.GID = &g
	}
	if s.Size.SetIt {
		z := uint64(s.Size.Size)
		v.Size = &z
	}
	switch s.Atime.SetIt {
	case SET_TO_SERVER_TIME:
		v.AtimeNow = true
	case SET_TO_CLIENT_TIME:
		t := s.Atime.Atime.Time()
		v.Atime = &t
	}
	switch s.Mtime.SetIt {
	case SET_TO_SERVER_TIME:
		v.MtimeNow = true
	case SET_TO_CLIENT_TIME:
		t := s.Mtime.Mtime.Time()
		v.Mtime = &t
	}
	return &v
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
	args, err := decode[GETATTR3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Object.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &GETATTR3res{Status: st}, err
	}
	a, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &GETATTR3res{Status: statusOf(err)}, nil
	}
	return &GETATTR3res{Status: NFS3_OK, Resok: &GETATTR3resok{ObjAttributes: Fattr(a)}}, nil
}

func (srv *Server) setattr(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[SETATTR3args](d)
	if err != nil {
		return nil, err
	}
	fail := func(st Nfsstat3, w WccData) (xdr.Marshaler, error) {
		return &SETATTR3res{Status: st, Resfail: &SETATTR3resfail{ObjWcc: w}}, nil
	}
	r, err := srv.resolve(ctx, call, args.Object.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return fail(st, WccData{})
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return fail(statusOf(err), WccData{})
	}
	if r.exp.ReadOnly {
		return fail(NFS3ERR_ROFS, r.wcc(pre, r.h))
	}
	s := sattr(&args.NewAttributes)
	if err := vfs.CheckSetAttr(r.cred, pre, s); err != nil {
		return fail(statusOf(err), r.wcc(pre, r.h))
	}
	if (s.UID != nil || s.GID != nil) && s.Mode == nil {
		s.Mode = vfs.ClearSetID(r.cred, pre)
	}
	var guard *time.Time
	if args.Guard.Check {
		t := args.Guard.ObjCtime.Time()
		guard = &t
	}
	if _, err := r.fs.SetAttr(r.ctx, r.h, s, guard); err != nil {
		return fail(statusOf(err), r.wcc(pre, r.h))
	}
	return &SETATTR3res{Status: NFS3_OK, Resok: &SETATTR3resok{ObjWcc: r.wcc(pre, r.h)}}, nil
}

func (srv *Server) lookup(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[LOOKUP3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.What.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &LOOKUP3res{Status: st, Resfail: &LOOKUP3resfail{}}, err
	}
	dir, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &LOOKUP3res{Status: statusOf(err), Resfail: &LOOKUP3resfail{}}, nil
	}
	fail := func(st Nfsstat3) (xdr.Marshaler, error) {
		return &LOOKUP3res{Status: st, Resfail: &LOOKUP3resfail{DirAttributes: postOp(dir)}}, nil
	}
	if dir.Type != vfs.TypeDirectory {
		return fail(NFS3ERR_NOTDIR)
	}
	if !vfs.Allowed(r.cred, dir, vfs.MayExec) {
		return fail(NFS3ERR_ACCES)
	}
	name := string(args.What.Name)
	var h vfs.Handle
	var a *vfs.Attr
	if name == ".." && string(r.h) == string(r.fs.Root()) {
		// The export root is its own parent: no escaping upward.
		h, a = r.h, dir
	} else if h, a, err = r.fs.Lookup(r.ctx, r.h, name); err != nil {
		return fail(statusOf(err))
	}
	return &LOOKUP3res{Status: NFS3_OK, Resok: &LOOKUP3resok{
		Object:        NfsFh3{Data: r.handle(h)},
		ObjAttributes: postOp(a),
		DirAttributes: postOp(dir),
	}}, nil
}

func (srv *Server) access(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[ACCESS3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Object.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &ACCESS3res{Status: st, Resfail: &ACCESS3resfail{}}, err
	}
	a, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &ACCESS3res{Status: statusOf(err), Resfail: &ACCESS3resfail{}}, nil
	}
	want := uint32(args.Access)
	var got uint32
	can := func(bit uint32, perm uint32) {
		if want&bit != 0 && vfs.Allowed(r.cred, a, perm) {
			got |= bit
		}
	}
	// Changing a directory's entries needs search permission too, as
	// the procedures that do it check.
	write := uint32(vfs.MayWrite)
	can(ACCESS3_READ, vfs.MayRead)
	if a.Type == vfs.TypeDirectory {
		can(ACCESS3_LOOKUP, vfs.MayExec)
		write |= vfs.MayExec
	} else {
		can(ACCESS3_EXECUTE, vfs.MayExec)
	}
	if !r.exp.ReadOnly {
		can(ACCESS3_MODIFY, write)
		can(ACCESS3_EXTEND, write)
		if a.Type == vfs.TypeDirectory {
			can(ACCESS3_DELETE, write)
		}
	}
	return &ACCESS3res{Status: NFS3_OK, Resok: &ACCESS3resok{ObjAttributes: postOp(a), Access: Uint32(got)}}, nil
}

func (srv *Server) readlink(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[READLINK3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Symlink.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &READLINK3res{Status: st, Resfail: &READLINK3resfail{}}, err
	}
	t, err := r.fs.Readlink(r.ctx, r.h)
	if err != nil {
		return &READLINK3res{Status: statusOf(err), Resfail: &READLINK3resfail{SymlinkAttributes: postOp(r.attrs(r.h))}}, nil
	}
	return &READLINK3res{Status: NFS3_OK, Resok: &READLINK3resok{SymlinkAttributes: postOp(r.attrs(r.h)), Data: Nfspath3(t)}}, nil
}

func (srv *Server) read(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[READ3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.File.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &READ3res{Status: st, Resfail: &READ3resfail{}}, err
	}
	a, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &READ3res{Status: statusOf(err), Resfail: &READ3resfail{}}, nil
	}
	fail := func(st Nfsstat3) (xdr.Marshaler, error) {
		return &READ3res{Status: st, Resfail: &READ3resfail{FileAttributes: postOp(a)}}, nil
	}
	switch {
	case a.Type == vfs.TypeDirectory:
		return fail(NFS3ERR_ISDIR)
	case a.Type != vfs.TypeRegular:
		return fail(NFS3ERR_INVAL)
	case a.UID != r.cred.UID && !vfs.Allowed(r.cred, a, vfs.MayRead) && !vfs.Allowed(r.cred, a, vfs.MayExec):
		// The owner may read, as an open file descriptor would.
		return fail(NFS3ERR_ACCES)
	}
	buf := make([]byte, min(uint32(args.Count), maxIO(call)))
	n, eof, err := r.fs.Read(r.ctx, r.h, buf, uint64(args.Offset))
	if err != nil {
		return fail(statusOf(err))
	}
	return &READ3res{Status: NFS3_OK, Resok: &READ3resok{
		FileAttributes: postOp(r.attrs(r.h)), Count: Count3(n), Eof: eof, Data: buf[:n],
	}}, nil
}

func (srv *Server) write(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[WRITE3args](d)
	if err != nil {
		return nil, err
	}
	fail := func(st Nfsstat3, w WccData) (xdr.Marshaler, error) {
		return &WRITE3res{Status: st, Resfail: &WRITE3resfail{FileWcc: w}}, nil
	}
	r, err := srv.resolve(ctx, call, args.File.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return fail(st, WccData{})
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return fail(statusOf(err), WccData{})
	}
	data := args.Data
	if uint32(args.Count) < uint32(len(data)) {
		data = data[:args.Count]
	}
	switch {
	case r.exp.ReadOnly:
		return fail(NFS3ERR_ROFS, r.wcc(pre, r.h))
	case pre.Type == vfs.TypeDirectory:
		return fail(NFS3ERR_ISDIR, r.wcc(pre, r.h))
	case pre.Type != vfs.TypeRegular:
		return fail(NFS3ERR_INVAL, r.wcc(pre, r.h))
	case pre.UID != r.cred.UID && !vfs.Allowed(r.cred, pre, vfs.MayWrite):
		return fail(NFS3ERR_ACCES, r.wcc(pre, r.h))
	case uint32(args.Count) > uint32(len(args.Data)) || len(data) > MaxIO:
		return fail(NFS3ERR_INVAL, r.wcc(pre, r.h))
	}
	n, how, err := r.fs.Write(r.ctx, r.h, data, uint64(args.Offset), vfs.Stability(args.Stable))
	if err != nil {
		return fail(statusOf(err), r.wcc(pre, r.h))
	}
	if m := vfs.ClearSetID(r.cred, pre); m != nil {
		_, _ = r.fs.SetAttr(r.ctx, r.h, &vfs.SetAttr{Mode: m}, nil) // best effort, as Linux
	}
	return &WRITE3res{Status: NFS3_OK, Resok: &WRITE3resok{
		FileWcc:   r.wcc(pre, r.h),
		Count:     Count3(n),
		Committed: StableHow(max(how, vfs.Stability(args.Stable))),
		Verf:      r.fs.WriteVerifier(),
	}}, nil
}

// dirop checks that the caller may add or remove entries of dir.
func (r *request) dirop(dir *vfs.Attr) Nfsstat3 {
	switch {
	case r.exp.ReadOnly:
		return NFS3ERR_ROFS
	case dir.Type != vfs.TypeDirectory:
		return NFS3ERR_NOTDIR
	case !vfs.Allowed(r.cred, dir, vfs.MayWrite|vfs.MayExec):
		return NFS3ERR_ACCES
	}
	return NFS3_OK
}

func (r *request) created(h vfs.Handle, a *vfs.Attr, pre *vfs.Attr) *CREATE3resok {
	fh := NfsFh3{Data: r.handle(h)}
	return &CREATE3resok{
		Obj:           PostOpFh3{HandleFollows: true, Handle: &fh},
		ObjAttributes: postOp(a),
		DirWcc:        r.wcc(pre, r.h),
	}
}

// createLike runs one of the creating procedures.
func (srv *Server) createLike(ctx context.Context, call *rpc.Call, dir []byte, fn func(r *request) (vfs.Handle, *vfs.Attr, error)) (Nfsstat3, *CREATE3resok, *CREATE3resfail, error) {
	r, err := srv.resolve(ctx, call, dir)
	if err != nil {
		st, err := rpcErr(err)
		return st, nil, &CREATE3resfail{}, err
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return statusOf(err), nil, &CREATE3resfail{}, nil
	}
	if st := r.dirop(pre); st != NFS3_OK {
		return st, nil, &CREATE3resfail{DirWcc: r.wcc(pre, r.h)}, nil
	}
	h, a, err := fn(r)
	if err != nil {
		return statusOf(err), nil, &CREATE3resfail{DirWcc: r.wcc(pre, r.h)}, nil
	}
	return NFS3_OK, r.created(h, a, pre), nil, nil
}

func (srv *Server) create(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[CREATE3args](d)
	if err != nil {
		return nil, err
	}
	st, ok, fail, err := srv.createLike(ctx, call, args.Where.Dir.Data, func(r *request) (vfs.Handle, *vfs.Attr, error) {
		name := string(args.Where.Name)
		switch args.How.Mode {
		case EXCLUSIVE:
			return r.fs.Create(r.ctx, r.h, name, vfs.Exclusive, nil, args.How.Verf)
		case GUARDED:
			return r.fs.Create(r.ctx, r.h, name, vfs.Guarded, sattr(args.How.ObjAttributes), [8]byte{})
		}
		var s *vfs.SetAttr
		if args.How.ObjAttributes != nil {
			s = sattr(args.How.ObjAttributes)
		}
		if s != nil && s.Size != nil {
			// Truncating an existing file needs write permission on it.
			if _, a, err := r.fs.Lookup(r.ctx, r.h, name); err == nil &&
				a.Type == vfs.TypeRegular && a.UID != r.cred.UID && !vfs.Allowed(r.cred, a, vfs.MayWrite) {
				return nil, nil, syscall.EACCES
			}
		}
		return r.fs.Create(r.ctx, r.h, name, vfs.Unchecked, s, [8]byte{})
	})
	return &CREATE3res{Status: st, Resok: ok, Resfail: fail}, err
}

func (srv *Server) mkdir(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[MKDIR3args](d)
	if err != nil {
		return nil, err
	}
	st, ok, fail, err := srv.createLike(ctx, call, args.Where.Dir.Data, func(r *request) (vfs.Handle, *vfs.Attr, error) {
		return r.fs.Mkdir(r.ctx, r.h, string(args.Where.Name), sattr(&args.Attributes))
	})
	return &MKDIR3res{Status: st, Resok: ok, Resfail: fail}, err
}

func (srv *Server) symlink(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[SYMLINK3args](d)
	if err != nil {
		return nil, err
	}
	st, ok, fail, err := srv.createLike(ctx, call, args.Where.Dir.Data, func(r *request) (vfs.Handle, *vfs.Attr, error) {
		return r.fs.Symlink(r.ctx, r.h, string(args.Where.Name), string(args.Symlink.SymlinkData), sattr(&args.Symlink.SymlinkAttributes))
	})
	return &SYMLINK3res{Status: st, Resok: ok, Resfail: fail}, err
}

func (srv *Server) mknod(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[MKNOD3args](d)
	if err != nil {
		return nil, err
	}
	st, ok, fail, err := srv.createLike(ctx, call, args.Where.Dir.Data, func(r *request) (vfs.Handle, *vfs.Attr, error) {
		name := string(args.Where.Name)
		w := &args.What
		switch w.Type {
		case NF3CHR, NF3BLK:
			if r.cred.UID != 0 {
				return nil, nil, syscall.EPERM
			}
			t := vfs.TypeChar
			if w.Type == NF3BLK {
				t = vfs.TypeBlock
			}
			return r.fs.Mknod(r.ctx, r.h, name, t, uint32(w.Device.Spec.Specdata1), uint32(w.Device.Spec.Specdata2), sattr(&w.Device.DevAttributes))
		case NF3SOCK, NF3FIFO:
			t := vfs.TypeSocket
			if w.Type == NF3FIFO {
				t = vfs.TypeFIFO
			}
			return r.fs.Mknod(r.ctx, r.h, name, t, 0, 0, sattr(w.PipeAttributes))
		}
		return nil, nil, errBadType
	})
	return &MKNOD3res{Status: st, Resok: ok, Resfail: fail}, err
}

var errBadType = &vfs.Errno{Name: "bad type"}

func (srv *Server) removeLike(ctx context.Context, call *rpc.Call, args *Diropargs3, dir bool) (Nfsstat3, WccData, error) {
	r, err := srv.resolve(ctx, call, args.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		return st, WccData{}, err
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return statusOf(err), WccData{}, nil
	}
	if st := r.dirop(pre); st != NFS3_OK {
		return st, r.wcc(pre, r.h), nil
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
	return statusOf(err), r.wcc(pre, r.h), nil
}

func (srv *Server) remove(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[REMOVE3args](d)
	if err != nil {
		return nil, err
	}
	st, w, err := srv.removeLike(ctx, call, &args.Object, false)
	if st == NFS3_OK {
		return &REMOVE3res{Status: st, Resok: &REMOVE3resok{DirWcc: w}}, err
	}
	return &REMOVE3res{Status: st, Resfail: &REMOVE3resfail{DirWcc: w}}, err
}

func (srv *Server) rmdir(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[RMDIR3args](d)
	if err != nil {
		return nil, err
	}
	st, w, err := srv.removeLike(ctx, call, &args.Object, true)
	if st == NFS3_OK {
		return &RMDIR3res{Status: st, Resok: &REMOVE3resok{DirWcc: w}}, err
	}
	return &RMDIR3res{Status: st, Resfail: &REMOVE3resfail{DirWcc: w}}, err
}

func (srv *Server) rename(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[RENAME3args](d)
	if err != nil {
		return nil, err
	}
	res := func(st Nfsstat3, from, to WccData) (xdr.Marshaler, error) {
		if st == NFS3_OK {
			return &RENAME3res{Status: st, Resok: &RENAME3resok{FromdirWcc: from, TodirWcc: to}}, nil
		}
		return &RENAME3res{Status: st, Resfail: &RENAME3resfail{FromdirWcc: from, TodirWcc: to}}, nil
	}
	fr, err := srv.resolve(ctx, call, args.From.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return res(st, WccData{}, WccData{})
	}
	tr, err := srv.resolve(ctx, call, args.To.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return res(st, WccData{}, WccData{})
	}
	if fr.exp != tr.exp {
		return res(NFS3ERR_XDEV, WccData{}, WccData{})
	}
	fpre, err := fr.fs.GetAttr(fr.ctx, fr.h)
	if err != nil {
		return res(statusOf(err), WccData{}, WccData{})
	}
	tpre, err := tr.fs.GetAttr(tr.ctx, tr.h)
	if err != nil {
		return res(statusOf(err), fr.wcc(fpre, fr.h), WccData{})
	}
	st := fr.dirop(fpre)
	if st == NFS3_OK {
		st = tr.dirop(tpre)
	}
	if st == NFS3_OK {
		_, a, err := fr.fs.Lookup(fr.ctx, fr.h, string(args.From.Name))
		switch {
		case err != nil:
			st = statusOf(err)
		case !vfs.CanDelete(fr.cred, fpre, a):
			st = NFS3ERR_PERM // the sticky bit, as in removeLike
		default:
			if _, t, err := tr.fs.Lookup(tr.ctx, tr.h, string(args.To.Name)); err == nil && !vfs.CanDelete(tr.cred, tpre, t) {
				st = NFS3ERR_PERM
			}
		}
	}
	if st == NFS3_OK {
		st = statusOf(fr.fs.Rename(fr.ctx, fr.h, string(args.From.Name), tr.h, string(args.To.Name)))
	}
	return res(st, fr.wcc(fpre, fr.h), tr.wcc(tpre, tr.h))
}

func (srv *Server) link(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[LINK3args](d)
	if err != nil {
		return nil, err
	}
	res := func(st Nfsstat3, fa PostOpAttr, w WccData) (xdr.Marshaler, error) {
		if st == NFS3_OK {
			return &LINK3res{Status: st, Resok: &LINK3resok{FileAttributes: fa, LinkdirWcc: w}}, nil
		}
		return &LINK3res{Status: st, Resfail: &LINK3resfail{FileAttributes: fa, LinkdirWcc: w}}, nil
	}
	fr, err := srv.resolve(ctx, call, args.File.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return res(st, PostOpAttr{}, WccData{})
	}
	dr, err := srv.resolve(ctx, call, args.Link.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return res(st, postOp(fr.attrs(fr.h)), WccData{})
	}
	if fr.exp != dr.exp {
		return res(NFS3ERR_XDEV, postOp(fr.attrs(fr.h)), WccData{})
	}
	pre, err := dr.fs.GetAttr(dr.ctx, dr.h)
	if err != nil {
		return res(statusOf(err), postOp(fr.attrs(fr.h)), WccData{})
	}
	st := dr.dirop(pre)
	if st == NFS3_OK {
		st = statusOf(dr.fs.Link(dr.ctx, fr.h, dr.h, string(args.Link.Name)))
	}
	return res(st, postOp(fr.attrs(fr.h)), dr.wcc(pre, dr.h))
}

// Sizes of encoded directory entries, for the count limits.
func xdrStr(n int) int { return 4 + (n+3)&^3 }

const (
	entryFixed   = 4 + 8 + 8 // value-follows, fileid, cookie
	fattrSize    = 84
	postAttrSize = 4 + fattrSize
)

// readEntries reads entries from cookie until the encoded size would
// exceed budget, as fit reports.
func (r *request) readEntries(cookie uint64, verf Cookieverf3, fit func(e *vfs.DirEntry) bool) ([]vfs.DirEntry, Cookieverf3, bool, error) {
	var out []vfs.DirEntry
	for {
		entries, v, eof, err := r.fs.ReadDir(r.ctx, r.h, cookie, verf, 256)
		if err != nil {
			return nil, verf, false, err
		}
		verf = v
		for i := range entries {
			if !fit(&entries[i]) {
				return out, verf, false, nil
			}
			out = append(out, entries[i])
			cookie = entries[i].Cookie
		}
		if eof || len(entries) == 0 {
			return out, verf, true, nil
		}
	}
}

// checkCookie validates a client's cookie verifier: zero with cookie 0,
// or the current one.
func (r *request) checkCookie(cookie uint64, verf Cookieverf3) error {
	if cookie == 0 {
		return nil
	}
	_, cur, _, err := r.fs.ReadDir(r.ctx, r.h, 0, verf, 1)
	if err != nil {
		return err
	}
	if verf != (Cookieverf3{}) && verf != cur {
		return vfs.ErrBadCookie
	}
	return nil
}

func (srv *Server) readdir(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[READDIR3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &READDIR3res{Status: st, Resfail: &READDIR3resfail{}}, err
	}
	dir, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &READDIR3res{Status: statusOf(err), Resfail: &READDIR3resfail{}}, nil
	}
	fail := func(st Nfsstat3) (xdr.Marshaler, error) {
		return &READDIR3res{Status: st, Resfail: &READDIR3resfail{DirAttributes: postOp(dir)}}, nil
	}
	switch {
	case dir.Type != vfs.TypeDirectory:
		return fail(NFS3ERR_NOTDIR)
	case !vfs.Allowed(r.cred, dir, vfs.MayRead):
		return fail(NFS3ERR_ACCES)
	}
	if err := r.checkCookie(uint64(args.Cookie), args.Cookieverf); err != nil {
		return fail(statusOf(err))
	}
	budget := int(min(uint32(args.Count), maxIO(call))) - (postAttrSize + 8 + 4 + 4)
	entries, verf, eof, err := r.readEntries(uint64(args.Cookie), args.Cookieverf, func(e *vfs.DirEntry) bool {
		n := entryFixed + xdrStr(len(e.Name))
		if budget < n {
			return false
		}
		budget -= n
		return true
	})
	if err != nil {
		return fail(statusOf(err))
	}
	if len(entries) == 0 && !eof {
		return fail(NFS3ERR_TOOSMALL)
	}
	var head *Entry3
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		head = &Entry3{Fileid: Fileid3(e.FileID), Name: Filename3(e.Name), Cookie: Cookie3(e.Cookie), Nextentry: head}
	}
	return &READDIR3res{Status: NFS3_OK, Resok: &READDIR3resok{
		DirAttributes: postOp(r.attrs(r.h)), Cookieverf: verf,
		Reply: Dirlist3{Entries: head, Eof: eof},
	}}, nil
}

func (srv *Server) readdirplus(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[READDIRPLUS3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Dir.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &READDIRPLUS3res{Status: st, Resfail: &READDIRPLUS3resfail{}}, err
	}
	dir, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &READDIRPLUS3res{Status: statusOf(err), Resfail: &READDIRPLUS3resfail{}}, nil
	}
	fail := func(st Nfsstat3) (xdr.Marshaler, error) {
		return &READDIRPLUS3res{Status: st, Resfail: &READDIRPLUS3resfail{DirAttributes: postOp(dir)}}, nil
	}
	switch {
	case dir.Type != vfs.TypeDirectory:
		return fail(NFS3ERR_NOTDIR)
	case !vfs.Allowed(r.cred, dir, vfs.MayRead):
		return fail(NFS3ERR_ACCES)
	}
	if err := r.checkCookie(uint64(args.Cookie), args.Cookieverf); err != nil {
		return fail(statusOf(err))
	}
	budget := int(min(uint32(args.Maxcount), maxIO(call))) - (postAttrSize + 8 + 4 + 4)
	dirbudget := int(args.Dircount)
	if dirbudget <= 0 {
		dirbudget = budget
	}
	search := vfs.Allowed(r.cred, dir, vfs.MayExec)
	entries, verf, eof, err := r.readEntries(uint64(args.Cookie), args.Cookieverf, func(e *vfs.DirEntry) bool {
		dn := 8 + xdrStr(len(e.Name)) + 8
		n := entryFixed + xdrStr(len(e.Name)) + 4 + 4
		if search {
			n += fattrSize + 4 + xdrStr(4+len(e.Handle))
		}
		if budget < n || dirbudget < dn {
			return false
		}
		budget -= n
		dirbudget -= dn
		return true
	})
	if err != nil {
		return fail(statusOf(err))
	}
	if len(entries) == 0 && !eof {
		return fail(NFS3ERR_TOOSMALL)
	}
	var head *Entryplus3
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		ep := &Entryplus3{Fileid: Fileid3(e.FileID), Name: Filename3(e.Name), Cookie: Cookie3(e.Cookie), Nextentry: head}
		if search && e.Handle != nil {
			fh := NfsFh3{Data: r.handle(e.Handle)}
			ep.NameHandle = PostOpFh3{HandleFollows: true, Handle: &fh}
			ep.NameAttributes = postOp(e.Attr)
		}
		head = ep
	}
	return &READDIRPLUS3res{Status: NFS3_OK, Resok: &READDIRPLUS3resok{
		DirAttributes: postOp(r.attrs(r.h)), Cookieverf: verf,
		Reply: Dirlistplus3{Entries: head, Eof: eof},
	}}, nil
}

func (srv *Server) fsstat(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[FSSTAT3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Fsroot.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &FSSTAT3res{Status: st, Resfail: &FSSTAT3resfail{}}, err
	}
	s, err := r.fs.StatFS(r.ctx, r.h)
	if err != nil {
		return &FSSTAT3res{Status: statusOf(err), Resfail: &FSSTAT3resfail{ObjAttributes: postOp(r.attrs(r.h))}}, nil
	}
	return &FSSTAT3res{Status: NFS3_OK, Resok: &FSSTAT3resok{
		ObjAttributes: postOp(r.attrs(r.h)),
		Tbytes:        Size3(s.TotalBytes), Fbytes: Size3(s.FreeBytes), Abytes: Size3(s.AvailBytes),
		Tfiles: Size3(s.TotalFiles), Ffiles: Size3(s.FreeFiles), Afiles: Size3(s.AvailFiles),
	}}, nil
}

func (srv *Server) fsinfo(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[FSINFO3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Fsroot.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &FSINFO3res{Status: st, Resfail: &FSINFO3resfail{}}, err
	}
	a, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &FSINFO3res{Status: statusOf(err), Resfail: &FSINFO3resfail{}}, nil
	}
	size := Uint32(maxIO(call))
	return &FSINFO3res{Status: NFS3_OK, Resok: &FSINFO3resok{
		ObjAttributes: postOp(a),
		Rtmax:         size, Rtpref: size, Rtmult: 4096,
		Wtmax: size, Wtpref: size, Wtmult: 4096,
		Dtpref:      PrefDir,
		Maxfilesize: MaxFileLen,
		TimeDelta:   Nfstime3{Seconds: 0, Nseconds: 1},
		Properties:  FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME,
	}}, nil
}

func (srv *Server) pathconf(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[PATHCONF3args](d)
	if err != nil {
		return nil, err
	}
	r, err := srv.resolve(ctx, call, args.Object.Data)
	if err != nil {
		st, err := rpcErr(err)
		return &PATHCONF3res{Status: st, Resfail: &PATHCONF3resfail{}}, err
	}
	a, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return &PATHCONF3res{Status: statusOf(err), Resfail: &PATHCONF3resfail{}}, nil
	}
	return &PATHCONF3res{Status: NFS3_OK, Resok: &PATHCONF3resok{
		ObjAttributes: postOp(a), Linkmax: 65000, NameMax: 255,
		NoTrunc: true, ChownRestricted: true, CaseInsensitive: false, CasePreserving: true,
	}}, nil
}

func (srv *Server) commit(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	args, err := decode[COMMIT3args](d)
	if err != nil {
		return nil, err
	}
	fail := func(st Nfsstat3, w WccData) (xdr.Marshaler, error) {
		return &COMMIT3res{Status: st, Resfail: &COMMIT3resfail{FileWcc: w}}, nil
	}
	r, err := srv.resolve(ctx, call, args.File.Data)
	if err != nil {
		st, err := rpcErr(err)
		if err != nil {
			return nil, err
		}
		return fail(st, WccData{})
	}
	pre, err := r.fs.GetAttr(r.ctx, r.h)
	if err != nil {
		return fail(statusOf(err), WccData{})
	}
	switch pre.Type {
	case vfs.TypeRegular:
	case vfs.TypeDirectory:
		return fail(NFS3ERR_ISDIR, r.wcc(pre, r.h))
	default:
		return fail(NFS3ERR_INVAL, r.wcc(pre, r.h))
	}
	if err := r.fs.Commit(r.ctx, r.h, uint64(args.Offset), uint64(args.Count)); err != nil {
		return fail(statusOf(err), r.wcc(pre, r.h))
	}
	return &COMMIT3res{Status: NFS3_OK, Resok: &COMMIT3resok{FileWcc: r.wcc(pre, r.h), Verf: r.fs.WriteVerifier()}}, nil
}
