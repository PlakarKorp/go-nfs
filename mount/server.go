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

package mount

import (
	"context"
	"errors"
	"net"
	"path"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// Server serves MOUNT versions 1 and 3 over the exports of a table.
type Server struct {
	Exports *export.Table

	mu     sync.Mutex
	mounts []MountEntry
}

// Register serves MOUNT on s.
func (srv *Server) Register(s *rpc.Server) {
	s.Register(MOUNT_PROGRAM, MOUNT_V3, map[uint32]rpc.Procedure{
		MOUNTPROC3_MNT:     srv.mnt3,
		MOUNTPROC3_DUMP:    srv.dump,
		MOUNTPROC3_UMNT:    srv.umnt,
		MOUNTPROC3_UMNTALL: srv.umntall,
		MOUNTPROC3_EXPORT:  srv.export,
	})
	s.Register(MOUNT_PROGRAM, MOUNT_V1, map[uint32]rpc.Procedure{
		MOUNTPROC_MNT:       srv.mnt1,
		MOUNTPROC_DUMP:      srv.dump,
		MOUNTPROC_UMNT:      srv.umnt,
		MOUNTPROC_UMNTALL:   srv.umntall,
		MOUNTPROC_EXPORT:    srv.export,
		MOUNTPROC_EXPORTALL: srv.export,
	})
}

func host(call *rpc.Call) string {
	if call.Auth.Sys != nil && call.Auth.Sys.Machinename != "" {
		return call.Auth.Sys.Machinename
	}
	if h, _, err := net.SplitHostPort(call.Request.Remote.String()); err == nil {
		return h
	}
	return call.Request.Remote.String()
}

func statusOf(err error) Mountstat3 {
	switch {
	case errors.Is(err, export.ErrNoExport), errors.Is(err, syscall.ENOENT):
		return MNT3ERR_NOENT
	case errors.Is(err, export.ErrClient), errors.Is(err, export.ErrInsecure), errors.Is(err, syscall.EACCES):
		return MNT3ERR_ACCES
	case errors.Is(err, syscall.ENOTDIR):
		return MNT3ERR_NOTDIR
	case errors.Is(err, syscall.ENAMETOOLONG):
		return MNT3ERR_NAMETOOLONG
	case errors.Is(err, syscall.EINVAL):
		return MNT3ERR_INVAL
	}
	return MNT3ERR_IO
}

// find returns the export holding p and the handle of p in it: clients
// may mount a directory below an export.
func (srv *Server) find(ctx context.Context, call *rpc.Call, p string) (*export.Export, vfs.Handle, error) {
	p = path.Clean("/" + p)
	var best *export.Export
	for _, e := range srv.Exports.All() {
		if p == e.Path || strings.HasPrefix(p, strings.TrimSuffix(e.Path, "/")+"/") {
			if best == nil || len(e.Path) > len(best.Path) {
				best = e
			}
		}
	}
	if best == nil {
		return nil, nil, export.ErrNoExport
	}
	if err := best.CheckClient(call); err != nil {
		return nil, nil, err
	}
	cred := best.Cred(&call.Auth)
	ctx = export.Context(ctx, cred)
	h := best.FS.Root()
	for _, part := range strings.Split(strings.TrimPrefix(p, best.Path), "/") {
		if part == "" {
			continue
		}
		dir, err := best.FS.GetAttr(ctx, h)
		if err != nil {
			return nil, nil, err
		}
		if !vfs.Allowed(cred, dir, vfs.MayExec) {
			return nil, nil, syscall.EACCES
		}
		nh, a, err := best.FS.Lookup(ctx, h, part)
		if err != nil {
			return nil, nil, err
		}
		if a.Type != vfs.TypeDirectory {
			return nil, nil, syscall.ENOTDIR
		}
		h = nh
	}
	return best, h, nil
}

func (srv *Server) record(call *rpc.Call, p string) {
	e := MountEntry{Host: host(call), Dir: path.Clean("/" + p)}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !slices.Contains(srv.mounts, e) {
		srv.mounts = append(srv.mounts, e)
	}
}

func decodePath(d *xdr.Decoder) (string, error) {
	var p Dirpath
	if err := p.UnmarshalXDR(d); err != nil {
		return "", rpc.GarbageArgs(err)
	}
	return string(p), nil
}

func (srv *Server) mnt3(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	p, err := decodePath(d)
	if err != nil {
		return nil, err
	}
	e, h, err := srv.find(ctx, call, p)
	if err != nil {
		return &Mountres3{FhsStatus: statusOf(err)}, nil
	}
	srv.record(call, p)
	flavors := make([]int32, len(e.Flavors))
	for i, f := range e.Flavors {
		flavors[i] = int32(f)
	}
	return &Mountres3{FhsStatus: MNT3_OK, Mountinfo: &Mountres3Ok{Fhandle: e.Handle(h), AuthFlavors: flavors}}, nil
}

// mnt1 serves version 1, whose 32-byte handles fit when the file system's
// handles are at most 28 bytes.
func (srv *Server) mnt1(ctx context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	p, err := decodePath(d)
	if err != nil {
		return nil, err
	}
	e, h, err := srv.find(ctx, call, p)
	if err != nil {
		return &Fhstatus{FhsStatus: uint32(statusOf(err))}, nil
	}
	fh := e.Handle(h)
	if len(fh) > FHSIZE {
		return &Fhstatus{FhsStatus: uint32(MNT3ERR_NOTSUPP)}, nil
	}
	srv.record(call, p)
	var out Fhandle
	copy(out[:], fh)
	return &Fhstatus{FhsStatus: 0, FhsFhandle: out}, nil
}

func (srv *Server) dump(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	var res Mountlist
	for i := len(srv.mounts) - 1; i >= 0; i-- {
		m := srv.mounts[i]
		res.List = &Mountbody{MlHostname: Name(m.Host), MlDirectory: Dirpath(m.Dir), MlNext: res.List}
	}
	return &res, nil
}

func (srv *Server) umnt(_ context.Context, call *rpc.Call, d *xdr.Decoder) (xdr.Marshaler, error) {
	p, err := decodePath(d)
	if err != nil {
		return nil, err
	}
	e := MountEntry{Host: host(call), Dir: path.Clean("/" + p)}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.mounts = slices.DeleteFunc(srv.mounts, func(m MountEntry) bool { return m == e })
	return nil, nil
}

func (srv *Server) umntall(_ context.Context, call *rpc.Call, _ *xdr.Decoder) (xdr.Marshaler, error) {
	h := host(call)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.mounts = slices.DeleteFunc(srv.mounts, func(m MountEntry) bool { return m.Host == h })
	return nil, nil
}

func (srv *Server) export(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
	var res Exports
	all := srv.Exports.All()
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		var groups *Groupnode
		for j := len(e.Clients) - 1; j >= 0; j-- {
			groups = &Groupnode{GrName: Name(e.Clients[j].String()), GrNext: groups}
		}
		if groups == nil {
			groups = &Groupnode{GrName: "*"}
		}
		res.List = &Exportnode{ExDir: Dirpath(e.Path), ExGroups: groups, ExNext: res.List}
	}
	return &res, nil
}
