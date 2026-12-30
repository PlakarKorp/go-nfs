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
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
)

// Options tunes Mount. The zero value is usable.
type Options struct {
	// Network is "tcp" (the default) or "udp".
	Network string
	// Auth authenticates calls, AUTH_SYS as the current user if nil.
	Auth rpc.ClientAuth
	// MountAuth authenticates the MOUNT calls: Auth if nil, unless Auth
	// is an rpc.Binder such as RPCSEC_GSS, then AUTH_SYS as the current
	// user.
	MountAuth rpc.ClientAuth
	// NFSPort and MountPort skip the port mapper when non-zero.
	NFSPort, MountPort int
	// RpcbindPort is the port mapper's port, 111 if 0.
	RpcbindPort int
	// ReservedPort binds to a port below 1024, see rpc.DialOptions.
	ReservedPort bool
	// Reconnect is the number of reconnections a call may make.
	Reconnect int
	// Concurrency is the number of READ or WRITE calls a large transfer
	// keeps in flight, 8 if 0.
	Concurrency int
	// ReadSize and WriteSize cap the size of one READ or WRITE below the
	// server's preferred size when non-zero.
	ReadSize, WriteSize uint32
	// Unstable writes with UNSTABLE and commits on Sync and Close,
	// instead of FILE_SYNC writes.
	Unstable bool
	// Conn tunes the RPC connections.
	Conn rpc.ConnOptions
	// TLS protects the NFS connection with RPC-with-TLS, see
	// rpc.DialOptions. MOUNT and the port mapper stay in the clear, as
	// with the Linux client's xprtsec: mountd has no TLS.
	TLS *tls.Config
}

// FS is a mounted NFS3 export.
type FS struct {
	Client *Client
	Mount  *mount.Client

	export string
	root   []byte
	info   FSINFO3resok
	opts   Options
	nfsRPC *rpc.Client
	mntRPC *rpc.Client
}

// DefaultAuth is AUTH_SYS as the current process.
func DefaultAuth() *rpc.AuthSys {
	host, _ := os.Hostname() // at most 255 bytes, as AUTH_SYS allows
	a := &rpc.AuthSys{MachineName: host, UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Stamp: uint32(time.Now().Unix())}
	if gids, err := os.Getgroups(); err == nil {
		for _, g := range gids[:min(len(gids), 16)] {
			a.GIDs = append(a.GIDs, uint32(g))
		}
	}
	return a
}

func (o *Options) portOf(ctx context.Context, host string, prog, vers uint32) (int, error) {
	pm := o.RpcbindPort
	if pm == 0 {
		pm = 111
	}
	c, err := rpc.Dial(ctx, o.Network, net.JoinHostPort(host, strconv.Itoa(pm)), &rpc.DialOptions{ConnOptions: o.Conn})
	if err != nil {
		return 0, err
	}
	defer c.Close()
	prot := uint32(rpcbind.IPPROTO_TCP)
	if strings.HasPrefix(o.Network, "udp") {
		prot = rpcbind.IPPROTO_UDP
	}
	p, err := (&rpcbind.Client{C: c}).GetPort(ctx, prog, vers, prot)
	return int(p), err
}

// Mount mounts export from host.
func Mount(ctx context.Context, host, export string, opts *Options) (*FS, error) {
	f := &FS{export: export}
	if opts != nil {
		f.opts = *opts
	}
	o := &f.opts
	if o.Network == "" {
		o.Network = "tcp"
	}
	if o.Auth == nil {
		o.Auth = DefaultAuth()
	}
	if o.MountAuth == nil {
		// Linux mountd refuses RPCSEC_GSS, whose context belongs to
		// the NFS server anyway.
		o.MountAuth = o.Auth
		if _, ok := o.Auth.(rpc.Binder); ok {
			o.MountAuth = DefaultAuth()
		}
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if strings.HasPrefix(o.Network, "udp") && (o.WriteSize == 0 || o.WriteSize > maxUDP) {
		o.WriteSize = maxUDP
	}
	dial := func(port int, auth rpc.ClientAuth, cfg *tls.Config) (*rpc.Client, error) {
		return rpc.Dial(ctx, o.Network, net.JoinHostPort(host, strconv.Itoa(port)), &rpc.DialOptions{
			ConnOptions: o.Conn, Auth: auth, ReservedPort: o.ReservedPort, Reconnect: o.Reconnect,
			TLS: cfg, TLSProgram: NFS_PROGRAM, TLSVersion: NFS_V3,
		})
	}
	var err error
	mport := o.MountPort
	if mport == 0 {
		if mport, err = o.portOf(ctx, host, mount.MOUNT_PROGRAM, mount.MOUNT_V3); err != nil {
			return nil, fmt.Errorf("mount port: %w", err)
		}
	}
	if f.mntRPC, err = dial(mport, o.MountAuth, nil); err != nil {
		return nil, err
	}
	f.Mount = &mount.Client{RPC: f.mntRPC}
	root, _, err := f.Mount.Mnt(ctx, export)
	if err != nil {
		f.mntRPC.Close()
		return nil, err
	}
	f.root = root
	nport := o.NFSPort
	if nport == 0 {
		if nport, err = o.portOf(ctx, host, NFS_PROGRAM, NFS_V3); err != nil {
			f.mntRPC.Close()
			return nil, fmt.Errorf("nfs port: %w", err)
		}
	}
	if f.nfsRPC, err = dial(nport, o.Auth, o.TLS); err != nil {
		f.mntRPC.Close()
		return nil, err
	}
	f.Client = &Client{RPC: f.nfsRPC}
	info, err := f.Client.FsInfo(ctx, root)
	if err != nil {
		f.Close(ctx)
		return nil, err
	}
	f.info = *info
	return f, nil
}

// Close unmounts the export and closes the connections.
func (f *FS) Close(ctx context.Context) error {
	var errs []error
	if f.Mount != nil {
		errs = append(errs, f.Mount.Umnt(ctx, f.export))
	}
	if f.nfsRPC != nil {
		errs = append(errs, f.nfsRPC.Close())
	}
	errs = append(errs, f.mntRPC.Close())
	return errors.Join(errs...)
}

// Root returns the root handle of the export.
func (f *FS) Root() []byte { return f.root }

// Info returns the FSINFO limits of the export.
func (f *FS) Info() FSINFO3resok { return f.info }

func ioSize(pref Uint32, max uint32) uint32 {
	n := uint32(pref)
	if n == 0 {
		n = 32768
	}
	if max != 0 {
		n = min(n, max)
	}
	return n
}

func (f *FS) readSize() uint32 { return ioSize(f.info.Rtpref, f.opts.ReadSize) }

func (f *FS) writeSize() uint32 { return ioSize(f.info.Wtpref, f.opts.WriteSize) }

const maxSymlinks = 40

func splitPath(name string) []string {
	var parts []string
	for _, p := range strings.Split(name, "/") {
		if p != "" && p != "." {
			parts = append(parts, p)
		}
	}
	return parts
}

// resolve returns the handle and attributes of name, relative to the
// export root, following symbolic links in every component, or in all
// but the last one when nofollow is set.
func (f *FS) resolve(ctx context.Context, name string, nofollow bool) ([]byte, *Fattr3, error) {
	type frame struct{ h []byte }
	stack := []frame{{f.root}}
	parts := splitPath(name)
	links := 0
	var attr *Fattr3
	for len(parts) > 0 {
		p := parts[0]
		parts = parts[1:]
		dir := stack[len(stack)-1].h
		if p == ".." {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			attr = nil
			continue
		}
		res, err := f.Client.Lookup(ctx, dir, p)
		if err != nil {
			return nil, nil, err
		}
		attr = res.ObjAttributes.Attributes
		if attr == nil {
			if attr, err = f.Client.GetAttr(ctx, res.Object.Data); err != nil {
				return nil, nil, err
			}
		}
		if attr.Type == NF3LNK && (len(parts) > 0 || !nofollow) {
			if links++; links > maxSymlinks {
				return nil, nil, &Error{Op: "LOOKUP", Status: NFS3ERR_INVAL}
			}
			target, err := f.Client.Readlink(ctx, res.Object.Data)
			if err != nil {
				return nil, nil, err
			}
			if strings.HasPrefix(target, "/") {
				// Absolute links are relative to the export root.
				stack = stack[:1]
			}
			parts = append(splitPath(target), parts...)
			attr = nil
			continue
		}
		stack = append(stack, frame{res.Object.Data})
	}
	h := stack[len(stack)-1].h
	if attr == nil {
		var err error
		if attr, err = f.Client.GetAttr(ctx, h); err != nil {
			return nil, nil, err
		}
	}
	return h, attr, nil
}

// Lookup returns the handle of name, following symbolic links.
func (f *FS) Lookup(ctx context.Context, name string) ([]byte, error) {
	h, _, err := f.resolve(ctx, name, false)
	return h, pathErr("lookup", name, err)
}

// LookupAt returns the attributes of name in the directory dir, not
// following a symbolic link: the file-handle counterpart of Lstat.
func (f *FS) LookupAt(ctx context.Context, dir []byte, name string) (*FileInfo, error) {
	fi, err := f.lookupAt(ctx, dir, name)
	return fi, pathErr("lookup", name, err)
}

func (f *FS) lookupAt(ctx context.Context, dir []byte, name string) (*FileInfo, error) {
	res, err := f.Client.Lookup(ctx, dir, name)
	if err != nil {
		return nil, err
	}
	attr := res.ObjAttributes.Attributes
	if attr == nil {
		if attr, err = f.Client.GetAttr(ctx, res.Object.Data); err != nil {
			return nil, err
		}
	}
	return &FileInfo{name: name, Attr: *attr, Handle: res.Object.Data}, nil
}

func pathErr(op, name string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// parent returns the handle of the directory holding name and the last
// component of name.
func (f *FS) parent(ctx context.Context, name string) ([]byte, string, error) {
	dir, base := path.Split(path.Clean("/" + name))
	if base == "" {
		return nil, "", &Error{Op: "LOOKUP", Status: NFS3ERR_INVAL}
	}
	h, attr, err := f.resolve(ctx, dir, false)
	if err != nil {
		return nil, "", err
	}
	if attr.Type != NF3DIR {
		return nil, "", &Error{Op: "LOOKUP", Status: NFS3ERR_NOTDIR}
	}
	return h, base, nil
}

// FileInfo describes a file; Sys returns its *Fattr3.
type FileInfo struct {
	name   string
	Attr   Fattr3
	Handle []byte
}

// Name implements fs.FileInfo.
func (fi *FileInfo) Name() string { return fi.name }

// Size implements fs.FileInfo.
func (fi *FileInfo) Size() int64 { return int64(fi.Attr.Size) }

// Mode implements fs.FileInfo.
func (fi *FileInfo) Mode() fs.FileMode { return FileMode(&fi.Attr) }

// ModTime implements fs.FileInfo.
func (fi *FileInfo) ModTime() time.Time { return fi.Attr.Mtime.Time() }

// IsDir implements fs.FileInfo.
func (fi *FileInfo) IsDir() bool { return fi.Attr.Type == NF3DIR }

// Sys implements fs.FileInfo.
func (fi *FileInfo) Sys() any { return &fi.Attr }

// Time returns t as a time.Time.
func (t Nfstime3) Time() time.Time {
	return time.Unix(int64(t.Seconds), int64(t.Nseconds))
}

// TimeOf returns t as an Nfstime3, clamped to its range.
func TimeOf(t time.Time) Nfstime3 {
	s := t.Unix()
	if s < 0 {
		return Nfstime3{}
	}
	if s > 1<<32-1 {
		return Nfstime3{Seconds: 1<<32 - 1, Nseconds: 999999999}
	}
	return Nfstime3{Seconds: Uint32(s), Nseconds: Uint32(t.Nanosecond())}
}

// FileMode returns the fs.FileMode of attributes.
func FileMode(a *Fattr3) fs.FileMode {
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
	case NF3DIR:
		m |= fs.ModeDir
	case NF3LNK:
		m |= fs.ModeSymlink
	case NF3BLK:
		m |= fs.ModeDevice
	case NF3CHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case NF3SOCK:
		m |= fs.ModeSocket
	case NF3FIFO:
		m |= fs.ModeNamedPipe
	}
	return m
}

// Stat returns the attributes of name, following symbolic links.
func (f *FS) Stat(ctx context.Context, name string) (*FileInfo, error) {
	h, attr, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("stat", name, err)
	}
	return &FileInfo{name: path.Base("/" + name), Attr: *attr, Handle: h}, nil
}

// Lstat returns the attributes of name, not following a final symbolic
// link.
func (f *FS) Lstat(ctx context.Context, name string) (*FileInfo, error) {
	h, attr, err := f.resolve(ctx, name, true)
	if err != nil {
		return nil, pathErr("lstat", name, err)
	}
	return &FileInfo{name: path.Base("/" + name), Attr: *attr, Handle: h}, nil
}

func modeAttr(perm fs.FileMode) Sattr3 {
	m := Mode3(perm.Perm())
	if perm&fs.ModeSetuid != 0 {
		m |= 0o4000
	}
	if perm&fs.ModeSetgid != 0 {
		m |= 0o2000
	}
	if perm&fs.ModeSticky != 0 {
		m |= 0o1000
	}
	return Sattr3{Mode: SetMode3{SetIt: true, Mode: m}}
}

// handleOf returns the handle of a CREATE-like result, looking it up when
// the server omitted it.
func (f *FS) handleOf(ctx context.Context, res *CREATE3resok, dir []byte, name string) ([]byte, error) {
	if res.Obj.HandleFollows && res.Obj.Handle != nil {
		return res.Obj.Handle.Data, nil
	}
	l, err := f.Client.Lookup(ctx, dir, name)
	if err != nil {
		return nil, err
	}
	return l.Object.Data, nil
}

// Mkdir creates a directory.
func (f *FS) Mkdir(ctx context.Context, name string, perm fs.FileMode) error {
	dir, base, err := f.parent(ctx, name)
	if err == nil {
		_, err = f.Client.Mkdir(ctx, dir, base, modeAttr(perm))
	}
	return pathErr("mkdir", name, err)
}

// MkdirAt creates the directory name in dir and returns its handle.
func (f *FS) MkdirAt(ctx context.Context, dir []byte, name string, perm fs.FileMode) ([]byte, error) {
	res, err := f.Client.Mkdir(ctx, dir, name, modeAttr(perm))
	if err != nil {
		return nil, pathErr("mkdir", name, err)
	}
	h, err := f.handleOf(ctx, res, dir, name)
	return h, pathErr("mkdir", name, err)
}

// MkdirAll creates a directory and its missing parents.
func (f *FS) MkdirAll(ctx context.Context, name string, perm fs.FileMode) error {
	parts := splitPath(name)
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		err := f.Mkdir(ctx, p, perm)
		if err == nil {
			continue
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		fi, serr := f.Stat(ctx, p)
		if serr != nil {
			return serr
		}
		if !fi.IsDir() {
			return pathErr("mkdir", p, &Error{Op: "MKDIR", Status: NFS3ERR_NOTDIR})
		}
	}
	return nil
}

// Remove removes a file or an empty directory.
func (f *FS) Remove(ctx context.Context, name string) error {
	dir, base, err := f.parent(ctx, name)
	if err != nil {
		return pathErr("remove", name, err)
	}
	err = f.Client.Remove(ctx, dir, base)
	var e *Error
	if errors.As(err, &e) && (e.Status == NFS3ERR_ISDIR || e.Status == NFS3ERR_PERM || e.Status == NFS3ERR_ACCES || e.Status == NFS3ERR_NOTSUPP) {
		// Servers refuse REMOVE on a directory with various statuses.
		if rerr := f.Client.Rmdir(ctx, dir, base); !errors.As(rerr, &e) || e.Status != NFS3ERR_NOTDIR {
			err = rerr
		}
	}
	return pathErr("remove", name, err)
}

// RemoveAll removes name and everything below it; a missing name is not
// an error.
func (f *FS) RemoveAll(ctx context.Context, name string) error {
	fi, err := f.Lstat(ctx, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		entries, err := f.ReadDir(ctx, name)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := f.RemoveAll(ctx, path.Join(name, e.Name())); err != nil {
				return err
			}
		}
	}
	return f.Remove(ctx, name)
}

// Rename renames oldname to newname.
func (f *FS) Rename(ctx context.Context, oldname, newname string) error {
	od, ob, err := f.parent(ctx, oldname)
	if err != nil {
		return pathErr("rename", oldname, err)
	}
	nd, nb, err := f.parent(ctx, newname)
	if err != nil {
		return pathErr("rename", newname, err)
	}
	return pathErr("rename", oldname, f.Client.Rename(ctx, od, ob, nd, nb))
}

// Symlink creates newname as a symbolic link to oldname.
func (f *FS) Symlink(ctx context.Context, oldname, newname string) error {
	dir, base, err := f.parent(ctx, newname)
	if err == nil {
		_, err = f.Client.Symlink(ctx, dir, base, oldname, Sattr3{})
	}
	return pathErr("symlink", newname, err)
}

// Readlink returns the target of a symbolic link.
func (f *FS) Readlink(ctx context.Context, name string) (string, error) {
	h, _, err := f.resolve(ctx, name, true)
	if err != nil {
		return "", pathErr("readlink", name, err)
	}
	t, err := f.Client.Readlink(ctx, h)
	return t, pathErr("readlink", name, err)
}

// Link creates newname as a hard link to oldname.
func (f *FS) Link(ctx context.Context, oldname, newname string) error {
	h, _, err := f.resolve(ctx, oldname, true)
	if err != nil {
		return pathErr("link", oldname, err)
	}
	dir, base, err := f.parent(ctx, newname)
	if err == nil {
		err = f.Client.Link(ctx, h, dir, base)
	}
	return pathErr("link", newname, err)
}

// Mknod creates a FIFO, a socket or a device of the given major and
// minor numbers.
func (f *FS) Mknod(ctx context.Context, name string, mode fs.FileMode, major, minor uint32) error {
	dir, base, err := f.parent(ctx, name)
	if err != nil {
		return pathErr("mknod", name, err)
	}
	attr := modeAttr(mode)
	var what Mknoddata3
	switch {
	case mode&fs.ModeNamedPipe != 0:
		what = Mknoddata3{Type: NF3FIFO, PipeAttributes: &attr}
	case mode&fs.ModeSocket != 0:
		what = Mknoddata3{Type: NF3SOCK, PipeAttributes: &attr}
	case mode&fs.ModeCharDevice != 0:
		what = Mknoddata3{Type: NF3CHR, Device: &Devicedata3{DevAttributes: attr, Spec: Specdata3{Specdata1: Uint32(major), Specdata2: Uint32(minor)}}}
	case mode&fs.ModeDevice != 0:
		what = Mknoddata3{Type: NF3BLK, Device: &Devicedata3{DevAttributes: attr, Spec: Specdata3{Specdata1: Uint32(major), Specdata2: Uint32(minor)}}}
	default:
		return pathErr("mknod", name, &Error{Op: "MKNOD", Status: NFS3ERR_BADTYPE})
	}
	_, err = f.Client.Mknod(ctx, dir, base, what)
	return pathErr("mknod", name, err)
}

func (f *FS) setattr(ctx context.Context, op, name string, attr Sattr3) error {
	h, _, err := f.resolve(ctx, name, false)
	if err == nil {
		_, err = f.Client.SetAttr(ctx, h, attr, nil)
	}
	return pathErr(op, name, err)
}

// Chmod changes the mode of name.
func (f *FS) Chmod(ctx context.Context, name string, mode fs.FileMode) error {
	return f.setattr(ctx, "chmod", name, modeAttr(mode))
}

// Chown changes the owner and group of name; -1 leaves one unchanged.
func (f *FS) Chown(ctx context.Context, name string, uid, gid int) error {
	var a Sattr3
	if uid >= 0 {
		a.Uid = SetUid3{SetIt: true, Uid: Uid3(uid)}
	}
	if gid >= 0 {
		a.Gid = SetGid3{SetIt: true, Gid: Gid3(gid)}
	}
	return f.setattr(ctx, "chown", name, a)
}

// Chtimes changes the access and modification times of name; a zero time
// leaves one unchanged.
func (f *FS) Chtimes(ctx context.Context, name string, atime, mtime time.Time) error {
	var a Sattr3
	if !atime.IsZero() {
		t := TimeOf(atime)
		a.Atime = SetAtime{SetIt: SET_TO_CLIENT_TIME, Atime: &t}
	}
	if !mtime.IsZero() {
		t := TimeOf(mtime)
		a.Mtime = SetMtime{SetIt: SET_TO_CLIENT_TIME, Mtime: &t}
	}
	return f.setattr(ctx, "chtimes", name, a)
}

// Truncate changes the size of name.
func (f *FS) Truncate(ctx context.Context, name string, size int64) error {
	if size < 0 {
		return pathErr("truncate", name, &Error{Op: "SETATTR", Status: NFS3ERR_INVAL})
	}
	return f.setattr(ctx, "truncate", name, Sattr3{Size: SetSize3{SetIt: true, Size: Size3(size)}})
}

// DirEntry is a directory entry with its attributes when the server sent
// them.
type DirEntry struct {
	name   string
	Fileid uint64
	Cookie uint64
	info   *FileInfo // nil until known
	fs     *FS
	dir    []byte
}

// Name implements fs.DirEntry.
func (e *DirEntry) Name() string { return e.name }

// IsDir implements fs.DirEntry.
func (e *DirEntry) IsDir() bool { return e.Type().IsDir() }

// Type implements fs.DirEntry.
func (e *DirEntry) Type() fs.FileMode {
	fi, err := e.Stat(context.Background())
	if err != nil {
		return 0
	}
	return fi.Mode().Type()
}

// Stat returns the attributes of the entry, from READDIRPLUS when the
// server sent them.
func (e *DirEntry) Stat(ctx context.Context) (*FileInfo, error) {
	if e.info != nil {
		return e.info, nil
	}
	l, err := e.fs.Client.Lookup(ctx, e.dir, e.name)
	if err != nil {
		return nil, err
	}
	attr := l.ObjAttributes.Attributes
	if attr == nil {
		if attr, err = e.fs.Client.GetAttr(ctx, l.Object.Data); err != nil {
			return nil, err
		}
	}
	e.info = &FileInfo{name: e.name, Attr: *attr, Handle: l.Object.Data}
	return e.info, nil
}

// Info implements fs.DirEntry.
func (e *DirEntry) Info() (fs.FileInfo, error) { return e.Stat(context.Background()) }

// ReadDir lists a directory, without "." and "..", in server order.
func (f *FS) ReadDir(ctx context.Context, name string) ([]*DirEntry, error) {
	h, attr, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("readdir", name, err)
	}
	if attr.Type != NF3DIR {
		return nil, pathErr("readdir", name, &Error{Op: "READDIR", Status: NFS3ERR_NOTDIR})
	}
	out, err := f.readDirHandle(ctx, h)
	return out, pathErr("readdir", name, err)
}

// ReadDirAt lists the directory dir as ReadDir does.
func (f *FS) ReadDirAt(ctx context.Context, dir []byte) ([]*DirEntry, error) {
	out, err := f.readDirHandle(ctx, dir)
	return out, pathErr("readdir", "", err)
}

// readDirHandle lists a directory, starting over once on a stale cookie
// verifier.
func (f *FS) readDirHandle(ctx context.Context, dir []byte) ([]*DirEntry, error) {
	plus := true
	for restart := 0; ; restart++ {
		var out []*DirEntry
		err := f.readDirPass(ctx, dir, &plus, func(e *DirEntry) { out = append(out, e) })
		var e *Error
		if errors.As(err, &e) && e.Status == NFS3ERR_BAD_COOKIE && restart == 0 {
			continue
		}
		return out, err
	}
}

// errNoProgress is a READDIR reply with no entry before the end, which
// would have the client ask again forever.
var errNoProgress = &Error{Op: "READDIR", Status: NFS3ERR_IO}

func (f *FS) readDirPass(ctx context.Context, dir []byte, plus *bool, fn func(*DirEntry)) error {
	var cookie uint64
	var verf Cookieverf3
	dtpref := uint32(f.info.Dtpref)
	if dtpref == 0 || dtpref > 65536 {
		dtpref = 65536
	}
	for {
		if *plus {
			res, err := f.Client.ReadDirPlus(ctx, dir, cookie, verf, dtpref, dtpref*4)
			var e *Error
			if errors.As(err, &e) && e.Status == NFS3ERR_NOTSUPP {
				*plus = false
				continue
			}
			if err != nil {
				return err
			}
			verf = res.Cookieverf
			for en := res.Reply.Entries; en != nil; en = en.Nextentry {
				cookie = uint64(en.Cookie)
				if en.Name == "." || en.Name == ".." {
					continue
				}
				de := &DirEntry{name: string(en.Name), Fileid: uint64(en.Fileid), Cookie: cookie, fs: f, dir: dir}
				if a := en.NameAttributes.Attributes; a != nil && en.NameHandle.Handle != nil {
					de.info = &FileInfo{name: de.name, Attr: *a, Handle: en.NameHandle.Handle.Data}
				}
				fn(de)
			}
			if res.Reply.Eof {
				return nil
			}
			if res.Reply.Entries == nil {
				return errNoProgress
			}
			continue
		}
		res, err := f.Client.ReadDir(ctx, dir, cookie, verf, dtpref)
		if err != nil {
			return err
		}
		verf = res.Cookieverf
		for en := res.Reply.Entries; en != nil; en = en.Nextentry {
			cookie = uint64(en.Cookie)
			if en.Name == "." || en.Name == ".." {
				continue
			}
			fn(&DirEntry{name: string(en.Name), Fileid: uint64(en.Fileid), Cookie: cookie, fs: f, dir: dir})
		}
		if res.Reply.Eof {
			return nil
		}
		if res.Reply.Entries == nil {
			return errNoProgress
		}
	}
}

// FsStat returns the space and file counts of the export.
func (f *FS) FsStat(ctx context.Context) (*FSSTAT3resok, error) {
	return f.Client.FsStat(ctx, f.root)
}
