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
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
)

// Unset in a Sattr field leaves the attribute unchanged.
const Unset = math.MaxUint32

// KeepAttr returns a Sattr that changes nothing.
func KeepAttr() Sattr {
	t := Timeval{Seconds: Unset, Useconds: Unset}
	return Sattr{Mode: Unset, Uid: Unset, Gid: Unset, Size: Unset, Atime: t, Mtime: t}
}

// Time returns t as a time.Time.
func (t Timeval) Time() time.Time {
	return time.Unix(int64(t.Seconds), int64(t.Useconds)*1000)
}

// TimevalOf returns t as a Timeval, clamped to its range.
func TimevalOf(t time.Time) Timeval {
	n := nfs3.TimeOf(t)
	return Timeval{Seconds: uint32(n.Seconds), Useconds: uint32(n.Nseconds) / 1000}
}

var ftypes3 = map[Ftype]nfs3.Ftype3{
	NFREG: nfs3.NF3REG, NFDIR: nfs3.NF3DIR, NFBLK: nfs3.NF3BLK, NFCHR: nfs3.NF3CHR,
	NFLNK: nfs3.NF3LNK, NFSOCK: nfs3.NF3SOCK, NFFIFO: nfs3.NF3FIFO,
}

// FileMode returns the fs.FileMode of attributes. An NFCHR whose rdev is
// all ones is a FIFO, as knfsd sends them.
func FileMode(a *Fattr) fs.FileMode {
	t := ftypes3[a.Type]
	if a.Type == NFCHR && a.Rdev == fifoDev {
		t = nfs3.NF3FIFO
	}
	return nfs3.FileMode(&nfs3.Fattr3{Type: t, Mode: nfs3.Mode3(a.Mode)})
}

// Options tunes Mount. The zero value is usable.
type Options struct {
	// Network is "tcp" (the default) or "udp".
	Network string
	// Auth authenticates calls, AUTH_SYS as the current user if nil.
	Auth rpc.ClientAuth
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
	// Conn tunes the RPC connections.
	Conn rpc.ConnOptions
}

// FS is a mounted NFS2 export.
type FS struct {
	Client *Client

	export string
	root   Fhandle
	opts   Options
	nfsRPC *rpc.Client
	mntRPC *rpc.Client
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

// Mount mounts export from host with MOUNT version 1.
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
		o.Auth = nfs3.DefaultAuth()
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	dial := func(port int) (*rpc.Client, error) {
		return rpc.Dial(ctx, o.Network, net.JoinHostPort(host, strconv.Itoa(port)), &rpc.DialOptions{
			ConnOptions: o.Conn, Auth: o.Auth, ReservedPort: o.ReservedPort, Reconnect: o.Reconnect,
		})
	}
	var err error
	mport := o.MountPort
	if mport == 0 {
		if mport, err = o.portOf(ctx, host, mount.MOUNT_PROGRAM, mount.MOUNT_V1); err != nil {
			return nil, fmt.Errorf("mount port: %w", err)
		}
	}
	if f.mntRPC, err = dial(mport); err != nil {
		return nil, err
	}
	var res mount.Fhstatus
	p := mount.Dirpath(export)
	err = f.mntRPC.Call(ctx, mount.MOUNT_PROGRAM, mount.MOUNT_V1, mount.MOUNTPROC_MNT, &p, &res)
	if err == nil && res.FhsStatus != 0 {
		err = &mount.Error{Status: mount.Mountstat3(res.FhsStatus)}
	}
	if err != nil {
		f.mntRPC.Close()
		return nil, fmt.Errorf("mount %s: %w", export, err)
	}
	f.root = Fhandle(res.FhsFhandle)
	nport := o.NFSPort
	if nport == 0 {
		if nport, err = o.portOf(ctx, host, NFS_PROGRAM, NFS_V2); err != nil {
			f.mntRPC.Close()
			return nil, fmt.Errorf("nfs port: %w", err)
		}
	}
	if f.nfsRPC, err = dial(nport); err != nil {
		f.mntRPC.Close()
		return nil, err
	}
	f.Client = &Client{RPC: f.nfsRPC}
	return f, nil
}

// Close unmounts the export and closes the connections.
func (f *FS) Close(ctx context.Context) error {
	p := mount.Dirpath(f.export)
	var errs []error
	if err := f.mntRPC.Call(ctx, mount.MOUNT_PROGRAM, mount.MOUNT_V1, mount.MOUNTPROC_UMNT, &p, nil); err != nil {
		errs = append(errs, fmt.Errorf("umount %s: %w", f.export, err))
	}
	errs = append(errs, f.nfsRPC.Close(), f.mntRPC.Close())
	return errors.Join(errs...)
}

// Root returns the root handle of the export.
func (f *FS) Root() Fhandle { return f.root }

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
func (f *FS) resolve(ctx context.Context, name string, nofollow bool) (Fhandle, *Fattr, error) {
	stack := []Fhandle{f.root}
	parts := splitPath(name)
	links := 0
	var attr *Fattr
	for len(parts) > 0 {
		p := parts[0]
		parts = parts[1:]
		if p == ".." {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			attr = nil
			continue
		}
		res, err := f.Client.Lookup(ctx, stack[len(stack)-1], p)
		if err != nil {
			return Fhandle{}, nil, err
		}
		attr = &res.Attributes
		if attr.Type == NFLNK && (len(parts) > 0 || !nofollow) {
			if links++; links > maxSymlinks {
				return Fhandle{}, nil, &Error{Op: "LOOKUP", Status: NFSERR_INVAL}
			}
			target, err := f.Client.Readlink(ctx, res.File)
			if err != nil {
				return Fhandle{}, nil, err
			}
			if strings.HasPrefix(target, "/") {
				// Absolute links are relative to the export root.
				stack = stack[:1]
			}
			parts = append(splitPath(target), parts...)
			attr = nil
			continue
		}
		stack = append(stack, res.File)
	}
	h := stack[len(stack)-1]
	if attr == nil {
		var err error
		if attr, err = f.Client.GetAttr(ctx, h); err != nil {
			return Fhandle{}, nil, err
		}
	}
	return h, attr, nil
}

// Lookup returns the handle of name, following symbolic links.
func (f *FS) Lookup(ctx context.Context, name string) (Fhandle, error) {
	h, _, err := f.resolve(ctx, name, false)
	return h, pathErr("lookup", name, err)
}

func pathErr(op, name string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// parent returns the handle of the directory holding name and the last
// component of name.
func (f *FS) parent(ctx context.Context, name string) (Fhandle, string, error) {
	dir, base := path.Split(path.Clean("/" + name))
	if base == "" {
		return Fhandle{}, "", &Error{Op: "LOOKUP", Status: NFSERR_INVAL}
	}
	h, attr, err := f.resolve(ctx, dir, false)
	if err != nil {
		return Fhandle{}, "", err
	}
	if attr.Type != NFDIR {
		return Fhandle{}, "", &Error{Op: "LOOKUP", Status: NFSERR_NOTDIR}
	}
	return h, base, nil
}

// FileInfo describes a file; Sys returns its *Fattr.
type FileInfo struct {
	name   string
	Attr   Fattr
	Handle Fhandle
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
func (fi *FileInfo) IsDir() bool { return fi.Attr.Type == NFDIR }

// Sys implements fs.FileInfo.
func (fi *FileInfo) Sys() any { return &fi.Attr }

func (f *FS) stat(ctx context.Context, op, name string, nofollow bool) (*FileInfo, error) {
	h, attr, err := f.resolve(ctx, name, nofollow)
	if err != nil {
		return nil, pathErr(op, name, err)
	}
	return &FileInfo{name: path.Base("/" + name), Attr: *attr, Handle: h}, nil
}

// Stat returns the attributes of name, following symbolic links.
func (f *FS) Stat(ctx context.Context, name string) (*FileInfo, error) {
	return f.stat(ctx, "stat", name, false)
}

// Lstat returns the attributes of name, not following a final symbolic
// link.
func (f *FS) Lstat(ctx context.Context, name string) (*FileInfo, error) {
	return f.stat(ctx, "lstat", name, true)
}

// modeAttr returns a Sattr setting the mode bits of perm and the type
// bits typ.
func modeAttr(perm fs.FileMode, typ uint32) Sattr {
	a := KeepAttr()
	a.Mode = typ | uint32(perm.Perm())
	if perm&fs.ModeSetuid != 0 {
		a.Mode |= 0o4000
	}
	if perm&fs.ModeSetgid != 0 {
		a.Mode |= 0o2000
	}
	if perm&fs.ModeSticky != 0 {
		a.Mode |= 0o1000
	}
	return a
}

// Mkdir creates a directory.
func (f *FS) Mkdir(ctx context.Context, name string, perm fs.FileMode) error {
	dir, base, err := f.parent(ctx, name)
	if err == nil {
		_, err = f.Client.Mkdir(ctx, dir, base, modeAttr(perm, 0))
	}
	return pathErr("mkdir", name, err)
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
			return pathErr("mkdir", p, &Error{Op: "MKDIR", Status: NFSERR_NOTDIR})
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
	if errors.As(err, &e) && (e.Status == NFSERR_ISDIR || e.Status == NFSERR_PERM || e.Status == NFSERR_ACCES) {
		// Servers refuse REMOVE on a directory with various statuses.
		if rerr := f.Client.Rmdir(ctx, dir, base); !errors.As(rerr, &e) || e.Status != NFSERR_NOTDIR {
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
		err = f.Client.Symlink(ctx, dir, base, oldname, KeepAttr())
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
// minor numbers with CREATE, as Linux clients do: the mode's type bits
// say what, the size of a device is its rdev, and a FIFO is an NFCHR
// without a size.
func (f *FS) Mknod(ctx context.Context, name string, mode fs.FileMode, major, minor uint32) error {
	dir, base, err := f.parent(ctx, name)
	if err != nil {
		return pathErr("mknod", name, err)
	}
	var attr Sattr
	switch {
	case mode&fs.ModeNamedPipe != 0:
		attr = modeAttr(mode, sIFCHR)
	case mode&fs.ModeSocket != 0:
		attr = modeAttr(mode, sIFSOCK)
	case mode&fs.ModeCharDevice != 0:
		attr = modeAttr(mode, sIFCHR)
		attr.Size = encodeDev(major, minor)
	case mode&fs.ModeDevice != 0:
		attr = modeAttr(mode, sIFBLK)
		attr.Size = encodeDev(major, minor)
	default:
		return pathErr("mknod", name, &Error{Op: "CREATE", Status: NFSERR_INVAL})
	}
	_, err = f.Client.Create(ctx, dir, base, attr)
	return pathErr("mknod", name, err)
}

func (f *FS) setattr(ctx context.Context, op, name string, attr Sattr) error {
	h, _, err := f.resolve(ctx, name, false)
	if err == nil {
		_, err = f.Client.SetAttr(ctx, h, attr)
	}
	return pathErr(op, name, err)
}

// Chmod changes the mode of name.
func (f *FS) Chmod(ctx context.Context, name string, mode fs.FileMode) error {
	return f.setattr(ctx, "chmod", name, modeAttr(mode, 0))
}

// Chown changes the owner and group of name; -1 leaves one unchanged.
func (f *FS) Chown(ctx context.Context, name string, uid, gid int) error {
	a := KeepAttr()
	if uid >= 0 {
		a.Uid = uint32(uid)
	}
	if gid >= 0 {
		a.Gid = uint32(gid)
	}
	return f.setattr(ctx, "chown", name, a)
}

// Chtimes changes the access and modification times of name; a zero time
// leaves one unchanged.
func (f *FS) Chtimes(ctx context.Context, name string, atime, mtime time.Time) error {
	a := KeepAttr()
	if !atime.IsZero() {
		a.Atime = TimevalOf(atime)
	}
	if !mtime.IsZero() {
		a.Mtime = TimevalOf(mtime)
	}
	return f.setattr(ctx, "chtimes", name, a)
}

// sizeAttr returns a Sattr setting the size, which version 2 limits to
// below Unset.
func sizeAttr(size int64) (Sattr, error) {
	a := KeepAttr()
	switch {
	case size < 0:
		return a, &Error{Op: "SETATTR", Status: NFSERR_INVAL}
	case size >= Unset:
		return a, &Error{Op: "SETATTR", Status: NFSERR_FBIG}
	}
	a.Size = uint32(size)
	return a, nil
}

// Truncate changes the size of name.
func (f *FS) Truncate(ctx context.Context, name string, size int64) error {
	a, err := sizeAttr(size)
	if err != nil {
		return pathErr("truncate", name, err)
	}
	return f.setattr(ctx, "truncate", name, a)
}

// DirEntry is a directory entry.
type DirEntry struct {
	name   string
	Fileid uint32
	Cookie Nfscookie
	info   *FileInfo // nil until known
	fs     *FS
	dir    Fhandle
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

// Stat returns the attributes of the entry, looking it up the first
// time.
func (e *DirEntry) Stat(ctx context.Context) (*FileInfo, error) {
	if e.info != nil {
		return e.info, nil
	}
	l, err := e.fs.Client.Lookup(ctx, e.dir, e.name)
	if err != nil {
		return nil, err
	}
	e.info = &FileInfo{name: e.name, Attr: l.Attributes, Handle: l.File}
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
	if attr.Type != NFDIR {
		return nil, pathErr("readdir", name, &Error{Op: "READDIR", Status: NFSERR_NOTDIR})
	}
	out, err := f.readDirHandle(ctx, h)
	return out, pathErr("readdir", name, err)
}

// errNoProgress is a READDIR reply with no entry before the end, which
// would have the client ask again forever.
var errNoProgress = &Error{Op: "READDIR", Status: NFSERR_IO}

func (f *FS) readDirHandle(ctx context.Context, dir Fhandle) ([]*DirEntry, error) {
	var out []*DirEntry
	var cookie Nfscookie
	for {
		res, err := f.Client.ReadDir(ctx, dir, cookie, NFS_MAXDATA)
		if err != nil {
			return out, err
		}
		for en := res.Entries; en != nil; en = en.Nextentry {
			cookie = en.Cookie
			if en.Name != "." && en.Name != ".." {
				out = append(out, &DirEntry{name: string(en.Name), Fileid: en.Fileid, Cookie: cookie, fs: f, dir: dir})
			}
		}
		if res.Eof {
			return out, nil
		}
		if res.Entries == nil {
			return out, errNoProgress
		}
	}
}

// FsStat returns the space of the export.
func (f *FS) FsStat(ctx context.Context) (*Statfsokres, error) {
	return f.Client.StatFS(ctx, f.root)
}
