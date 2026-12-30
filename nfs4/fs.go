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
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// FS is a mounted NFSv4 export, used by path names relative to its root.
type FS struct {
	Client *Client
	root   []byte
	export string
	own    bool
}

// Mount connects to host and opens export, a path in the server's
// namespace.
func Mount(ctx context.Context, host, export string, opts *Options) (*FS, error) {
	c, err := Dial(ctx, host, opts)
	if err != nil {
		return nil, err
	}
	f, err := c.Open(ctx, export)
	if err != nil {
		_ = c.Close(ctx) // the open error is the one to report
		return nil, err
	}
	if f.Client != c {
		_ = c.Close(ctx) // a referral took us elsewhere, f works
	}
	f.own = true
	return f, nil
}

// MaxReferrals is the number of referrals Open follows, RFC 8881 11.
const MaxReferrals = 8

// Open returns the file system of an export of the client's server. An
// export the server refers elsewhere is opened on the first location
// that serves it, with a client of its own the FS closes.
func (c *Client) Open(ctx context.Context, export string) (*FS, error) {
	f, err := c.open(ctx, export, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "mount", Path: export, Err: err}
	}
	return f, nil
}

func (c *Client) open(ctx context.Context, export string, hops int) (*FS, error) {
	parts := splitPath(export)
	ops := []NfsArgop4{opPutrootfh()}
	for _, p := range parts {
		ops = append(ops, opLookup(p))
	}
	ops = append(ops, opGetfh())
	res, err := c.Compound(ctx, ops)
	if StatusOf(err) == NFS4ERR_MOVED && res != nil {
		// LOOKUP into the absent file system or its GETFH failed: the
		// file system is the path before it.
		return c.follow(ctx, parts, max(len(res.Resarray)-2, 0), hops)
	}
	if err != nil {
		return nil, err
	}
	return &FS{Client: c, root: res.Resarray[len(ops)-1].Opgetfh.Resok4.Object, export: export}, nil
}

// follow opens parts on a server the file system parts[:n] moved to.
func (c *Client) follow(ctx context.Context, parts []string, n, hops int) (*FS, error) {
	if hops >= MaxReferrals {
		return nil, fmt.Errorf("%d referrals: %w", hops, &Error{Op: OP_LOOKUP, Status: NFS4ERR_MOVED})
	}
	locs, err := c.Locations(ctx, strings.Join(parts[:n], "/"))
	if err != nil {
		return nil, err
	}
	err = &Error{Op: OP_GETATTR, Status: NFS4ERR_MOVED} // no location
	for _, l := range locs {
		var f *FS
		if f, err = c.openAt(ctx, l, parts[n:], hops+1); err == nil {
			return f, nil
		}
	}
	return nil, fmt.Errorf("referral: %w", err)
}

// openAt opens rest below location l, with a new client.
func (c *Client) openAt(ctx context.Context, l Location, rest []string, hops int) (*FS, error) {
	opts := c.opts
	opts.Port = 0
	host := l.Server
	if h, p, err := net.SplitHostPort(l.Server); err == nil {
		host = h
		if opts.Port, err = strconv.Atoi(p); err != nil {
			return nil, fmt.Errorf("location %s: %w", l.Server, err)
		}
	}
	nc, err := Dial(ctx, host, &opts)
	if err != nil {
		return nil, err
	}
	f, err := nc.open(ctx, path.Join(append([]string{"/", l.Path}, rest...)...), hops)
	if err != nil {
		_ = nc.Close(ctx) // the open error is the one to report
		return nil, err
	}
	if f.Client != nc {
		_ = nc.Close(ctx) // a further referral took us elsewhere
	}
	f.own = true
	return f, nil
}

// Location is a server holding a file system, Path in its namespace.
type Location struct {
	// Server is a host name or address, with a port if not 2049.
	Server string
	Path   string
}

// Locations returns where the file system at p, a path in the server's
// namespace, is: its fs_locations attribute. A referral has some, a
// file system the server holds none.
func (c *Client) Locations(ctx context.Context, p string) ([]Location, error) {
	ops := []NfsArgop4{opPutrootfh()}
	for _, name := range splitPath(p) {
		ops = append(ops, opLookup(name))
	}
	ops = append(ops, opGetattr(FATTR4_FS_LOCATIONS))
	res, err := c.Compound(ctx, ops)
	if err != nil {
		return nil, err
	}
	a, err := DecodeAttrs(&res.Resarray[len(ops)-1].Opgetattr.Resok4.ObjAttributes)
	if err != nil {
		return nil, err
	}
	v, _ := Get[Fattr4FsLocations](a, FATTR4_FS_LOCATIONS)
	var out []Location
	for _, l := range v.Locations {
		p := "/"
		for _, c := range l.Rootpath {
			p = path.Join(p, string(c))
		}
		for _, s := range l.Server {
			out = append(out, Location{Server: string(s), Path: p})
		}
	}
	return out, nil
}

// Close closes the client if Mount created it.
func (f *FS) Close(ctx context.Context) error {
	if f.own {
		return f.Client.Close(ctx)
	}
	return nil
}

// Root returns the handle of the export's root.
func (f *FS) Root() []byte { return f.root }

const maxSymlinks = 40

func splitPath(name string) []string {
	var out []string
	for _, p := range strings.Split(name, "/") {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func pathErr(op, name string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// statBits are the attributes FileInfo carries.
var statBits = []uint32{
	FATTR4_TYPE, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_FSID, FATTR4_FILEID, FATTR4_MODE,
	FATTR4_NUMLINKS, FATTR4_OWNER, FATTR4_OWNER_GROUP, FATTR4_RAWDEV, FATTR4_SPACE_USED,
	FATTR4_TIME_ACCESS, FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY,
}

// Attr are the attributes of a file.
type Attr struct {
	Type         NfsFtype4
	Mode         uint32
	Nlink        uint32
	Owner, Group string
	// UID and GID are parsed from numeric owner strings, -1 otherwise.
	UID, GID            int
	Size, Used          uint64
	Fsid                Fsid4
	Fileid              uint64
	Change              uint64
	Major, Minor        uint32
	Atime, Mtime, Ctime time.Time
}

func ownerID(s string) int {
	n, ok := parseID(s)
	if !ok {
		return -1
	}
	return int(n)
}

// AttrOf decodes the attributes of a fattr4.
func AttrOf(f *Fattr4) (*Attr, error) {
	a, err := DecodeAttrs(f)
	if err != nil {
		return nil, err
	}
	out := &Attr{UID: -1, GID: -1}
	if v, ok := Get[Fattr4Type](a, FATTR4_TYPE); ok {
		out.Type = NfsFtype4(v)
	}
	if v, ok := Get[Fattr4Mode](a, FATTR4_MODE); ok {
		out.Mode = uint32(v)
	}
	if v, ok := Get[Fattr4Numlinks](a, FATTR4_NUMLINKS); ok {
		out.Nlink = uint32(v)
	}
	if v, ok := Get[Fattr4Owner](a, FATTR4_OWNER); ok {
		out.Owner = string(v)
		out.UID = ownerID(out.Owner)
	}
	if v, ok := Get[Fattr4OwnerGroup](a, FATTR4_OWNER_GROUP); ok {
		out.Group = string(v)
		out.GID = ownerID(out.Group)
	}
	if v, ok := Get[Fattr4Size](a, FATTR4_SIZE); ok {
		out.Size = uint64(v)
	}
	if v, ok := Get[Fattr4SpaceUsed](a, FATTR4_SPACE_USED); ok {
		out.Used = uint64(v)
	}
	if v, ok := Get[Fattr4Fsid](a, FATTR4_FSID); ok {
		out.Fsid = Fsid4(v)
	}
	if v, ok := Get[Fattr4Fileid](a, FATTR4_FILEID); ok {
		out.Fileid = uint64(v)
	}
	if v, ok := Get[Fattr4Change](a, FATTR4_CHANGE); ok {
		out.Change = uint64(v)
	}
	if v, ok := Get[Fattr4Rawdev](a, FATTR4_RAWDEV); ok {
		out.Major, out.Minor = uint32(v.Specdata1), uint32(v.Specdata2)
	}
	if v, ok := Get[Fattr4TimeAccess](a, FATTR4_TIME_ACCESS); ok {
		out.Atime = Nfstime4(v).Time()
	}
	if v, ok := Get[Fattr4TimeModify](a, FATTR4_TIME_MODIFY); ok {
		out.Mtime = Nfstime4(v).Time()
	}
	if v, ok := Get[Fattr4TimeMetadata](a, FATTR4_TIME_METADATA); ok {
		out.Ctime = Nfstime4(v).Time()
	}
	return out, nil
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
	case NF4DIR, NF4ATTRDIR:
		m |= fs.ModeDir
	case NF4LNK:
		m |= fs.ModeSymlink
	case NF4BLK:
		m |= fs.ModeDevice
	case NF4CHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case NF4SOCK:
		m |= fs.ModeSocket
	case NF4FIFO:
		m |= fs.ModeNamedPipe
	}
	return m
}

// FileInfo describes a file; it implements fs.FileInfo.
type FileInfo struct {
	name   string
	Attr   Attr
	Handle []byte
}

// Name implements fs.FileInfo.
func (fi *FileInfo) Name() string { return fi.name }

// Size implements fs.FileInfo.
func (fi *FileInfo) Size() int64 { return int64(fi.Attr.Size) }

// Mode implements fs.FileInfo.
func (fi *FileInfo) Mode() fs.FileMode { return fi.Attr.FileMode() }

// ModTime implements fs.FileInfo.
func (fi *FileInfo) ModTime() time.Time { return fi.Attr.Mtime }

// IsDir implements fs.FileInfo.
func (fi *FileInfo) IsDir() bool { return fi.Attr.Type == NF4DIR }

// Sys implements fs.FileInfo: it returns the *Attr.
func (fi *FileInfo) Sys() any { return &fi.Attr }

func (f *FS) ids() IDMapper {
	if m := f.Client.opts.IDMap; m != nil {
		return m
	}
	return numericIDs{}
}

// attrOf decodes attributes, mapping their owners to ids.
func (f *FS) attrOf(fa *Fattr4) (*Attr, error) { return f.Client.attrOf(fa) }

func (c *Client) attrOf(fa *Fattr4) (*Attr, error) {
	a, err := AttrOf(fa)
	if err != nil || c.opts.IDMap == nil {
		return a, err
	}
	a.UID, a.GID = -1, -1
	if id, ok := c.opts.IDMap.UID(a.Owner); ok {
		a.UID = int(id)
	}
	if id, ok := c.opts.IDMap.GID(a.Group); ok {
		a.GID = int(id)
	}
	return a, nil
}

// lookup looks a name up in dir, returning its handle and attributes;
// cached when a directory delegation answered, with attributes as old
// as what filled the cache.
func (f *FS) lookup(ctx context.Context, dir []byte, name string) (h []byte, a *Attr, cached bool, err error) {
	c := f.Client
	if c.delegating() {
		e, found, absent := c.cachedLookup(dir, name)
		switch {
		case found:
			return e.Handle, &e.Attr, true, nil
		case absent:
			return nil, nil, true, &Error{Op: OP_LOOKUP, Status: NFS4ERR_NOENT}
		}
		c.fillStart(string(dir))
		defer func() {
			var e *DirEntry
			if err == nil {
				e = &DirEntry{name: name, Attr: *a, Handle: h}
			}
			c.cacheEntry(dir, e)
		}()
	}
	res, err := c.Compound(ctx, []NfsArgop4{opPutfh(dir), opLookup(name), opGetfh(), opGetattr(statBits...)})
	if err != nil {
		return nil, nil, false, err
	}
	a, err = f.attrOf(&res.Resarray[3].Opgetattr.Resok4.ObjAttributes)
	if err != nil {
		return nil, nil, false, err
	}
	return res.Resarray[2].Opgetfh.Resok4.Object, a, false, nil
}

func (f *FS) getattr(ctx context.Context, h []byte) (*Attr, error) {
	res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), opGetattr(statBits...)})
	if err != nil {
		return nil, err
	}
	return f.attrOf(&res.Resarray[1].Opgetattr.Resok4.ObjAttributes)
}

func (f *FS) readlink(ctx context.Context, h []byte) (string, error) {
	res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_READLINK}})
	if err != nil {
		return "", err
	}
	return string(res.Resarray[1].Opreadlink.Resok4.Link), nil
}

// resolve walks name from the root, following symlinks, the last one
// only unless nofollow.
func (f *FS) resolve(ctx context.Context, name string, nofollow bool) ([]byte, *Attr, error) {
	h, a, _, _, err := f.resolveAt(ctx, name, nofollow, false)
	return h, a, err
}

// resolveAt is resolve also returning the directory and name the file
// was found by, nil at the root. With missing, a last name that does
// not exist is no error: its handle is nil.
func (f *FS) resolveAt(ctx context.Context, name string, nofollow, missing bool) ([]byte, *Attr, []byte, string, error) {
	stack := [][]byte{f.root}
	names := []string{""}
	parts := splitPath(name)
	links := 0
	var attr *Attr
	cached := false
	for len(parts) > 0 {
		p := parts[0]
		parts = parts[1:]
		dir := stack[len(stack)-1]
		if p == ".." {
			if len(stack) > 1 {
				stack, names = stack[:len(stack)-1], names[:len(names)-1]
			}
			attr = nil
			continue
		}
		h, a, hit, err := f.lookup(ctx, dir, p)
		if missing && len(parts) == 0 && StatusOf(err) == NFS4ERR_NOENT {
			return nil, nil, dir, p, nil
		}
		if err != nil {
			return nil, nil, nil, "", err
		}
		attr, cached = a, hit
		if a.Type == NF4LNK && (len(parts) > 0 || !nofollow) {
			if links++; links > maxSymlinks {
				return nil, nil, nil, "", &Error{Op: OP_LOOKUP, Status: NFS4ERR_SYMLINK}
			}
			target, err := f.readlink(ctx, h)
			if err != nil {
				return nil, nil, nil, "", err
			}
			if strings.HasPrefix(target, "/") {
				stack, names = stack[:1], names[:1]
			}
			parts = append(splitPath(target), parts...)
			attr = nil
			continue
		}
		stack, names = append(stack, h), append(names, p)
	}
	n := len(stack) - 1
	h := stack[n]
	if attr == nil || cached {
		var err error
		if attr, err = f.getattr(ctx, h); err != nil {
			return nil, nil, nil, "", err
		}
	}
	if n == 0 {
		return h, attr, nil, "", nil
	}
	return h, attr, stack[n-1], names[n], nil
}

// Lookup returns the handle of a file, following symlinks.
func (f *FS) Lookup(ctx context.Context, name string) ([]byte, error) {
	h, _, err := f.resolve(ctx, name, false)
	return h, pathErr("lookup", name, err)
}

// LookupAt returns the attributes of name in the directory dir, not
// following a symbolic link: the file-handle counterpart of Lstat.
func (f *FS) LookupAt(ctx context.Context, dir []byte, name string) (*FileInfo, error) {
	h, a, cached, err := f.lookup(ctx, dir, name)
	if err == nil && cached {
		a, err = f.getattr(ctx, h)
	}
	if err != nil {
		return nil, pathErr("lookup", name, err)
	}
	return &FileInfo{name: name, Attr: *a, Handle: h}, nil
}

// parent resolves the directory of name and returns its last element.
func (f *FS) parent(ctx context.Context, name string) ([]byte, string, error) {
	dir, base := path.Split(path.Clean("/" + name))
	if base == "" || base == "/" {
		return nil, "", syscall.EINVAL
	}
	h, a, err := f.resolve(ctx, dir, false)
	if err != nil {
		return nil, "", err
	}
	if a.Type != NF4DIR {
		return nil, "", syscall.ENOTDIR
	}
	return h, base, nil
}

// Stat returns a file's attributes, following symlinks.
func (f *FS) Stat(ctx context.Context, name string) (*FileInfo, error) {
	h, a, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("stat", name, err)
	}
	return &FileInfo{name: path.Base("/" + name), Attr: *a, Handle: h}, nil
}

// Lstat returns a file's attributes, not following a final symlink.
func (f *FS) Lstat(ctx context.Context, name string) (*FileInfo, error) {
	h, a, err := f.resolve(ctx, name, true)
	if err != nil {
		return nil, pathErr("lstat", name, err)
	}
	return &FileInfo{name: path.Base("/" + name), Attr: *a, Handle: h}, nil
}

// fattr encodes attributes to set.
func fattr(a Attrs) Fattr4 {
	v, _ := a.Encode() // values built here always encode
	return v
}

func modeAttrs(perm fs.FileMode) Attrs {
	a := Attrs{}
	m := uint32(perm.Perm())
	if perm&fs.ModeSetuid != 0 {
		m |= 0o4000
	}
	if perm&fs.ModeSetgid != 0 {
		m |= 0o2000
	}
	if perm&fs.ModeSticky != 0 {
		m |= 0o1000
	}
	Set(a, FATTR4_MODE, Fattr4Mode(m))
	return a
}

// create runs CREATE for a non-regular file.
func (f *FS) create(ctx context.Context, op, name string, t Createtype4, attrs Attrs) error {
	dir, base, err := f.parent(ctx, name)
	if err != nil {
		return pathErr(op, name, err)
	}
	_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(dir), {Argop: OP_CREATE, Opcreate: &CREATE4args{
		Objtype: t, Objname: Component4(base), Createattrs: fattr(attrs),
	}}})
	f.Client.changed(dir)
	return pathErr(op, name, err)
}

// Mkdir creates a directory.
func (f *FS) Mkdir(ctx context.Context, name string, perm fs.FileMode) error {
	return f.create(ctx, "mkdir", name, Createtype4{Type: NF4DIR}, modeAttrs(perm))
}

// MkdirAt creates the directory name in dir and returns its handle.
func (f *FS) MkdirAt(ctx context.Context, dir []byte, name string, perm fs.FileMode) ([]byte, error) {
	res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(dir), {Argop: OP_CREATE, Opcreate: &CREATE4args{
		Objtype: Createtype4{Type: NF4DIR}, Objname: Component4(name), Createattrs: fattr(modeAttrs(perm)),
	}}, opGetfh()})
	f.Client.changed(dir)
	if err != nil {
		return nil, pathErr("mkdir", name, err)
	}
	return res.Resarray[2].Opgetfh.Resok4.Object, nil
}

// MkdirAll creates a directory and its missing parents.
func (f *FS) MkdirAll(ctx context.Context, name string, perm fs.FileMode) error {
	fi, err := f.Stat(ctx, name)
	if err == nil {
		if !fi.IsDir() {
			return pathErr("mkdir", name, syscall.ENOTDIR)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if dir := path.Dir(path.Clean("/" + name)); dir != "/" {
		if err := f.MkdirAll(ctx, dir, perm); err != nil {
			return err
		}
	}
	err = f.Mkdir(ctx, name, perm)
	if errors.Is(err, fs.ErrExist) {
		// Made meanwhile, or not a directory: a dangling symlink.
		if fi, lerr := f.Lstat(ctx, name); lerr == nil && fi.IsDir() {
			return nil
		}
	}
	return err
}

// Symlink creates newname as a symlink to oldname.
func (f *FS) Symlink(ctx context.Context, oldname, newname string) error {
	return f.create(ctx, "symlink", newname, Createtype4{Type: NF4LNK, Linkdata: Linktext4(oldname)}, Attrs{})
}

// Mknod creates a device, FIFO or socket.
func (f *FS) Mknod(ctx context.Context, name string, mode fs.FileMode, major, minor uint32) error {
	t := Createtype4{}
	switch {
	case mode&fs.ModeCharDevice != 0:
		t = Createtype4{Type: NF4CHR, Devdata: &Specdata4{Specdata1: Uint32T(major), Specdata2: Uint32T(minor)}}
	case mode&fs.ModeDevice != 0:
		t = Createtype4{Type: NF4BLK, Devdata: &Specdata4{Specdata1: Uint32T(major), Specdata2: Uint32T(minor)}}
	case mode&fs.ModeNamedPipe != 0:
		t.Type = NF4FIFO
	case mode&fs.ModeSocket != 0:
		t.Type = NF4SOCK
	default:
		return pathErr("mknod", name, syscall.EINVAL)
	}
	return f.create(ctx, "mknod", name, t, modeAttrs(mode))
}

// Readlink returns a symlink's target.
func (f *FS) Readlink(ctx context.Context, name string) (string, error) {
	h, _, err := f.resolve(ctx, name, true)
	if err != nil {
		return "", pathErr("readlink", name, err)
	}
	t, err := f.readlink(ctx, h)
	return t, pathErr("readlink", name, err)
}

// Remove removes a file or an empty directory.
func (f *FS) Remove(ctx context.Context, name string) error {
	dir, base, err := f.parent(ctx, name)
	if err != nil {
		return pathErr("remove", name, err)
	}
	_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(dir), {Argop: OP_REMOVE, Opremove: &REMOVE4args{Target: Component4(base)}}})
	f.Client.changed(dir)
	return pathErr("remove", name, err)
}

// RemoveAll removes a file or a directory tree; a missing name is not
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
		ents, err := f.ReadDir(ctx, name)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if err := f.RemoveAll(ctx, path.Join(name, e.Name())); err != nil {
				return err
			}
		}
	}
	return f.Remove(ctx, name)
}

// Rename renames oldname to newname, replacing it.
func (f *FS) Rename(ctx context.Context, oldname, newname string) error {
	from, fbase, err := f.parent(ctx, oldname)
	if err != nil {
		return pathErr("rename", oldname, err)
	}
	to, tbase, err := f.parent(ctx, newname)
	if err != nil {
		return pathErr("rename", newname, err)
	}
	_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(from), opSavefh(), opPutfh(to),
		{Argop: OP_RENAME, Oprename: &RENAME4args{Oldname: Component4(fbase), Newname: Component4(tbase)}}})
	f.Client.changed(from, to)
	return pathErr("rename", oldname, err)
}

// Link creates newname as a hard link to oldname.
func (f *FS) Link(ctx context.Context, oldname, newname string) error {
	src, _, err := f.resolve(ctx, oldname, true)
	if err != nil {
		return pathErr("link", oldname, err)
	}
	dir, base, err := f.parent(ctx, newname)
	if err != nil {
		return pathErr("link", newname, err)
	}
	_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(src), opSavefh(), opPutfh(dir),
		{Argop: OP_LINK, Oplink: &LINK4args{Newname: Component4(base)}}})
	f.Client.changed(dir)
	return pathErr("link", newname, err)
}

// setattr sets attributes of a file by name.
func (f *FS) setattr(ctx context.Context, op, name string, a Attrs, nofollow bool) error {
	h, _, dir, _, err := f.resolveAt(ctx, name, nofollow, false)
	if err != nil {
		return pathErr(op, name, err)
	}
	err = f.setattrHandle(ctx, h, Stateid4{}, a)
	f.Client.changed(dir)
	return pathErr(op, name, err)
}

func (f *FS) setattrHandle(ctx context.Context, h []byte, sid Stateid4, a Attrs) error {
	_, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_SETATTR, Opsetattr: &SETATTR4args{
		Stateid: sid, ObjAttributes: fattr(a),
	}}})
	return err
}

// Chmod changes a file's mode.
func (f *FS) Chmod(ctx context.Context, name string, mode fs.FileMode) error {
	return f.setattr(ctx, "chmod", name, modeAttrs(mode), false)
}

// Chown changes a file's owner and group; -1 leaves one alone.
func (f *FS) Chown(ctx context.Context, name string, uid, gid int) error {
	return f.setattr(ctx, "chown", name, f.ownerAttrs(uid, gid), false)
}

// Lchown is Chown not following a final symlink.
func (f *FS) Lchown(ctx context.Context, name string, uid, gid int) error {
	return f.setattr(ctx, "lchown", name, f.ownerAttrs(uid, gid), true)
}

func (f *FS) ownerAttrs(uid, gid int) Attrs {
	a := Attrs{}
	if uid >= 0 {
		Set(a, FATTR4_OWNER, Fattr4Owner(f.ids().User(uint32(uid))))
	}
	if gid >= 0 {
		Set(a, FATTR4_OWNER_GROUP, Fattr4OwnerGroup(f.ids().Group(uint32(gid))))
	}
	return a
}

// Chtimes changes a file's access and modification times; a zero time
// leaves one alone.
func (f *FS) Chtimes(ctx context.Context, name string, atime, mtime time.Time) error {
	a := Attrs{}
	if !atime.IsZero() {
		t := nfstime(atime)
		Set(a, FATTR4_TIME_ACCESS_SET, Fattr4TimeAccessSet{SetIt: SET_TO_CLIENT_TIME4, Time: &t})
	}
	if !mtime.IsZero() {
		t := nfstime(mtime)
		Set(a, FATTR4_TIME_MODIFY_SET, Fattr4TimeModifySet{SetIt: SET_TO_CLIENT_TIME4, Time: &t})
	}
	return f.setattr(ctx, "chtimes", name, a, false)
}

// Truncate changes a file's size.
func (f *FS) Truncate(ctx context.Context, name string, size int64) error {
	if size < 0 {
		return pathErr("truncate", name, syscall.EINVAL)
	}
	a := Attrs{}
	Set(a, FATTR4_SIZE, Fattr4Size(size))
	return f.setattr(ctx, "truncate", name, a, false)
}

// DirEntry is a directory entry; it implements fs.DirEntry.
type DirEntry struct {
	name   string
	Cookie uint64
	Attr   Attr
	Handle []byte
}

// Name implements fs.DirEntry.
func (e *DirEntry) Name() string { return e.name }

// IsDir implements fs.DirEntry.
func (e *DirEntry) IsDir() bool { return e.Attr.Type == NF4DIR }

// Type implements fs.DirEntry.
func (e *DirEntry) Type() fs.FileMode { return e.Attr.FileMode().Type() }

// Info implements fs.DirEntry.
func (e *DirEntry) Info() (fs.FileInfo, error) {
	return &FileInfo{name: e.name, Attr: e.Attr, Handle: e.Handle}, nil
}

// ReadDir returns the entries of a directory.
func (f *FS) ReadDir(ctx context.Context, name string) ([]*DirEntry, error) {
	h, a, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("readdir", name, err)
	}
	if a.Type != NF4DIR {
		return nil, pathErr("readdir", name, syscall.ENOTDIR)
	}
	out, err := f.readDirHandle(ctx, h)
	return out, pathErr("readdir", name, err)
}

// ReadDirAt lists the directory dir as ReadDir does.
func (f *FS) ReadDirAt(ctx context.Context, dir []byte) ([]*DirEntry, error) {
	out, err := f.readDirHandle(ctx, dir)
	return out, pathErr("readdir", "", err)
}

// readDirHandle returns the entries of a directory, those read so far
// on error. With directory delegations, it asks for one along and keeps
// what it read while the server lets it.
func (f *FS) readDirHandle(ctx context.Context, dir []byte) ([]*DirEntry, error) {
	c := f.Client
	if !c.delegating() {
		out, _, err := f.readDirAll(ctx, dir, nil)
		return out, err
	}
	if out, ok := c.cachedDir(dir); ok {
		return out, nil
	}
	c.fillStart(string(dir))
	gdd := c.getDirDeleg(dir)
	out, sid, err := f.readDirAll(ctx, dir, gdd)
	var e *Error
	if gdd != nil && errors.As(err, &e) && e.Op == OP_GET_DIR_DELEGATION {
		if e.Status == NFS4ERR_NOTSUPP || e.Status == NFS4ERR_OP_ILLEGAL {
			c.noDirDelegs()
		}
		out, sid, err = f.readDirAll(ctx, dir, nil)
	}
	c.cacheDir(dir, sid, out, err == nil)
	return out, err
}

// readDirAll reads a directory, running gdd before the first READDIR,
// and returns the stateid of the delegation it got.
func (f *FS) readDirAll(ctx context.Context, dir []byte, gdd *NfsArgop4) ([]*DirEntry, *Stateid4, error) {
	bits := append([]uint32{FATTR4_FILEHANDLE, FATTR4_RDATTR_ERROR}, statBits...)
	var out []*DirEntry
	var sid *Stateid4
	var cookie NfsCookie4
	var verf Verifier4
	for {
		ops := []NfsArgop4{opPutfh(dir)}
		if gdd != nil {
			ops = append(ops, *gdd)
		}
		ops = append(ops, NfsArgop4{Argop: OP_READDIR, Opreaddir: &READDIR4args{
			Cookie: cookie, Cookieverf: verf, Dircount: 32 << 10, Maxcount: 256 << 10, AttrRequest: Bitmap(bits...),
		}})
		res, err := f.Client.Compound(ctx, ops)
		if gdd != nil && res != nil {
			var e *Error
			if len(res.Resarray) == 2 && errors.As(err, &e) {
				// It failed, maybe as OP_ILLEGAL: NFS-Ganesha 6.5 does.
				return out, nil, &Error{Op: OP_GET_DIR_DELEGATION, Status: e.Status}
			}
			if len(res.Resarray) > 2 && res.Resarray[1].OpgetDirDelegation.GddrResNonFatal4.GddrnfResok4 != nil {
				sid = &res.Resarray[1].OpgetDirDelegation.GddrResNonFatal4.GddrnfResok4.GddrStateid
			}
		}
		if err != nil {
			return out, sid, err
		}
		gdd = nil
		ok := res.Resarray[len(ops)-1].Opreaddir.Resok4
		verf = ok.Cookieverf
		for e := ok.Reply.Entries; e != nil; e = e.Nextentry {
			cookie = e.Cookie
			a, err := f.attrOf(&e.Attrs)
			if err != nil {
				return out, sid, err
			}
			de := &DirEntry{name: string(e.Name), Cookie: uint64(e.Cookie), Attr: *a}
			if attrs, err := DecodeAttrs(&e.Attrs); err == nil {
				if h, ok := Get[Fattr4Filehandle](attrs, FATTR4_FILEHANDLE); ok {
					de.Handle = []byte(h)
				}
			}
			out = append(out, de)
		}
		if ok.Reply.Eof {
			return out, sid, nil
		}
		if ok.Reply.Entries == nil {
			return out, sid, &Error{Op: OP_READDIR, Status: NFS4ERR_TOOSMALL}
		}
	}
}

// StatFS describes the space of the export.
type StatFS struct {
	TotalBytes, FreeBytes, AvailBytes uint64
	TotalFiles, FreeFiles, AvailFiles uint64
}

// FsStat returns the space of the export.
func (f *FS) FsStat(ctx context.Context) (*StatFS, error) {
	res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(f.root), opGetattr(
		FATTR4_SPACE_TOTAL, FATTR4_SPACE_FREE, FATTR4_SPACE_AVAIL,
		FATTR4_FILES_TOTAL, FATTR4_FILES_FREE, FATTR4_FILES_AVAIL)})
	if err != nil {
		return nil, err
	}
	a, err := DecodeAttrs(&res.Resarray[1].Opgetattr.Resok4.ObjAttributes)
	if err != nil {
		return nil, err
	}
	s := &StatFS{}
	if v, ok := Get[Fattr4SpaceTotal](a, FATTR4_SPACE_TOTAL); ok {
		s.TotalBytes = uint64(v)
	}
	if v, ok := Get[Fattr4SpaceFree](a, FATTR4_SPACE_FREE); ok {
		s.FreeBytes = uint64(v)
	}
	if v, ok := Get[Fattr4SpaceAvail](a, FATTR4_SPACE_AVAIL); ok {
		s.AvailBytes = uint64(v)
	}
	if v, ok := Get[Fattr4FilesTotal](a, FATTR4_FILES_TOTAL); ok {
		s.TotalFiles = uint64(v)
	}
	if v, ok := Get[Fattr4FilesFree](a, FATTR4_FILES_FREE); ok {
		s.FreeFiles = uint64(v)
	}
	if v, ok := Get[Fattr4FilesAvail](a, FATTR4_FILES_AVAIL); ok {
		s.AvailFiles = uint64(v)
	}
	return s, nil
}

// Xattr operations, NFSv4.2 (RFC 8276). Names are without the "user."
// prefix Linux shows.

// GetXattr returns an extended attribute.
func (f *FS) GetXattr(ctx context.Context, name, attr string) ([]byte, error) {
	h, _, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("getxattr", name, err)
	}
	res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_GETXATTR, Opgetxattr: &GETXATTR4args{GxaName: Xattrkey4(attr)}}})
	if err != nil {
		return nil, pathErr("getxattr", name, err)
	}
	return res.Resarray[1].Opgetxattr.GxrValue, nil
}

// XattrMode says whether SetXattr may create or replace.
type XattrMode int32

// Xattr modes.
const (
	XattrEither  = XattrMode(SETXATTR4_EITHER)
	XattrCreate  = XattrMode(SETXATTR4_CREATE)
	XattrReplace = XattrMode(SETXATTR4_REPLACE)
)

// SetXattr sets an extended attribute.
func (f *FS) SetXattr(ctx context.Context, name, attr string, value []byte, mode XattrMode) error {
	h, _, err := f.resolve(ctx, name, false)
	if err != nil {
		return pathErr("setxattr", name, err)
	}
	_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_SETXATTR, Opsetxattr: &SETXATTR4args{
		SxaOption: SetxattrOption4(mode), SxaKey: Xattrkey4(attr), SxaValue: value,
	}}})
	return pathErr("setxattr", name, err)
}

// ListXattrs returns the names of a file's extended attributes.
func (f *FS) ListXattrs(ctx context.Context, name string) ([]string, error) {
	h, _, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("listxattr", name, err)
	}
	var out []string
	var cookie NfsCookie4
	for {
		res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_LISTXATTRS, Oplistxattrs: &LISTXATTRS4args{
			LxaCookie: cookie, LxaMaxcount: 64 << 10,
		}}})
		if err != nil {
			return nil, pathErr("listxattr", name, err)
		}
		v := res.Resarray[1].Oplistxattrs.LxrValue
		for _, n := range v.LxrNames {
			out = append(out, string(n))
		}
		if v.LxrEof || len(v.LxrNames) == 0 {
			return out, nil
		}
		cookie = v.LxrCookie
	}
}

// RemoveXattr removes an extended attribute.
func (f *FS) RemoveXattr(ctx context.Context, name, attr string) error {
	h, _, err := f.resolve(ctx, name, false)
	if err != nil {
		return pathErr("removexattr", name, err)
	}
	_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_REMOVEXATTR, Opremovexattr: &REMOVEXATTR4args{RxaName: Xattrkey4(attr)}}})
	return pathErr("removexattr", name, err)
}

// Named attributes, RFC 8881 5.3: files of their own attached to a file,
// in a directory OPENATTR reaches.

// attrDir returns the handle of the named attribute directory of file
// h, made if create is set.
func (f *FS) attrDir(ctx context.Context, h []byte, create bool) ([]byte, error) {
	res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(h), {Argop: OP_OPENATTR, Opopenattr: &OPENATTR4args{Createdir: create}}, opGetfh()})
	if err != nil {
		return nil, err
	}
	return res.Resarray[2].Opgetfh.Resok4.Object, nil
}

// attrDirOf is attrDir of a file by name.
func (f *FS) attrDirOf(ctx context.Context, name string, create bool) ([]byte, error) {
	h, _, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, err
	}
	return f.attrDir(ctx, h, create)
}

// NamedAttrs returns the names of a file's named attributes.
func (f *FS) NamedAttrs(ctx context.Context, name string) ([]string, error) {
	h, _, err := f.resolve(ctx, name, false)
	if err != nil {
		return nil, pathErr("namedattrs", name, err)
	}
	ad, err := f.attrDir(ctx, h, false)
	if StatusOf(err) == NFS4ERR_NOENT {
		return nil, nil
	}
	if err != nil {
		return nil, pathErr("namedattrs", name, err)
	}
	ents, err := f.readDirHandle(ctx, ad)
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.name
	}
	return out, pathErr("namedattrs", name, err)
}

// OpenNamedAttr opens named attribute attr of a file with os.O_* flags;
// os.O_CREATE also makes the file's named attribute directory.
func (f *FS) OpenNamedAttr(ctx context.Context, name, attr string, flag int, perm fs.FileMode) (*File, error) {
	create := flag&os.O_CREATE != 0
	ad, err := f.attrDirOf(ctx, name, create)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	file := &File{fs: f, name: name, ctx: ctx, flag: flag, access: shareAccess(flag), parent: ad, base: attr}
	if !create {
		if file.h, _, _, err = f.lookup(ctx, ad, attr); err != nil {
			return nil, pathErr("open", name, err)
		}
	}
	if err := file.open(ctx, create, perm); err != nil {
		return nil, pathErr("open", name, err)
	}
	return file, nil
}

// ReadNamedAttr returns the value of a named attribute.
func (f *FS) ReadNamedAttr(ctx context.Context, name, attr string) ([]byte, error) {
	file, err := f.OpenNamedAttr(ctx, name, attr, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	return readAll(file)
}

// WriteNamedAttr sets the value of a named attribute, creating it.
func (f *FS) WriteNamedAttr(ctx context.Context, name, attr string, data []byte, perm fs.FileMode) error {
	file, err := f.OpenNamedAttr(ctx, name, attr, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	return writeAll(file, data)
}

// RemoveNamedAttr removes a named attribute.
func (f *FS) RemoveNamedAttr(ctx context.Context, name, attr string) error {
	ad, err := f.attrDirOf(ctx, name, false)
	if err == nil {
		_, err = f.Client.Compound(ctx, []NfsArgop4{opPutfh(ad), {Argop: OP_REMOVE, Opremove: &REMOVE4args{Target: Component4(attr)}}})
	}
	return pathErr("removenamedattr", name, err)
}
