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

// Package memfs is an in-memory vfs.FS with every optional feature:
// hard links, devices, sparse files, extended attributes, ACLs and
// cloning. It bounds its total size.
package memfs

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/vfs"
)

const blockSize = 4096

// MaxName is the longest file name.
const MaxName = 255

type dirent struct {
	name   string
	ino    uint64
	cookie uint64
}

type inode struct {
	attr    vfs.Attr
	blocks  map[uint64][]byte // sparse data, by block index
	target  string            // symlinks
	entries []dirent          // directories, by increasing cookie
	index   map[string]int    // name -> position in entries
	parent  uint64            // directories, attribute directories and named attributes
	attrs   uint64            // the attribute directory, 0 for none
	nextCk  uint64
	gen     uint32
	verf    [8]byte // exclusive create verifier
	xattrs  map[string][]byte
}

// FS is an in-memory file system.
type FS struct {
	mu     sync.RWMutex
	inodes map[uint64]*inode
	gens   map[uint64]uint32
	nextID uint64
	change uint64
	fsid   uint64
	wverf  [8]byte
	used   uint64
	// MaxBytes bounds the data stored, 1 GiB by default.
	MaxBytes uint64
	// MaxFiles bounds the number of files, 1 million by default.
	MaxFiles uint64
	// Now is the clock, time.Now if nil.
	Now func() time.Time
}

// New returns an empty file system whose root is owned by uid and gid.
func New(uid, gid uint32) *FS {
	f := &FS{
		inodes:   map[uint64]*inode{},
		gens:     map[uint64]uint32{},
		nextID:   1,
		MaxBytes: 1 << 30,
		MaxFiles: 1 << 20,
	}
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand never fails
	f.fsid = binary.BigEndian.Uint64(b[:])
	_, _ = rand.Read(f.wverf[:])
	root := f.alloc(vfs.TypeDirectory, 0o755, uid, gid)
	root.parent = root.attr.FileID
	return f
}

func (f *FS) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *FS) alloc(t vfs.Type, mode, uid, gid uint32) *inode {
	id := f.nextID
	f.nextID++
	f.gens[id]++
	now := f.now()
	f.change++
	ino := &inode{
		attr: vfs.Attr{
			Type: t, Mode: mode & 0o7777, Nlink: 1, UID: uid, GID: gid,
			FSID: f.fsid, FileID: id, Atime: now, Mtime: now, Ctime: now, Btime: now,
			Change: f.change,
		},
		gen: f.gens[id],
	}
	switch t {
	case vfs.TypeDirectory, vfs.TypeAttrDir:
		ino.attr.Nlink = 2
		ino.index = map[string]int{}
		ino.nextCk = 3 // 1 and 2 are "." and ".." for servers that show them
	case vfs.TypeRegular, vfs.TypeNamedAttr:
		ino.blocks = map[uint64][]byte{}
	}
	f.inodes[id] = ino
	return ino
}

func handleOf(ino *inode) vfs.Handle {
	h := make([]byte, 12)
	binary.BigEndian.PutUint64(h, ino.attr.FileID)
	binary.BigEndian.PutUint32(h[8:], ino.gen)
	return h
}

func (f *FS) get(h vfs.Handle) (*inode, error) {
	if len(h) != 12 {
		return nil, syscall.EBADF
	}
	ino := f.inodes[binary.BigEndian.Uint64(h)]
	if ino == nil || ino.gen != binary.BigEndian.Uint32(h[8:]) {
		return nil, vfs.ErrStale
	}
	return ino, nil
}

func (f *FS) dir(h vfs.Handle) (*inode, error) {
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	if ino.attr.Type != vfs.TypeDirectory && ino.attr.Type != vfs.TypeAttrDir {
		return nil, syscall.ENOTDIR
	}
	return ino, nil
}

func (f *FS) touch(ino *inode, data bool) {
	now := f.now()
	f.change++
	ino.attr.Change = f.change
	ino.attr.Ctime = now
	if data {
		ino.attr.Mtime = now
	}
}

func (f *FS) attrOf(ino *inode) *vfs.Attr {
	a := ino.attr
	switch ino.attr.Type {
	case vfs.TypeRegular:
		a.Used = uint64(len(ino.blocks)) * blockSize
	case vfs.TypeNamedAttr:
		a.Used = uint64(len(ino.blocks)) * blockSize
		f.mirror(&a, f.inodes[f.inodes[ino.parent].parent], false)
	case vfs.TypeSymlink:
		a.Size = uint64(len(ino.target))
		a.Used = a.Size
	case vfs.TypeDirectory:
		a.Size = uint64(len(ino.entries)) * 32
		a.Used = a.Size
	case vfs.TypeAttrDir:
		a.Size = uint64(len(ino.entries)) * 32
		a.Used = a.Size
		f.mirror(&a, f.inodes[ino.parent], true)
	}
	return &a
}

// mirror gives a named attribute or an attribute directory the owner
// and permissions of its file, as RFC 8881 5.3 has ACE4_READ_NAMED_ATTRS
// and ACE4_WRITE_NAMED_ATTRS of the file decide: read lists and reads,
// write adds, removes and writes.
func (f *FS) mirror(a *vfs.Attr, base *inode, dir bool) {
	a.UID, a.GID = base.attr.UID, base.attr.GID
	a.Mode = base.attr.Mode & 0o666
	if dir {
		a.Mode |= a.Mode & 0o444 >> 2
	}
	a.ACL = nil
	for _, e := range base.attr.ACL {
		m := e.AccessMask &^ (vfs.ACEReadData | vfs.ACEWriteData | vfs.ACEAppendData | vfs.ACEExecute | vfs.ACEDeleteChild)
		if e.AccessMask&vfs.ACEReadNamedAttrs != 0 {
			m |= vfs.ACEReadData
			if dir {
				m |= vfs.ACEExecute
			}
		}
		if e.AccessMask&vfs.ACEWriteNamedAttrs != 0 {
			m |= vfs.ACEWriteData | vfs.ACEAppendData
			if dir {
				m |= vfs.ACEDeleteChild
			}
		}
		e.AccessMask = m
		a.ACL = append(a.ACL, e)
	}
}

// Root implements vfs.FS.
func (f *FS) Root() vfs.Handle {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return handleOf(f.inodes[1])
}

// GetAttr implements vfs.FS.
func (f *FS) GetAttr(_ context.Context, h vfs.Handle) (*vfs.Attr, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	return f.attrOf(ino), nil
}

// SetAttr implements vfs.FS.
func (f *FS) SetAttr(_ context.Context, h vfs.Handle, s *vfs.SetAttr, guard *time.Time) (*vfs.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return nil, err
	}
	if guard != nil && !guard.Equal(ino.attr.Ctime) {
		return nil, vfs.ErrNotSync
	}
	if named(ino) && (s.Mode != nil || s.UID != nil || s.GID != nil) {
		// They follow the file's.
		return nil, syscall.EINVAL
	}
	if err := f.setattr(ino, s); err != nil {
		return nil, err
	}
	return f.attrOf(ino), nil
}

func (f *FS) setattr(ino *inode, s *vfs.SetAttr) error {
	if s.Empty() {
		return nil
	}
	if s.Size != nil {
		if err := regular(ino); err != nil {
			return err
		}
		f.truncate(ino, *s.Size)
	}
	if s.Mode != nil {
		ino.attr.Mode = *s.Mode & 0o7777
		if ino.attr.ACL != nil {
			ino.attr.ACL = vfs.ChmodACL(ino.attr.ACL, ino.attr.Mode, ino.attr.Type == vfs.TypeDirectory)
		}
	}
	if s.UID != nil {
		ino.attr.UID = *s.UID
	}
	if s.GID != nil {
		ino.attr.GID = *s.GID
	}
	now := f.now()
	switch {
	case s.AtimeNow:
		ino.attr.Atime = now
	case s.Atime != nil:
		ino.attr.Atime = *s.Atime
	}
	switch {
	case s.MtimeNow:
		ino.attr.Mtime = now
	case s.Mtime != nil:
		ino.attr.Mtime = *s.Mtime
	}
	f.touch(ino, s.Size != nil && s.Mtime == nil && !s.MtimeNow)
	return nil
}

func (f *FS) truncate(ino *inode, size uint64) {
	if size > ino.attr.Size {
		// Growing leaves a hole: no blocks to allocate.
		ino.attr.Size = size
		return
	}
	for b, data := range ino.blocks {
		start := b * blockSize
		switch {
		case start >= size:
			f.used -= blockSize
			delete(ino.blocks, b)
		case start+blockSize > size:
			clear(data[size-start:])
		}
	}
	ino.attr.Size = size
}

func checkName(name string) error {
	switch {
	case name == "" || name == "." || name == "..":
		return syscall.EINVAL
	case len(name) > MaxName:
		return syscall.ENAMETOOLONG
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' || name[i] == 0 {
			return syscall.EINVAL
		}
	}
	return nil
}

// Lookup implements vfs.FS.
func (f *FS) Lookup(_ context.Context, dh vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	d, err := f.dir(dh)
	if err != nil {
		return nil, nil, err
	}
	var ino *inode
	switch name {
	case ".":
		ino = d
	case "..":
		ino = f.inodes[d.parent]
	default:
		if len(name) > MaxName {
			return nil, nil, syscall.ENAMETOOLONG
		}
		i, ok := d.index[name]
		if !ok {
			return nil, nil, syscall.ENOENT
		}
		ino = f.inodes[d.entries[i].ino]
	}
	return handleOf(ino), f.attrOf(ino), nil
}

// Parent implements vfs.FS.
func (f *FS) Parent(_ context.Context, dh vfs.Handle) (vfs.Handle, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	d, err := f.dir(dh)
	if err != nil {
		return nil, err
	}
	return handleOf(f.inodes[d.parent]), nil
}

// Readlink implements vfs.FS.
func (f *FS) Readlink(_ context.Context, h vfs.Handle) (string, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ino, err := f.get(h)
	if err != nil {
		return "", err
	}
	if ino.attr.Type != vfs.TypeSymlink {
		return "", syscall.EINVAL
	}
	return ino.target, nil
}

func regular(ino *inode) error {
	switch ino.attr.Type {
	case vfs.TypeRegular, vfs.TypeNamedAttr:
		return nil
	case vfs.TypeDirectory, vfs.TypeAttrDir:
		return syscall.EISDIR
	}
	return syscall.EINVAL
}

// named reports whether ino is an attribute directory or a named
// attribute.
func named(ino *inode) bool {
	return ino.attr.Type == vfs.TypeAttrDir || ino.attr.Type == vfs.TypeNamedAttr
}

// Read implements vfs.FS.
func (f *FS) Read(_ context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return 0, false, err
	}
	if err := regular(ino); err != nil {
		return 0, false, err
	}
	ino.attr.Atime = f.now()
	if off >= ino.attr.Size {
		return 0, true, nil
	}
	n := int(min(uint64(len(p)), ino.attr.Size-off))
	for i := 0; i < n; {
		pos := off + uint64(i)
		b, bo := pos/blockSize, pos%blockSize
		k := int(min(uint64(n-i), blockSize-bo))
		if data, ok := ino.blocks[b]; ok {
			copy(p[i:i+k], data[bo:])
		} else {
			clear(p[i : i+k])
		}
		i += k
	}
	return n, off+uint64(n) >= ino.attr.Size, nil
}

func (f *FS) writeLocked(ino *inode, p []byte, off uint64) error {
	end := off + uint64(len(p))
	if end < off || end > 1<<62 {
		return syscall.EFBIG
	}
	var need uint64
	for b := off / blockSize; b*blockSize < end; b++ {
		if _, ok := ino.blocks[b]; !ok {
			need += blockSize
		}
	}
	if f.used+need > f.MaxBytes {
		return syscall.ENOSPC
	}
	for i := 0; i < len(p); {
		pos := off + uint64(i)
		b, bo := pos/blockSize, pos%blockSize
		k := int(min(uint64(len(p)-i), blockSize-bo))
		data, ok := ino.blocks[b]
		if !ok {
			f.used += blockSize
			data = make([]byte, blockSize)
			ino.blocks[b] = data
		}
		copy(data[bo:], p[i:i+k])
		i += k
	}
	ino.attr.Size = max(ino.attr.Size, end)
	f.touch(ino, true)
	return nil
}

// Write implements vfs.FS. Memory is as durable as it gets: every write
// is FileSync.
func (f *FS) Write(_ context.Context, h vfs.Handle, p []byte, off uint64, _ vfs.Stability) (int, vfs.Stability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return 0, 0, err
	}
	if err := regular(ino); err != nil {
		return 0, 0, err
	}
	if err := f.writeLocked(ino, p, off); err != nil {
		return 0, 0, err
	}
	return len(p), vfs.FileSync, nil
}

// Commit implements vfs.FS.
func (f *FS) Commit(_ context.Context, h vfs.Handle, _, _ uint64) error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, err := f.get(h)
	return err
}

// WriteVerifier implements vfs.FS.
func (f *FS) WriteVerifier() [8]byte { return f.wverf }

func (f *FS) link(d *inode, name string, ino *inode) {
	d.entries = append(d.entries, dirent{name: name, ino: ino.attr.FileID, cookie: d.nextCk})
	d.index[name] = len(d.entries) - 1
	d.nextCk++
	f.touch(d, true)
}

func (f *FS) unlink(d *inode, name string) {
	i := d.index[name]
	d.entries = slices.Delete(d.entries, i, i+1)
	delete(d.index, name)
	for j := i; j < len(d.entries); j++ {
		d.index[d.entries[j].name] = j
	}
	f.touch(d, true)
}

func (f *FS) newChild(ctx context.Context, dh vfs.Handle, name string, t vfs.Type, s *vfs.SetAttr) (*inode, *inode, error) {
	d, err := f.dir(dh)
	if err != nil {
		return nil, nil, err
	}
	if err := checkName(name); err != nil {
		return nil, nil, err
	}
	if d.attr.Type == vfs.TypeAttrDir {
		if t != vfs.TypeRegular {
			return nil, nil, syscall.EINVAL
		}
		t = vfs.TypeNamedAttr
	}
	if _, ok := d.index[name]; ok {
		return d, nil, syscall.EEXIST
	}
	if uint64(len(f.inodes)) >= f.MaxFiles {
		return nil, nil, syscall.ENOSPC
	}
	c := vfs.CredOf(ctx)
	mode := uint32(0o644)
	if t == vfs.TypeDirectory {
		mode = 0o755
	}
	if t == vfs.TypeSymlink {
		mode = 0o777
	}
	gid := c.GID
	if d.attr.Mode&0o2000 != 0 {
		// BSD group semantics on setgid directories.
		gid = d.attr.GID
	}
	ino := f.alloc(t, mode, c.UID, gid)
	if t == vfs.TypeNamedAttr {
		ino.parent = d.attr.FileID
	}
	if t == vfs.TypeDirectory {
		ino.parent = d.attr.FileID
		d.attr.Nlink++
		if d.attr.Mode&0o2000 != 0 {
			ino.attr.Mode |= 0o2000
		}
	}
	var want *uint32
	if s != nil {
		cs := *s
		cs.Size = nil
		_ = f.setattr(ino, &cs) // only a size change fails
		want = s.Mode
	}
	if t != vfs.TypeSymlink && t != vfs.TypeNamedAttr {
		if acl, perm, ok := vfs.Inherit(d.attr.ACL, t == vfs.TypeDirectory, want); ok {
			ino.attr.ACL = acl
			ino.attr.Mode = ino.attr.Mode&^0o777 | perm
		}
	}
	f.link(d, name, ino)
	return d, ino, nil
}

// Create implements vfs.FS.
func (f *FS) Create(ctx context.Context, dh vfs.Handle, name string, mode vfs.CreateMode, s *vfs.SetAttr, verf [8]byte) (vfs.Handle, *vfs.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ino, err := f.newChild(ctx, dh, name, vfs.TypeRegular, s)
	if err == syscall.EEXIST {
		old := f.inodes[d.entries[d.index[name]].ino]
		switch mode {
		case vfs.Unchecked:
			if err := regular(old); err != nil {
				return nil, nil, syscall.EEXIST
			}
			if s != nil && s.Size != nil {
				f.truncate(old, *s.Size)
				f.touch(old, true)
			}
			return handleOf(old), f.attrOf(old), nil
		case vfs.Exclusive:
			if regular(old) == nil && old.verf == verf {
				return handleOf(old), f.attrOf(old), nil
			}
		}
		return nil, nil, syscall.EEXIST
	}
	if err != nil {
		return nil, nil, err
	}
	if mode == vfs.Exclusive {
		ino.verf = verf
	}
	if s != nil && s.Size != nil {
		f.truncate(ino, *s.Size)
	}
	return handleOf(ino), f.attrOf(ino), nil
}

// Mkdir implements vfs.FS.
func (f *FS) Mkdir(ctx context.Context, dh vfs.Handle, name string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ino, err := f.newChild(ctx, dh, name, vfs.TypeDirectory, s)
	if err != nil {
		return nil, nil, err
	}
	return handleOf(ino), f.attrOf(ino), nil
}

// Symlink implements vfs.FS.
func (f *FS) Symlink(ctx context.Context, dh vfs.Handle, name, target string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	if len(target) > 4096 {
		return nil, nil, syscall.ENAMETOOLONG
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ino, err := f.newChild(ctx, dh, name, vfs.TypeSymlink, s)
	if err != nil {
		return nil, nil, err
	}
	ino.target = target
	return handleOf(ino), f.attrOf(ino), nil
}

// Mknod implements vfs.FS.
func (f *FS) Mknod(ctx context.Context, dh vfs.Handle, name string, t vfs.Type, major, minor uint32, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	switch t {
	case vfs.TypeBlock, vfs.TypeChar, vfs.TypeSocket, vfs.TypeFIFO:
	default:
		return nil, nil, syscall.EINVAL
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ino, err := f.newChild(ctx, dh, name, t, s)
	if err != nil {
		return nil, nil, err
	}
	ino.attr.Major, ino.attr.Minor = major, minor
	return handleOf(ino), f.attrOf(ino), nil
}

// Link implements vfs.FS.
func (f *FS) Link(_ context.Context, h vfs.Handle, dh vfs.Handle, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ino, err := f.get(h)
	if err != nil {
		return err
	}
	if ino.attr.Type == vfs.TypeDirectory {
		return syscall.EISDIR
	}
	d, err := f.dir(dh)
	if err != nil {
		return err
	}
	if named(ino) || named(d) {
		return syscall.EXDEV
	}
	if err := checkName(name); err != nil {
		return err
	}
	if _, ok := d.index[name]; ok {
		return syscall.EEXIST
	}
	if ino.attr.Nlink >= 65000 {
		return syscall.EMLINK
	}
	ino.attr.Nlink++
	f.touch(ino, false)
	f.link(d, name, ino)
	return nil
}

func (f *FS) drop(ino *inode) {
	ino.attr.Nlink--
	if ino.attr.Nlink > 0 && ino.attr.Type != vfs.TypeDirectory {
		f.touch(ino, false)
		return
	}
	f.used -= uint64(len(ino.blocks)) * blockSize
	delete(f.inodes, ino.attr.FileID)
	if ad := f.inodes[ino.attrs]; ad != nil {
		for _, e := range ad.entries {
			f.drop(f.inodes[e.ino])
		}
		delete(f.inodes, ad.attr.FileID)
	}
}

func (f *FS) child(dh vfs.Handle, name string) (*inode, *inode, error) {
	d, err := f.dir(dh)
	if err != nil {
		return nil, nil, err
	}
	if name == "." || name == ".." {
		return nil, nil, syscall.EINVAL
	}
	i, ok := d.index[name]
	if !ok {
		return nil, nil, syscall.ENOENT
	}
	return d, f.inodes[d.entries[i].ino], nil
}

// Remove implements vfs.FS.
func (f *FS) Remove(_ context.Context, dh vfs.Handle, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ino, err := f.child(dh, name)
	if err != nil {
		return err
	}
	if ino.attr.Type == vfs.TypeDirectory {
		return syscall.EISDIR
	}
	f.unlink(d, name)
	f.drop(ino)
	return nil
}

// Rmdir implements vfs.FS.
func (f *FS) Rmdir(_ context.Context, dh vfs.Handle, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ino, err := f.child(dh, name)
	if err != nil {
		return err
	}
	if ino.attr.Type != vfs.TypeDirectory {
		return syscall.ENOTDIR
	}
	if len(ino.entries) > 0 {
		return syscall.ENOTEMPTY
	}
	f.unlink(d, name)
	d.attr.Nlink--
	f.drop(ino)
	return nil
}

// ancestor reports whether a is b or one of b's ancestors.
func (f *FS) ancestor(a, b *inode) bool {
	for {
		if a == b {
			return true
		}
		p := f.inodes[b.parent]
		if p == b {
			return false
		}
		b = p
	}
}

// Rename implements vfs.FS.
func (f *FS) Rename(_ context.Context, fdh vfs.Handle, fname string, tdh vfs.Handle, tname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	fd, ino, err := f.child(fdh, fname)
	if err != nil {
		return err
	}
	td, err := f.dir(tdh)
	if err != nil {
		return err
	}
	if (named(fd) || named(td)) && fd != td {
		return syscall.EXDEV
	}
	if err := checkName(tname); err != nil {
		return err
	}
	if ino.attr.Type == vfs.TypeDirectory && f.ancestor(ino, td) {
		return syscall.EINVAL
	}
	if i, ok := td.index[tname]; ok {
		old := f.inodes[td.entries[i].ino]
		if old == ino {
			return nil
		}
		switch {
		case ino.attr.Type == vfs.TypeDirectory && old.attr.Type != vfs.TypeDirectory:
			return syscall.ENOTDIR
		case ino.attr.Type != vfs.TypeDirectory && old.attr.Type == vfs.TypeDirectory:
			return syscall.EISDIR
		case old.attr.Type == vfs.TypeDirectory && len(old.entries) > 0:
			return syscall.ENOTEMPTY
		}
		f.unlink(td, tname)
		if old.attr.Type == vfs.TypeDirectory {
			td.attr.Nlink--
		}
		f.drop(old)
	}
	f.unlink(fd, fname)
	f.link(td, tname, ino)
	if ino.attr.Type == vfs.TypeDirectory && fd != td {
		ino.parent = td.attr.FileID
		fd.attr.Nlink--
		td.attr.Nlink++
	}
	f.touch(ino, false)
	return nil
}

// ReadDir implements vfs.FS. Cookies are positions in an append-only
// order that removals do not disturb, so the verifier never changes.
func (f *FS) ReadDir(_ context.Context, dh vfs.Handle, cookie uint64, _ [8]byte, max int) ([]vfs.DirEntry, [8]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, err := f.dir(dh)
	var verf [8]byte
	if err != nil {
		return nil, verf, false, err
	}
	binary.BigEndian.PutUint64(verf[:], d.attr.FileID)
	if cookie >= d.nextCk && cookie != 0 {
		return nil, verf, false, vfs.ErrBadCookie
	}
	d.attr.Atime = f.now()
	i := sort.Search(len(d.entries), func(i int) bool { return d.entries[i].cookie > cookie })
	var out []vfs.DirEntry
	for ; i < len(d.entries) && (max <= 0 || len(out) < max); i++ {
		e := d.entries[i]
		ino := f.inodes[e.ino]
		out = append(out, vfs.DirEntry{Name: e.name, FileID: e.ino, Cookie: e.cookie, Handle: handleOf(ino), Attr: f.attrOf(ino)})
	}
	return out, verf, i == len(d.entries), nil
}

// StatFS implements vfs.FS.
func (f *FS) StatFS(_ context.Context, h vfs.Handle) (*vfs.StatFS, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if _, err := f.get(h); err != nil {
		return nil, err
	}
	free := f.MaxBytes - min(f.used, f.MaxBytes)
	files := uint64(len(f.inodes))
	ffree := f.MaxFiles - min(files, f.MaxFiles)
	return &vfs.StatFS{
		TotalBytes: f.MaxBytes, FreeBytes: free, AvailBytes: free,
		TotalFiles: f.MaxFiles, FreeFiles: ffree, AvailFiles: ffree,
	}, nil
}
