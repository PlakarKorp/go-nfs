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

// Package osfs is a vfs.FS serving a directory of the host, on Linux and
// macOS.
//
// A handle is the device, inode number and generation of a file, 24
// bytes that survive renames and server restarts. On Linux, which keeps
// the inode generation from unprivileged processes, the birth time
// stands in for it, and a file system without birth times lets a reused
// inode number go unnoticed. On macOS, where setting an mtime in the
// past moves the birth time, it is st_gen, zero unless the server runs
// as root; APFS does not reuse inode numbers. Handles map back to paths through an
// index of the parent and name of every file seen, checked on each use.
// A handle missing from the index, as after a restart, walks the whole
// tree once to rebuild it: the price of portability over
// open_by_handle_at, which needs CAP_DAC_READ_SEARCH. A handle still
// missing after the walk is stale. The index keeps an entry per file
// seen.
//
// Paths are opened from the root one component at a time with
// O_NOFOLLOW, so no symlink leads out of the root.
//
// Like memfs, the FS does not check permissions: the protocol servers
// do, against the caller's credentials, and the host applies those of
// the server process on top. Created files are given to the caller when
// the process may chown them.
//
// Exclusive creates keep the verifier in the mtime and atime seconds, as
// knfsd does. Directory cookies are hashes of the entry names, valid
// whatever happens to the directory, so the cookie verifier only names
// the directory.
package osfs

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// MaxName is the longest file name.
const MaxName = 255

// maxDepth bounds the directory depth the index follows.
const maxDepth = 4096

const (
	openDir  = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	openFile = unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
)

// Options tune an FS.
type Options struct {
	// NoChown leaves created files to the server process even when it
	// could give them to the caller.
	NoChown bool
}

// sys holds the system calls tests replace to inject faults.
var sys = struct {
	statAt       func(dirfd int, name string) (stat, error)
	fstat        func(fd int) (stat, error)
	openat       func(dirfd int, path string, flags int, mode uint32) (int, error)
	readdirnames func(d *os.File, n int) ([]string, error)
	pread        func(fd int, p []byte, off int64) (int, error)
	pwrite       func(fd int, p []byte, off int64) (int, error)
	ftruncate    func(fd int, length int64) error
	fchownat     func(dirfd int, path string, uid, gid, flags int) error
	utimesNanoAt func(dirfd int, path string, ts []unix.Timespec, flags int) error
	readlinkat   func(dirfd int, path string, buf []byte) (int, error)
	fullsync     func(fd int) error
	statfs       func(fd int) (*vfs.StatFS, error)
	flistxattr   func(fd int, buf []byte) (int, error)
}{
	statAt, fstat, unix.Openat, (*os.File).Readdirnames, unix.Pread, unix.Pwrite, unix.Ftruncate,
	unix.Fchownat, unix.UtimesNanoAt, unix.Readlinkat, fullsync, statfs, flistxattr,
}

type key struct{ dev, ino uint64 }

// ent places a file in the index: its parent directory and name there.
type ent struct {
	parent key
	name   string
	gen    int64
}

// FS serves a host directory.
type FS struct {
	root    string
	rootfd  int
	rootKey key
	rootH   vfs.Handle
	wverf   [8]byte
	chown   bool
	isRoot  bool

	mu    sync.RWMutex
	index map[key]ent
	stale map[string]struct{}
	walks uint64

	walkMu sync.Mutex
}

// New serves the directory root.
func New(root string, opts *Options) (*FS, error) {
	if opts == nil {
		opts = &Options{}
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("osfs: open %s: %w", root, err)
	}
	st, err := sys.fstat(fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("osfs: stat %s: %w", root, err)
	}
	f := &FS{
		root:    root,
		rootfd:  fd,
		rootKey: st.key(),
		rootH:   st.handle(),
		chown:   !opts.NoChown,
		isRoot:  os.Geteuid() == 0,
		stale:   map[string]struct{}{},
	}
	f.index = map[key]ent{f.rootKey: {parent: f.rootKey, name: ".", gen: st.gen}}
	_, _ = rand.Read(f.wverf[:]) // crypto/rand never fails
	return f, nil
}

// Close releases the root directory, once no call is in progress.
func (f *FS) Close() error {
	fd := f.rootfd
	if fd < 0 {
		return fmt.Errorf("osfs: close %s: %w", f.root, os.ErrClosed)
	}
	// Never close twice: the descriptor may be another file's by now.
	// Closing a directory open for reading fails only on a bad
	// descriptor.
	f.rootfd = -1
	_ = unix.Close(fd)
	return nil
}

var errMiss = errors.New("osfs: index miss")

func wrap(op, name string, err error) error {
	switch {
	case err == nil:
		return nil
	case name == "":
		return fmt.Errorf("osfs: %s: %w", op, err)
	}
	return fmt.Errorf("osfs: %s %q: %w", op, name, err)
}

// stat is what the FS needs of a file's status, on every platform.
type stat struct {
	dev, ino, rdev             uint64
	mode                       uint32
	nlink, uid, gid            uint32
	size, blocks               uint64
	atime, mtime, ctime, btime time.Time
	// gen tells apart files that reuse an inode number.
	gen int64
}

func (s *stat) key() key { return key{s.dev, s.ino} }

func (s *stat) typ() vfs.Type {
	switch s.mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return vfs.TypeDirectory
	case unix.S_IFLNK:
		return vfs.TypeSymlink
	case unix.S_IFBLK:
		return vfs.TypeBlock
	case unix.S_IFCHR:
		return vfs.TypeChar
	case unix.S_IFSOCK:
		return vfs.TypeSocket
	case unix.S_IFIFO:
		return vfs.TypeFIFO
	}
	return vfs.TypeRegular
}

func (s *stat) handle() vfs.Handle {
	return makeHandle(s.key(), s.gen)
}

func makeHandle(k key, bt int64) vfs.Handle {
	h := make(vfs.Handle, 24)
	binary.BigEndian.PutUint64(h, k.dev)
	binary.BigEndian.PutUint64(h[8:], k.ino)
	binary.BigEndian.PutUint64(h[16:], uint64(bt))
	return h
}

func (s *stat) attr() *vfs.Attr {
	return &vfs.Attr{
		Type:   s.typ(),
		Mode:   s.mode & 0o7777,
		Nlink:  s.nlink,
		UID:    s.uid,
		GID:    s.gid,
		Size:   s.size,
		Used:   s.blocks * 512,
		Major:  unix.Major(s.rdev),
		Minor:  unix.Minor(s.rdev),
		FSID:   s.dev,
		FileID: s.ino,
		Atime:  s.atime,
		Mtime:  s.mtime,
		Ctime:  s.ctime,
		Btime:  s.btime,
		Change: uint64(s.ctime.UnixNano()),
	}
}

// loc is a resolved file: the directory holding it, open, and its name
// there, "." for the root.
type loc struct {
	dir  int
	own  bool
	name string
	st   stat
	// parent is the directory the index placed the file in.
	parent key
	pgen   int64
}

func (l *loc) close() {
	if l.own {
		_ = unix.Close(l.dir)
	}
}

func (f *FS) remember(k key, e ent) {
	f.mu.Lock()
	f.index[k] = e
	f.mu.Unlock()
}

func (f *FS) forget(k key, parent key, name string) {
	f.mu.Lock()
	if e, ok := f.index[k]; ok && e.parent == parent && e.name == name {
		delete(f.index, k)
	}
	f.mu.Unlock()
}

// pathOf returns the names leading from the root to k.
func pathOf(index map[key]ent, root, k key) ([]string, bool) {
	var names []string
	for k != root {
		e, ok := index[k]
		if !ok || len(names) == maxDepth {
			return nil, false
		}
		names = append(names, e.name)
		k = e.parent
	}
	for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
		names[i], names[j] = names[j], names[i]
	}
	return names, true
}

func missing(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)
}

// openDirs opens the directories names lead to from the root, never
// following a symlink. own reports whether fd must be closed.
func (f *FS) openDirs(names []string) (fd int, own bool, err error) {
	fd = f.rootfd
	for _, n := range names {
		nfd, err := sys.openat(fd, n, openDir, 0)
		if own {
			_ = unix.Close(fd)
		}
		if err != nil {
			return -1, false, wrap("open", n, err)
		}
		fd, own = nfd, true
	}
	return fd, own, nil
}

// locate finds the file of key k and birth time bt through the index.
func (f *FS) locate(k key, bt int64) (*loc, uint64, error) {
	f.mu.RLock()
	names, ok := pathOf(f.index, f.rootKey, k)
	parent := f.index[k].parent
	pgen := f.index[parent].gen
	walks := f.walks
	f.mu.RUnlock()
	if !ok {
		return nil, walks, errMiss
	}
	l := &loc{dir: f.rootfd, name: ".", parent: parent, pgen: pgen}
	if len(names) > 0 {
		fd, own, err := f.openDirs(names[:len(names)-1])
		if missing(err) {
			return nil, walks, errMiss
		}
		if err != nil {
			return nil, walks, err
		}
		l.dir, l.own, l.name = fd, own, names[len(names)-1]
	}
	st, err := sys.statAt(l.dir, l.name)
	switch {
	case missing(err):
		err = errMiss
	case err != nil:
		err = wrap("stat", l.name, err)
	case st.key() != k || st.gen != bt:
		err = errMiss
	}
	if err != nil {
		l.close()
		return nil, walks, err
	}
	l.st = st
	return l, walks, nil
}

func parseHandle(h vfs.Handle) (key, int64, error) {
	if len(h) != 24 {
		return key{}, 0, syscall.EBADF
	}
	k := key{binary.BigEndian.Uint64(h), binary.BigEndian.Uint64(h[8:])}
	return k, int64(binary.BigEndian.Uint64(h[16:])), nil
}

// resolve finds the file of a handle, walking the tree once if the
// index does not know it.
func (f *FS) resolve(h vfs.Handle) (*loc, error) {
	k, bt, err := parseHandle(h)
	if err != nil {
		return nil, err
	}
	f.mu.RLock()
	_, stale := f.stale[string(h)]
	f.mu.RUnlock()
	if stale {
		return nil, vfs.ErrStale
	}
	for i := 0; i < 2; i++ {
		l, walks, err := f.locate(k, bt)
		if !errors.Is(err, errMiss) {
			return l, err
		}
		if i == 0 {
			if err := f.rescan(walks); err != nil {
				return nil, err
			}
		}
	}
	// Every rescan empties the set, so it holds no more than the misses
	// of one rescan.
	f.mu.Lock()
	f.stale[string(h)] = struct{}{}
	f.mu.Unlock()
	return nil, vfs.ErrStale
}

// rescan rebuilds the index from the tree, unless another rescan ran
// since the caller looked at it.
func (f *FS) rescan(seen uint64) error {
	f.walkMu.Lock()
	defer f.walkMu.Unlock()
	f.mu.RLock()
	done := f.walks != seen
	root := f.index[f.rootKey]
	f.mu.RUnlock()
	if done {
		return nil
	}
	index, err := f.walk(root)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.index = index
	f.walks++
	clear(f.stale)
	f.mu.Unlock()
	return nil
}

func (f *FS) walk(root ent) (map[key]ent, error) {
	index := map[key]ent{f.rootKey: root}
	queue := []key{f.rootKey}
	for len(queue) > 0 {
		dk := queue[0]
		queue = queue[1:]
		names, _ := pathOf(index, f.rootKey, dk)
		fd, own, err := f.openDirs(names)
		if err != nil {
			if skippable(err) {
				continue
			}
			return nil, err
		}
		if !own {
			if fd, err = sys.openat(f.rootfd, ".", openDir, 0); err != nil {
				return nil, wrap("open", f.root, err)
			}
		}
		subdirs, err := scanDir(fd, func(name string, st *stat) bool {
			if _, seen := index[st.key()]; seen {
				return false
			}
			index[st.key()] = ent{parent: dk, name: name, gen: st.gen}
			return true
		})
		if err != nil {
			return nil, err
		}
		queue = append(queue, subdirs...)
	}
	return index, nil
}

// skippable reports errors that leave a directory out of a walk: it
// vanished or the server may not enter it.
func skippable(err error) bool {
	return missing(err) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)
}

// scanDir calls fn on every entry of the directory fd, closing it, and
// returns the keys of the subdirectories fn reports new, so that a bind
// mount looping back does not loop the walk.
func scanDir(fd int, fn func(name string, st *stat) bool) ([]key, error) {
	d := os.NewFile(uintptr(fd), "")
	defer closeFile(d)
	var subdirs []key
	for {
		names, err := sys.readdirnames(d, 1024)
		for _, n := range names {
			st, err := sys.statAt(fd, n)
			if skippable(err) {
				continue
			}
			if err != nil {
				return nil, wrap("stat", n, err)
			}
			if fn(n, &st) && st.typ() == vfs.TypeDirectory {
				subdirs = append(subdirs, st.key())
			}
		}
		if err == io.EOF {
			return subdirs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("osfs: read directory: %w", err)
		}
	}
}

// openLoc opens a resolved file and checks it is still the same.
func openLoc(l *loc, flags int) (int, error) {
	fd, err := sys.openat(l.dir, l.name, flags, 0)
	if err != nil {
		return -1, wrap("open", l.name, err)
	}
	st, err := sys.fstat(fd)
	if err == nil && st.key() != l.st.key() {
		err = vfs.ErrStale
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, wrap("open", l.name, err)
	}
	return fd, nil
}

// dir resolves a directory handle and opens it.
func (f *FS) dir(h vfs.Handle) (int, *loc, error) {
	l, err := f.resolve(h)
	if err != nil {
		return -1, nil, err
	}
	defer l.close()
	if l.st.typ() != vfs.TypeDirectory {
		return -1, nil, syscall.ENOTDIR
	}
	fd, err := openLoc(l, openDir)
	if err != nil {
		return -1, nil, err
	}
	return fd, l, nil
}

func regular(st *stat) error {
	switch st.typ() {
	case vfs.TypeRegular:
		return nil
	case vfs.TypeDirectory:
		return syscall.EISDIR
	}
	return syscall.EINVAL
}

// file resolves a regular file handle and opens it.
func (f *FS) file(h vfs.Handle, flags int) (int, *stat, error) {
	l, err := f.resolve(h)
	if err != nil {
		return -1, nil, err
	}
	defer l.close()
	if err := regular(&l.st); err != nil {
		return -1, nil, err
	}
	fd, err := openLoc(l, flags|openFile)
	if err != nil {
		return -1, nil, err
	}
	return fd, &l.st, nil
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

// Root implements vfs.FS.
func (f *FS) Root() vfs.Handle {
	return append(vfs.Handle(nil), f.rootH...)
}

// GetAttr implements vfs.FS.
func (f *FS) GetAttr(_ context.Context, h vfs.Handle) (*vfs.Attr, error) {
	l, err := f.resolve(h)
	if err != nil {
		return nil, err
	}
	l.close()
	return l.st.attr(), nil
}

// SetAttr implements vfs.FS.
func (f *FS) SetAttr(_ context.Context, h vfs.Handle, s *vfs.SetAttr, guard *time.Time) (*vfs.Attr, error) {
	l, err := f.resolve(h)
	if err != nil {
		return nil, err
	}
	defer l.close()
	if guard != nil && !guard.Equal(l.st.ctime) {
		return nil, vfs.ErrNotSync
	}
	if err := setattr(l, s); err != nil {
		return nil, err
	}
	st, err := sys.statAt(l.dir, l.name)
	if err != nil {
		return nil, wrap("stat", l.name, err)
	}
	return st.attr(), nil
}

// setattr applies s, owner before mode since a chown drops setuid.
func setattr(l *loc, s *vfs.SetAttr) error {
	if s.Empty() {
		return nil
	}
	if s.Size != nil {
		if err := regular(&l.st); err != nil {
			return err
		}
		if *s.Size > math.MaxInt64 {
			return syscall.EFBIG
		}
		fd, err := openLoc(l, unix.O_WRONLY|openFile)
		if err != nil {
			return err
		}
		err = sys.ftruncate(fd, int64(*s.Size))
		_ = unix.Close(fd)
		if err != nil {
			return wrap("truncate", l.name, err)
		}
	}
	if s.UID != nil || s.GID != nil {
		uid, gid := -1, -1
		if s.UID != nil {
			uid = int(*s.UID)
		}
		if s.GID != nil {
			gid = int(*s.GID)
		}
		if err := sys.fchownat(l.dir, l.name, uid, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return wrap("chown", l.name, err)
		}
	}
	if s.Mode != nil {
		if err := lchmodat(l.dir, l.name, &l.st, *s.Mode&0o7777); err != nil {
			return wrap("chmod", l.name, err)
		}
	}
	if s.Atime == nil && s.Mtime == nil && !s.AtimeNow && !s.MtimeNow {
		return nil
	}
	ts := []unix.Timespec{{Nsec: utimeOmit}, {Nsec: utimeOmit}}
	for i, t := range []struct {
		now bool
		at  *time.Time
	}{{s.AtimeNow, s.Atime}, {s.MtimeNow, s.Mtime}} {
		switch {
		case t.now:
			ts[i] = unix.Timespec{Nsec: utimeNow}
		case t.at != nil:
			v, err := unix.TimeToTimespec(*t.at)
			if err != nil { // only where time_t is 32 bits
				return wrap("utimes", l.name, err)
			}
			ts[i] = v
		}
	}
	return wrap("utimes", l.name, sys.utimesNanoAt(l.dir, l.name, ts, unix.AT_SYMLINK_NOFOLLOW))
}

// Lookup implements vfs.FS.
func (f *FS) Lookup(ctx context.Context, dh vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	switch name {
	case ".":
		a, err := f.GetAttr(ctx, dh)
		if err != nil {
			return nil, nil, err
		}
		if a.Type != vfs.TypeDirectory {
			return nil, nil, syscall.ENOTDIR
		}
		return append(vfs.Handle(nil), dh...), a, nil
	case "..":
		ph, err := f.Parent(ctx, dh)
		if err != nil {
			return nil, nil, err
		}
		a, err := f.GetAttr(ctx, ph)
		if err != nil {
			return nil, nil, err
		}
		return ph, a, nil
	}
	if err := checkName(name); err != nil {
		return nil, nil, err
	}
	fd, dl, err := f.dir(dh)
	if err != nil {
		return nil, nil, err
	}
	defer closeFD(fd)
	st, err := sys.statAt(fd, name)
	if err != nil {
		return nil, nil, wrap("lookup", name, err)
	}
	f.remember(st.key(), ent{parent: dl.st.key(), name: name, gen: st.gen})
	return st.handle(), st.attr(), nil
}

// Parent implements vfs.FS.
func (f *FS) Parent(_ context.Context, dh vfs.Handle) (vfs.Handle, error) {
	l, err := f.resolve(dh)
	if err != nil {
		return nil, err
	}
	l.close()
	if l.st.typ() != vfs.TypeDirectory {
		return nil, syscall.ENOTDIR
	}
	return makeHandle(l.parent, l.pgen), nil
}

// Readlink implements vfs.FS.
func (f *FS) Readlink(_ context.Context, h vfs.Handle) (string, error) {
	l, err := f.resolve(h)
	if err != nil {
		return "", err
	}
	defer l.close()
	if l.st.typ() != vfs.TypeSymlink {
		return "", syscall.EINVAL
	}
	// No system stores a target as long as the buffer.
	buf := make([]byte, 4096)
	n, err := sys.readlinkat(l.dir, l.name, buf)
	if err != nil {
		return "", wrap("readlink", l.name, err)
	}
	return string(buf[:n]), nil
}

// Read implements vfs.FS.
func (f *FS) Read(_ context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	fd, _, err := f.file(h, unix.O_RDONLY)
	if err != nil {
		return 0, false, err
	}
	defer closeFD(fd)
	if off >= math.MaxInt64 {
		return 0, true, nil
	}
	if rest := uint64(math.MaxInt64) - off; uint64(len(p)) > rest {
		p = p[:rest]
	}
	n := 0
	for n < len(p) {
		m, err := sys.pread(fd, p[n:], int64(off)+int64(n))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, false, fmt.Errorf("osfs: read: %w", err)
		}
		if m == 0 {
			break
		}
		n += m
	}
	st, err := sys.fstat(fd)
	if err != nil {
		return 0, false, fmt.Errorf("osfs: read: %w", err)
	}
	return n, off+uint64(n) >= st.size, nil
}

func writeAt(fd int, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := sys.pwrite(fd, p, off)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("osfs: write: %w", err)
		}
		p, off = p[n:], off+int64(n)
	}
	return nil
}

// Write implements vfs.FS.
func (f *FS) Write(_ context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	if off > math.MaxInt64-uint64(len(p)) {
		return 0, 0, syscall.EFBIG
	}
	fd, _, err := f.file(h, unix.O_WRONLY)
	if err != nil {
		return 0, 0, err
	}
	defer closeFD(fd)
	if err := writeAt(fd, p, int64(off)); err != nil {
		return 0, 0, err
	}
	switch how {
	case vfs.DataSync:
		err = datasync(fd)
	case vfs.FileSync:
		err = sys.fullsync(fd)
	default:
		how = vfs.Unstable
	}
	if err != nil {
		return 0, 0, fmt.Errorf("osfs: sync: %w", err)
	}
	return len(p), how, nil
}

// Commit implements vfs.FS: it syncs the whole file.
func (f *FS) Commit(_ context.Context, h vfs.Handle, _, _ uint64) error {
	l, err := f.resolve(h)
	if err != nil {
		return err
	}
	defer l.close()
	if l.st.typ() != vfs.TypeRegular {
		return nil
	}
	fd, err := openLoc(l, unix.O_RDONLY|openFile)
	if errors.Is(err, unix.EACCES) {
		// A write-only file is synced through a write descriptor.
		fd, err = openLoc(l, unix.O_WRONLY|openFile)
	}
	if err != nil {
		return err
	}
	defer closeFD(fd)
	if err := sys.fullsync(fd); err != nil {
		return fmt.Errorf("osfs: commit: %w", err)
	}
	return nil
}

// WriteVerifier implements vfs.FS.
func (f *FS) WriteVerifier() [8]byte { return f.wverf }

// setup gives a new file of directory dl its mode, owner and the
// attributes of s, and returns its status.
func (f *FS) setup(ctx context.Context, dfd int, dl *loc, name string, s *vfs.SetAttr, verf *[8]byte) (*stat, error) {
	st, err := sys.statAt(dfd, name)
	if err != nil {
		return nil, wrap("stat", name, err)
	}
	l := &loc{dir: dfd, name: name, st: st}
	var cs vfs.SetAttr
	if s != nil {
		cs = *s
	}
	if cs.Mode == nil && st.typ() != vfs.TypeSymlink {
		mode := uint32(0o644)
		if st.typ() == vfs.TypeDirectory {
			mode = 0o755 | dl.st.mode&0o2000
		}
		cs.Mode = &mode
	}
	if st.typ() == vfs.TypeSymlink {
		cs.Mode = nil
	}
	if verf != nil {
		cs.Atime, cs.Mtime, cs.AtimeNow, cs.MtimeNow = nil, nil, false, false
	}
	c := vfs.CredOf(ctx)
	uid, gid := c.UID, c.GID
	if dl.st.mode&0o2000 != 0 {
		// BSD group semantics on setgid directories.
		gid = dl.st.gid
	}
	if cs.UID != nil {
		uid = *cs.UID
	}
	if cs.GID != nil {
		gid = *cs.GID
	}
	cs.UID, cs.GID = nil, nil
	if f.chown && (uid != st.uid || gid != st.gid) {
		err := sys.fchownat(dfd, name, int(uid), int(gid), unix.AT_SYMLINK_NOFOLLOW)
		if err != nil && (f.isRoot || !errors.Is(err, unix.EPERM)) {
			return nil, wrap("chown", name, err)
		}
	}
	if err := setattr(l, &cs); err != nil {
		return nil, err
	}
	if verf != nil {
		mt := time.Unix(int64(binary.BigEndian.Uint32(verf[:4])), 0)
		at := time.Unix(int64(binary.BigEndian.Uint32(verf[4:])), 0)
		if err := setattr(l, &vfs.SetAttr{Atime: &at, Mtime: &mt}); err != nil {
			return nil, err
		}
	}
	st, err = sys.statAt(dfd, name)
	if err != nil {
		return nil, wrap("stat", name, err)
	}
	f.remember(st.key(), ent{parent: dl.st.key(), name: name, gen: st.gen})
	return &st, nil
}

func verifierOf(st *stat) [8]byte {
	var v [8]byte
	binary.BigEndian.PutUint32(v[:4], uint32(st.mtime.Unix()))
	binary.BigEndian.PutUint32(v[4:], uint32(st.atime.Unix()))
	return v
}

// mknode creates a file with mk and sets it up, removing it if that
// fails.
func (f *FS) mknode(ctx context.Context, dh vfs.Handle, name string, s *vfs.SetAttr, verf *[8]byte, mk func(dfd int) error) (vfs.Handle, *vfs.Attr, error) {
	if err := checkName(name); err != nil {
		return nil, nil, err
	}
	dfd, dl, err := f.dir(dh)
	if err != nil {
		return nil, nil, err
	}
	defer closeFD(dfd)
	if err := mk(dfd); err != nil {
		return nil, nil, wrap("create", name, err)
	}
	st, err := f.setup(ctx, dfd, dl, name, s, verf)
	if err != nil {
		flags := 0
		if st, serr := sys.statAt(dfd, name); serr == nil && st.typ() == vfs.TypeDirectory {
			flags = unix.AT_REMOVEDIR
		}
		_ = unix.Unlinkat(dfd, name, flags) // best effort: the setup error is what matters
		return nil, nil, err
	}
	return st.handle(), st.attr(), nil
}

// Create implements vfs.FS.
func (f *FS) Create(ctx context.Context, dh vfs.Handle, name string, mode vfs.CreateMode, s *vfs.SetAttr, verf [8]byte) (vfs.Handle, *vfs.Attr, error) {
	var v *[8]byte
	if mode == vfs.Exclusive {
		v = &verf
	}
	h, a, err := f.mknode(ctx, dh, name, s, v, func(dfd int) error {
		fd, err := sys.openat(dfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|openFile, 0o600)
		if err == nil {
			_ = unix.Close(fd)
		}
		return err
	})
	if !errors.Is(err, unix.EEXIST) || mode == vfs.Guarded {
		return h, a, err
	}
	dfd, dl, err := f.dir(dh)
	if err != nil {
		return nil, nil, err
	}
	defer closeFD(dfd)
	st, err := sys.statAt(dfd, name)
	if err != nil {
		return nil, nil, wrap("stat", name, err)
	}
	if st.typ() != vfs.TypeRegular || mode == vfs.Exclusive && verifierOf(&st) != verf {
		return nil, nil, syscall.EEXIST
	}
	if mode == vfs.Unchecked && s != nil && s.Size != nil {
		l := &loc{dir: dfd, name: name, st: st}
		if err := setattr(l, &vfs.SetAttr{Size: s.Size}); err != nil {
			return nil, nil, err
		}
		if st, err = sys.statAt(dfd, name); err != nil {
			return nil, nil, wrap("stat", name, err)
		}
	}
	f.remember(st.key(), ent{parent: dl.st.key(), name: name, gen: st.gen})
	return st.handle(), st.attr(), nil
}

// Mkdir implements vfs.FS.
func (f *FS) Mkdir(ctx context.Context, dh vfs.Handle, name string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	return f.mknode(ctx, dh, name, s, nil, func(dfd int) error {
		return unix.Mkdirat(dfd, name, 0o700)
	})
}

// Symlink implements vfs.FS.
func (f *FS) Symlink(ctx context.Context, dh vfs.Handle, name, target string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	if len(target) > 4095 {
		return nil, nil, syscall.ENAMETOOLONG
	}
	return f.mknode(ctx, dh, name, s, nil, func(dfd int) error {
		return unix.Symlinkat(target, dfd, name)
	})
}

// Mknod implements vfs.FS.
func (f *FS) Mknod(ctx context.Context, dh vfs.Handle, name string, t vfs.Type, major, minor uint32, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	var mode uint32
	switch t {
	case vfs.TypeBlock:
		mode = unix.S_IFBLK
	case vfs.TypeChar:
		mode = unix.S_IFCHR
	case vfs.TypeSocket:
		mode = unix.S_IFSOCK
	case vfs.TypeFIFO:
		mode = unix.S_IFIFO
	default:
		return nil, nil, syscall.EINVAL
	}
	return f.mknode(ctx, dh, name, s, nil, func(dfd int) error {
		return mknodat(dfd, name, mode|0o600, unix.Mkdev(major, minor))
	})
}

// Link implements vfs.FS.
func (f *FS) Link(_ context.Context, h vfs.Handle, dh vfs.Handle, name string) error {
	l, err := f.resolve(h)
	if err != nil {
		return err
	}
	defer l.close()
	if l.st.typ() == vfs.TypeDirectory {
		return syscall.EISDIR
	}
	if err := checkName(name); err != nil {
		return err
	}
	dfd, _, err := f.dir(dh)
	if err != nil {
		return err
	}
	defer closeFD(dfd)
	return wrap("link", name, unix.Linkat(l.dir, l.name, dfd, name, 0))
}

// child opens directory dh and stats its entry name.
func (f *FS) child(dh vfs.Handle, name string) (int, *loc, *stat, error) {
	if name == "." || name == ".." {
		return -1, nil, nil, syscall.EINVAL
	}
	if err := checkName(name); err != nil {
		return -1, nil, nil, err
	}
	dfd, dl, err := f.dir(dh)
	if err != nil {
		return -1, nil, nil, err
	}
	st, err := sys.statAt(dfd, name)
	if err != nil {
		_ = unix.Close(dfd)
		return -1, nil, nil, wrap("stat", name, err)
	}
	return dfd, dl, &st, nil
}

// Remove implements vfs.FS.
func (f *FS) Remove(_ context.Context, dh vfs.Handle, name string) error {
	dfd, dl, st, err := f.child(dh, name)
	if err != nil {
		return err
	}
	defer closeFD(dfd)
	if st.typ() == vfs.TypeDirectory {
		return syscall.EISDIR
	}
	if err := unix.Unlinkat(dfd, name, 0); err != nil {
		return wrap("remove", name, err)
	}
	f.forget(st.key(), dl.st.key(), name)
	return nil
}

// Rmdir implements vfs.FS.
func (f *FS) Rmdir(_ context.Context, dh vfs.Handle, name string) error {
	dfd, dl, st, err := f.child(dh, name)
	if err != nil {
		return err
	}
	defer closeFD(dfd)
	if st.typ() != vfs.TypeDirectory {
		return syscall.ENOTDIR
	}
	if err := unix.Unlinkat(dfd, name, unix.AT_REMOVEDIR); err != nil {
		return wrap("rmdir", name, err)
	}
	f.forget(st.key(), dl.st.key(), name)
	return nil
}

// Rename implements vfs.FS.
func (f *FS) Rename(_ context.Context, fdh vfs.Handle, fname string, tdh vfs.Handle, tname string) error {
	if err := checkName(tname); err != nil {
		return err
	}
	ffd, _, st, err := f.child(fdh, fname)
	if err != nil {
		return err
	}
	defer closeFD(ffd)
	tfd, tl, err := f.dir(tdh)
	if err != nil {
		return err
	}
	defer closeFD(tfd)
	if err := unix.Renameat(ffd, fname, tfd, tname); err != nil {
		return wrap("rename", fname, err)
	}
	f.remember(st.key(), ent{parent: tl.st.key(), name: tname, gen: st.gen})
	return nil
}

// cookieOf places a name in the order ReadDir returns entries: a hash,
// below 2^62 so that servers may offset it, above the 1 and 2 servers
// keep for "." and "..".
func cookieOf(name string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, name) // hashes do not fail
	return max(h.Sum64()>>2, 3)
}

type dirent struct {
	cookie uint64
	name   string
}

// ReadDir implements vfs.FS. Every call scans the directory and keeps
// the max entries with the smallest cookies above cookie, so it holds
// O(max) names whatever the size of the directory.
func (f *FS) ReadDir(_ context.Context, dh vfs.Handle, cookie uint64, verf [8]byte, max int) ([]vfs.DirEntry, [8]byte, bool, error) {
	var cur [8]byte
	dfd, dl, err := f.dir(dh)
	if err != nil {
		return nil, cur, false, err
	}
	d := os.NewFile(uintptr(dfd), "")
	defer closeFile(d)
	h := fnv.New64a()
	_, _ = h.Write(dl.st.handle())
	binary.BigEndian.PutUint64(cur[:], h.Sum64())
	if cookie != 0 && verf != [8]byte{} && verf != cur {
		return nil, cur, false, vfs.ErrBadCookie
	}
	sortEnts := func(e []dirent) {
		slices.SortFunc(e, func(a, b dirent) int { return cmp.Compare(a.cookie, b.cookie) })
	}
	var ents []dirent
	for {
		names, err := sys.readdirnames(d, 1024)
		for _, n := range names {
			if c := cookieOf(n); c > cookie {
				ents = append(ents, dirent{c, n})
			}
		}
		if max > 0 && len(ents) > 2*max+1 {
			sortEnts(ents)
			ents = ents[:max+1]
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, cur, false, fmt.Errorf("osfs: read directory: %w", err)
		}
	}
	sortEnts(ents)
	eof := true
	if max > 0 && len(ents) > max {
		ents, eof = ents[:max], false
	}
	out := make([]vfs.DirEntry, 0, len(ents))
	for _, e := range ents {
		st, err := sys.statAt(dfd, e.name)
		if missing(err) {
			continue
		}
		if err != nil {
			return nil, cur, false, wrap("stat", e.name, err)
		}
		f.remember(st.key(), ent{parent: dl.st.key(), name: e.name, gen: st.gen})
		out = append(out, vfs.DirEntry{Name: e.name, FileID: st.ino, Cookie: e.cookie, Handle: st.handle(), Attr: st.attr()})
	}
	return out, cur, eof, nil
}

// StatFS implements vfs.FS.
func (f *FS) StatFS(_ context.Context, h vfs.Handle) (*vfs.StatFS, error) {
	l, err := f.resolve(h)
	if err != nil {
		return nil, err
	}
	defer l.close()
	fd := l.dir
	if l.st.typ() == vfs.TypeDirectory {
		// A directory may be a mount point: ask it, not its parent,
		// even, on Linux, when the server may not read it.
		if fd, err = openLoc(l, metaFlags); err != nil {
			return nil, err
		}
		defer closeFD(fd)
	}
	s, err := sys.statfs(fd)
	if err != nil {
		return nil, fmt.Errorf("osfs: statfs: %w", err)
	}
	return s, nil
}

// closeFD closes a descriptor whose data, if any, is already where it
// must be: written and synced as asked, so a close error tells nothing.
func closeFD(fd int) { _ = unix.Close(fd) }

func closeFile(d *os.File) { _ = d.Close() }
