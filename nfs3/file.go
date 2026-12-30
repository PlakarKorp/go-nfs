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
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
)

// maxUncommitted bounds the unstable data a file keeps for resending
// until a COMMIT makes it stable.
const maxUncommitted = 64 << 20

// File is an open file or directory.
type File struct {
	fs     *FS
	name   string
	h      []byte
	flag   int
	ctx    context.Context
	closed bool

	mu     sync.Mutex
	offset int64

	// Unstable writes not yet committed, resent if the server's write
	// verifier changes (it rebooted and lost them).
	verf    Writeverf3
	hasVerf bool
	lost    bool // the verifier changed between unstable writes
	pending []pendingWrite
	pendLen int

	dir     []*DirEntry
	dirRead bool
}

type pendingWrite struct {
	off  int64
	data []byte
}

// Open opens a file for reading.
func (f *FS) Open(ctx context.Context, name string) (*File, error) {
	return f.OpenFile(ctx, name, os.O_RDONLY, 0)
}

// Create creates or truncates a file for writing.
func (f *FS) Create(ctx context.Context, name string) (*File, error) {
	return f.OpenFile(ctx, name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
}

// OpenFile opens a file with os.O_* flags. O_EXCL creates with the
// EXCLUSIVE mode of RFC 1813, then sets the mode.
func (f *FS) OpenFile(ctx context.Context, name string, flag int, perm fs.FileMode) (*File, error) {
	h, attr, err := f.resolve(ctx, name, false)
	return f.open(ctx, name, flag, perm, h, attr, err, func(excl bool) ([]byte, error) {
		dir, base, err := f.parent(ctx, name)
		if err != nil {
			return nil, err
		}
		return f.create(ctx, dir, base, excl, perm)
	})
}

// OpenAt is OpenFile for name in the directory dir. Like O_NOFOLLOW, it
// refuses a symbolic link at name.
func (f *FS) OpenAt(ctx context.Context, dir []byte, name string, flag int, perm fs.FileMode) (*File, error) {
	var h []byte
	var attr *Fattr3
	fi, err := f.lookupAt(ctx, dir, name)
	if err == nil {
		h, attr = fi.Handle, &fi.Attr
		if attr.Type == NF3LNK {
			err = &Error{Op: "OPEN", Status: NFS3ERR_INVAL}
		}
	}
	return f.open(ctx, name, flag, perm, h, attr, err, func(excl bool) ([]byte, error) {
		return f.create(ctx, dir, name, excl, perm)
	})
}

// open opens name, which resolved to h and attr or failed with err, and
// creates it with create when it is missing and flag asks for it.
func (f *FS) open(ctx context.Context, name string, flag int, perm fs.FileMode, h []byte, attr *Fattr3, err error, create func(excl bool) ([]byte, error)) (*File, error) {
	file := &File{fs: f, name: name, flag: flag, ctx: ctx}
	switch {
	case err == nil && flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		return nil, pathErr("open", name, &Error{Op: "CREATE", Status: NFS3ERR_EXIST})
	case err == nil:
		if attr.Type == NF3DIR && flag&(os.O_WRONLY|os.O_RDWR) != 0 {
			return nil, pathErr("open", name, &Error{Op: "OPEN", Status: NFS3ERR_ISDIR})
		}
		file.h = h
		if flag&os.O_TRUNC != 0 && attr.Type == NF3REG && attr.Size != 0 {
			if _, err := f.Client.SetAttr(ctx, h, Sattr3{Size: SetSize3{SetIt: true, Size: 0}}, nil); err != nil {
				return nil, pathErr("open", name, err)
			}
		}
	case errors.Is(err, fs.ErrNotExist) && flag&os.O_CREATE != 0:
		if file.h, err = create(flag&os.O_EXCL != 0); err != nil {
			return nil, pathErr("open", name, err)
		}
	default:
		return nil, pathErr("open", name, err)
	}
	if flag&os.O_APPEND != 0 {
		a, err := f.Client.GetAttr(ctx, file.h)
		if err != nil {
			return nil, pathErr("open", name, err)
		}
		file.offset = int64(a.Size)
	}
	return file, nil
}

// create creates base in dir.
func (f *FS) create(ctx context.Context, dir []byte, base string, excl bool, perm fs.FileMode) ([]byte, error) {
	how := Createhow3{Mode: GUARDED, ObjAttributes: ptr(modeAttr(perm))}
	if excl {
		var v Createverf3
		_, _ = rand.Read(v[:]) // never fails since Go 1.24
		how = Createhow3{Mode: EXCLUSIVE, Verf: v}
	}
	res, err := f.Client.Create(ctx, dir, base, how)
	if err != nil {
		return nil, err
	}
	h, err := f.handleOf(ctx, res, dir, base)
	if err != nil {
		return nil, err
	}
	if excl {
		// The verifier is stored in the attributes: set them now.
		a := modeAttr(perm)
		a.Atime.SetIt, a.Mtime.SetIt = SET_TO_SERVER_TIME, SET_TO_SERVER_TIME
		if _, err := f.Client.SetAttr(ctx, h, a, nil); err != nil {
			return nil, err
		}
	}
	return h, nil
}

func ptr[T any](v T) *T { return &v }

// Name returns the name the file was opened with.
func (file *File) Name() string { return file.name }

// Handle returns the file handle.
func (file *File) Handle() []byte { return file.h }

// Stat returns the attributes of the file.
func (file *File) Stat() (fs.FileInfo, error) {
	a, err := file.fs.Client.GetAttr(file.ctx, file.h)
	if err != nil {
		return nil, pathErr("stat", file.name, err)
	}
	return &FileInfo{name: path.Base("/" + file.name), Attr: *a, Handle: file.h}, nil
}

// ReadAt reads len(p) bytes at off, with up to Options.Concurrency READ
// calls in flight.
func (file *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, pathErr("read", file.name, &Error{Op: "READ", Status: NFS3ERR_INVAL})
	}
	chunk := int(file.fs.readSize())
	type part struct {
		n   int
		eof bool
		err error
	}
	nparts := (len(p) + chunk - 1) / chunk
	parts := make([]part, nparts)
	sem := make(chan struct{}, file.fs.opts.Concurrency)
	var wg sync.WaitGroup
	for i := range nparts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			buf := p[i*chunk : min(len(p), (i+1)*chunk)]
			n, eof, err := file.readFull(buf, off+int64(i*chunk))
			parts[i] = part{n, eof, err}
		}()
	}
	wg.Wait()
	total := 0
	for _, pt := range parts {
		total += pt.n
		if pt.err != nil {
			return total, pathErr("read", file.name, pt.err)
		}
		if pt.n < chunk || pt.eof {
			if total < len(p) {
				return total, io.EOF
			}
			return total, nil
		}
	}
	return total, nil
}

// readFull fills buf from off with as many READ calls as short reads
// require, stopping at end of file.
func (file *File) readFull(buf []byte, off int64) (int, bool, error) {
	n := 0
	for n < len(buf) {
		res, err := file.fs.Client.Read(file.ctx, file.h, uint64(off)+uint64(n), uint32(len(buf)-n))
		if err != nil {
			return n, false, err
		}
		copy(buf[n:], res.Data)
		n += len(res.Data)
		if res.Eof || len(res.Data) == 0 {
			return n, true, nil
		}
	}
	return n, false, nil
}

// Read implements io.Reader.
func (file *File) Read(p []byte) (int, error) {
	file.mu.Lock()
	defer file.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	n, err := file.ReadAt(p, file.offset)
	file.offset += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// WriteAt writes p at off, with up to Options.Concurrency WRITE calls in
// flight.
func (file *File) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, pathErr("write", file.name, &Error{Op: "WRITE", Status: NFS3ERR_INVAL})
	}
	chunk := int(file.fs.writeSize())
	stable := FILE_SYNC
	if file.fs.opts.Unstable {
		stable = UNSTABLE
	}
	nparts := (len(p) + chunk - 1) / chunk
	errs := make([]error, nparts)
	sem := make(chan struct{}, file.fs.opts.Concurrency)
	var wg sync.WaitGroup
	for i := range nparts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			buf := p[i*chunk : min(len(p), (i+1)*chunk)]
			errs[i] = file.writeFull(buf, off+int64(i*chunk), stable)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return i * chunk, pathErr("write", file.name, err)
		}
	}
	if stable == UNSTABLE {
		file.mu.Lock()
		file.pending = append(file.pending, pendingWrite{off, append([]byte(nil), p...)})
		file.pendLen += len(p)
		over := file.pendLen > maxUncommitted
		file.mu.Unlock()
		if over {
			if err := file.Sync(); err != nil {
				return len(p), err
			}
		}
	}
	return len(p), nil
}

// writeFull writes buf with as many WRITE calls of at most the write
// size as it takes, short writes included.
func (file *File) writeFull(buf []byte, off int64, stable StableHow) error {
	size := int(file.fs.writeSize())
	for len(buf) > 0 {
		res, err := file.fs.Client.Write(file.ctx, file.h, uint64(off), buf[:min(len(buf), size)], stable)
		if err != nil {
			return err
		}
		if res.Count == 0 {
			return &Error{Op: "WRITE", Status: NFS3ERR_IO}
		}
		if stable == UNSTABLE && res.Committed == UNSTABLE {
			file.mu.Lock()
			if file.hasVerf && file.verf != res.Verf {
				// The server restarted between two writes and may
				// have lost the earlier ones.
				file.lost = true
			}
			file.verf, file.hasVerf = res.Verf, true
			file.mu.Unlock()
		}
		buf = buf[min(int(res.Count), len(buf)):]
		off += int64(res.Count)
	}
	return nil
}

// Write implements io.Writer.
func (file *File) Write(p []byte) (int, error) {
	file.mu.Lock()
	off := file.offset
	if file.flag&os.O_APPEND != 0 {
		if a, err := file.fs.Client.GetAttr(file.ctx, file.h); err == nil {
			off = int64(a.Size)
		}
	}
	file.mu.Unlock()
	n, err := file.WriteAt(p, off)
	file.mu.Lock()
	file.offset = off + int64(n)
	file.mu.Unlock()
	return n, err
}

// Seek implements io.Seeker.
func (file *File) Seek(offset int64, whence int) (int64, error) {
	file.mu.Lock()
	defer file.mu.Unlock()
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += file.offset
	case io.SeekEnd:
		a, err := file.fs.Client.GetAttr(file.ctx, file.h)
		if err != nil {
			return 0, pathErr("seek", file.name, err)
		}
		offset += int64(a.Size)
	default:
		return 0, pathErr("seek", file.name, &Error{Op: "SEEK", Status: NFS3ERR_INVAL})
	}
	if offset < 0 {
		return 0, pathErr("seek", file.name, &Error{Op: "SEEK", Status: NFS3ERR_INVAL})
	}
	file.offset = offset
	return offset, nil
}

// Truncate changes the size of the file.
func (file *File) Truncate(size int64) error {
	if size < 0 {
		return pathErr("truncate", file.name, &Error{Op: "SETATTR", Status: NFS3ERR_INVAL})
	}
	_, err := file.fs.Client.SetAttr(file.ctx, file.h, Sattr3{Size: SetSize3{SetIt: true, Size: Size3(size)}}, nil)
	return pathErr("truncate", file.name, err)
}

// Sync commits unstable writes, resending them stable if the server lost
// them.
func (file *File) Sync() error {
	file.mu.Lock()
	pending, verf, lost, unstable := file.pending, file.verf, file.lost, file.hasVerf
	file.pending, file.pendLen, file.hasVerf, file.lost = nil, 0, false, false
	file.mu.Unlock()
	if !unstable {
		return nil // the server made every write stable
	}
	if err := file.commit(pending, verf, lost); err != nil {
		// Keep the writes for the next Sync to resend.
		file.mu.Lock()
		file.pending = append(pending, file.pending...)
		for _, w := range pending {
			file.pendLen += len(w.data)
		}
		file.lost, file.hasVerf = true, true
		file.mu.Unlock()
		return pathErr("sync", file.name, err)
	}
	return nil
}

func (file *File) commit(pending []pendingWrite, verf Writeverf3, lost bool) error {
	res, err := file.fs.Client.Commit(file.ctx, file.h, 0, 0)
	if err != nil {
		return err
	}
	if !lost && res.Verf == verf {
		return nil
	}
	for _, w := range pending {
		if err := file.writeFull(w.data, w.off, FILE_SYNC); err != nil {
			return err
		}
	}
	return nil
}

// Close commits unstable writes.
func (file *File) Close() error {
	if file.closed {
		return pathErr("close", file.name, fs.ErrClosed)
	}
	file.closed = true
	return file.Sync()
}

// ReadDir reads directory entries as fs.ReadDirFile does.
func (file *File) ReadDir(n int) ([]fs.DirEntry, error) {
	file.mu.Lock()
	defer file.mu.Unlock()
	if !file.dirRead {
		file.dirRead = true
		var err error
		if file.dir, err = file.fs.readDirHandle(file.ctx, file.h); err != nil {
			return nil, pathErr("readdir", file.name, err)
		}
	}
	if n <= 0 {
		out := make([]fs.DirEntry, len(file.dir))
		for i, e := range file.dir {
			out[i] = e
		}
		file.dir = nil
		return out, nil
	}
	if len(file.dir) == 0 {
		return nil, io.EOF
	}
	k := min(n, len(file.dir))
	out := make([]fs.DirEntry, k)
	for i, e := range file.dir[:k] {
		out[i] = e
	}
	file.dir = file.dir[k:]
	return out, nil
}

// ReadFile returns the contents of a file.
func (f *FS) ReadFile(ctx context.Context, name string) ([]byte, error) {
	file, err := f.Open(ctx, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

// WriteFile writes data to a file, creating or truncating it.
func (f *FS) WriteFile(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	file, err := f.OpenFile(ctx, name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := file.WriteAt(data, 0); err != nil {
		_ = file.Close() // the write error is the one reported
		return err
	}
	return file.Close()
}

// IOFS returns an io/fs view of the export whose calls use ctx.
func (f *FS) IOFS(ctx context.Context) fs.FS { return ioFS{f, ctx} }

type ioFS struct {
	f   *FS
	ctx context.Context
}

func (x ioFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	return x.f.Open(x.ctx, name)
}

func (x ioFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	return x.f.Stat(x.ctx, name)
}

func (x ioFS) ReadFile(name string) ([]byte, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: fs.ErrInvalid}
	}
	return x.f.ReadFile(x.ctx, name)
}

func (x ioFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	entries, err := x.f.ReadDir(x.ctx, name)
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, len(entries))
	for i, e := range entries {
		out[i] = e
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

func (x ioFS) ReadLink(name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return x.f.Readlink(x.ctx, name)
}

func (x ioFS) Lstat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrInvalid}
	}
	return x.f.Lstat(x.ctx, name)
}
