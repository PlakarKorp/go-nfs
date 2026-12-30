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
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// File is an open file. Regular files hold an NFSv4 open, and the
// byte-range locks taken through Lock belong to the File.
type File struct {
	fs   *FS
	name string
	h    []byte
	ctx  context.Context
	flag int
	dir  bool
	// nostate is set for non-regular files, which have no open;
	// nolayouts once the server has no layout for the file.
	nostate   bool
	nolayouts atomic.Bool

	mu     sync.Mutex
	closed bool
	offset int64

	// The open, and what reopening it after a lost state needs.
	sid    Stateid4
	access uint32
	owner  []byte
	seq    uint32
	parent []byte
	base   string

	lockSid   *Stateid4
	lockOwner []byte
	lockSeq   uint32

	verf    Verifier4
	hasVerf bool
	lost    bool
	pending []pendingWrite
	pendLen int

	dirents []*DirEntry
	dirRead bool
}

type pendingWrite struct {
	off  int64
	data []byte
}

// maxUncommitted bounds the unstable data a File keeps for resending.
const maxUncommitted = 64 << 20

// Open opens a file or directory for reading.
func (f *FS) Open(ctx context.Context, name string) (*File, error) {
	return f.OpenFile(ctx, name, os.O_RDONLY, 0)
}

// Create creates or truncates a file for reading and writing.
func (f *FS) Create(ctx context.Context, name string) (*File, error) {
	return f.OpenFile(ctx, name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
}

func shareAccess(flag int) uint32 {
	switch flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		return OPEN4_SHARE_ACCESS_WRITE
	case os.O_RDWR:
		return OPEN4_SHARE_ACCESS_BOTH
	}
	return OPEN4_SHARE_ACCESS_READ
}

// OpenFile opens a file with os.O_* flags.
func (f *FS) OpenFile(ctx context.Context, name string, flag int, perm fs.FileMode) (*File, error) {
	file := &File{fs: f, name: name, ctx: ctx, flag: flag, access: shareAccess(flag)}
	create := flag&os.O_CREATE != 0
	if create {
		dir, base, err := f.parent(ctx, name)
		if err != nil {
			return nil, pathErr("open", name, err)
		}
		file.parent, file.base = dir, base
		err = file.open(ctx, true, perm)
		if StatusOf(err) != NFS4ERR_SYMLINK || flag&os.O_EXCL != 0 {
			if err != nil {
				return nil, pathErr("open", name, err)
			}
			return file, nil
		}
	}
	// Creating through a symlink opens its target, or creates it as
	// open(2) does.
	h, a, dir, base, err := f.resolveAt(ctx, name, false, create)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	if h == nil {
		file.parent, file.base = dir, base
		if err := file.open(ctx, true, perm); err != nil {
			return nil, pathErr("open", name, err)
		}
		return file, nil
	}
	if err := file.openFound(ctx, h, a, dir, base); err != nil {
		return nil, pathErr("open", name, err)
	}
	return file, nil
}

// OpenAt is OpenFile for name in the directory dir. Like O_NOFOLLOW, it
// refuses a symbolic link at name.
func (f *FS) OpenAt(ctx context.Context, dir []byte, name string, flag int, perm fs.FileMode) (*File, error) {
	file := &File{fs: f, name: name, ctx: ctx, flag: flag, access: shareAccess(flag)}
	if flag&os.O_CREATE != 0 {
		file.parent, file.base = dir, name
		if err := file.open(ctx, true, perm); err != nil {
			return nil, pathErr("open", name, err)
		}
		return file, nil
	}
	h, a, _, err := f.lookup(ctx, dir, name)
	if err == nil && a.Type == NF4LNK {
		err = &Error{Op: OP_OPEN, Status: NFS4ERR_SYMLINK}
	}
	if err == nil {
		err = file.openFound(ctx, h, a, dir, name)
	}
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	return file, nil
}

// openFound opens the existing file h with attributes a, base in dir.
func (file *File) openFound(ctx context.Context, h []byte, a *Attr, dir []byte, base string) error {
	if a.Type != NF4REG {
		if a.Type == NF4DIR && file.access&OPEN4_SHARE_ACCESS_WRITE != 0 {
			return syscall.EISDIR
		}
		file.h, file.dir, file.nostate = h, a.Type == NF4DIR, true
		return nil
	}
	file.h, file.parent, file.base = h, dir, base
	return file.open(ctx, false, 0)
}

// bumps reports whether a reply moves a 4.0 owner's seqid on.
func bumps(err error) bool {
	switch StatusOf(err) {
	case NFS4ERR_STALE_CLIENTID, NFS4ERR_STALE_STATEID, NFS4ERR_BAD_STATEID, NFS4ERR_BAD_SEQID,
		NFS4ERR_BADXDR, NFS4ERR_RESOURCE, NFS4ERR_NOFILEHANDLE, NFS4ERR_MOVED:
		return false
	}
	var e *Error
	return err == nil || errors.As(err, &e)
}

// open runs OPEN: create in parent/base, or of the file found. A client
// ID the server lost is replaced while the OPEN runs: it is retried with
// the new one.
func (file *File) open(ctx context.Context, create bool, perm fs.FileMode) error {
	err := file.openOnce(ctx, create, perm)
	if StatusOf(err) == NFS4ERR_STALE_CLIENTID {
		err = file.openOnce(ctx, create, perm)
	}
	return err
}

func (file *File) openOnce(ctx context.Context, create bool, perm fs.FileMode) error {
	c := file.fs.Client
	c.mu.Lock()
	c.nextName++
	file.owner = fmt.Appendf(nil, "%s/open/%d", c.owner, c.nextName)
	id := c.clientid
	c.mu.Unlock()
	file.seq = 0
	args := &OPEN4args{
		ShareAccess: Uint32T(file.access), ShareDeny: OPEN4_SHARE_DENY_NONE,
		Owner: OpenOwner4{Clientid: id, Owner: file.owner},
	}
	if c.minor > 0 {
		args.ShareAccess |= OPEN4_SHARE_ACCESS_WANT_NO_DELEG
	}
	var ops []NfsArgop4
	switch {
	case create:
		attrs := modeAttrs(perm)
		if file.flag&os.O_TRUNC != 0 {
			Set(attrs, FATTR4_SIZE, Fattr4Size(0))
		}
		how := &Createhow4{Mode: UNCHECKED4, Createattrs: ptr(fattr(attrs))}
		if file.flag&os.O_EXCL != 0 {
			verf := randomVerifier()
			if c.minor > 0 {
				how = &Createhow4{Mode: EXCLUSIVE4_1, ChCreateboth: &Creatverfattr{CvaVerf: verf, CvaAttrs: fattr(modeAttrs(perm))}}
			} else {
				how = &Createhow4{Mode: EXCLUSIVE4, Createverf: verf}
			}
		}
		args.Openhow = Openflag4{Opentype: OPEN4_CREATE, How: how}
		args.Claim = OpenClaim4{Claim: CLAIM_NULL, File: Component4(file.base)}
		ops = []NfsArgop4{opPutfh(file.parent)}
	case c.minor > 0:
		args.Claim = OpenClaim4{Claim: CLAIM_FH}
		ops = []NfsArgop4{opPutfh(file.h)}
	default:
		args.Claim = OpenClaim4{Claim: CLAIM_NULL, File: Component4(file.base)}
		ops = []NfsArgop4{opPutfh(file.parent)}
	}
	ops = append(ops, NfsArgop4{Argop: OP_OPEN, Opopen: args}, opGetfh())
	res, err := c.Compound(ctx, ops)
	if err != nil {
		return err
	}
	ok := res.Resarray[1].Opopen.Resok4
	file.sid, file.seq = ok.Stateid, 1
	file.h = res.Resarray[2].Opgetfh.Resok4.Object
	if ok.Rflags&OPEN4_RESULT_CONFIRM != 0 {
		res, err := c.Compound(ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_OPEN_CONFIRM, OpopenConfirm: &OPENCONFIRM4args{
			OpenStateid: file.sid, Seqid: Seqid4(file.seq),
		}}})
		if bumps(err) {
			file.seq++
		}
		if err != nil {
			return err
		}
		file.sid = res.Resarray[1].OpopenConfirm.Resok4.OpenStateid
	}
	if create && file.flag&os.O_EXCL != 0 {
		// Servers keep the verifier in the times: set them now.
		a := Attrs{}
		if c.minor == 0 {
			a = modeAttrs(perm)
		}
		Set(a, FATTR4_TIME_ACCESS_SET, Fattr4TimeAccessSet{SetIt: SET_TO_SERVER_TIME4})
		Set(a, FATTR4_TIME_MODIFY_SET, Fattr4TimeModifySet{SetIt: SET_TO_SERVER_TIME4})
		if err := file.fs.setattrHandle(ctx, file.h, file.sid, a); err != nil {
			return err
		}
	}
	if !create && file.flag&os.O_TRUNC != 0 {
		a := Attrs{}
		Set(a, FATTR4_SIZE, Fattr4Size(0))
		if err := file.fs.setattrHandle(ctx, file.h, file.sid, a); err != nil {
			return err
		}
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

// stateid returns the stateid for I/O: in 4.1 the current one.
func (file *File) stateid() Stateid4 {
	file.mu.Lock()
	defer file.mu.Unlock()
	sid := file.sid
	if file.fs.Client.minor > 0 {
		sid.Seqid = 0
	}
	return sid
}

// lostState reports a status telling the open is gone.
func lostState(err error) bool {
	switch StatusOf(err) {
	case NFS4ERR_BAD_STATEID, NFS4ERR_STALE_STATEID, NFS4ERR_EXPIRED, NFS4ERR_ADMIN_REVOKED, NFS4ERR_DELEG_REVOKED:
		return true
	}
	return false
}

// withState runs fn with the open's stateid, reopening once if the
// server lost it.
func (file *File) withState(fn func(sid Stateid4) error) error {
	err := fn(file.stateid())
	if !lostState(err) || file.nostate {
		return err
	}
	file.mu.Lock()
	hadLocks := file.lockSid != nil
	file.lockSid = nil
	file.mu.Unlock()
	if hadLocks {
		// Its locks are gone too: the caller must know.
		return err
	}
	if err := file.open(file.ctx, false, 0); err != nil {
		return err
	}
	return fn(file.stateid())
}

// Name returns the name the file was opened by.
func (file *File) Name() string { return file.name }

// Handle returns the file's handle.
func (file *File) Handle() []byte { return file.h }

// Stat implements fs.File.
func (file *File) Stat() (fs.FileInfo, error) {
	a, err := file.fs.getattr(file.ctx, file.h)
	if err != nil {
		return nil, pathErr("stat", file.name, err)
	}
	return &FileInfo{name: file.name[strings.LastIndex(file.name, "/")+1:], Attr: *a, Handle: file.h}, nil
}

func (file *File) ioSize(limit uint32) int {
	c := file.fs.Client
	n := uint32(MaxIO)
	if c.minor > 0 {
		c.mu.Lock()
		n = min(n, c.maxResp-min(c.maxResp, 1024), c.maxReq-min(c.maxReq, 1024))
		c.mu.Unlock()
	}
	if limit > 0 {
		n = min(n, limit)
	}
	return int(max(n, 512))
}

// ReadAt implements io.ReaderAt, reading in parallel.
func (file *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, pathErr("read", file.name, syscall.EINVAL)
	}
	if file.dir {
		return 0, pathErr("read", file.name, syscall.EISDIR)
	}
	chunk := file.ioSize(file.fs.Client.opts.ReadSize)
	l := file.fs.Client.layoutFor(file, LAYOUTIOMODE4_READ, off, len(p))
	if l != nil {
		defer l.io.Done()
	}
	type part struct {
		n   int
		eof bool
		err error
	}
	nparts := (len(p) + chunk - 1) / chunk
	parts := make([]part, nparts)
	sem := make(chan struct{}, file.fs.Client.opts.Concurrency)
	var wg sync.WaitGroup
	for i := range nparts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			buf := p[i*chunk : min(len(p), (i+1)*chunk)]
			n, eof, err := file.readFull(l, buf, off+int64(i*chunk))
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

// readFull fills buf from off unless the file ends first, from the data
// servers of layout l if not nil.
func (file *File) readFull(l *layout, buf []byte, off int64) (int, bool, error) {
	n := 0
	for n < len(buf) {
		var ok *READ4resok
		err := file.withState(func(sid Stateid4) error {
			if data, eof, done := file.dsRead(l, sid, off+int64(n), len(buf)-n, false); done {
				ok = &READ4resok{Eof: eof, Data: data}
				return nil
			}
			res, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h),
				{Argop: OP_READ, Opread: &READ4args{Stateid: sid, Offset: Offset4(off + int64(n)), Count: Count4(len(buf) - n)}}})
			if err == nil {
				ok = res.Resarray[1].Opread.Resok4
			}
			return err
		})
		if err != nil {
			return n, false, err
		}
		n += copy(buf[n:], ok.Data)
		if ok.Eof || len(ok.Data) == 0 {
			return n, true, nil
		}
	}
	return n, false, nil
}

// Read implements io.Reader.
func (file *File) Read(p []byte) (int, error) {
	file.mu.Lock()
	off := file.offset
	file.mu.Unlock()
	n, err := file.ReadAt(p, off)
	file.mu.Lock()
	file.offset += int64(n)
	file.mu.Unlock()
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// WriteAt implements io.WriterAt, writing in parallel.
func (file *File) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, pathErr("write", file.name, syscall.EINVAL)
	}
	if file.nostate || file.access&OPEN4_SHARE_ACCESS_WRITE == 0 {
		return 0, pathErr("write", file.name, syscall.EBADF)
	}
	chunk := file.ioSize(file.fs.Client.opts.WriteSize)
	l := file.fs.Client.layoutFor(file, LAYOUTIOMODE4_RW, off, len(p))
	if l != nil {
		defer l.io.Done()
	}
	stable := FILE_SYNC4
	if file.fs.Client.opts.Unstable {
		stable = UNSTABLE4
	}
	nparts := (len(p) + chunk - 1) / chunk
	errs := make([]error, nparts)
	sem := make(chan struct{}, file.fs.Client.opts.Concurrency)
	var wg sync.WaitGroup
	for i := range nparts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			buf := p[i*chunk : min(len(p), (i+1)*chunk)]
			errs[i] = file.writeFull(l, buf, off+int64(i*chunk), stable)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return i * chunk, pathErr("write", file.name, err)
		}
	}
	if stable == UNSTABLE4 {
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

// writeFull writes buf at off, to the data servers of layout l if not
// nil: there with FILE_SYNC4, their COMMITs are not tracked.
func (file *File) writeFull(l *layout, buf []byte, off int64, stable StableHow4) error {
	for len(buf) > 0 {
		var ok *WRITE4resok
		err := file.withState(func(sid Stateid4) error {
			if n, done := file.dsWrite(l, sid, off, buf, false); done {
				ok = &WRITE4resok{Count: Count4(n), Committed: FILE_SYNC4}
				return nil
			}
			res, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h),
				{Argop: OP_WRITE, Opwrite: &WRITE4args{Stateid: sid, Offset: Offset4(off), Stable: stable, Data: buf}}})
			if err == nil {
				ok = res.Resarray[1].Opwrite.Resok4
			}
			return err
		})
		if err != nil {
			return err
		}
		if ok.Count == 0 {
			return &Error{Op: OP_WRITE, Status: NFS4ERR_IO}
		}
		if stable == UNSTABLE4 && ok.Committed == UNSTABLE4 {
			file.mu.Lock()
			if file.hasVerf && file.verf != ok.Writeverf {
				// The server restarted between two writes and may
				// have lost the earlier ones.
				file.lost = true
			}
			file.verf, file.hasVerf = ok.Writeverf, true
			file.mu.Unlock()
		}
		buf = buf[min(int(ok.Count), len(buf)):]
		off += int64(ok.Count)
	}
	return nil
}

// Write implements io.Writer.
func (file *File) Write(p []byte) (int, error) {
	file.mu.Lock()
	off := file.offset
	file.mu.Unlock()
	if file.flag&os.O_APPEND != 0 {
		a, err := file.fs.getattr(file.ctx, file.h)
		if err != nil {
			return 0, pathErr("write", file.name, err)
		}
		off = int64(a.Size)
	}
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
		a, err := file.fs.getattr(file.ctx, file.h)
		if err != nil {
			return 0, pathErr("seek", file.name, err)
		}
		offset += int64(a.Size)
	default:
		return 0, pathErr("seek", file.name, syscall.EINVAL)
	}
	if offset < 0 {
		return 0, pathErr("seek", file.name, syscall.EINVAL)
	}
	file.offset = offset
	return offset, nil
}

// Truncate changes the file's size.
func (file *File) Truncate(size int64) error {
	if size < 0 {
		return pathErr("truncate", file.name, syscall.EINVAL)
	}
	a := Attrs{}
	Set(a, FATTR4_SIZE, Fattr4Size(size))
	return pathErr("truncate", file.name, file.withState(func(sid Stateid4) error {
		return file.fs.setattrHandle(file.ctx, file.h, sid, a)
	}))
}

// Sync commits unstable writes, resending them if the server lost them.
func (file *File) Sync() error {
	if err := file.fs.Client.syncLayout(file.ctx, file.h); err != nil {
		return pathErr("sync", file.name, err)
	}
	file.mu.Lock()
	pending, verf, lost, unstable := file.pending, file.verf, file.lost, file.hasVerf
	file.pending, file.pendLen, file.hasVerf, file.lost = nil, 0, false, false
	file.mu.Unlock()
	if !unstable {
		// The server committed every write: resending one could
		// overwrite another client's later write.
		return nil
	}
	res, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_COMMIT, Opcommit: &COMMIT4args{}}})
	if err != nil {
		return pathErr("sync", file.name, err)
	}
	if !lost && res.Resarray[1].Opcommit.Resok4.Writeverf == verf {
		return nil
	}
	for _, w := range pending {
		if err := file.writeFull(nil, w.data, w.off, FILE_SYNC4); err != nil {
			return pathErr("sync", file.name, err)
		}
	}
	return nil
}

// Close syncs the file, releases its locks and closes the open.
func (file *File) Close() error {
	file.mu.Lock()
	if file.closed {
		file.mu.Unlock()
		return pathErr("close", file.name, fs.ErrClosed)
	}
	file.closed = true
	file.mu.Unlock()
	if file.nostate {
		return nil
	}
	err := file.Sync()
	if uerr := file.releaseLocks(); err == nil {
		err = uerr
	}
	c := file.fs.Client
	c.closeLayout(file.ctx, file.h)
	_, cerr := c.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_CLOSE, Opclose: &CLOSE4args{
		Seqid: Seqid4(file.seq), OpenStateid: file.sid,
	}}})
	if cerr != nil && !lostState(cerr) && err == nil {
		err = pathErr("close", file.name, cerr)
	}
	return err
}

// ReadDir implements fs.ReadDirFile for directories.
func (file *File) ReadDir(n int) ([]fs.DirEntry, error) {
	file.mu.Lock()
	defer file.mu.Unlock()
	if !file.dir {
		return nil, pathErr("readdir", file.name, syscall.ENOTDIR)
	}
	if !file.dirRead {
		file.dirRead = true
		var err error
		if file.dirents, err = file.fs.readDirHandle(file.ctx, file.h); err != nil {
			return nil, pathErr("readdir", file.name, err)
		}
	}
	if n <= 0 {
		out := make([]fs.DirEntry, len(file.dirents))
		for i, e := range file.dirents {
			out[i] = e
		}
		file.dirents = nil
		return out, nil
	}
	if len(file.dirents) == 0 {
		return nil, io.EOF
	}
	k := min(n, len(file.dirents))
	out := make([]fs.DirEntry, k)
	for i, e := range file.dirents[:k] {
		out[i] = e
	}
	file.dirents = file.dirents[k:]
	return out, nil
}

// LockConflict describes a lock in the way.
type LockConflict struct {
	Offset, Length uint64
	Write          bool
	Clientid       uint64
	Owner          []byte
}

func conflictOf(d *LOCK4denied) *LockConflict {
	return &LockConflict{Offset: uint64(d.Offset), Length: uint64(d.Length), Write: d.Locktype == WRITE_LT || d.Locktype == WRITEW_LT,
		Clientid: uint64(d.Owner.Clientid), Owner: d.Owner.Owner}
}

// ErrLocked is returned by Lock when a conflicting lock is held, with a
// *LockConflict available through errors.As.
var ErrLocked = errors.New("nfs4: lock held by another owner")

func (lc *LockConflict) Error() string {
	return fmt.Sprintf("nfs4: range %d+%d locked by %x", lc.Offset, lc.Length, lc.Owner)
}

// Unwrap makes a LockConflict match ErrLocked and EAGAIN.
func (lc *LockConflict) Unwrap() []error { return []error{ErrLocked, syscall.EAGAIN} }

func lockLen(length int64) Length4 {
	if length <= 0 {
		return Length4(^uint64(0))
	}
	return Length4(length)
}

// Lock takes a byte-range lock, length 0 meaning to the end of file.
// With wait it retries until the lock is granted or ctx is done.
func (file *File) Lock(ctx context.Context, off, length int64, write, wait bool) error {
	if file.nostate || off < 0 {
		return pathErr("lock", file.name, syscall.EINVAL)
	}
	t := READ_LT
	if write {
		t = WRITE_LT
	}
	if wait {
		t += 2 // READW_LT, WRITEW_LT
	}
	delay := 20 * time.Millisecond
	for {
		err := file.lockOnce(ctx, t, off, length)
		var lc *LockConflict
		if !wait || !errors.As(err, &lc) {
			return pathErr("lock", file.name, err)
		}
		tm := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			tm.Stop()
			return pathErr("lock", file.name, ctx.Err())
		case <-tm.C:
		}
		delay = min(delay*2, time.Second)
	}
}

func (file *File) lockOnce(ctx context.Context, t NfsLockType4, off, length int64) error {
	c := file.fs.Client
	file.mu.Lock()
	defer file.mu.Unlock()
	args := &LOCK4args{Locktype: t, Offset: Offset4(off), Length: lockLen(length)}
	newOwner := file.lockSid == nil
	if newOwner {
		c.mu.Lock()
		id := c.clientid
		c.mu.Unlock()
		file.lockOwner = append(append([]byte(nil), file.owner...), "/lock"...)
		file.lockSeq = 0
		args.Locker = Locker4{NewLockOwner: true, OpenOwner: &OpenToLockOwner4{
			OpenSeqid: Seqid4(file.seq), OpenStateid: file.sid, LockSeqid: 0,
			LockOwner: LockOwner4{Clientid: id, Owner: file.lockOwner},
		}}
	} else {
		args.Locker = Locker4{LockOwner: &ExistLockOwner4{LockStateid: *file.lockSid, LockSeqid: Seqid4(file.lockSeq)}}
	}
	res, err := c.Compound(ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_LOCK, Oplock: args}})
	if bumps(err) {
		if newOwner {
			file.seq++
		} else {
			file.lockSeq++
		}
	}
	if StatusOf(err) == NFS4ERR_DENIED && len(res.Resarray) == 2 {
		return conflictOf(res.Resarray[1].Oplock.Denied)
	}
	if err != nil {
		return err
	}
	sid := res.Resarray[1].Oplock.Resok4.LockStateid
	file.lockSid = &sid
	if newOwner {
		file.lockSeq = 1
	}
	return nil
}

// Unlock releases a byte-range lock, length 0 meaning to the end.
func (file *File) Unlock(ctx context.Context, off, length int64) error {
	file.mu.Lock()
	defer file.mu.Unlock()
	if file.lockSid == nil {
		return nil
	}
	res, err := file.fs.Client.Compound(ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_LOCKU, Oplocku: &LOCKU4args{
		Locktype: WRITE_LT, Seqid: Seqid4(file.lockSeq), LockStateid: *file.lockSid, Offset: Offset4(off), Length: lockLen(length),
	}}})
	if bumps(err) {
		file.lockSeq++
	}
	if err != nil {
		return pathErr("unlock", file.name, err)
	}
	file.lockSid = res.Resarray[1].Oplocku.LockStateid
	return nil
}

// TestLock returns the lock that would conflict with one, nil if none.
func (file *File) TestLock(ctx context.Context, off, length int64, write bool) (*LockConflict, error) {
	t := READ_LT
	if write {
		t = WRITE_LT
	}
	c := file.fs.Client
	c.mu.Lock()
	id := c.clientid
	c.mu.Unlock()
	owner := append(append([]byte(nil), file.owner...), "/lock"...)
	res, err := c.Compound(ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_LOCKT, Oplockt: &LOCKT4args{
		Locktype: t, Offset: Offset4(off), Length: lockLen(length), Owner: LockOwner4{Clientid: id, Owner: owner},
	}}})
	if StatusOf(err) == NFS4ERR_DENIED && len(res.Resarray) == 2 {
		return conflictOf(res.Resarray[1].Oplockt.Denied), nil
	}
	return nil, pathErr("testlock", file.name, err)
}

// releaseLocks drops the File's locks and lock owner.
func (file *File) releaseLocks() error {
	if err := file.Unlock(file.ctx, 0, 0); err != nil {
		return err
	}
	file.mu.Lock()
	defer file.mu.Unlock()
	if file.lockSid == nil {
		return nil
	}
	c := file.fs.Client
	var op NfsArgop4
	if c.minor > 0 {
		op = NfsArgop4{Argop: OP_FREE_STATEID, OpfreeStateid: &FREESTATEID4args{FsaStateid: *file.lockSid}}
	} else {
		c.mu.Lock()
		id := c.clientid
		c.mu.Unlock()
		op = NfsArgop4{Argop: OP_RELEASE_LOCKOWNER, OpreleaseLockowner: &RELEASELOCKOWNER4args{LockOwner: LockOwner4{Clientid: id, Owner: file.lockOwner}}}
	}
	_, err := c.Compound(file.ctx, []NfsArgop4{op})
	file.lockSid = nil
	if lostState(err) {
		err = nil
	}
	return pathErr("unlock", file.name, err)
}

// Allocate reserves storage for a range (NFSv4.2).
func (file *File) Allocate(off, length int64) error {
	return pathErr("allocate", file.name, file.withState(func(sid Stateid4) error {
		_, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_ALLOCATE, Opallocate: &ALLOCATE4args{
			AaStateid: sid, AaOffset: Offset4(off), AaLength: Length4(length),
		}}})
		return err
	}))
}

// Deallocate punches a hole in a range (NFSv4.2).
func (file *File) Deallocate(off, length int64) error {
	return pathErr("deallocate", file.name, file.withState(func(sid Stateid4) error {
		_, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_DEALLOCATE, Opdeallocate: &DEALLOCATE4args{
			DaStateid: sid, DaOffset: Offset4(off), DaLength: Length4(length),
		}}})
		return err
	}))
}

// SeekData returns the offset of the next data at or after off, and
// SeekHole that of the next hole (NFSv4.2). Past the end they fail with
// ENXIO.
func (file *File) SeekData(off int64) (int64, error) { return file.seek(off, NFS4_CONTENT_DATA) }

// SeekHole is SeekData for holes.
func (file *File) SeekHole(off int64) (int64, error) { return file.seek(off, NFS4_CONTENT_HOLE) }

func (file *File) seek(off int64, what DataContent4) (int64, error) {
	var got int64
	err := file.withState(func(sid Stateid4) error {
		res, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_SEEK, Opseek: &SEEK4args{
			SaStateid: sid, SaOffset: Offset4(off), SaWhat: what,
		}}})
		if err == nil {
			got = int64(res.Resarray[1].Opseek.Resok4.SrOffset)
		}
		return err
	})
	return got, pathErr("seek", file.name, err)
}

// Segment is a part of a READ_PLUS reply: data, or a hole of Length
// bytes when Data is nil.
type Segment struct {
	Offset int64
	Length int64
	Data   []byte
}

// ReadPlus reads up to n bytes at off as data and holes (NFSv4.2).
func (file *File) ReadPlus(off int64, n int) ([]Segment, bool, error) {
	var out []Segment
	var eof bool
	err := file.withState(func(sid Stateid4) error {
		res, err := file.fs.Client.Compound(file.ctx, []NfsArgop4{opPutfh(file.h), {Argop: OP_READ_PLUS, OpreadPlus: &READPLUS4args{
			RpaStateid: sid, RpaOffset: Offset4(off), RpaCount: Count4(n),
		}}})
		if err != nil {
			return err
		}
		r := res.Resarray[1].OpreadPlus.RpResok4
		eof = r.RprEof
		out = out[:0]
		for _, c := range r.RprContents {
			switch {
			case c.RpcData != nil:
				out = append(out, Segment{Offset: int64(c.RpcData.DOffset), Length: int64(len(c.RpcData.DData)), Data: c.RpcData.DData})
			case c.RpcHole != nil:
				out = append(out, Segment{Offset: int64(c.RpcHole.DiOffset), Length: int64(c.RpcHole.DiLength)})
			}
		}
		return nil
	})
	return out, eof, pathErr("read_plus", file.name, err)
}

// CopyRange copies n bytes from src at srcOff to dst at dstOff on the
// server (NFSv4.2 COPY), n 0 meaning to the end of src, and returns how
// many it copied: a short count asks for another call.
func (f *FS) CopyRange(ctx context.Context, src *File, srcOff int64, dst *File, dstOff int64, n int64) (int64, error) {
	var got int64
	err := dst.withState(func(dsid Stateid4) error {
		return src.withState(func(ssid Stateid4) error {
			res, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(src.h), opSavefh(), opPutfh(dst.h), {Argop: OP_COPY, Opcopy: &COPY4args{
				CaSrcStateid: ssid, CaDstStateid: dsid, CaSrcOffset: Offset4(srcOff), CaDstOffset: Offset4(dstOff),
				CaCount: Length4(n), CaConsecutive: true, CaSynchronous: true,
			}}})
			if err == nil {
				got = int64(res.Resarray[3].Opcopy.CrResok4.CrResponse.WrCount)
			}
			return err
		})
	})
	return got, pathErr("copy", dst.name, err)
}

// Clone shares n bytes of src at srcOff with dst at dstOff (NFSv4.2
// CLONE), n 0 meaning to the end of src.
func (f *FS) Clone(ctx context.Context, src *File, srcOff int64, dst *File, dstOff int64, n int64) error {
	err := dst.withState(func(dsid Stateid4) error {
		return src.withState(func(ssid Stateid4) error {
			_, err := f.Client.Compound(ctx, []NfsArgop4{opPutfh(src.h), opSavefh(), opPutfh(dst.h), {Argop: OP_CLONE, Opclone: &CLONE4args{
				ClSrcStateid: ssid, ClDstStateid: dsid, ClSrcOffset: Offset4(srcOff), ClDstOffset: Offset4(dstOff), ClCount: Length4(n),
			}}})
			return err
		})
	})
	return pathErr("clone", dst.name, err)
}

// ReadFile returns the contents of a file.
func (f *FS) ReadFile(ctx context.Context, name string) ([]byte, error) {
	file, err := f.Open(ctx, name)
	if err != nil {
		return nil, err
	}
	return readAll(file)
}

// readAll reads a file whole and closes it.
func readAll(file *File) ([]byte, error) {
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, fi.Size())
	n, err := file.ReadAt(buf, 0)
	if err == io.EOF {
		err = nil
	}
	return buf[:n], err
}

// WriteFile writes a file, creating or truncating it.
func (f *FS) WriteFile(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	file, err := f.OpenFile(ctx, name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	return writeAll(file, data)
}

// writeAll writes data at the start of a file and closes it.
func writeAll(file *File, data []byte) error {
	_, err := file.WriteAt(data, 0)
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	return err
}

// IOFS returns the file system as an io/fs.FS.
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
