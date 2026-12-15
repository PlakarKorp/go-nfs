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

package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-nfs/nlm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// errLie makes an operation succeed without doing what it was asked, or
// answer wrongly: the misbehaving server selftest exists to catch.
var errLie = errors.New("lie")

// errBare makes ReadDir return entries without handles nor attributes,
// as a file system may.
var errBare = errors.New("bare")

// errEmpty makes a file look empty from then on.
var errEmpty = errors.New("empty")

// fault fails op on a file of that name once after calls have passed.
type fault struct {
	op, name string
	after    int
	err      error
}

// faulty serves a memfs and injects faults. Handle-based operations know
// a file by the names it was looked up or created under.
type faulty struct {
	*memfs.FS
	mu     sync.Mutex
	names  map[string][]string
	empty  map[string]bool
	faults []fault
	seen   []int
}

// newFaulty returns a faulty file system whose root is named "/".
func newFaulty(uid, gid uint32, faults ...fault) *faulty {
	m := memfs.New(uid, gid)
	return &faulty{FS: m, names: map[string][]string{string(m.Root()): {"/"}}, empty: map[string]bool{}, faults: faults, seen: make([]int, len(faults))}
}

func (f *faulty) learn(h vfs.Handle, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.names[string(h)], name) {
		f.names[string(h)] = append(f.names[string(h)], name)
	}
}

// hit returns the error injected in op on a file of one of names.
func (f *faulty) hit(op string, names ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, ft := range f.faults {
		if ft.op != op {
			continue
		}
		for _, n := range names {
			if n == ft.name {
				f.seen[i]++
				if f.seen[i] == ft.after+1 {
					return ft.err
				}
				break
			}
		}
	}
	return nil
}

func (f *faulty) hitH(op string, h vfs.Handle) error {
	f.mu.Lock()
	names := f.names[string(h)]
	f.mu.Unlock()
	return f.hit(op, names...)
}

func (f *faulty) entry(h vfs.Handle, a *vfs.Attr, err error, name string) (vfs.Handle, *vfs.Attr, error) {
	if err == nil {
		f.learn(h, name)
	}
	return h, a, err
}

func (f *faulty) GetAttr(ctx context.Context, h vfs.Handle) (*vfs.Attr, error) {
	if err := f.hitH("GetAttr", h); err != nil {
		return nil, err
	}
	a, err := f.FS.GetAttr(ctx, h)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil && f.empty[string(h)] {
		a.Size = 0
	}
	return a, err
}

func (f *faulty) SetAttr(ctx context.Context, h vfs.Handle, s *vfs.SetAttr, guard *time.Time) (*vfs.Attr, error) {
	switch err := f.hitH("SetAttr", h); err {
	case nil:
	case errLie:
		return f.FS.GetAttr(ctx, h)
	default:
		return nil, err
	}
	return f.FS.SetAttr(ctx, h, s, guard)
}

func (f *faulty) Lookup(ctx context.Context, dir vfs.Handle, name string) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Lookup", name); err != nil {
		return nil, nil, err
	}
	h, a, err := f.FS.Lookup(ctx, dir, name)
	return f.entry(h, a, err, name)
}

func (f *faulty) Readlink(ctx context.Context, h vfs.Handle) (string, error) {
	t, err := f.FS.Readlink(ctx, h)
	switch ierr := f.hitH("Readlink", h); ierr {
	case nil:
		return t, err
	case errLie:
		return t + ".lie", err
	default:
		return "", ierr
	}
}

func (f *faulty) Read(ctx context.Context, h vfs.Handle, p []byte, off uint64) (int, bool, error) {
	n, eof, err := f.FS.Read(ctx, h, p, off)
	switch ierr := f.hitH("Read", h); ierr {
	case nil:
		return n, eof, err
	case errLie:
		if n == 0 {
			return 0, true, nil
		}
		p[0] ^= 0xff
		return n, eof, err
	default:
		return 0, false, ierr
	}
}

func (f *faulty) Write(ctx context.Context, h vfs.Handle, p []byte, off uint64, how vfs.Stability) (int, vfs.Stability, error) {
	if err := f.hitH("Write", h); err != nil {
		return 0, 0, err
	}
	return f.FS.Write(ctx, h, p, off, how)
}

func (f *faulty) Create(ctx context.Context, dir vfs.Handle, name string, mode vfs.CreateMode, s *vfs.SetAttr, verf [8]byte) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Create", name); err != nil {
		return nil, nil, err
	}
	h, a, err := f.FS.Create(ctx, dir, name, mode, s, verf)
	return f.entry(h, a, err, name)
}

func (f *faulty) Mkdir(ctx context.Context, dir vfs.Handle, name string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Mkdir", name); err != nil {
		return nil, nil, err
	}
	h, a, err := f.FS.Mkdir(ctx, dir, name, s)
	return f.entry(h, a, err, name)
}

func (f *faulty) Symlink(ctx context.Context, dir vfs.Handle, name, target string, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	if err := f.hit("Symlink", name); err != nil {
		return nil, nil, err
	}
	h, a, err := f.FS.Symlink(ctx, dir, name, target, s)
	return f.entry(h, a, err, name)
}

func (f *faulty) Mknod(ctx context.Context, dir vfs.Handle, name string, t vfs.Type, major, minor uint32, s *vfs.SetAttr) (vfs.Handle, *vfs.Attr, error) {
	switch err := f.hit("Mknod", name); err {
	case nil:
	case errLie:
		h, a, err := f.FS.Create(ctx, dir, name, vfs.Guarded, s, [8]byte{})
		return f.entry(h, a, err, name)
	default:
		return nil, nil, err
	}
	h, a, err := f.FS.Mknod(ctx, dir, name, t, major, minor, s)
	return f.entry(h, a, err, name)
}

func (f *faulty) Link(ctx context.Context, h vfs.Handle, dir vfs.Handle, name string) error {
	if err := f.hit("Link", name); err != nil {
		return err
	}
	return f.FS.Link(ctx, h, dir, name)
}

func (f *faulty) Remove(ctx context.Context, dir vfs.Handle, name string) error {
	if err := f.hit("Remove", name); err != nil {
		return err
	}
	return f.FS.Remove(ctx, dir, name)
}

func (f *faulty) Rmdir(ctx context.Context, dir vfs.Handle, name string) error {
	if err := f.hit("Rmdir", name); err != nil {
		return err
	}
	return f.FS.Rmdir(ctx, dir, name)
}

func (f *faulty) Rename(ctx context.Context, fromDir vfs.Handle, fromName string, toDir vfs.Handle, toName string) error {
	switch err := f.hit("Rename", fromName); err {
	case nil:
	case errLie:
		return nil
	default:
		return err
	}
	return f.FS.Rename(ctx, fromDir, fromName, toDir, toName)
}

func (f *faulty) ReadDir(ctx context.Context, dir vfs.Handle, cookie uint64, verf [8]byte, max int) ([]vfs.DirEntry, [8]byte, bool, error) {
	switch err := f.hitH("ReadDir", dir); err {
	case nil:
	case errLie:
		return nil, verf, true, nil
	case errBare:
		es, v, eof, err := f.FS.ReadDir(ctx, dir, cookie, verf, max)
		for i := range es {
			es[i].Handle, es[i].Attr = nil, nil
		}
		return es, v, eof, err
	default:
		return nil, [8]byte{}, false, err
	}
	es, v, eof, err := f.FS.ReadDir(ctx, dir, cookie, verf, max)
	for _, e := range es {
		f.learn(e.Handle, e.Name)
	}
	return es, v, eof, err
}

func (f *faulty) StatFS(ctx context.Context, h vfs.Handle) (*vfs.StatFS, error) {
	switch err := f.hit("StatFS", "*"); err {
	case nil:
	case errLie:
		return &vfs.StatFS{}, nil
	default:
		return nil, err
	}
	return f.FS.StatFS(ctx, h)
}

func (f *faulty) GetXattr(ctx context.Context, h vfs.Handle, name string) ([]byte, error) {
	if err := f.hitH("GetXattr", h); err != nil {
		return nil, err
	}
	return f.FS.GetXattr(ctx, h, name)
}

func (f *faulty) SetXattr(ctx context.Context, h vfs.Handle, name string, value []byte, create, replace bool) error {
	if err := f.hitH("SetXattr", h); err != nil {
		return err
	}
	return f.FS.SetXattr(ctx, h, name, value, create, replace)
}

func (f *faulty) ListXattrs(ctx context.Context, h vfs.Handle) ([]string, error) {
	if err := f.hitH("ListXattrs", h); err != nil {
		return nil, err
	}
	return f.FS.ListXattrs(ctx, h)
}

func (f *faulty) Allocate(ctx context.Context, h vfs.Handle, off, length uint64) error {
	switch err := f.hitH("Allocate", h); err {
	case nil:
	case errLie:
		return nil
	default:
		return err
	}
	return f.FS.Allocate(ctx, h, off, length)
}

func (f *faulty) Deallocate(ctx context.Context, h vfs.Handle, off, length uint64) error {
	switch err := f.hitH("Deallocate", h); err {
	case nil:
	case errLie:
		return nil
	default:
		return err
	}
	return f.FS.Deallocate(ctx, h, off, length)
}

func (f *faulty) Seek(ctx context.Context, h vfs.Handle, off uint64, hole bool) (uint64, error) {
	n, err := f.FS.Seek(ctx, h, off, hole)
	switch ierr := f.hitH("Seek", h); ierr {
	case nil:
		return n, err
	case errLie:
		return 1 << 20, err
	case errEmpty:
		f.mu.Lock()
		defer f.mu.Unlock()
		f.empty[string(h)] = true
		return n, err
	default:
		return 0, ierr
	}
}

func (f *faulty) Copy(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) (uint64, error) {
	switch err := f.hitH("Copy", dst); err {
	case nil:
	case errLie:
		return count, nil
	default:
		return 0, err
	}
	return f.FS.Copy(ctx, src, srcOff, dst, dstOff, count)
}

func (f *faulty) Clone(ctx context.Context, src vfs.Handle, srcOff uint64, dst vfs.Handle, dstOff, count uint64) error {
	if err := f.hitH("Clone", dst); err != nil {
		return err
	}
	return f.FS.Clone(ctx, src, srcOff, dst, dstOff, count)
}

// serveRPC serves an RPC server of its own on a loopback port.
func serveRPC(t *testing.T, register func(*rpc.Server)) string {
	t.Helper()
	s := rpc.NewServer()
	register(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l) // ends with ErrClosed at cleanup
	}()
	t.Cleanup(func() {
		_ = s.Close()
		<-done
	})
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// portmap serves a port mapper knowing only the given programs.
func portmap(t *testing.T, progs map[[2]uint32]string) string {
	t.Helper()
	return serveRPC(t, func(s *rpc.Server) {
		reg := &rpcbind.Registry{}
		reg.Register(s)
		for pv, port := range progs {
			p, _ := strconv.Atoi(port)
			reg.Add(rpcbind.Rpcb{RProg: pv[0], RVers: pv[1], RNetid: "tcp", RAddr: "127.0.0.1." + strconv.Itoa(p>>8) + "." + strconv.Itoa(p&0xff)})
		}
	})
}

// fakeNLM serves an NLM that answers LOCK with lock, TEST with test when
// test is set, and grants UNLOCK.
func fakeNLM(t *testing.T, lock nlm.Nlm4Stats, test *nlm.Nlm4Stats) string {
	t.Helper()
	procs := map[uint32]rpc.Procedure{
		nlm.NLM_NM_LOCK: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return &nlm.Nlm4Res{Stat: nlm.Nlm4Stat{Stat: lock}}, nil
		},
		nlm.NLM_UNLOCK: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return &nlm.Nlm4Res{Stat: nlm.Nlm4Stat{Stat: nlm.NLM4_GRANTED}}, nil
		},
	}
	if test != nil {
		procs[nlm.NLM_TEST] = func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
			return &nlm.Nlm4Testres{TestStat: nlm.Nlm4Testrply{Stat: *test}}, nil
		}
	}
	return serveRPC(t, func(s *rpc.Server) { s.Register(nlm.NLM_PROG, nlm.NLM4_VERS, procs) })
}
