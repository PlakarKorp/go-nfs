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
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/PlakarKorp/go-nfs/nfs2"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/nlm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpcbind"
)

// common is what the NFSv2, NFSv3 and NFSv4 file systems share.
type common interface {
	Mkdir(ctx context.Context, name string, perm fs.FileMode) error
	MkdirAll(ctx context.Context, name string, perm fs.FileMode) error
	Remove(ctx context.Context, name string) error
	RemoveAll(ctx context.Context, name string) error
	Rename(ctx context.Context, oldname, newname string) error
	Symlink(ctx context.Context, oldname, newname string) error
	Readlink(ctx context.Context, name string) (string, error)
	Link(ctx context.Context, oldname, newname string) error
	Mknod(ctx context.Context, name string, mode fs.FileMode, major, minor uint32) error
	Chmod(ctx context.Context, name string, mode fs.FileMode) error
	Chown(ctx context.Context, name string, uid, gid int) error
	Chtimes(ctx context.Context, name string, atime, mtime time.Time) error
	Truncate(ctx context.Context, name string, size int64) error
	ReadFile(ctx context.Context, name string) ([]byte, error)
	WriteFile(ctx context.Context, name string, data []byte, perm fs.FileMode) error
	IOFS(ctx context.Context) fs.FS
}

// file is what the NFSv2, NFSv3 and NFSv4 open files share.
type file interface {
	io.ReadWriteSeeker
	io.ReaderAt
	io.WriterAt
	Stat() (fs.FileInfo, error)
	Truncate(size int64) error
	Sync() error
	Close() error
	Handle() []byte
}

// conn is a mounted export, of either version.
type conn struct {
	common
	v2   *nfs2.FS
	v3   *nfs3.FS
	v4   *nfs4.FS
	host string
	o    *options
	nrpc *rpc.Client
}

func connect(ctx context.Context, host, export string, o *options) (*conn, error) {
	c := &conn{host: host, o: o}
	tc, err := tlsConfig(o)
	if err != nil {
		return nil, err
	}
	network := "tcp"
	if o.udp {
		network = "udp"
	}
	if o.vers == "2" {
		if tc != nil {
			return nil, fmt.Errorf("tls over NFSv2: %w", errUsage)
		}
		a, err := auth(host, nfs2.NFS_PROGRAM, nfs2.NFS_V2, o)
		if err != nil {
			return nil, err
		}
		c.v2, err = nfs2.Mount(ctx, host, export, &nfs2.Options{Network: network, Auth: a, NFSPort: o.port, MountPort: o.mport, RpcbindPort: o.rpcbind})
		if err != nil {
			return nil, err
		}
		c.common = c.v2
		return c, nil
	}
	if o.vers == "3" {
		a, err := auth(host, nfs3.NFS_PROGRAM, nfs3.NFS_V3, o)
		if err != nil {
			return nil, err
		}
		c.v3, err = nfs3.Mount(ctx, host, export, &nfs3.Options{Network: network, Auth: a, NFSPort: o.port, MountPort: o.mport, RpcbindPort: o.rpcbind, TLS: tc})
		if err != nil {
			return nil, err
		}
		c.common = c.v3
		return c, nil
	}
	minor, ok := map[string]uint32{"4": 0, "4.0": nfs4.MinorV40, "4.1": 1, "4.2": 2}[o.vers]
	if !ok {
		return nil, fmt.Errorf("version %q: %w", o.vers, errUsage)
	}
	a, err := auth(host, nfs4.NFS4_PROGRAM, nfs4.NFS_V4, o)
	if err != nil {
		return nil, err
	}
	c.v4, err = nfs4.Mount(ctx, host, export, &nfs4.Options{Minor: minor, Port: o.port, Auth: a, TLS: tc})
	if err != nil {
		return nil, err
	}
	c.common = c.v4
	return c, nil
}

func (c *conn) close(ctx context.Context) error {
	if c.nrpc != nil {
		_ = c.nrpc.Close() // locks are released already
	}
	if c.v2 != nil {
		return c.v2.Close(ctx)
	}
	if c.v3 != nil {
		return c.v3.Close(ctx)
	}
	return c.v4.Close(ctx)
}

// version names the protocol in use.
func (c *conn) version() string {
	if c.v2 != nil {
		return "2"
	}
	if c.v3 != nil {
		return "3"
	}
	return fmt.Sprintf("4.%d", c.v4.Client.Minor())
}

func (c *conn) stat(ctx context.Context, name string, follow bool) (fs.FileInfo, error) {
	if c.v2 != nil {
		if follow {
			return nilInfo(c.v2.Stat(ctx, name))
		}
		return nilInfo(c.v2.Lstat(ctx, name))
	}
	if c.v3 != nil {
		if follow {
			return nilInfo(c.v3.Stat(ctx, name))
		}
		return nilInfo(c.v3.Lstat(ctx, name))
	}
	if follow {
		return nilInfo(c.v4.Stat(ctx, name))
	}
	return nilInfo(c.v4.Lstat(ctx, name))
}

// nilInfo keeps a nil *FileInfo from becoming a non-nil fs.FileInfo.
func nilInfo[T fs.FileInfo](fi T, err error) (fs.FileInfo, error) {
	if err != nil {
		return nil, err
	}
	return fi, nil
}

func (c *conn) readDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	if c.v2 != nil {
		es, err := c.v2.ReadDir(ctx, name)
		for _, e := range es {
			out = append(out, e)
		}
		return out, err
	}
	if c.v3 != nil {
		es, err := c.v3.ReadDir(ctx, name)
		for _, e := range es {
			out = append(out, e)
		}
		return out, err
	}
	es, err := c.v4.ReadDir(ctx, name)
	for _, e := range es {
		out = append(out, e)
	}
	return out, err
}

func (c *conn) openFile(ctx context.Context, name string, flag int, perm fs.FileMode) (file, error) {
	if c.v2 != nil {
		f, err := c.v2.OpenFile(ctx, name, flag, perm)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	if c.v3 != nil {
		f, err := c.v3.OpenFile(ctx, name, flag, perm)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	f, err := c.v4.OpenFile(ctx, name, flag, perm)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (c *conn) df(ctx context.Context) (total, free, files, freeFiles uint64, err error) {
	if c.v2 != nil {
		s, err := c.v2.FsStat(ctx)
		if err != nil {
			return 0, 0, 0, 0, err
		}
		b := uint64(s.Bsize)
		return uint64(s.Blocks) * b, uint64(s.Bavail) * b, 0, 0, nil // v2 counts no files
	}
	if c.v3 != nil {
		s, err := c.v3.FsStat(ctx)
		if err != nil {
			return 0, 0, 0, 0, err
		}
		return uint64(s.Tbytes), uint64(s.Abytes), uint64(s.Tfiles), uint64(s.Afiles), nil
	}
	s, err := c.v4.FsStat(ctx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return s.TotalBytes, s.AvailBytes, s.TotalFiles, s.AvailFiles, nil
}

// lockManager dials the NLM of an NFSv3 mount, for close to hang up.
func (c *conn) lockManager(ctx context.Context) (*nlm.Client, error) {
	pm, err := rpc.Dial(ctx, "tcp", net.JoinHostPort(c.host, strconv.Itoa(c.o.rpcbind)), nil)
	if err != nil {
		return nil, err
	}
	port, err := (&rpcbind.Client{C: pm}).GetPort(ctx, nlm.NLM_PROG, nlm.NLM4_VERS, rpcbind.IPPROTO_TCP)
	_ = pm.Close() // only the answer matters
	if err != nil {
		return nil, fmt.Errorf("nlm port: %w", err)
	}
	c.nrpc, err = rpc.Dial(ctx, "tcp", net.JoinHostPort(c.host, strconv.Itoa(int(port))), &rpc.DialOptions{Auth: nfs3.DefaultAuth()})
	if err != nil {
		return nil, err
	}
	h, _ := os.Hostname()
	return &nlm.Client{C: c.nrpc, Name: h}, nil
}

// lock takes a lock, then reports whether another owner could take a
// conflicting one; v3 goes through NLM, v4 through the file's state.
func (c *conn) lock(ctx context.Context, f file, off, n int64, write bool) (unlock func() error, conflict bool, err error) {
	if c.v2 != nil {
		return nil, false, fmt.Errorf("locks over NFSv2: %w", errSkip)
	}
	if c.v4 != nil {
		f4 := f.(*nfs4.File)
		if err := f4.Lock(ctx, off, n, write, false); err != nil {
			return nil, false, err
		}
		return func() error { return f4.Unlock(ctx, off, n) }, true, nil
	}
	m, err := c.lockManager(ctx)
	if err != nil {
		return nil, false, err
	}
	l := &nlm.Lock{FH: f.Handle(), Owner: []byte("nfsclient"), Svid: int32(os.Getpid()), Offset: uint64(off), Length: uint64(n), Exclusive: write}
	if err := m.Lock(ctx, l, &nlm.LockOptions{Unmonitored: true}); err != nil {
		return nil, false, err
	}
	other := *l
	other.Svid++
	h, err := m.Test(ctx, &other)
	if err != nil {
		_ = m.Unlock(ctx, l) // the test error is the one reported
		return nil, false, err
	}
	return func() error { return m.Unlock(ctx, l) }, h != nil, nil
}
