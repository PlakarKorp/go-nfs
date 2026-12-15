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
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-nfs/nfs4"
)

// errSkip marks a feature the server or the protocol version lacks.
var errSkip = errors.New("not available")

type check struct {
	name string
	run  func(ctx context.Context, dir string) error
}

// selftest runs every feature in a directory of its own under dir and
// reports each; it fails if one misbehaves.
func (c *conn) selftest(ctx context.Context, w io.Writer, dir string) error {
	box := path.Join(dir, fmt.Sprintf("nfsclient-selftest-%d", os.Getpid()))
	if err := c.MkdirAll(ctx, box, 0o755); err != nil {
		return err
	}
	fmt.Fprintf(w, "NFS %s, testing in %s\n", c.version(), box)
	failed := 0
	for _, ck := range c.checks() {
		err := ck.run(ctx, box)
		switch {
		case err == nil:
			fmt.Fprintf(w, "PASS %s\n", ck.name)
		case errors.Is(err, errSkip), errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, errors.ErrUnsupported):
			fmt.Fprintf(w, "SKIP %s: %v\n", ck.name, err)
		default:
			failed++
			fmt.Fprintf(w, "FAIL %s: %v\n", ck.name, err)
		}
	}
	if err := c.RemoveAll(ctx, box); err != nil {
		failed++
		fmt.Fprintf(w, "FAIL cleanup: %v\n", err)
	}
	if failed > 0 {
		return fmt.Errorf("%d checks failed", failed)
	}
	return nil
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return b
}

func expect(what string, got, want any) error {
	if fmt.Sprint(got) != fmt.Sprint(want) {
		return fmt.Errorf("%s: got %v, want %v", what, got, want)
	}
	return nil
}

func (c *conn) checks() []check {
	ck := []check{
		{"directories", func(ctx context.Context, d string) error {
			if err := c.MkdirAll(ctx, path.Join(d, "a/b/c"), 0o755); err != nil {
				return err
			}
			if err := c.Mkdir(ctx, path.Join(d, "a"), 0o755); !errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("mkdir of an existing directory: %v", err)
			}
			if err := c.Remove(ctx, path.Join(d, "a")); !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) {
				return fmt.Errorf("remove of a non-empty directory: %v", err)
			}
			return c.RemoveAll(ctx, path.Join(d, "a"))
		}},
		{"small file", func(ctx context.Context, d string) error {
			p := path.Join(d, "small")
			if err := c.WriteFile(ctx, p, []byte("hello, nfs\n"), 0o644); err != nil {
				return err
			}
			b, err := c.ReadFile(ctx, p)
			if err != nil {
				return err
			}
			return expect("content", string(b), "hello, nfs\n")
		}},
		{"large parallel I/O", func(ctx context.Context, d string) error {
			p, data := path.Join(d, "large"), random(9<<20+123)
			if err := c.WriteFile(ctx, p, data, 0o644); err != nil {
				return err
			}
			b, err := c.ReadFile(ctx, p)
			if err != nil {
				return err
			}
			if !bytes.Equal(b, data) {
				return errors.New("content differs")
			}
			return nil
		}},
		{"append, seek, partial read", func(ctx context.Context, d string) error {
			p := path.Join(d, "append")
			if err := c.WriteFile(ctx, p, []byte("0123"), 0o644); err != nil {
				return err
			}
			f, err := c.openFile(ctx, p, os.O_RDWR|os.O_APPEND, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			if _, err := f.Write([]byte("4567")); err != nil {
				return err
			}
			_, _ = f.Seek(2, io.SeekStart) // fails only on a negative offset
			b := make([]byte, 4)
			if _, err := io.ReadFull(f, b); err != nil {
				return err
			}
			return expect("read at 2", string(b), "2345")
		}},
		{"exclusive create", func(ctx context.Context, d string) error {
			p := path.Join(d, "excl")
			f, err := c.openFile(ctx, p, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if err == nil {
				err = f.Close()
			}
			if err != nil {
				return err
			}
			if _, err := c.openFile(ctx, p, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); !errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("second exclusive create: %v", err)
			}
			return nil
		}},
		{"truncate and holes", func(ctx context.Context, d string) error {
			p := path.Join(d, "trunc")
			if err := c.WriteFile(ctx, p, []byte("abcdef"), 0o644); err != nil {
				return err
			}
			if err := c.Truncate(ctx, p, 3); err != nil {
				return err
			}
			if err := c.Truncate(ctx, p, 8); err != nil {
				return err
			}
			b, err := c.ReadFile(ctx, p)
			if err != nil {
				return err
			}
			return expect("content", fmt.Sprintf("%q", b), fmt.Sprintf("%q", "abc\x00\x00\x00\x00\x00"))
		}},
		{"attributes", func(ctx context.Context, d string) error {
			p := path.Join(d, "attrs")
			if err := c.WriteFile(ctx, p, nil, 0o644); err != nil {
				return err
			}
			if err := c.Chmod(ctx, p, 0o640); err != nil {
				return err
			}
			mt := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
			if err := c.Chtimes(ctx, p, mt, mt); err != nil {
				return err
			}
			// Under Kerberos servers want name@domain owners, which
			// this command has no mapping for.
			if c.o.sec == "sys" {
				if err := c.Chown(ctx, p, os.Getuid(), -1); err != nil {
					return err
				}
			}
			fi, err := c.stat(ctx, p, true)
			if err != nil {
				return err
			}
			if err := expect("mode", fi.Mode().Perm(), fs.FileMode(0o640)); err != nil {
				return err
			}
			return expect("mtime", fi.ModTime().UTC(), mt)
		}},
		{"links", func(ctx context.Context, d string) error {
			p := path.Join(d, "target")
			if err := c.WriteFile(ctx, p, []byte("t"), 0o644); err != nil {
				return err
			}
			if err := c.Symlink(ctx, "target", path.Join(d, "sym")); err != nil {
				return err
			}
			if t, err := c.Readlink(ctx, path.Join(d, "sym")); err != nil || t != "target" {
				return fmt.Errorf("readlink: %q %v", t, err)
			}
			if fi, err := c.stat(ctx, path.Join(d, "sym"), false); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				return fmt.Errorf("lstat of a symlink: %v %v", fi, err)
			}
			if b, err := c.ReadFile(ctx, path.Join(d, "sym")); err != nil || string(b) != "t" {
				return fmt.Errorf("read through a symlink: %q %v", b, err)
			}
			if err := c.Link(ctx, p, path.Join(d, "hard")); err != nil {
				return err
			}
			b, err := c.ReadFile(ctx, path.Join(d, "hard"))
			if err != nil {
				return err
			}
			return expect("hard link content", string(b), "t")
		}},
		{"rename", func(ctx context.Context, d string) error {
			if err := c.MkdirAll(ctx, path.Join(d, "r1"), 0o755); err != nil {
				return err
			}
			if err := c.WriteFile(ctx, path.Join(d, "r1/x"), []byte("x"), 0o644); err != nil {
				return err
			}
			if err := c.WriteFile(ctx, path.Join(d, "y"), []byte("y"), 0o644); err != nil {
				return err
			}
			if err := c.Rename(ctx, path.Join(d, "r1/x"), path.Join(d, "y")); err != nil {
				return err
			}
			if _, err := c.stat(ctx, path.Join(d, "r1/x"), false); !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("old name still there: %v", err)
			}
			b, err := c.ReadFile(ctx, path.Join(d, "y"))
			if err != nil {
				return err
			}
			return expect("replaced content", string(b), "x")
		}},
		{"special files", func(ctx context.Context, d string) error {
			if err := c.Mknod(ctx, path.Join(d, "fifo"), fs.ModeNamedPipe|0o644, 0, 0); err != nil {
				if errors.Is(err, fs.ErrPermission) {
					return fmt.Errorf("%w: %v", errSkip, err)
				}
				return err
			}
			fi, err := c.stat(ctx, path.Join(d, "fifo"), false)
			if err != nil {
				return err
			}
			return expect("type", fi.Mode().Type(), fs.ModeNamedPipe)
		}},
		{"large directory", func(ctx context.Context, d string) error {
			dd := path.Join(d, "many")
			if err := c.Mkdir(ctx, dd, 0o755); err != nil {
				return err
			}
			var want []string
			for i := range 600 {
				n := fmt.Sprintf("entry-with-a-longish-name-%04d", i)
				want = append(want, n)
				if err := c.WriteFile(ctx, path.Join(dd, n), nil, 0o644); err != nil {
					return err
				}
			}
			es, err := c.readDir(ctx, dd)
			if err != nil {
				return err
			}
			var got []string
			for _, e := range es {
				got = append(got, e.Name())
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				return fmt.Errorf("listed %d entries, want %d", len(got), len(want))
			}
			return nil
		}},
		{"io/fs walk", func(ctx context.Context, d string) error {
			n := 0
			err := fs.WalkDir(c.IOFS(ctx), strings.TrimPrefix(d, "/"), func(_ string, _ fs.DirEntry, err error) error {
				n++
				return err
			})
			if err == nil && n < 2 {
				err = fmt.Errorf("walked %d entries", n)
			}
			return err
		}},
		{"file system statistics", func(ctx context.Context, d string) error {
			total, free, _, _, err := c.df(ctx)
			if err == nil && (total == 0 || free > total) {
				err = fmt.Errorf("total %d free %d", total, free)
			}
			return err
		}},
		{"byte-range locks", func(ctx context.Context, d string) error {
			p := path.Join(d, "lockme")
			if err := c.WriteFile(ctx, p, []byte("data"), 0o644); err != nil {
				return err
			}
			f, err := c.openFile(ctx, p, os.O_RDWR, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			unlock, conflict, err := c.lock(ctx, f, 0, 100, true)
			if err != nil {
				return err
			}
			if !conflict {
				_ = unlock() // the missing conflict is the failure
				return errors.New("another owner could take the lock")
			}
			return unlock()
		}},
	}
	return append(ck, c.v4checks()...)
}

// v4checks are the NFSv4.2 features: xattrs, space management, sparse
// files and server-side copy.
func (c *conn) v4checks() []check {
	need42 := func(fn func(ctx context.Context, d string) error) func(ctx context.Context, d string) error {
		return func(ctx context.Context, d string) error {
			if c.v4 == nil || c.v4.Client.Minor() < 2 {
				return fmt.Errorf("%w: needs NFSv4.2", errSkip)
			}
			return fn(ctx, d)
		}
	}
	open := func(ctx context.Context, p string, data []byte) (*nfs4.File, error) {
		if err := c.WriteFile(ctx, p, data, 0o644); err != nil {
			return nil, err
		}
		return c.v4.OpenFile(ctx, p, os.O_RDWR, 0)
	}
	return []check{
		{"extended attributes", need42(func(ctx context.Context, d string) error {
			p := path.Join(d, "xattr")
			if err := c.WriteFile(ctx, p, nil, 0o644); err != nil {
				return err
			}
			if err := c.v4.SetXattr(ctx, p, "user.color", []byte("blue"), nfs4.XattrCreate); err != nil {
				return err
			}
			if err := c.v4.SetXattr(ctx, p, "user.color", []byte("red"), nfs4.XattrCreate); !errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("create of an existing xattr: %v", err)
			}
			v, err := c.v4.GetXattr(ctx, p, "user.color")
			if err != nil || string(v) != "blue" {
				return fmt.Errorf("get: %q %v", v, err)
			}
			names, err := c.v4.ListXattrs(ctx, p)
			if err != nil || !slices.Contains(names, "user.color") {
				return fmt.Errorf("list: %v %v", names, err)
			}
			return c.v4.RemoveXattr(ctx, p, "user.color")
		})},
		{"allocate, punch, seek data and holes", need42(func(ctx context.Context, d string) error {
			f, err := open(ctx, path.Join(d, "sparse"), random(1<<20))
			if err != nil {
				return err
			}
			defer f.Close()
			if err := f.Allocate(1<<20, 1<<20); err != nil {
				return err
			}
			if fi, err := f.Stat(); err != nil || fi.Size() != 2<<20 {
				return fmt.Errorf("size after allocate: %v %v", fi, err)
			}
			if err := f.Deallocate(256<<10, 256<<10); err != nil {
				return err
			}
			b := make([]byte, 16)
			if _, err := f.ReadAt(b, 300<<10); err != nil || !bytes.Equal(b, make([]byte, 16)) {
				return fmt.Errorf("punched range reads %x %v", b, err)
			}
			hole, err := f.SeekHole(0)
			if err != nil {
				return err
			}
			data, err := f.SeekData(hole)
			if err != nil {
				return err
			}
			if hole > 256<<10 || data < hole {
				return fmt.Errorf("hole at %d, data again at %d", hole, data)
			}
			segs, _, err := f.ReadPlus(0, 1<<20)
			if err != nil {
				return err
			}
			if len(segs) == 0 {
				return errors.New("READ_PLUS returned nothing")
			}
			return nil
		})},
		{"server-side copy", need42(func(ctx context.Context, d string) error {
			data := random(3 << 20)
			src, err := open(ctx, path.Join(d, "copysrc"), data)
			if err != nil {
				return err
			}
			defer src.Close()
			dst, err := open(ctx, path.Join(d, "copydst"), nil)
			if err != nil {
				return err
			}
			defer dst.Close()
			n, err := c.v4.CopyRange(ctx, src, 0, dst, 0, int64(len(data)))
			if err != nil {
				return err
			}
			b, err := c.ReadFile(ctx, path.Join(d, "copydst"))
			if err != nil || n != int64(len(data)) || !bytes.Equal(b, data) {
				return fmt.Errorf("copied %d, content equal %v, %v", n, bytes.Equal(b, data), err)
			}
			return nil
		})},
		{"clone", need42(func(ctx context.Context, d string) error {
			src, err := open(ctx, path.Join(d, "clonesrc"), random(64<<10))
			if err != nil {
				return err
			}
			defer src.Close()
			dst, err := open(ctx, path.Join(d, "clonedst"), nil)
			if err != nil {
				return err
			}
			defer dst.Close()
			return c.v4.Clone(ctx, src, 0, dst, 0, 64<<10)
		})},
	}
}
