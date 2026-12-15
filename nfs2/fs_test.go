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

package nfs2_test

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/nfs2"
)

// TestFS runs the path-level API through a tree, over TCP and UDP.
func TestFS(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(network, func(t *testing.T) {
				o := tg.opts(network, rootAuth)
				o.Concurrency = 3
				f := mountAs(t, tg, o)
				if f.Root() == (nfs2.Fhandle{}) {
					t.Fatal("no root handle")
				}
				top := network
				data := bytes.Repeat([]byte("0123456789abcdef"), 4096+7) // nine READs and WRITEs
				if err := f.MkdirAll(bg, top+"/a/b", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := f.MkdirAll(bg, top+"/a/b", 0o755); err != nil {
					t.Fatalf("MkdirAll again: %v", err)
				}
				if err := f.WriteFile(bg, top+"/a/b/f", data, 0o640); err != nil {
					t.Fatal(err)
				}
				got, err := f.ReadFile(bg, top+"/a/b/f")
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("ReadFile: %d bytes, %v", len(got), err)
				}
				fi, err := f.Stat(bg, top+"/a/b/f")
				if err != nil || fi.Name() != "f" || fi.Size() != int64(len(data)) || fi.Mode() != 0o640 || fi.IsDir() ||
					fi.ModTime().IsZero() || fi.Sys().(*nfs2.Fattr).Type != nfs2.NFREG {
					t.Fatalf("Stat: %+v %v", fi, err)
				}
				if err := f.Symlink(bg, "b/f", top+"/a/l"); err != nil {
					t.Fatal(err)
				}
				if err := f.Symlink(bg, "/"+top+"/a", top+"/abs"); err != nil {
					t.Fatal(err)
				}
				if target, err := f.Readlink(bg, top+"/a/l"); err != nil || target != "b/f" {
					t.Fatalf("Readlink %q %v", target, err)
				}
				if fi, err := f.Lstat(bg, top+"/a/l"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
					t.Fatalf("Lstat %v %v", fi, err)
				}
				// Links are followed, relative to their directory or, when
				// absolute, to the export root.
				for _, p := range []string{top + "/a/l", top + "/abs/b/f", top + "/a/b/../l", top + "/abs/../a/./b/f"} {
					if fi, err := f.Stat(bg, p); err != nil || fi.Size() != int64(len(data)) {
						t.Errorf("Stat %s: %v %v", p, fi, err)
					}
				}
				if fi, err := f.Stat(bg, top+"/a/b/.."); err != nil || !fi.IsDir() {
					t.Errorf("Stat ..: %v %v", fi, err)
				}
				if h, err := f.Lookup(bg, top+"/a/l"); err != nil || h == f.Root() {
					t.Errorf("Lookup %x %v", h, err)
				}
				if err := f.Link(bg, top+"/a/b/f", top+"/a/hard"); err != nil {
					t.Fatal(err)
				}
				if fi, _ := f.Stat(bg, top+"/a/hard"); fi == nil || fi.Attr.Nlink != 2 {
					t.Errorf("hard link %+v", fi)
				}
				if err := f.Rename(bg, top+"/a/hard", top+"/a/b/moved"); err != nil {
					t.Fatal(err)
				}
				if err := f.Chmod(bg, top+"/a/b/moved", 0o600|fs.ModeSetgid|fs.ModeSetuid|fs.ModeSticky); err != nil {
					t.Fatal(err)
				}
				if tg.name == "memfs" {
					if err := f.Chown(bg, top+"/a/b/moved", otherUID, -1); err != nil {
						t.Fatal(err)
					}
					if err := f.Chown(bg, top+"/a/b/moved", -1, otherGID); err != nil {
						t.Fatal(err)
					}
				}
				mtime := time.Unix(1500000000, 123456000)
				if err := f.Chtimes(bg, top+"/a/b/moved", time.Time{}, mtime); err != nil {
					t.Fatal(err)
				}
				if err := f.Chtimes(bg, top+"/a/b/moved", mtime, time.Time{}); err != nil {
					t.Fatal(err)
				}
				fi, err = f.Stat(bg, top+"/a/b/moved")
				if err != nil || !fi.ModTime().Equal(mtime) || !fi.Attr.Atime.Time().Equal(mtime) || fi.Mode().Perm() != 0o600 {
					t.Errorf("after chmod/chtimes: %+v %v", fi, err)
				}
				if tg.name == "memfs" && (fi.Attr.Uid != otherUID || fi.Attr.Gid != otherGID ||
					fi.Mode()&(fs.ModeSetgid|fs.ModeSetuid|fs.ModeSticky) != fs.ModeSetgid|fs.ModeSetuid|fs.ModeSticky) {
					t.Errorf("after chown: %+v", fi.Attr)
				}
				if err := f.Truncate(bg, top+"/a/b/moved", 10); err != nil {
					t.Fatal(err)
				}
				if fi, _ := f.Stat(bg, top+"/a/b/f"); fi == nil || fi.Size() != 10 {
					t.Errorf("truncate through a hard link: %+v", fi)
				}
				for _, size := range []int64{-1, 1 << 32} {
					if err := f.Truncate(bg, top+"/a/b/f", size); err == nil {
						t.Errorf("Truncate %d: no error", size)
					}
				}
				entries, err := f.ReadDir(bg, top+"/a")
				if err != nil || len(entries) != 2 {
					t.Fatalf("ReadDir: %v %v", entries, err)
				}
				for _, e := range entries {
					info, err := e.Info()
					if err != nil || e.Fileid == 0 || info.Name() != e.Name() || e.IsDir() != (e.Name() == "b") ||
						(e.Name() == "l") != (e.Type() == fs.ModeSymlink) {
						t.Errorf("entry %s: %v %v", e.Name(), info, err)
					}
				}
				if s, err := f.FsStat(bg); err != nil || s.Tsize != nfs2.NFS_MAXDATA || s.Bsize == 0 {
					t.Errorf("FsStat %+v %v", s, err)
				}
				if err := f.Remove(bg, top+"/a/b"); err == nil {
					t.Error("Remove of a non-empty directory succeeded")
				}
				if err := f.RemoveAll(bg, top); err != nil {
					t.Fatal(err)
				}
				if err := f.RemoveAll(bg, top); err != nil {
					t.Fatalf("RemoveAll of nothing: %v", err)
				}
			})
		}
	})
}

// TestFSErrors checks the errors of the path-level API.
func TestFSErrors(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		f := mountAs(t, tg, tg.opts("tcp", rootAuth))
		if err := f.WriteFile(bg, "file", []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(bg, "loop", "loop"); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(bg, "nowhere", "dangling"); err != nil {
			t.Fatal(err)
		}
		if err := f.Mkdir(bg, "dir", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := f.WriteFile(bg, "dir/in", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		mknod := func(m fs.FileMode) func() error {
			return func() error { return f.Mknod(bg, "node", m, 1, 2) }
		}
		for _, c := range []struct {
			name string
			fn   func() error
			want error
		}{
			{"stat missing", func() error { _, err := f.Stat(bg, "missing"); return err }, fs.ErrNotExist},
			{"lstat missing", func() error { _, err := f.Lstat(bg, "missing/x"); return err }, fs.ErrNotExist},
			{"symlink loop", func() error { _, err := f.Stat(bg, "loop"); return err }, fs.ErrInvalid},
			{"dangling", func() error { _, err := f.Stat(bg, "dangling"); return err }, fs.ErrNotExist},
			{"lookup missing", func() error { _, err := f.Lookup(bg, "missing"); return err }, fs.ErrNotExist},
			{"mkdir exists", func() error { return f.Mkdir(bg, "dir", 0o755) }, fs.ErrExist},
			{"mkdir root", func() error { return f.Mkdir(bg, "/", 0o755) }, fs.ErrInvalid},
			{"mkdir under file", func() error { return f.Mkdir(bg, "file/x", 0o755) }, syscall.ENOTDIR},
			{"mkdir missing parent", func() error { return f.Mkdir(bg, "missing/x", 0o755) }, fs.ErrNotExist},
			{"mkdirall over file", func() error { return f.MkdirAll(bg, "file/x", 0o755) }, syscall.ENOTDIR},
			{"mkdirall through dangling", func() error { return f.MkdirAll(bg, "dangling/x", 0o755) }, fs.ErrNotExist},
			{"mkdirall through loop", func() error { return f.MkdirAll(bg, "loop/x", 0o755) }, fs.ErrInvalid},
			{"remove missing", func() error { return f.Remove(bg, "missing") }, fs.ErrNotExist},
			{"remove missing parent", func() error { return f.Remove(bg, "missing/x") }, fs.ErrNotExist},
			{"remove non-empty", func() error { return f.Remove(bg, "dir") }, syscall.ENOTEMPTY},
			{"removeall loop", func() error { return f.RemoveAll(bg, "loop/x") }, fs.ErrInvalid},
			{"rename missing", func() error { return f.Rename(bg, "missing", "x") }, fs.ErrNotExist},
			{"rename from missing dir", func() error { return f.Rename(bg, "missing/x", "x") }, fs.ErrNotExist},
			{"rename to missing dir", func() error { return f.Rename(bg, "file", "missing/x") }, fs.ErrNotExist},
			{"symlink missing dir", func() error { return f.Symlink(bg, "x", "missing/x") }, fs.ErrNotExist},
			{"readlink missing", func() error { _, err := f.Readlink(bg, "missing"); return err }, fs.ErrNotExist},
			{"readlink file", func() error { _, err := f.Readlink(bg, "file"); return err }, fs.ErrInvalid},
			{"link missing", func() error { return f.Link(bg, "missing", "x") }, fs.ErrNotExist},
			{"link to missing dir", func() error { return f.Link(bg, "file", "missing/x") }, fs.ErrNotExist},
			{"link exists", func() error { return f.Link(bg, "file", "dir") }, fs.ErrExist},
			{"mknod missing dir", func() error { return f.Mknod(bg, "missing/x", fs.ModeNamedPipe, 0, 0) }, fs.ErrNotExist},
			{"mknod regular", mknod(0o644), fs.ErrInvalid},
			{"chmod missing", func() error { return f.Chmod(bg, "missing", 0o644) }, fs.ErrNotExist},
			{"truncate dir", func() error { return f.Truncate(bg, "dir", 0) }, syscall.EISDIR},
			{"readdir missing", func() error { _, err := f.ReadDir(bg, "missing"); return err }, fs.ErrNotExist},
			{"readdir file", func() error { _, err := f.ReadDir(bg, "file"); return err }, syscall.ENOTDIR},
			{"open missing", func() error { _, err := f.Open(bg, "missing"); return err }, fs.ErrNotExist},
			{"open dir for writing", func() error { _, err := f.OpenFile(bg, "dir", os.O_RDWR, 0); return err }, syscall.EISDIR},
			{"create exclusive", func() error { _, err := f.OpenFile(bg, "file", os.O_CREATE|os.O_EXCL, 0o644); return err }, fs.ErrExist},
			{"create in missing dir", func() error { _, err := f.Create(bg, "missing/x"); return err }, fs.ErrNotExist},
			{"truncate open dir", func() error { _, err := f.OpenFile(bg, "dir", os.O_TRUNC, 0); return err }, nil},
			{"readfile missing", func() error { _, err := f.ReadFile(bg, "missing"); return err }, fs.ErrNotExist},
			{"writefile dir", func() error { return f.WriteFile(bg, "dir", nil, 0o644) }, syscall.EISDIR},
		} {
			t.Run(c.name, func(t *testing.T) {
				err := c.fn()
				switch {
				case c.want == nil && err != nil:
					t.Errorf("%v", err)
				case c.want != nil && !errors.Is(err, c.want):
					t.Errorf("%v, want %v", err, c.want)
				}
			})
		}
	})
}

// TestMknod creates special files with CREATE's type bits.
func TestMknod(t *testing.T) {
	tg := local(t, &export.Table{})
	tg.sandbox(t)
	f := mountAs(t, tg, tg.opts("tcp", rootAuth))
	for _, c := range []struct {
		name string
		mode fs.FileMode
	}{
		{"fifo", fs.ModeNamedPipe | 0o600},
		{"socket", fs.ModeSocket | 0o600},
		{"char", fs.ModeDevice | fs.ModeCharDevice | 0o600},
		{"block", fs.ModeDevice | 0o600},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := f.Mknod(bg, c.name, c.mode, 300, 70000); err != nil {
				t.Fatal(err)
			}
			fi, err := f.Lstat(bg, c.name)
			if err != nil || fi.Mode() != c.mode {
				t.Fatalf("%v %v, want %v", fi.Mode(), err, c.mode)
			}
			if c.mode&fs.ModeDevice != 0 && fi.Attr.Rdev == 0xffffffff {
				t.Errorf("rdev %x", fi.Attr.Rdev)
			}
		})
	}
}

// TestFile drives an open file.
func TestFile(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		f := mountAs(t, tg, tg.opts("tcp", rootAuth))
		file, err := f.Create(bg, "f")
		if err != nil {
			t.Fatal(err)
		}
		if file.Name() != "f" || len(file.Handle()) != nfs2.NFS_FHSIZE {
			t.Errorf("name %q handle %x", file.Name(), file.Handle())
		}
		if _, err := file.Write([]byte("hello, ")); err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("world")); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			off    int64
			whence int
			want   int64
			ok     bool
		}{
			{0, io.SeekStart, 0, true},
			{7, io.SeekCurrent, 7, true},
			{-5, io.SeekEnd, 7, true},
			{-1, io.SeekStart, 0, false},
			{0, 42, 0, false},
		} {
			got, err := file.Seek(c.off, c.whence)
			if (err == nil) != c.ok || c.ok && got != c.want {
				t.Errorf("Seek(%d, %d) = %d, %v", c.off, c.whence, got, err)
			}
		}
		buf := make([]byte, 100)
		if n, err := file.Read(buf); err != nil || string(buf[:n]) != "world" {
			t.Errorf("Read %q %v", buf[:n], err)
		}
		if n, err := file.Read(buf); n != 0 || err != io.EOF {
			t.Errorf("Read at EOF: %d %v", n, err)
		}
		if n, err := file.Read(nil); n != 0 || err != nil {
			t.Errorf("Read nothing: %d %v", n, err)
		}
		if n, err := file.ReadAt(buf[:5], 0); n != 5 || err != nil || string(buf[:5]) != "hello" {
			t.Errorf("ReadAt %q %v", buf[:n], err)
		}
		for _, c := range []struct {
			name string
			fn   func() error
			want error
		}{
			{"read before 0", func() error { _, err := file.ReadAt(buf, -1); return err }, fs.ErrInvalid},
			{"read past 4 GiB", func() error { _, err := file.ReadAt(buf, 1<<32); return err }, io.EOF},
			{"write before 0", func() error { _, err := file.WriteAt(buf, -1); return err }, fs.ErrInvalid},
			{"write past 4 GiB", func() error { _, err := file.WriteAt(buf, 1<<32-50); return err }, syscall.EFBIG},
			{"truncate negative", func() error { return file.Truncate(-1) }, fs.ErrInvalid},
		} {
			if err := c.fn(); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", c.name, err, c.want)
			}
		}
		if err := file.Truncate(5); err != nil {
			t.Fatal(err)
		}
		if fi, err := file.Stat(); err != nil || fi.Size() != 5 || fi.Name() != "f" {
			t.Errorf("Stat %v %v", fi, err)
		}
		if err := file.Sync(); err != nil {
			t.Error(err)
		}
		if err := file.Close(); err != nil {
			t.Error(err)
		}
		if err := file.Close(); !errors.Is(err, fs.ErrClosed) {
			t.Errorf("second Close: %v", err)
		}

		app, err := f.OpenFile(bg, "f", os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := app.Write([]byte("!")); err != nil {
			t.Fatal(err)
		}
		if got, err := f.ReadFile(bg, "f"); err != nil || string(got) != "hello!" {
			t.Errorf("after append %q %v", got, err)
		}
		if tr, err := f.OpenFile(bg, "f", os.O_RDWR|os.O_TRUNC, 0); err != nil {
			t.Error(err)
		} else if fi, _ := tr.Stat(); fi == nil || fi.Size() != 0 {
			t.Errorf("O_TRUNC: %v", fi)
		}
		if _, err := f.OpenFile(bg, "new", os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600); err != nil {
			t.Error(err)
		}

		if err := f.Mkdir(bg, "d", 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			if err := f.WriteFile(bg, "d/"+strconv.Itoa(i), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d, err := f.Open(bg, "d")
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for {
			es, err := d.ReadDir(2)
			for _, e := range es {
				names = append(names, e.Name())
			}
			if err == io.EOF {
				break
			}
			if err != nil || len(es) == 0 {
				t.Fatalf("ReadDir(2): %v %v", es, err)
			}
		}
		if es, err := d.ReadDir(-1); len(names) != 5 || len(es) != 0 || err != nil {
			t.Errorf("ReadDir: %v then %v %v", names, es, err)
		}
		d2, _ := f.Open(bg, "d")
		if es, err := d2.ReadDir(0); len(es) != 5 || err != nil {
			t.Errorf("ReadDir(0): %v %v", es, err)
		}
		if err := f.RemoveAll(bg, "d"); err != nil {
			t.Fatal(err)
		}
		if es, err := d2.ReadDir(0); len(es) != 0 || err != nil {
			t.Errorf("ReadDir after the end: %v %v", es, err)
		}
		d3, _ := f.Open(bg, "f")
		if _, err := d3.ReadDir(0); !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("ReadDir of a file: %v", err)
		}
		if _, err := d.Seek(0, io.SeekEnd); !errors.Is(err, syscall.ESTALE) {
			t.Errorf("Seek end of removed: %v", err)
		}
		if _, err := d.Stat(); !errors.Is(err, syscall.ESTALE) {
			t.Errorf("Stat of removed: %v", err)
		}
	})
}

// TestReadDirPages lists directories over many READDIR replies: memfs
// cookies pass as they are, osfs's 62-bit hashes as their top bits.
func TestReadDirPages(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		f := mountAs(t, tg, tg.opts("udp", rootAuth))
		want := map[string]bool{}
		for i := range 700 {
			name := "entry-with-a-long-enough-name-" + strconv.Itoa(i)
			want[name] = true
			if err := f.WriteFile(bg, name, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		entries, err := f.ReadDir(bg, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !want[e.Name()] {
				t.Errorf("unexpected or repeated %q", e.Name())
			}
			delete(want, e.Name())
		}
		if len(want) != 0 {
			t.Errorf("missing %d entries", len(want))
		}
	})
}

// TestIOFS checks the io/fs view.
func TestIOFS(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		f := mountAs(t, tg, tg.opts("tcp", rootAuth))
		if err := f.MkdirAll(bg, "x/y", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := f.WriteFile(bg, "x/y/z", []byte("zzz"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(bg, "y/z", "x/l"); err != nil {
			t.Fatal(err)
		}
		fsys := f.IOFS(bg)
		if err := fstest.TestFS(fsys, "x/y/z", "x/l"); err != nil {
			t.Fatal(err)
		}
		if l, err := fs.ReadLink(fsys, "x/l"); err != nil || l != "y/z" {
			t.Errorf("ReadLink %q %v", l, err)
		}
		if fi, err := fs.Lstat(fsys, "x/l"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			t.Errorf("Lstat %v %v", fi, err)
		}
		if _, err := fs.ReadDir(fsys, "missing"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("ReadDir missing: %v", err)
		}
		for _, fn := range []func(string) error{
			func(p string) error { _, err := fsys.Open(p); return err },
			func(p string) error { _, err := fs.Stat(fsys, p); return err },
			func(p string) error { _, err := fs.ReadFile(fsys, p); return err },
			func(p string) error { _, err := fs.ReadDir(fsys, p); return err },
			func(p string) error { _, err := fs.ReadLink(fsys, p); return err },
			func(p string) error { _, err := fs.Lstat(fsys, p); return err },
		} {
			if err := fn("/x"); !errors.Is(err, fs.ErrInvalid) {
				t.Errorf("invalid path: %v", err)
			}
		}
	})
}
