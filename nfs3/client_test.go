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

package nfs3_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PlakarKorp/go-nfs/nfs3"
)

// TestFS runs the path-level API through a tree.
func TestFS(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		ctx := context.Background()
		for _, o := range []struct {
			name string
			opts *nfs3.Options
		}{
			{"default", tg.opts(rootAuth)},
			{"small unstable", &nfs3.Options{Auth: rootAuth, NFSPort: tg.nfsPort, MountPort: tg.mountPort,
				ReadSize: 4096, WriteSize: 8192, Concurrency: 3, Unstable: true}},
			{"udp", &nfs3.Options{Auth: rootAuth, NFSPort: tg.nfsPort, MountPort: tg.mountPort, Network: "udp"}},
		} {
			t.Run(o.name, func(t *testing.T) {
				f := mountAs(t, tg, o.opts)
				if len(f.Root()) == 0 || f.Info().Rtmax == 0 {
					t.Fatalf("root %x info %+v", f.Root(), f.Info())
				}
				top := o.name
				data := bytes.Repeat([]byte("0123456789abcdef"), 4096*3+7)
				if o.name == "default" {
					data = bytes.Repeat(data, 6) // several 1 MiB WRITEs
				}
				if err := f.MkdirAll(ctx, top+"/a/b", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := f.MkdirAll(ctx, top+"/a/b", 0o755); err != nil {
					t.Fatalf("MkdirAll again: %v", err)
				}
				if err := f.WriteFile(ctx, top+"/a/b/f", data, 0o640); err != nil {
					t.Fatal(err)
				}
				got, err := f.ReadFile(ctx, top+"/a/b/f")
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("ReadFile: %d bytes, %v", len(got), err)
				}
				fi, err := f.Stat(ctx, top+"/a/b/f")
				if err != nil || fi.Name() != "f" || fi.Size() != int64(len(data)) || fi.Mode() != 0o640 || fi.IsDir() ||
					fi.ModTime().IsZero() || fi.Sys().(*nfs3.Fattr3).Type != nfs3.NF3REG {
					t.Fatalf("Stat: %+v %v", fi, err)
				}
				if err := f.Symlink(ctx, "b/f", top+"/a/l"); err != nil {
					t.Fatal(err)
				}
				if err := f.Symlink(ctx, "/"+top+"/a", top+"/abs"); err != nil {
					t.Fatal(err)
				}
				if target, err := f.Readlink(ctx, top+"/a/l"); err != nil || target != "b/f" {
					t.Fatalf("Readlink %q %v", target, err)
				}
				if fi, err := f.Lstat(ctx, top+"/a/l"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
					t.Fatalf("Lstat %v %v", fi, err)
				}
				// Links are followed, relative to their directory or, when
				// absolute, to the export root.
				for _, p := range []string{top + "/a/l", top + "/abs/b/f", top + "/a/b/../l", top + "/abs/../a/./b/f"} {
					if fi, err := f.Stat(ctx, p); err != nil || fi.Size() != int64(len(data)) {
						t.Errorf("Stat %s: %v %v", p, fi, err)
					}
				}
				if fi, err := f.Stat(ctx, top+"/a/b/.."); err != nil || !fi.IsDir() {
					t.Errorf("Stat ..: %v %v", fi, err)
				}
				if h, err := f.Lookup(ctx, top+"/a/l"); err != nil || len(h) == 0 {
					t.Errorf("Lookup %x %v", h, err)
				}
				if err := f.Link(ctx, top+"/a/b/f", top+"/a/hard"); err != nil {
					t.Fatal(err)
				}
				if fi, _ := f.Stat(ctx, top+"/a/hard"); fi == nil || fi.Attr.Nlink != 2 {
					t.Errorf("hard link %+v", fi)
				}
				if err := f.Rename(ctx, top+"/a/hard", top+"/a/b/moved"); err != nil {
					t.Fatal(err)
				}
				if err := f.Chmod(ctx, top+"/a/b/moved", 0o600|fs.ModeSetgid); err != nil {
					t.Fatal(err)
				}
				if err := f.Chown(ctx, top+"/a/b/moved", otherUID, -1); err != nil {
					t.Fatal(err)
				}
				if err := f.Chown(ctx, top+"/a/b/moved", -1, otherGID); err != nil {
					t.Fatal(err)
				}
				mtime := time.Unix(1500000000, 0)
				if err := f.Chtimes(ctx, top+"/a/b/moved", time.Time{}, mtime); err != nil {
					t.Fatal(err)
				}
				if err := f.Chtimes(ctx, top+"/a/b/moved", mtime, time.Time{}); err != nil {
					t.Fatal(err)
				}
				if err := f.Truncate(ctx, top+"/a/b/moved", 10); err != nil {
					t.Fatal(err)
				}
				fi, err = f.Stat(ctx, top+"/a/b/moved")
				// Root's chown keeps setgid (Linux drops it on files
				// without group execute only for others).
				if err != nil || fi.Size() != 10 || fi.Attr.Uid != otherUID || fi.Attr.Gid != otherGID || fi.Mode().Perm() != 0o600 {
					t.Errorf("changed file %+v %v", fi, err)
				}
				if err := f.Mknod(ctx, top+"/fifo", fs.ModeNamedPipe|0o644, 0, 0); err != nil {
					t.Fatal(err)
				}
				entries, err := f.ReadDir(ctx, top)
				if err != nil {
					t.Fatal(err)
				}
				kinds := map[string]fs.FileMode{}
				for _, e := range entries {
					kinds[e.Name()] = e.Type()
					if i, err := e.Info(); err != nil || i.Name() != e.Name() {
						t.Errorf("Info %s: %v %v", e.Name(), i, err)
					}
				}
				if len(kinds) != 3 || kinds["a"] != fs.ModeDir || kinds["abs"] != fs.ModeSymlink || kinds["fifo"] != fs.ModeNamedPipe {
					t.Errorf("ReadDir %v", kinds)
				}
				if st, err := f.FsStat(ctx); err != nil || st.Tbytes == 0 {
					t.Errorf("FsStat %+v %v", st, err)
				}
				if err := f.Remove(ctx, top+"/a/b/moved"); err != nil {
					t.Error(err)
				}
				if err := f.Remove(ctx, top+"/a/b/f"); err != nil {
					t.Error(err)
				}
				// Remove takes empty directories too.
				if err := f.Remove(ctx, top+"/a/b"); err != nil {
					t.Error(err)
				}
				if err := f.RemoveAll(ctx, top); err != nil {
					t.Fatal(err)
				}
				if err := f.RemoveAll(ctx, top); err != nil {
					t.Errorf("RemoveAll missing: %v", err)
				}
				if _, err := f.Stat(ctx, top); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("Stat removed: %v", err)
				}
			})
		}
	})
}

// TestFSErrors checks the errors of the path-level API, as io/fs errors.
func TestFSErrors(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		ctx := context.Background()
		f := mountAs(t, tg, tg.opts(rootAuth))
		if err := f.WriteFile(ctx, "file", []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := f.Mkdir(ctx, "dir", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(ctx, "loop", "loop"); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(ctx, "nowhere", "dangling"); err != nil {
			t.Fatal(err)
		}
		other := mountAs(t, tg, tg.opts(as(otherUID, otherGID)))
		if err := f.Mkdir(ctx, "closed", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := f.WriteFile(ctx, "closed/f", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := f.WriteFile(ctx, "dir/f", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			name string
			err  error
			want error
		}{
			{"stat missing", second(f.Stat(ctx, "nope")), fs.ErrNotExist},
			{"stat below a file", second(f.Stat(ctx, "file/x")), syscall.ENOTDIR},
			{"symlink loop", second(f.Stat(ctx, "loop")), syscall.EINVAL},
			{"lstat missing", second(f.Lstat(ctx, "nope/x")), fs.ErrNotExist},
			{"lookup missing", second(f.Lookup(ctx, "nope")), fs.ErrNotExist},
			{"mkdir existing", f.Mkdir(ctx, "dir", 0o755), fs.ErrExist},
			{"mkdir root", f.Mkdir(ctx, "/", 0o755), fs.ErrInvalid},
			{"mkdir below a file", f.Mkdir(ctx, "file/x", 0o755), syscall.ENOTDIR},
			{"mkdir below missing", f.Mkdir(ctx, "nope/x", 0o755), fs.ErrNotExist},
			{"mkdirall below a file", f.MkdirAll(ctx, "file/x", 0o755), syscall.ENOTDIR},
			{"mkdirall through a dangling link", f.MkdirAll(ctx, "dangling/x", 0o755), fs.ErrNotExist},
			{"mkdirall without permission", other.MkdirAll(ctx, "closed/x", 0o755), fs.ErrPermission},
			{"remove missing", f.Remove(ctx, "nope"), fs.ErrNotExist},
			{"remove below missing", f.Remove(ctx, "nope/x"), fs.ErrNotExist},
			{"remove without permission", other.Remove(ctx, "closed/f"), fs.ErrPermission},
			{"removeall without permission", other.RemoveAll(ctx, "closed"), fs.ErrPermission},
			{"removeall below a file", f.RemoveAll(ctx, "file/x"), syscall.ENOTDIR},
			{"removeall a protected file", other.RemoveAll(ctx, "dir"), fs.ErrPermission},
			{"create without permission", second(other.OpenFile(ctx, "dir/new", os.O_RDWR|os.O_CREATE, 0o644)), fs.ErrPermission},
			{"writefile below missing", f.WriteFile(ctx, "nope/x", nil, 0o644), fs.ErrNotExist},
			{"rename missing", f.Rename(ctx, "nope", "x"), fs.ErrNotExist},
			{"rename from missing dir", f.Rename(ctx, "nope/x", "x"), fs.ErrNotExist},
			{"rename to missing dir", f.Rename(ctx, "file", "nope/x"), fs.ErrNotExist},
			{"symlink existing", f.Symlink(ctx, "x", "file"), fs.ErrExist},
			{"readlink file", second(f.Readlink(ctx, "file")), fs.ErrInvalid},
			{"readlink missing", second(f.Readlink(ctx, "nope")), fs.ErrNotExist},
			{"link missing", f.Link(ctx, "nope", "x"), fs.ErrNotExist},
			{"link to missing dir", f.Link(ctx, "file", "nope/x"), fs.ErrNotExist},
			{"link existing", f.Link(ctx, "file", "dir"), fs.ErrExist},
			{"mknod regular", f.Mknod(ctx, "x", 0o644, 0, 0), syscall.EIO},
			{"mknod below missing", f.Mknod(ctx, "nope/x", fs.ModeNamedPipe, 0, 0), fs.ErrNotExist},
			{"mknod device by another", other.Mknod(ctx, "dev", fs.ModeDevice|fs.ModeCharDevice, 1, 3), syscall.EPERM},
			{"chmod missing", f.Chmod(ctx, "nope", 0o644), fs.ErrNotExist},
			{"chown by another", other.Chown(ctx, "file", otherUID, otherGID), syscall.EPERM},
			{"truncate negative", f.Truncate(ctx, "file", -1), fs.ErrInvalid},
			{"truncate directory", f.Truncate(ctx, "dir", 0), syscall.EISDIR},
			{"readdir file", second(f.ReadDir(ctx, "file")), syscall.ENOTDIR},
			{"readdir missing", second(f.ReadDir(ctx, "nope")), fs.ErrNotExist},
			{"readdir unreadable", second(other.ReadDir(ctx, "closed")), fs.ErrPermission},
		}
		for _, tt := range tests {
			var pe *fs.PathError
			if !errors.Is(tt.err, tt.want) || !errors.As(tt.err, &pe) {
				t.Errorf("%s: %v, want %v", tt.name, tt.err, tt.want)
			}
		}
		// Every device type and the ones MKNOD has no type for.
		for _, mode := range []fs.FileMode{fs.ModeSocket, fs.ModeDevice, fs.ModeDevice | fs.ModeCharDevice} {
			if err := f.Mknod(ctx, "dev"+mode.String(), mode|0o600, 1, 3); err != nil {
				t.Errorf("mknod %v: %v", mode, err)
			}
			fi, err := f.Lstat(ctx, "dev"+mode.String())
			if err != nil || fi.Mode().Type() != mode {
				t.Errorf("mknod %v: %v %v", mode, fi, err)
			}
		}
		if err := f.Mknod(ctx, "x", fs.ModeIrregular, 0, 0); !errors.Is(err, syscall.EIO) {
			t.Errorf("mknod irregular: %v", err)
		}
	})
}

func second[T any](_ T, err error) error { return err }

// TestFileIO exercises File: offsets, seeking, appending, truncating,
// exclusive creation and directory reading.
func TestFileIO(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		ctx := context.Background()
		f := mountAs(t, tg, &nfs3.Options{Auth: rootAuth, NFSPort: tg.nfsPort, MountPort: tg.mountPort, ReadSize: 4096, WriteSize: 4096})
		file, err := f.Create(ctx, "f")
		if err != nil {
			t.Fatal(err)
		}
		if file.Name() != "f" || len(file.Handle()) == 0 {
			t.Errorf("name %q handle %x", file.Name(), file.Handle())
		}
		data := bytes.Repeat([]byte("abcdefgh"), 2000)
		if n, err := file.Write(data); err != nil || n != len(data) {
			t.Fatalf("Write %d %v", n, err)
		}
		if n, err := file.WriteAt([]byte("XY"), 4); err != nil || n != 2 {
			t.Fatalf("WriteAt %d %v", n, err)
		}
		seeks := []struct {
			off    int64
			whence int
			want   int64
		}{
			{0, io.SeekStart, 0},
			{10, io.SeekCurrent, 10},
			{-6, io.SeekEnd, int64(len(data)) - 6},
		}
		for _, s := range seeks {
			if got, err := file.Seek(s.off, s.whence); err != nil || got != s.want {
				t.Errorf("Seek %d %d: %d %v", s.off, s.whence, got, err)
			}
		}
		for _, s := range []struct {
			off    int64
			whence int
		}{{-1, io.SeekStart}, {0, 7}} {
			if _, err := file.Seek(s.off, s.whence); !errors.Is(err, fs.ErrInvalid) {
				t.Errorf("Seek %d %d: %v", s.off, s.whence, err)
			}
		}
		buf := make([]byte, 10)
		if n, err := file.Read(buf); err != nil || string(buf[:n]) != "cdefgh" {
			t.Errorf("Read at end %q %v", buf[:n], err)
		}
		if n, err := file.Read(buf); err != io.EOF || n != 0 {
			t.Errorf("Read past end %d %v", n, err)
		}
		if n, err := file.Read(nil); err != nil || n != 0 {
			t.Errorf("Read nothing %d %v", n, err)
		}
		big := make([]byte, len(data)+100)
		if n, err := file.ReadAt(big, 0); err != io.EOF || n != len(data) || string(big[:8]) != "abcdXYgh" {
			t.Errorf("ReadAt to the end %d %v %q", n, err, big[:8])
		}
		if n, err := file.ReadAt(big[:4096], 4096); err != nil || n != 4096 {
			t.Errorf("ReadAt a chunk %d %v", n, err)
		}
		if _, err := file.ReadAt(buf, -1); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("ReadAt negative: %v", err)
		}
		if _, err := file.WriteAt(buf, -1); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("WriteAt negative: %v", err)
		}
		if err := file.Truncate(-1); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("Truncate negative: %v", err)
		}
		if err := file.Truncate(8); err != nil {
			t.Fatal(err)
		}
		if fi, err := file.Stat(); err != nil || fi.Size() != 8 || fi.Name() != "f" {
			t.Errorf("Stat %v %v", fi, err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); !errors.Is(err, fs.ErrClosed) {
			t.Errorf("second Close: %v", err)
		}

		// O_APPEND writes at the end, whatever was written meanwhile.
		app, err := f.OpenFile(ctx, "f", os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.WriteFile(ctx, "f", []byte("0123456789"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := app.Write([]byte("++")); err != nil {
			t.Fatal(err)
		}
		app.Close()
		if got, err := f.ReadFile(ctx, "f"); err != nil || string(got) != "0123456789++" {
			t.Errorf("appended %q %v", got, err)
		}
		app, err = f.OpenFile(ctx, "f", os.O_RDWR|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if off, _ := app.Seek(0, io.SeekCurrent); off != 12 {
			t.Errorf("append offset %d", off)
		}
		app.Close()

		// O_EXCL creates once, with the mode asked for.
		excl, err := f.OpenFile(ctx, "excl", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o604)
		if err != nil {
			t.Fatal(err)
		}
		excl.Close()
		if fi, err := f.Stat(ctx, "excl"); err != nil || fi.Mode() != 0o604 {
			t.Errorf("exclusive %v %v", fi, err)
		}
		if _, err := f.OpenFile(ctx, "excl", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o604); !errors.Is(err, fs.ErrExist) {
			t.Errorf("exclusive again: %v", err)
		}
		opens := []struct {
			name string
			flag int
			want error
		}{
			{"missing", os.O_RDONLY, fs.ErrNotExist},
			{"nope/x", os.O_RDWR | os.O_CREATE, fs.ErrNotExist},
			{".", os.O_RDWR, syscall.EISDIR},
		}
		for _, o := range opens {
			if _, err := f.OpenFile(ctx, o.name, o.flag, 0o644); !errors.Is(err, o.want) {
				t.Errorf("open %s: %v, want %v", o.name, err, o.want)
			}
		}

		// A directory reads in pieces, then EOF.
		for _, n := range []string{"d/a", "d/b", "d/c"} {
			if err := f.MkdirAll(ctx, n, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		dir, err := f.Open(ctx, "d")
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for {
			es, err := dir.ReadDir(2)
			if err == io.EOF {
				break
			}
			if err != nil || len(es) == 0 {
				t.Fatalf("ReadDir %v %v", es, err)
			}
			for _, e := range es {
				names = append(names, e.Name())
			}
		}
		if es, err := dir.ReadDir(0); err != nil || len(es) != 0 || len(names) != 3 {
			t.Errorf("ReadDir rest %v %v; read %v", es, err, names)
		}
		dir.Close()
		dir, _ = f.Open(ctx, "d")
		if es, err := dir.ReadDir(-1); err != nil || len(es) != 3 {
			t.Errorf("ReadDir all %v %v", es, err)
		}
		dir.Close()
	})
}

// TestExclusiveCreateTimes checks that a file created exclusively does not
// keep the verifier, which servers store in the times.
func TestExclusiveCreateTimes(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		ctx := context.Background()
		f := mountAs(t, tg, tg.opts(rootAuth))
		file, err := f.OpenFile(ctx, "excl", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		fi, err := f.Stat(ctx, "excl")
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(fi.ModTime()).Abs(); d > time.Hour || fi.Mode() != 0o640 {
			t.Errorf("mtime %v, mode %v", fi.ModTime(), fi.Mode())
		}
	})
}

// TestAt exercises the calls on a name in a directory handle, which
// keep working on that directory whatever happens to its path.
func TestAt(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		ctx := context.Background()
		f := mountAs(t, tg, tg.opts(rootAuth))
		dir, err := f.MkdirAt(ctx, f.Root(), "dir", 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.MkdirAt(ctx, f.Root(), "dir", 0o755); !errors.Is(err, fs.ErrExist) {
			t.Errorf("MkdirAt existing: %v", err)
		}

		file, err := f.OpenAt(ctx, dir, "f", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("content")); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(ctx, "f", "dir/l"); err != nil {
			t.Fatal(err)
		}

		// The directory moves and a symlink to another takes its name.
		if err := f.Rename(ctx, "dir", "moved"); err != nil {
			t.Fatal(err)
		}
		if err := f.Mkdir(ctx, "other", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := f.Symlink(ctx, "other", "dir"); err != nil {
			t.Fatal(err)
		}

		fi, err := f.LookupAt(ctx, dir, "f")
		if err != nil || fi.Name() != "f" || fi.Size() != int64(len("content")) {
			t.Errorf("LookupAt f: %v %v", fi, err)
		}
		if fi, err := f.LookupAt(ctx, dir, "l"); err != nil || fi.Mode().Type() != fs.ModeSymlink {
			t.Errorf("LookupAt l: %v %v", fi, err)
		}
		file, err = f.OpenAt(ctx, dir, "f", os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(file)
		if err != nil || string(got) != "content" {
			t.Errorf("read %q %v", got, err)
		}
		file.Close()
		file, err = f.OpenAt(ctx, dir, "f", os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			t.Fatal(err)
		}
		file.Close()
		if fi, err := f.Stat(ctx, "moved/f"); err != nil || fi.Size() != 0 {
			t.Errorf("truncated: %v %v", fi, err)
		}

		entries, err := f.ReadDirAt(ctx, dir)
		if err != nil || len(entries) != 2 {
			t.Errorf("ReadDirAt: %v %v", entries, err)
		}
		if entries, err := f.ReadDir(ctx, "other"); err != nil || len(entries) != 0 {
			t.Errorf("other: %v %v", entries, err)
		}

		tests := []struct {
			name string
			err  error
			want error
		}{
			{"lookupat missing", second(f.LookupAt(ctx, dir, "nope")), fs.ErrNotExist},
			{"mkdirat below a file", second(f.MkdirAt(ctx, fi.Handle, "x", 0o755)), syscall.ENOTDIR},
			{"openat a symlink", second(f.OpenAt(ctx, dir, "l", os.O_RDONLY, 0)), fs.ErrInvalid},
			{"openat missing", second(f.OpenAt(ctx, dir, "nope", os.O_RDONLY, 0)), fs.ErrNotExist},
			{"openat existing exclusively", second(f.OpenAt(ctx, dir, "f", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)), fs.ErrExist},
			{"readdirat a file", second(f.ReadDirAt(ctx, fi.Handle)), syscall.ENOTDIR},
		}
		for _, tt := range tests {
			var pe *fs.PathError
			if !errors.Is(tt.err, tt.want) || !errors.As(tt.err, &pe) {
				t.Errorf("%s: %v, want %v", tt.name, tt.err, tt.want)
			}
		}
	})
}

// TestIOFS checks the io/fs view with testing/fstest.
func TestIOFS(t *testing.T) {
	each(t, func(t *testing.T, tg target) {
		ctx := context.Background()
		f := mountAs(t, tg, tg.opts(rootAuth))
		for name, data := range map[string]string{"a": "alpha", "d/b": "beta", "d/e/c": "gamma"} {
			if err := f.MkdirAll(ctx, path.Dir(name), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := f.WriteFile(ctx, name, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Symlink(ctx, "d/b", "l"); err != nil {
			t.Fatal(err)
		}
		fsys := f.IOFS(ctx)
		if err := fstest.TestFS(fsys, "a", "d/b", "d/e/c", "l"); err != nil {
			t.Fatal(err)
		}
		if target, err := fs.ReadLink(fsys, "l"); err != nil || target != "d/b" {
			t.Errorf("ReadLink %q %v", target, err)
		}
		if fi, err := fs.Lstat(fsys, "l"); err != nil || fi.Mode().Type() != fs.ModeSymlink {
			t.Errorf("Lstat %v %v", fi, err)
		}
		for _, bad := range []error{
			second(fs.ReadLink(fsys, "/l")),
			second(fs.Lstat(fsys, "l/")),
			second(fsys.Open("/a")),
			second(fs.Stat(fsys, "../a")),
			second(fs.ReadFile(fsys, "a/")),
			second(fs.ReadDir(fsys, "/d")),
			second(fs.ReadDir(fsys, "nope")),
		} {
			if !errors.Is(bad, fs.ErrInvalid) && !errors.Is(bad, fs.ErrNotExist) {
				t.Errorf("invalid path: %v", bad)
			}
		}
	})
}
