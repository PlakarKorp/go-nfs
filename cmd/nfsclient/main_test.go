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
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/internal/tlstest"
	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs4"
	"github.com/PlakarKorp/go-nfs/nlm"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/server"
	"github.com/PlakarKorp/go-nfs/vfs"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// noLinks is a file system refusing hard links, for a check to fail.
type noLinks struct{ vfs.FS }

func (noLinks) Link(context.Context, vfs.Handle, vfs.Handle, string) error { return syscall.ENOSPC }

type lab struct {
	host        string
	port, pmap  string
	common      []string
	badPortmap  string
	unreachable string
}

func start(t *testing.T) *lab {
	t.Helper()
	tab := &export.Table{}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	for _, e := range []*export.Export{
		{Path: "/mem", FS: memfs.New(uid, gid), Squash: export.SquashNone},
		{Path: "/broken", FS: noLinks{memfs.New(uid, gid)}, Squash: export.SquashNone},
		{Path: "/local", FS: memfs.New(uid, gid), Clients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
	} {
		if err := tab.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	s, err := server.Start(server.Config{Exports: tab, Addr: "127.0.0.1:0", PortmapAddr: "127.0.0.1:0", UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	port := strconv.Itoa(s.Addr().(*net.TCPAddr).Port)
	pmap := strconv.Itoa(s.PortmapAddr().(*net.TCPAddr).Port)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close() // a port nothing listens on
	return &lab{host: "127.0.0.1", port: port, pmap: pmap, common: []string{"-port", port, "-rpcbind", pmap}, badPortmap: closed, unreachable: closed}
}

func (l *lab) run(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return out.String(), errb.String(), code
}

func (l *lab) must(t *testing.T, vers string, args ...string) string {
	t.Helper()
	a := append(append([]string{"-vers", vers}, l.common...), append([]string{l.host + ":/mem"}, args...)...)
	out, errs, code := l.run(t, a...)
	if code != 0 {
		t.Fatalf("%v: exit %d: %s%s", args, code, out, errs)
	}
	return out
}

func TestSelftest(t *testing.T) {
	l := start(t)
	for _, v := range []string{"2", "3", "4", "4.0", "4.1", "4.2"} {
		t.Run(v, func(t *testing.T) {
			out := l.must(t, v, "selftest", "/")
			if v == "2" {
				if strings.Contains(out, "FAIL") || !strings.Contains(out, "SKIP byte-range locks") {
					t.Fatal(out)
				}
				return
			}
			if strings.Contains(out, "FAIL") || !strings.Contains(out, "PASS byte-range locks") {
				t.Fatal(out)
			}
			if v == "3" && !strings.Contains(out, "SKIP clone") {
				t.Fatal(out)
			}
		})
	}
	// Small transfers only: macOS caps datagrams at 9216 bytes.
	t.Run("udp", func(t *testing.T) {
		udp := append([]string{"-vers", "3", "-udp"}, append(l.common, l.host+":/mem")...)
		if _, errs, code := l.run(t, append(udp, "mkdir", "u")...); code != 0 {
			t.Fatal(errs)
		}
		if out, errs, code := l.run(t, append(udp, "ls", "/")...); code != 0 || !strings.Contains(out, " u\n") {
			t.Fatalf("exit %d: %q %s", code, out, errs)
		}
	})
	t.Run("failure", func(t *testing.T) {
		for _, v := range []string{"3", "4.2"} {
			out, errs, code := l.run(t, append([]string{"-vers", v}, append(l.common, l.host+":/broken", "selftest")...)...)
			if code != 1 || !strings.Contains(out, "FAIL links") || !strings.Contains(errs, "checks failed") {
				t.Fatalf("exit %d: %s%s", code, out, errs)
			}
		}
	})
}

// faultLab serves a faulty file system as /f, with a port mapper.
func faultLab(t *testing.T, faults ...fault) (port, pmap string, ff *faulty) {
	t.Helper()
	tab := &export.Table{}
	ff = newFaulty(uint32(os.Getuid()), uint32(os.Getgid()), faults...)
	if err := tab.Add(&export.Export{Path: "/f", FS: ff, Squash: export.SquashNone}); err != nil {
		t.Fatal(err)
	}
	s, err := server.Start(server.Config{Exports: tab, Addr: "127.0.0.1:0", PortmapAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return strconv.Itoa(s.Addr().(*net.TCPAddr).Port), strconv.Itoa(s.PortmapAddr().(*net.TCPAddr).Port), ff
}

// TestSelftestFaults has the server misbehave in one way per case and
// expects selftest to blame the one check that saw it.
func TestSelftestFaults(t *testing.T) {
	eio, eacces := syscall.EIO, syscall.EACCES
	box := "nfsclient-selftest-" + strconv.Itoa(os.Getpid())
	granted, denied := nlm.NLM4_GRANTED, nlm.NLM4_DENIED
	tests := []struct {
		name   string
		vers   string
		faults []fault
		nlm    *[2]nlm.Nlm4Stats // LOCK and TEST answers of a fake NLM
		want   string
	}{
		{"mkdirall", "3", []fault{{"Mkdir", "a", 0, eio}}, nil, "FAIL directories"},
		{"mkdir existing", "3", []fault{{"Mkdir", "a", 1, eacces}}, nil, "FAIL directories: mkdir of an existing"},
		{"remove non-empty", "3", []fault{{"Rmdir", "a", 0, eacces}}, nil, "FAIL directories: remove of a non-empty"},
		{"small write", "3", []fault{{"Create", "small", 0, eio}}, nil, "FAIL small file"},
		{"small read", "3", []fault{{"Read", "small", 0, eio}}, nil, "FAIL small file"},
		{"small content", "3", []fault{{"Read", "small", 0, errLie}}, nil, "FAIL small file: content"},
		{"large write", "3", []fault{{"Create", "large", 0, eio}}, nil, "FAIL large parallel I/O"},
		{"large read", "3", []fault{{"Read", "large", 0, eio}}, nil, "FAIL large parallel I/O"},
		{"large content", "3", []fault{{"Read", "large", 0, errLie}}, nil, "FAIL large parallel I/O: content differs"},
		{"append create", "3", []fault{{"Create", "append", 0, eio}}, nil, "FAIL append, seek, partial read"},
		{"append open", "3", []fault{{"Lookup", "append", 1, eio}}, nil, "FAIL append, seek, partial read"},
		{"append write", "3", []fault{{"Write", "append", 1, eio}}, nil, "FAIL append, seek, partial read"},
		{"append read", "3", []fault{{"Read", "append", 0, eio}}, nil, "FAIL append, seek, partial read"},
		{"append content", "3", []fault{{"Read", "append", 0, errLie}}, nil, "FAIL append, seek, partial read: read at 2"},
		{"excl create", "3", []fault{{"Create", "excl", 0, eio}}, nil, "FAIL exclusive create"},
		{"excl twice", "3", []fault{{"Lookup", "excl", 1, eacces}}, nil, "FAIL exclusive create: second"},
		{"trunc write", "3", []fault{{"Create", "trunc", 0, eio}}, nil, "FAIL truncate and holes"},
		{"trunc shrink", "3", []fault{{"SetAttr", "trunc", 0, eio}}, nil, "FAIL truncate and holes"},
		{"trunc grow", "3", []fault{{"SetAttr", "trunc", 1, eio}}, nil, "FAIL truncate and holes"},
		{"trunc read", "3", []fault{{"Read", "trunc", 0, eio}}, nil, "FAIL truncate and holes"},
		{"trunc content", "3", []fault{{"Read", "trunc", 0, errLie}}, nil, "FAIL truncate and holes: content"},
		{"attrs create", "3", []fault{{"Create", "attrs", 0, eio}}, nil, "FAIL attributes"},
		{"chmod", "3", []fault{{"SetAttr", "attrs", 0, eio}}, nil, "FAIL attributes"},
		{"chtimes", "3", []fault{{"SetAttr", "attrs", 1, eio}}, nil, "FAIL attributes"},
		{"chown", "3", []fault{{"SetAttr", "attrs", 2, eio}}, nil, "FAIL attributes"},
		{"attrs stat", "3", []fault{{"Lookup", "attrs", 4, eio}}, nil, "FAIL attributes"},
		{"mode ignored", "3", []fault{{"SetAttr", "attrs", 0, errLie}}, nil, "FAIL attributes: mode"},
		{"mtime ignored", "3", []fault{{"SetAttr", "attrs", 1, errLie}}, nil, "FAIL attributes: mtime"},
		{"link target", "3", []fault{{"Create", "target", 0, eio}}, nil, "FAIL links"},
		{"symlink", "3", []fault{{"Symlink", "sym", 0, eio}}, nil, "FAIL links"},
		{"readlink", "3", []fault{{"Readlink", "sym", 0, eio}}, nil, "FAIL links: readlink"},
		{"readlink wrong", "3", []fault{{"Readlink", "sym", 0, errLie}}, nil, "FAIL links: readlink"},
		{"lstat", "3", []fault{{"Lookup", "sym", 1, eio}}, nil, "FAIL links: lstat"},
		{"read through", "3", []fault{{"Read", "target", 0, eio}}, nil, "FAIL links: read through"},
		{"hard link", "3", []fault{{"Link", "hard", 0, eio}}, nil, "FAIL links"},
		{"hard read", "3", []fault{{"Read", "hard", 0, eio}}, nil, "FAIL links"},
		{"hard content", "3", []fault{{"Read", "hard", 0, errLie}}, nil, "FAIL links: hard link content"},
		{"rename mkdir", "3", []fault{{"Mkdir", "r1", 0, eio}}, nil, "FAIL rename"},
		{"rename source", "3", []fault{{"Create", "x", 0, eio}}, nil, "FAIL rename"},
		{"rename target", "3", []fault{{"Create", "y", 0, eio}}, nil, "FAIL rename"},
		{"rename", "3", []fault{{"Rename", "x", 0, eio}}, nil, "FAIL rename"},
		{"rename ignored", "3", []fault{{"Rename", "x", 0, errLie}}, nil, "FAIL rename: old name"},
		{"renamed read", "3", []fault{{"Read", "y", 0, eio}}, nil, "FAIL rename"},
		{"renamed content", "3", []fault{{"Read", "y", 0, errLie}}, nil, "FAIL rename: replaced content"},
		{"mknod refused", "3", []fault{{"Mknod", "fifo", 0, syscall.EPERM}}, nil, "SKIP special files"},
		{"mknod", "3", []fault{{"Mknod", "fifo", 0, eio}}, nil, "FAIL special files"},
		{"mknod stat", "3", []fault{{"Lookup", "fifo", 0, eio}}, nil, "FAIL special files"},
		{"mknod type", "3", []fault{{"Mknod", "fifo", 0, errLie}}, nil, "FAIL special files: type"},
		{"many mkdir", "3", []fault{{"Mkdir", "many", 0, eio}}, nil, "FAIL large directory"},
		{"many create", "3", []fault{{"Create", "entry-with-a-longish-name-0000", 0, eio}}, nil, "FAIL large directory"},
		{"many list", "3", []fault{{"ReadDir", "many", 0, eio}}, nil, "FAIL large directory"},
		{"many lost", "3", []fault{{"ReadDir", "many", 0, errLie}}, nil, "FAIL large directory: listed 0"},
		{"walk", "3", []fault{{"ReadDir", box, 0, eio}}, nil, "FAIL io/fs walk"},
		{"walk empty", "3", []fault{{"ReadDir", box, 0, errLie}}, nil, "FAIL io/fs walk: walked 1"},
		{"statfs", "3", []fault{{"StatFS", "*", 0, eio}}, nil, "FAIL file system statistics"},
		{"statfs empty", "3", []fault{{"StatFS", "*", 0, errLie}}, nil, "FAIL file system statistics: total 0"},
		{"lock create", "3", []fault{{"Create", "lockme", 0, eio}}, nil, "FAIL byte-range locks"},
		{"lock open", "3", []fault{{"Lookup", "lockme", 1, eio}}, nil, "FAIL byte-range locks"},
		{"lock denied", "3", nil, &[2]nlm.Nlm4Stats{denied, granted}, "FAIL byte-range locks"},
		{"lock unshared", "3", nil, &[2]nlm.Nlm4Stats{granted, granted}, "FAIL byte-range locks: another owner"},
		{"cleanup", "3", []fault{{"Rmdir", box, 0, eio}}, nil, "FAIL cleanup"},
		{"xattr create", "4.2", []fault{{"Create", "xattr", 0, eio}}, nil, "FAIL extended attributes"},
		{"xattr set", "4.2", []fault{{"SetXattr", "xattr", 0, eio}}, nil, "FAIL extended attributes"},
		{"xattr exclusive", "4.2", []fault{{"SetXattr", "xattr", 1, eacces}}, nil, "FAIL extended attributes: create of an existing"},
		{"xattr get", "4.2", []fault{{"GetXattr", "xattr", 0, eio}}, nil, "FAIL extended attributes: get"},
		{"xattr list", "4.2", []fault{{"ListXattrs", "xattr", 0, eio}}, nil, "FAIL extended attributes: list"},
		{"sparse create", "4.2", []fault{{"Create", "sparse", 0, eio}}, nil, "FAIL allocate, punch"},
		{"sparse open", "4.2", []fault{{"Lookup", "sparse", 1, eio}}, nil, "FAIL allocate, punch"},
		{"allocate", "4.2", []fault{{"Allocate", "sparse", 0, eio}}, nil, "FAIL allocate, punch"},
		{"allocate ignored", "4.2", []fault{{"Allocate", "sparse", 0, errLie}}, nil, "FAIL allocate, punch, seek data and holes: size after allocate"},
		{"punch", "4.2", []fault{{"Deallocate", "sparse", 0, eio}}, nil, "FAIL allocate, punch"},
		{"punch ignored", "4.2", []fault{{"Deallocate", "sparse", 0, errLie}}, nil, "FAIL allocate, punch, seek data and holes: punched range"},
		{"seek hole", "4.2", []fault{{"Seek", "sparse", 0, eio}}, nil, "FAIL allocate, punch"},
		{"seek data", "4.2", []fault{{"Seek", "sparse", 1, eio}}, nil, "FAIL allocate, punch"},
		{"seek wrong", "4.2", []fault{{"Seek", "sparse", 0, errLie}}, nil, "FAIL allocate, punch, seek data and holes: hole at"},
		{"read plus", "4.2", []fault{{"Seek", "sparse", 2, eio}}, nil, "FAIL allocate, punch"},
		{"read plus empty", "4.2", []fault{{"Seek", "sparse", 1, errEmpty}}, nil, "FAIL allocate, punch, seek data and holes: READ_PLUS returned nothing"},
		{"copy source", "4.2", []fault{{"Create", "copysrc", 0, eio}}, nil, "FAIL server-side copy"},
		{"copy target", "4.2", []fault{{"Create", "copydst", 0, eio}}, nil, "FAIL server-side copy"},
		{"copy", "4.2", []fault{{"Copy", "copydst", 0, eio}}, nil, "FAIL server-side copy"},
		{"copy ignored", "4.2", []fault{{"Copy", "copydst", 0, errLie}}, nil, "FAIL server-side copy: copied"},
		{"clone source", "4.2", []fault{{"Create", "clonesrc", 0, eio}}, nil, "FAIL clone"},
		{"clone target", "4.2", []fault{{"Create", "clonedst", 0, eio}}, nil, "FAIL clone"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			port, pmap, _ := faultLab(t, tt.faults...)
			if tt.nlm != nil {
				pmap = portmap(t, map[[2]uint32]string{{nlm.NLM_PROG, nlm.NLM4_VERS}: fakeNLM(t, tt.nlm[0], &tt.nlm[1])})
			}
			var out, errb bytes.Buffer
			code := run(context.Background(), []string{"-vers", tt.vers, "-port", port, "-mountport", port, "-rpcbind", pmap, "127.0.0.1:/f", "selftest"}, &out, &errb)
			fails := strings.Count(out.String(), "FAIL ")
			wantCode, wantFails := 0, 0
			if strings.HasPrefix(tt.want, "FAIL") {
				wantCode, wantFails = 1, 1
			}
			if code != wantCode || fails != wantFails || !strings.Contains(out.String(), tt.want) {
				t.Fatalf("exit %d, %d failures, want %q:\n%s%s", code, fails, tt.want, out.String(), errb.String())
			}
		})
	}
}

// TestCommandFaults has the server fail under the commands.
func TestCommandFaults(t *testing.T) {
	eio := syscall.EIO
	local := filepath.Join(t.TempDir(), "local")
	if err := os.WriteFile(local, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		vers   string
		faults []fault
		args   []string
	}{
		{"ls without attributes", "3", []fault{{"ReadDir", "d", 0, errBare}, {"Lookup", "f", 0, eio}}, []string{"ls", "d"}},
		{"get", "3", []fault{{"Read", "f", 0, eio}}, []string{"get", "d/f", local + ".get"}},
		{"put", "3", []fault{{"Write", "new", 0, eio}}, []string{"put", local, "d/new"}},
		{"df v2", "2", []fault{{"StatFS", "*", 0, eio}}, []string{"df"}},
		{"df v3", "3", []fault{{"StatFS", "*", 0, eio}}, []string{"df"}},
		{"df v4", "4.2", []fault{{"GetAttr", "/", 0, eio}}, []string{"df"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, _, ff := faultLab(t, tt.faults...)
			ctx := context.Background()
			own := vfs.WithCred(ctx, &vfs.Cred{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())})
			mode := uint32(0o755)
			dh, _, err := ff.FS.Mkdir(own, ff.Root(), "d", &vfs.SetAttr{Mode: &mode})
			if err == nil {
				_, _, err = ff.FS.Create(own, dh, "f", vfs.Guarded, &vfs.SetAttr{Mode: &mode}, [8]byte{})
			}
			if err != nil {
				t.Fatal(err)
			}
			var out, errb bytes.Buffer
			args := append([]string{"-vers", tt.vers, "-port", port, "-mountport", port, "127.0.0.1:/f"}, tt.args...)
			if code := run(ctx, args, &out, &errb); code != 1 || !strings.Contains(errb.String(), "ERR_IO") {
				t.Fatalf("exit %d: %s%s", code, out.String(), errb.String())
			}
		})
	}
}

func TestCommands(t *testing.T) {
	l := start(t)
	local := filepath.Join(t.TempDir(), "local")
	if err := os.WriteFile(local, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"3", "4.2"} {
		t.Run(v, func(t *testing.T) {
			d := "d" + strings.ReplaceAll(v, ".", "")
			l.must(t, v, "mkdir", d+"/sub")
			l.must(t, v, "put", local, d+"/f")
			if out := l.must(t, v, "cat", d+"/f"); out != "payload" {
				t.Fatalf("cat: %q", out)
			}
			back := local + v
			l.must(t, v, "get", d+"/f", back)
			if b, err := os.ReadFile(back); err != nil || string(b) != "payload" {
				t.Fatalf("get: %q %v", b, err)
			}
			l.must(t, v, "mv", d+"/f", d+"/g")
			l.must(t, v, "ln", d+"/g", d+"/h")
			l.must(t, v, "symlink", "g", d+"/s")
			if out := l.must(t, v, "readlink", d+"/s"); out != "g\n" {
				t.Fatalf("readlink: %q", out)
			}
			l.must(t, v, "chmod", "4755", d+"/g")
			l.must(t, v, "chmod", "3700", d+"/g")
			l.must(t, v, "truncate", "3", d+"/g")
			if out := l.must(t, v, "stat", d+"/g"); !strings.Contains(out, "size 3") {
				t.Fatalf("stat: %q", out)
			}
			if out := l.must(t, v, "ls", d); !strings.Contains(out, " g\n") || !strings.Contains(out, " sub\n") {
				t.Fatalf("ls: %q", out)
			}
			if out := l.must(t, v, "df"); !strings.HasPrefix(out, "bytes ") {
				t.Fatalf("df: %q", out)
			}
			if out := l.must(t, v, "lock", d+"/g"); out != "locked, other owners blocked: true\n" {
				t.Fatalf("lock: %q", out)
			}
			l.must(t, v, "rm", d+"/h")
			l.must(t, v, "rmr", d)
		})
	}
	t.Run("xattr", func(t *testing.T) {
		l.must(t, "4.2", "put", local, "x")
		l.must(t, "4.2", "xattr", "set", "x", "user.k", "v")
		if out := l.must(t, "4.2", "xattr", "get", "x", "user.k"); out != "v\n" {
			t.Fatalf("get: %q", out)
		}
		if out := l.must(t, "4.2", "xattr", "ls", "x"); out != "user.k\n" {
			t.Fatalf("ls: %q", out)
		}
		l.must(t, "4.2", "xattr", "rm", "x", "user.k")
	})
	t.Run("exports", func(t *testing.T) {
		for _, udp := range []string{"-udp=false", "-udp"} {
			out, errs, code := l.run(t, udp, "-rpcbind", l.pmap, l.host+":/", "exports")
			if code != 0 || !strings.Contains(out, "/broken\t*\n") || !strings.Contains(out, "/mem\t*\n") || !strings.Contains(out, "/local\t127.0.0.0/8\n") {
				t.Fatalf("exit %d: %q %s", code, out, errs)
			}
		}
		out, errs, code := l.run(t, "-mountport", l.port, l.host+":/", "exports")
		if code != 0 || !strings.Contains(out, "/mem") {
			t.Fatalf("exit %d: %q %s", code, out, errs)
		}
	})
	t.Run("exports without groups", func(t *testing.T) {
		mountd := serveRPC(t, func(s *rpc.Server) {
			s.Register(mount.MOUNT_PROGRAM, mount.MOUNT_V3, map[uint32]rpc.Procedure{
				mount.MOUNTPROC3_EXPORT: func(context.Context, *rpc.Call, *xdr.Decoder) (xdr.Marshaler, error) {
					return &mount.Exports{List: &mount.Exportnode{ExDir: "/open"}}, nil
				},
			})
		})
		out, errs, code := l.run(t, "-mountport", mountd, l.host+":/", "exports")
		if code != 0 || out != "/open\t*\n" {
			t.Fatalf("exit %d: %q %s", code, out, errs)
		}
	})
	t.Run("rpcinfo", func(t *testing.T) {
		out, errs, code := l.run(t, "-rpcbind", l.pmap, l.host+":/", "rpcinfo")
		if code != 0 || !strings.Contains(out, "\t3\ttcp\t"+l.port+"\tnfs\n") || !strings.Contains(out, "\tudp\t") {
			t.Fatalf("exit %d: %q %s", code, out, errs)
		}
	})
}

// TestKerberos uses an export through RPCSEC_GSS with tickets from a
// KDC of its own.
func TestKerberos(t *testing.T) {
	rl := startKDC(t, "nfs/127.0.0.1")
	tab := &export.Table{}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if err := tab.Add(&export.Export{
		Path: "/k", FS: memfs.New(uid, gid), Squash: export.SquashNone,
		Flavors: []export.Flavor{export.FlavorKrb5, export.FlavorKrb5i, export.FlavorKrb5p},
		MapPrincipal: func(p string) (*vfs.Cred, error) {
			if p != "alice@"+realm {
				return nil, fmt.Errorf("unknown principal %s", p)
			}
			return &vfs.Cred{UID: uid, GID: gid}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	s, err := server.Start(server.Config{Exports: tab, Addr: "127.0.0.1:0", Keytab: rl.service})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	port := strconv.Itoa(s.Addr().(*net.TCPAddr).Port)
	local := filepath.Join(t.TempDir(), "local")
	if err := os.WriteFile(local, []byte("sealed"), 0o644); err != nil {
		t.Fatal(err)
	}
	krb := []string{"-principal", "alice@" + realm, "-keytab", rl.keytab, "-krb5conf", rl.conf, "-port", port, "-mountport", port}
	for _, tt := range []struct{ vers, sec string }{{"3", "krb5"}, {"4.2", "krb5i"}, {"4.1", "krb5p"}} {
		t.Run(tt.vers+" "+tt.sec, func(t *testing.T) {
			base := append(append([]string{"-vers", tt.vers, "-sec", tt.sec}, krb...), "127.0.0.1:/k")
			var out, errb bytes.Buffer
			name := "f" + tt.sec
			if code := run(context.Background(), append(base, "put", local, name), &out, &errb); code != 0 {
				t.Fatalf("put: exit %d: %s", code, errb.String())
			}
			if code := run(context.Background(), append(base, "cat", name), &out, &errb); code != 0 || out.String() != "sealed" {
				t.Fatalf("cat: exit %d: %q %s", code, out.String(), errb.String())
			}
		})
	}
	nowhere := filepath.Join(t.TempDir(), "nowhere")
	noKDC := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(noKDC, []byte("[libdefaults]\n\tdefault_realm = "+realm+"\n\tudp_preference_limit = 1\n[realms]\n\t"+realm+" = {\n\t\tkdc = 127.0.0.1:1\n\t}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, keytab, conf, msg string
	}{
		{"no keytab", nowhere, rl.conf, "keytab"},
		{"no kdc", rl.keytab, noKDC, "kerberos login"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			args := []string{"-sec", "krb5", "-principal", "alice@" + realm, "-keytab", tt.keytab, "-krb5conf", tt.conf, "-port", port, "127.0.0.1:/k", "df"}
			if code := run(context.Background(), args, &out, &errb); code != 1 || !strings.Contains(errb.String(), tt.msg) {
				t.Fatalf("exit %d: %s", code, errb.String())
			}
		})
	}
}

// TestLockHeld takes a lock another client holds.
func TestLockHeld(t *testing.T) {
	l := start(t)
	l.must(t, "4.2", "put", "/dev/null", "held")
	ctx := context.Background()
	port, err := strconv.Atoi(l.port)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := nfs4.Mount(ctx, l.host, "/mem", &nfs4.Options{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close(ctx) }()
	f, err := fs.OpenFile(ctx, "held", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Lock(ctx, 0, 0, true, false); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ vers, msg string }{{"3", "NLM4_DENIED"}, {"4.2", "locked by"}} {
		t.Run(tt.vers, func(t *testing.T) {
			out, errs, code := l.run(t, append(append([]string{"-vers", tt.vers}, l.common...), l.host+":/mem", "lock", "held")...)
			if code != 1 || out != "" || !strings.Contains(errs, tt.msg) {
				t.Fatalf("exit %d: %q %s", code, out, errs)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	l := start(t)
	tgt := l.host + ":/mem"
	nowhere := filepath.Join(t.TempDir(), "no", "such")
	bare := serveRPC(t, func(*rpc.Server) {})
	tests := []struct {
		name string
		args []string
		code int
		msg  string
	}{
		{"no args", nil, 2, "usage"},
		{"bad flag", []string{"-nope"}, 2, "not defined"},
		{"bad target", []string{"host", "ls"}, 2, "not host:/export"},
		{"unknown command", append(l.common, tgt, "frob"), 2, "unknown command"},
		{"bad vers", append(l.common, "-vers", "5", tgt, "df"), 2, "version"},
		{"bad sec", append(l.common, "-sec", "spkm", tgt, "df"), 2, "security"},
		{"bad sec v3", append(l.common, "-vers", "3", "-sec", "spkm", tgt, "df"), 2, "security"},
		{"krb5 without principal", append(l.common, "-sec", "krb5", tgt, "df"), 2, "principal"},
		{"krb5 config", append(l.common, "-sec", "krb5i", "-principal", "a@R", "-keytab", nowhere, "-krb5conf", nowhere, tgt, "df"), 1, "krb5 configuration"},
		{"no export", append(l.common, l.host+":/none", "df"), 1, ""},
		{"no export v3", append(l.common, "-vers", "3", l.host+":/none", "df"), 1, ""},
		{"no export v2", append(l.common, "-vers", "2", l.host+":/none", "df"), 1, ""},
		{"bad sec v2", append(l.common, "-vers", "2", "-sec", "spkm", tgt, "df"), 2, "security"},
		{"tls v2", append(l.common, "-vers", "2", "-tls", tgt, "df"), 2, "tls over NFSv2"},
		{"no server", []string{"-port", l.unreachable, tgt, "df"}, 1, "refused"},
		{"no portmap", []string{"-rpcbind", l.badPortmap, l.host + ":/", "exports"}, 1, "refused"},
		{"no portmap dump", []string{"-rpcbind", l.badPortmap, l.host + ":/", "rpcinfo"}, 1, "refused"},
		{"no mountd", []string{"-mountport", l.unreachable, l.host + ":/", "exports"}, 1, "refused"},
		{"no portmap nlm", append([]string{"-vers", "3", "-port", l.port, "-mountport", l.port, "-rpcbind", l.badPortmap}, tgt, "lock", "file"), 1, "refused"},
		{"nlm not registered", append([]string{"-vers", "3", "-port", l.port, "-mountport", l.port, "-rpcbind", portmap(t, nil)}, tgt, "lock", "file"), 1, "nlm port"},
		{"no nlm", append([]string{"-vers", "3", "-port", l.port, "-mountport", l.port, "-rpcbind", portmap(t, map[[2]uint32]string{{nlm.NLM_PROG, nlm.NLM4_VERS}: l.unreachable})}, tgt, "lock", "file"), 1, "refused"},
		{"nlm test fails", append([]string{"-vers", "3", "-port", l.port, "-mountport", l.port, "-rpcbind", portmap(t, map[[2]uint32]string{{nlm.NLM_PROG, nlm.NLM4_VERS}: fakeNLM(t, nlm.NLM4_GRANTED, nil)})}, tgt, "lock", "file"), 1, "test"},
		{"mountd not registered", []string{"-rpcbind", portmap(t, nil), l.host + ":/", "exports"}, 1, "not registered"},
		{"no mount program", []string{"-mountport", bare, l.host + ":/", "exports"}, 1, "PROG_UNAVAIL"},
		{"no port mapper program", []string{"-rpcbind", bare, l.host + ":/", "rpcinfo"}, 1, "PROG_UNAVAIL"},
	}
	for _, args := range [][]string{
		{"ls"}, {"stat"}, {"cat"}, {"get", "a"}, {"put", "a"}, {"mkdir"}, {"rm"}, {"rmr"}, {"mv", "a"},
		{"readlink"}, {"chmod", "1"}, {"truncate", "1"}, {"lock"}, {"xattr", "ls"}, {"xattr", "get", "x"}, {"xattr", "zap", "x"},
	} {
		tests = append(tests, struct {
			name string
			args []string
			code int
			msg  string
		}{"usage " + strings.Join(args, " "), append(append(append([]string{}, l.common...), tgt), args...), 2, "bad arguments"})
	}
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"chmod", "99", "x"}, 2},
		{[]string{"chmod", "17777", "x"}, 2},
		{[]string{"truncate", "big", "x"}, 2},
		{[]string{"ls", "missing"}, 1},
		{[]string{"stat", "missing"}, 1},
		{[]string{"cat", "missing"}, 1},
		{[]string{"get", "missing", "out"}, 1},
		{[]string{"put", nowhere, "x"}, 1},
		{[]string{"readlink", "missing"}, 1},
		{[]string{"lock", "missing"}, 1},
		{[]string{"xattr", "ls", "missing"}, 1},
		{[]string{"xattr", "get", "missing", "k"}, 1},
	} {
		tests = append(tests, struct {
			name string
			args []string
			code int
			msg  string
		}{strings.Join(c.args, " "), append(append(append([]string{}, l.common...), tgt), c.args...), c.code, ""})
	}
	l.must(t, "4.2", "put", "/dev/null", "file")
	tests = append(tests,
		struct {
			name string
			args []string
			code int
			msg  string
		}{"get to nowhere", append(append([]string{}, l.common...), tgt, "get", "file", nowhere), 1, ""},
		struct {
			name string
			args []string
			code int
			msg  string
		}{"put to a directory", append(append([]string{}, l.common...), tgt, "put", "/dev/null", "/"), 1, ""},
		struct {
			name string
			args []string
			code int
			msg  string
		}{"selftest under a file", append(append([]string{}, l.common...), tgt, "selftest", "file/sub"), 1, ""},
		struct {
			name string
			args []string
			code int
			msg  string
		}{"xattr v3", append(append([]string{"-vers", "3"}, l.common...), tgt, "xattr", "ls", "file"), 2, "NFSv4.2"},
	)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs, code := l.run(t, tt.args...)
			if code != tt.code || !strings.Contains(errs, tt.msg) {
				t.Fatalf("exit %d, want %d: %s", code, tt.code, errs)
			}
		})
	}
}

func TestTLS(t *testing.T) {
	dir := t.TempDir()
	pki := tlstest.New(t)
	pem := pki.WriteFiles(t, dir)
	tab := &export.Table{}
	if err := tab.Add(&export.Export{Path: "/mtls", FS: memfs.New(uint32(os.Getuid()), uint32(os.Getgid())), Xprtsec: []export.Xprtsec{export.XprtsecMTLS}}); err != nil {
		t.Fatal(err)
	}
	s, err := server.Start(server.Config{Exports: tab, Addr: "127.0.0.1:0", TLS: pki.ServerConfig(tls.VerifyClientCertIfGiven)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	port := strconv.Itoa(s.Addr().(*net.TCPAddr).Port)
	l := &lab{}
	mtls := []string{"-tls", "-cert", pem.ClientCert, "-key", pem.ClientKey, "-cacert", pem.CA}
	tests := []struct {
		name   string
		flags  []string
		code   int
		stderr string
	}{
		{"mtls", mtls, 0, ""},
		{"no client certificate", []string{"-tls", "-cacert", pem.CA}, 1, "WRONGSEC|AUTH_TOOWEAK"},
		{"untrusted server", []string{"-tls"}, 1, "certificate"},
		{"certificate without -tls", []string{"-cert", pem.ClientCert}, 2, "need -tls"},
		{"key missing", []string{"-tls", "-cert", pem.ClientCert}, 1, "client certificate"},
		{"CA missing", []string{"-tls", "-cacert", filepath.Join(dir, "none.pem")}, 1, "CA"},
		{"CA not PEM", []string{"-tls", "-cacert", pem.ClientKey}, 1, "no certificate"},
	}
	for _, tt := range tests {
		for _, vers := range []string{"3", "4"} {
			t.Run(tt.name+"/v"+vers, func(t *testing.T) {
				args := append(append([]string{"-vers", vers, "-port", port, "-mountport", port}, tt.flags...), "127.0.0.1:/mtls", "ls", "/")
				_, errs, code := l.run(t, args...)
				matched := tt.stderr == ""
				for _, s := range strings.Split(tt.stderr, "|") {
					matched = matched || s != "" && strings.Contains(errs, s)
				}
				if code != tt.code || !matched {
					t.Fatalf("exit %d, want %d and %q: %s", code, tt.code, tt.stderr, errs)
				}
			})
		}
	}
}
