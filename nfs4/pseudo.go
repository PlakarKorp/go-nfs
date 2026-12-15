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
	"bytes"
	"hash/fnv"
	"path"
	"slices"
	"strings"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/vfs"
)

// Pseudo file system handles are four zero bytes, where export handles
// carry the export's identifier, then the node's path.
var pseudoPrefix = []byte{0, 0, 0, 0}

func pseudoFH(p string) fh {
	return fh{raw: append(slices.Clone(pseudoPrefix), p...), path: p}
}

// visible returns the exports the caller may reach.
func (c *compound) visible() []*export.Export {
	var out []*export.Export
	for _, e := range c.srv.Exports.All() {
		if e.CheckClient(c.call) == nil {
			out = append(out, e)
		}
	}
	return out
}

// exportAt returns the export mounted at p.
func exportAt(exps []*export.Export, p string) *export.Export {
	for _, e := range exps {
		if e.Path == p {
			return e
		}
	}
	return nil
}

// isPseudo reports whether p is a pseudo directory: an ancestor of an
// export that is not inside another export.
func isPseudo(exps []*export.Export, p string) bool {
	if exportAt(exps, p) != nil {
		return false
	}
	for _, e := range exps {
		if within(e.Path, p) {
			return false
		}
	}
	if p == "/" {
		return true
	}
	for _, e := range exps {
		if strings.HasPrefix(e.Path, p+"/") {
			return true
		}
	}
	return false
}

// within reports whether p lies strictly inside directory dir.
func within(dir, p string) bool {
	if dir == "/" {
		return p != "/"
	}
	return strings.HasPrefix(p, dir+"/")
}

// children returns the names in pseudo directory p.
func children(exps []*export.Export, p string) []string {
	prefix := p + "/"
	if p == "/" {
		prefix = "/"
	}
	var out []string
	for _, e := range exps {
		if !strings.HasPrefix(e.Path, prefix) {
			continue
		}
		name, _, _ := strings.Cut(e.Path[len(prefix):], "/")
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// rootFH returns the handle of the root: the pseudo root, or the export
// at "/".
func (c *compound) rootFH() fh {
	exps := c.visible()
	if e := exportAt(exps, "/"); e != nil {
		return exportFH(e, e.FS.Root())
	}
	return pseudoFH("/")
}

func exportFH(e *export.Export, h vfs.Handle) fh {
	return fh{raw: e.Handle(h), exp: e, h: h}
}

// parseFH resolves a protocol handle.
func (c *compound) parseFH(raw []byte) (fh, Nfsstat4) {
	if len(raw) < len(pseudoPrefix) || len(raw) > NFS4_FHSIZE {
		return fh{}, NFS4ERR_BADHANDLE
	}
	if bytes.HasPrefix(raw, pseudoPrefix) {
		p := string(raw[len(pseudoPrefix):])
		if !isPseudo(c.visible(), p) {
			return fh{}, NFS4ERR_STALE
		}
		return pseudoFH(p), NFS4_OK
	}
	e, h, err := c.srv.Exports.Resolve(raw)
	if err != nil {
		// A handle of an export since removed: Resolve fails with
		// nothing but export.ErrBadHandle.
		return fh{}, NFS4ERR_STALE
	}
	return fh{raw: slices.Clone(raw), exp: e, h: h}, NFS4_OK
}

// isExportRoot reports whether f is the root of its export.
func isExportRoot(f *fh) bool {
	return f.exp != nil && bytes.Equal(f.h, f.exp.FS.Root())
}

// pseudoAttr returns the attributes of a pseudo directory.
func pseudoAttr(p string) *vfs.Attr {
	h := fnv.New64a()
	h.Write([]byte(p))
	id := h.Sum64() | 1<<63 // away from small file ids
	if p == "/" {
		id = 1 << 63
	}
	return &vfs.Attr{Type: vfs.TypeDirectory, Mode: 0o555, Nlink: 2, FileID: id}
}

// mountedOn returns the file id an export root is mounted on.
func mountedOn(e *export.Export) uint64 {
	return pseudoAttr(e.Path).FileID
}

// lookupPseudo looks name up in pseudo directory dir.
func (c *compound) lookupPseudo(dir, name string) (fh, Nfsstat4) {
	exps := c.visible()
	p := path.Join(dir, name)
	if e := exportAt(exps, p); e != nil {
		return exportFH(e, e.FS.Root()), NFS4_OK
	}
	if isPseudo(exps, p) {
		return pseudoFH(p), NFS4_OK
	}
	return fh{}, NFS4ERR_NOENT
}

// pathFH returns the handle of directory p of the namespace: inside the
// innermost export holding it, as exports nest, or a pseudo directory.
func (c *compound) pathFH(p string) (fh, Nfsstat4) {
	var in *export.Export
	for _, e := range c.visible() {
		if (e.Path == p || within(e.Path, p)) && (in == nil || len(e.Path) > len(in.Path)) {
			in = e
		}
	}
	if in == nil {
		return pseudoFH(p), NFS4_OK
	}
	ctx := export.Context(c.ctx, in.Cred(&c.call.Auth))
	h := in.FS.Root()
	for _, name := range strings.Split(strings.TrimPrefix(p, in.Path), "/") {
		if name == "" {
			continue
		}
		var err error
		if h, _, err = in.FS.Lookup(ctx, h, name); err != nil {
			return fh{}, statusOf(err)
		}
	}
	return exportFH(in, h), NFS4_OK
}

// nested returns the root of the export mounted on name in directory
// dir of another export, which LOOKUP crosses into.
func (c *compound) nested(dir *fh, name string) (fh, bool) {
	for _, e := range c.visible() {
		if e == dir.exp || path.Base(e.Path) != name || !within(dir.exp.Path, e.Path) {
			continue
		}
		if p, st := c.pathFH(path.Dir(e.Path)); st == NFS4_OK && p.exp == dir.exp && bytes.Equal(p.h, dir.h) {
			return exportFH(e, e.FS.Root()), true
		}
	}
	return fh{}, false
}

// parentOf returns the parent of a directory handle.
func (c *compound) parentOf(f *fh) (fh, Nfsstat4) {
	switch {
	case f.exp == nil && f.path == "/":
		return fh{}, NFS4ERR_NOENT
	case f.exp == nil:
		return pseudoFH(path.Dir(f.path)), NFS4_OK
	case isExportRoot(f):
		if f.exp.Path == "/" {
			return fh{}, NFS4ERR_NOENT
		}
		return c.pathFH(path.Dir(f.exp.Path))
	}
	fl, st := c.file(f)
	if st != NFS4_OK {
		return fh{}, st
	}
	a, st := fl.attr()
	if st != NFS4_OK {
		return fh{}, st
	}
	if !isDir(a.Type) {
		return fh{}, c.notDir(a.Type)
	}
	p, err := fl.fs.Parent(fl.ctx, fl.h)
	if err != nil {
		return fh{}, statusOf(err)
	}
	return exportFH(f.exp, p), NFS4_OK
}
