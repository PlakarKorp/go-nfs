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

package nfs4_test

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/PlakarKorp/go-nfs/nfs4"
)

// names maps id 1000 to "user1000@test" and group id 1000 to
// "group1000@test", refusing numeric owners as servers do under Kerberos.
type names struct{}

func (names) User(uid uint32) string  { return fmt.Sprintf("user%d@test", uid) }
func (names) Group(gid uint32) string { return fmt.Sprintf("group%d@test", gid) }
func (names) UID(s string) (uint32, bool) {
	var id uint32
	_, err := fmt.Sscanf(s, "user%d@test", &id)
	return id, err == nil
}
func (names) GID(s string) (uint32, bool) {
	var id uint32
	_, err := fmt.Sscanf(s, "group%d@test", &id)
	return id, err == nil
}

func TestIDMap(t *testing.T) {
	ctx := context.Background()
	port := serve(t, &nfs4.Server{IDMap: names{}})
	uid, gid := os.Getuid(), os.Getgid()

	plain, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close(ctx)
	if err := plain.WriteFile(ctx, "f", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := plain.Chown(ctx, "f", uid, gid); err == nil {
		t.Fatal("numeric owners accepted by a server mapping names")
	}
	fi, err := plain.Stat(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Attr.UID != -1 || fi.Attr.Owner != fmt.Sprintf("user%d@test", uid) {
		t.Fatalf("without a mapper: uid %d owner %q", fi.Attr.UID, fi.Attr.Owner)
	}

	mapped, err := nfs4.Mount(ctx, "127.0.0.1", "/mem", &nfs4.Options{Port: port, IDMap: names{}})
	if err != nil {
		t.Fatal(err)
	}
	defer mapped.Close(ctx)
	if err := mapped.Chown(ctx, "f", uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := mapped.Lchown(ctx, "f", uid, -1); err != nil {
		t.Fatal(err)
	}
	fi, err = mapped.Stat(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Attr.UID != uid || fi.Attr.GID != gid {
		t.Fatalf("mapped ids %d:%d, want %d:%d", fi.Attr.UID, fi.Attr.GID, uid, gid)
	}
	es, err := mapped.ReadDir(ctx, ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Attr.UID != uid {
		t.Fatalf("readdir: %+v", es)
	}
	if err := plain.Symlink(ctx, "f", "l"); err != nil {
		t.Fatal(err)
	}
	fi, err = mapped.Lstat(ctx, "l")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Attr.UID != uid {
		t.Fatalf("lstat uid %d", fi.Attr.UID)
	}
}
