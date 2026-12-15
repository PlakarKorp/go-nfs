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

//go:generate go run ../cmd/xdrgen -pkg mount -o mount_gen.go mount.x

// Package mount implements the MOUNT protocol, versions 1 and 3, that
// hands out the root file handles of NFS version 2 and 3 exports.
package mount

import (
	"context"
	"fmt"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// Caller makes RPC calls: an *rpc.Client.
type Caller interface {
	Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

// Error is a MOUNT status other than MNT3_OK.
type Error struct {
	Status Mountstat3
}

func (e *Error) Error() string { return "mount: " + e.Status.String() }

// Client makes MOUNT version 3 calls.
type Client struct {
	RPC Caller
}

// Mnt mounts an export and returns its root handle and the
// authentication flavors the server accepts for it.
func (c *Client) Mnt(ctx context.Context, path string) ([]byte, []int32, error) {
	var res Mountres3
	p := Dirpath(path)
	if err := c.RPC.Call(ctx, MOUNT_PROGRAM, MOUNT_V3, MOUNTPROC3_MNT, &p, &res); err != nil {
		return nil, nil, fmt.Errorf("mount %s: %w", path, err)
	}
	if res.FhsStatus != MNT3_OK {
		return nil, nil, fmt.Errorf("mount %s: %w", path, &Error{Status: res.FhsStatus})
	}
	return res.Mountinfo.Fhandle, res.Mountinfo.AuthFlavors, nil
}

// Umnt tells the server the client no longer uses an export.
func (c *Client) Umnt(ctx context.Context, path string) error {
	p := Dirpath(path)
	if err := c.RPC.Call(ctx, MOUNT_PROGRAM, MOUNT_V3, MOUNTPROC3_UMNT, &p, nil); err != nil {
		return fmt.Errorf("umount %s: %w", path, err)
	}
	return nil
}

// UmntAll tells the server the client no longer uses any export.
func (c *Client) UmntAll(ctx context.Context) error {
	if err := c.RPC.Call(ctx, MOUNT_PROGRAM, MOUNT_V3, MOUNTPROC3_UMNTALL, nil, nil); err != nil {
		return fmt.Errorf("umount all: %w", err)
	}
	return nil
}

// MountEntry is a client's mount as the server records it.
type MountEntry struct {
	Host, Dir string
}

// Dump returns the mounts the server records.
func (c *Client) Dump(ctx context.Context) ([]MountEntry, error) {
	var res Mountlist
	if err := c.RPC.Call(ctx, MOUNT_PROGRAM, MOUNT_V3, MOUNTPROC3_DUMP, nil, &res); err != nil {
		return nil, fmt.Errorf("mount dump: %w", err)
	}
	var out []MountEntry
	for b := res.List; b != nil; b = b.MlNext {
		out = append(out, MountEntry{Host: string(b.MlHostname), Dir: string(b.MlDirectory)})
	}
	return out, nil
}

// Export is an exported directory and the groups allowed to mount it,
// none meaning everyone.
type Export struct {
	Dir    string
	Groups []string
}

// Exports returns the export list.
func (c *Client) Exports(ctx context.Context) ([]Export, error) {
	var res Exports
	if err := c.RPC.Call(ctx, MOUNT_PROGRAM, MOUNT_V3, MOUNTPROC3_EXPORT, nil, &res); err != nil {
		return nil, fmt.Errorf("mount export: %w", err)
	}
	var out []Export
	for n := res.List; n != nil; n = n.ExNext {
		e := Export{Dir: string(n.ExDir)}
		for g := n.ExGroups; g != nil; g = g.GrNext {
			e.Groups = append(e.Groups, string(g.GrName))
		}
		out = append(out, e)
	}
	return out, nil
}
