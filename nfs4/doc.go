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

//go:generate go run ../cmd/xdrgen -pkg nfs4 -o xdr_gen.go spec/prelude.x spec/nfs7863.x spec/xattr.x

// Package nfs4 implements NFS versions 4.0 (RFC 7530), 4.1 (RFC 8881)
// and 4.2 (RFC 7862), with the extended attributes of RFC 8276, ACLs,
// named attributes, referrals, directory delegations and pNFS with the
// files layout (RFC 8881 6, 5.3, 11, 10.9 and 13).
//
// The server delegates directories to 4.1 clients it can call back. It
// tells holders of entries added, removed and renamed by other clients
// when they asked to be told (CB_NOTIFY), and recalls the delegation
// for any other change, which waits with NFS4ERR_DELAY until it is
// returned, or revoked a lease later. Only changes made through the
// same Server are seen: NFSv3 and other servers exporting the same file
// system change it unseen. The client asks for them with
// Options.DirDelegations.
//
// An export with DataServers gives 4.1 clients a layout striping each
// file over those servers, StripeUnit bytes at a time, under the same
// handle. They are Servers with DataServer set, exporting the same file
// system in the same order, and trust the stateids of the metadata
// server unchecked: nothing fences a client whose layout was revoked
// (RFC 8881 13.9.1, loose coupling). A change by another client recalls
// the layouts on the file as it would a delegation. The client uses the
// layouts it is given, writes FILE_SYNC on the data servers, commits
// the size with LAYOUTCOMMIT, and does the I/O on the metadata server
// when a data server fails it.
package nfs4
