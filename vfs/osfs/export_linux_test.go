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

package osfs

import "testing"

var (
	CloneRange = clone
	CopyRange  = copyRange
)

// FaultCopyFileRange runs fail before every copy_file_range until the
// test ends, failing the call with the error it returns.
func FaultCopyFileRange(t testing.TB, fail func() error) {
	saved := copyFileRange
	t.Cleanup(func() { copyFileRange = saved })
	copyFileRange = func(sfd int, soff *int64, dfd int, doff *int64, n int, flags int) (int, error) {
		if err := fail(); err != nil {
			return 0, err
		}
		return saved(sfd, soff, dfd, doff, n, flags)
	}
}
