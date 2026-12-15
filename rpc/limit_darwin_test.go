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

package rpc

import (
	"errors"
	"testing"
)

func TestSendLimit(t *testing.T) {
	saved := maxdgram
	t.Cleanup(func() { maxdgram = saved })
	for _, tc := range []struct {
		name string
		n    uint32
		err  error
		want int
	}{
		{"system", 9216, nil, 9216},
		{"above the protocol", 1 << 20, nil, MaxDatagram},
		{"unreadable", 0, errors.New("no sysctl"), 9216},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maxdgram = func() (uint32, error) { return tc.n, tc.err }
			if got := DatagramLimit(); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}
