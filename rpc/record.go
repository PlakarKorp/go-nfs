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
	"encoding/binary"
	"fmt"
	"io"
)

// DefaultMaxRecord bounds a record read from a stream: a 1 MiB NFS
// READ or WRITE plus headers, with room for large NFSv4 compounds.
const DefaultMaxRecord = 4 << 20

const lastFragment = 1 << 31

// maxFragment is the largest fragment we write, the limit of the
// 31-bit fragment length.
const maxFragment = lastFragment - 1

// ReadRecord reads one record-marked record (RFC 5531 section 11), of at
// most max bytes.
func ReadRecord(r io.Reader, max int) ([]byte, error) {
	var rec []byte
	var hdr [4]byte
	for frags := 0; ; frags++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if frags > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		h := binary.BigEndian.Uint32(hdr[:])
		n := int(h &^ lastFragment)
		if len(rec)+n > max {
			return nil, fmt.Errorf("%w: more than %d bytes", ErrRecordTooLarge, max)
		}
		start := len(rec)
		rec = append(rec, make([]byte, n)...)
		if _, err := io.ReadFull(r, rec[start:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if h&lastFragment != 0 {
			return rec, nil
		}
	}
}

// AppendRecord appends msg to buf as a record, split into fragments of at
// most frag bytes.
func AppendRecord(buf, msg []byte, frag int) []byte {
	if frag <= 0 || frag > maxFragment {
		frag = maxFragment
	}
	for {
		n := min(len(msg), frag)
		h := uint32(n)
		if n == len(msg) {
			h |= lastFragment
		}
		buf = binary.BigEndian.AppendUint32(buf, h)
		buf = append(buf, msg[:n]...)
		msg = msg[n:]
		if len(msg) == 0 {
			return buf
		}
	}
}
