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

package rpc_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/PlakarKorp/go-nfs/rpc"
)

// frag encodes one fragment header, RFC 5531 section 11: the high bit
// marks the last fragment, the other 31 bits are its length.
func frag(n uint32, last bool, data ...byte) []byte {
	if last {
		n |= 1 << 31
	}
	return append(binary.BigEndian.AppendUint32(nil, n), data...)
}

func cat(bs ...[]byte) []byte { return bytes.Join(bs, nil) }

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestReadRecord(t *testing.T) {
	errRead := errors.New("read failed")
	tests := []struct {
		name string
		in   io.Reader
		max  int
		want []byte
		err  error
	}{
		{name: "one fragment", in: bytes.NewReader(frag(3, true, 1, 2, 3)), max: 8, want: []byte{1, 2, 3}},
		{name: "three fragments", in: bytes.NewReader(cat(frag(1, false, 1), frag(0, false), frag(2, true, 2, 3))), max: 8, want: []byte{1, 2, 3}},
		{name: "empty record", in: bytes.NewReader(frag(0, true)), max: 8, want: nil},
		{name: "exactly max", in: bytes.NewReader(cat(frag(2, false, 1, 2), frag(2, true, 3, 4))), max: 4, want: []byte{1, 2, 3, 4}},
		{name: "clean end of stream", in: bytes.NewReader(nil), max: 8, err: io.EOF},
		{name: "end after a fragment", in: bytes.NewReader(frag(1, false, 1)), max: 8, err: io.ErrUnexpectedEOF},
		{name: "end after an empty fragment", in: bytes.NewReader(frag(0, false)), max: 8, err: io.ErrUnexpectedEOF},
		{name: "partial header", in: bytes.NewReader([]byte{0x80, 0}), max: 8, err: io.ErrUnexpectedEOF},
		{name: "no body", in: bytes.NewReader(frag(3, true)), max: 8, err: io.ErrUnexpectedEOF},
		{name: "partial body", in: bytes.NewReader(frag(3, true, 1)), max: 8, err: io.ErrUnexpectedEOF},
		{name: "fragment above max", in: bytes.NewReader(frag(9, true)), max: 8, err: rpc.ErrRecordTooLarge},
		// A peer claiming 2 GiB gets nothing allocated.
		{name: "largest fragment", in: bytes.NewReader(frag(1<<31-1, true)), max: rpc.DefaultMaxRecord, err: rpc.ErrRecordTooLarge},
		{name: "fragments above max", in: bytes.NewReader(cat(frag(4, false, 1, 2, 3, 4), frag(1, true, 5))), max: 4, err: rpc.ErrRecordTooLarge},
		{name: "read error", in: errReader{errRead}, max: 8, err: errRead},
		{name: "read error after a fragment", in: io.MultiReader(bytes.NewReader(frag(1, false, 1)), errReader{errRead}), max: 8, err: errRead},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := rpc.ReadRecord(tt.in, tt.max)
			if !errors.Is(err, tt.err) || !bytes.Equal(got, tt.want) {
				t.Fatalf("got %x, %v; want %x, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func TestAppendRecord(t *testing.T) {
	msg := []byte{1, 2, 3, 4, 5, 6, 7}
	tests := []struct {
		name string
		msg  []byte
		frag int
		want []byte
	}{
		{name: "split", msg: msg, frag: 3, want: cat(frag(3, false, 1, 2, 3), frag(3, false, 4, 5, 6), frag(1, true, 7))},
		{name: "exact multiple", msg: msg[:6], frag: 3, want: cat(frag(3, false, 1, 2, 3), frag(3, true, 4, 5, 6))},
		{name: "unbounded", msg: msg, frag: 0, want: frag(7, true, msg...)},
		// Only 64-bit ints go above the limit.
		{name: "above the 31-bit limit", msg: msg, frag: math.MaxInt, want: frag(7, true, msg...)},
		{name: "empty", msg: nil, frag: 3, want: frag(0, true)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rpc.AppendRecord([]byte{9}, tt.msg, tt.frag)
			if !bytes.Equal(got, append([]byte{9}, tt.want...)) {
				t.Fatalf("got %x, want 09%x", got, tt.want)
			}
			back, err := rpc.ReadRecord(bytes.NewReader(got[1:]), 64)
			if err != nil || !bytes.Equal(back, tt.msg) {
				t.Fatalf("read back %x, %v", back, err)
			}
		})
	}
}
