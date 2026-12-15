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

package xdr_test

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/PlakarKorp/go-nfs/xdr"
)

func hexBytes(b ...byte) []byte { return b }

func TestEncode(t *testing.T) {
	tests := []struct {
		name string
		put  func(e *xdr.Encoder) error
		want []byte
	}{
		{"uint32", func(e *xdr.Encoder) error { return e.PutUint32(0x01020304) }, hexBytes(1, 2, 3, 4)},
		{"int32", func(e *xdr.Encoder) error { return e.PutInt32(-2) }, hexBytes(0xff, 0xff, 0xff, 0xfe)},
		{"uint64", func(e *xdr.Encoder) error { return e.PutUint64(0x0102030405060708) }, hexBytes(1, 2, 3, 4, 5, 6, 7, 8)},
		{"int64", func(e *xdr.Encoder) error { return e.PutInt64(-1) }, bytes.Repeat([]byte{0xff}, 8)},
		{"float32", func(e *xdr.Encoder) error { return e.PutFloat32(1) }, hexBytes(0x3f, 0x80, 0, 0)},
		{"float64", func(e *xdr.Encoder) error { return e.PutFloat64(1) }, hexBytes(0x3f, 0xf0, 0, 0, 0, 0, 0, 0)},
		{"true", func(e *xdr.Encoder) error { return e.PutBool(true) }, hexBytes(0, 0, 0, 1)},
		{"false", func(e *xdr.Encoder) error { return e.PutBool(false) }, hexBytes(0, 0, 0, 0)},
		{"fixed opaque padded", func(e *xdr.Encoder) error { return e.PutFixedOpaque([]byte{9}) }, hexBytes(9, 0, 0, 0)},
		{"fixed opaque aligned", func(e *xdr.Encoder) error { return e.PutFixedOpaque([]byte{1, 2, 3, 4}) }, hexBytes(1, 2, 3, 4)},
		{"opaque", func(e *xdr.Encoder) error { return e.PutOpaque([]byte{7, 8}, 2) }, hexBytes(0, 0, 0, 2, 7, 8, 0, 0)},
		{"string", func(e *xdr.Encoder) error { return e.PutString("abcde", xdr.Unbounded) }, hexBytes(0, 0, 0, 5, 'a', 'b', 'c', 'd', 'e', 0, 0, 0)},
		{"empty string", func(e *xdr.Encoder) error { return e.PutString("", 0) }, hexBytes(0, 0, 0, 0)},
		{"array len", func(e *xdr.Encoder) error { return e.PutArrayLen(3, 3) }, hexBytes(0, 0, 0, 3)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := xdr.NewEncoder(nil)
			if err := tt.put(e); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(e.Bytes(), tt.want) {
				t.Fatalf("got %x, want %x", e.Bytes(), tt.want)
			}
			if e.Len() != len(tt.want) {
				t.Fatalf("Len %d, want %d", e.Len(), len(tt.want))
			}
			if len(tt.want)%4 != 0 {
				t.Fatalf("encoding of %d bytes is not word aligned", len(tt.want))
			}
		})
	}
}

func TestEncodeErrors(t *testing.T) {
	tests := []struct {
		name  string
		limit int // -1 for none
		put   func(e *xdr.Encoder) error
		want  error
	}{
		{"opaque too long", -1, func(e *xdr.Encoder) error { return e.PutOpaque([]byte{1, 2}, 1) }, xdr.ErrTooLong},
		{"string too long", -1, func(e *xdr.Encoder) error { return e.PutString("ab", 1) }, xdr.ErrTooLong},
		{"array too long", -1, func(e *xdr.Encoder) error { return e.PutArrayLen(2, 1) }, xdr.ErrTooLong},
		{"uint32 over limit", 3, func(e *xdr.Encoder) error { return e.PutUint32(1) }, xdr.ErrLimit},
		{"int32 over limit", 3, func(e *xdr.Encoder) error { return e.PutInt32(1) }, xdr.ErrLimit},
		{"uint64 over limit", 7, func(e *xdr.Encoder) error { return e.PutUint64(1) }, xdr.ErrLimit},
		{"int64 over limit", 7, func(e *xdr.Encoder) error { return e.PutInt64(1) }, xdr.ErrLimit},
		{"float32 over limit", 0, func(e *xdr.Encoder) error { return e.PutFloat32(1) }, xdr.ErrLimit},
		{"float64 over limit", 4, func(e *xdr.Encoder) error { return e.PutFloat64(1) }, xdr.ErrLimit},
		{"bool over limit", 0, func(e *xdr.Encoder) error { return e.PutBool(true) }, xdr.ErrLimit},
		{"fixed opaque padding over limit", 3, func(e *xdr.Encoder) error { return e.PutFixedOpaque([]byte{1}) }, xdr.ErrLimit},
		{"opaque length over limit", 3, func(e *xdr.Encoder) error { return e.PutOpaque([]byte{1}, 1) }, xdr.ErrLimit},
		{"opaque data over limit", 4, func(e *xdr.Encoder) error { return e.PutOpaque([]byte{1}, 1) }, xdr.ErrLimit},
		{"string length over limit", 3, func(e *xdr.Encoder) error { return e.PutString("a", 1) }, xdr.ErrLimit},
		{"string data over limit", 7, func(e *xdr.Encoder) error { return e.PutString("a", 1) }, xdr.ErrLimit},
		{"array len over limit", 0, func(e *xdr.Encoder) error { return e.PutArrayLen(0, 0) }, xdr.ErrLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := xdr.NewEncoder(nil)
			if tt.limit >= 0 {
				e.SetLimit(tt.limit)
			}
			if err := tt.put(e); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if tt.limit >= 0 && e.Len() > tt.limit {
				t.Fatalf("encoder holds %d bytes past its limit of %d", e.Len(), tt.limit)
			}
		})
	}
}

func TestEncoderLimitExact(t *testing.T) {
	e := xdr.NewEncoder(nil)
	e.SetLimit(8)
	if err := e.PutString("abc", 3); err != nil {
		t.Fatalf("an item ending at the limit: %v", err)
	}
	if err := e.PutBool(true); !errors.Is(err, xdr.ErrLimit) {
		t.Fatalf("an item past the limit: %v", err)
	}
	if e.Len() != 8 {
		t.Fatalf("Len %d after a refused item, want 8", e.Len())
	}
}

func TestEncoderAppendAndReset(t *testing.T) {
	e := xdr.NewEncoder([]byte{0xaa})
	if err := e.PutUint32(1); err != nil {
		t.Fatal(err)
	}
	if want := hexBytes(0xaa, 0, 0, 0, 1); !bytes.Equal(e.Bytes(), want) {
		t.Fatalf("got %x, want %x", e.Bytes(), want)
	}
	e.Reset()
	if e.Len() != 0 {
		t.Fatalf("Len %d after Reset", e.Len())
	}
	var zero xdr.Encoder
	if err := zero.PutBool(false); err != nil || zero.Len() != 4 {
		t.Fatalf("zero Encoder: len %d, %v", zero.Len(), err)
	}
}

func TestDecode(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		get  func(d *xdr.Decoder) (any, error)
		want any
	}{
		{"uint32", hexBytes(1, 2, 3, 4), func(d *xdr.Decoder) (any, error) { return d.Uint32() }, uint32(0x01020304)},
		{"int32", hexBytes(0xff, 0xff, 0xff, 0xfe), func(d *xdr.Decoder) (any, error) { return d.Int32() }, int32(-2)},
		{"uint64", hexBytes(1, 2, 3, 4, 5, 6, 7, 8), func(d *xdr.Decoder) (any, error) { return d.Uint64() }, uint64(0x0102030405060708)},
		{"int64", bytes.Repeat([]byte{0xff}, 8), func(d *xdr.Decoder) (any, error) { return d.Int64() }, int64(-1)},
		{"float32", hexBytes(0x3f, 0x80, 0, 0), func(d *xdr.Decoder) (any, error) { return d.Float32() }, float32(1)},
		{"float64", hexBytes(0x3f, 0xf0, 0, 0, 0, 0, 0, 0), func(d *xdr.Decoder) (any, error) { return d.Float64() }, float64(1)},
		{"true", hexBytes(0, 0, 0, 1), func(d *xdr.Decoder) (any, error) { return d.Bool() }, true},
		{"false", hexBytes(0, 0, 0, 0), func(d *xdr.Decoder) (any, error) { return d.Bool() }, false},
		{"fixed opaque", hexBytes(9, 0, 0, 0), func(d *xdr.Decoder) (any, error) {
			b, err := d.FixedOpaque(1)
			return string(b), err
		}, "\x09"},
		{"fixed opaque into", hexBytes(1, 2, 3, 0), func(d *xdr.Decoder) (any, error) {
			var dst [3]byte
			err := d.FixedOpaqueInto(dst[:])
			return dst, err
		}, [3]byte{1, 2, 3}},
		{"opaque", hexBytes(0, 0, 0, 2, 7, 8, 0, 0), func(d *xdr.Decoder) (any, error) {
			b, err := d.Opaque(2)
			return string(b), err
		}, "\x07\x08"},
		{"string", hexBytes(0, 0, 0, 5, 'a', 'b', 'c', 'd', 'e', 0, 0, 0), func(d *xdr.Decoder) (any, error) { return d.String(xdr.Unbounded) }, "abcde"},
		{"array len", hexBytes(0, 0, 0, 1, 0, 0, 0, 0), func(d *xdr.Decoder) (any, error) { return d.ArrayLen(1) }, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := xdr.NewDecoder(tt.in)
			got, err := tt.get(d)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %#v, want %#v", got, tt.want)
			}
			if tt.name != "array len" && d.Len() != 0 {
				t.Fatalf("%d bytes left", d.Len())
			}
		})
	}
}

func TestDecodeErrors(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		get  func(d *xdr.Decoder) error
		want error
	}{
		{"uint32 short", hexBytes(0, 0, 0), func(d *xdr.Decoder) error { _, err := d.Uint32(); return err }, xdr.ErrShort},
		{"int32 short", nil, func(d *xdr.Decoder) error { _, err := d.Int32(); return err }, xdr.ErrShort},
		{"uint64 short", hexBytes(0, 0, 0, 0), func(d *xdr.Decoder) error { _, err := d.Uint64(); return err }, xdr.ErrShort},
		{"int64 short", nil, func(d *xdr.Decoder) error { _, err := d.Int64(); return err }, xdr.ErrShort},
		{"float32 short", nil, func(d *xdr.Decoder) error { _, err := d.Float32(); return err }, xdr.ErrShort},
		{"float64 short", nil, func(d *xdr.Decoder) error { _, err := d.Float64(); return err }, xdr.ErrShort},
		{"bool short", nil, func(d *xdr.Decoder) error { _, err := d.Bool(); return err }, xdr.ErrShort},
		{"bool of 2", hexBytes(0, 0, 0, 2), func(d *xdr.Decoder) error { _, err := d.Bool(); return err }, xdr.ErrBadBool},
		{"fixed opaque short", hexBytes(1), func(d *xdr.Decoder) error { _, err := d.FixedOpaque(2); return err }, xdr.ErrShort},
		{"fixed opaque padding short", hexBytes(1, 0), func(d *xdr.Decoder) error { _, err := d.FixedOpaque(1); return err }, xdr.ErrShort},
		{"fixed opaque negative", hexBytes(1, 0, 0, 0), func(d *xdr.Decoder) error { _, err := d.FixedOpaque(-1); return err }, xdr.ErrShort},
		{"fixed opaque into short", hexBytes(1), func(d *xdr.Decoder) error { return d.FixedOpaqueInto(make([]byte, 4)) }, xdr.ErrShort},
		{"opaque no length", hexBytes(0, 0), func(d *xdr.Decoder) error { _, err := d.Opaque(4); return err }, xdr.ErrShort},
		{"opaque over max", hexBytes(0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0), func(d *xdr.Decoder) error { _, err := d.Opaque(4); return err }, xdr.ErrTooLong},
		{"opaque past input", hexBytes(0xff, 0xff, 0xff, 0xff, 1), func(d *xdr.Decoder) error { _, err := d.Opaque(xdr.Unbounded); return err }, xdr.ErrShort},
		{"opaque padding short", hexBytes(0, 0, 0, 1, 1), func(d *xdr.Decoder) error { _, err := d.Opaque(4); return err }, xdr.ErrShort},
		{"string over max", hexBytes(0, 0, 0, 2, 'a', 'b', 0, 0), func(d *xdr.Decoder) error { _, err := d.String(1); return err }, xdr.ErrTooLong},
		{"array len short", nil, func(d *xdr.Decoder) error { _, err := d.ArrayLen(1); return err }, xdr.ErrShort},
		{"array len over max", hexBytes(0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0), func(d *xdr.Decoder) error { _, err := d.ArrayLen(1); return err }, xdr.ErrTooLong},
		{"array len past input", hexBytes(0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0), func(d *xdr.Decoder) error { _, err := d.ArrayLen(xdr.Unbounded); return err }, xdr.ErrShort},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.get(xdr.NewDecoder(tt.in)); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDecoderPosition(t *testing.T) {
	d := xdr.NewDecoder(hexBytes(0, 0, 0, 1, 2, 3))
	if _, err := d.Uint32(); err != nil {
		t.Fatal(err)
	}
	if d.Offset() != 4 || d.Len() != 2 || !bytes.Equal(d.Rest(), hexBytes(2, 3)) {
		t.Fatalf("offset %d len %d rest %x", d.Offset(), d.Len(), d.Rest())
	}
	if d.Len() != 2 {
		t.Fatal("Rest consumed input")
	}
}

func TestDecodedOpaqueIsACopy(t *testing.T) {
	in := hexBytes(0, 0, 0, 1, 9, 0, 0, 0)
	b, err := xdr.NewDecoder(in).Opaque(1)
	if err != nil {
		t.Fatal(err)
	}
	b[0] = 0
	if in[4] != 9 {
		t.Fatal("decoded opaque aliases the input")
	}
}

func TestFloatSpecialValues(t *testing.T) {
	for _, v := range []float64{math.Inf(1), math.Inf(-1), math.MaxFloat64, math.Copysign(0, -1)} {
		e := xdr.NewEncoder(nil)
		if err := e.PutFloat64(v); err != nil {
			t.Fatal(err)
		}
		got, err := xdr.NewDecoder(e.Bytes()).Float64()
		if err != nil || math.Float64bits(got) != math.Float64bits(v) {
			t.Fatalf("%v decoded as %v, %v", v, got, err)
		}
	}
}

type word uint32

func (w *word) MarshalXDR(e *xdr.Encoder) error { return e.PutUint32(uint32(*w)) }

func (w *word) UnmarshalXDR(d *xdr.Decoder) error {
	v, err := d.Uint32()
	*w = word(v)
	return err
}

type failing struct{}

var errFailing = errors.New("failing")

func (failing) MarshalXDR(*xdr.Encoder) error   { return errFailing }
func (failing) UnmarshalXDR(*xdr.Decoder) error { return errFailing }

func TestMarshalUnmarshal(t *testing.T) {
	w := word(42)
	b, err := xdr.Marshal(&w)
	if err != nil || !bytes.Equal(b, hexBytes(0, 0, 0, 42)) {
		t.Fatalf("Marshal: %x, %v", b, err)
	}
	var got word
	if err := xdr.Unmarshal(b, &got); err != nil || got != 42 {
		t.Fatalf("Unmarshal: %d, %v", got, err)
	}

	tests := []struct {
		name string
		in   []byte
		v    xdr.Unmarshaler
		want error
	}{
		{"trailing", hexBytes(0, 0, 0, 1, 0), new(word), xdr.ErrTrailing},
		{"short", hexBytes(0, 0), new(word), xdr.ErrShort},
		{"failing", nil, failing{}, errFailing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := xdr.Unmarshal(tt.in, tt.v); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}

	if b, err := xdr.Marshal(failing{}); !errors.Is(err, errFailing) || b != nil {
		t.Fatalf("Marshal of a failing value: %x, %v", b, err)
	}
}
