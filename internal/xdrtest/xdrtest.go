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

// Package xdrtest checks XDR codecs: the tests xdrgen generates use it.
package xdrtest

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// Codec is a type that encodes and decodes itself.
type Codec interface {
	xdr.Marshaler
	xdr.Unmarshaler
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }

// RoundTrip checks that v encodes, that encoding fails with ErrLimit
// under every shorter limit, that the encoding decodes into fresh() and
// re-encodes identically, and that decoding any truncation fails.
func RoundTrip[T Codec](t testing.TB, v T, fresh func() T) {
	t.Helper()
	b, err := xdr.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	for n := range len(b) {
		e := xdr.NewEncoder(nil)
		e.SetLimit(n)
		if err := v.MarshalXDR(e); !errors.Is(err, xdr.ErrLimit) {
			t.Fatalf("marshal %T under limit %d of %d: %v", v, n, len(b), err)
		}
	}
	u := fresh()
	if err := xdr.Unmarshal(b, u); err != nil {
		t.Fatalf("unmarshal %T: %v", v, err)
	}
	b2, err := xdr.Marshal(u)
	if err != nil {
		t.Fatalf("re-marshal %T: %v", v, err)
	}
	if !bytes.Equal(b, b2) {
		t.Fatalf("%T does not round-trip:\n%x\n%x", v, b, b2)
	}
	for n := range len(b) {
		if err := xdr.Unmarshal(b[:n], fresh()); err == nil {
			t.Fatalf("unmarshal %T truncated to %d of %d bytes succeeded", v, n, len(b))
		}
	}
}

// Encode encodes v whether or not it is valid, for values whose zero arms
// may not encode.
func Encode(v xdr.Marshaler) {
	_, _ = xdr.Marshal(v) // only the code paths matter
}

// BadUnion checks that v, a union with no arm for its discriminant, fails
// to encode, and that disc, that discriminant encoded, fails to decode.
func BadUnion[T Codec](t testing.TB, v T, disc []byte, fresh func() T) {
	t.Helper()
	if _, err := xdr.Marshal(v); !errors.Is(err, xdr.ErrBadUnion) {
		t.Fatalf("marshal %T with a bad discriminant: %v", v, err)
	}
	if err := xdr.Unmarshal(disc, fresh()); !errors.Is(err, xdr.ErrBadUnion) {
		t.Fatalf("unmarshal %T with a bad discriminant: %v", v, err)
	}
}
