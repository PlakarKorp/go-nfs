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
	"fmt"
	"slices"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// Bitmap returns the bitmap4 of a set of attribute or operation
// numbers.
func Bitmap(bits ...uint32) Bitmap4 {
	var b Bitmap4
	for _, n := range bits {
		w := int(n / 32)
		for len(b) <= w {
			b = append(b, 0)
		}
		b[w] |= 1 << (n % 32)
	}
	return b
}

// Has reports whether bit n is set.
func (b Bitmap4) Has(n uint32) bool {
	w := int(n / 32)
	return w < len(b) && b[w]&(1<<(n%32)) != 0
}

// Bits returns the set bits in increasing order.
func (b Bitmap4) Bits() []uint32 {
	var out []uint32
	for w, v := range b {
		for i := uint32(0); i < 32; i++ {
			if v&(1<<i) != 0 {
				out = append(out, uint32(w)*32+i)
			}
		}
	}
	return out
}

// And returns the bits set in both b and o.
func (b Bitmap4) And(o Bitmap4) Bitmap4 {
	out := make(Bitmap4, min(len(b), len(o)))
	for i := range out {
		out[i] = b[i] & o[i]
	}
	for len(out) > 0 && out[len(out)-1] == 0 {
		out = out[:len(out)-1]
	}
	return out
}

// Attrs are attribute values by attribute number, each of the type of
// the matching fattr4_* typedef: *Fattr4Size for FATTR4_SIZE...
type Attrs map[uint32]any

// ErrAttrNotSupp is returned when decoding an attribute this package
// does not know.
type ErrAttrNotSupp struct{ Attr uint32 }

func (e *ErrAttrNotSupp) Error() string { return fmt.Sprintf("nfs4: unsupported attribute %d", e.Attr) }

// Encode returns the fattr4 of the attributes.
func (a Attrs) Encode() (Fattr4, error) {
	bits := make([]uint32, 0, len(a))
	for n := range a {
		bits = append(bits, n)
	}
	slices.Sort(bits)
	var e xdr.Encoder
	for _, n := range bits {
		m, ok := a[n].(xdr.Marshaler)
		if !ok {
			return Fattr4{}, fmt.Errorf("nfs4: attribute %d: %T is not encodable", n, a[n])
		}
		if err := m.MarshalXDR(&e); err != nil {
			return Fattr4{}, fmt.Errorf("nfs4: attribute %d: %w", n, err)
		}
	}
	return Fattr4{Attrmask: Bitmap(bits...), AttrVals: e.Bytes()}, nil
}

// DecodeAttrs decodes a fattr4.
func DecodeAttrs(f *Fattr4) (Attrs, error) {
	d := xdr.NewDecoder(f.AttrVals)
	a := Attrs{}
	for _, n := range f.Attrmask.Bits() {
		mk, ok := attrTypes[n]
		if !ok {
			return a, &ErrAttrNotSupp{Attr: n}
		}
		v := mk()
		if err := v.UnmarshalXDR(d); err != nil {
			return a, fmt.Errorf("nfs4: attribute %d: %w", n, err)
		}
		a[n] = v
	}
	if d.Len() != 0 {
		return a, fmt.Errorf("nfs4: %d bytes after the attributes", d.Len())
	}
	return a, nil
}

// Get returns attribute n as a T, and whether it is present.
func Get[T any](a Attrs, n uint32) (T, bool) {
	var zero T
	v, ok := a[n]
	if !ok {
		return zero, false
	}
	p, ok := v.(*T)
	if !ok {
		return zero, false
	}
	return *p, true
}

// Set sets attribute n.
func Set[T any](a Attrs, n uint32, v T) {
	a[n] = &v
}
