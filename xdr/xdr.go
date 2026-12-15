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

// Package xdr implements the External Data Representation of RFC 4506.
//
// Decoding never allocates more than the input can back: every length read
// from the wire is checked against both its declared maximum and the bytes
// left in the buffer.
package xdr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Unbounded is the maximum of a variable-length item declared without one.
const Unbounded = math.MaxUint32

var (
	// ErrShort is returned when the input ends inside an item.
	ErrShort = errors.New("xdr: short buffer")
	// ErrTooLong is returned for a length above the declared maximum.
	ErrTooLong = errors.New("xdr: length exceeds maximum")
	// ErrBadBool is returned for a boolean other than 0 or 1.
	ErrBadBool = errors.New("xdr: invalid boolean")
	// ErrBadUnion is returned for a union discriminant with no arm.
	ErrBadUnion = errors.New("xdr: invalid union discriminant")
	// ErrTrailing is returned by Unmarshal when bytes are left over.
	ErrTrailing = errors.New("xdr: trailing data")
	// ErrLimit is returned when encoding goes past an Encoder's limit.
	ErrLimit = errors.New("xdr: encoding exceeds limit")
)

// Marshaler is implemented by types that encode themselves.
type Marshaler interface {
	MarshalXDR(e *Encoder) error
}

// Unmarshaler is implemented by types that decode themselves.
type Unmarshaler interface {
	UnmarshalXDR(d *Decoder) error
}

// Marshal encodes v.
func Marshal(v Marshaler) ([]byte, error) {
	var e Encoder
	if err := v.MarshalXDR(&e); err != nil {
		return nil, err
	}
	return e.Bytes(), nil
}

// Unmarshal decodes b into v and requires all of b to be consumed.
func Unmarshal(b []byte, v Unmarshaler) error {
	d := NewDecoder(b)
	if err := v.UnmarshalXDR(d); err != nil {
		return err
	}
	if d.Len() != 0 {
		return fmt.Errorf("%w: %d bytes", ErrTrailing, d.Len())
	}
	return nil
}

func pad(n int) int {
	return (4 - n&3) & 3
}

// Encoder appends XDR items to a buffer. The zero value is ready to use.
type Encoder struct {
	buf     []byte
	limit   int
	limited bool
}

// NewEncoder returns an encoder appending to buf.
func NewEncoder(buf []byte) *Encoder {
	return &Encoder{buf: buf}
}

// SetLimit makes items that would take the buffer past n bytes fail with
// ErrLimit, as replies bounded by a negotiated size must.
func (e *Encoder) SetLimit(n int) {
	e.limit, e.limited = n, true
}

// Bytes returns the encoded bytes.
func (e *Encoder) Bytes() []byte {
	return e.buf
}

// Len returns the number of encoded bytes.
func (e *Encoder) Len() int {
	return len(e.buf)
}

// Reset empties the buffer, keeping its storage.
func (e *Encoder) Reset() {
	e.buf = e.buf[:0]
}

func (e *Encoder) room(n int) error {
	if e.limited && len(e.buf)+n > e.limit {
		return fmt.Errorf("%w: %d bytes past %d", ErrLimit, len(e.buf)+n-e.limit, e.limit)
	}
	return nil
}

// PutUint32 encodes an unsigned int.
func (e *Encoder) PutUint32(v uint32) error {
	if err := e.room(4); err != nil {
		return err
	}
	e.buf = binary.BigEndian.AppendUint32(e.buf, v)
	return nil
}

// PutInt32 encodes an int.
func (e *Encoder) PutInt32(v int32) error {
	return e.PutUint32(uint32(v))
}

// PutUint64 encodes an unsigned hyper.
func (e *Encoder) PutUint64(v uint64) error {
	if err := e.room(8); err != nil {
		return err
	}
	e.buf = binary.BigEndian.AppendUint64(e.buf, v)
	return nil
}

// PutInt64 encodes a hyper.
func (e *Encoder) PutInt64(v int64) error {
	return e.PutUint64(uint64(v))
}

// PutFloat32 encodes a float.
func (e *Encoder) PutFloat32(v float32) error {
	return e.PutUint32(math.Float32bits(v))
}

// PutFloat64 encodes a double.
func (e *Encoder) PutFloat64(v float64) error {
	return e.PutUint64(math.Float64bits(v))
}

// PutBool encodes a bool.
func (e *Encoder) PutBool(v bool) error {
	if v {
		return e.PutUint32(1)
	}
	return e.PutUint32(0)
}

// PutFixedOpaque encodes fixed-length opaque data.
func (e *Encoder) PutFixedOpaque(b []byte) error {
	if err := e.room(len(b) + pad(len(b))); err != nil {
		return err
	}
	e.buf = append(e.buf, b...)
	e.buf = append(e.buf, make([]byte, pad(len(b)))...)
	return nil
}

// PutOpaque encodes variable-length opaque data of at most max bytes.
func (e *Encoder) PutOpaque(b []byte, max uint32) error {
	if uint64(len(b)) > uint64(max) {
		return fmt.Errorf("%w: %d > %d", ErrTooLong, len(b), max)
	}
	if err := e.PutUint32(uint32(len(b))); err != nil {
		return err
	}
	return e.PutFixedOpaque(b)
}

// PutString encodes a string of at most max bytes.
func (e *Encoder) PutString(s string, max uint32) error {
	if uint64(len(s)) > uint64(max) {
		return fmt.Errorf("%w: %d > %d", ErrTooLong, len(s), max)
	}
	if err := e.PutUint32(uint32(len(s))); err != nil {
		return err
	}
	if err := e.room(len(s) + pad(len(s))); err != nil {
		return err
	}
	e.buf = append(e.buf, s...)
	e.buf = append(e.buf, make([]byte, pad(len(s)))...)
	return nil
}

// PutArrayLen encodes the length of a variable-length array of at most
// max elements.
func (e *Encoder) PutArrayLen(n int, max uint32) error {
	if uint64(n) > uint64(max) {
		return fmt.Errorf("%w: %d elements > %d", ErrTooLong, n, max)
	}
	return e.PutUint32(uint32(n))
}

// Decoder reads XDR items from a buffer.
type Decoder struct {
	buf []byte
	off int
}

// NewDecoder returns a decoder reading b.
func NewDecoder(b []byte) *Decoder {
	return &Decoder{buf: b}
}

// Len returns the number of bytes left.
func (d *Decoder) Len() int {
	return len(d.buf) - d.off
}

// Offset returns the number of bytes consumed.
func (d *Decoder) Offset() int {
	return d.off
}

// Rest returns the bytes left, without consuming them.
func (d *Decoder) Rest() []byte {
	return d.buf[d.off:]
}

func (d *Decoder) take(n int) ([]byte, error) {
	if n < 0 || n > d.Len() {
		return nil, ErrShort
	}
	b := d.buf[d.off : d.off+n]
	d.off += n
	return b, nil
}

// Uint32 decodes an unsigned int.
func (d *Decoder) Uint32() (uint32, error) {
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

// Int32 decodes an int.
func (d *Decoder) Int32() (int32, error) {
	v, err := d.Uint32()
	return int32(v), err
}

// Uint64 decodes an unsigned hyper.
func (d *Decoder) Uint64() (uint64, error) {
	b, err := d.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// Int64 decodes a hyper.
func (d *Decoder) Int64() (int64, error) {
	v, err := d.Uint64()
	return int64(v), err
}

// Float32 decodes a float.
func (d *Decoder) Float32() (float32, error) {
	v, err := d.Uint32()
	return math.Float32frombits(v), err
}

// Float64 decodes a double.
func (d *Decoder) Float64() (float64, error) {
	v, err := d.Uint64()
	return math.Float64frombits(v), err
}

// Bool decodes a bool.
func (d *Decoder) Bool() (bool, error) {
	v, err := d.Uint32()
	if err != nil {
		return false, err
	}
	switch v {
	case 0:
		return false, nil
	case 1:
		return true, nil
	}
	return false, fmt.Errorf("%w: %d", ErrBadBool, v)
}

// FixedOpaque decodes n bytes of fixed-length opaque data into a copy.
func (d *Decoder) FixedOpaque(n int) ([]byte, error) {
	b, err := d.take(n)
	if err != nil {
		return nil, err
	}
	if _, err := d.take(pad(n)); err != nil {
		return nil, err
	}
	return append([]byte(nil), b...), nil
}

// FixedOpaqueInto decodes len(dst) bytes of fixed-length opaque data.
func (d *Decoder) FixedOpaqueInto(dst []byte) error {
	b, err := d.FixedOpaque(len(dst))
	if err != nil {
		return err
	}
	copy(dst, b)
	return nil
}

func (d *Decoder) length(max uint32) (int, error) {
	n, err := d.Uint32()
	if err != nil {
		return 0, err
	}
	if n > max {
		return 0, fmt.Errorf("%w: %d > %d", ErrTooLong, n, max)
	}
	if uint64(n) > uint64(d.Len()) {
		return 0, ErrShort
	}
	return int(n), nil
}

// Opaque decodes variable-length opaque data of at most max bytes.
func (d *Decoder) Opaque(max uint32) ([]byte, error) {
	n, err := d.length(max)
	if err != nil {
		return nil, err
	}
	return d.FixedOpaque(n)
}

// String decodes a string of at most max bytes.
func (d *Decoder) String(max uint32) (string, error) {
	b, err := d.Opaque(max)
	return string(b), err
}

// ArrayLen decodes the length of a variable-length array of at most max
// elements, each encoding to at least 4 bytes, so that a caller can
// allocate the result without trusting the length.
func (d *Decoder) ArrayLen(max uint32) (int, error) {
	n, err := d.Uint32()
	if err != nil {
		return 0, err
	}
	if n > max {
		return 0, fmt.Errorf("%w: %d elements > %d", ErrTooLong, n, max)
	}
	if uint64(n)*4 > uint64(d.Len()) {
		return 0, ErrShort
	}
	return int(n), nil
}
