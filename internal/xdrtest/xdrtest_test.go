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

package xdrtest_test

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-nfs/internal/xdrtest"
	"github.com/PlakarKorp/go-nfs/xdr"
)

// fakeTB records the first Fatalf and stops the calling goroutine, as
// testing.T does.
type fakeTB struct {
	testing.TB
	msg string
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func check(fn func(tb testing.TB)) string {
	f := &fakeTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(f)
	}()
	<-done
	return f.msg
}

type mode int

const (
	good          mode = iota
	marshalFails       // MarshalXDR always fails
	ignoresLimit       // MarshalXDR drops the encoder's errors
	unmarshalFail      // UnmarshalXDR always fails
	lossy              // UnmarshalXDR decodes another value
	lenient            // UnmarshalXDR accepts truncated input
	badUnion           // both directions fail with ErrBadUnion
)

type codec struct {
	mode mode
	v    uint32
}

func (c *codec) MarshalXDR(e *xdr.Encoder) error {
	switch c.mode {
	case marshalFails:
		return errors.New("cannot marshal")
	case ignoresLimit:
		_ = e.PutUint32(c.v)
		return nil
	case badUnion:
		return fmt.Errorf("u: %w", xdr.ErrBadUnion)
	}
	return e.PutUint32(c.v)
}

func (c *codec) UnmarshalXDR(d *xdr.Decoder) error {
	switch c.mode {
	case unmarshalFail:
		return errors.New("cannot unmarshal")
	case badUnion:
		return fmt.Errorf("u: %w", xdr.ErrBadUnion)
	case lenient:
		if d.Len() < 4 {
			_, err := d.FixedOpaque(d.Len())
			return err
		}
	}
	v, err := d.Uint32()
	if c.mode == lossy {
		v++
	}
	c.v = v
	return err
}

func fresh(m mode) func() *codec {
	return func() *codec { return &codec{mode: m} }
}

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		v     *codec
		fresh mode
		want  string // "" for success
	}{
		{"valid", &codec{v: 7}, good, ""},
		{"marshal fails", &codec{mode: marshalFails}, good, "marshal *xdrtest_test.codec:"},
		{"limit ignored", &codec{mode: ignoresLimit}, good, "under limit 0 of 4"},
		{"unmarshal fails", &codec{}, unmarshalFail, "unmarshal *xdrtest_test.codec: cannot"},
		{"re-marshal fails", &codec{}, marshalFails, "re-marshal"},
		{"lossy", &codec{v: 1}, lossy, "does not round-trip"},
		{"truncation accepted", &codec{v: 1}, lenient, "truncated to 0 of 4 bytes succeeded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := check(func(tb testing.TB) { xdrtest.RoundTrip(tb, tt.v, fresh(tt.fresh)) })
			if tt.want == "" && got != "" || !strings.Contains(got, tt.want) {
				t.Fatalf("got failure %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBadUnion(t *testing.T) {
	disc := []byte{0x80, 0, 0, 1}
	tests := []struct {
		name  string
		v     *codec
		fresh mode
		want  string
	}{
		{"rejected both ways", &codec{mode: badUnion}, badUnion, ""},
		{"encodes", &codec{}, badUnion, "marshal *xdrtest_test.codec with a bad discriminant"},
		{"decodes", &codec{mode: badUnion}, good, "unmarshal *xdrtest_test.codec with a bad discriminant"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := check(func(tb testing.TB) { xdrtest.BadUnion(tb, tt.v, disc, fresh(tt.fresh)) })
			if tt.want == "" && got != "" || !strings.Contains(got, tt.want) {
				t.Fatalf("got failure %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRealT(t *testing.T) {
	xdrtest.RoundTrip(t, &codec{v: 3}, fresh(good))
	xdrtest.BadUnion(t, &codec{mode: badUnion}, []byte{0, 0, 0, 0}, fresh(badUnion))
}

func TestEncode(t *testing.T) {
	// Encode must not fail the test whether or not the value encodes.
	xdrtest.Encode(&codec{mode: marshalFails})
	xdrtest.Encode(&codec{v: 1})
}

func TestPtr(t *testing.T) {
	v := 5
	p := xdrtest.Ptr(v)
	*p = 6
	if v != 5 || *p != 6 {
		t.Fatalf("Ptr shares its argument: %d, %d", v, *p)
	}
}
