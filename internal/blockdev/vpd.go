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

package blockdev

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Code sets and designator types of SPC-4 7.8.6, those RFC 8154 2.3.1
// names logical units with.
const (
	CodeSetBinary = 1
	TypeEUI64     = 2
	TypeNAA       = 3
)

// Designator is a name of a SCSI logical unit, from its Device
// Identification VPD page (page 0x83).
type Designator struct {
	CodeSet uint8
	Type    uint8
	ID      []byte
}

// ErrNoDesignator is a VPD page naming no logical unit as RFC 8154
// clients find them.
var ErrNoDesignator = errors.New("blockdev: no NAA or EUI-64 logical unit designator")

// LUName returns the designator pNFS SCSI layouts name the logical unit
// of a VPD page 0x83 by: binary NAA or EUI-64 associated with the
// logical unit, the ones Linux clients look devices up by.
func LUName(page []byte) (Designator, error) {
	if len(page) < 4 || page[1] != 0x83 {
		return Designator{}, fmt.Errorf("blockdev: not a device identification VPD page")
	}
	end := min(len(page), 4+(int(page[2])<<8|int(page[3])))
	var found []Designator
	for p := page[4:end]; len(p) >= 4; {
		n := int(p[3])
		if len(p) < 4+n {
			return Designator{}, fmt.Errorf("blockdev: truncated VPD page 0x83")
		}
		d := Designator{CodeSet: p[0] & 0xf, Type: p[1] & 0xf, ID: p[4 : 4+n]}
		if p[1]>>4&3 == 0 && d.CodeSet == CodeSetBinary && (d.Type == TypeNAA || d.Type == TypeEUI64) {
			found = append(found, d)
		}
		p = p[4+n:]
	}
	for _, typ := range []uint8{TypeNAA, TypeEUI64} {
		for _, d := range found {
			if d.Type == typ {
				return d, nil
			}
		}
	}
	return Designator{}, ErrNoDesignator
}

// SysRoot is where sysfs is mounted.
var SysRoot = "/sys"

// VPD83 returns the Device Identification VPD page the kernel read from
// the SCSI disk at path.
func VPD83(path string) ([]byte, error) {
	dev, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("blockdev: %w", err)
	}
	f, err := os.Open(filepath.Join(SysRoot, "block", filepath.Base(dev), "device", "vpd_pg83"))
	if err != nil {
		return nil, fmt.Errorf("blockdev: %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()                     // read only
	page, err := io.ReadAll(io.LimitReader(f, 4+0xffff)) // the largest page there is
	if err != nil {
		return nil, fmt.Errorf("blockdev: %s: %w", path, err)
	}
	return page, nil
}
