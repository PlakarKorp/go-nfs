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
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/PlakarKorp/go-nfs/internal/blockdev"
)

// blockDevice is a block device opened by sysVolumes.
type blockDevice interface {
	volume
	Size() uint64
	Register(old, new uint64, ignore bool) error
}

// openDevice opens a device with O_DIRECT.
func openDevice(path string, write bool) (blockDevice, error) {
	d, err := blockdev.Open(path, write)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// sysVolumes finds devices as Linux names them: block devices in
// sys/block, their nodes in dev, SCSI disks by name in dev/disk/by-id.
type sysVolumes struct {
	dev, sys string
	open     func(path string, write bool) (blockDevice, error)
}

// maxSigComponent bounds the signature components the client reads.
const maxSigComponent = 4096

// errNoDevice is a volume the client finds no device of.
var errNoDevice = errors.New("nfs4: no device for the volume")

// bySignature implements volumeOpener, looking at every block device.
func (s sysVolumes) bySignature(sigs []PnfsBlockSigComponent4) (volume, error) {
	ents, err := os.ReadDir(filepath.Join(s.sys, "block"))
	if err != nil {
		return nil, fmt.Errorf("nfs4: %w", err)
	}
	for _, ent := range ents {
		path := filepath.Join(s.dev, ent.Name())
		d, err := s.open(path, false)
		if err != nil {
			continue
		}
		match := hasSignature(d, sigs)
		_ = d.Close() // read only
		if match {
			return s.open(path, true)
		}
	}
	return nil, errNoDevice
}

// hasSignature reports whether device d holds signature sigs.
func hasSignature(d blockDevice, sigs []PnfsBlockSigComponent4) bool {
	size := int64(d.Size())
	for _, c := range sigs {
		off := int64(c.BscSigOffset)
		if off < 0 {
			off += size
		}
		n := int64(len(c.BscContents))
		if off < 0 || n > maxSigComponent || off+n > size {
			return false
		}
		start, end := off/blockAlign*blockAlign, (off+n+blockAlign-1)/blockAlign*blockAlign
		b := make([]byte, end-start)
		if _, err := d.ReadAt(b, start); err != nil || !bytes.Equal(b[off-start:off-start+n], c.BscContents) {
			return false
		}
	}
	return len(sigs) > 0
}

// scsiDevice is a SCSI disk with the client's key registered.
type scsiDevice struct {
	blockDevice
	key uint64
}

// Close unregisters the key and closes the device, RFC 8154 2.4.10.3.
func (d *scsiDevice) Close() error {
	return errors.Join(d.Register(d.key, 0, false), d.blockDevice.Close())
}

// byName implements volumeOpener: NAA and EUI-64 names, binary, as
// Linux's client looks them up by.
func (s sysVolumes) byName(v *PnfsScsiBaseVolumeInfo4) (volume, error) {
	n := len(v.SbvDesignator)
	naa := v.SbvDesignatorType == PS_DESIGNATOR_NAA && (n == 8 || n == 16)
	eui := v.SbvDesignatorType == PS_DESIGNATOR_EUI64 && (n == 8 || n == 12 || n == 16)
	if v.SbvCodeSet != PS_CODE_SET_BINARY || !naa && !eui {
		return nil, fmt.Errorf("nfs4: SCSI designator type %d, code set %d: %w", v.SbvDesignatorType, v.SbvCodeSet, errNoDevice)
	}
	id := hex.EncodeToString(v.SbvDesignator)
	for _, name := range []string{"dm-uuid-mpath-0x" + id, "wwn-0x" + id, "nvme-eui." + id} {
		d, err := s.open(filepath.Join(s.dev, "disk", "by-id", name), true)
		if err != nil {
			continue
		}
		if err := d.Register(0, uint64(v.SbvPrKey), true); err != nil {
			_ = d.Close() // the registration error says more
			return nil, fmt.Errorf("nfs4: registering with %s: %w", name, err)
		}
		return &scsiDevice{blockDevice: d, key: uint64(v.SbvPrKey)}, nil
	}
	return nil, fmt.Errorf("nfs4: SCSI disk %s: %w", id, errNoDevice)
}
