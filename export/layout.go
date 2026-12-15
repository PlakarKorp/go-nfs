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

package export

import (
	"errors"
	"fmt"

	"github.com/PlakarKorp/go-nfs/vfs"
)

// checkBlock checks that the file system serves the block or SCSI
// layout of e, its only one.
func (e *Export) checkBlock() error {
	l := e.Layouts[0]
	switch {
	case len(e.Layouts) > 1:
		return errors.New("block and SCSI layouts with others")
	case len(e.DataServers) > 0:
		return fmt.Errorf("layout type %d with data servers", l)
	}
	if _, ok := e.FS.(vfs.BlockLayouts); !ok {
		return fmt.Errorf("layout type %d: the file system has no block device", l)
	}
	if _, ok := e.FS.(vfs.PersistentReservations); !ok && l == LayoutSCSI {
		return errors.New("SCSI layout: the file system has no persistent reservations")
	}
	return nil
}
