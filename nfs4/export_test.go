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

// Device is a device the client opens for block layouts.
type Device = blockDevice

// OpenDevice opens a device as the client does.
var OpenDevice = openDevice

// SetVolumes makes the client find the devices of block layouts in dev
// and sys as it finds them in /dev and /sys on Linux, opened with open;
// with a nil open, it finds none and asks for files layouts only. The
// function returned restores what the client did.
func SetVolumes(dev, sys string, open func(path string, write bool) (Device, error)) (restore func()) {
	old := volumes
	volumes = nil
	if open != nil {
		volumes = sysVolumes{dev: dev, sys: sys, open: open}
	}
	return func() { volumes = old }
}

// WaitFences waits for the SCSI preemptions s started.
func WaitFences(s *Server) { s.st.fences.Wait() }
