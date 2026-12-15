//go:build unix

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

package server_test

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/server"
)

// TestDescriptorExhaustion runs out of descriptors under the listener:
// it keeps serving once some are back. Linux then serves the connection
// it could not accept, macOS drops it.
func TestDescriptorExhaustion(t *testing.T) {
	errc := make(chan error, 1)
	s := start(t, server.Config{Exports: exports(), Addr: "127.0.0.1:0", OnError: func(err error) { errc <- err }})

	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	var held []*os.File
	release := func() {
		for _, f := range held {
			_ = f.Close()
		}
		held = nil
	}
	defer release()
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim) }()
	first, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	held = append(held, first)
	low := lim
	low.Cur = uint64(first.Fd()) + 8
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			if !errors.Is(err, syscall.EMFILE) {
				t.Fatal(err)
			}
			break
		}
		held = append(held, f)
	}
	// One descriptor for the client, none left for accept.
	_ = held[len(held)-1].Close()
	held = held[:len(held)-1]
	refused, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	release()
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	nc, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := rpc.NewStreamConn(nc, nil)
	defer c.Close()
	if err := c.Call(context.Background(), nil, nfs3.NFS_PROGRAM, nfs3.NFS_V3, 0, nil, nil); err != nil {
		t.Fatalf("null call: %v", err)
	}
	select {
	case err := <-errc:
		t.Fatalf("reported %v", err)
	default:
	}
}
