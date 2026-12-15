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

package nsm

import (
	"context"
	"errors"
	"fmt"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// ErrFailed is the error of a request the status monitor refused.
var ErrFailed = errors.New("nsm: request failed")

// Caller makes RPC calls: an *rpc.Client.
type Caller interface {
	Call(ctx context.Context, prog, vers, proc uint32, args xdr.Marshaler, res xdr.Unmarshaler) error
}

// Client talks to a status monitor.
type Client struct {
	C Caller
}

func (c *Client) statRes(ctx context.Context, proc uint32, args xdr.Marshaler, what string) (int32, error) {
	var res SmStatRes
	if err := c.C.Call(ctx, SM_PROG, SM_VERS, proc, args, &res); err != nil {
		return 0, fmt.Errorf("nsm: %s: %w", what, err)
	}
	if res.ResStat != StatSucc {
		return res.State, fmt.Errorf("%s: %w", what, ErrFailed)
	}
	return res.State, nil
}

// Stat returns the monitor's state if it could monitor host.
func (c *Client) Stat(ctx context.Context, host string) (int32, error) {
	return c.statRes(ctx, SM_STAT, &SmName{MonName: host}, "stat")
}

// Mon asks the monitor to watch a host and call my_id back when it
// reboots, and returns the monitor's state.
func (c *Client) Mon(ctx context.Context, m *Mon) (int32, error) {
	return c.statRes(ctx, SM_MON, m, "mon")
}

func (c *Client) stat(ctx context.Context, proc uint32, args xdr.Marshaler, what string) (int32, error) {
	var res SmStat
	if err := c.C.Call(ctx, SM_PROG, SM_VERS, proc, args, &res); err != nil {
		return 0, fmt.Errorf("nsm: %s: %w", what, err)
	}
	return res.State, nil
}

// Unmon stops one monitoring and returns the monitor's state.
func (c *Client) Unmon(ctx context.Context, id *MonId) (int32, error) {
	return c.stat(ctx, SM_UNMON, id, "unmon")
}

// UnmonAll stops the monitoring of every host for a caller and returns
// the monitor's state.
func (c *Client) UnmonAll(ctx context.Context, my *MyId) (int32, error) {
	return c.stat(ctx, SM_UNMON_ALL, my, "unmon_all")
}

// SimuCrash makes the monitor behave as if it had restarted.
func (c *Client) SimuCrash(ctx context.Context) error {
	if err := c.C.Call(ctx, SM_PROG, SM_VERS, SM_SIMU_CRASH, nil, nil); err != nil {
		return fmt.Errorf("nsm: simu_crash: %w", err)
	}
	return nil
}

// Notify tells the monitor that host restarted with a new state.
func (c *Client) Notify(ctx context.Context, host string, state int32) error {
	if err := c.C.Call(ctx, SM_PROG, SM_VERS, SM_NOTIFY, &StatChge{MonName: host, State: state}, nil); err != nil {
		return fmt.Errorf("nsm: notify: %w", err)
	}
	return nil
}
