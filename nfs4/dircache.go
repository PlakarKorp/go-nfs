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
	"context"
	"slices"
	"strings"

	"github.com/PlakarKorp/go-nfs/xdr"
)

// dirCache is what a directory delegation lets the client keep of a
// directory: entries looked up or read, all of them once complete.
type dirCache struct {
	sid      Stateid4
	entries  map[string]*DirEntry
	complete bool
}

// dirFill tracks a call whose answer may enter the cache of directory
// key: a callback about the directory meanwhile makes the answer stale.
type dirFill struct {
	n         int
	disturbed bool
}

// dirNotifications are those the client applies to its cache.
var dirNotifications = Bitmap(uint32(NOTIFY4_REMOVE_ENTRY), uint32(NOTIFY4_ADD_ENTRY), uint32(NOTIFY4_RENAME_ENTRY))

// forgetGrants drops the directory delegations and layouts of a client
// ID the server no longer has.
func (c *Client) forgetGrants() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.dirs)
	for _, l := range c.layouts {
		l.let()
	}
	clear(c.layouts)
}

// delegating reports whether the client uses directory delegations.
func (c *Client) delegating() bool { return c.opts.DirDelegations && c.minor > 0 }

// fillStart starts a call whose answer may be cached for directory key.
func (c *Client) fillStart(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.fills[key]
	if f == nil {
		f = &dirFill{}
		c.fills[key] = f
	}
	f.n++
}

// fillEnd ends it and reports whether a callback came meanwhile.
func (c *Client) fillEnd(key string) bool {
	f := c.fills[key]
	f.n--
	if f.n == 0 {
		delete(c.fills, key)
	}
	return f.disturbed
}

// disturb marks the calls under way for directory key stale. Called
// with c.mu.
func (c *Client) disturb(key string) {
	if f := c.fills[key]; f != nil {
		f.disturbed = true
	}
}

// dirRecalled handles CB_RECALL of a directory delegation.
func (c *Client) dirRecalled(a *CBRECALL4args) Nfsstat4 {
	key := string(a.Fh)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.disturb(key)
	d := c.dirs[key]
	if d == nil || d.sid.Other != a.Stateid.Other {
		return NFS4ERR_BAD_STATEID
	}
	delete(c.dirs, key)
	c.stats.recalls.Add(1)
	c.returnDir(a.Fh, d.sid)
	return NFS4_OK
}

// returnDir returns a directory delegation in the background: the
// server waits for it. Called with c.mu.
func (c *Client) returnDir(fh []byte, sid Stateid4) {
	c.later(func(ctx context.Context) { c.delegReturn(ctx, fh, sid) })
}

// delegReturn returns a directory delegation, or frees it if the server
// revoked it meanwhile.
func (c *Client) delegReturn(ctx context.Context, fh []byte, sid Stateid4) {
	_, err := c.Compound(ctx, []NfsArgop4{opPutfh(fh), {Argop: OP_DELEGRETURN, Opdelegreturn: &DELEGRETURN4args{DelegStateid: sid}}})
	if StatusOf(err) == NFS4ERR_DELEG_REVOKED {
		c.freeStateid(ctx, sid)
	}
}

// freeStateid frees a revoked stateid, RFC 8881 8.11.2, and reports
// whether the server still has it live.
func (c *Client) freeStateid(ctx context.Context, sid Stateid4) bool {
	_, err := c.Compound(ctx, []NfsArgop4{{Argop: OP_FREE_STATEID, OpfreeStateid: &FREESTATEID4args{FsaStateid: sid}}})
	return StatusOf(err) == NFS4ERR_LOCKS_HELD
}

// stateRevoked handles SEQ4_STATUS_RECALLABLE_STATE_REVOKED: the server
// took back delegations or layouts the client had not returned. Not
// knowing which, the client drops them all, freeing those revoked and
// returning the others.
func (c *Client) stateRevoked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.freeing || len(c.dirs)+len(c.layouts) == 0 {
		return
	}
	c.freeing = true
	dirs := make(map[string]Stateid4, len(c.dirs))
	for key, d := range c.dirs {
		c.disturb(key)
		dirs[key] = d.sid
	}
	clear(c.dirs)
	var layouts []*layout
	for _, l := range c.layouts {
		l.let()
		layouts = append(layouts, l)
	}
	clear(c.layouts)
	c.later(func(ctx context.Context) {
		for key, sid := range dirs {
			if c.freeStateid(ctx, sid) {
				c.delegReturn(ctx, []byte(key), sid)
			}
		}
		for _, l := range layouts {
			if c.freeStateid(ctx, l.sid) {
				c.returnLayout(ctx, l)
			}
		}
		c.mu.Lock()
		c.freeing = false
		c.mu.Unlock()
	})
}

// dirNotified applies CB_NOTIFY to the cache of a delegated directory.
func (c *Client) dirNotified(a *CBNOTIFY4args) Nfsstat4 {
	key := string(a.CnaFh)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.disturb(key)
	d := c.dirs[key]
	if d == nil || d.sid.Other != a.CnaStateid.Other {
		return NFS4ERR_BAD_STATEID
	}
	c.stats.notifications.Add(1)
	for i := range a.CnaChanges {
		if !c.apply(d, &a.CnaChanges[i]) {
			// What is cached can no longer be trusted, the delegation
			// still holds.
			d.entries, d.complete = map[string]*DirEntry{}, false
			break
		}
	}
	return NFS4_OK
}

// apply applies one notification to d. Called with c.mu.
func (c *Client) apply(d *dirCache, n *Notify4) bool {
	dec := xdr.NewDecoder(n.NotifyVals)
	for _, t := range n.NotifyMask.Bits() {
		switch NotifyType4(t) {
		case NOTIFY4_REMOVE_ENTRY:
			var r NotifyRemove4
			if r.UnmarshalXDR(dec) != nil {
				return false
			}
			delete(d.entries, string(r.NrmOldEntry.NeFile))
		case NOTIFY4_ADD_ENTRY:
			var a NotifyAdd4
			if a.UnmarshalXDR(dec) != nil {
				return false
			}
			c.added(d, &a)
		case NOTIFY4_RENAME_ENTRY:
			var r NotifyRename4
			if r.UnmarshalXDR(dec) != nil {
				return false
			}
			delete(d.entries, string(r.NrnOldEntry.NrmOldEntry.NeFile))
			c.added(d, &r.NrnNewEntry)
		default:
			return false
		}
	}
	return true
}

// added enters a new entry; one without a handle and a type leaves the
// cache incomplete. Called with c.mu.
func (c *Client) added(d *dirCache, a *NotifyAdd4) {
	for _, o := range a.NadOldEntry {
		delete(d.entries, string(o.NrmOldEntry.NeFile))
	}
	name := string(a.NadNewEntry.NeFile)
	e, ok := c.entryOf(name, &a.NadNewEntry.NeAttrs)
	if !ok {
		delete(d.entries, name)
		d.complete = false
		return
	}
	d.entries[name] = e
}

// entryOf decodes the entry of a READDIR or a notification, ok if it has
// the handle and type the cache needs.
func (c *Client) entryOf(name string, fa *Fattr4) (*DirEntry, bool) {
	a, err := c.attrOf(fa)
	if err != nil {
		return nil, false
	}
	e := &DirEntry{name: name, Attr: *a}
	if attrs, err := DecodeAttrs(fa); err == nil {
		if h, ok := Get[Fattr4Filehandle](attrs, FATTR4_FILEHANDLE); ok {
			e.Handle = []byte(h)
		}
	}
	return e, e.Handle != nil && a.Type != 0
}

// cachedLookup answers a LOOKUP from the cache: the entry, or found
// false and absent true for a name a complete cache lacks.
func (c *Client) cachedLookup(dir []byte, name string) (e DirEntry, found, absent bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.dirs[string(dir)]
	switch {
	case d == nil:
		return DirEntry{}, false, false
	case d.entries[name] != nil:
		c.stats.dirHits.Add(1)
		return *d.entries[name], true, false
	case d.complete:
		c.stats.dirHits.Add(1)
		return DirEntry{}, false, true
	}
	return DirEntry{}, false, false
}

// cacheEntry enters what a LOOKUP found, unless a callback came while it
// ran.
func (c *Client) cacheEntry(dir []byte, e *DirEntry) {
	key := string(dir)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fillEnd(key) {
		return
	}
	if d := c.dirs[key]; d != nil && e != nil {
		d.entries[e.name] = e
	}
}

// cachedDir returns the entries of a complete cache.
func (c *Client) cachedDir(dir []byte) ([]*DirEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.dirs[string(dir)]
	if d == nil || !d.complete {
		return nil, false
	}
	c.stats.dirHits.Add(1)
	out := make([]*DirEntry, 0, len(d.entries))
	for _, e := range d.entries {
		x := *e
		out = append(out, &x)
	}
	slices.SortFunc(out, func(a, b *DirEntry) int { return strings.Compare(a.name, b.name) })
	return out, true
}

// cacheDir keeps a directory read whole, ok, under a delegation, sid if
// it came with the READDIR, unless a callback came meanwhile. A
// delegation that cannot be used is returned.
func (c *Client) cacheDir(dir []byte, sid *Stateid4, ents []*DirEntry, ok bool) {
	key := string(dir)
	c.mu.Lock()
	defer c.mu.Unlock()
	disturbed := c.fillEnd(key) || !ok
	d := c.dirs[key]
	if d == nil && sid != nil {
		if disturbed {
			c.returnDir(dir, *sid)
			return
		}
		d = &dirCache{sid: *sid}
		c.dirs[key] = d
	}
	if d == nil || disturbed {
		return
	}
	d.entries, d.complete = map[string]*DirEntry{}, true
	for _, e := range ents {
		x := *e
		if x.Handle == nil || x.Attr.Type == 0 {
			d.complete = false
			continue
		}
		d.entries[e.name] = &x
	}
}

// changed forgets what the cache of directory dir holds after the client
// changed it: the server tells others of a change, not its author.
func (c *Client) changed(dirs ...[]byte) {
	if !c.delegating() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, dir := range dirs {
		c.disturb(string(dir))
		if d := c.dirs[string(dir)]; d != nil {
			d.entries, d.complete = map[string]*DirEntry{}, false
		}
	}
}

// getDirDeleg is the GET_DIR_DELEGATION of a READDIR, nil when the
// directory is delegated already or delegations are not wanted.
func (c *Client) getDirDeleg(dir []byte) *NfsArgop4 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.delegating() || c.noGDD || c.dirs[string(dir)] != nil {
		return nil
	}
	bits := append([]uint32{FATTR4_FILEHANDLE}, statBits...)
	return &NfsArgop4{Argop: OP_GET_DIR_DELEGATION, OpgetDirDelegation: &GETDIRDELEGATION4args{
		GddaNotificationTypes: dirNotifications, GddaChildAttributes: Bitmap(bits...)}}
}

// noDirDelegs stops asking a server that does not delegate directories.
func (c *Client) noDirDelegs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noGDD = true
}
