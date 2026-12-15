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

package rpc

import (
	"container/list"
	"sync"
)

type cacheKey struct {
	remote           string
	xid              uint32
	prog, vers, proc uint32
}

type cacheEntry struct {
	key   cacheKey
	reply []byte
	done  bool
}

// ReplyCache is a duplicate request cache: a retransmitted call gets the
// reply of its first execution instead of running again, which matters
// for non-idempotent procedures such as REMOVE. A retransmission arriving
// while the first execution runs is dropped.
type ReplyCache struct {
	mu      sync.Mutex
	size    int
	entries map[cacheKey]*list.Element
	lru     list.List
}

// NewReplyCache returns a cache of the last size calls.
func NewReplyCache(size int) *ReplyCache {
	return &ReplyCache{size: max(size, 1), entries: map[cacheKey]*list.Element{}}
}

// lookup returns the cached reply of a call, or whether it is still
// running; a miss records the call as running.
func (c *ReplyCache) lookup(k cacheKey) (reply []byte, inProgress bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[k]; ok {
		c.lru.MoveToFront(el)
		e := el.Value.(*cacheEntry)
		return e.reply, !e.done
	}
	c.entries[k] = c.lru.PushFront(&cacheEntry{key: k})
	for c.lru.Len() > c.size {
		old := c.lru.Back()
		c.lru.Remove(old)
		delete(c.entries, old.Value.(*cacheEntry).key)
	}
	return nil, false
}

// store records the reply of a call; a nil reply forgets the call.
func (c *ReplyCache) store(k cacheKey, reply []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[k]
	if !ok {
		return
	}
	if reply == nil {
		c.lru.Remove(el)
		delete(c.entries, k)
		return
	}
	e := el.Value.(*cacheEntry)
	e.reply, e.done = reply, true
}
