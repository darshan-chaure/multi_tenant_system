// Package cache is a small in-memory TTL cache with prefix invalidation.
package cache

import (
	"strings"
	"sync"
	"time"
)

type item[V any] struct {
	value   V
	expires time.Time
}

type Cache[V any] struct {
	mu    sync.RWMutex
	items map[string]item[V]
	ttl   time.Duration
	gen   uint64
	max   int
}

func New[V any](ttl time.Duration) *Cache[V] {
	return &Cache[V]{items: map[string]item[V]{}, ttl: ttl, max: 100000}
}

// GetOrLoad returns the cached value or calls load. A result loaded while an
// invalidation happened is returned but not stored, so stale data is never cached.
func (c *Cache[V]) GetOrLoad(key string, load func() (V, error)) (V, error) {
	c.mu.RLock()
	it, ok := c.items[key]
	gen := c.gen
	c.mu.RUnlock()
	if ok && time.Now().Before(it.expires) {
		return it.value, nil
	}
	v, err := load()
	if err != nil {
		return v, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen == c.gen {
		if len(c.items) >= c.max {
			c.items = map[string]item[V]{}
		}
		c.items[key] = item[V]{v, time.Now().Add(c.ttl)}
	}
	return v, nil
}

// InvalidatePrefix drops every key starting with prefix ("" drops everything).
func (c *Cache[V]) InvalidatePrefix(prefix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for k := range c.items {
		if strings.HasPrefix(k, prefix) {
			delete(c.items, k)
		}
	}
}
