package cache

import (
	"testing"
	"time"
)

func TestCacheLoadAndInvalidate(t *testing.T) {
	c := New[int](time.Minute)
	calls := 0
	load := func() (int, error) { calls++; return calls, nil }
	c.GetOrLoad("t1:u1", load)
	if v, _ := c.GetOrLoad("t1:u1", load); v != 1 {
		t.Fatalf("expected cached value, got %d", v)
	}
	c.InvalidatePrefix("t2:")
	if v, _ := c.GetOrLoad("t1:u1", load); v != 1 {
		t.Fatal("other tenant's invalidation must not evict")
	}
	c.InvalidatePrefix("t1:")
	if v, _ := c.GetOrLoad("t1:u1", load); v != 2 {
		t.Fatal("expected reload after invalidation")
	}
}

func TestStaleLoadIsNotCached(t *testing.T) {
	c := New[int](time.Minute)
	c.GetOrLoad("k", func() (int, error) { c.InvalidatePrefix(""); return 1, nil })
	if v, _ := c.GetOrLoad("k", func() (int, error) { return 2, nil }); v != 2 {
		t.Fatal("value loaded during invalidation must not be cached")
	}
}
