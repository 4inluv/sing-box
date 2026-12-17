package cryptox

import (
	"errors"
	"sync"
	"time"
)

var (
	ErrNonceReplay     = errors.New("authentication nonce replay detected")
	ErrNonceCacheFull  = errors.New("nonce cache capacity exceeded")
	ErrInvalidNonceTTL = errors.New("invalid nonce cache TTL")
)

const (
	DefaultNonceCacheCapacity = 100000
	DefaultNonceCacheTTL      = 2 * time.Minute
	cleanupInterval           = 5 * time.Second
)

type nonceKey struct {
	DeviceID byte
	Nonce    [AuthNonceSize]byte
}

type nonceEntry struct {
	ExpiresAt time.Time
}

// NonceCache provides bounded, concurrent replay protection.
type NonceCache struct {
	mu sync.Mutex

	entries map[nonceKey]nonceEntry

	capacity int
	ttl      time.Duration

	lastCleanup time.Time

	accepted uint64
	rejected uint64
	expired  uint64
}

// NonceCacheStats contains non-sensitive cache counters.
type NonceCacheStats struct {
	Entries  int
	Capacity int
	Accepted uint64
	Rejected uint64
	Expired  uint64
}

// NewNonceCache creates a bounded nonce cache.
func NewNonceCache(capacity int, ttl time.Duration) (*NonceCache, error) {
	if capacity < 1 {
		return nil, errors.New("nonce cache capacity must be positive")
	}

	if ttl <= 0 {
		return nil, ErrInvalidNonceTTL
	}

	return &NonceCache{

		entries:     make(map[nonceKey]nonceEntry, capacity),
		capacity:    capacity,
		ttl:         ttl,
		lastCleanup: time.Now(),
	}, nil
}

// NewDefaultNonceCache creates a cache using default parameters.
func NewDefaultNonceCache() *NonceCache {
	cache, _ := NewNonceCache(
		DefaultNonceCacheCapacity,
		DefaultNonceCacheTTL,
	)

	return cache
}

// cleanupLocked removes expired entries.
//
// The caller must hold c.mu.
func (c *NonceCache) cleanupLocked(now time.Time) {
	if now.Sub(c.lastCleanup) < cleanupInterval {
		return
	}

	for key, entry := range c.entries {
		if !now.Before(entry.ExpiresAt) {
			delete(c.entries, key)
			c.expired++
		}
	}

	c.lastCleanup = now
}

// CheckAndStore atomically checks whether a nonce has already
// been used and records it if it is new.

// The operation is atomic across concurrent authentication attempts.
//
// Device ID is included in the key so different devices have
// independent nonce namespaces.
func (c *NonceCache) CheckAndStore(
	deviceID byte,
	nonce [AuthNonceSize]byte,
	now time.Time,
) error {
	if c == nil {
		return errors.New("nonce cache is nil")
	}

	if deviceID > 15 {
		return ErrInvalidDeviceID
	}

	if now.IsZero() {
		return errors.New("nonce cache timestamp cannot be zero")
	}

	key := nonceKey{
		DeviceID: deviceID,
		Nonce:    nonce,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.cleanupLocked(now)

	if entry, exists := c.entries[key]; exists {
		if now.Before(entry.ExpiresAt) {
			c.rejected++
			return ErrNonceReplay
		}

		delete(c.entries, key)
		c.expired++
	}

	if len(c.entries) >= c.capacity {
		// Do not evict unexpired entries. Doing so would weaken
		// replay protection under memory-pressure attacks.
		for existingKey, entry := range c.entries {
			if !now.Before(entry.ExpiresAt) {
				delete(c.entries, existingKey)
				c.expired++
			}
		}

		if len(c.entries) >= c.capacity {
			c.rejected++
			return ErrNonceCacheFull
		}
	}

	c.entries[key] = nonceEntry{
		ExpiresAt: now.Add(c.ttl),
	}

	c.accepted++

	return nil
}

// Stats returns a snapshot of cache counters.
func (c *NonceCache) Stats() NonceCacheStats {
	if c == nil {
		return NonceCacheStats{}
	}

	c.mu.Lock()

	defer c.mu.Unlock()

	return NonceCacheStats{
		Entries:  len(c.entries),
		Capacity: c.capacity,
		Accepted: c.accepted,
		Rejected: c.rejected,
		Expired:  c.expired,
	}
}

// Cleanup explicitly removes expired entries.
func (c *NonceCache) Cleanup(now time.Time) {
	if c == nil || now.IsZero() {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for key, entry := range c.entries {
		if !now.Before(entry.ExpiresAt) {
			delete(c.entries, key)
			c.expired++
		}
	}

	c.lastCleanup = now
}

// Reset clears all cached nonce records and counters.
//
// This should only be used during controlled shutdown or tests.
// Calling Reset while the server is running weakens replay protection.
func (c *NonceCache) Reset() {
	if c == nil {
		return

	}

	c.mu.Lock()
	defer c.mu.Unlock()

	clear(c.entries)

	c.accepted = 0
	c.rejected = 0
	c.expired = 0

	c.lastCleanup = time.Now()
}
