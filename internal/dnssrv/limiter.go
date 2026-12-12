package dnssrv

import (
	"net/netip"
	"sync"
	"time"
)

// responsesPerSecond is the UDP answers each source prefix gets a second.
const responsesPerSecond = 20

// maxBuckets bounds the prefixes tracked at once; past it, new prefixes share one bucket.
const maxBuckets = 100_000

type verdict int

const (
	send verdict = iota
	// slip answers with an empty truncated reply, so a real resolver in a spoofed prefix retries over TCP.
	slip
	drop
)

// limiter is a token bucket per source prefix (/24 for IPv4, /56 for IPv6).
type limiter struct {
	rate    float64
	mu      sync.Mutex
	buckets map[netip.Prefix]*bucket
	swept   time.Time
	now     func() time.Time
}

type bucket struct {
	tokens  float64
	last    time.Time
	refused uint64
}

func newLimiter(rate float64) *limiter {
	return &limiter{rate: rate, buckets: map[netip.Prefix]*bucket{}, now: time.Now}
}

// check takes a token for addr's prefix; every second refused response slips, the others drop.
func (l *limiter) check(addr netip.Addr) verdict {
	key := sourcePrefix(addr)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) >= time.Second {
		l.sweep(now)
	}
	b := l.buckets[key]
	if b == nil && len(l.buckets) >= maxBuckets {
		key = netip.Prefix{}
		b = l.buckets[key]
	}
	if b == nil {
		b = &bucket{tokens: l.rate, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.rate, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return send
	}
	b.refused++
	if b.refused%2 == 1 {
		return slip
	}
	return drop
}

// sweep forgets buckets that have refilled, which a new bucket would equal.
func (l *limiter) sweep(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.rate {
			delete(l.buckets, k)
		}
	}
	l.swept = now
}

func sourcePrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	bits := 56
	if addr.Is4() {
		bits = 24
	}
	p, _ := addr.Prefix(bits)
	return p
}
