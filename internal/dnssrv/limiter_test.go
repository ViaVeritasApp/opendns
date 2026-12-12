package dnssrv

import (
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func newTestLimiter() (*limiter, *time.Time) {
	now := time.Unix(1_000_000, 0)
	l := newLimiter(responsesPerSecond)
	l.now = func() time.Time { return now }
	return l, &now
}

func drain(t *testing.T, l *limiter, addr string) {
	t.Helper()
	for i := 0; i < responsesPerSecond; i++ {
		if v := l.check(netip.MustParseAddr(addr)); v != send {
			t.Fatalf("%s: response %d refused", addr, i)
		}
	}
}

func TestLimiterSlipsThenDrops(t *testing.T) {
	l, _ := newTestLimiter()
	drain(t, l, "192.0.2.1")
	want := []verdict{slip, drop, slip, drop}
	for i, w := range want {
		if v := l.check(netip.MustParseAddr("192.0.2.1")); v != w {
			t.Fatalf("refused response %d: verdict %v, want %v", i, v, w)
		}
	}
}

func TestLimiterRefills(t *testing.T) {
	l, now := newTestLimiter()
	drain(t, l, "192.0.2.1")
	*now = now.Add(100 * time.Millisecond)
	if v := l.check(netip.MustParseAddr("192.0.2.1")); v != send {
		t.Fatalf("2 tokens should have refilled after 100ms")
	}
	if v := l.check(netip.MustParseAddr("192.0.2.1")); v != send {
		t.Fatalf("2 tokens should have refilled after 100ms")
	}
	if v := l.check(netip.MustParseAddr("192.0.2.1")); v == send {
		t.Fatalf("only 2 tokens should have refilled after 100ms")
	}
}

func TestLimiterPrefixes(t *testing.T) {
	l, _ := newTestLimiter()
	drain(t, l, "192.0.2.1")
	for _, c := range []struct {
		addr string
		want verdict
	}{
		{"192.0.2.254", slip},
		{"::ffff:192.0.2.9", drop},
		{"192.0.3.1", send},
		{"2001:db8:0:ff::1", send},
	} {
		if v := l.check(netip.MustParseAddr(c.addr)); v != c.want {
			t.Fatalf("%s: verdict %v, want %v", c.addr, v, c.want)
		}
	}

	drain(t, l, "2001:db8:0:100::1")
	if v := l.check(netip.MustParseAddr("2001:db8:0:1ff:ffff::1")); v == send {
		t.Fatalf("an address in the same /56 should share the bucket")
	}
	if v := l.check(netip.MustParseAddr("2001:db8:0:200::1")); v != send {
		t.Fatalf("an address in the next /56 should have its own bucket")
	}
}

func TestLimiterForgetsRefilledBuckets(t *testing.T) {
	l, now := newTestLimiter()
	l.check(netip.MustParseAddr("192.0.2.1"))
	*now = now.Add(500 * time.Millisecond)
	drain(t, l, "198.51.100.1")
	*now = now.Add(600 * time.Millisecond)
	l.check(netip.MustParseAddr("203.0.113.1"))
	if _, ok := l.buckets[netip.MustParsePrefix("192.0.2.0/24")]; ok {
		t.Fatalf("a refilled bucket was kept")
	}
	if _, ok := l.buckets[netip.MustParsePrefix("198.51.100.0/24")]; !ok {
		t.Fatalf("a bucket still refilling was forgotten")
	}
}

func TestLimiterBoundedPrefixes(t *testing.T) {
	l, _ := newTestLimiter()
	for i := 0; len(l.buckets) < maxBuckets; i++ {
		l.check(netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 1}))
		if i > maxBuckets {
			t.Fatalf("buckets never reached the cap")
		}
	}
	drain(t, l, "203.0.113.1")
	if v := l.check(netip.MustParseAddr("198.51.100.1")); v == send {
		t.Fatalf("new prefixes past the cap should share one bucket")
	}
	if n := len(l.buckets); n > maxBuckets+1 {
		t.Fatalf("%d buckets, want at most %d", n, maxBuckets+1)
	}
}

func (v verdict) String() string { return strconv.Itoa(int(v)) }
