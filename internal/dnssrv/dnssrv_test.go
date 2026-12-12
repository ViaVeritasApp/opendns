package dnssrv

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/viaveritas/opendns/internal/config"
	"github.com/viaveritas/opendns/internal/txtstore"
)

// mockWriter is a minimal dns.ResponseWriter capturing the reply; RemoteAddr reports its network and ip.
type mockWriter struct {
	msg     *dns.Msg
	network string
	ip      net.IP
}

func (w *mockWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }
func (w *mockWriter) Write([]byte) (int, error) { return 0, nil }
func (w *mockWriter) LocalAddr() net.Addr       { return &net.UDPAddr{} }
func (w *mockWriter) RemoteAddr() net.Addr {
	if w.network == "tcp" {
		return &net.TCPAddr{IP: w.ip}
	}
	return &net.UDPAddr{IP: w.ip}
}
func (w *mockWriter) TsigStatus() error   { return nil }
func (w *mockWriter) TsigTimersOnly(bool) {}
func (w *mockWriter) Hijack()             {}
func (w *mockWriter) Close() error        { return nil }

func newTestHandler(t *testing.T) (*Handler, *txtstore.MemStore) {
	t.Helper()
	store := txtstore.NewMem()
	return newHandlerWithStore(store), store
}

func newHandlerWithStore(store txtstore.Store) *Handler {
	cfg := config.Config{
		Zone:    "test.",
		NS:      []string{"ns1.test."},
		Glue:    map[string]netip.Addr{"ns1.test.": netip.MustParseAddr("127.0.0.1")},
		SOAMbox: "hostmaster.test.",
		Refresh: 3600,
		Retry:   600,
		Expire:  1_209_600,
		MinTTL:  60,
	}
	return New(cfg, store)
}

func query(t *testing.T, h *Handler, name string, qtype uint16) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	w := &mockWriter{}
	h.ServeDNS(w, req)
	if w.msg == nil {
		t.Fatalf("handler did not write a reply")
	}
	return w.msg
}

func TestWildcardA(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "192-168-1-50.bridge123.test.", dns.TypeA)
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%v", m.Rcode)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer not A: %T", m.Answer[0])
	}
	if a.A.String() != "192.168.1.50" {
		t.Fatalf("A=%s, want 192.168.1.50", a.A.String())
	}
}

func TestWildcardAAAA(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "fd00-db8--1.bridge123.test.", dns.TypeAAAA)
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%v", m.Rcode)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
	aaaa, ok := m.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("answer not AAAA: %T", m.Answer[0])
	}
	if aaaa.AAAA.String() != "fd00:db8::1" {
		t.Fatalf("AAAA=%s", aaaa.AAAA.String())
	}
}

func TestWildcardAReturnsNoAnswerForNonIPLabel(t *testing.T) {
	// AAAA on an IPv4-shaped label (or A on a non-IP label): empty NOERROR + SOA.
	h, _ := newTestHandler(t)
	m := query(t, h, "192-168-1-50.bridge.test.", dns.TypeAAAA)
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%v", m.Rcode)
	}
	if len(m.Answer) != 0 {
		t.Fatalf("expected empty answer, got %d", len(m.Answer))
	}
	if len(m.Ns) != 1 {
		t.Fatalf("expected SOA in authority")
	}
	if _, ok := m.Ns[0].(*dns.SOA); !ok {
		t.Fatalf("authority not SOA: %T", m.Ns[0])
	}
}

func TestWildcardTXT(t *testing.T) {
	h, store := newTestHandler(t)
	store.Set("_acme-challenge.bridge.test.", "abc123", time.Minute)

	m := query(t, h, "_acme-challenge.bridge.test.", dns.TypeTXT)
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
	txt, ok := m.Answer[0].(*dns.TXT)
	if !ok || len(txt.Txt) != 1 || txt.Txt[0] != "abc123" {
		t.Fatalf("bad TXT answer: %#v", m.Answer[0])
	}

	// Empty store -> empty NOERROR + SOA, once the cached answer has lapsed.
	store.Delete("_acme-challenge.bridge.test.", "abc123")
	later := time.Now().Add(txtCacheTTL + time.Second)
	h.txt.now = func() time.Time { return later }
	m = query(t, h, "_acme-challenge.bridge.test.", dns.TypeTXT)
	if len(m.Answer) != 0 {
		t.Fatalf("expected empty answer after delete, got %d", len(m.Answer))
	}
	if len(m.Ns) != 1 {
		t.Fatalf("expected SOA in authority")
	}
}

func TestApexSOA(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "test.", dns.TypeSOA)
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
	if _, ok := m.Answer[0].(*dns.SOA); !ok {
		t.Fatalf("answer not SOA: %T", m.Answer[0])
	}
}

func TestApexNSWithGlue(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "test.", dns.TypeNS)
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
	if _, ok := m.Answer[0].(*dns.NS); !ok {
		t.Fatalf("answer not NS: %T", m.Answer[0])
	}
	if len(m.Extra) == 0 {
		t.Fatalf("expected glue in additional")
	}
	// EDNS0 OPT (when present) lives in Extra too; check we have an A record.
	foundA := false
	for _, rr := range m.Extra {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "127.0.0.1" {
			foundA = true
		}
	}
	if !foundA {
		t.Fatalf("glue A record not found in Extra")
	}
}

func TestGlueDirectQuery(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "ns1.test.", dns.TypeA)
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
	a := m.Answer[0].(*dns.A)
	if a.A.String() != "127.0.0.1" {
		t.Fatalf("glue A=%s", a.A.String())
	}
}

func TestOutOfZoneRefused(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "example.com.", dns.TypeA)
	if m.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode=%v, want REFUSED", m.Rcode)
	}
}

func TestWildcardMXEmptyNoerror(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "192-168-1-50.bridge.test.", dns.TypeMX)
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%v", m.Rcode)
	}
	if len(m.Answer) != 0 {
		t.Fatalf("expected empty answer, got %d", len(m.Answer))
	}
	if len(m.Ns) != 1 {
		t.Fatalf("expected SOA in authority")
	}
}

func TestCaseInsensitive(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "192-168-1-50.BRIDGE.TEST.", dns.TypeA)
	if len(m.Answer) != 1 {
		t.Fatalf("answer count=%d", len(m.Answer))
	}
}

func TestEDNS0Echo(t *testing.T) {
	h, _ := newTestHandler(t)
	req := new(dns.Msg)
	req.SetQuestion("192-168-1-50.bridge.test.", dns.TypeA)
	req.SetEdns0(4096, true)
	w := &mockWriter{}
	h.ServeDNS(w, req)
	if opt := w.msg.IsEdns0(); opt == nil {
		t.Fatalf("response missing OPT")
	} else if opt.UDPSize() != 4096 {
		t.Fatalf("UDP size=%d, want 4096", opt.UDPSize())
	}
}

func TestBridgeAddrRanges(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.0.0.1":          true,
		"10.255.255.255":    true,
		"172.16.0.1":        true,
		"172.31.255.255":    true,
		"172.32.0.1":        false,
		"192.168.1.50":      true,
		"192.169.0.1":       false,
		"100.64.0.1":        true,
		"100.127.255.255":   true,
		"100.128.0.1":       false,
		"8.8.8.8":           false,
		"203.0.113.10":      false,
		"127.0.0.1":         false,
		"169.254.1.1":       false,
		"0.0.0.0":           false,
		"255.255.255.255":   false,
		"224.0.0.1":         false,
		"fc00::1":           true,
		"fd12:3456:789a::1": true,
		"2001:db8::1":       false,
		"2606:4700::1111":   false,
		"::1":               false,
		"::":                false,
		"fe80::1":           false,
		"ff02::1":           false,
	} {
		if got := bridgeAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("bridgeAddr(%s)=%v, want %v", addr, got, want)
		}
	}
}

func TestNonBridgeAddressGetsEmptyAnswer(t *testing.T) {
	h, _ := newTestHandler(t)
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"8-8-8-8.bridge.test.", dns.TypeA},
		{"127-0-0-1.bridge.test.", dns.TypeA},
		{"169-254-169-254.bridge.test.", dns.TypeA},
		{"0-0-0-0.bridge.test.", dns.TypeA},
		{"2001-db8--1.bridge.test.", dns.TypeAAAA},
		{"--1.bridge.test.", dns.TypeAAAA},
		{"fe80--1.bridge.test.", dns.TypeAAAA},
	} {
		m := query(t, h, q.name, q.qtype)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
			t.Fatalf("%s: rcode=%v answers=%d, want empty NOERROR", q.name, m.Rcode, len(m.Answer))
		}
		if len(m.Ns) != 1 {
			t.Fatalf("%s: expected SOA in authority", q.name)
		}
	}
}

func TestSharedAddressSpaceAnswered(t *testing.T) {
	h, _ := newTestHandler(t)
	m := query(t, h, "100-101-2-3.bridge.test.", dns.TypeA)
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "100.101.2.3" {
		t.Fatalf("answer=%v, want 100.101.2.3", m.Answer)
	}
}

// countingStore counts Get calls and fails them with err when set.
type countingStore struct {
	*txtstore.MemStore
	gets atomic.Int32
	err  error
}

func (s *countingStore) Get(fqdn string) ([]string, error) {
	s.gets.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.MemStore.Get(fqdn)
}

func TestANYMinimalAnswer(t *testing.T) {
	store := &countingStore{MemStore: txtstore.NewMem()}
	store.Set("_acme-challenge.bridge.test.", "abc", time.Minute)
	h := newHandlerWithStore(store)
	for _, name := range []string{"test.", "ns1.test.", "192-168-1-50.bridge.test.", "_acme-challenge.bridge.test."} {
		m := query(t, h, name, dns.TypeANY)
		if len(m.Answer) != 1 || len(m.Extra) != 0 {
			t.Fatalf("%s: answers=%d extra=%d, want one HINFO only", name, len(m.Answer), len(m.Extra))
		}
		hinfo, ok := m.Answer[0].(*dns.HINFO)
		if !ok || hinfo.Cpu != "RFC8482" {
			t.Fatalf("%s: answer %v, want RFC 8482 HINFO", name, m.Answer[0])
		}
	}
	if n := store.gets.Load(); n != 0 {
		t.Fatalf("ANY read the store %d times", n)
	}
}

func TestTXTOnlyReadsAcmeChallengeNames(t *testing.T) {
	store := &countingStore{MemStore: txtstore.NewMem()}
	store.Set("bridge.test.", "x", time.Minute)
	store.Set("foo._acme-challenge.bridge.test.", "x", time.Minute)
	h := newHandlerWithStore(store)
	for _, name := range []string{"bridge.test.", "foo._acme-challenge.bridge.test.", "_acme-challengex.bridge.test."} {
		m := query(t, h, name, dns.TypeTXT)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 1 {
			t.Fatalf("%s: rcode=%v answers=%d, want empty NOERROR + SOA", name, m.Rcode, len(m.Answer))
		}
	}
	if n := store.gets.Load(); n != 0 {
		t.Fatalf("store read %d times for names without _acme-challenge", n)
	}
	query(t, h, "_ACME-Challenge.bridge.test.", dns.TypeTXT)
	if n := store.gets.Load(); n != 1 {
		t.Fatalf("store read %d times, want 1", n)
	}
}

func TestTXTCachedIncludingEmpty(t *testing.T) {
	store := &countingStore{MemStore: txtstore.NewMem()}
	h := newHandlerWithStore(store)
	now := time.Now()
	h.txt.now = func() time.Time { return now }

	if m := query(t, h, "_acme-challenge.a.test.", dns.TypeTXT); len(m.Answer) != 0 {
		t.Fatalf("expected empty answer")
	}
	store.Set("_acme-challenge.a.test.", "v", time.Minute)
	now = now.Add(txtCacheTTL - time.Millisecond)
	if m := query(t, h, "_acme-challenge.a.test.", dns.TypeTXT); len(m.Answer) != 0 {
		t.Fatalf("empty answer not cached")
	}
	if n := store.gets.Load(); n != 1 {
		t.Fatalf("store read %d times within the cache TTL, want 1", n)
	}

	now = now.Add(time.Millisecond)
	if m := query(t, h, "_acme-challenge.a.test.", dns.TypeTXT); len(m.Answer) != 1 {
		t.Fatalf("expected the value once the cached answer lapsed, got %d answers", len(m.Answer))
	}
	query(t, h, "_acme-challenge.a.test.", dns.TypeTXT)
	if n := store.gets.Load(); n != 2 {
		t.Fatalf("store read %d times, want 2", n)
	}
}

func TestTXTCacheBounded(t *testing.T) {
	h := newHandlerWithStore(txtstore.NewMem())
	for i := 0; i < txtCacheMax+10; i++ {
		if _, err := h.txt.get("_acme-challenge.b" + strconv.Itoa(i) + ".test."); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(h.txt.cache); n > txtCacheMax {
		t.Fatalf("cache holds %d entries, max %d", n, txtCacheMax)
	}
}

func TestTXTStoreFailureIsServfail(t *testing.T) {
	store := &countingStore{MemStore: txtstore.NewMem(), err: errors.New("redis down")}
	h := newHandlerWithStore(store)
	for i := 0; i < 2; i++ {
		m := query(t, h, "_acme-challenge.bridge.test.", dns.TypeTXT)
		if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 || len(m.Ns) != 0 {
			t.Fatalf("rcode=%v answers=%d ns=%d, want bare SERVFAIL", m.Rcode, len(m.Answer), len(m.Ns))
		}
	}
	if n := store.gets.Load(); n != 2 {
		t.Fatalf("failures were cached: store read %d times, want 2", n)
	}
}

// blockingStore holds every Get until release is closed.
type blockingStore struct {
	*txtstore.MemStore
	entered chan struct{}
	release chan struct{}
}

func (s *blockingStore) Get(fqdn string) ([]string, error) {
	s.entered <- struct{}{}
	<-s.release
	return nil, nil
}

func TestTXTLookupsCapped(t *testing.T) {
	store := &blockingStore{MemStore: txtstore.NewMem(), entered: make(chan struct{}, txtstore.MaxConcurrentGets), release: make(chan struct{})}
	h := newHandlerWithStore(store)
	var wg sync.WaitGroup
	for i := 0; i < txtstore.MaxConcurrentGets; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = h.txt.get("_acme-challenge.c" + strconv.Itoa(i) + ".test.")
		}(i)
	}
	for i := 0; i < txtstore.MaxConcurrentGets; i++ {
		<-store.entered
	}

	m := query(t, h, "_acme-challenge.over.test.", dns.TypeTXT)
	if m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode=%v past the cap, want SERVFAIL", m.Rcode)
	}
	close(store.release)
	wg.Wait()
	if m := query(t, h, "_acme-challenge.over.test.", dns.TypeTXT); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%v once slots freed, want NOERROR", m.Rcode)
	}
}

func TestUDPRateLimited(t *testing.T) {
	h, _ := newTestHandler(t)
	now := time.Now()
	h.limit.now = func() time.Time { return now }
	ask := func(network, ip string) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion("192-168-1-50.bridge.test.", dns.TypeA)
		w := &mockWriter{network: network, ip: net.ParseIP(ip)}
		h.ServeDNS(w, req)
		return w.msg
	}

	for i := 0; i < responsesPerSecond; i++ {
		if m := ask("udp", "198.51.100.7"); m == nil || len(m.Answer) != 1 {
			t.Fatalf("query %d within the limit not answered", i)
		}
	}
	m := ask("udp", "198.51.100.200")
	if m == nil || !m.Truncated || len(m.Answer) != 0 {
		t.Fatalf("first refused response from the /24 should be an empty truncated reply, got %v", m)
	}
	if m := ask("udp", "198.51.100.7"); m != nil {
		t.Fatalf("second refused response should be dropped")
	}
	if m := ask("udp", "198.51.101.7"); m == nil || len(m.Answer) != 1 {
		t.Fatalf("another /24 should be answered")
	}
	for i := 0; i < 2*responsesPerSecond; i++ {
		if m := ask("tcp", "198.51.100.7"); m == nil || len(m.Answer) != 1 {
			t.Fatalf("TCP query %d not answered", i)
		}
	}

	now = now.Add(time.Second)
	if m := ask("udp", "198.51.100.7"); m == nil || len(m.Answer) != 1 {
		t.Fatalf("not answered again after a second")
	}
}
