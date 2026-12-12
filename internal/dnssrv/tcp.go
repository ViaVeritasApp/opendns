package dnssrv

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
)

const (
	maxTCPConns          = 256
	maxTCPConnsPerSource = 16
	tcpWriteTimeout      = 2 * time.Second
	tcpIdleTimeout       = 10 * time.Second
	maxTCPQueries        = 16
)

// NewTCPServer returns a DNS server over l with the TCP limits above; start it with ActivateAndServe.
// dns.Server.WriteTimeout is never applied by the library, so the connections set their own write deadline.
func NewTCPServer(l net.Listener, h dns.Handler) *dns.Server {
	return &dns.Server{
		Net:           "tcp",
		Listener:      limitTCP(l, maxTCPConns, maxTCPConnsPerSource, tcpWriteTimeout),
		Handler:       h,
		IdleTimeout:   func() time.Duration { return tcpIdleTimeout },
		MaxTCPQueries: maxTCPQueries,
	}
}

func limitTCP(l net.Listener, total, perSource int, writeTimeout time.Duration) net.Listener {
	return &sourceLimitListener{
		Listener:     netutil.LimitListener(l, total),
		perSource:    perSource,
		writeTimeout: writeTimeout,
		open:         map[netip.Addr]int{},
	}
}

// sourceLimitListener closes a new connection at once when its source address already has perSource open.
type sourceLimitListener struct {
	net.Listener
	perSource    int
	writeTimeout time.Duration
	mu           sync.Mutex
	open         map[netip.Addr]int
}

func (l *sourceLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		src := addrOf(c.RemoteAddr())
		if l.take(src) {
			return &tcpConn{Conn: c, writeTimeout: l.writeTimeout, release: func() { l.give(src) }}, nil
		}
		_ = c.Close()
	}
}

func (l *sourceLimitListener) take(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[src] >= l.perSource {
		return false
	}
	l.open[src]++
	return true
}

func (l *sourceLimitListener) give(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open[src]--
	if l.open[src] <= 0 {
		delete(l.open, src)
	}
}

type tcpConn struct {
	net.Conn
	writeTimeout time.Duration
	once         sync.Once
	release      func()
}

func (c *tcpConn) Write(b []byte) (int, error) {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (c *tcpConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
