package dnssrv

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/viaveritas/opendns/internal/txtstore"
)

// serveAccepts accepts from l until it closes, handing each connection to the returned channel.
func serveAccepts(t *testing.T, l net.Listener) <-chan net.Conn {
	t.Helper()
	accepted := make(chan net.Conn, 64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	t.Cleanup(func() { _ = l.Close() })
	return accepted
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func dial(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func expectAccepted(t *testing.T, accepted <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-accepted:
		return c
	case <-time.After(2 * time.Second):
		t.Fatalf("connection not accepted")
		return nil
	}
}

func expectNotAccepted(t *testing.T, accepted <-chan net.Conn) {
	t.Helper()
	select {
	case <-accepted:
		t.Fatalf("connection accepted past the limit")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestTCPPerSourceLimit(t *testing.T) {
	l := limitTCP(listenLocal(t), 10, 2, time.Second)
	accepted := serveAccepts(t, l)

	dial(t, l)
	dial(t, l)
	first := expectAccepted(t, accepted)
	expectAccepted(t, accepted)

	third := dial(t, l)
	_ = third.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := third.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("third connection from one address: read err=%v, want EOF", err)
	}
	expectNotAccepted(t, accepted)

	_ = first.Close()
	_ = first.Close()
	dial(t, l)
	expectAccepted(t, accepted)
	dial(t, l)
	expectNotAccepted(t, accepted)
}

func TestTCPTotalLimit(t *testing.T) {
	l := limitTCP(listenLocal(t), 2, 10, time.Second)
	accepted := serveAccepts(t, l)

	dial(t, l)
	dial(t, l)
	first := expectAccepted(t, accepted)
	expectAccepted(t, accepted)
	dial(t, l)
	expectNotAccepted(t, accepted)

	_ = first.Close()
	expectAccepted(t, accepted)
}

func TestTCPWriteDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &tcpConn{Conn: a, writeTimeout: 50 * time.Millisecond, release: func() {}}
	defer c.Close()

	start := time.Now()
	_, err := c.Write([]byte("nobody reads this"))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write err=%v, want deadline exceeded", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("write took %v", time.Since(start))
	}
}

func TestTCPServerSettings(t *testing.T) {
	srv := NewTCPServer(listenLocal(t), dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {}))
	defer srv.Listener.Close()
	if srv.MaxTCPQueries != 16 {
		t.Fatalf("MaxTCPQueries=%d, want 16", srv.MaxTCPQueries)
	}
	if srv.IdleTimeout() != 10*time.Second {
		t.Fatalf("IdleTimeout=%v, want 10s", srv.IdleTimeout())
	}
	if _, ok := srv.Listener.(*sourceLimitListener); !ok {
		t.Fatalf("listener %T is not limited", srv.Listener)
	}
}

func TestTCPServerAnswers(t *testing.T) {
	l := listenLocal(t)
	srv := NewTCPServer(l, newHandlerWithStore(txtstore.NewMem()))
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	defer srv.Shutdown()

	req := new(dns.Msg)
	req.SetQuestion("192-168-1-50.bridge.test.", dns.TypeA)
	m, _, err := (&dns.Client{Net: "tcp"}).Exchange(req, l.Addr().String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "192.168.1.50" {
		t.Fatalf("answer=%v", m.Answer)
	}
}
