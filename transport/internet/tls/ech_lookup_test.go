package tls

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Serve a single HTTPS record on loopback. The handler controls when each
// lookup finishes and whether it succeeds.
func serveECHDNS(t *testing.T, domain string, respond func() int) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := "udp://" + conn.LocalAddr().String()
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        conn,
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			reply := new(dns.Msg).SetRcode(req, respond())
			if reply.Rcode == dns.RcodeSuccess {
				reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
					Hdr:      dns.RR_Header{Name: dns.Fqdn(domain), Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
					Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: []byte{1, 2, 3}}},
				}}}
			}
			if err := w.WriteMsg(reply); err != nil {
				t.Error(err)
			}
		}),
	}
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	<-ready
	t.Cleanup(func() {
		srv.Shutdown()
		GlobalECHConfigCache.Delete(ECHCacheKey(server, domain, nil))
	})
	return server
}

func TestECHLookupSharesFailure(t *testing.T) {
	const domain = "cold.example"
	var calls atomic.Int32
	var available atomic.Bool
	server := serveECHDNS(t, domain, func() int {
		calls.Add(1)
		if !available.Load() {
			// Keep the query in flight while the other callers join.
			time.Sleep(120 * time.Millisecond)
			return dns.RcodeServerFailure
		}
		return dns.RcodeSuccess
	})

	const callers = 8
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(callers)
	for range callers {
		done.Go(func() {
			ready.Done()
			<-start
			if data, err := QueryRecord(domain, server, nil); err == nil || len(data) != 0 {
				t.Errorf("expected a shared lookup failure, got %x, %v", data, err)
			}
		})
	}
	ready.Wait()
	close(start)
	done.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("%d concurrent callers sent %d DNS queries, want 1", callers, got)
	}

	// A new call must retry immediately, and the next one should hit the cache.
	available.Store(true)
	for range 2 {
		data, err := QueryRecord(domain, server, nil)
		if err != nil || !bytes.Equal(data, []byte{1, 2, 3}) {
			t.Fatalf("lookup after failure returned %x, %v", data, err)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("got %d DNS queries after recovery, want 2", got)
	}
}

func TestECHLookupCanceledWaiter(t *testing.T) {
	const domain = "cancel.example"
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	server := serveECHDNS(t, domain, func() int {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return dns.RcodeSuccess
	})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	cfg := &Config{ServerName: domain, EchConfigList: server}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := cfg.GetTLSConfigContext(ctx)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("lookup returned before reaching the resolver: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("lookup never reached the resolver")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled caller is still waiting for DNS")
	}

	// The first caller left, but the query can still supply the next caller.
	unblock()
	data, err := QueryRecord(domain, server, nil)
	if err != nil || !bytes.Equal(data, []byte{1, 2, 3}) {
		t.Fatalf("lookup after cancellation returned %x, %v", data, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("got %d DNS queries after cancellation, want 1", got)
	}
}
