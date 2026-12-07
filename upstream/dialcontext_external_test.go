package upstream_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

// Exercise the exported constructor and real exchanges, including bootstrap
// replacement and TLS identity independent of the dial address.
func TestDialContext(t *testing.T) {
	reply := func(q *dns.Msg) *dns.Msg { return new(dns.Msg).SetReply(q) }
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		packet, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if r.Method == http.MethodPost {
			packet, err = io.ReadAll(io.LimitReader(r.Body, 65536))
		}
		q := new(dns.Msg)
		if err != nil || q.Unpack(packet) != nil {
			http.Error(w, "bad DNS", 400)
			return
		}
		packet, _ = reply(q).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packet)
	}))
	defer https.Close()
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	for _, scheme := range []string{"udp", "tcp", "tls", "https"} {
		t.Run(scheme, func(t *testing.T) {
			endpoint := https.Listener.Addr().String()
			if scheme != "https" {
				server := &dns.Server{Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(reply(q)) })}
				var err error
				if scheme == "udp" {
					server.PacketConn, err = net.ListenPacket("udp4", "127.0.0.1:0")
					if err == nil {
						endpoint = server.PacketConn.LocalAddr().String()
					}
				} else {
					server.Listener, err = net.Listen("tcp4", "127.0.0.1:0")
					if err == nil {
						endpoint = server.Listener.Addr().String()
					}
					if err == nil && scheme == "tls" {
						conf := https.TLS.Clone()
						conf.NextProtos = []string{"dot"}
						server.Listener = tls.NewListener(server.Listener, conf)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				ready := make(chan struct{})
				server.NotifyStartedFunc = func() { close(ready) }
				go server.ActivateAndServe()
				<-ready
				defer server.Shutdown()
			}
			_, port, _ := net.SplitHostPort(endpoint)
			host := net.JoinHostPort("example.com", port)
			var calls atomic.Int32
			opts := &upstream.Options{Timeout: time.Second, RootCAs: roots, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != host {
					t.Errorf("dial address = %s, want %s", address, host)
				}
				wantNetwork := "tcp"
				if scheme == "udp" {
					wantNetwork = "udp"
				}
				if network != wantNetwork {
					t.Errorf("network = %s, want %s", network, wantNetwork)
				}
				calls.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, endpoint)
			}}
			u, err := upstream.AddressToUpstream(scheme+"://"+host, opts.Clone())
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			q := new(dns.Msg).SetQuestion("fixture.test.", dns.TypeA)
			for range 3 {
				r, err := u.Exchange(context.Background(), q)
				if err != nil || r.Id != q.Id {
					t.Fatalf("exchange: %v, %v", r, err)
				}
			}
			if calls.Load() == 0 {
				t.Fatal("custom dialer was bypassed")
			}
		})
	}
}

func TestDialContextCancellation(t *testing.T) {
	for _, scheme := range []string{"udp", "tcp", "tls", "https"} {
		t.Run(scheme, func(t *testing.T) {
			u, err := upstream.AddressToUpstream(scheme+"://example.test:53", &upstream.Options{
				Timeout: time.Second,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err = u.Exchange(ctx, new(dns.Msg).SetQuestion("fixture.test.", dns.TypeA))
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 500*time.Millisecond {
				t.Fatalf("dial cancellation: %v after %s", err, time.Since(start))
			}
		})
	}
}

func TestUDPExchangeCancellation(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	arrived := make(chan struct{})
	go func() {
		b := make([]byte, 512)
		if _, _, err := server.ReadFrom(b); err == nil {
			close(arrived)
		}
	}()
	u, err := upstream.AddressToUpstream("udp://"+server.LocalAddr().String(), &upstream.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := u.Exchange(ctx, new(dns.Msg).SetQuestion("cancel.test.", dns.TypeA)); result <- err }()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		t.Fatal("query did not arrive")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancelled UDP exchange still waiting for a response")
	}
}
