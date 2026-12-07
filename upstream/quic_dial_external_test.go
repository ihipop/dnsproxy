package upstream_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Wrap a real connected UDP socket without exposing *net.UDPConn. Counters
// prove that QUIC uses this socket for data, not just address discovery.
type observedUDPConn struct {
	net.Conn
	writes atomic.Int32
	closed chan struct{}
	once   sync.Once
}

func (c *observedUDPConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(b)
}

func (c *observedUDPConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func TestDialContextQUIC(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	for _, scheme := range []string{"h3", "quic"} {
		t.Run(scheme, func(t *testing.T) {
			packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			tlsConf := certServer.TLS.Clone()
			if scheme == "h3" {
				server := &http3.Server{TLSConfig: tlsConf, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
					q := new(dns.Msg)
					if err != nil || q.Unpack(b) != nil {
						http.Error(w, "bad DNS", 400)
						return
					}
					b, _ = new(dns.Msg).SetReply(q).Pack()
					w.Header().Set("Content-Type", "application/dns-message")
					_, _ = w.Write(b)
				})}
				go server.Serve(packet)
				defer server.Close()
			} else {
				tlsConf.NextProtos = []string{"doq"}
				listener, err := quic.Listen(packet, tlsConf, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				go func() {
					for {
						conn, err := listener.Accept(context.Background())
						if err != nil {
							return
						}
						go func() {
							defer conn.CloseWithError(0, "")
							for {
								stream, err := conn.AcceptStream(context.Background())
								if err != nil {
									return
								}
								var size uint16
								if binary.Read(stream, binary.BigEndian, &size) != nil {
									return
								}
								b := make([]byte, size)
								if _, err = io.ReadFull(stream, b); err != nil {
									return
								}
								q := new(dns.Msg)
								if q.Unpack(b) != nil {
									return
								}
								b, _ = new(dns.Msg).SetReply(q).Pack()
								_ = binary.Write(stream, binary.BigEndian, uint16(len(b)))
								_, _ = stream.Write(b)
								_ = stream.Close()
							}
						}()
					}
				}()
			}
			for _, host := range []string{"example.com", "wrong.invalid"} {
				t.Run(host, func(t *testing.T) {
					var sockets []*observedUDPConn
					var mu sync.Mutex
					u, err := upstream.AddressToUpstream(scheme+"://"+host+":443", &upstream.Options{
						Timeout: time.Second, RootCAs: roots,
						DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
							if network != "udp" {
								t.Errorf("network = %s", network)
							}
							raw, err := (&net.Dialer{}).DialContext(ctx, network, packet.LocalAddr().String())
							if err != nil {
								return nil, err
							}
							conn := &observedUDPConn{Conn: raw, closed: make(chan struct{})}
							mu.Lock()
							sockets = append(sockets, conn)
							mu.Unlock()
							return conn, nil
						},
					})
					if err != nil {
						t.Fatal(err)
					}
					defer u.Close()
					for range 2 {
						q := new(dns.Msg).SetQuestion("fixture.test.", dns.TypeA)
						r, err := u.Exchange(context.Background(), q)
						if host == "example.com" {
							if err != nil || r.Id != q.Id {
								t.Fatalf("exchange: %v, %v", r, err)
							}
						} else {
							var hostnameErr x509.HostnameError
							if !errors.As(err, &hostnameErr) {
								t.Fatalf("wrong TLS identity: %v", err)
							}
						}
					}
					_ = u.Close()
					mu.Lock()
					defer mu.Unlock()
					if len(sockets) == 0 {
						t.Fatal("dialer bypassed")
					}
					for _, conn := range sockets {
						if conn.writes.Load() == 0 {
							t.Error("dialed socket carried no QUIC data")
						}
						select {
						case <-conn.closed:
						case <-time.After(time.Second):
							t.Error("UDP socket not closed")
						}
					}
				})
			}
		})
	}
}
