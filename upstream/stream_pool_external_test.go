package upstream_test

import (
	"context"
	"errors"
	"github.com/AdguardTeam/dnsproxy/upstream"
	wire "github.com/miekg/dns"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStreamReconnectAndCancellation(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var connects atomic.Int32
	staleClosed, cancelRead := make(chan struct{}), make(chan struct{})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			connects.Add(1)
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer raw.Close()
				stopClose := context.AfterFunc(ctx, func() { _ = raw.Close() })
				defer stopClose()
				conn := &wire.Conn{Conn: raw}
				for {
					q, err := conn.ReadMsg()
					if err != nil {
						return
					}
					switch q.Question[0].Name {
					case "cancel.test.":
						close(cancelRead)
						continue
					case "invalid.test.":
						reply := new(wire.Msg).SetReply(q)
						reply.Question[0].Name = "wrong.test."
						_ = conn.WriteMsg(reply)
					default:
						_ = conn.WriteMsg(new(wire.Msg).SetReply(q))
					}
					if q.Question[0].Name == "stale.test." {
						_ = raw.Close()
						close(staleClosed)
						return
					}
				}
			}()
		}
	}()
	defer func() { stop(); _ = l.Close(); workers.Wait() }()
	addr := netip.MustParseAddrPort(l.Addr().String())
	client, err := upstream.AddressToUpstream("tcp://"+addr.String(), &upstream.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := func(name string) {
		t.Helper()
		if _, err := client.Exchange(context.Background(), new(wire.Msg).SetQuestion(name, wire.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	query("stale.test.")
	<-staleClosed
	query("ok.test.")
	if connects.Load() != 2 {
		t.Fatalf("stale stream was not replaced once: %d", connects.Load())
	}
	request, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.Exchange(request, new(wire.Msg).SetQuestion("cancel.test.", wire.TypeA))
		result <- err
	}()
	select {
	case <-cancelRead:
	case <-time.After(time.Second):
		t.Fatal("query did not arrive")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	query("ok.test.")
	if connects.Load() != 3 {
		t.Fatalf("cancelled connection was reused: %d", connects.Load())
	}
	if _, err := client.Exchange(context.Background(), new(wire.Msg).SetQuestion("invalid.test.", wire.TypeA)); err == nil {
		t.Fatal("invalid reply accepted")
	}
	if connects.Load() != 3 {
		t.Fatal("protocol error retried")
	}
	query("ok.test.")
	if connects.Load() != 4 {
		t.Fatal("invalid stream returned to idle pool")
	}
}
