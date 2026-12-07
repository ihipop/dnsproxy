package upstream

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/AdguardTeam/dnsproxy/internal/bootstrap"
	"github.com/quic-go/quic-go"
)

// connectedPacketConn preserves the dialer's connected socket. QUIC's WriteTo
// must use Write: a connected UDP socket rejects a destination passed to WriteTo.
type connectedPacketConn struct{ net.Conn }

func (c connectedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c connectedPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Write(b)
}

// dialQUIC owns one dialed socket per QUIC connection, including failed handshakes.
func dialQUIC(ctx context.Context, dial bootstrap.DialHandler, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
	raw, err := dial(ctx, networkUDP, "")
	if err != nil {
		return nil, err
	}
	conn, err := quic.DialEarly(ctx, connectedPacketConn{raw}, raw.RemoteAddr(), tlsConf, conf)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { _ = raw.Close() })
	return conn, nil
}
