package main

// Experimental MASQUE L4 mode (adopted from usque-app docs/L4_PROXY.md):
// proxies TCP connections directly over HTTP/3 CONNECT streams to
// consumer-masque-proxy.cloudflareclient.com, completely bypassing gVisor's
// userspace TCP/IP stack for TCP-over-MASQUE while keeping CONNECT-IP for UDP.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const masqueL4SNI = "consumer-masque-proxy.cloudflareclient.com"

type masqueL4Client struct {
	endpoint string
	hconn    *http3.ClientConn
	http3Tr  *http3.Transport
	quicConn *quic.Conn
	quicTr   *quic.Transport
	udpConn  *net.UDPConn
	stats    *masqueTrafficStats

	closeOnce sync.Once
	closed    chan struct{}
}

func openMasqueL4(
	ctx context.Context,
	config *masqueConfig,
	endpoint string,
	stats *masqueTrafficStats,
) (*masqueL4Client, error) {
	muteMasqueLibraryLog()
	if !config.available() {
		return nil, errors.New("MASQUE device is not registered")
	}
	remote, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := config.tlsConfigForSNI(masqueL4SNI, []string{http3.NextProtoH3})
	if err != nil {
		return nil, err
	}
	ipv6 := remote.IP.To4() == nil
	listenAddr := "0.0.0.0:0"
	network := "udp4"
	if ipv6 {
		listenAddr = "[::]:0"
		network = "udp6"
	}
	pc, err := physicalUDPListenConfig(ipv6).ListenPacket(ctx, network, listenAddr)
	if err != nil {
		return nil, err
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("unexpected non-UDP packet conn")
	}
	quicConfig := &quic.Config{
		KeepAlivePeriod:      masqueKeepalive,
		HandshakeIdleTimeout: masqueDialTimeout,
		MaxIdleTimeout:       masqueIdleTimeout,
		InitialPacketSize:    masqueMTU,
	}
	qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
	qconn, err := qtr.Dial(ctx, remote, tlsConfig, quicConfig)
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}
	tr := &http3.Transport{
		DisableCompression: true,
	}
	hconn := tr.NewClientConn(qconn)
	return &masqueL4Client{
		endpoint: endpoint,
		hconn:    hconn,
		http3Tr:  tr,
		quicConn: qconn,
		quicTr:   qtr,
		udpConn:  udpConn,
		stats:    stats,
		closed:   make(chan struct{}),
	}, nil
}

func (c *masqueL4Client) close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		close(c.closed)
		if c.http3Tr != nil {
			_ = c.http3Tr.Close()
		}
		if c.quicConn != nil {
			_ = c.quicConn.CloseWithError(0, "closed")
		}
		if c.quicTr != nil {
			_ = c.quicTr.Close()
		}
		if c.udpConn != nil {
			_ = c.udpConn.Close()
		}
	})
}

func (c *masqueL4Client) alive() bool {
	if c == nil {
		return false
	}
	select {
	case <-c.closed:
		return false
	case <-c.hconn.Context().Done():
		return false
	default:
		return true
	}
}

func (c *masqueL4Client) dialTCP(ctx context.Context, target string) (net.Conn, error) {
	if !c.alive() {
		return nil, errors.New("MASQUE L4 connection is closed")
	}
	stream, err := c.hconn.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: http.Header{"User-Agent": []string{""}},
	}
	if err = stream.SendRequestHeader(req); err != nil {
		stopCancel()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return nil, fmt.Errorf("MASQUE L4 CONNECT header: %w", err)
	}
	resp, err := stream.ReadResponse()
	if !stopCancel() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		if err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	}
	if err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return nil, fmt.Errorf("MASQUE L4 CONNECT response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return nil, fmt.Errorf("MASQUE L4 CONNECT rejected with HTTP %d", resp.StatusCode)
	}
	return &l4StreamConn{
		stream: stream,
		local:  c.udpConn.LocalAddr(),
		remote: l4Addr(target),
		stats:  c.stats,
	}, nil
}

type l4Addr string

func (a l4Addr) Network() string { return "tcp" }
func (a l4Addr) String() string  { return string(a) }

type l4StreamConn struct {
	stream *http3.RequestStream
	local  net.Addr
	remote net.Addr
	stats  *masqueTrafficStats
	once   sync.Once
}

func (c *l4StreamConn) Read(p []byte) (int, error) {
	n, err := c.stream.Read(p)
	if n > 0 && c.stats != nil {
		c.stats.rx.Add(uint64(n))
	}
	return n, err
}

func (c *l4StreamConn) Write(p []byte) (int, error) {
	n, err := c.stream.Write(p)
	if n > 0 && c.stats != nil {
		c.stats.tx.Add(uint64(n))
		c.stats.sent.Add(1)
	}
	return n, err
}

// CloseWrite half-closes the write direction of the HTTP/3 CONNECT stream.
func (c *l4StreamConn) CloseWrite() error {
	return c.stream.Close()
}

func (c *l4StreamConn) Close() error {
	var err error
	c.once.Do(func() {
		c.stream.CancelRead(0)
		err = c.stream.Close()
	})
	return err
}

func (c *l4StreamConn) LocalAddr() net.Addr                { return c.local }
func (c *l4StreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *l4StreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *l4StreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *l4StreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
