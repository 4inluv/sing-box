package lantls

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	lanconfig "github.com/sagernet/sing-box/protocol/lantls/client/config"
	lancryptox "github.com/sagernet/sing-box/protocol/lantls/client/cryptox"
	lanprotocol "github.com/sagernet/sing-box/protocol/lantls/client/protocol"
	lansession "github.com/sagernet/sing-box/protocol/lantls/client/session"
	lantransport "github.com/sagernet/sing-box/protocol/lantls/client/transport"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.LanTLSOutboundOptions](registry, C.TypeLanTLS, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

// Outbound is a sing-box outbound speaking the lantls protocol
// (route B: real TLS 1.3 terminated by the server, Ed25519 device
// authentication inside the connection, per-deployment derived
// wire format, unauthenticated traffic relayed to a real website).
type Outbound struct {
	outbound.Adapter
	ctx    context.Context
	logger log.ContextLogger
	server M.Socksaddr
	dialer N.Dialer

	client *lansession.Client
	pool   *lansession.SessionPool

	startOnce sync.Once
	startErr  error
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.LanTLSOutboundOptions) (adapter.Outbound, error) {
	outbound := &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeLanTLS, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:     ctx,
		logger:  logger,
		server:  options.ServerOptions.Build(),
	}
	if options.DialerOptions.TCPFastOpen {
		return nil, E.New("tcp_fast_open is not supported with lantls outbound")
	}

	masterSecret, err := loadMasterSecret(options)
	if err != nil {
		return nil, err
	}

	privateKey, err := loadDevicePrivateKey(options)
	if err != nil {
		clear(masterSecret)
		return nil, err
	}

	serverName := options.ServerName
	if serverName == "" {
		serverName = outbound.server.AddrString()
	}

	tlsConfig, err := lantransport.NewClientTLSConfig(lanconfig.TLSConfig{
		Enabled:     true,
		ServerName:  serverName,
		MinVersion:  "1.3",
		MaxVersion:  "1.3",
		Fingerprint: options.TLSFingerprint,
	})
	if err != nil {
		clear(masterSecret)
		clear(privateKey)
		return nil, err
	}

	clientConfig := &lanconfig.ClientConfig{
		DeploymentID: options.DeploymentID,
		Padding: lanconfig.PaddingConfig{
			Mode: options.PaddingMode,
		},
		Server: outbound.server.String(),
		TLS: lanconfig.TLSConfig{
			Enabled:     true,
			ServerName:  serverName,
			MinVersion:  "1.3",
			MaxVersion:  "1.3",
			Fingerprint: options.TLSFingerprint,
		},
		Device: lanconfig.ClientDeviceConfig{
			ID: options.DeviceID,
		},
		SessionPool: lanconfig.SessionPoolConfig{
			MinSessions:          options.MinSessions,
			MaxSessions:          options.MaxSessions,
			MaxStreamsPerSession: options.MaxStreamsPerSession,
			Prewarm:              false,
		},
		Network: lanconfig.NetworkConfig{
			DialTimeoutSeconds:      10,
			HandshakeTimeoutSeconds: 10,
			TCPKeepaliveSeconds:     60,
		},
	}

	client, err := lansession.NewClientWithKeys(clientConfig, tlsConfig, masterSecret, privateKey)
	if err != nil {
		return nil, err
	}
	outbound.client = client

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	outbound.dialer = outboundDialer

	// Originate raw TCP through the sing-box dialer so detour,
	// bind_interface and platform protection keep working; the
	// lantls transport performs TLS 1.3 over the returned conn.
	client.SetDialFunc(func(dialCtx context.Context, network string, address string) (net.Conn, error) {
		return outboundDialer.DialContext(dialCtx, network, M.ParseSocksaddr(address))
	})

	if options.PaddingScheme != "" {
		if _, err := lansession.ParsePaddingScheme(options.PaddingScheme); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("invalid lantls padding_scheme: %w", err)
		}
		client.SetPaddingScheme(options.PaddingScheme)
	}

	return outbound, nil
}

func loadMasterSecret(options option.LanTLSOutboundOptions) ([]byte, error) {
	if options.MasterSecret != "" {
		return lancryptox.DecodeMasterSecret([]byte(options.MasterSecret))
	}
	if options.MasterSecretFile != "" {
		return lancryptox.LoadMasterSecret(options.MasterSecretFile)
	}
	return nil, errors.New("lantls: master_secret is required")
}

func loadDevicePrivateKey(options option.LanTLSOutboundOptions) (ed25519.PrivateKey, error) {
	var pemData []byte

	switch {
	case options.DevicePrivateKey != "":
		pemData = []byte(options.DevicePrivateKey)
	case options.DevicePrivateKeyFile != "":
		data, err := os.ReadFile(options.DevicePrivateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("lantls: read device private key file: %w", err)
		}
		pemData = data
	default:
		return nil, errors.New("lantls: device_private_key is required")
	}

	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("lantls: device private key is not a PKCS#8 PEM block")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("lantls: parse device private key: %w", err)
	}

	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("lantls: device private key is not Ed25519")
	}

	return privateKey, nil
}

// ensurePool lazily starts the session pool on first use. Session
// establishment itself is demand-driven (the pool creates sessions
// as streams are opened).
func (h *Outbound) ensurePool() error {
	h.startOnce.Do(func() {
		pool, err := h.client.StartPool(h.ctx)
		if err != nil {
			h.startErr = err
			return
		}
		h.pool = pool
	})
	return h.startErr
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return h.client.Close()
	})
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		if err := h.ensurePool(); err != nil {
			return nil, err
		}
		stream, err := h.pool.OpenStream(ctx, lanprotocol.Address{
			Host: destination.AddrString(),
			Port: destination.Port,
		})
		if err != nil {
			return nil, err
		}
		return &streamConn{
			Stream:     stream,
			localAddr:  &net.TCPAddr{},
			remoteAddr: socksaddrToTCPAddr(destination),
		}, nil
	}
	return nil, os.ErrInvalid
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := h.ensurePool(); err != nil {
		return nil, err
	}
	// Make sure at least one authenticated session exists so the
	// UDP manager has a session to bind to.
	if h.pool.Count() == 0 {
		if err := h.pool.Warmup(ctx); err != nil {
			return nil, err
		}
	}
	return newPacketConn(ctx, h), nil
}

func socksaddrToTCPAddr(destination M.Socksaddr) net.Addr {
	if destination.IsIP() {
		return &net.TCPAddr{
			IP:   destination.Addr.AsSlice(),
			Port: int(destination.Port),
		}
	}
	return &tcpAddrString{address: destination.String()}
}

type tcpAddrString struct {
	address string
}

func (a *tcpAddrString) Network() string { return "tcp" }
func (a *tcpAddrString) String() string  { return a.address }

// streamConn adapts a lantls stream to net.Conn.
type streamConn struct {
	*lansession.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *streamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *streamConn) RemoteAddr() net.Addr { return c.remoteAddr }

// Deadlines are not supported by lantls streams; the session layer
// applies its own idle and lifetime limits.
func (c *streamConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return nil }
