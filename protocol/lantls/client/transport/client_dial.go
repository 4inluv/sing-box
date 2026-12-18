package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	utls "github.com/metacubex/utls"
)

// ClientConnection is an established TLS 1.3 client connection.
//
// It exposes the two connection properties the session layer
// needs beyond net.Conn: the TLS exporter (authentication binds
// to it) and whether the handshake resumed a previous session.
type ClientConnection interface {
	net.Conn

	// TLSExporter returns exporter keying material for the
	// authentication label.
	TLSExporter() ([]byte, error)

	// DidResume reports whether this connection resumed a
	// previous TLS session (PSK resumption).
	DidResume() bool

	// NegotiatedProtocol returns the negotiated ALPN protocol,
	// or "" when the server selected none.
	NegotiatedProtocol() string
}

// ClientDialer dials client connections in one of the supported
// ClientHello shapes. It owns the session caches for both
// stacks, so all dials made through one ClientDialer share TLS
// session resumption state. (For the standard library path a
// cache already present on the caller's tls.Config wins; the
// dialer's cache is the fallback so resumption also works for
// embeddings that build their config without one.)
//
// The zero value is not usable; construct with NewClientDialer.
type ClientDialer struct {
	utlsCache utls.ClientSessionCache
	stdCache  tls.ClientSessionCache
}

// NewClientDialer creates a dialer with fresh resumption state.
func NewClientDialer() *ClientDialer {
	return &ClientDialer{
		utlsCache: utls.NewLRUClientSessionCache(128),
		stdCache:  tls.NewLRUClientSessionCache(128),
	}
}

// chromeClientHelloID is the uTLS fingerprint the client presents
// in "chrome" mode. Its spec carries an X25519MLKEM768 key share
// (verified against the pinned uTLS version), so the
// post-quantum pin survives the fingerprint change.
var chromeClientHelloID = utls.HelloChrome_133

// ChromeClientHelloSpec returns the ClientHello specification the
// "chrome" dial path applies. It is exported for tests that pin
// the fingerprint's security-relevant fields (PQ key share, ALPN,
// GREASE).
//
// A real-PSK extension is appended in the final position (RFC
// 8446 requires pre_shared_key to be last): without it uTLS
// refuses to resume sessions from a custom spec. Combined with
// OmitEmptyPsk on the connection config, the extension is
// concealed on first connects — exactly like Chrome, which
// sends it only when resuming.
func ChromeClientHelloSpec() (utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(chromeClientHelloID)
	if err != nil {
		return utls.ClientHelloSpec{}, err
	}

	spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})

	// The parrot's renegotiation_info extension carries
	// RenegotiateOnceAsClient, and applying the preset copies
	// that into the connection config — which disables
	// ExportKeyingMaterial, the very thing lantls authentication
	// binds to. The mode is not serialized into the ClientHello
	// (the extension body is the empty renegotiated-connection
	// vector either way), so pinning it to Never changes no wire
	// bytes; and TLS 1.3 has no renegotiation in any case.
	for _, ext := range spec.Extensions {
		if reneg, ok := ext.(*utls.RenegotiationInfoExtension); ok {
			reneg.Renegotiation = utls.RenegotiateNever
		}
	}

	return spec, nil
}

// Dial establishes a TCP connection to address and performs a
// TLS 1.3 handshake in the requested fingerprint shape
// ("chrome" or "go"; "" means "chrome").
//
// When rawDial is non-nil it originates the TCP connection;
// otherwise a plain net.Dialer is used.
func (d *ClientDialer) Dial(
	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
	fingerprint string,
	rawDial DialFunc,
) (ClientConnection, error) {
	if d == nil {
		return nil, errors.New("client dialer cannot be nil")
	}

	if ctx == nil {
		return nil, errors.New("dial context cannot be nil")
	}

	if address == "" {
		return nil, errors.New("server address cannot be empty")
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	if timeout <= 0 {
		return nil, ErrInvalidDialTimeout
	}

	switch fingerprint {
	case "", "chrome":
		return d.dialUTLS(ctx, address, tlsConfig, timeout, rawDial)

	case "go":
		return d.dialStd(ctx, address, tlsConfig, timeout, rawDial)

	default:
		return nil, fmt.Errorf("unknown TLS fingerprint %q", fingerprint)
	}
}

// dialStd is the standard library path ("go" fingerprint).
func (d *ClientDialer) dialStd(
	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
	rawDial DialFunc,
) (ClientConnection, error) {
	if tlsConfig.ClientSessionCache == nil {
		cloned, err := CloneTLSConfig(tlsConfig)
		if err != nil {
			return nil, fmt.Errorf("clone TLS configuration: %w", err)
		}

		cloned.ClientSessionCache = d.stdCache
		tlsConfig = cloned
	}

	var (
		conn *tls.Conn
		err  error
	)

	if rawDial != nil {
		conn, err = DialTLSWithDialFunc(ctx, address, tlsConfig, timeout, rawDial)
	} else {
		conn, err = DialTLS(ctx, address, tlsConfig, timeout)
	}

	if err != nil {
		return nil, err
	}

	return stdClientConn{conn}, nil
}

type stdClientConn struct {
	*tls.Conn
}

func (c stdClientConn) TLSExporter() ([]byte, error) {
	return Exporter(c.Conn)
}

func (c stdClientConn) DidResume() bool {
	return c.Conn.ConnectionState().DidResume
}

func (c stdClientConn) NegotiatedProtocol() string {
	return c.Conn.ConnectionState().NegotiatedProtocol
}

// dialUTLS is the Chrome-fingerprint path: the TCP connection is
// wrapped in a uTLS client whose ClientHello is the pinned
// Chrome specification (GREASE, Chrome extension set, ALPN
// h2/http1.1, X25519MLKEM768 key share).
func (d *ClientDialer) dialUTLS(
	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	timeout time.Duration,
	rawDial DialFunc,
) (ClientConnection, error) {
	cfg, err := CloneTLSConfig(tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("clone TLS configuration: %w", err)
	}

	if cfg.InsecureSkipVerify {
		return nil, errors.New("insecure TLS verification is forbidden")
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var rawConn net.Conn

	if rawDial != nil {
		rawConn, err = rawDial(dialCtx, "tcp", address)
	} else {
		netDialer := &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 60 * time.Second,
		}

		rawConn, err = netDialer.DialContext(dialCtx, "tcp", address)
	}

	if err != nil {
		return nil, fmt.Errorf("establish TCP connection: %w", err)
	}

	ucfg := &utls.Config{
		ServerName:         cfg.ServerName,
		RootCAs:            cfg.RootCAs,
		InsecureSkipVerify: false,
		MinVersion:         utls.VersionTLS13,
		MaxVersion:         utls.VersionTLS13,
		ClientSessionCache: d.utlsCache,

		SessionTicketsDisabled: false,

		// Conceal the (empty) PSK extension on first connects;
		// it appears only on resumption, as in Chrome.
		OmitEmptyPsk: true,

		// uTLS defaults to freely renegotiating, which disables
		// ExportKeyingMaterial — and the exporter is what lantls
		// authentication binds to. TLS 1.3 has no renegotiation;
		// pin the stdlib behaviour.
		Renegotiation: utls.RenegotiateNever,
	}

	uconn := utls.UClient(rawConn, ucfg, utls.HelloCustom)

	spec, err := ChromeClientHelloSpec()
	if err != nil {
		_ = rawConn.Close()

		return nil, fmt.Errorf("load Chrome ClientHello spec: %w", err)
	}

	if err := uconn.ApplyPreset(&spec); err != nil {
		_ = rawConn.Close()

		return nil, fmt.Errorf("apply Chrome ClientHello spec: %w", err)
	}

	if err := uconn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()

		return nil, fmt.Errorf("establish TLS connection: %w", err)
	}

	state := uconn.ConnectionState()

	if !state.HandshakeComplete {
		_ = uconn.Close()

		return nil, fmt.Errorf(
			"%w: handshake incomplete",
			ErrTLSHandshake,
		)
	}

	if state.Version != utls.VersionTLS13 {
		_ = uconn.Close()

		return nil, fmt.Errorf(
			"%w: expected TLS 1.3, negotiated 0x%04x",
			ErrTLSHandshake,
			state.Version,
		)
	}

	return utlsClientConn{uconn}, nil
}

type utlsClientConn struct {
	*utls.UConn
}

func (c utlsClientConn) TLSExporter() ([]byte, error) {
	state := c.ConnectionState()

	if !state.HandshakeComplete {
		return nil, errors.New("TLS handshake has not completed")
	}

	if state.Version != utls.VersionTLS13 {
		return nil, fmt.Errorf(
			"unsupported TLS version: 0x%04x",
			state.Version,
		)
	}

	material, err := state.ExportKeyingMaterial(
		TLSExporterLabel,
		nil,
		TLSExporterSize,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"export TLS keying material: %w",
			err,
		)
	}

	if len(material) != TLSExporterSize {
		clear(material)

		return nil, errors.New("unexpected TLS exporter output length")
	}

	return material, nil
}

func (c utlsClientConn) DidResume() bool {
	return c.ConnectionState().DidResume
}

func (c utlsClientConn) NegotiatedProtocol() string {
	return c.ConnectionState().NegotiatedProtocol
}
