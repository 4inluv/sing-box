package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/sagernet/sing-box/protocol/lantls/client/config"
)

const (
	TLSExporterLabel = "EXPORTER-Lantls-Auth"

	TLSExporterSize = 32
)

var (
	ErrTLSRequired = errors.New("TLS 1.3 is required")
	ErrInvalidTLS  = errors.New("invalid TLS configuration")
)

// lantlsCurvePreferences pins the key-exchange groups with the
// post-quantum hybrid first. Since 2024, mainstream browsers
// send an X25519MLKEM768 key share by default; a ClientHello
// without one reads as a dated non-browser stack to passive
// fingerprinters. Go's crypto/tls would pick the same default
// today, but the preference is pinned explicitly so a future
// toolchain or config change cannot silently drop it.
func lantlsCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
}

// NewServerTLSConfig creates a TLS 1.3 server configuration.
func NewServerTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, fmt.Errorf(
			"%w: server certificate and private key are required",
			ErrInvalidTLS,
		)
	}

	certificate, err := tls.LoadX509KeyPair(
		cfg.CertFile,
		cfg.KeyFile,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"load TLS certificate: %w",
			err,
		)
	}

	if len(certificate.Certificate) == 0 {
		return nil, fmt.Errorf(
			"%w: empty certificate chain",
			ErrInvalidTLS,
		)
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS13,

		MaxVersion: tls.VersionTLS13,

		CurvePreferences: lantlsCurvePreferences(),

		Certificates: []tls.Certificate{
			certificate,
		},

		ClientAuth: tls.NoClientCert,

		// The fallback backend (the real site this server hides
		// behind) negotiates http/1.1 only, so the server selects
		// exactly that when a client offers ALPN. Offering h2 here
		// would diverge from the site's observable behaviour.
		NextProtos: []string{"http/1.1"},

		SessionTicketsDisabled: false,
	}, nil
}

// NewClientTLSConfig creates a TLS 1.3 client configuration.
//
// Certificate verification is always enabled.
func NewClientTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	if !cfg.Enabled {
		return nil, ErrTLSRequired
	}

	if cfg.ServerName == "" {
		return nil, fmt.Errorf(
			"%w: server name is required",
			ErrInvalidTLS,
		)
	}

	if cfg.InsecureSkipVerify {
		return nil, fmt.Errorf(
			"%w: insecure certificate verification is forbidden",
			ErrInvalidTLS,
		)
	}

	rootCAs, err := loadRootCAs(cfg.RootCAFile)
	if err != nil {
		return nil, err

	}

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,

		CurvePreferences: lantlsCurvePreferences(),

		ServerName: cfg.ServerName,

		RootCAs: rootCAs,

		InsecureSkipVerify: false,

		// Browsers always send ALPN when speaking HTTPS; a
		// ClientHello without it is a visible non-browser signal.
		// Offer what Chrome offers; the server (like the real
		// site behind it) selects http/1.1.
		NextProtos: []string{"h2", "http/1.1"},

		// TLS 1.3 session resumption (PSK, 1-RTT, no early
		// data): the server has always issued tickets, but
		// without a cache the client never presented one and
		// paid a full handshake for every session. The cache is
		// per config instance, so every Client built from this
		// config shares it across all of its dials.
		ClientSessionCache: tls.NewLRUClientSessionCache(128),

		SessionTicketsDisabled: false,
	}, nil
}

// loadRootCAs loads system roots and optionally appends
// certificates from a custom PEM file.
func loadRootCAs(path string) (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}

	if path == "" {
		if roots == nil {
			return nil, errors.New(
				"system certificate pool is unavailable",
			)
		}

		return roots, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(

			"read root CA file: %w",
			err,
		)
	}

	if len(data) == 0 {
		return nil, errors.New("root CA file is empty")
	}

	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New(
			"root CA file contains no valid certificates",
		)
	}

	return roots, nil
}

// Exporter obtains TLS exporter keying material from an
// established TLS connection.
//
// The TLS handshake must have completed successfully before
// calling this function.
func Exporter(conn *tls.Conn) ([]byte, error) {
	if conn == nil {
		return nil, errors.New("TLS connection is nil")
	}

	state := conn.ConnectionState()

	if !state.HandshakeComplete {
		return nil, errors.New(
			"TLS handshake has not completed",
		)
	}

	if state.Version != tls.VersionTLS13 {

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

		return nil, errors.New(
			"unexpected TLS exporter output length",
		)
	}

	return material, nil
}

// CloneTLSConfig returns an independent TLS configuration.
func CloneTLSConfig(cfg *tls.Config) (*tls.Config, error) {
	if cfg == nil {
		return nil, ErrInvalidTLS
	}

	clone := cfg.Clone()

	if clone.MinVersion != tls.VersionTLS13 ||
		clone.MaxVersion != tls.VersionTLS13 {
		return nil, fmt.Errorf(
			"%w: TLS 1.3 must be enforced",
			ErrInvalidTLS,
		)
	}

	return clone, nil
}
