package session

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/config"
	"github.com/sagernet/sing-box/protocol/lantls/client/cryptox"
	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
	"github.com/sagernet/sing-box/protocol/lantls/client/relay"
	"github.com/sagernet/sing-box/protocol/lantls/client/transport"
)

const (
	maxPrivateKeyFileSize = 16 * 1024
	maxPublicKeyFileSize  = 16 * 1024
)

var (
	ErrUnknownDevice       = errors.New("unknown device")
	ErrDeviceDisabled      = errors.New("device disabled")
	ErrAuthentication      = errors.New("authentication failed")
	ErrSessionLimitReached = errors.New("maximum session count reached")
	ErrInvalidPrivateKey   = errors.New("invalid Ed25519 private key")
	ErrInvalidPublicKey    = errors.New("invalid Ed25519 public key")
	ErrServerClosed        = errors.New("server is closed")
)

// Server represents the Lantls server.
type Server struct {
	cfg       *config.ServerConfig
	tlsConfig *tls.Config

	masterSecret []byte

	deviceKeys map[byte]ed25519.PublicKey

	nonceCache *cryptox.NonceCache

	streamHandler IncomingStreamHandler

	sessionSlots chan struct{}

	mu     sync.RWMutex
	closed bool

	closeOnce sync.Once
}

// Client represents the Lantls client.
type Client struct {
	cfg       *config.ClientConfig
	tlsConfig *tls.Config

	dialer *transport.ClientDialer

	masterSecret []byte
	privateKey   ed25519.PrivateKey

	// dialFunc, when set, originates the raw TCP connection
	// instead of a plain net.Dialer (used when embedded in
	// another stack such as sing-box).
	dialFunc transport.DialFunc

	// paddingScheme optionally overrides the default padding
	// scheme (v0.4 syntax). Empty means the protocol default.
	paddingScheme string

	pool *SessionPool

	mu        sync.Mutex
	runCancel context.CancelFunc
	closed    bool

	closeOnce sync.Once

	// Settings negotiation state (design v3): the authoritative
	// settings of the most recent successful negotiation are
	// cached so pool redials can open sessions optimistically,
	// and a server that predates single-flight negotiation is
	// remembered so later dials use the legacy two-step directly.
	negoMu     sync.Mutex
	negoCache  *ServerSettings
	negoLegacy bool
}

// loadPrivateKey loads an Ed25519 private key from PKCS#8 PEM.
func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(
			"read device private key: %w",
			err,
		)
	}

	if len(data) > maxPrivateKeyFileSize {
		clear(data)

		return nil, errors.New(
			"device private key file exceeds maximum size",
		)
	}

	defer clear(data)

	block, rest := pem.Decode(data)
	if block == nil {
		return nil, ErrInvalidPrivateKey
	}

	if block.Type != "PRIVATE KEY" {
		return nil, ErrInvalidPrivateKey
	}

	for _, b := range rest {
		if b != ' ' && b != '\t' &&
			b != '\r' && b != '\n' {
			return nil, ErrInvalidPrivateKey
		}
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf(
			"parse PKCS#8 private key: %w",
			err,
		)
	}

	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrInvalidPrivateKey
	}

	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}

	return append(ed25519.PrivateKey(nil), privateKey...), nil

}

// loadPublicKey loads an Ed25519 public key from PKIX PEM.
func loadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(
			"read device public key: %w",
			err,
		)
	}

	if len(data) > maxPublicKeyFileSize {
		clear(data)

		return nil, errors.New(
			"device public key file exceeds maximum size",
		)
	}

	defer clear(data)

	block, rest := pem.Decode(data)
	if block == nil {
		return nil, ErrInvalidPublicKey
	}

	if block.Type != "PUBLIC KEY" {
		return nil, ErrInvalidPublicKey
	}

	for _, b := range rest {
		if b != ' ' && b != '\t' &&
			b != '\r' && b != '\n' {
			return nil, ErrInvalidPublicKey
		}
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf(
			"parse PKIX public key: %w",
			err,
		)
	}

	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalidPublicKey
	}

	if len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}

	return append(ed25519.PublicKey(nil), publicKey...), nil
}

// NewServer creates and initializes a server instance.
func NewServer(
	cfg *config.ServerConfig,
	tlsConfig *tls.Config,
) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("server configuration cannot be nil")
	}
	cfgCopy := *cfg
	cfg = &cfgCopy
	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	masterSecret, err := cryptox.LoadMasterSecret(
		cfg.MasterSecretFile,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"load deployment master secret: %w",
			err,
		)
	}

	effective, err := protocol.DeploymentWireSecret(masterSecret, cfg.DeploymentID)
	clear(masterSecret)
	if err != nil {
		return nil, fmt.Errorf("derive deployment wire secret: %w", err)
	}
	masterSecret = effective

	deviceKeys := make(
		map[byte]ed25519.PublicKey,
		len(cfg.Devices),
	)

	for _, device := range cfg.Devices {
		if !device.Enabled {
			continue
		}

		publicKey, err := loadPublicKey(
			device.PublicKeyFile,
		)
		if err != nil {
			clear(masterSecret)

			return nil, fmt.Errorf(
				"load public key for device %d: %w",
				device.ID,
				err,
			)
		}

		deviceKeys[byte(device.ID)] = publicKey
	}

	if len(deviceKeys) == 0 {
		clear(masterSecret)

		return nil, errors.New(

			"no enabled devices configured",
		)
	}

	nonceCache, err := cryptox.NewNonceCache(
		cryptox.DefaultNonceCacheCapacity,
		2*time.Minute,
	)
	if err != nil {
		clear(masterSecret)

		return nil, fmt.Errorf(
			"initialize nonce cache: %w",
			err,
		)
	}

	tlsClone, err := transport.CloneTLSConfig(tlsConfig)
	if err != nil {
		clear(masterSecret)

		return nil, fmt.Errorf(
			"clone TLS configuration: %w",
			err,
		)
	}

	return &Server{
		cfg:          cfg,
		tlsConfig:    tlsClone,
		masterSecret: masterSecret,
		deviceKeys:   deviceKeys,
		nonceCache:   nonceCache,
		sessionSlots: make(
			chan struct{},
			cfg.Protocol.MaxSessions,
		),
	}, nil
}

// Serve starts the TLS server.
func (s *Server) Serve(
	ctx context.Context,
	listener net.Listener,
) error {
	if s == nil {
		return errors.New("server is nil")
	}

	if ctx == nil {
		return errors.New("server context cannot be nil")
	}

	if listener == nil {
		return errors.New("server listener cannot be nil")
	}

	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()

	if closed {
		_ = listener.Close()
		return ErrServerClosed
	}

	handshakeTimeout := time.Duration(
		s.cfg.Network.HandshakeTimeoutSeconds,
	) * time.Second

	tlsListener, err := transport.NewTLSListener(
		listener,
		s.tlsConfig,
		handshakeTimeout,
	)
	if err != nil {
		_ = listener.Close()

		return fmt.Errorf(
			"create TLS listener: %w",
			err,
		)
	}

	return transport.ServeTLS(
		ctx,
		tlsListener,
		func(ctx context.Context, conn *tls.Conn) {
			s.handleConnection(ctx, conn)
		},
	)
}

// handleConnection authenticates one established TLS connection.
func (s *Server) handleConnection(
	ctx context.Context,
	conn *tls.Conn,
) {
	if conn == nil {
		return
	}

	defer conn.Close()

	select {
	case s.sessionSlots <- struct{}{}:
		defer func() {
			<-s.sessionSlots
		}()
	default:
		// The server is at its configured capacity.
		// No application-level response is sent.
		return
	}

	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()

	if closed {
		return
	}

	timeout := time.Duration(
		s.cfg.Network.HandshakeTimeoutSeconds,
	) * time.Second

	if timeout > 0 {
		if err := conn.SetDeadline(
			time.Now().Add(timeout),
		); err != nil {
			return
		}
	}

	buffered, authErr := s.authenticateConnection(conn)

	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	if authErr != nil {
		// Authentication failed. Send nothing of our own: relay
		// the connection to the real-site fallback backend so
		// the peer observes only genuine website behavior
		// (design v0.4 sections 2 and 3).
		s.runFallback(ctx, conn, buffered)

		return
	}

	if err := runServerSession(
		ctx,
		s,
		conn,
	); err != nil {
		return
	}
}

// SetStreamHandler installs the handler for incoming TCP streams.
// It must be called before Serve.
func (s *Server) SetStreamHandler(
	handler IncomingStreamHandler,
) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.streamHandler = handler
}

// authenticateConnection reads and validates the fixed-size
// authentication block.
//
// It returns the raw bytes consumed from the connection so the
// caller can replay them to the fallback backend when
// authentication fails.
func (s *Server) authenticateConnection(
	conn *tls.Conn,
) ([]byte, error) {
	if conn == nil {
		return nil, errors.New("TLS connection is nil")
	}

	exporter, err := transport.Exporter(conn)
	if err != nil {
		return nil, fmt.Errorf(
			"obtain TLS exporter: %w",
			err,
		)
	}

	defer clear(exporter)

	magic, err := cryptox.DeriveWireMagic(s.masterSecret)
	if err != nil {
		return nil, fmt.Errorf(
			"derive wire magic: %w",
			err,
		)
	}

	authData := make(
		[]byte,
		cryptox.AuthBlockSize,
	)

	// Fast path for fallback traffic: peek at the two magic
	// bytes first. Genuine web traffic (an HTTP request, a TLS
	// ClientHello, ...) essentially never starts with the
	// deployment's derived magic, so it can be handed to the
	// fallback backend immediately instead of waiting for a
	// full auth block that will never arrive. A real client's
	// auth block also arrives in a single flight, so the peek
	// costs it nothing.
	n, err := io.ReadFull(conn, authData[:2])

	buffered := authData[:n]

	if err != nil {
		return buffered, fmt.Errorf(
			"read authentication block: %w",
			err,
		)
	}

	if err := cryptox.ValidateWireMagic(buffered, magic); err != nil {
		return buffered, err
	}

	n, err = io.ReadFull(conn, authData[2:])

	buffered = authData[:2+n]

	if err != nil {
		return buffered, fmt.Errorf(
			"read authentication block: %w",
			err,
		)
	}

	block, err := cryptox.ParseAuthBlock(authData, magic)
	if err != nil {
		return buffered, fmt.Errorf(
			"parse authentication block: %w",
			err,
		)
	}

	publicKey, exists := s.deviceKeys[block.DeviceID]
	if !exists {
		return buffered, ErrUnknownDevice
	}

	if err := cryptox.VerifyAuthBlock(
		block,
		publicKey,
		exporter,
		time.Now(),
		cryptox.DefaultAuthWindow,
	); err != nil {
		return buffered, fmt.Errorf(
			"%w: %v",
			ErrAuthentication,
			err,
		)
	}

	// Record the nonce only after the signature is verified.
	// This prevents invalid signatures from consuming cache entries.
	if err := s.nonceCache.CheckAndStore(
		block.DeviceID,
		block.Nonce,
		time.Now(),
	); err != nil {
		return buffered, fmt.Errorf(
			"nonce validation: %w",
			err,
		)
	}

	return buffered, nil
}

// runFallback relays an unauthenticated connection to the real-site
// backend (design v0.4 sections 2 and 3).
//
// No protocol bytes are generated by us: any bytes already read from
// the client are replayed to the backend first, and the two
// directions are then piped transparently. The peer observes a
// genuine website served over the valid TLS session it established.
func (s *Server) runFallback(
	ctx context.Context,
	conn *tls.Conn,
	buffered []byte,
) {
	if !s.cfg.Fallback.Enabled {
		return
	}

	address := s.cfg.Fallback.Address
	if address == "" {
		address = config.DefaultFallbackAddress
	}

	dialTimeout := time.Duration(
		s.cfg.Network.DialTimeoutSeconds,
	) * time.Second

	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	dialer := &net.Dialer{
		Timeout: dialTimeout,
	}

	rawBackend, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return
	}

	serverName := conn.ConnectionState().ServerName

	backendTLS := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}

	if serverName == "" {
		// The peer sent no SNI, so the loopback hop to our own
		// site backend cannot be name-verified. The peer-facing
		// side remains a fully verified wildcard-cert session.
		backendTLS.InsecureSkipVerify = true
	}

	backend := tls.Client(rawBackend, backendTLS)

	if err := backend.HandshakeContext(ctx); err != nil {
		rawBackend.Close()

		return
	}

	defer backend.Close()

	if len(buffered) > 0 {
		if _, err := backend.Write(buffered); err != nil {
			return
		}
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close(); _ = backend.Close() })
	defer stop()
	results := make(chan error, 2)
	copyDirection := func(dst, src *tls.Conn) {
		_, err := relay.Copy(dst, src, s.cfg.RelayBufferSize)
		if err == nil {
			err = dst.CloseWrite()
		}
		results <- err
	}
	go copyDirection(backend, conn)
	go copyDirection(conn, backend)
	if err := <-results; err != nil {
		_ = conn.Close()
		_ = backend.Close()
	}
	<-results
}

// runServerSession runs one authenticated server-side session:
// Settings negotiation first, then the multiplexed session until
// it ends.
func runServerSession(
	ctx context.Context,
	s *Server,
	conn *tls.Conn,
) error {
	codec, err := protocol.DeriveCommandCodec(s.masterSecret)
	if err != nil {
		return fmt.Errorf(
			"derive command codec: %w",
			err,
		)
	}

	maxFrame := s.cfg.Protocol.MaxFrameSize
	if maxFrame <= 0 {
		maxFrame = protocol.DefaultMaxFrameSize
	}

	// Settings negotiation happens before the session takes over.
	timeout := time.Duration(s.cfg.Network.HandshakeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	frame, err := codec.ReadFrame(conn, maxFrame)
	if err != nil {
		return fmt.Errorf(
			"read client settings: %w",
			err,
		)
	}

	clientSettings, err := ParseClientSettingsFrame(frame)
	if err != nil {
		return fmt.Errorf(
			"parse client settings: %w",
			err,
		)
	}

	if clientSettings.V2 != nil && clientSettings.MaxVersion < 2 {
		return fmt.Errorf("v2 settings from protocol v1 client")
	}
	if clientSettings.MaxVersion < byte(s.cfg.Protocol.MinVersion) {
		return ErrUnsupportedProtocolVersion
	}

	configured := ServerSettings{
		V2: advertiseV2(s.cfg.Protocol, s.cfg.Padding),
		IdleTimeoutSeconds: uint32(
			s.cfg.Session.IdleTimeoutSeconds,
		),
		MaxStreams: uint32(
			s.cfg.Protocol.MaxStreamsPerSession,
		),
		ReuseLimit: uint32(
			s.cfg.Session.ReuseLimit,
		),
	}

	if configured.IdleTimeoutSeconds == 0 {
		configured.IdleTimeoutSeconds = protocol.DefaultIdleTimeoutSeconds
	}

	if configured.MaxStreams == 0 {
		configured.MaxStreams = protocol.DefaultMaxStreams
	}

	if configured.ReuseLimit == 0 {
		configured.ReuseLimit = protocol.DefaultReuseLimit
	}

	negotiated, err := NegotiateServerSettings(
		configured,
		clientSettings,
	)
	if err != nil {
		return fmt.Errorf(
			"negotiate settings: %w",
			err,
		)
	}

	response, err := NewServerSettingsFrame(negotiated)
	if err != nil {
		return fmt.Errorf(
			"build server settings: %w",
			err,
		)
	}

	if err := codec.WriteFrame(conn, response, maxFrame); err != nil {
		return fmt.Errorf(
			"write server settings: %w",
			err,
		)
	}

	var peer *V2Settings
	if negotiated.V2 != nil {
		if clientSettings.V2 != nil {
			// Single-flight negotiation (design v3): the
			// client's V2 parameters arrived with the initial
			// Settings, so no confirmation frame follows. The
			// server settings written above reach a pipelining
			// client as a correction, applied by its session
			// before any SYNACK is processed.
			peer = clientSettings.V2
			maxFrame = min(maxFrame, peer.MaxFrameSize)
		} else {
			ack, err := codec.ReadFrame(conn, maxFrame)
			if err != nil {
				return fmt.Errorf("read v2 client settings: %w", err)
			}
			extended, err := ParseClientSettingsFrame(ack)
			if err != nil {
				return err
			}
			if extended.V2 == nil || extended.ClientName != clientSettings.ClientName || extended.MaxVersion != clientSettings.MaxVersion {
				return fmt.Errorf("invalid v2 settings confirmation")
			}
			peer = extended.V2
			maxFrame = min(maxFrame, peer.MaxFrameSize)
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	options := makeSessionOptions(s.cfg.Protocol, s.cfg.Padding, s.cfg.RelayBufferSize, negotiated.V2, peer)

	lifetime := time.Duration(
		s.cfg.Session.MaxLifetimeSeconds,
	) * time.Second

	if lifetime <= 0 {
		lifetime = time.Duration(
			protocol.DefaultMaxLifetimeSeconds,
		) * time.Second
	}

	sess, err := newConfiguredSession(conn, codec, maxFrame, int(negotiated.MaxStreams),
		lifetime, int(negotiated.ReuseLimit), options)
	if err != nil {
		return fmt.Errorf(
			"create session: %w",
			err,
		)
	}

	defer sess.Close()

	s.mu.RLock()
	handler := s.streamHandler
	s.mu.RUnlock()

	if handler != nil {
		if err := sess.SetIncomingStreamHandler(handler); err != nil {
			return fmt.Errorf(
				"set stream handler: %w",
				err,
			)
		}
	}

	attachSessionControllers(sess)

	if s.cfg.UDP.Enabled {
		idle := time.Duration(
			s.cfg.UDP.IdleTimeoutSeconds,
		) * time.Second

		if idle <= 0 {
			idle = time.Minute
		}

		if mgr, err := NewUDPServerManager(sess, idle); err == nil {
			sess.AttachUDPManager(mgr)

			defer mgr.Close()

			go udpSweepLoop(sess.ctx, mgr)
		}
	}

	sess.launch()
	select {
	case <-ctx.Done():
	case <-sess.Done():
	}

	return nil
}

// udpSweepLoop periodically expires idle UDP associations.
func udpSweepLoop(ctx context.Context, m *UDPManager) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.SweepIdle()
		}
	}
}

// attachSessionControllers wires the per-session controllers:
// padding shaping (with update support) and heartbeat keepalive.
func attachSessionControllers(sess *Session) {
	attachSessionControllersWithScheme(sess, "")
}

// attachSessionControllersWithScheme is attachSessionControllers
// with an optional custom padding scheme (v0.4 syntax). An empty
// scheme selects the protocol default.
func attachSessionControllersWithScheme(sess *Session, rawScheme string) {
	scheme, schemeErr := DefaultPaddingSchemeConfig()

	if rawScheme != "" {
		scheme, schemeErr = ParsePaddingScheme(rawScheme)
	}

	if schemeErr == nil {
		if state, err := NewPaddingState(scheme); err == nil {
			sess.SetPaddingState(state)

			if controller, err := NewPaddingUpdateController(
				state,
				1,
			); err == nil {
				sess.SetPaddingUpdateController(controller)
			}
		}
	}

	hb, err := NewHeartbeatController(
		DefaultHeartbeatMin,
		DefaultHeartbeatMax,
		DefaultHeartbeatTimeout,
	)
	if err == nil {
		sess.SetHeartbeatController(hb)

		go func() {
			if err := hb.Run(
				sess.ctx,
				func(f *protocol.Frame) error {
					return sess.sendFrame(sess.ctx, f)
				},
			); err != nil {
				_ = sess.Close()
			}
		}()
	}
}

// Close releases server-side sensitive material.
//
// Close should be called only after Serve has stopped and all
// active sessions have been terminated.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}

	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true

		clear(s.masterSecret)
		s.masterSecret = nil

		for id, key := range s.deviceKeys {
			clear(key)
			delete(s.deviceKeys, id)
		}

		s.mu.Unlock()

		if s.nonceCache != nil {
			s.nonceCache.Reset()
		}
	})

	return nil
}

// NewClient creates and initializes a client instance.
func NewClient(
	cfg *config.ClientConfig,
	tlsConfig *tls.Config,
) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("client configuration cannot be nil")
	}
	cfgCopy := *cfg
	cfg = &cfgCopy
	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	masterSecret, err := cryptox.LoadMasterSecret(
		cfg.MasterSecretFile,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"load deployment master secret: %w",
			err,
		)
	}

	privateKey, err := loadPrivateKey(
		cfg.Device.PrivateKeyFile,
	)
	if err != nil {
		clear(masterSecret)

		return nil, fmt.Errorf(
			"load device private key: %w",
			err,
		)
	}

	client, err := NewClientWithKeys(cfg, tlsConfig, masterSecret, privateKey)
	if err != nil {
		clear(masterSecret)
		clear(privateKey)

		return nil, err
	}

	return client, nil
}

// NewClientWithKeys creates a client from in-memory key material
// instead of files. It takes ownership of masterSecret and
// privateKey (they are cleared by Close). The deployment wire
// secret is derived from cfg.DeploymentID exactly as in NewClient
// (empty or "jp" keeps the legacy derivation).
//
// This is the entry point for embedding the client in another
// stack (e.g. sing-box) where secrets arrive as configuration
// values rather than file paths.
func NewClientWithKeys(
	cfg *config.ClientConfig,
	tlsConfig *tls.Config,
	masterSecret []byte,
	privateKey ed25519.PrivateKey,
) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("client configuration cannot be nil")
	}
	cfgCopy := *cfg
	cfg = &cfgCopy
	if err := cfg.ApplyV2Defaults(); err != nil {
		return nil, err
	}

	if tlsConfig == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	if len(masterSecret) != cryptox.MasterSecretSize {
		return nil, cryptox.ErrInvalidMasterSecret
	}

	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}

	effective, err := protocol.DeploymentWireSecret(masterSecret, cfg.DeploymentID)
	clear(masterSecret)
	if err != nil {
		return nil, fmt.Errorf("derive deployment wire secret: %w", err)
	}

	tlsClone, err := transport.CloneTLSConfig(tlsConfig)
	if err != nil {
		clear(effective)

		return nil, fmt.Errorf(
			"clone TLS configuration: %w",
			err,
		)
	}

	return &Client{
		cfg:          cfg,
		tlsConfig:    tlsClone,
		dialer:       transport.NewClientDialer(),
		masterSecret: effective,
		privateKey:   privateKey,
	}, nil
}

// SetDialFunc sets the function used to originate raw TCP
// connections to the server. It must be called before StartPool.
func (c *Client) SetDialFunc(dial transport.DialFunc) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.dialFunc = dial
}

// SetPaddingScheme sets a custom padding scheme (v0.4 syntax)
// for new sessions. It must be called before StartPool.
func (c *Client) SetPaddingScheme(scheme string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.paddingScheme = scheme
}

// Close stops the client and releases sensitive material.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}

	c.closeOnce.Do(func() {
		c.mu.Lock()

		c.closed = true

		if c.runCancel != nil {
			c.runCancel()
			c.runCancel = nil
		}

		pool := c.pool

		clear(c.masterSecret)
		c.masterSecret = nil

		clear(c.privateKey)
		c.privateKey = nil

		c.mu.Unlock()

		if pool != nil {
			_ = pool.Close()
		}
	})

	return nil
}

// StartPool creates the client session pool and, when configured,
// pre-warms the minimum number of authenticated sessions.
//
// The returned pool is owned by the Client and is closed by Close.
func (c *Client) StartPool(
	ctx context.Context,
) (*SessionPool, error) {
	if c == nil {
		return nil, errors.New("client is nil")
	}

	if ctx == nil {
		return nil, errors.New("client context cannot be nil")
	}

	c.mu.Lock()

	if c.closed {
		c.mu.Unlock()

		return nil, ErrSessionClosed
	}

	if c.pool != nil {
		pool := c.pool
		c.mu.Unlock()

		return pool, nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	c.runCancel = cancel
	master := append([]byte(nil), c.masterSecret...)

	c.mu.Unlock()
	defer clear(master)

	codec, err := protocol.DeriveCommandCodec(master)
	if err != nil {
		cancel()

		return nil, fmt.Errorf(
			"derive command codec: %w",
			err,
		)
	}

	maxFrame := c.cfg.Protocol.MaxFrameSize

	factory := func(
		fctx context.Context,
	) (*Session, error) {
		return c.dialSession(fctx, codec, maxFrame)
	}

	poolCfg := DefaultSessionPoolConfig()

	if c.cfg.SessionPool.MinSessions > 0 {
		poolCfg.MinWarmSessions = c.cfg.SessionPool.MinSessions
	}

	if c.cfg.SessionPool.MaxSessions > 0 {
		poolCfg.MaxSessions = c.cfg.SessionPool.MaxSessions
	}

	if c.cfg.SessionPool.MaxStreamsPerSession > 0 {
		poolCfg.MaxStreamsPerSession = c.cfg.SessionPool.MaxStreamsPerSession
	}

	pool, err := NewSessionPool(runCtx, factory, poolCfg)
	if err != nil {
		cancel()

		return nil, fmt.Errorf(
			"create session pool: %w",
			err,
		)
	}

	c.mu.Lock()
	c.pool = pool
	c.mu.Unlock()

	if c.cfg.SessionPool.Prewarm {
		if err := pool.Warmup(runCtx); err != nil {
			return nil, fmt.Errorf(
				"warm up session pool: %w",
				err,
			)
		}
	}

	return pool, nil
}

// negotiationSnapshot returns the cached authoritative server
// settings and whether the server is known to require the legacy
// two-step Settings exchange.
func (c *Client) negotiationSnapshot() (*ServerSettings, bool) {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	var cached *ServerSettings
	if c.negoCache != nil {
		settings := *c.negoCache
		cached = &settings
	}

	return cached, c.negoLegacy
}

// recordNegotiation stores the authoritative settings of a
// successful negotiation and clears the legacy-server mark: the
// server demonstrably speaks the current protocol.
func (c *Client) recordNegotiation(settings ServerSettings) {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	stored := settings
	c.negoCache = &stored
	c.negoLegacy = false
}

// recordLegacyServer remembers that the server rejected (or
// could not complete) single-flight Settings negotiation, so
// subsequent dials use the legacy two-step directly. It may only
// be called on evidence gathered by the synchronous negotiation
// path, which waits for the server's reply: a failure during
// that Settings exchange is how a pre-v3 server manifests.
func (c *Client) recordLegacyServer() {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	c.negoLegacy = true
}

// invalidateNegotiationCache drops the cached authoritative
// settings without marking the server legacy. It is used when
// an optimistic session ends before the server's correction
// frame is applied: that proves nothing about the server (a
// short-lived client may simply close first), so the next dial
// falls back to the synchronous single-flight negotiation, which
// can authoritatively tell a current server from a legacy one.
func (c *Client) invalidateNegotiationCache() {
	c.negoMu.Lock()
	defer c.negoMu.Unlock()

	c.negoCache = nil
}

// dialSession performs the complete client-side connection
// procedure: TLS handshake, authentication, Settings negotiation
// and session initialization. It is the SessionFactory used by
// the client pool.
//
// Negotiation strategy (design v3, replacing the v2 two-step):
//
//   - With cached settings from an earlier negotiation, the
//     session is created optimistically: the client advertises
//     its V2 parameters in the first Settings, builds the
//     session from the cached server parameters and returns it
//     immediately, so the pool can pipeline stream SYNs in the
//     same flight. The server's authoritative settings arrive
//     as a correction frame and are applied by the session
//     before any SYNACK can be processed.
//   - Without a cache, the client still advertises V2 in the
//     first Settings but waits for the server's reply
//     (single-flight synchronous). A server that predates this
//     rejects V2 in the initial Settings and drops the
//     connection; that failure is detected here and retried
//     once with the legacy two-step.
//   - A server known to be legacy is dialed with the two-step
//     directly.
func (c *Client) dialSession(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
) (*Session, error) {
	cached, legacy := c.negotiationSnapshot()

	if !legacy && cached != nil && cached.V2 != nil {
		return c.dialSessionOptimistic(ctx, codec, maxFrame, *cached)
	}

	if !legacy {
		sess, rejected, err := c.dialSessionSync(ctx, codec, maxFrame, true)
		if err == nil {
			return sess, nil
		}

		if !rejected {
			return nil, err
		}

		// The server predates single-flight negotiation.
		c.recordLegacyServer()
	}

	return c.dialSessionSyncLegacy(ctx, codec, maxFrame)
}

// dialSessionSyncLegacy is the pre-v3 two-step negotiation, kept
// verbatim for servers that reject V2 parameters in the initial
// Settings.
func (c *Client) dialSessionSyncLegacy(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
) (*Session, error) {
	sess, _, err := c.dialSessionSync(ctx, codec, maxFrame, false)
	return sess, err
}

// connectAuthenticated dials the server and completes TLS and
// lantls authentication, returning the connection with the
// negotiation deadline still armed. The caller owns the
// connection and must clear the deadline before handing it to a
// session.
func (c *Client) connectAuthenticated(
	ctx context.Context,
	codec *protocol.CommandCodec,
) (transport.ClientConnection, func() bool, error) {
	dialTimeout := time.Duration(
		c.cfg.Network.DialTimeoutSeconds,
	) * time.Second

	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	conn, err := c.dialer.Dial(
		ctx,
		c.cfg.Server,
		c.tlsConfig,
		dialTimeout,
		c.cfg.TLS.Fingerprint,
		c.dialFunc,
	)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"dial server: %w",
			err,
		)
	}

	// Keep authentication + Settings bounded and cancelable.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })

	timeout := time.Duration(c.cfg.Network.HandshakeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		stop()
		return nil, nil, err
	}
	if err := c.authenticateTLS(conn); err != nil {
		conn.Close()
		stop()

		return nil, nil, err
	}

	return conn, stop, nil
}

// finishDial clears the negotiation deadline and checks for
// cancellation, mirroring the pre-v3 dial sequence.
func finishDial(
	ctx context.Context,
	conn transport.ClientConnection,
	stop func() bool,
) error {
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return err
	}
	if !stop() && ctx.Err() != nil {
		_ = conn.Close()
		return ctx.Err()
	}
	return nil
}

// dialSessionSync negotiates synchronously: it writes the first
// Settings (carrying the client's V2 parameters when singleFlight
// is set, without them otherwise) and waits for the server's
// reply before creating the session.
//
// The rejected result reports whether the failure happened
// during the Settings exchange itself, which is how a pre-v3
// server manifests (it drops the connection instead of
// replying); dial and authentication failures are not rejections.
func (c *Client) dialSessionSync(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
	singleFlight bool,
) (sess *Session, rejected bool, err error) {
	conn, stop, err := c.connectAuthenticated(ctx, codec)
	if err != nil {
		return nil, false, err
	}

	local := advertiseV2(c.cfg.Protocol, c.cfg.Padding)

	first := ClientSettings{
		ClientName: "lantls-client",
		MaxVersion: CurrentProtocolVersion,
	}
	if singleFlight {
		first.V2 = local
	}

	settingsFrame, err := NewClientSettingsFrame(first)
	if err != nil {
		conn.Close()
		stop()

		return nil, false, fmt.Errorf(
			"build client settings: %w",
			err,
		)
	}

	if err := codec.WriteFrame(conn, settingsFrame, maxFrame); err != nil {
		conn.Close()
		stop()

		return nil, true, fmt.Errorf(
			"write client settings: %w",
			err,
		)
	}

	response, err := codec.ReadFrame(conn, maxFrame)
	if err != nil {
		conn.Close()
		stop()

		return nil, true, fmt.Errorf(
			"read server settings: %w",
			err,
		)
	}

	serverSettings, err := ParseServerSettingsFrame(response)
	if err != nil {
		conn.Close()
		stop()

		return nil, true, fmt.Errorf(
			"parse server settings: %w",
			err,
		)
	}

	if !singleFlight {
		// Legacy two-step: the server's reply carried its V2
		// parameters; confirm ours in a second Settings before
		// the session starts.
		if serverSettings.V2 != nil {
			ack, err := NewClientSettingsFrame(ClientSettings{ClientName: "lantls-client", MaxVersion: CurrentProtocolVersion, V2: local})
			if err != nil {
				_ = conn.Close()
				stop()
				return nil, false, err
			}
			if err := codec.WriteFrame(conn, ack, min(maxFrame, serverSettings.V2.MaxFrameSize)); err != nil {
				_ = conn.Close()
				stop()
				return nil, false, fmt.Errorf("write v2 client settings: %w", err)
			}
			maxFrame = min(maxFrame, serverSettings.V2.MaxFrameSize)
		} else {
			local = nil
		}
	} else if serverSettings.V2 != nil {
		maxFrame = min(maxFrame, serverSettings.V2.MaxFrameSize)
	} else {
		// The server ignored the V2 advertisement entirely;
		// run this session as a v1 session, as a pre-v3 client
		// would have.
		local = nil
	}

	if serverSettings.V2 == nil && c.cfg.Protocol.MinVersion >= 2 {
		_ = conn.Close()
		stop()
		return nil, false, ErrUnsupportedProtocolVersion
	}

	if err := finishDial(ctx, conn, stop); err != nil {
		return nil, false, err
	}

	options := makeSessionOptions(c.cfg.Protocol, c.cfg.Padding, c.cfg.RelayBufferSize, local, serverSettings.V2)

	lifetime := time.Duration(
		protocol.DefaultMaxLifetimeSeconds,
	) * time.Second

	sess, err = newConfiguredSession(conn, codec, maxFrame, int(serverSettings.MaxStreams),
		lifetime, int(serverSettings.ReuseLimit), options)
	if err != nil {
		conn.Close()

		return nil, false, fmt.Errorf(
			"create session: %w",
			err,
		)
	}

	c.recordNegotiation(serverSettings)

	attachSessionControllersWithScheme(sess, c.paddingScheme)
	sess.launch()

	return sess, false, nil
}

// dialSessionOptimistic creates a session from the cached server
// settings without waiting for the server's reply: the first
// Settings carries the client's V2 parameters, the session is
// built from the cache and returned immediately so the pool can
// pipeline stream SYNs in the same flight. The server's
// authoritative settings arrive as a CmdServerSettings frame and
// are applied by the session's correction path (see
// Session.applyServerSettings) before any SYNACK is processed.
//
// If the session dies before the correction arrives, the cached
// settings are dropped (see watchOptimisticSession): the next
// dial then negotiates synchronously, which can authoritatively
// detect a server that predates single-flight negotiation. The
// early close alone is not evidence of that — a short-lived
// client may simply close first (Fix B).
func (c *Client) dialSessionOptimistic(
	ctx context.Context,
	codec *protocol.CommandCodec,
	maxFrame int,
	cached ServerSettings,
) (*Session, error) {
	conn, stop, err := c.connectAuthenticated(ctx, codec)
	if err != nil {
		return nil, err
	}

	local := advertiseV2(c.cfg.Protocol, c.cfg.Padding)

	settingsFrame, err := NewClientSettingsFrame(ClientSettings{
		ClientName: "lantls-client",
		MaxVersion: CurrentProtocolVersion,
		V2:         local,
	})
	if err != nil {
		conn.Close()
		stop()

		return nil, fmt.Errorf(
			"build client settings: %w",
			err,
		)
	}

	if err := codec.WriteFrame(conn, settingsFrame, maxFrame); err != nil {
		conn.Close()
		stop()

		return nil, fmt.Errorf(
			"write client settings: %w",
			err,
		)
	}

	if err := finishDial(ctx, conn, stop); err != nil {
		return nil, err
	}

	options := makeSessionOptions(c.cfg.Protocol, c.cfg.Padding, c.cfg.RelayBufferSize, local, cached.V2)

	lifetime := time.Duration(
		protocol.DefaultMaxLifetimeSeconds,
	) * time.Second

	sess, err := newConfiguredSession(conn, codec, min(maxFrame, cached.V2.MaxFrameSize), int(cached.MaxStreams),
		lifetime, int(cached.ReuseLimit), options)
	if err != nil {
		conn.Close()

		return nil, fmt.Errorf(
			"create session: %w",
			err,
		)
	}

	sess.settingsConfirm = make(chan struct{})
	sess.onServerSettings = func(settings ServerSettings) {
		c.recordNegotiation(settings)
	}

	attachSessionControllersWithScheme(sess, c.paddingScheme)
	sess.launch()

	go c.watchOptimisticSession(sess)

	return sess, nil
}

// watchOptimisticSession observes an optimistic session until
// the server's correction frame is applied or the session ends.
//
// If the session ends first, the cached settings are dropped so
// the next dial negotiates synchronously. The server is NOT
// marked legacy: an early close is not evidence that the server
// rejected single-flight negotiation — a short-lived client (a
// benchmark, a quick probe) may close before the correction is
// processed even against a current server, and marking it
// legacy sent the next dial through the two-step detour only
// for that success to clear the mark again (fast/slow
// alternation, Fix B). Only the synchronous path, which waits
// for the server's reply, may record the legacy mark.
func (c *Client) watchOptimisticSession(sess *Session) {
	select {
	case <-sess.settingsConfirm:
	case <-sess.Done():
		// The correction may have landed in the same instant
		// the session ended; keep the fresh cache in that case.
		select {
		case <-sess.settingsConfirm:
		default:
			c.invalidateNegotiationCache()
		}
	}
}
