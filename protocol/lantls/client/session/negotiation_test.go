package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/config"
	"github.com/sagernet/sing-box/protocol/lantls/client/cryptox"
	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
	"github.com/sagernet/sing-box/protocol/lantls/client/transport"
)

// --- correction path (unit, net.Pipe) ---

// TestOptimisticCorrectionAppliesServerSettings feeds a session
// created from cached parameters a CmdServerSettings correction
// frame and verifies the authoritative values replace the cached
// ones: session limits outright, flow windows by clamped delta,
// and the confirmation channel closes.
func TestOptimisticCorrectionAppliesServerSettings(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	cached := &V2Settings{StreamWindow: 1000, SessionWindow: 4000, MaxFrameSize: 16384, PaddingMode: "prefix"}
	options := sessionOptions{local: cached, peer: cached}

	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 4, time.Minute, 10, options)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	sess.settingsConfirm = make(chan struct{})
	sess.launch()

	sendLeft := func() int {
		sess.flow.mu.Lock()
		defer sess.flow.mu.Unlock()
		return sess.flow.sendLeft
	}

	if got := sendLeft(); got != 4000 {
		t.Fatalf("initial session sendLeft = %d, want 4000", got)
	}

	authoritative := ServerSettings{
		IdleTimeoutSeconds: 300,
		MaxStreams:         7,
		ReuseLimit:         99,
		V2:                 &V2Settings{StreamWindow: 2500, SessionWindow: 9000, MaxFrameSize: 16384, PaddingMode: "prefix"},
	}

	frame, err := NewServerSettingsFrame(authoritative)
	if err != nil {
		t.Fatalf("build server settings frame: %v", err)
	}

	if err := protocol.WriteFrame(peerEnd, frame, 1<<20); err != nil {
		t.Fatalf("write correction frame: %v", err)
	}

	select {
	case <-sess.settingsConfirm:
	case <-time.After(2 * time.Second):
		t.Fatal("settings confirmation did not arrive")
	}

	if got := sess.peerSettings().StreamWindow; got != 2500 {
		t.Errorf("peer stream window = %d, want 2500", got)
	}

	if got := sendLeft(); got != 9000 {
		t.Errorf("session sendLeft = %d, want 9000 after correction", got)
	}

	sess.mu.Lock()
	maxStreams, reuse := sess.maxStreams, sess.reuseLimit
	sess.mu.Unlock()

	if maxStreams != 7 || reuse != 99 {
		t.Errorf("limits = (%d, %d), want (7, 99)", maxStreams, reuse)
	}

	// A stream created after the correction starts with the
	// authoritative stream window.
	st := newStream(sess, 1)
	if st.sendLeft != 2500 {
		t.Errorf("new stream sendLeft = %d, want 2500", st.sendLeft)
	}
}

// TestServerSettingsIgnoredOnPlainSession verifies the pre-v3
// behaviour is preserved for sessions that are not awaiting a
// correction: a stray CmdServerSettings frame is ignored.
func TestServerSettingsIgnoredOnPlainSession(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	sess, err := NewSession(clientEnd, 1<<20, 4, time.Minute, 10)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	frame, err := NewServerSettingsFrame(ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 3, ReuseLimit: 5})
	if err != nil {
		t.Fatal(err)
	}

	if err := protocol.WriteFrame(peerEnd, frame, 1<<20); err != nil {
		t.Fatal(err)
	}

	// Give the read loop a chance to process it; the session must
	// stay alive and unchanged.
	time.Sleep(100 * time.Millisecond)

	select {
	case <-sess.Done():
		t.Fatal("session closed by a stray server-settings frame")
	default:
	}

	sess.mu.Lock()
	maxStreams := sess.maxStreams
	sess.mu.Unlock()

	if maxStreams != 4 {
		t.Errorf("maxStreams = %d, want unchanged 4", maxStreams)
	}
}

// --- writeLoop burst coalescing (item 5) ---

type countingConn struct {
	net.Conn
	writes atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

// TestWriteLoopCoalescesBursts enqueues a burst of frames and
// verifies they leave in far fewer connection writes than frames
// (one buffered flush per queue drain), and that a lone frame is
// flushed immediately, without any hold-back delay.
func TestWriteLoopCoalescesBursts(t *testing.T) {
	clientRaw, peerEnd := net.Pipe()
	defer peerEnd.Close()

	conn := &countingConn{Conn: clientRaw}

	sess, err := newConfiguredSession(conn, nil, 1<<20, 64, time.Minute, 1000, defaultSessionOptions(1<<20))
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	ctx := context.Background()

	// Enqueue the whole burst before the writer starts, so the
	// writer provably faces a full queue: with coalescing the
	// burst leaves in one buffered flush per drain instead of
	// one write per frame. Control frames are used because the
	// queue deliberately backpressures data frames at two per
	// stream.
	const burst = 48

	for i := 0; i < burst; i++ {
		frame := &protocol.Frame{Command: protocol.CmdHeartRequest, StreamID: protocol.ControlStreamID, Payload: []byte("x")}
		if err := sess.queue.enqueue(ctx, sess.done, nil, frame); err != nil {
			t.Fatalf("enqueue frame %d: %v", i, err)
		}
	}

	sess.launch()

	// Drain the peer side continuously.
	readErr := make(chan error, 1)
	go func() {
		for {
			if _, err := protocol.ReadFrame(peerEnd, 1<<20); err != nil {
				readErr <- err
				return
			}
		}
	}()

	// Wait for the burst to drain.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !sess.queue.hasPending() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	if got := conn.writes.Load(); got >= burst/2 {
		t.Errorf("burst of %d frames took %d connection writes; want coalesced (< %d)", burst, got, burst/2)
	}

	// A lone frame must be flushed promptly: read it back with a
	// tight deadline on a fresh session pair.
	client2, peer2 := net.Pipe()
	defer peer2.Close()

	sess2, err := NewSession(client2, 1<<20, 4, time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()

	frame := &protocol.Frame{Command: protocol.CmdPSH, StreamID: 1, Payload: []byte("y")}
	if err := sess2.sendFrame(ctx, frame); err != nil {
		t.Fatal(err)
	}

	_ = peer2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := protocol.ReadFrame(peer2, 1<<20); err != nil {
		t.Errorf("lone frame not flushed promptly: %v", err)
	}
}

// --- full-stack negotiation interop ---

type negotiationFixture struct {
	serverAddr string
	clientCfg  *config.ClientConfig
	clientTLS  *tls.Config
	cancel     context.CancelFunc
}

func writeTestFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func newNegotiationFixture(t *testing.T) *negotiationFixture {
	t.Helper()

	dir := t.TempDir()

	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}

	encoded, err := cryptox.EncodeMasterSecret(master)
	if err != nil {
		t.Fatal(err)
	}

	masterPath := writeTestFile(t, dir, "master.b64", encoded)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPath := writeTestFile(t, dir, "device_priv.pem",
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))

	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestFile(t, dir, "device_pub.pem",
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	// Self-signed server certificate for localhost.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	certPath := writeTestFile(t, dir, "server.crt", certPEM)

	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeTestFile(t, dir, "server.key",
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}))

	protocolCfg := config.ProtocolConfig{
		InitialStreamWindow:   262144,
		InitialSessionWindow:  4194304,
		DataFrameSize:         16384,
		MultiStreamFrameSize:  8192,
		SingleStreamFrameSize: 65536,
		MinVersion:            1,
		MaxFrameSize:          1048576,
		MaxStreamsPerSession:  64,
		MaxSessions:           128,
		MaxBufferPerStream:    1048576,
		MaxBufferPerSession:   16777216,
	}
	paddingCfg := config.PaddingConfig{Mode: "sustained", ChaffSize: 64, IdleMinSeconds: 8, IdleMaxSeconds: 20, MaxOverheadPercent: 25}
	networkCfg := config.NetworkConfig{DialTimeoutSeconds: 5, HandshakeTimeoutSeconds: 5, TCPKeepaliveSeconds: 60}

	serverCfg := &config.ServerConfig{
		DeploymentID:     "test",
		RelayBufferSize:  262144,
		Padding:          paddingCfg,
		MasterSecretFile: masterPath,
		Devices: []config.DeviceConfig{
			{ID: 1, Name: "pc", Enabled: true, PublicKeyFile: pubPath},
		},
		Protocol: protocolCfg,
		Session: config.SessionConfig{
			IdleTimeoutSeconds:  300,
			MaxLifetimeSeconds:  21600,
			ReuseLimit:          512,
			HeartbeatMinSeconds: 30,
			HeartbeatMaxSeconds: 90,
		},
		Network: networkCfg,
		TLS: config.TLSConfig{
			CertFile:   certPath,
			KeyFile:    keyPath,
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
	}

	serverTLS, err := transport.NewServerTLSConfig(serverCfg.TLS)
	if err != nil {
		t.Fatalf("server TLS: %v", err)
	}

	srv, err := NewServer(serverCfg, serverTLS)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	// The SYNACK is sent when the handler returns, so the echo
	// loop runs in its own goroutine (the production handler
	// likewise only starts the copying before returning).
	srv.SetStreamHandler(func(ctx context.Context, stream *Stream, _ protocol.Address) error {
		go func() {
			defer stream.Close()

			buf := make([]byte, 4096)
			for {
				n, err := stream.Read(buf)
				if n > 0 {
					if _, werr := stream.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()

		return nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()

	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})

	clientCfg := &config.ClientConfig{
		DeploymentID:     "test",
		RelayBufferSize:  262144,
		Padding:          paddingCfg,
		Protocol:         protocolCfg,
		Server:           ln.Addr().String(),
		MasterSecretFile: masterPath,
		Network:          networkCfg,
		TLS: config.TLSConfig{
			Enabled:    true,
			ServerName: "localhost",
			RootCAFile: certPath,
			MinVersion: "1.3",
			MaxVersion: "1.3",
		},
	}
	clientCfg.Device.ID = 1
	clientCfg.Device.PrivateKeyFile = privPath
	clientCfg.SessionPool = config.SessionPoolConfig{MinSessions: 1, MaxSessions: 2, MaxStreamsPerSession: 64, Prewarm: true}

	clientTLS, err := transport.NewClientTLSConfig(clientCfg.TLS)
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}

	return &negotiationFixture{
		serverAddr: ln.Addr().String(),
		clientCfg:  clientCfg,
		clientTLS:  clientTLS,
		cancel:     cancel,
	}
}

func echoRoundTrip(t *testing.T, pool *SessionPool) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stream, err := pool.OpenStream(ctx, protocol.Address{Host: "example.com", Port: 443})
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()

	msg := []byte("negotiation-echo")
	if _, err := stream.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}

	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

// TestNegotiationFreshClientSingleFlight: a fresh client (no
// cache) negotiates single-flight against a current server and
// ends with the cache populated and no legacy mark.
func TestNegotiationFreshClientSingleFlight(t *testing.T) {
	fx := newNegotiationFixture(t)

	client, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := client.StartPool(ctx)
	if err != nil {
		t.Fatalf("start pool: %v", err)
	}

	echoRoundTrip(t, pool)

	cached, legacy := client.negotiationSnapshot()
	if cached == nil || cached.V2 == nil {
		t.Fatal("negotiation cache not populated after first dial")
	}
	if legacy {
		t.Fatal("client marked server legacy after a successful single-flight dial")
	}
}

// TestNegotiationOptimisticRedial: a client seeded with cached
// settings dials optimistically; the pooled session must be
// confirmed by the server's correction and carry the
// authoritative parameters, and data must flow.
func TestNegotiationOptimisticRedial(t *testing.T) {
	fx := newNegotiationFixture(t)

	// First client populates a cache.
	first, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool1, err := first.StartPool(ctx)
	if err != nil {
		t.Fatalf("first pool: %v", err)
	}

	echoRoundTrip(t, pool1)

	cached, _ := first.negotiationSnapshot()
	if cached == nil {
		t.Fatal("first client has no cache to seed from")
	}
	_ = first.Close()

	// Second client, seeded with the cache, dials optimistically.
	second, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	second.recordNegotiation(*cached)

	pool2, err := second.StartPool(ctx)
	if err != nil {
		t.Fatalf("second pool: %v", err)
	}

	// Find the pooled session and require its correction to land.
	var sess *Session
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess == nil {
		pool2.mu.Lock()
		for _, entry := range pool2.entries {
			sess = entry.session
		}
		pool2.mu.Unlock()
		if sess == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}

	if sess == nil {
		t.Fatal("no pooled session found")
	}

	if sess.settingsConfirm == nil {
		t.Fatal("pooled session was not created optimistically (no confirmation channel)")
	}

	select {
	case <-sess.settingsConfirm:
	case <-time.After(3 * time.Second):
		t.Fatal("server correction did not confirm the optimistic session")
	}

	if got := sess.peerSettings().StreamWindow; got != cached.V2.StreamWindow {
		t.Errorf("peer stream window = %d, want server-advertised %d", got, cached.V2.StreamWindow)
	}

	echoRoundTrip(t, pool2)
}

// TestOptimisticShortSessionDoesNotMarkLegacy is the regression
// test for Fix B: a short-lived optimistic session that is
// closed before the server's correction frame is processed
// (exactly what a benchmark client does) must not mark the
// server as legacy. The server here is current; the only thing
// that happened is the client closed early, which proves nothing
// about the server. Before the fix, the optimistic watcher
// recorded a legacy mark in this situation, so the next dial
// detoured through the legacy two-step and the mark was cleared
// again by its success (fast/slow alternation).
func TestOptimisticShortSessionDoesNotMarkLegacy(t *testing.T) {
	fx := newNegotiationFixture(t)

	// Populate a negotiation cache from a first client.
	first, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool1, err := first.StartPool(ctx)
	if err != nil {
		t.Fatalf("first pool: %v", err)
	}

	echoRoundTrip(t, pool1)

	cached, _ := first.negotiationSnapshot()
	if cached == nil || cached.V2 == nil {
		t.Fatal("first client has no cache to seed from")
	}

	// Copy the master secret before Close clears it.
	masterCopy := append([]byte(nil), first.masterSecret...)
	_ = first.Close()

	codec, err := protocol.DeriveCommandCodec(masterCopy)
	if err != nil {
		t.Fatal(err)
	}

	maxFrame := fx.clientCfg.Protocol.MaxFrameSize

	// Repeat the bench pattern several times: dial optimistically
	// and close the session immediately, before the correction
	// can be applied. Every repetition is an independent client
	// seeded with the same cache.
	for i := 0; i < 8; i++ {
		client, err := NewClient(fx.clientCfg, fx.clientTLS)
		if err != nil {
			t.Fatal(err)
		}

		client.recordNegotiation(*cached)

		sess, err := client.dialSession(ctx, codec, maxFrame)
		if err != nil {
			client.Close()
			t.Fatalf("cycle %d: optimistic dial: %v", i, err)
		}

		if sess.settingsConfirm == nil {
			client.Close()
			t.Fatalf("cycle %d: session was not created optimistically", i)
		}

		// The bench pattern: close at once, without waiting for
		// the server's correction.
		_ = sess.Close()

		// Give the watcher goroutine time to act on the close,
		// then check the negotiation state.
		time.Sleep(300 * time.Millisecond)

		_, legacy := client.negotiationSnapshot()
		client.Close()

		if legacy {
			t.Fatalf("cycle %d: short-lived optimistic session marked the current server as legacy", i)
		}
	}
}

// TestOptimisticWatcherDropsCacheWithoutLegacyMark drives the
// optimistic-session watcher directly: a session that ends
// before its correction arrives must cost the client its cached
// settings (so the next dial negotiates synchronously) but must
// not produce a legacy mark.
func TestOptimisticWatcherDropsCacheWithoutLegacyMark(t *testing.T) {
	client := &Client{}
	client.recordNegotiation(ServerSettings{
		MaxStreams: 4,
		ReuseLimit: 10,
		V2:         &V2Settings{StreamWindow: 1000, SessionWindow: 4000, MaxFrameSize: 16384, PaddingMode: "prefix"},
	})

	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	cached := &V2Settings{StreamWindow: 1000, SessionWindow: 4000, MaxFrameSize: 16384, PaddingMode: "prefix"}
	options := sessionOptions{local: cached, peer: cached}

	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 4, time.Minute, 10, options)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	sess.settingsConfirm = make(chan struct{})
	sess.launch()

	go client.watchOptimisticSession(sess)

	// End the session without any correction arriving.
	_ = sess.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cachedNow, legacy := client.negotiationSnapshot()
		if legacy {
			t.Fatal("watcher marked the server legacy on an unconfirmed session end")
		}
		if cachedNow == nil {
			return // cache dropped, no legacy mark: correct
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("watcher did not drop the cached settings after the unconfirmed session ended")
}

// TestNegotiationForcedLegacy: a client that believes the server
// is legacy uses the two-step exchange; it still works against a
// current server, and the success clears the legacy mark.
func TestNegotiationForcedLegacy(t *testing.T) {
	fx := newNegotiationFixture(t)

	client, err := NewClient(fx.clientCfg, fx.clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	client.recordLegacyServer()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := client.StartPool(ctx)
	if err != nil {
		t.Fatalf("start pool: %v", err)
	}

	echoRoundTrip(t, pool)

	if _, legacy := client.negotiationSnapshot(); legacy {
		t.Fatal("legacy mark not cleared after a successful two-step negotiation")
	}
}
