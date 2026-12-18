package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// testServerCert returns a self-signed server certificate for
// localhost and a root pool trusting it.
func testServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	return cert, pool
}

// startEchoTLSServer starts a TLS 1.3 server that echoes one byte
// back; reading the echo is what makes the client process the
// post-handshake session tickets.
func startEchoTLSServer(t *testing.T, cert tls.Certificate) net.Addr {
	t.Helper()

	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()

				buf := make([]byte, 1)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte{1})
				}
			}()
		}
	}()

	return ln.Addr()
}

func testClientConfig(pool *x509.CertPool) *tls.Config {
	return &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}
}

// TestClientDialerResumption verifies TLS session resumption
// (item 3) for every fingerprint mode: the second connection
// through one ClientDialer must resume the first (PSK, 1-RTT, no
// early data), and ALPN must settle on the fallback site's
// protocol.
func TestClientDialerResumption(t *testing.T) {
	cert, pool := testServerCert(t)
	addr := startEchoTLSServer(t, cert)

	for _, fp := range []string{"chrome", "go", ""} {
		t.Run("fingerprint="+fp, func(t *testing.T) {
			dialer := NewClientDialer()
			cfg := testClientConfig(pool)

			var resumes []bool

			for i := 0; i < 2; i++ {
				conn, err := dialer.Dial(context.Background(), addr.String(), cfg, 5*time.Second, fp, nil)
				if err != nil {
					t.Fatalf("dial %d: %v", i, err)
				}

				resumes = append(resumes, conn.DidResume())

				if got := conn.NegotiatedProtocol(); got != "http/1.1" {
					t.Errorf("dial %d: negotiated ALPN %q, want http/1.1", i, got)
				}

				if _, err := conn.Write([]byte{0}); err != nil {
					t.Fatalf("dial %d: write: %v", i, err)
				}

				buf := make([]byte, 1)
				if _, err := io.ReadFull(conn, buf); err != nil {
					t.Fatalf("dial %d: read echo: %v", i, err)
				}

				_ = conn.Close()
			}

			if resumes[0] {
				t.Error("first connection must not resume")
			}

			if !resumes[1] {
				t.Error("second connection did not resume the first session")
			}
		})
	}
}

// recordingProxy forwards TCP to the target while capturing the
// first flight of client bytes (the ClientHello record).
type recordingProxy struct {
	target string
	first  []byte
	done   chan struct{}
}

func startRecordingProxy(t *testing.T, target string) (string, *recordingProxy) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	p := &recordingProxy{target: target, done: make(chan struct{})}

	go func() {
		defer close(p.done)

		client, err := ln.Accept()
		if err != nil {
			return
		}
		defer client.Close()

		server, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer server.Close()

		// Capture the first record (the ClientHello), forward it,
		// then pump both directions.
		header := make([]byte, 5)
		if _, err := io.ReadFull(client, header); err != nil {
			return
		}

		recLen := int(binary.BigEndian.Uint16(header[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(client, body); err != nil {
			return
		}

		p.first = append(append([]byte{}, header...), body...)

		_, _ = server.Write(p.first)

		go func() {
			_, _ = io.Copy(server, client)
		}()
		_, _ = io.Copy(client, server)
	}()

	return ln.Addr().String(), p
}

type parsedClientHello struct {
	cipherSuites []uint16
	extensions   map[uint16][]byte
	extOrder     []uint16
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

func parseClientHello(t *testing.T, record []byte) parsedClientHello {
	t.Helper()

	if len(record) < 5 || record[0] != 22 {
		t.Fatalf("not a handshake record")
	}

	b := record[5:]
	if len(b) < 4 || b[0] != 1 {
		t.Fatalf("not a ClientHello")
	}

	b = b[4:]
	// legacy_version(2) + random(32)
	b = b[34:]

	sidLen := int(b[0])
	b = b[1+sidLen:]

	csLen := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2:]

	out := parsedClientHello{extensions: map[uint16][]byte{}}
	for i := 0; i < csLen; i += 2 {
		out.cipherSuites = append(out.cipherSuites, binary.BigEndian.Uint16(b[i:]))
	}

	b = b[csLen:]
	compLen := int(b[0])
	b = b[1+compLen:]

	extLen := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2 : 2+extLen]

	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		out.extensions[typ] = b[4 : 4+l]
		out.extOrder = append(out.extOrder, typ)
		b = b[4+l:]
	}

	return out
}

func extensionUint16s(data []byte) []uint16 {
	var out []uint16
	for i := 0; i+2 <= len(data); i += 2 {
		out = append(out, binary.BigEndian.Uint16(data[i:]))
	}
	return out
}

func containsUint16(list []uint16, want uint16) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestChromeClientHelloShape captures the actual ClientHello the
// "chrome" path emits and pins the fingerprint properties the
// design depends on: GREASE, the fallback's ALPN, the
// X25519MLKEM768 group in supported_groups AND in key_share (the
// PQ pin), and no pre_shared_key extension on a first connect.
func TestChromeClientHelloShape(t *testing.T) {
	cert, pool := testServerCert(t)
	addr := startEchoTLSServer(t, cert)
	proxyAddr, proxy := startRecordingProxy(t, addr.String())

	dialer := NewClientDialer()
	conn, err := dialer.Dial(context.Background(), proxyAddr, testClientConfig(pool), 5*time.Second, "chrome", nil)
	if err != nil {
		t.Fatalf("dial through proxy: %v", err)
	}
	_ = conn.Close()

	<-proxy.done

	hello := parseClientHello(t, proxy.first)

	// GREASE in cipher suites and in the extension set.
	greaseCipher, greaseExt := false, false
	for _, cs := range hello.cipherSuites {
		if isGREASE(cs) {
			greaseCipher = true
		}
	}
	for _, typ := range hello.extOrder {
		if isGREASE(typ) {
			greaseExt = true
		}
	}
	if !greaseCipher || !greaseExt {
		t.Errorf("GREASE missing: cipher=%v ext=%v", greaseCipher, greaseExt)
	}

	// ALPN must offer exactly what the fallback negotiates.
	alpn, ok := hello.extensions[16]
	if !ok {
		t.Fatal("ALPN extension missing")
	}
	if !containsBytes(alpn, []byte("h2")) || !containsBytes(alpn, []byte("http/1.1")) {
		t.Errorf("ALPN does not offer h2 and http/1.1: %x", alpn)
	}

	// supported_groups: length-prefixed list; must carry the PQ
	// group 0x11ec (X25519MLKEM768).
	groups, ok := hello.extensions[10]
	if !ok || len(groups) < 2 {
		t.Fatal("supported_groups extension missing")
	}
	if !containsUint16(extensionUint16s(groups[2:]), 0x11ec) {
		t.Errorf("supported_groups lacks X25519MLKEM768 (0x11ec): %x", groups)
	}

	// key_share: client_shares list of (group, key_exchange);
	// must carry an actual PQ key share.
	shares, ok := hello.extensions[51]
	if !ok || len(shares) < 2 {
		t.Fatal("key_share extension missing")
	}
	shareList := shares[2:]
	foundPQ := false
	for len(shareList) >= 4 {
		group := binary.BigEndian.Uint16(shareList)
		klen := int(binary.BigEndian.Uint16(shareList[2:]))
		if group == 0x11ec {
			foundPQ = true
		}
		shareList = shareList[4+klen:]
	}
	if !foundPQ {
		t.Error("key_share lacks an X25519MLKEM768 share")
	}

	// SNI present; PSK extension absent on first connect.
	if _, ok := hello.extensions[0]; !ok {
		t.Error("server_name extension missing")
	}
	if _, ok := hello.extensions[41]; ok {
		t.Error("pre_shared_key extension present on first connect; want it concealed until resumption")
	}
}

func containsBytes(b, sub []byte) bool {
	for i := 0; i+len(sub) <= len(b); i++ {
		match := true
		for j := range sub {
			if b[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
