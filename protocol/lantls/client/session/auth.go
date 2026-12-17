package session

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/cryptox"
	"github.com/sagernet/sing-box/protocol/lantls/client/transport"
)

// authenticateTLS authenticates the client over an established TLS 1.3
// connection using the cryptox authentication block (design v0.4 §3,
// v0.5 S1/P1).
//
// The Ed25519 signature covers magic || timestamp || nonce ||
// tls_exporter || version, binding the block to this exact TLS
// connection and to this deployment. The wire magic is derived
// from the deployment master secret and is never transmitted
// out of band.
func (c *Client) authenticateTLS(conn *tls.Conn) error {
	if c == nil {
		return errors.New("client is nil")
	}

	if conn == nil {
		return errors.New("TLS connection is nil")
	}

	c.mu.Lock()

	if c.closed {
		c.mu.Unlock()
		return ErrSessionClosed
	}

	masterSecret := append([]byte(nil), c.masterSecret...)
	privateKey := append(ed25519.PrivateKey(nil), c.privateKey...)
	deviceID := int(c.cfg.Device.ID)

	c.mu.Unlock()

	defer clear(masterSecret)
	defer clear(privateKey)

	if deviceID < 0 || deviceID > 15 {
		return cryptox.ErrInvalidDeviceID
	}

	exporter, err := transport.Exporter(conn)
	if err != nil {
		return fmt.Errorf("obtain TLS exporter: %w", err)
	}

	defer clear(exporter)

	magic, err := cryptox.DeriveWireMagic(masterSecret)
	if err != nil {
		return fmt.Errorf("derive wire magic: %w", err)
	}

	block, err := cryptox.NewAuthBlock(
		byte(deviceID),
		privateKey,
		exporter,
		time.Now(),
		magic,
	)
	if err != nil {
		return fmt.Errorf("create authentication block: %w", err)
	}

	data, err := block.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal authentication block: %w", err)
	}

	defer clear(data)

	for len(data) > 0 {
		n, err := conn.Write(data)

		if n < 0 || n > len(data) {
			return errors.New("invalid authentication writer result")
		}

		if n > 0 {
			data = data[n:]
		}

		if err != nil {
			return fmt.Errorf("write authentication block: %w", err)
		}

		if n == 0 {
			return io.ErrNoProgress
		}
	}

	return nil
}
