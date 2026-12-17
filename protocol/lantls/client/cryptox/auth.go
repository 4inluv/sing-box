package cryptox

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	AuthTimestampSize = 8
	AuthNonceSize     = 16
	AuthSignatureSize = ed25519.SignatureSize
	ExporterSize      = 32

	AuthBlockSize = 2 +
		1 +
		1 +
		AuthTimestampSize +
		AuthNonceSize +
		AuthSignatureSize

	DefaultAuthWindow = 60 * time.Second
)

var (
	ErrInvalidAuthBlock = errors.New("invalid authentication block")
	ErrInvalidSignature = errors.New("invalid authentication signature")
	ErrExpiredTimestamp = errors.New("authentication timestamp expired")
	ErrInvalidExporter  = errors.New("invalid TLS exporter")
	ErrInvalidDeviceID  = errors.New("invalid device ID")
)

// AuthBlock represents a device authentication request.
//
// Wire layout:
//
//   2 bytes     Magic
//   1 byte      Version
//   1 byte      Device ID
//   8 bytes     Unix timestamp
//   16 bytes Nonce
//   64 bytes Ed25519 signature
//
// Total: 92 bytes.

type AuthBlock struct {
	Magic     [2]byte
	Version   byte
	DeviceID  byte
	Timestamp int64
	Nonce     [AuthNonceSize]byte
	Signature [AuthSignatureSize]byte
}

// SigningMessage constructs the exact message covered by the
// Ed25519 signature.
//
// Message:
//
//	magic || timestamp || nonce || tls_exporter || version
//
// The deployment wire magic is bound into the signature so a
// block issued for one deployment cannot be replayed against
// another, and tampering with the magic invalidates the
// signature (design v0.5 P1).
//
// Timestamp is encoded as unsigned 64-bit big-endian Unix seconds.
func SigningMessage(
	magic [2]byte,
	timestamp int64,
	nonce [AuthNonceSize]byte,
	exporter []byte,
	version byte,
) ([]byte, error) {
	if timestamp < 0 {
		return nil, errors.New("negative authentication timestamp")
	}

	if len(exporter) != ExporterSize {
		return nil, ErrInvalidExporter
	}

	message := make(
		[]byte,
		2+
			AuthTimestampSize+
			AuthNonceSize+
			ExporterSize+
			1,
	)

	copy(message[:2], magic[:])

	binary.BigEndian.PutUint64(
		message[2:2+AuthTimestampSize],
		uint64(timestamp),
	)

	offset := 2 + AuthTimestampSize

	copy(
		message[offset:offset+AuthNonceSize],
		nonce[:],
	)

	offset += AuthNonceSize

	copy(
		message[offset:offset+ExporterSize],
		exporter,
	)

	offset += ExporterSize

	message[offset] = version

	return message, nil
}

// NewAuthBlock creates a signed authentication block.
//
// The exporter must come from the established TLS connection:
//
// tls.ConnectionState.ExportKeyingMaterial(...)
//
// A new cryptographically secure nonce is generated for every
// authentication attempt.
func NewAuthBlock(

	deviceID byte,
	privateKey ed25519.PrivateKey,
	exporter []byte,
	now time.Time,
	magic [2]byte,
) (*AuthBlock, error) {
	if deviceID > 15 {
		return nil, ErrInvalidDeviceID
	}

	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}

	if len(exporter) != ExporterSize {
		return nil, ErrInvalidExporter
	}

	timestamp := now.Unix()

	if timestamp < 0 {
		return nil, errors.New("invalid system time")
	}

	block := &AuthBlock{
		Magic:     magic,
		Version:   ProtocolVersion,
		DeviceID:  deviceID,
		Timestamp: timestamp,
	}

	if _, err := rand.Read(block.Nonce[:]); err != nil {
		return nil, fmt.Errorf(
			"generate authentication nonce: %w",
			err,
		)
	}

	message, err := SigningMessage(
		block.Magic,
		block.Timestamp,
		block.Nonce,
		exporter,
		block.Version,
	)
	if err != nil {
		return nil, err
	}

	signature := ed25519.Sign(
		privateKey,
		message,
	)

	copy(block.Signature[:], signature)

	clear(message)
	clear(signature)

	return block, nil
}

// MarshalBinary serializes an authentication block.
func (b *AuthBlock) MarshalBinary() ([]byte, error) {
	if b == nil {
		return nil, ErrInvalidAuthBlock
	}

	if err := ValidateProtocolVersion(b.Version); err != nil {
		return nil, err
	}

	if b.DeviceID > 15 {
		return nil, ErrInvalidDeviceID
	}

	if b.Timestamp < 0 {
		return nil, errors.New("invalid authentication timestamp")
	}

	data := make([]byte, AuthBlockSize)

	offset := 0

	copy(data[offset:offset+2], b.Magic[:])
	offset += 2

	data[offset] = b.Version
	offset++

	data[offset] = b.DeviceID
	offset++

	binary.BigEndian.PutUint64(
		data[offset:offset+AuthTimestampSize],
		uint64(b.Timestamp),
	)
	offset += AuthTimestampSize

	copy(
		data[offset:offset+AuthNonceSize],
		b.Nonce[:],
	)
	offset += AuthNonceSize

	copy(
		data[offset:offset+AuthSignatureSize],
		b.Signature[:],
	)

	return data, nil
}

// ParseAuthBlock parses a serialized authentication block.
//
// It rejects both truncated and oversized inputs.
func ParseAuthBlock(data []byte, expectedMagic [2]byte) (*AuthBlock, error) {
	if len(data) != AuthBlockSize {
		return nil, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			ErrInvalidAuthBlock,
			AuthBlockSize,
			len(data),
		)
	}

	if err := ValidateWireMagic(data[:2], expectedMagic); err != nil {
		return nil, err
	}

	version := data[2]

	if err := ValidateProtocolVersion(version); err != nil {
		return nil, err
	}

	deviceID := data[3]

	if deviceID > 15 {
		return nil, ErrInvalidDeviceID
	}

	timestamp := binary.BigEndian.Uint64(
		data[4:12],
	)

	if timestamp > uint64(^uint64(0)>>1) {
		return nil, errors.New("authentication timestamp overflow")
	}

	block := &AuthBlock{
		Version:   version,
		DeviceID:  deviceID,
		Timestamp: int64(timestamp),
	}

	copy(block.Magic[:], data[:2])

	copy(
		block.Nonce[:],
		data[12:28],
	)

	copy(
		block.Signature[:],
		data[28:92],
	)

	return block, nil
}

// VerifyAuthBlock verifies the Ed25519 authentication signature
// and timestamp validity.
//
// Replay protection is intentionally handled separately by
// the nonce cache.
func VerifyAuthBlock(
	block *AuthBlock,
	publicKey ed25519.PublicKey,
	exporter []byte,
	now time.Time,
	window time.Duration,
) error {
	if block == nil {

		return ErrInvalidAuthBlock
	}

	if len(publicKey) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}

	if len(exporter) != ExporterSize {
		return ErrInvalidExporter
	}

	if window <= 0 {
		return errors.New("authentication window must be positive")
	}

	if err := ValidateProtocolVersion(block.Version); err != nil {
		return err
	}

	if block.DeviceID > 15 {
		return ErrInvalidDeviceID
	}

	if block.Timestamp < 0 {
		return ErrExpiredTimestamp
	}

	nowUnix := now.Unix()

	if nowUnix < 0 {
		return errors.New("invalid system time")
	}

	// Avoid signed integer overflow when comparing timestamps.
	delta := nowUnix - block.Timestamp

	if delta < 0 {
		delta = -delta
	}

	if time.Duration(delta)*time.Second > window {
		return ErrExpiredTimestamp
	}

	message, err := SigningMessage(
		block.Magic,
		block.Timestamp,
		block.Nonce,
		exporter,
		block.Version,
	)
	if err != nil {
		return err
	}

	defer clear(message)

	if !ed25519.Verify(
		publicKey,
		message,
		block.Signature[:],
	) {
		return ErrInvalidSignature
	}

	return nil
}
