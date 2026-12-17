package cryptox

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// ProtocolVersion is the current protocol version.
	ProtocolVersion byte = 1

	// MasterSecretSize is the required deployment secret size.
	MasterSecretSize = 32

	// MaxMasterSecretFileSize limits the encoded secret file.
	MaxMasterSecretFileSize = 4096
)

const (
	// WireMagicHKDFInfo is the HKDF info string for the wire magic.
	WireMagicHKDFInfo = "lantls-wire-magic"
)

var (
	ErrInvalidMasterSecret = errors.New(
		"invalid deployment master secret",
	)

	ErrMasterSecretTooLarge = errors.New(
		"master secret file exceeds maximum size",
	)
)

// DecodeMasterSecret decodes a Base64-encoded deployment secret.
//
// The decoded secret must contain exactly 32 bytes.
func DecodeMasterSecret(data []byte) ([]byte, error) {
	encoded := strings.TrimSpace(string(data))

	if encoded == "" {
		return nil, fmt.Errorf(
			"%w: empty input",
			ErrInvalidMasterSecret,
		)
	}

	secret, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: invalid base64: %v",
			ErrInvalidMasterSecret,
			err,
		)
	}

	if len(secret) != MasterSecretSize {
		clear(secret)

		return nil, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			ErrInvalidMasterSecret,
			MasterSecretSize,
			len(secret),
		)
	}

	return secret, nil
}

// LoadMasterSecret loads a deployment secret from a Base64 file.
//
// The file must contain exactly one Base64-encoded 32-byte secret,
// optionally followed by whitespace.
func LoadMasterSecret(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf(
			"%w: empty file path",
			ErrInvalidMasterSecret,
		)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf(
			"open master secret file: %w",
			err,
		)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf(
			"stat master secret file: %w",
			err,
		)
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf(

			"%w: input must be a regular file",
			ErrInvalidMasterSecret,
		)
	}

	if info.Size() > MaxMasterSecretFileSize {
		return nil, ErrMasterSecretTooLarge
	}

	data, err := io.ReadAll(
		io.LimitReader(
			file,
			MaxMasterSecretFileSize+1,
		),
	)
	if err != nil {
		return nil, fmt.Errorf(
			"read master secret file: %w",
			err,
		)
	}

	if len(data) > MaxMasterSecretFileSize {
		clear(data)
		return nil, ErrMasterSecretTooLarge
	}

	defer clear(data)

	secret, err := DecodeMasterSecret(data)
	if err != nil {
		return nil, fmt.Errorf(
			"decode master secret: %w",
			err,
		)
	}

	return secret, nil
}

// EncodeMasterSecret encodes a 32-byte secret using standard Base64.
func EncodeMasterSecret(secret []byte) ([]byte, error) {
	if len(secret) != MasterSecretSize {
		return nil, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			ErrInvalidMasterSecret,
			MasterSecretSize,
			len(secret),
		)
	}

	encoded := make(
		[]byte,
		base64.StdEncoding.EncodedLen(len(secret))+1,
	)

	base64.StdEncoding.Encode(encoded[:len(encoded)-1], secret)
	encoded[len(encoded)-1] = '\n'

	return encoded, nil
}

// ValidateProtocolVersion checks whether a protocol version is supported.
func ValidateProtocolVersion(version byte) error {
	if version != ProtocolVersion {
		return fmt.Errorf(
			"unsupported protocol version: %d",
			version,
		)
	}

	return nil
}

// DeriveWireMagic derives the deployment-specific two-byte wire
// magic from the deployment master secret (design v0.5 P1).
//
// The derivation is HKDF-SHA256 with an empty (all-zero) salt,
// info "lantls-wire-magic" and length 2. Both sides derive it locally;
// it is never transmitted out of band.
func DeriveWireMagic(masterSecret []byte) ([2]byte, error) {
	var magic [2]byte

	if len(masterSecret) != MasterSecretSize {
		return magic, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			ErrInvalidMasterSecret,
			MasterSecretSize,
			len(masterSecret),
		)
	}

	derived, err := DeriveKey(
		masterSecret,
		nil,
		[]byte(WireMagicHKDFInfo),
		len(magic),
	)
	if err != nil {
		return magic, fmt.Errorf(
			"derive wire magic: %w",
			err,
		)
	}

	copy(magic[:], derived)
	clear(derived)

	return magic, nil
}

// ValidateWireMagic checks a wire magic against the expected
// deployment-derived value.
func ValidateWireMagic(magic []byte, expected [2]byte) error {
	if len(magic) != len(expected) {
		return fmt.Errorf(
			"invalid wire magic length: %d",
			len(magic),
		)
	}

	if magic[0] != expected[0] ||
		magic[1] != expected[1] {
		return errors.New("invalid wire magic")
	}

	return nil
}
