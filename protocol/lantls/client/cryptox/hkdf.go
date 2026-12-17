package cryptox

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	HKDFHashSize = sha256.Size
	HKDFMaxSize  = 255 * HKDFHashSize
)

var (
	ErrEmptySecret = errors.New("HKDF secret cannot be empty")
	ErrInvalidSize = errors.New("invalid HKDF output size")
)

// DeriveKey derives a cryptographic key using HKDF-SHA256.
//

// Parameters:
//   - secret: input keying material.
//   - salt: optional salt.
//   - info: domain separation context.
//   - length: requested output length.
//
// The maximum output length is 255 * SHA256.Size,
// as specified by RFC 5869.
func DeriveKey(
	secret []byte,
	salt []byte,
	info []byte,
	length int,
) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}

	if length <= 0 || length > HKDFMaxSize {
		return nil, fmt.Errorf(
			"%w: requested=%d maximum=%d",
			ErrInvalidSize,
			length,
			HKDFMaxSize,
		)
	}

	reader := hkdf.New(
		sha256.New,
		secret,
		salt,
		info,
	)

	result := make([]byte, length)

	if _, err := io.ReadFull(reader, result); err != nil {

		clear(result)

		return nil, fmt.Errorf(
			"HKDF-SHA256 derivation failed: %w",
			err,
		)
	}

	return result, nil
}

// DeriveKey32 derives a 32-byte key using HKDF-SHA256.
func DeriveKey32(
	secret []byte,
	salt []byte,
	info []byte,
) ([32]byte, error) {
	var result [32]byte

	key, err := DeriveKey(secret, salt, info, len(result))
	if err != nil {
		return result, err
	}

	copy(result[:], key)
	clear(key)

	return result, nil
}

// DeriveKey64 derives a 64-byte key using HKDF-SHA256.
func DeriveKey64(
	secret []byte,
	salt []byte,
	info []byte,
) ([64]byte, error) {
	var result [64]byte

	key, err := DeriveKey(secret, salt, info, len(result))
	if err != nil {
		return result, err
	}

	copy(result[:], key)
	clear(key)

	return result, nil
}
