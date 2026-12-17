package protocol

import (
	"errors"
	"io"
	"math"
)

const (
	MaxVarintSize = 5
	VarintBits    = 32
)

var (
	ErrVarintOverflow = errors.New(
		"varint integer overflow",
	)

	ErrVarintTooLong = errors.New(

		"varint encoding exceeds maximum length",
	)

	ErrNonCanonicalVarint = errors.New(
		"non-canonical varint encoding",
	)

	ErrInvalidVarint = errors.New(
		"invalid varint encoding",
	)
)

// AppendUvarint appends an unsigned integer using LEB128 encoding.
//
// The protocol only uses values representable by uint32:
// stream IDs are limited to 31 bits and frame lengths are bounded.
//
// Callers must validate values before encoding.
func AppendUvarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(
			dst,
			byte(value)|0x80,
		)

		value >>= 7
	}

	return append(dst, byte(value))
}

// ReadUvarint reads an unsigned LEB128 integer.
//
// This protocol implementation deliberately limits encoded integers
// to five bytes, providing a strict uint32 wire representation.
//
// Non-canonical encodings are rejected.

func ReadUvarint(r io.Reader) (uint64, error) {
	if r == nil {
		return 0, errors.New("nil varint reader")
	}

	var (
		value uint64
		count int
	)

	for count < MaxVarintSize {
		var one [1]byte

		n, err := io.ReadFull(r, one[:])
		if err != nil {
			if count == 0 && n == 0 && errors.Is(err, io.EOF) {
				return 0, io.EOF
			}

			return 0, io.ErrUnexpectedEOF
		}

		b := one[0]

		// The fifth byte can only contain four meaningful bits
		// for an unsigned 32-bit integer.
		if count == 4 && b > 0x0f {
			return 0, ErrVarintOverflow
		}

		value |= uint64(b&0x7f) << (7 * count)

		count++

		// The high bit indicates that another byte follows.
		if b&0x80 == 0 {
			if !isCanonicalVarint(value, count) {

				return 0, ErrNonCanonicalVarint
			}

			return value, nil
		}
	}

	return 0, ErrVarintTooLong
}

// isCanonicalVarint checks whether the integer uses its shortest
// possible LEB128 representation.
func isCanonicalVarint(value uint64, encodedLength int) bool {
	if encodedLength < 1 || encodedLength > MaxVarintSize {
		return false
	}

	minimumLength := 1

	for value >= 0x80 {
		value >>= 7
		minimumLength++
	}

	return minimumLength == encodedLength
}

// UvarintSize returns the number of bytes required to encode value.
//
// Values above uint32 are outside the supported protocol range.
func UvarintSize(value uint64) int {
	if value > math.MaxUint32 {
		return 0
	}

	size := 1

	for value >= 0x80 {
		value >>= 7
		size++
	}

	return size
}

// ValidateUvarintValue validates a value before encoding it.
func ValidateUvarintValue(value uint64) error {
	if value > math.MaxUint32 {
		return ErrVarintOverflow
	}

	return nil
}
