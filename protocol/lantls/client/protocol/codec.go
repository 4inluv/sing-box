package protocol

import (
	"errors"
	"fmt"
	"io"
)

var (
	ErrInvalidMaxPayload = errors.New("invalid maximum payload size")
	ErrUnexpectedEOF     = errors.New("unexpected EOF while reading frame")
)

// WriteFrame serializes and writes one frame.
//
// The caller must serialize concurrent writes to the underlying
// connection. Session-level writer synchronization is responsible
// for preventing frame interleaving.
func writeFrame(
	w io.Writer,
	frame *Frame,
	maxPayload int,
	encode func(Command) byte,
) error {
	if w == nil {
		return errors.New("nil frame writer")
	}

	if frame == nil {
		return ErrInvalidFrame
	}

	if maxPayload <= 0 {
		return ErrInvalidMaxPayload
	}

	if err := frame.Validate(maxPayload); err != nil {
		return fmt.Errorf("validate outgoing frame: %w", err)
	}

	header := make([]byte, 0, MaxFrameHeaderSize)

	// Command: 1 byte.
	header = append(header, encode(frame.Command))

	// Stream ID: unsigned variable-length integer.
	header = AppendUvarint(header, uint64(frame.StreamID))

	// Payload length: unsigned variable-length integer.
	header = AppendUvarint(header, uint64(len(frame.Payload)))

	if len(header) > MaxFrameHeaderSize {
		return errors.New("encoded frame header exceeds maximum size")
	}

	if err := writeFull(w, header); err != nil {
		return fmt.Errorf("write frame header: %w", err)
	}

	if len(frame.Payload) > 0 {
		if err := writeFull(w, frame.Payload); err != nil {
			return fmt.Errorf("write frame payload: %w", err)
		}
	}

	return nil
}

// ReadFrame reads and decodes exactly one frame.
//
// Payload allocation occurs only after the declared length has
// been checked against maxPayload.
func readFrame(
	r io.Reader,
	maxPayload int,
	decode func(byte) (Command, error),
) (*Frame, error) {
	if r == nil {
		return nil, errors.New("nil frame reader")
	}

	if maxPayload <= 0 {

		return nil, ErrInvalidMaxPayload
	}

	// Read command.
	var commandByte [1]byte

	if _, err := io.ReadFull(r, commandByte[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}

		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrUnexpectedEOF
		}

		return nil, fmt.Errorf("read frame command: %w", err)
	}

	command, err := decode(commandByte[0])

	if err != nil {
		return nil, err
	}

	// Read Stream ID.
	streamID, err := ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("read stream ID: %w", err)
	}

	if streamID > uint64(MaxStreamID) {
		return nil, ErrInvalidStreamID
	}

	// Read payload length.
	payloadLength, err := ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("read payload length: %w", err)
	}

	// Check length before converting to int or allocating memory.
	if payloadLength > uint64(maxPayload) {
		return nil, fmt.Errorf(
			"%w: declared=%d maximum=%d",
			ErrFrameTooLarge,
			payloadLength,
			maxPayload,
		)
	}

	if payloadLength > uint64(^uint(0)>>1) {
		return nil, ErrFrameTooLarge
	}

	frame := &Frame{
		Command:  command,
		StreamID: uint32(streamID),
	}

	if payloadLength > 0 {
		frame.Payload = make([]byte, int(payloadLength))

		if _, err := io.ReadFull(r, frame.Payload); err != nil {
			clear(frame.Payload)

			if errors.Is(err, io.EOF) ||
				errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, ErrUnexpectedEOF
			}

			return nil, fmt.Errorf(
				"read frame payload: %w",
				err,
			)
		}
	}

	if err := frame.Validate(maxPayload); err != nil {
		clear(frame.Payload)

		return nil, fmt.Errorf(
			"validate incoming frame: %w",
			err,
		)
	}

	return frame, nil
}

// writeFull writes all bytes or returns an error.
//
// Unlike a single Writer.Write call, this function handles
// writers that perform partial writes.
func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)

		if n < 0 || n > len(data) {
			return errors.New("invalid writer result")
		}

		if n > 0 {
			data = data[n:]
		}

		if err != nil {
			return err

		}

		if n == 0 {
			return io.ErrNoProgress
		}
	}

	return nil
}
