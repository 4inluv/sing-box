package protocol

import (
	"errors"
	"fmt"
)

var (
	ErrInvalidFrame       = errors.New("invalid protocol frame")
	ErrInvalidCommand     = errors.New("invalid frame command")
	ErrInvalidStreamID    = errors.New("invalid stream ID")
	ErrFrameTooLarge      = errors.New("frame payload too large")
	ErrInvalidPayload     = errors.New("invalid frame payload")
	ErrUnsupportedCommand = errors.New("unsupported frame command")
)

// Frame represents one multiplexed protocol frame.
type Frame struct {
	Command  Command
	StreamID uint32
	Payload  []byte
}

// Validate checks frame structure and semantic constraints.
//
// maxPayload specifies the maximum permitted payload size.
func (f *Frame) Validate(maxPayload int) error {
	if f == nil {
		return ErrInvalidFrame
	}

	if !f.Command.IsValid() {
		return fmt.Errorf(
			"%w: 0x%02x",
			ErrInvalidCommand,
			byte(f.Command),
		)
	}

	if maxPayload <= 0 {
		return errors.New("maximum payload size must be positive")
	}

	if len(f.Payload) > maxPayload {
		return fmt.Errorf(
			"%w: actual=%d maximum=%d",
			ErrFrameTooLarge,
			len(f.Payload),
			maxPayload,
		)
	}

	// All commands defined in commands.go are valid on the wire,
	// including CmdWaste and CmdUpdatePaddingScheme (the padding
	// scheme is a core part of the design) and CmdWindowUpdate
	// (negotiated in Settings).

	if f.Command == CmdWindowUpdate {
		if f.StreamID > MaxStreamID {
			return ErrInvalidStreamID
		}
	} else if f.Command.RequiresStreamID() {
		if f.StreamID == ControlStreamID ||
			f.StreamID > MaxStreamID {
			return ErrInvalidStreamID
		}
	} else if f.StreamID != ControlStreamID {
		return fmt.Errorf(
			"%w: control frame must use stream ID 0",
			ErrInvalidStreamID,
		)
	}

	switch f.Command {
	case CmdWindowUpdate:
		if _, err := ParseWindowUpdate(f); err != nil {
			return err
		}

	case CmdSYN:

		if len(f.Payload) == 0 {
			return fmt.Errorf(
				"%w: SYN requires destination address",
				ErrInvalidPayload,
			)
		}

	case CmdSYNACK:
		if len(f.Payload) != 1 {
			return fmt.Errorf(
				"%w: SYNACK requires exactly one status byte",
				ErrInvalidPayload,
			)
		}

	case CmdPSH:
		// An empty PSH is a harmless no-op data frame; the codec
		// stays neutral and the session layer never generates one.

	case CmdFIN:
		if len(f.Payload) != 0 {
			return fmt.Errorf(
				"%w: %s must not contain a payload",
				ErrInvalidPayload,
				f.Command,
			)
		}

	case CmdRST:
		// RST may carry an optional short diagnostic payload
		// (for example a status byte); receivers ignore it.

	case CmdUDP:
		if len(f.Payload) == 0 {
			return fmt.Errorf(
				"%w: UDP requires a datagram",
				ErrInvalidPayload,
			)
		}

	case CmdSettings, CmdServerSettings:
		if len(f.Payload) == 0 {
			return fmt.Errorf(
				"%w: settings payload cannot be empty",
				ErrInvalidPayload,
			)
		}

	case CmdHeartRequest, CmdHeartResponse:
		if len(f.Payload) == 0 {
			return fmt.Errorf(
				"%w: heartbeat payload cannot be empty",
				ErrInvalidPayload,
			)
		}
	}

	return nil
}

// Clone returns an independent copy of the frame.
func (f *Frame) Clone() *Frame {
	if f == nil {
		return nil
	}

	clone := &Frame{
		Command:  f.Command,
		StreamID: f.StreamID,
	}

	if len(f.Payload) > 0 {
		clone.Payload = make([]byte, len(f.Payload))
		copy(clone.Payload, f.Payload)

	}

	return clone
}

// IsControlFrame reports whether the frame belongs to session control.
func (f *Frame) IsControlFrame() bool {
	if f == nil {
		return false
	}

	return f.Command.IsControl() || (f.Command == CmdWindowUpdate && f.StreamID == ControlStreamID)
}

// IsDataFrame reports whether the frame carries stream data.
func (f *Frame) IsDataFrame() bool {
	if f == nil {
		return false
	}

	return f.Command == CmdPSH ||
		f.Command == CmdUDP
}

// IsTerminalFrame reports whether the frame terminates a stream.
func (f *Frame) IsTerminalFrame() bool {
	if f == nil {
		return false
	}

	return f.Command == CmdFIN ||
		f.Command == CmdRST
}
