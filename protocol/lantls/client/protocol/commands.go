package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	SettingsPayloadSize  = 13
	HeartbeatPayloadSize = 8

	SettingsFlagUDP = 1 << 0

	SYNACKStatusOK       uint8 = 0
	SYNACKStatusFailed   uint8 = 1
	SYNACKStatusRejected uint8 = 2
)

var (
	ErrInvalidSettings  = errors.New("invalid settings payload")
	ErrInvalidHeartbeat = errors.New("invalid heartbeat payload")
	ErrInvalidStatus    = errors.New("invalid SYNACK status")
)

// Settings represents negotiated session capabilities.
type Settings struct {
	Version         byte
	MaxFrameSize    uint32
	MaxStreams      uint16
	MaxDatagramSize uint16
	UDPEnabled      bool
}

// DefaultSettings returns conservative protocol defaults.
func DefaultSettings() Settings {
	return Settings{
		Version:         ProtocolVersion,
		MaxFrameSize:    DefaultMaxFrameSize,
		MaxStreams:      DefaultMaxStreams,
		MaxDatagramSize: 1200,
		UDPEnabled:      true,
	}

}

// Validate validates session settings.
func (s Settings) Validate() error {
	if s.Version != ProtocolVersion {
		return fmt.Errorf(
			"unsupported settings version: %d",
			s.Version,
		)
	}

	if s.MaxFrameSize < 1024 ||
		s.MaxFrameSize > 16<<20 {
		return ErrInvalidSettings
	}

	if s.MaxStreams == 0 {
		return ErrInvalidSettings
	}

	if s.MaxDatagramSize < 512 ||
		s.MaxDatagramSize > 65507 {
		return ErrInvalidSettings
	}

	return nil
}

// MarshalBinary encodes settings into a fixed-size payload.
//
// Layout:
//
//   1 byte     version
//   4 bytes max frame size
//   2 bytes max streams
//   2 bytes max datagram size
//   4 bytes feature flags

func (s Settings) MarshalBinary() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}

	payload := make([]byte, SettingsPayloadSize)

	payload[0] = s.Version

	binary.BigEndian.PutUint32(
		payload[1:5],
		s.MaxFrameSize,
	)

	binary.BigEndian.PutUint16(
		payload[5:7],
		s.MaxStreams,
	)

	binary.BigEndian.PutUint16(
		payload[7:9],
		s.MaxDatagramSize,
	)

	var flags uint32

	if s.UDPEnabled {
		flags |= SettingsFlagUDP
	}

	binary.BigEndian.PutUint32(
		payload[9:13],
		flags,
	)

	return payload, nil
}

// ParseSettings decodes and validates a settings payload.
func ParseSettings(payload []byte) (Settings, error) {
	if len(payload) != SettingsPayloadSize {
		return Settings{}, fmt.Errorf(
			"%w: expected %d bytes, got %d",
			ErrInvalidSettings,
			SettingsPayloadSize,
			len(payload),
		)
	}

	flags := binary.BigEndian.Uint32(payload[9:13])

	if flags & ^uint32(SettingsFlagUDP) != 0 {
		return Settings{}, ErrInvalidSettings
	}

	settings := Settings{
		Version:         payload[0],
		MaxFrameSize:    binary.BigEndian.Uint32(payload[1:5]),
		MaxStreams:      binary.BigEndian.Uint16(payload[5:7]),
		MaxDatagramSize: binary.BigEndian.Uint16(payload[7:9]),
		UDPEnabled:      flags&SettingsFlagUDP != 0,
	}

	if err := settings.Validate(); err != nil {
		return Settings{}, err
	}

	return settings, nil
}

// NewSYN creates a stream-opening frame.
func NewSYN(streamID uint32, destination Address) (*Frame, error) {
	if streamID == ControlStreamID ||
		streamID > MaxStreamID {

		return nil, ErrInvalidStreamID
	}

	payload, err := EncodeAddress(destination)
	if err != nil {
		return nil, err
	}

	return &Frame{
		Command:  CmdSYN,
		StreamID: streamID,
		Payload:  payload,
	}, nil
}

// ParseSYN parses a stream-opening frame.
func ParseSYN(frame *Frame) (Address, error) {
	if frame == nil || frame.Command != CmdSYN {
		return Address{}, ErrInvalidFrame
	}

	if frame.StreamID == ControlStreamID ||
		frame.StreamID > MaxStreamID {
		return Address{}, ErrInvalidStreamID
	}

	return DecodeAddress(frame.Payload)
}

// NewSYNACK creates a stream-opening response.
func NewSYNACK(streamID uint32, status uint8) (*Frame, error) {
	if streamID == ControlStreamID ||
		streamID > MaxStreamID {
		return nil, ErrInvalidStreamID
	}

	if status > SYNACKStatusRejected {

		return nil, ErrInvalidStatus
	}

	return &Frame{
		Command:  CmdSYNACK,
		StreamID: streamID,
		Payload:  []byte{status},
	}, nil
}

// ParseSYNACK extracts the stream-opening result.
func ParseSYNACK(frame *Frame) (uint8, error) {
	if frame == nil ||
		frame.Command != CmdSYNACK ||
		len(frame.Payload) != 1 {
		return 0, ErrInvalidFrame
	}

	status := frame.Payload[0]

	if status > SYNACKStatusRejected {
		return 0, ErrInvalidStatus
	}

	return status, nil
}

// NewPSH creates a data transmission frame.
func NewPSH(streamID uint32, data []byte) (*Frame, error) {
	if streamID == ControlStreamID ||
		streamID > MaxStreamID {
		return nil, ErrInvalidStreamID
	}

	if len(data) == 0 {
		return nil, ErrInvalidPayload
	}

	return &Frame{
		Command:  CmdPSH,
		StreamID: streamID,
		Payload:  append([]byte(nil), data...),
	}, nil
}

// NewFIN creates a stream half-close frame.
func NewFIN(streamID uint32) (*Frame, error) {
	if streamID == ControlStreamID ||
		streamID > MaxStreamID {
		return nil, ErrInvalidStreamID
	}

	return &Frame{
		Command:  CmdFIN,
		StreamID: streamID,
	}, nil
}

// NewRST creates a stream reset frame.
func NewRST(streamID uint32) (*Frame, error) {
	if streamID == ControlStreamID ||
		streamID > MaxStreamID {
		return nil, ErrInvalidStreamID
	}

	return &Frame{
		Command:  CmdRST,
		StreamID: streamID,
	}, nil
}

// NewSettingsFrame creates a SETTINGS frame.
func NewSettingsFrame(settings Settings) (*Frame, error) {
	payload, err := settings.MarshalBinary()

	if err != nil {
		return nil, err
	}

	return &Frame{
		Command: CmdSettings,
		Payload: payload,
	}, nil
}

// NewServerSettingsFrame creates a SERVER_SETTINGS frame.
func NewServerSettingsFrame(settings Settings) (*Frame, error) {
	payload, err := settings.MarshalBinary()
	if err != nil {
		return nil, err
	}

	return &Frame{
		Command: CmdServerSettings,
		Payload: payload,
	}, nil
}

// ParseSettingsFrame extracts negotiated settings.
func ParseSettingsFrame(frame *Frame) (Settings, error) {
	if frame == nil {
		return Settings{}, ErrInvalidFrame
	}

	if frame.Command != CmdSettings &&
		frame.Command != CmdServerSettings {
		return Settings{}, ErrInvalidFrame
	}

	return ParseSettings(frame.Payload)
}

// NewHeartbeatPayload generates a cryptographically random
// heartbeat identifier.
func NewHeartbeatPayload() ([]byte, error) {
	payload := make([]byte, HeartbeatPayloadSize)

	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return nil, fmt.Errorf(
			"generate heartbeat identifier: %w",
			err,
		)
	}

	return payload, nil
}

// NewHeartRequest creates a heartbeat request.
func NewHeartRequest() (*Frame, error) {
	payload, err := NewHeartbeatPayload()
	if err != nil {
		return nil, err
	}

	return &Frame{
		Command: CmdHeartRequest,
		Payload: payload,
	}, nil
}

// NewHeartResponse creates a response containing the
// original heartbeat identifier.
func NewHeartResponse(request *Frame) (*Frame, error) {
	if request == nil ||
		request.Command != CmdHeartRequest ||
		len(request.Payload) != HeartbeatPayloadSize {
		return nil, ErrInvalidHeartbeat
	}

	return &Frame{
		Command: CmdHeartResponse,
		Payload: append([]byte(nil), request.Payload...),
	}, nil
}

// VerifyHeartResponse verifies that the response matches
// the original heartbeat request.
func VerifyHeartResponse(
	request *Frame,
	response *Frame,
) error {
	if request == nil ||
		response == nil {
		return ErrInvalidHeartbeat
	}

	if request.Command != CmdHeartRequest ||
		response.Command != CmdHeartResponse {
		return ErrInvalidHeartbeat
	}

	if len(request.Payload) != HeartbeatPayloadSize ||
		len(response.Payload) != HeartbeatPayloadSize {
		return ErrInvalidHeartbeat
	}

	for i := range request.Payload {
		if request.Payload[i] != response.Payload[i] {
			return ErrInvalidHeartbeat
		}
	}

	return nil
}

// NewUDP creates a UDP datagram frame.

// Each frame represents exactly one complete datagram.
func NewUDP(streamID uint32, datagram []byte) (*Frame, error) {
	if streamID == ControlStreamID ||
		streamID > MaxStreamID {
		return nil, ErrInvalidStreamID
	}

	if len(datagram) == 0 ||
		len(datagram) > 65507 {
		return nil, ErrInvalidPayload
	}

	return &Frame{
		Command:  CmdUDP,
		StreamID: streamID,
		Payload:  append([]byte(nil), datagram...),
	}, nil
}
