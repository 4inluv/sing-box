package protocol

import (
	"encoding/binary"
	"fmt"
)

// NewWindowUpdate returns newly consumed payload bytes, not an absolute
// window. ID 0 returns session credit; a nonzero ID returns stream credit.
// A zero delta is invalid. The uint32 is encoded in network byte order.
func NewWindowUpdate(streamID uint32, delta uint32) (*Frame, error) {
	if streamID > MaxStreamID {
		return nil, ErrInvalidStreamID
	}
	if delta == 0 {
		return nil, ErrInvalidPayload
	}
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, delta)
	return &Frame{Command: CmdWindowUpdate, StreamID: streamID, Payload: payload}, nil
}

func ParseWindowUpdate(f *Frame) (uint32, error) {
	if f == nil || f.Command != CmdWindowUpdate || f.StreamID > MaxStreamID {
		return 0, ErrInvalidFrame
	}
	if len(f.Payload) != 4 {
		return 0, fmt.Errorf("%w: WINDOW_UPDATE requires 4 bytes", ErrInvalidPayload)
	}
	delta := binary.BigEndian.Uint32(f.Payload)
	if delta == 0 {
		return 0, ErrInvalidPayload
	}
	return delta, nil
}
