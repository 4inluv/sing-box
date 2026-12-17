package session

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

const (
	DefaultPaddingScheme = "stop=8,0=1200-1400,1=800-1200,2=400-900,3=200-600,4=0,5=0,6=0,7=0"

	MaxPaddingStop       = 64
	MaxPaddingSize       = 1 << 20
	MaxPaddingFrameCount = 256
	DefaultPaddingFrame  = 16 << 10
)

var (
	ErrInvalidPaddingScheme = errors.New(
		"invalid padding scheme",
	)

	ErrPaddingTargetExceeded = errors.New(
		"padding target exceeded",
	)

	ErrPaddingFrameLimit = errors.New(
		"padding frame count limit reached",
	)

	ErrPaddingInvalidRange = errors.New(
		"invalid padding size range",
	)
)

// PaddingRange describes the inclusive target size interval
// for one application-layer packet.
type PaddingRange struct {
	Min int
	Max int
}

// PaddingScheme represents a parsed padding scheme.
//
// Example:
//
//	stop=8,0=1200-1400,1=800-1200,2=400-900
//
// Packet indices start at zero.
type PaddingScheme struct {
	Stop    uint32
	Packets map[uint32]PaddingRange
}

// PaddingState tracks the number of application-layer packets
// processed by a session.
type PaddingState struct {
	mu sync.Mutex

	scheme PaddingScheme

	packetIndex uint32
}

// ParsePaddingScheme parses the v0.4 padding scheme syntax.
func ParsePaddingScheme(raw string) (PaddingScheme, error) {
	result := PaddingScheme{
		Packets: make(map[uint32]PaddingRange),
	}

	raw = strings.TrimSpace(raw)

	if raw == "" {
		return result, ErrInvalidPaddingScheme
	}

	parts := strings.Split(raw, ",")

	if len(parts) == 0 || len(parts) > MaxPaddingStop+1 {
		return result, ErrInvalidPaddingScheme
	}

	stopFound := false

	for _, part := range parts {
		part = strings.TrimSpace(part)

		if part == "" {
			return result, ErrInvalidPaddingScheme

		}

		key, value, found := strings.Cut(part, "=")

		if !found {
			return result, fmt.Errorf(
				"%w: missing '=' in %q",
				ErrInvalidPaddingScheme,
				part,
			)
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		if key == "stop" {
			if stopFound {
				return result, fmt.Errorf(
					"%w: duplicate stop declaration",
					ErrInvalidPaddingScheme,
				)
			}

			stop, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return result, fmt.Errorf(
					"%w: invalid stop value",
					ErrInvalidPaddingScheme,
				)
			}

			if stop == 0 || stop > MaxPaddingStop {
				return result, fmt.Errorf(
					"%w: stop must be between 1 and %d",
					ErrInvalidPaddingScheme,
					MaxPaddingStop,
				)

			}

			result.Stop = uint32(stop)
			stopFound = true

			continue
		}

		if !stopFound {
			return result, fmt.Errorf(
				"%w: stop must be declared first",
				ErrInvalidPaddingScheme,
			)
		}

		index, err := strconv.ParseUint(key, 10, 32)
		if err != nil {
			return result, fmt.Errorf(
				"%w: invalid packet index %q",
				ErrInvalidPaddingScheme,
				key,
			)
		}

		if index >= uint64(result.Stop) {
			return result, fmt.Errorf(
				"%w: packet index %d exceeds stop=%d",
				ErrInvalidPaddingScheme,
				index,
				result.Stop,
			)
		}

		if _, exists := result.Packets[uint32(index)]; exists {
			return result, fmt.Errorf(
				"%w: duplicate packet index %d",
				ErrInvalidPaddingScheme,

				index,
			)
		}

		sizeRange, err := parsePaddingRange(value)
		if err != nil {
			return result, fmt.Errorf(
				"packet %d: %w",
				index,
				err,
			)
		}

		result.Packets[uint32(index)] = sizeRange
	}

	if !stopFound {
		return result, fmt.Errorf(
			"%w: missing stop declaration",
			ErrInvalidPaddingScheme,
		)
	}

	return result, nil
}

// parsePaddingRange parses either:
//
//	0
//	1200-1400
func parsePaddingRange(value string) (PaddingRange, error) {
	if value == "0" {
		return PaddingRange{}, nil
	}

	minText, maxText, found := strings.Cut(value, "-")
	if !found {

		return PaddingRange{}, ErrPaddingInvalidRange
	}

	if strings.TrimSpace(minText) != minText ||
		strings.TrimSpace(maxText) != maxText {
		return PaddingRange{}, ErrPaddingInvalidRange
	}

	minValue, err := strconv.ParseUint(minText, 10, 32)
	if err != nil {
		return PaddingRange{}, ErrPaddingInvalidRange
	}

	maxValue, err := strconv.ParseUint(maxText, 10, 32)
	if err != nil {
		return PaddingRange{}, ErrPaddingInvalidRange
	}

	if minValue == 0 ||
		maxValue == 0 ||
		minValue > maxValue ||
		maxValue > MaxPaddingSize {
		return PaddingRange{}, ErrPaddingInvalidRange
	}

	return PaddingRange{
		Min: int(minValue),
		Max: int(maxValue),
	}, nil
}

// Validate validates an already constructed padding scheme.
func (s PaddingScheme) Validate() error {
	if s.Stop == 0 || s.Stop > MaxPaddingStop {
		return ErrInvalidPaddingScheme
	}

	if len(s.Packets) > int(s.Stop) {
		return ErrInvalidPaddingScheme
	}

	for index, sizeRange := range s.Packets {
		if index >= s.Stop {
			return ErrInvalidPaddingScheme
		}

		if sizeRange.Min < 0 ||
			sizeRange.Max < sizeRange.Min ||
			sizeRange.Max > MaxPaddingSize {
			return ErrPaddingInvalidRange
		}

		if sizeRange.Min == 0 && sizeRange.Max != 0 {
			return ErrPaddingInvalidRange
		}
	}

	return nil
}

// DefaultPaddingSchemeConfig parses and returns the default scheme.
func DefaultPaddingSchemeConfig() (PaddingScheme, error) {
	return ParsePaddingScheme(DefaultPaddingScheme)
}

// TargetFor returns the configured target range for a packet.
//
// The second return value is false if the packet is outside
// the shaping window or has no padding configured.
func (s PaddingScheme) TargetFor(
	packetIndex uint32,
) (PaddingRange, bool) {
	if packetIndex >= s.Stop {
		return PaddingRange{}, false

	}

	sizeRange, exists := s.Packets[packetIndex]
	if !exists {
		return PaddingRange{}, false
	}

	if sizeRange.Min == 0 && sizeRange.Max == 0 {
		return PaddingRange{}, false
	}

	return sizeRange, true
}

// SampleTarget randomly samples a target size from the
// configured inclusive interval.
func (s PaddingScheme) SampleTarget(
	packetIndex uint32,
) (int, bool, error) {
	sizeRange, exists := s.TargetFor(packetIndex)
	if !exists {
		return 0, false, nil
	}

	difference := sizeRange.Max - sizeRange.Min

	if difference == 0 {
		return sizeRange.Min, true, nil
	}

	n, err := rand.Int(
		rand.Reader,
		big.NewInt(int64(difference)+1),
	)
	if err != nil {
		return 0, false, fmt.Errorf(
			"sample padding target: %w",

			err,
		)
	}

	return sizeRange.Min + int(n.Int64()), true, nil
}

// NewPaddingState creates a per-session padding state.
func NewPaddingState(
	scheme PaddingScheme,
) (*PaddingState, error) {
	if err := scheme.Validate(); err != nil {
		return nil, err
	}

	packets := make(map[uint32]PaddingRange, len(scheme.Packets))

	for index, sizeRange := range scheme.Packets {
		packets[index] = sizeRange
	}

	return &PaddingState{
		scheme: PaddingScheme{
			Stop:    scheme.Stop,
			Packets: packets,
		},
	}, nil
}

// NewDefaultPaddingState creates a padding state using
// the default protocol scheme.
func NewDefaultPaddingState() (*PaddingState, error) {
	scheme, err := DefaultPaddingSchemeConfig()
	if err != nil {
		return nil, err
	}

	return NewPaddingState(scheme)
}

// NextTarget samples the next packet's target size.
//
// Every call advances the packet counter, including packets
// which do not require padding.
func (p *PaddingState) NextTarget() (
	packetIndex uint32,
	target int,
	enabled bool,
	err error,
) {
	if p == nil {
		return 0, 0, false, errors.New(
			"padding state is nil",
		)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	packetIndex = p.packetIndex

	if p.packetIndex < ^uint32(0) {
		p.packetIndex++
	}

	target, enabled, err = p.scheme.SampleTarget(
		packetIndex,
	)

	return
}

// PacketCount returns the number of application-layer packets
// processed by this padding state.

func (p *PaddingState) PacketCount() uint32 {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.packetIndex
}

// ShapingFinished reports whether the initial shaping window
// has been exhausted.
func (p *PaddingState) ShapingFinished() bool {
	if p == nil {
		return true
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.packetIndex >= p.scheme.Stop
}

// uvarintSize returns the encoded length of an unsigned varint.
func uvarintSize(value uint64) int {
	var buf [binary.MaxVarintLen64]byte

	return binary.PutUvarint(buf[:], value)
}

// FrameWireSize calculates the encoded frame size.
//
// Wire header:
//
//   cmd            1 byte
//   stream_id      varint

// length         varint
// payload        N bytes
func FrameWireSize(
	streamID uint32,
	payloadSize int,
) (int, error) {
	if payloadSize < 0 || payloadSize > MaxPaddingSize {
		return 0, ErrInvalidPaddingScheme
	}

	headerSize := 1 +
		uvarintSize(uint64(streamID)) +
		uvarintSize(uint64(payloadSize))

	return headerSize + payloadSize, nil
}

// BuildWasteFrames generates Waste frames to increase the
// current encoded application-layer size toward the target.
//
// It never exceeds the requested target. If the remaining
// difference cannot be represented exactly by valid frames,
// it leaves the smallest possible remainder unfilled.
//
// maxFramePayload limits each individual Waste frame.
func BuildWasteFrames(
	currentWireSize int,
	targetWireSize int,
	maxFramePayload int,
) ([]*protocol.Frame, int, error) {
	if currentWireSize < 0 ||
		targetWireSize < 0 ||
		targetWireSize > MaxPaddingSize {
		return nil, 0, ErrInvalidPaddingScheme
	}

	if maxFramePayload <= 0 ||

		maxFramePayload > MaxPaddingSize {
		return nil, 0, ErrInvalidPaddingScheme
	}

	if currentWireSize >= targetWireSize {
		if currentWireSize > targetWireSize {
			return nil, 0, ErrPaddingTargetExceeded
		}

		return nil, currentWireSize, nil
	}

	remaining := targetWireSize - currentWireSize

	frames := make(
		[]*protocol.Frame,
		0,
		8,
	)

	actualSize := currentWireSize

	for remaining >= 3 {
		if len(frames) >= MaxPaddingFrameCount {
			return frames, actualSize, ErrPaddingFrameLimit
		}

		payloadSize, frameSize, err := largestWastePayload(
			remaining,
			maxFramePayload,
		)
		if err != nil {
			return frames, actualSize, err
		}

		if frameSize == 0 {
			break

		}

		payload := make([]byte, payloadSize)

		if payloadSize > 0 {
			if _, err := io.ReadFull(
				rand.Reader,
				payload,
			); err != nil {
				clear(payload)

				return frames, actualSize, fmt.Errorf(
					"generate Waste payload: %w",
					err,
				)
			}
		}

		frame := &protocol.Frame{
			Command:  protocol.CmdWaste,
			StreamID: protocol.ControlStreamID,
			Payload:  payload,
		}

		frames = append(frames, frame)

		actualSize += frameSize
		remaining -= frameSize
	}

	return frames, actualSize, nil
}

// largestWastePayload finds the largest payload that can fit
// inside the remaining encoded frame budget.
func largestWastePayload(
	budget int,

	maxPayload int,
) (int, int, error) {
	if budget < 3 {
		return 0, 0, nil
	}

	low := 0
	high := maxPayload

	bestPayload := -1
	bestSize := 0

	for low <= high {
		mid := low + (high-low)/2

		size, err := FrameWireSize(
			protocol.ControlStreamID,
			mid,
		)
		if err != nil {
			return 0, 0, err
		}

		if size <= budget {
			bestPayload = mid
			bestSize = size
			low = mid + 1
		} else {
			high = mid - 1
		}
	}

	if bestPayload < 0 {
		return 0, 0, nil
	}

	return bestPayload, bestSize, nil

}

// PadApplicationPacket creates Waste frames for one packet.
//
// currentWireSize is the encoded size of the actual application
// frame or packet group.
//
// The target is sampled from the next configured packet range.
func (p *PaddingState) PadApplicationPacket(
	currentWireSize int,
	maxFramePayload int,
) (
	frames []*protocol.Frame,
	actualWireSize int,
	packetIndex uint32,
	err error,
) {
	if p == nil {
		return nil, 0, 0, errors.New(
			"padding state is nil",
		)
	}

	packetIndex, target, enabled, err := p.NextTarget()
	if err != nil {
		return nil, 0, packetIndex, err
	}

	if !enabled {
		return nil, currentWireSize, packetIndex, nil
	}

	if currentWireSize > target {
		// An oversized packet cannot be repaired by padding.
		// Fragmentation must be handled by the frame writer.
		return nil, currentWireSize, packetIndex, nil
	}

	frames, actualWireSize, err = BuildWasteFrames(
		currentWireSize,
		target,
		maxFramePayload,
	)

	return frames, actualWireSize, packetIndex, err
}
