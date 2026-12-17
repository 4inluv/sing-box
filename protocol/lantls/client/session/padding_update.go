package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

const (
	MaxPaddingUpdatePayload = 4096
)

var (
	ErrPaddingUpdateInvalid = errors.New(
		"invalid padding scheme update",
	)

	ErrPaddingUpdateVersion = errors.New(
		"padding scheme update version must increase",
	)

	ErrPaddingUpdateCommand = errors.New(
		"invalid padding scheme update command",
	)
)

// PaddingSchemeUpdate represents a dynamic padding configuration.
//
// Version must monotonically increase within a session.
// Scheme contains the v0.4 padding scheme syntax.
type PaddingSchemeUpdate struct {
	Version uint64 `json:"version"`
	Scheme  string `json:"scheme"`
}

// Validate validates the update and its embedded padding scheme.
func (u PaddingSchemeUpdate) Validate() error {
	if u.Version == 0 {
		return fmt.Errorf(
			"%w: version must be positive",
			ErrPaddingUpdateInvalid,
		)
	}

	if len(u.Scheme) == 0 ||
		len(u.Scheme) > 2048 {
		return fmt.Errorf(
			"%w: invalid scheme length",
			ErrPaddingUpdateInvalid,
		)

	}

	if _, err := ParsePaddingScheme(u.Scheme); err != nil {
		return fmt.Errorf(
			"%w: %v",
			ErrPaddingUpdateInvalid,
			err,
		)
	}

	return nil
}

// MarshalPaddingSchemeUpdate serializes an update.
func MarshalPaddingSchemeUpdate(
	update PaddingSchemeUpdate,
) ([]byte, error) {
	if err := update.Validate(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(update)
	if err != nil {
		return nil, fmt.Errorf(
			"marshal padding update: %w",
			err,
		)
	}

	if len(payload) > MaxPaddingUpdatePayload {
		return nil, ErrPaddingUpdateInvalid
	}

	return payload, nil
}

// ParsePaddingSchemeUpdate parses and validates an update.

func ParsePaddingSchemeUpdate(
	payload []byte,
) (PaddingSchemeUpdate, error) {
	var update PaddingSchemeUpdate

	if len(payload) == 0 ||
		len(payload) > MaxPaddingUpdatePayload {
		return update, ErrPaddingUpdateInvalid
	}

	decoder := json.NewDecoder(
		bytes.NewReader(payload),
	)

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&update); err != nil {
		return update, fmt.Errorf(
			"decode padding update: %w",
			err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return update, ErrPaddingUpdateInvalid
	}

	if err := update.Validate(); err != nil {
		return update, err
	}

	return update, nil
}

// NewPaddingSchemeUpdateFrame constructs an UPDATE_PADDING_SCHEME frame.

func NewPaddingSchemeUpdateFrame(
	update PaddingSchemeUpdate,
) (*protocol.Frame, error) {
	payload, err := MarshalPaddingSchemeUpdate(update)
	if err != nil {
		return nil, err
	}

	return &protocol.Frame{
		Command:  protocol.CmdUpdatePaddingScheme,
		StreamID: protocol.ControlStreamID,
		Payload:  payload,
	}, nil
}

// ParsePaddingSchemeUpdateFrame parses an UPDATE_PADDING_SCHEME frame.
func ParsePaddingSchemeUpdateFrame(
	frame *protocol.Frame,
) (PaddingSchemeUpdate, error) {
	var zero PaddingSchemeUpdate

	if frame == nil {
		return zero, ErrPaddingUpdateCommand
	}

	if frame.Command != protocol.CmdUpdatePaddingScheme {
		return zero, ErrPaddingUpdateCommand
	}

	if frame.StreamID != protocol.ControlStreamID {
		return zero, ErrPaddingUpdateCommand
	}

	return ParsePaddingSchemeUpdate(frame.Payload)
}

// PaddingUpdateController manages dynamic padding scheme changes.

// It maintains a monotonic version counter and applies validated
// updates atomically to the associated PaddingState.
type PaddingUpdateController struct {
	mu sync.Mutex

	state *PaddingState

	version uint64
	closed  bool
}

// NewPaddingUpdateController creates a padding update controller.
//
// initialVersion is the version of the currently active scheme.
func NewPaddingUpdateController(
	state *PaddingState,
	initialVersion uint64,
) (*PaddingUpdateController, error) {
	if state == nil {
		return nil, errors.New(
			"padding state cannot be nil",
		)
	}

	if initialVersion == 0 {
		return nil, errors.New(
			"initial padding version must be positive",
		)
	}

	return &PaddingUpdateController{
		state:   state,
		version: initialVersion,
	}, nil
}

// Apply validates and atomically applies a new padding scheme.
//
// The new scheme takes effect from the next application packet.
// Its packet index is reset to zero.
//
// Older versions and duplicate versions are rejected.
func (c *PaddingUpdateController) Apply(
	update PaddingSchemeUpdate,
) error {
	if c == nil {
		return ErrPaddingUpdateInvalid
	}

	// Parse and validate before taking locks.
	newScheme, err := ParsePaddingScheme(update.Scheme)
	if err != nil {
		return fmt.Errorf(
			"parse updated padding scheme: %w",
			err,
		)
	}

	if err := update.Validate(); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return errors.New(
			"padding update controller is closed",
		)
	}

	if update.Version <= c.version {
		return fmt.Errorf(

			"%w: current=%d received=%d",
			ErrPaddingUpdateVersion,
			c.version,
			update.Version,
		)
	}

	// Copy the map so that the active configuration cannot
	// be modified through an external reference.
	packets := make(
		map[uint32]PaddingRange,
		len(newScheme.Packets),
	)

	for index, sizeRange := range newScheme.Packets {
		packets[index] = sizeRange
	}

	// Apply the complete scheme while holding the state lock.
	c.state.mu.Lock()

	c.state.scheme = PaddingScheme{
		Stop:    newScheme.Stop,
		Packets: packets,
	}

	c.state.packetIndex = 0

	c.state.mu.Unlock()

	// Commit the version only after the configuration is applied.
	c.version = update.Version

	return nil
}

// ApplyFrame validates and applies an incoming update frame.

func (c *PaddingUpdateController) ApplyFrame(
	frame *protocol.Frame,
) error {
	update, err := ParsePaddingSchemeUpdateFrame(frame)
	if err != nil {
		return err
	}

	return c.Apply(update)
}

// CurrentVersion returns the currently active configuration version.
func (c *PaddingUpdateController) CurrentVersion() uint64 {
	if c == nil {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.version
}

// CurrentScheme returns a snapshot of the active scheme.
func (c *PaddingUpdateController) CurrentScheme() (
	PaddingScheme,
	error,
) {
	if c == nil {
		return PaddingScheme{}, ErrPaddingUpdateInvalid
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return PaddingScheme{}, errors.New(

			"padding update controller is closed",
		)
	}

	c.state.mu.Lock()
	defer c.state.mu.Unlock()

	packets := make(
		map[uint32]PaddingRange,
		len(c.state.scheme.Packets),
	)

	for index, sizeRange := range c.state.scheme.Packets {
		packets[index] = sizeRange
	}

	return PaddingScheme{
		Stop:    c.state.scheme.Stop,
		Packets: packets,
	}, nil
}

// Close prevents further configuration updates.
func (c *PaddingUpdateController) Close() error {
	if c == nil {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true

	return nil
}

// IsClosed reports whether the controller has been closed.

func (c *PaddingUpdateController) IsClosed() bool {
	if c == nil {
		return true
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.closed
}
