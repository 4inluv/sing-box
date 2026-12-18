package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

const (
	DefaultIdleTimeoutSeconds uint32 = 300
	DefaultMaxStreams         uint32 = 64
	DefaultReuseLimit         uint32 = 512

	MaxIdleTimeoutSeconds uint32 = 86400
	MaxNegotiatedStreams  uint32 = 4096
	MaxReuseLimit         uint32 = 1_000_000

	MaxClientNameLength = 64
	MaxSettingsPayload  = 4096

	MinimumProtocolVersion byte = 1
	CurrentProtocolVersion byte = 2
)

var (
	ErrInvalidSettings = errors.New(
		"invalid session settings",
	)

	ErrInvalidClientSettings = errors.New(
		"invalid client settings",
	)

	ErrInvalidServerSettings = errors.New(
		"invalid server settings",
	)

	ErrUnsupportedProtocolVersion = errors.New(
		"unsupported protocol version",
	)

	ErrInvalidSettingsFrame = errors.New(
		"invalid settings frame",
	)
)

// ClientSettings represents the client session declaration.
//
// It is sent using CmdSettings.
type ClientSettings struct {
	ClientName string `json:"client_name"`

	MaxVersion byte `json:"max_version"`

	V2 *V2Settings `json:"v2,omitempty"`
}

// ServerSettings represents negotiated server-side session limits.
//
// It is sent using CmdServerSettings.
type ServerSettings struct {
	IdleTimeoutSeconds uint32 `json:"idle_timeout_seconds"`

	MaxStreams uint32 `json:"max_streams"`

	ReuseLimit uint32 `json:"reuse_limit"`

	V2 *V2Settings `json:"v2,omitempty"`
}

// DefaultServerSettings returns the protocol defaults.
func DefaultServerSettings() ServerSettings {
	return ServerSettings{
		IdleTimeoutSeconds: DefaultIdleTimeoutSeconds,
		MaxStreams:         DefaultMaxStreams,
		ReuseLimit:         DefaultReuseLimit,
	}
}

// Validate validates client settings.
func (s ClientSettings) Validate() error {
	if s.V2 != nil {
		if s.MaxVersion < 2 {
			return ErrInvalidClientSettings
		}
		if err := s.V2.Validate(); err != nil {
			return err
		}
	}
	if len(s.ClientName) == 0 ||
		len(s.ClientName) > MaxClientNameLength {
		return fmt.Errorf(
			"%w: client name length must be between 1 and %d",
			ErrInvalidClientSettings,
			MaxClientNameLength,
		)
	}

	if !utf8.ValidString(s.ClientName) {
		return fmt.Errorf(
			"%w: client name is not valid UTF-8",
			ErrInvalidClientSettings,
		)
	}

	if strings.TrimSpace(s.ClientName) == "" {
		return fmt.Errorf(
			"%w: client name cannot be blank",

			ErrInvalidClientSettings,
		)
	}

	if s.MaxVersion < MinimumProtocolVersion {
		return fmt.Errorf(
			"%w: maximum version is below minimum supported version",
			ErrInvalidClientSettings,
		)
	}

	return nil
}

// Validate validates server settings.
func (s ServerSettings) Validate() error {
	if s.V2 != nil {
		if err := s.V2.Validate(); err != nil {
			return err
		}
	}
	if s.IdleTimeoutSeconds == 0 ||
		s.IdleTimeoutSeconds > MaxIdleTimeoutSeconds {
		return fmt.Errorf(
			"%w: idle timeout must be between 1 and %d seconds",
			ErrInvalidServerSettings,
			MaxIdleTimeoutSeconds,
		)
	}

	if s.MaxStreams == 0 ||
		s.MaxStreams > MaxNegotiatedStreams {
		return fmt.Errorf(
			"%w: max streams must be between 1 and %d",
			ErrInvalidServerSettings,
			MaxNegotiatedStreams,
		)
	}

	if s.ReuseLimit == 0 ||
		s.ReuseLimit > MaxReuseLimit {
		return fmt.Errorf(

			"%w: reuse limit must be between 1 and %d",
			ErrInvalidServerSettings,
			MaxReuseLimit,
		)
	}

	if s.ReuseLimit < s.MaxStreams {
		return fmt.Errorf(
			"%w: reuse limit cannot be smaller than max streams",
			ErrInvalidServerSettings,
		)
	}

	return nil
}

// NegotiateProtocolVersion selects the highest mutually supported
// version without permitting downgrade below the server minimum.
func NegotiateProtocolVersion(
	clientMax byte,
	serverMin byte,
	serverMax byte,
) (byte, error) {
	if serverMin == 0 ||
		serverMax < serverMin ||
		clientMax == 0 {
		return 0, ErrUnsupportedProtocolVersion
	}

	if clientMax < serverMin {
		return 0, fmt.Errorf(
			"%w: client=%d server_min=%d",
			ErrUnsupportedProtocolVersion,
			clientMax,
			serverMin,
		)
	}

	version := clientMax

	if version > serverMax {
		version = serverMax
	}

	if version < serverMin {
		return 0, ErrUnsupportedProtocolVersion
	}

	return version, nil
}

// MarshalClientSettings serializes client settings.
func MarshalClientSettings(
	settings ClientSettings,
) ([]byte, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(settings)
	if err != nil {
		return nil, fmt.Errorf(
			"marshal client settings: %w",
			err,
		)
	}

	if len(payload) > MaxSettingsPayload {
		return nil, ErrInvalidSettings
	}

	return payload, nil
}

// ParseClientSettings deserializes and validates client settings.
func ParseClientSettings(
	payload []byte,
) (ClientSettings, error) {
	var settings ClientSettings

	if len(payload) == 0 ||
		len(payload) > MaxSettingsPayload {
		return settings, ErrInvalidSettings
	}

	decoder := json.NewDecoder(
		bytes.NewReader(payload),
	)

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&settings); err != nil {
		return settings, fmt.Errorf(
			"decode client settings: %w",
			err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return settings, ErrInvalidSettings
	}

	if err := settings.Validate(); err != nil {
		return settings, err
	}

	return settings, nil
}

// MarshalServerSettings serializes server settings.
func MarshalServerSettings(
	settings ServerSettings,
) ([]byte, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(settings)
	if err != nil {
		return nil, fmt.Errorf(
			"marshal server settings: %w",
			err,
		)
	}

	if len(payload) > MaxSettingsPayload {
		return nil, ErrInvalidSettings
	}

	return payload, nil
}

// ParseServerSettings deserializes and validates server settings.
func ParseServerSettings(
	payload []byte,
) (ServerSettings, error) {
	var settings ServerSettings

	if len(payload) == 0 ||
		len(payload) > MaxSettingsPayload {
		return settings, ErrInvalidSettings
	}

	decoder := json.NewDecoder(
		bytes.NewReader(payload),
	)

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&settings); err != nil {
		return settings, fmt.Errorf(
			"decode server settings: %w",
			err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return settings, ErrInvalidSettings
	}

	if err := settings.Validate(); err != nil {
		return settings, err
	}

	return settings, nil
}

// NewClientSettingsFrame creates a client SETTINGS frame.
func NewClientSettingsFrame(
	settings ClientSettings,
) (*protocol.Frame, error) {
	payload, err := MarshalClientSettings(settings)
	if err != nil {
		return nil, err
	}

	return &protocol.Frame{
		Command:  protocol.CmdSettings,
		StreamID: protocol.ControlStreamID,
		Payload:  payload,
	}, nil

}

// NewServerSettingsFrame creates a server SETTINGS frame.
func NewServerSettingsFrame(
	settings ServerSettings,
) (*protocol.Frame, error) {
	payload, err := MarshalServerSettings(settings)
	if err != nil {
		return nil, err
	}

	return &protocol.Frame{
		Command:  protocol.CmdServerSettings,
		StreamID: protocol.ControlStreamID,
		Payload:  payload,
	}, nil
}

// ParseClientSettingsFrame parses a client SETTINGS frame.
func ParseClientSettingsFrame(
	frame *protocol.Frame,
) (ClientSettings, error) {
	var zero ClientSettings

	if frame == nil ||
		frame.Command != protocol.CmdSettings ||
		frame.StreamID != protocol.ControlStreamID {
		return zero, ErrInvalidSettingsFrame
	}

	return ParseClientSettings(frame.Payload)
}

// ParseServerSettingsFrame parses a server SETTINGS frame.
func ParseServerSettingsFrame(
	frame *protocol.Frame,
) (ServerSettings, error) {

	var zero ServerSettings

	if frame == nil ||
		frame.Command != protocol.CmdServerSettings ||
		frame.StreamID != protocol.ControlStreamID {
		return zero, ErrInvalidSettingsFrame
	}

	return ParseServerSettings(frame.Payload)
}

// NegotiateServerSettings constructs the settings that the server
// will apply to a newly authenticated session.
//
// The server's local limits always take precedence.
func NegotiateServerSettings(
	configured ServerSettings,
	client ClientSettings,
) (ServerSettings, error) {
	if err := configured.Validate(); err != nil {
		return ServerSettings{}, err
	}

	if err := client.Validate(); err != nil {
		return ServerSettings{}, err
	}

	if _, err := NegotiateProtocolVersion(
		client.MaxVersion,
		MinimumProtocolVersion,
		CurrentProtocolVersion,
	); err != nil {
		return ServerSettings{}, err
	}

	if client.MaxVersion < 2 {
		configured.V2 = nil
	}
	return configured, nil
}
