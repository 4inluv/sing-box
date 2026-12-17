package protocol

const (
	ProtocolVersion byte = 1

	// Authentication constants.
	MagicSize         = 2
	AuthNonceSize     = 16
	AuthSignatureSize = 64

	// Frame header limits.
	MaxCommandSize  = 1
	MaxStreamIDSize = 5

	MaxLengthSize = 5

	MaxFrameHeaderSize = MaxCommandSize +
		MaxStreamIDSize +
		MaxLengthSize

	MinFrameHeaderSize = 3

	// Stream ID limits.
	ControlStreamID uint32 = 0
	MaxStreamID     uint32 = 1<<31 - 1

	// Resource limits.
	DefaultMaxFrameSize = 1 << 20
	DefaultMaxStreams   = 64
	DefaultMaxSessions  = 128

	// Default session parameters.
	DefaultIdleTimeoutSeconds = 300
	DefaultMaxLifetimeSeconds = 21600
	DefaultReuseLimit         = 512

	// Default heartbeat parameters.
	DefaultHeartbeatMinSeconds = 30
	DefaultHeartbeatMaxSeconds = 90
)

// Command identifies a protocol frame operation.
type Command byte

const (
	CmdWaste Command = 0x00

	CmdSYN    Command = 0x01
	CmdSYNACK Command = 0x02
	CmdPSH    Command = 0x03
	CmdFIN    Command = 0x04

	CmdRST Command = 0x05

	CmdSettings       Command = 0x06
	CmdServerSettings Command = 0x07

	CmdUpdatePaddingScheme Command = 0x08

	CmdHeartRequest  Command = 0x09
	CmdHeartResponse Command = 0x0A

	CmdUDP Command = 0x0B

	// Reserved for future flow-control extensions.
	CmdWindowUpdate Command = 0x0C
)

// IsValid reports whether a command number is defined.
func (c Command) IsValid() bool {
	switch c {
	case
		CmdWaste,
		CmdSYN,
		CmdSYNACK,
		CmdPSH,
		CmdFIN,
		CmdRST,
		CmdSettings,
		CmdServerSettings,
		CmdUpdatePaddingScheme,
		CmdHeartRequest,
		CmdHeartResponse,
		CmdUDP,
		CmdWindowUpdate:
		return true
	default:
		return false
	}

}

// IsControl reports whether a command belongs to session control.
func (c Command) IsControl() bool {
	switch c {
	case
		CmdSettings,
		CmdServerSettings,
		CmdUpdatePaddingScheme,
		CmdHeartRequest,
		CmdHeartResponse:
		return true
	default:
		return false
	}
}

// IsStreamCommand reports whether a command operates on a logical stream.
func (c Command) IsStreamCommand() bool {
	switch c {
	case
		CmdSYN,
		CmdSYNACK,
		CmdPSH,
		CmdFIN,
		CmdRST,
		CmdUDP,
		CmdWindowUpdate:
		return true
	default:
		return false
	}
}

// RequiresStreamID reports whether a command must reference a stream.
//
// CmdWindowUpdate carries per-stream credit (design v0.4: the
// credit window is per stream), so it references a stream even
// though session-level credit accounting is out of pilot scope.
func (c Command) RequiresStreamID() bool {
	switch c {

	case
		CmdSYN,
		CmdSYNACK,
		CmdPSH,
		CmdFIN,
		CmdRST,
		CmdUDP,
		CmdWindowUpdate:
		return true
	default:
		return false
	}
}

// String returns a human-readable command name.
func (c Command) String() string {
	switch c {
	case CmdWaste:
		return "WASTE"
	case CmdSYN:
		return "SYN"
	case CmdSYNACK:
		return "SYNACK"
	case CmdPSH:
		return "PSH"
	case CmdFIN:
		return "FIN"
	case CmdRST:
		return "RST"
	case CmdSettings:
		return "SETTINGS"
	case CmdServerSettings:
		return "SERVER_SETTINGS"
	case CmdUpdatePaddingScheme:
		return "UPDATE_PADDING_SCHEME"
	case CmdHeartRequest:
		return "HEART_REQUEST"
	case CmdHeartResponse:

		return "HEART_RESPONSE"
	case CmdUDP:
		return "UDP"
	case CmdWindowUpdate:
		return "WINDOW_UPDATE"
	default:
		return "UNKNOWN"
	}
}
