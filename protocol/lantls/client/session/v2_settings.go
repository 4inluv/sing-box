package session

import (
	"fmt"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/config"
)

// V2Settings advertises the receiver's byte windows and hard frame ceiling.
// Settings v1 decoders reject unknown JSON keys; the first client Settings
// MUST contain only client_name/max_version. Server advertises V2 only after
// seeing max_version >= 2. Client replies with a second Settings containing V2.
// Both switch on the extension after the second Settings, never before.
type V2Settings struct {
	StreamWindow  int    `json:"stream_window"`
	SessionWindow int    `json:"session_window"`
	MaxFrameSize  int    `json:"max_frame_size"`
	PaddingMode   string `json:"padding_mode"`
}

func (v V2Settings) Validate() error {
	if v.StreamWindow < 1024 || v.SessionWindow < v.StreamWindow || v.SessionWindow > 256<<20 ||
		v.MaxFrameSize < 1024 || v.MaxFrameSize > 16<<20 ||
		(v.PaddingMode != "prefix" && v.PaddingMode != "sustained") {
		return fmt.Errorf("%w: invalid v2 parameters", ErrInvalidSettings)
	}
	return nil
}

func advertiseV2(p config.ProtocolConfig, pad config.PaddingConfig) *V2Settings {
	return &V2Settings{StreamWindow: p.InitialStreamWindow, SessionWindow: p.InitialSessionWindow,
		MaxFrameSize: p.MaxFrameSize, PaddingMode: pad.Mode}
}

type sessionOptions struct {
	relayBuffer      int
	streamBuffer     int
	sessionBuffer    int
	dataFrame        int
	multiFrame       int
	singleFrame      int
	local, peer      *V2Settings
	sustained        *sustainedPadding
	idleMin, idleMax time.Duration
	chaffSize        int
}

func makeSessionOptions(p config.ProtocolConfig, pad config.PaddingConfig, relay int, local, peer *V2Settings) sessionOptions {
	o := sessionOptions{
		relayBuffer: relay, streamBuffer: p.MaxBufferPerStream, sessionBuffer: p.MaxBufferPerSession,
		dataFrame: p.DataFrameSize, multiFrame: p.MultiStreamFrameSize, singleFrame: p.SingleStreamFrameSize,
	}
	if local != nil && peer != nil {
		o.local, o.peer = local, peer
		if local.PaddingMode == "sustained" && peer.PaddingMode == "sustained" {
			o.sustained = newSustainedPadding(pad.MaxOverheadPercent)
			o.idleMin = time.Duration(pad.IdleMinSeconds) * time.Second
			o.idleMax = time.Duration(pad.IdleMaxSeconds) * time.Second
			o.chaffSize = pad.ChaffSize
		}
	}
	return o
}

func defaultSessionOptions(maxFrame int) sessionOptions {
	return sessionOptions{
		relayBuffer:  config.DefaultRelayBufferSize,
		streamBuffer: max(maxFrame, 1<<20), sessionBuffer: max(maxFrame, 16<<20),
		dataFrame:   min(maxFrame, config.DefaultDataFrameSize),
		multiFrame:  min(maxFrame, config.DefaultMultiStreamFrameSize),
		singleFrame: min(maxFrame, config.DefaultSingleStreamFrameSize),
	}
}
