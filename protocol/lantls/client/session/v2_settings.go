package session

import (
	"fmt"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/config"
)

// V2Settings advertises the receiver's byte windows and hard frame ceiling.
//
// Negotiation history: v2 used a two-step exchange — the first
// client Settings carried only client_name/max_version, the
// server advertised V2 in its reply, and the client confirmed
// with a second Settings containing V2; both sides switched on
// the extension only after the second Settings. Since v3 the
// client advertises V2 in the FIRST Settings (single-flight): a
// v3 server takes the parameters from that frame and replies
// with its own settings, which a pipelining client applies as a
// correction. A pre-v3 server rejects V2 in the initial Settings,
// which the client detects and falls back from to the two-step;
// the two-step path is retained verbatim for that case.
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
