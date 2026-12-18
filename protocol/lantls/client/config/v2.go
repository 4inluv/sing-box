package config

import (
	"fmt"
	"regexp"
)

const (
	DefaultRelayBufferSize = 256 << 10
	// Window defaults are sized for high-BDP paths: a single stream
	// is credit-capped at window/RTT, so 256 KiB would throttle a
	// 65 ms path to ~30 Mbps. 2 MiB per stream / 16 MiB per session
	// keeps >100 Mbps reachable at trans-Pacific RTTs; the windows
	// are credit caps, not preallocated buffers (actual buffering
	// stays bounded by the max_buffer settings).
	DefaultStreamWindow          = 8 << 20
	DefaultSessionWindow         = 64 << 20
	DefaultDataFrameSize         = 16 << 10
	DefaultMultiStreamFrameSize  = 8 << 10
	DefaultSingleStreamFrameSize = 64 << 10
)

type PaddingConfig struct {
	Mode               string `json:"mode,omitempty"`
	IdleMinSeconds     int    `json:"idle_min_seconds,omitempty"`
	IdleMaxSeconds     int    `json:"idle_max_seconds,omitempty"`
	ChaffSize          int    `json:"chaff_size,omitempty"`
	MaxOverheadPercent int    `json:"max_overhead_percent,omitempty"`
}

var deploymentIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func defaultInt(v *int, d int) {
	if *v == 0 {
		*v = d
	}
}

func applyV2Defaults(deployment string, relay *int, p *ProtocolConfig, pad *PaddingConfig) error {
	if deployment != "" && !deploymentIDPattern.MatchString(deployment) {
		return fmt.Errorf("deployment_id must contain 1-64 letters, digits, underscores or hyphens")
	}
	defaultInt(relay, DefaultRelayBufferSize)
	defaultInt(&p.MinVersion, 1)
	defaultInt(&p.MaxFrameSize, 1<<20)
	defaultInt(&p.MaxStreamsPerSession, 64)
	defaultInt(&p.MaxSessions, 128)
	defaultInt(&p.MaxBufferPerStream, 2<<20)
	defaultInt(&p.MaxBufferPerSession, 16<<20)
	if p.InitialStreamWindow == 0 {
		p.InitialStreamWindow = min(DefaultStreamWindow, p.MaxBufferPerStream)
	}
	if p.InitialSessionWindow == 0 {
		p.InitialSessionWindow = min(DefaultSessionWindow, p.MaxBufferPerSession)
	}
	if p.DataFrameSize == 0 {
		p.DataFrameSize = min(DefaultDataFrameSize, p.MaxFrameSize)
	}
	if p.MultiStreamFrameSize == 0 {
		p.MultiStreamFrameSize = min(DefaultMultiStreamFrameSize, p.DataFrameSize)
	}
	if p.SingleStreamFrameSize == 0 {
		p.SingleStreamFrameSize = max(p.DataFrameSize, min(DefaultSingleStreamFrameSize, p.MaxFrameSize))
	}
	if pad.Mode == "" {
		pad.Mode = "sustained"
	}
	defaultInt(&pad.IdleMinSeconds, 8)
	defaultInt(&pad.IdleMaxSeconds, 20)
	defaultInt(&pad.ChaffSize, 64)
	defaultInt(&pad.MaxOverheadPercent, 25)
	if err := validateProtocol(*p); err != nil {
		return err
	}
	if *relay < 1024 || *relay > 1<<20 {
		return fmt.Errorf("relay_buffer_size must be 1024..1048576")
	}
	if p.InitialStreamWindow < 1024 || p.InitialStreamWindow > p.MaxBufferPerStream ||
		p.InitialSessionWindow < p.InitialStreamWindow || p.InitialSessionWindow > p.MaxBufferPerSession {
		return fmt.Errorf("initial windows must satisfy 1024 <= stream <= session and each max_buffer limit")
	}
	if p.MultiStreamFrameSize < 1024 || p.DataFrameSize < p.MultiStreamFrameSize ||
		p.SingleStreamFrameSize < p.DataFrameSize || p.SingleStreamFrameSize > p.MaxFrameSize ||
		p.SingleStreamFrameSize > 64<<10 {
		return fmt.Errorf("frame sizes must satisfy 1024 <= multi <= data <= single <= min(max_frame_size, 65536)")
	}
	if pad.Mode != "prefix" && pad.Mode != "sustained" {
		return fmt.Errorf("padding.mode must be prefix or sustained")
	}
	if pad.IdleMinSeconds < 1 || pad.IdleMaxSeconds < pad.IdleMinSeconds || pad.IdleMaxSeconds > 3600 ||
		pad.ChaffSize < 8 || pad.ChaffSize > min(1024, p.MaxFrameSize) ||
		pad.MaxOverheadPercent < 1 || pad.MaxOverheadPercent > 100 {
		return fmt.Errorf("invalid padding interval, chaff size or overhead percent")
	}
	return nil
}

// ApplyV2Defaults supports both JSON loading and direct config construction
// by existing API consumers such as adapters.
func (c *ServerConfig) ApplyV2Defaults() error {
	return applyV2Defaults(c.DeploymentID, &c.RelayBufferSize, &c.Protocol, &c.Padding)
}

func (c *ClientConfig) ApplyV2Defaults() error {
	if c.SessionPool.MaxSessions == 0 {
		c.SessionPool.MaxSessions = 4
	}
	if c.SessionPool.MinSessions == 0 {
		c.SessionPool.MinSessions = min(2, c.SessionPool.MaxSessions)
	}
	if c.SessionPool.MaxStreamsPerSession == 0 {
		c.SessionPool.MaxStreamsPerSession = 64
	}
	return applyV2Defaults(c.DeploymentID, &c.RelayBufferSize, &c.Protocol, &c.Padding)
}
