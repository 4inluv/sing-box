package session

import (
	"math/rand/v2"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

// sustainedPadding is owned exclusively by the serialized session writer.
// A bounded token bucket is funded solely by real payload bytes. Padding
// and chaff consume encoded wire bytes, including frame headers. No startup
// allowance means an idle connection without real traffic sends no chaff.
type sustainedPadding struct {
	percent int
	tokens  int64 // hundredths of a byte
}

func newSustainedPadding(percent int) *sustainedPadding {
	return &sustainedPadding{percent: percent}
}

func (p *sustainedPadding) credit(n int) {
	p.tokens = min(int64(64<<10)*100, p.tokens+int64(n)*int64(p.percent))
}

func paddingTarget(n int) int {
	for _, bucket := range []int{256, 512, 1024, 1440} {
		if n <= bucket {
			return bucket
		}
	}
	return ((n + 1439) / 1440) * 1440
}

func (p *sustainedPadding) pad(wireSize, maxFrame int) []*protocol.Frame {
	target := paddingTarget(wireSize)
	return p.build(wireSize, target, maxFrame)
}

func (p *sustainedPadding) chaff(size, maxFrame int) []*protocol.Frame {
	return p.build(0, size, maxFrame)
}

func (p *sustainedPadding) build(current, target, maxFrame int) []*protocol.Frame {
	cost := target - current
	// Downgrade to no padding if there is insufficient budget for the
	// complete next bucket, rather than exceeding the configured ratio.
	if cost < 3 || int64(cost)*100 > p.tokens {
		return nil
	}
	frames, actual, err := BuildWasteFrames(current, target, min(maxFrame, MaxPaddingSize))
	if err != nil {
		return nil
	}
	p.tokens -= int64(actual-current) * 100
	return frames
}

func jitteredIdle(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)+1))
}
