package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

var (
	ErrManagerClosed      = errors.New("heartbeat controller closed")
	ErrHeartbeatTimeout   = errors.New("heartbeat response timeout")
	ErrHeartbeatMismatch  = errors.New("heartbeat response mismatch")
	ErrHeartbeatDuplicate = errors.New("duplicate heartbeat response")
	ErrHeartbeatInvalid   = errors.New("invalid heartbeat frame")
)

const (
	DefaultHeartbeatMin     = 30 * time.Second
	DefaultHeartbeatMax     = 90 * time.Second
	DefaultHeartbeatTimeout = 15 * time.Second
)

// HeartbeatSendFunc sends a protocol frame through the session writer.
type HeartbeatSendFunc func(*protocol.Frame) error

// HeartbeatController manages bidirectional session heartbeats.

type HeartbeatController struct {
	minInterval time.Duration
	maxInterval time.Duration
	timeout     time.Duration

	mu sync.Mutex

	pending map[[protocol.HeartbeatPayloadSize]byte]chan struct{}

	closed bool
}

// NewHeartbeatController creates a heartbeat controller.
func NewHeartbeatController(
	minInterval time.Duration,
	maxInterval time.Duration,
	timeout time.Duration,
) (*HeartbeatController, error) {
	if minInterval <= 0 {
		return nil, errors.New(
			"heartbeat minimum interval must be positive",
		)
	}

	if maxInterval < minInterval {
		return nil, errors.New(
			"heartbeat maximum interval cannot be smaller than minimum",
		)
	}

	if maxInterval > time.Hour {
		return nil, errors.New(
			"heartbeat maximum interval exceeds one hour",
		)
	}

	if timeout <= 0 {

		return nil, errors.New(
			"heartbeat timeout must be positive",
		)
	}

	return &HeartbeatController{
		minInterval: minInterval,
		maxInterval: maxInterval,
		timeout:     timeout,
		pending:     make(map[[protocol.HeartbeatPayloadSize]byte]chan struct{}),
	}, nil
}

// NewDefaultHeartbeatController creates a controller using
// the default 30-90 second interval.
func NewDefaultHeartbeatController() *HeartbeatController {
	controller, _ := NewHeartbeatController(
		DefaultHeartbeatMin,
		DefaultHeartbeatMax,
		DefaultHeartbeatTimeout,
	)

	return controller
}

// randomInterval generates a cryptographically random interval
// in the inclusive range [minInterval, maxInterval].
func (h *HeartbeatController) randomInterval() (time.Duration, error) {
	if h == nil {
		return 0, errors.New("heartbeat controller is nil")
	}

	difference := h.maxInterval - h.minInterval

	if difference == 0 {

		return h.minInterval, nil
	}

	maxMilliseconds := difference.Milliseconds()

	if maxMilliseconds <= 0 {
		return h.minInterval, nil
	}

	n, err := rand.Int(
		rand.Reader,
		big.NewInt(maxMilliseconds+1),
	)
	if err != nil {
		return 0, fmt.Errorf(
			"generate heartbeat interval: %w",
			err,
		)
	}

	return h.minInterval +
		time.Duration(n.Int64())*time.Millisecond, nil
}

// registerPending registers an outstanding heartbeat request.
func (h *HeartbeatController) registerPending(
	id [protocol.HeartbeatPayloadSize]byte,
) (chan struct{}, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil, ErrManagerClosed
	}

	if _, exists := h.pending[id]; exists {
		return nil, ErrHeartbeatMismatch

	}

	ch := make(chan struct{})

	h.pending[id] = ch

	return ch, nil
}

// removePending removes an outstanding heartbeat request.
func (h *HeartbeatController) removePending(
	id [protocol.HeartbeatPayloadSize]byte,
) {
	h.mu.Lock()
	defer h.mu.Unlock()

	delete(h.pending, id)
}

// SendHeartbeat sends one heartbeat request and waits for
// the matching response.
func (h *HeartbeatController) SendHeartbeat(
	ctx context.Context,
	send HeartbeatSendFunc,
) error {
	if h == nil {
		return errors.New("heartbeat controller is nil")
	}

	if ctx == nil {
		return errors.New("heartbeat context cannot be nil")
	}

	if send == nil {
		return errors.New("heartbeat sender cannot be nil")
	}

	request, err := protocol.NewHeartRequest()
	if err != nil {
		return fmt.Errorf(
			"create heartbeat request: %w",
			err,
		)
	}

	var id [protocol.HeartbeatPayloadSize]byte

	copy(id[:], request.Payload)

	responseCh, err := h.registerPending(id)
	if err != nil {
		return err
	}

	defer h.removePending(id)

	if err := send(request); err != nil {
		return fmt.Errorf(
			"send heartbeat request: %w",
			err,
		)
	}

	timer := time.NewTimer(h.timeout)
	defer timer.Stop()

	select {
	case <-responseCh:
		return nil

	case <-timer.C:
		return ErrHeartbeatTimeout

	case <-ctx.Done():

		return ctx.Err()
	}
}

// HandleFrame processes an incoming heartbeat frame.
//
// For HEART_REQUEST, it immediately sends the corresponding
// HEART_RESPONSE.
//
// For HEART_RESPONSE, it verifies and completes the outstanding
// heartbeat request.
func (h *HeartbeatController) HandleFrame(
	frame *protocol.Frame,
	send HeartbeatSendFunc,
) error {
	if h == nil {
		return errors.New("heartbeat controller is nil")
	}

	if frame == nil {
		return ErrHeartbeatInvalid
	}

	if frame.StreamID != protocol.ControlStreamID {
		return ErrHeartbeatInvalid
	}

	if len(frame.Payload) != protocol.HeartbeatPayloadSize {
		return ErrHeartbeatInvalid
	}

	switch frame.Command {

	case protocol.CmdHeartRequest:
		if send == nil {
			return errors.New(
				"heartbeat response sender cannot be nil",
			)
		}

		response, err := protocol.NewHeartResponse(frame)
		if err != nil {
			return fmt.Errorf(
				"create heartbeat response: %w",
				err,
			)
		}

		if err := send(response); err != nil {
			return fmt.Errorf(
				"send heartbeat response: %w",
				err,
			)
		}

		return nil

	case protocol.CmdHeartResponse:
		var id [protocol.HeartbeatPayloadSize]byte

		copy(id[:], frame.Payload)

		h.mu.Lock()

		if h.closed {
			h.mu.Unlock()
			return ErrManagerClosed
		}

		responseCh, exists := h.pending[id]

		if !exists {
			h.mu.Unlock()
			return ErrHeartbeatMismatch

		}

		delete(h.pending, id)

		close(responseCh)

		h.mu.Unlock()

		return nil

	default:
		return ErrHeartbeatInvalid
	}
}

// Run continuously sends heartbeats using randomized intervals.
//
// The function returns when:
//   - The context is canceled.
//   - The heartbeat response times out.
//   - Sending a heartbeat fails.
func (h *HeartbeatController) Run(
	ctx context.Context,
	send HeartbeatSendFunc,
) error {
	if h == nil {
		return errors.New("heartbeat controller is nil")
	}

	if ctx == nil {
		return errors.New("heartbeat context cannot be nil")
	}

	if send == nil {
		return errors.New("heartbeat sender cannot be nil")
	}

	for {
		interval, err := h.randomInterval()
		if err != nil {
			return err
		}

		timer := time.NewTimer(interval)

		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}

			return ctx.Err()

		case <-timer.C:
		}

		if err := h.SendHeartbeat(ctx, send); err != nil {
			return fmt.Errorf(
				"heartbeat failed: %w",
				err,
			)
		}
	}
}

// Close terminates the heartbeat controller.
//
// Pending heartbeat requests are released immediately.
func (h *HeartbeatController) Close() error {
	if h == nil {
		return nil

	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil
	}

	h.closed = true

	for id, ch := range h.pending {
		close(ch)
		delete(h.pending, id)
	}

	return nil
}

// PendingCount returns the number of outstanding heartbeat requests.
func (h *HeartbeatController) PendingCount() int {
	if h == nil {
		return 0
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	return len(h.pending)
}

// IsClosed reports whether the heartbeat controller is closed.
func (h *HeartbeatController) IsClosed() bool {
	if h == nil {
		return true
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	return h.closed
}

// MatchHeartbeat verifies two heartbeat payloads in constant time.
func MatchHeartbeat(
	request *protocol.Frame,
	response *protocol.Frame,
) error {
	if request == nil || response == nil {
		return ErrHeartbeatInvalid
	}

	if request.Command != protocol.CmdHeartRequest ||
		response.Command != protocol.CmdHeartResponse {
		return ErrHeartbeatInvalid
	}

	if request.StreamID != protocol.ControlStreamID ||
		response.StreamID != protocol.ControlStreamID {
		return ErrHeartbeatInvalid
	}

	if len(request.Payload) != protocol.HeartbeatPayloadSize ||
		len(response.Payload) != protocol.HeartbeatPayloadSize {
		return ErrHeartbeatInvalid
	}

	if !hmac.Equal(request.Payload, response.Payload) {
		return ErrHeartbeatMismatch
	}

	return nil
}
