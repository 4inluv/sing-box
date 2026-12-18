package session

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

var (
	ErrSessionClosed       = errors.New("session is closed")
	ErrSessionExpired      = errors.New("session lifetime exceeded")
	ErrSessionCapacity     = errors.New("session stream capacity reached")
	ErrSessionReuseLimit   = errors.New("session reuse limit reached")
	ErrStreamClosed        = errors.New("stream is closed")
	ErrStreamReset         = errors.New("stream was reset")
	ErrStreamAlreadyClosed = errors.New("stream write side is closed")
	ErrStreamIDExhausted   = errors.New("stream ID space exhausted")
	ErrIncomingRejected    = errors.New("incoming stream rejected")
)

const (
	defaultWriteQueueSize = 256
)

// IncomingStreamHandler handles an incoming logical TCP stream.
//
// The handler should establish the destination connection and start
// bidirectional copying before returning nil.
//
// It must not retain unbounded data in memory.
type IncomingStreamHandler func(
	context.Context,
	*Stream,
	protocol.Address,
) error

type synResult struct {
	status uint8
	err    error
}

// Session represents one authenticated multiplexed TLS connection.
type Session struct {
	conn net.Conn

	maxFrameSize int
	maxStreams   int
	maxLifetime  time.Duration
	reuseLimit   int

	ctx    context.Context
	cancel context.CancelFunc

	done chan struct{}

	queue   *fairQueue
	flow    *flowState
	options sessionOptions
	retired map[uint32]struct{}

	// settingsMu guards options.peer, which is immutable for
	// every session except an optimistic client session: there
	// the server's authoritative settings arrive as a correction
	// after the session has started (see applyServerSettings).
	settingsMu sync.Mutex

	// settingsConfirm is non-nil only on optimistic client
	// sessions; it is closed once the server's authoritative
	// settings have been applied.
	settingsConfirm chan struct{}
	confirmOnce     sync.Once

	// onServerSettings, when set, is invoked with the
	// authoritative server settings at the moment they are
	// applied (synchronously during negotiation, or by the
	// correction path on an optimistic session).
	onServerSettings func(ServerSettings)

	mu sync.Mutex

	streams map[uint32]*Stream
	pending map[uint32]chan synResult

	nextStreamID uint32
	totalStreams int

	closed      bool
	terminalErr error

	incomingHandler IncomingStreamHandler

	codec *protocol.CommandCodec

	heartbeat      atomic.Pointer[HeartbeatController]
	padding        atomic.Pointer[PaddingState]
	paddingUpdates atomic.Pointer[PaddingUpdateController]
	udpManager     atomic.Pointer[UDPManager]

	createdAt time.Time

	lastActivity     atomic.Int64
	lastRealActivity atomic.Int64

	closeOnce sync.Once
	closeErr  error

	wg sync.WaitGroup
}

// Stream represents one logical TCP stream.
//
// A Stream implements io.ReadWriteCloser and supports half-close
// through CloseWrite.
type Stream struct {
	id      uint32
	session *Session

	recv       bytes.Buffer
	recvNotify chan struct{}
	ready      chan struct{}
	readyOnce  sync.Once
	// These counters are protected by session.flow.mu.
	sendLeft, recvLeft, recvConsumed int

	done      chan struct{}
	remoteEOF chan struct{}

	mu sync.Mutex

	localClosed  bool
	remoteClosed bool

	resetErr error

	writeGate chan struct{}

	closeOnce sync.Once
	abortOnce sync.Once
	eofOnce   sync.Once
}

// NewSession creates a multiplexed session over an established
// authenticated connection.
//
// maxFrameSize is the maximum permitted frame payload size.
//
// maxStreams limits concurrently active streams.
//

// maxLifetime is the maximum lifetime of the session.
//
// reuseLimit limits the total number of streams created during
// this session's lifetime.
func NewSession(
	conn net.Conn,
	maxFrameSize int,
	maxStreams int,
	maxLifetime time.Duration,
	reuseLimit int,
) (*Session, error) {
	return newSession(conn, nil, maxFrameSize, maxStreams, maxLifetime, reuseLimit)
}

// NewSessionWithCodec creates a session that uses a deployment-specific
// command codec for its frame serialization.
func NewSessionWithCodec(
	conn net.Conn,
	codec *protocol.CommandCodec,
	maxFrameSize int,
	maxStreams int,
	maxLifetime time.Duration,
	reuseLimit int,
) (*Session, error) {
	return newSession(conn, codec, maxFrameSize, maxStreams, maxLifetime, reuseLimit)
}

func newSession(
	conn net.Conn,
	codec *protocol.CommandCodec,
	maxFrameSize int,
	maxStreams int,
	maxLifetime time.Duration,
	reuseLimit int,
) (*Session, error) {
	session, err := newConfiguredSession(conn, codec, maxFrameSize, maxStreams, maxLifetime, reuseLimit, defaultSessionOptions(maxFrameSize))
	if err != nil {
		return nil, err
	}
	session.launch()
	return session, nil
}

func newConfiguredSession(conn net.Conn, codec *protocol.CommandCodec, maxFrameSize, maxStreams int,
	maxLifetime time.Duration, reuseLimit int, options sessionOptions) (*Session, error) {
	if conn == nil {
		return nil, errors.New("session connection cannot be nil")
	}

	if codec == nil {
		codec = protocol.IdentityCommandCodec()
	}

	if maxFrameSize < 1024 ||
		maxFrameSize > 16<<20 {
		return nil, errors.New("invalid maximum frame size")
	}

	if maxStreams < 1 {
		return nil, errors.New("maximum stream count must be positive")
	}

	if maxLifetime <= 0 {
		return nil, errors.New("maximum session lifetime must be positive")
	}

	if reuseLimit < 1 {
		return nil, errors.New("session reuse limit must be positive")
	}

	ctx, cancel := context.WithCancel(context.Background())

	now := time.Now()

	s := &Session{

		conn:         conn,
		codec:        codec,
		maxFrameSize: maxFrameSize,
		maxStreams:   maxStreams,
		maxLifetime:  maxLifetime,
		reuseLimit:   reuseLimit,

		ctx:    ctx,
		cancel: cancel,

		done: make(chan struct{}),

		queue:   newFairQueue(maxStreams),
		flow:    newFlowState(options),
		options: options,
		retired: make(map[uint32]struct{}),

		streams: make(map[uint32]*Stream),
		pending: make(map[uint32]chan synResult),

		nextStreamID: 1,

		createdAt: now,
	}

	s.lastActivity.Store(now.UnixNano())
	s.lastRealActivity.Store(now.UnixNano())
	return s, nil
}

// Launch only after the negotiated options, handlers and controllers have been
// installed; fast peers may send SYN as soon as Settings negotiation completes.
func (s *Session) launch() {
	s.wg.Add(2)
	go s.readLoop()
	go s.writeLoop()
	go s.expiryLoop()
}

// SetIncomingStreamHandler installs the handler for remote SYN frames.

func (s *Session) SetIncomingStreamHandler(
	handler IncomingStreamHandler,
) error {
	if s == nil {
		return errors.New("session is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrSessionClosed
	}

	s.incomingHandler = handler

	return nil
}

// SetHeartbeatController attaches the heartbeat controller that
// drives keepalive for this session.
func (s *Session) SetHeartbeatController(h *HeartbeatController) {
	if s != nil {
		s.heartbeat.Store(h)
	}
}

// SetPaddingState attaches the padding state used to shape the
// first application packets of this session.
func (s *Session) SetPaddingState(p *PaddingState) {
	if s != nil {
		s.padding.Store(p)
	}
}

// SetPaddingUpdateController attaches the controller that accepts
// padding scheme updates for this session.
func (s *Session) SetPaddingUpdateController(c *PaddingUpdateController) {
	if s != nil {
		s.paddingUpdates.Store(c)
	}
}

// AttachUDPManager attaches the UDP association manager that
// handles CmdUDP frames for this session.
func (s *Session) AttachUDPManager(m *UDPManager) {
	if s != nil {
		s.udpManager.Store(m)
	}
}

// Healthy reports whether the session transport is usable.
func (s *Session) Healthy() bool {
	if s == nil {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}

	if time.Since(s.createdAt) >= s.maxLifetime {
		return false
	}

	return true

}

// Load returns the number of active logical streams.
func (s *Session) Load() int {
	if s == nil {
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.streams)
}

// CanOpenStream reports whether another stream can be allocated.
func (s *Session) CanOpenStream() bool {
	if s == nil {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}

	if time.Since(s.createdAt) >= s.maxLifetime {
		return false
	}

	if len(s.streams) >= s.maxStreams {
		return false
	}

	if s.totalStreams >= s.reuseLimit {
		return false

	}

	return true
}

// CreatedAt returns the session creation time.
func (s *Session) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}

	return s.createdAt
}

// TotalStreams returns the number of streams created during
// this session's lifetime.
func (s *Session) TotalStreams() int {
	if s == nil {
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.totalStreams
}

// Done returns a channel closed when the session terminates.
func (s *Session) Done() <-chan struct{} {
	if s == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}

	return s.done
}

// sendFrame queues a frame for serialized transmission.
func (s *Session) sendFrame(ctx context.Context, frame *protocol.Frame) error {
	if s == nil {
		return ErrSessionClosed
	}
	if ctx == nil {
		return errors.New("frame context cannot be nil")
	}
	if frame == nil {
		return protocol.ErrInvalidFrame
	}
	if err := frame.Validate(s.maxFrameSize); err != nil {
		return err
	}
	return s.queue.enqueue(ctx, s.done, nil, frame)
}

// writeLoop is the only goroutine allowed to write protocol frames
// to the underlying connection.
func (s *Session) writeLoop() {
	defer s.wg.Done()
	writer := bufio.NewWriterSize(s.conn, s.options.relayBuffer)
	var timer *time.Timer
	var tick <-chan time.Time
	if s.options.sustained != nil {
		timer = time.NewTimer(jitteredIdle(s.options.idleMin, s.options.idleMax))
		tick = timer.C
		defer timer.Stop()
	}
	write := func(frame *protocol.Frame) error {
		return s.codec.WriteFrame(writer, frame, s.maxFrameSize)
	}
	flush := func() bool {
		if err := writer.Flush(); err != nil {
			s.fail(fmt.Errorf("flush session frames: %w", err))
			return false
		}
		return true
	}
	writeWaste := func(frames []*protocol.Frame) bool {
		for _, f := range frames {
			if err := write(f); err != nil {
				s.fail(fmt.Errorf("write padding: %w", err))
				return false
			}
		}
		return true
	}
	for {
		if stopped(s.done) {
			return
		}
		frame, wake := s.queue.pop()
		if frame == nil {
			select {
			case <-s.done:
				return
			case <-wake:
				continue
			case <-tick:
				if !s.queue.hasPending() && time.Since(time.Unix(0, s.lastRealActivity.Load())) >= s.options.idleMin {
					if !writeWaste(s.options.sustained.chaff(s.options.chaffSize, s.maxFrameSize)) || !flush() {
						return
					}
				}
				timer.Reset(jitteredIdle(s.options.idleMin, s.options.idleMax))
				continue
			}
		}
		if err := write(frame); err != nil {
			s.fail(fmt.Errorf("write session frame: %w", err))
			return
		}
		if frame.IsDataFrame() {
			s.lastRealActivity.Store(time.Now().UnixNano())
		}
		if pad := s.options.sustained; pad != nil {
			if frame.IsDataFrame() {
				pad.credit(len(frame.Payload))
				if size, err := FrameWireSize(frame.StreamID, len(frame.Payload)); err == nil {
					if !writeWaste(pad.pad(size, s.maxFrameSize)) {
						return
					}
				}
			}
		} else if ps := s.padding.Load(); ps != nil {
			if size, err := FrameWireSize(frame.StreamID, len(frame.Payload)); err == nil {
				if waste, _, _, err := ps.PadApplicationPacket(size, min(s.maxFrameSize, MaxPaddingSize)); err == nil {
					if !writeWaste(waste) {
						return
					}
				}
			}
		}
		// Burst coalescing (design v0.4 section 4, v0.5 F4):
		// flush only once the queue has drained. Frames that are
		// already waiting are written into the same buffered
		// flush, so a cross-stream burst leaves as a small number
		// of full TLS records instead of one record per frame,
		// while a lone frame still flushes immediately and pays
		// no added latency. This is also what makes TLS record
		// sizes load-dependent: small when idle, up to the 16KiB
		// record maximum under load.
		if !s.queue.hasPending() && !flush() {
			return
		}
		s.lastActivity.Store(time.Now().UnixNano())
	}
}

// readLoop continuously reads frames and dispatches them
// to their corresponding logical streams.
func (s *Session) readLoop() {
	defer s.wg.Done()
	reader := bufio.NewReaderSize(s.conn, s.options.relayBuffer)

	for {
		frame, err := s.codec.ReadFrame(
			reader,
			s.maxFrameSize,
		)

		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.fail(fmt.Errorf(
					"read session frame: %w",
					err,
				))
			} else {
				s.fail(io.EOF)
			}

			return
		}

		s.lastActivity.Store(time.Now().UnixNano())
		if frame.IsDataFrame() {
			s.lastRealActivity.Store(time.Now().UnixNano())
		}

		if err := s.handleFrame(frame); err != nil {
			s.fail(fmt.Errorf(
				"handle session frame: %w",
				err,
			))

			return
		}
	}
}

// handleFrame dispatches an incoming frame.
func (s *Session) handleFrame(
	frame *protocol.Frame,
) error {
	if frame == nil {
		return protocol.ErrInvalidFrame
	}

	switch frame.Command {

	case protocol.CmdWaste:
		// Padding frames carry no information.
		return nil

	case protocol.CmdUpdatePaddingScheme:
		if c := s.paddingUpdates.Load(); c != nil {
			// The controller atomically applies the new scheme to
			// the PaddingState shared with the write loop. A failed
			// update never terminates the session.
			_ = c.ApplyFrame(frame)
		}

		return nil

	case protocol.CmdSYN:
		return s.handleIncomingSYN(frame)

	case protocol.CmdSYNACK:
		return s.handleSYNACK(frame)

	case protocol.CmdPSH:
		return s.handlePSH(frame)

	case protocol.CmdWindowUpdate:
		return s.applyWindowUpdate(frame)

	case protocol.CmdFIN:
		return s.handleFIN(frame)

	case protocol.CmdRST:
		return s.handleRST(frame)

	case protocol.CmdHeartRequest, protocol.CmdHeartResponse:
		if hb := s.heartbeat.Load(); hb != nil {
			return hb.HandleFrame(frame, func(f *protocol.Frame) error {
				return s.sendFrame(s.ctx, f)
			})
		}

		if frame.Command == protocol.CmdHeartRequest {
			response, err := protocol.NewHeartResponse(frame)
			if err != nil {
				return err
			}

			return s.sendFrame(s.ctx, response)
		}

		return nil

	case protocol.CmdSettings:
		// Settings negotiation is handled during session setup.
		return nil

	case protocol.CmdServerSettings:
		// On an optimistic client session the server's
		// authoritative settings arrive here, after launch, and
		// replace the cached parameters the session was created
		// with. Frame order guarantees this is processed before
		// any SYNACK, so no stream data can precede the
		// correction. On every other session the frame is
		// unexpected and ignored, as before.
		if s.settingsConfirm == nil {
			return nil
		}

		return s.applyServerSettings(frame)

	case protocol.CmdUDP:
		if m := s.udpManager.Load(); m != nil {
			return m.HandleFrame(frame)
		}

		return nil

	default:
		return fmt.Errorf(
			"unsupported session command: %s",
			frame.Command,
		)
	}
}

// OpenStream creates a new logical TCP stream.
//
// The operation waits for a matching SYNACK before returning.
func (s *Session) OpenStream(
	ctx context.Context,
	destination protocol.Address,
) (*Stream, error) {
	if s == nil {
		return nil, ErrSessionClosed
	}

	if ctx == nil {
		return nil, errors.New("stream context cannot be nil")
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := destination.Validate(); err != nil {
		return nil, err
	}

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}

	if time.Since(s.createdAt) >= s.maxLifetime {
		s.mu.Unlock()
		return nil, ErrSessionExpired
	}

	if len(s.streams) >= s.maxStreams {
		s.mu.Unlock()
		return nil, ErrSessionCapacity
	}

	if s.totalStreams >= s.reuseLimit {
		s.mu.Unlock()
		return nil, ErrSessionReuseLimit
	}

	streamID := s.nextStreamID

	if streamID == 0 ||
		streamID > protocol.MaxStreamID-2 {
		s.mu.Unlock()
		return nil, ErrStreamIDExhausted
	}

	s.nextStreamID += 2

	stream := newStream(s, streamID)

	responseCh := make(chan synResult, 1)

	s.streams[streamID] = stream
	s.pending[streamID] = responseCh

	s.totalStreams++

	s.mu.Unlock()

	frame, err := protocol.NewSYN(
		streamID,
		destination,
	)
	if err != nil {
		s.removeStream(streamID)
		return nil, err
	}

	if err := s.sendFrame(ctx, frame); err != nil {
		s.removeStream(streamID)
		stream.abort(err)

		return nil, fmt.Errorf(
			"send SYN: %w",
			err,
		)
	}

	select {
	case result := <-responseCh:
		if result.err != nil {
			stream.abort(result.err)
			s.removeStream(streamID)

			return nil, result.err
		}

		if result.status != protocol.SYNACKStatusOK {
			stream.abort(ErrIncomingRejected)
			s.removeStream(streamID)

			return nil, ErrIncomingRejected

		}

		stream.markReady()
		return stream, nil

	case <-ctx.Done():
		_ = stream.Close()
		return nil, ctx.Err()

	case <-s.done:
		s.removeStream(streamID)
		stream.abort(ErrSessionClosed)

		return nil, ErrSessionClosed
	}
}

// newStream creates a logical stream with bounded receive buffering.
func newStream(session *Session, id uint32) *Stream {
	st := &Stream{id: id, session: session, recvNotify: make(chan struct{}), ready: make(chan struct{}),
		done: make(chan struct{}), remoteEOF: make(chan struct{}), writeGate: make(chan struct{}, 1)}
	st.writeGate <- struct{}{}
	if session.flow.enabled {
		st.sendLeft = session.peerSettings().StreamWindow
		st.recvLeft = session.options.local.StreamWindow
	}
	return st
}

// peerSettings returns the peer's currently applied V2 settings.
// The value is fixed at construction for all sessions except
// optimistic client sessions, where the server's correction
// replaces it once.
func (s *Session) peerSettings() *V2Settings {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	return s.options.peer
}

func (st *Stream) markReady() { st.readyOnce.Do(func() { close(st.ready) }) }

func (st *Stream) waitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-st.done:
		return ErrStreamClosed
	case <-st.session.done:
		return ErrSessionClosed
	case <-st.ready:
		return nil
	}
}

func (st *Stream) lockWrite(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-st.done:
		return ErrStreamClosed
	case <-st.session.done:
		return ErrSessionClosed
	case <-st.writeGate:
		return nil
	}
}

func (st *Stream) unlockWrite() { st.writeGate <- struct{}{} }

// handleIncomingSYN processes a remotely initiated stream.
func (s *Session) handleIncomingSYN(
	frame *protocol.Frame,
) error {
	destination, err := protocol.ParseSYN(frame)
	if err != nil {
		return err
	}

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}

	_, exists := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	if exists || retired {
		s.mu.Unlock()

		return fmt.Errorf(
			"duplicate stream ID: %d",
			frame.StreamID,
		)
	}

	if len(s.streams) >= s.maxStreams ||
		s.totalStreams >= s.reuseLimit {
		s.mu.Unlock()

		response, _ := protocol.NewSYNACK(
			frame.StreamID,
			protocol.SYNACKStatusRejected,
		)

		if response != nil {
			return s.sendFrame(s.ctx, response)
		}

		return ErrSessionCapacity
	}

	handler := s.incomingHandler

	if handler == nil {
		s.mu.Unlock()

		response, _ := protocol.NewSYNACK(
			frame.StreamID,
			protocol.SYNACKStatusRejected,
		)

		if response != nil {
			return s.sendFrame(s.ctx, response)
		}

		return ErrIncomingRejected
	}

	stream := newStream(s, frame.StreamID)

	s.streams[frame.StreamID] = stream
	s.totalStreams++

	s.mu.Unlock()

	// The destination connection is established outside the
	// session read loop so one slow dial cannot block other streams.
	go func() {
		err := handler(
			s.ctx,
			stream,
			destination,
		)

		if stopped(stream.done) {
			return
		}

		status := protocol.SYNACKStatusOK

		if err != nil {
			status = protocol.SYNACKStatusFailed
		}

		response, buildErr := protocol.NewSYNACK(
			frame.StreamID,
			status,
		)

		if buildErr != nil {
			stream.abort(buildErr)
			s.removeStream(frame.StreamID)
			return
		}

		if sendErr := s.sendFrame(
			s.ctx,
			response,
		); sendErr != nil {
			stream.abort(sendErr)
			s.removeStream(frame.StreamID)
			return
		}

		if err != nil {
			stream.abort(err)
			s.removeStream(frame.StreamID)
		} else {
			stream.markReady()
		}
	}()

	return nil
}

// handleSYNACK completes a pending stream-opening operation.
func (s *Session) handleSYNACK(

	frame *protocol.Frame,
) error {
	status, err := protocol.ParseSYNACK(frame)
	if err != nil {
		return err
	}

	s.mu.Lock()

	responseCh, exists := s.pending[frame.StreamID]

	if !exists {
		_, retired := s.retired[frame.StreamID]
		s.mu.Unlock()
		if retired {
			return nil
		}
		return fmt.Errorf(
			"unexpected SYNACK for stream %d",
			frame.StreamID,
		)
	}

	delete(s.pending, frame.StreamID)

	s.mu.Unlock()

	responseCh <- synResult{
		status: status,
	}

	return nil
}

// handlePSH delivers data to the corresponding logical stream.
func (s *Session) handlePSH(frame *protocol.Frame) error {
	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	s.mu.Unlock()
	if stream == nil {
		if retired {
			return s.discardLatePSH(len(frame.Payload))
		}
		return fmt.Errorf("PSH references unknown stream %d", frame.StreamID)
	}
	return stream.deliver(frame.Payload)
}

// handleFIN performs a remote half-close.
func (s *Session) handleFIN(
	frame *protocol.Frame,
) error {
	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	s.mu.Unlock()

	if stream == nil {
		if retired {
			return nil
		}
		return fmt.Errorf(
			"FIN references unknown stream %d",
			frame.StreamID,
		)
	}

	stream.markRemoteEOF()

	if stream.isFullyClosed() {
		s.removeStream(frame.StreamID)
	}

	return nil
}

// handleRST resets a logical stream.

func (s *Session) handleRST(
	frame *protocol.Frame,
) error {
	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	s.mu.Unlock()

	if stream == nil {
		if retired || s.flow.enabled {
			return nil
		}
		return fmt.Errorf(
			"RST references unknown stream %d",
			frame.StreamID,
		)
	}

	stream.abort(ErrStreamReset)
	s.removeStream(frame.StreamID)

	return nil
}

// removeStream removes a stream and its pending request.
func (s *Session) removeStream(id uint32) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.streams[id]; exists {
		s.retired[id] = struct{}{}
	}
	delete(s.streams, id)
	delete(s.pending, id)
}

// expiryLoop closes sessions after their maximum lifetime.
func (s *Session) expiryLoop() {
	timer := time.NewTimer(s.maxLifetime)
	defer timer.Stop()

	select {
	case <-timer.C:
		s.fail(ErrSessionExpired)

	case <-s.done:
		return
	}
}

// fail terminates the entire session.
func (s *Session) fail(err error) {
	if s == nil {
		return
	}

	s.mu.Lock()

	if s.terminalErr == nil {
		s.terminalErr = err
	}

	s.mu.Unlock()

	// fail is called from the session's own read/write loops,
	// which Close waits on; it must only perform the teardown
	// step and never wait for the goroutines to exit.
	s.shutdown()
}

// shutdown performs the idempotent session teardown exactly
// once: it aborts all streams, fails pending opens, cancels the
// session context and closes the underlying connection. It does
// not wait for the session goroutines to exit, so it is safe to
// call from within them.
func (s *Session) shutdown() {
	s.closeOnce.Do(func() {
		s.mu.Lock()

		s.closed = true

		for id, stream := range s.streams {
			if stream != nil {
				stream.abort(ErrSessionClosed)
			}

			delete(s.streams, id)
		}

		for id, responseCh := range s.pending {
			select {
			case responseCh <- synResult{
				err: ErrSessionClosed,
			}:
			default:
			}

			delete(s.pending, id)
		}

		s.mu.Unlock()

		s.cancel()

		close(s.done)
		s.queue.release()

		s.closeErr = s.conn.Close()
	})
}

// Close terminates the session and releases all logical streams.
//
// It performs the teardown and then waits for the session
// goroutines to exit. It must not be called from the session's
// own read/write loops (they use shutdown via fail instead).
func (s *Session) Close() error {
	if s == nil {
		return nil
	}

	s.shutdown()

	s.wg.Wait()

	return s.closeErr
}

// Read implements io.Reader.
func (st *Stream) Read(p []byte) (int, error) {
	if st == nil {
		return 0, ErrStreamClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		st.mu.Lock()
		if st.resetErr != nil {
			err := st.resetErr
			st.mu.Unlock()
			return 0, err
		}
		if st.recv.Len() > 0 {
			n, _ := st.recv.Read(p)
			empty := st.recv.Len() == 0
			if empty {
				st.recv = bytes.Buffer{}
			}
			terminal := empty && st.remoteClosed
			st.session.consumeLocked(st, n, terminal)
			remove := terminal && st.localClosed
			st.mu.Unlock()
			if remove {
				st.session.removeStream(st.id)
			}
			return n, nil
		}
		if st.remoteClosed {
			st.mu.Unlock()
			return 0, io.EOF
		}
		notify := st.recvNotify
		st.mu.Unlock()
		select {
		case <-notify:
		case <-st.remoteEOF:
		case <-st.done:
		case <-st.session.done:
			return 0, ErrSessionClosed
		}
	}
}

// Write implements io.Writer.
//
// Large writes are divided into frames no larger than the
// configured maximum frame payload.
func (st *Stream) Write(p []byte) (int, error) {
	if st == nil {
		return 0, ErrStreamClosed
	}
	return st.WriteContext(st.session.ctx, p)
}

// WriteContext allows a caller to cancel a write blocked on stream/session
// credit or queue capacity. Ordinary Write retains the existing io.Writer API.
func (st *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	if st == nil {
		return 0, ErrStreamClosed
	}
	if ctx == nil {
		return 0, errors.New("nil write context")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := st.waitReady(ctx); err != nil {
		return 0, err
	}
	if err := st.lockWrite(ctx); err != nil {
		return 0, err
	}
	defer st.unlockWrite()
	st.mu.Lock()
	closed, reset := st.localClosed, st.resetErr
	st.mu.Unlock()
	if reset != nil {
		return 0, reset
	}
	if closed {
		return 0, ErrStreamAlreadyClosed
	}
	written := 0
	for written < len(p) {
		want := min(len(p)-written, st.session.dataFrameLimit())
		n, err := st.session.reserve(ctx, st, want)
		if err != nil {
			return written, err
		}
		frame, err := protocol.NewPSH(st.id, p[written:written+n])
		if err == nil {
			err = st.session.queue.enqueue(ctx, st.session.done, st.done, frame)
		}
		if err != nil {
			st.session.refund(st, n)
			return written, err
		}
		written += n
	}
	return written, nil
}

// CloseWrite sends FIN and closes only the local write direction.
//
// The read direction remains available until the remote endpoint
// also closes its write direction.
func (st *Stream) CloseWrite() error {
	if st == nil {
		return ErrStreamClosed
	}
	if err := st.waitReady(st.session.ctx); err != nil {
		return err
	}
	if err := st.lockWrite(st.session.ctx); err != nil {
		return err
	}
	defer st.unlockWrite()
	st.mu.Lock()
	if st.resetErr != nil {
		err := st.resetErr
		st.mu.Unlock()
		return err
	}
	if st.localClosed {
		st.mu.Unlock()
		return nil
	}
	st.localClosed = true
	st.mu.Unlock()
	frame, err := protocol.NewFIN(st.id)
	if err == nil {
		err = st.session.sendFrame(st.session.ctx, frame)
	}
	if err != nil {
		st.abort(err)
		st.session.removeStream(st.id)
		return err
	}
	if st.isFullyClosed() {
		st.session.removeStream(st.id)
	}
	return nil
}

// Close implements io.Closer.
//
// Unlike CloseWrite, Close sends RST and immediately terminates
// both directions.
func (st *Stream) Close() error {
	if st == nil {
		return nil
	}
	var sendErr error
	st.closeOnce.Do(func() {
		st.mu.Lock()
		alreadyReset := st.resetErr != nil
		graceful := st.localClosed && st.remoteClosed
		st.mu.Unlock()
		// Abort first to wake a writer blocked on credit or queue capacity.
		st.abort(ErrStreamClosed)
		if !alreadyReset && !graceful {
			// Serialize RST behind already-queued data and never wait for
			// credit. The current writer observes st.done and releases gate.
			select {
			case <-st.session.done:
				sendErr = ErrSessionClosed
			case <-st.writeGate:
				frame, err := protocol.NewRST(st.id)
				if err == nil {
					err = st.session.sendFrame(st.session.ctx, frame)
				}
				sendErr = err
				st.unlockWrite()
			}
		}
		st.session.removeStream(st.id)
	})
	return sendErr
}

// deliver places incoming data into the bounded receive queue.
func (st *Stream) deliver(data []byte) error {
	if st == nil {
		return ErrStreamClosed
	}
	n := len(data)
	if n == 0 {
		return nil
	}
	s := st.session
	f := s.flow
	if n > s.options.streamBuffer || n > s.options.sessionBuffer {
		return fmt.Errorf("PSH exceeds receive buffer limit")
	}
	for {
		st.mu.Lock()
		if st.resetErr != nil {
			st.mu.Unlock()
			return s.discardLatePSH(n)
		}
		if st.remoteClosed {
			st.mu.Unlock()
			return fmt.Errorf("PSH after FIN")
		}
		f.mu.Lock()
		if f.enabled && (n > st.recvLeft || n > f.recvLeft) {
			f.mu.Unlock()
			st.mu.Unlock()
			return fmt.Errorf("peer exceeded receive credit")
		}
		if st.recv.Len()+n <= s.options.streamBuffer && f.buffered+n <= s.options.sessionBuffer {
			if f.enabled {
				st.recvLeft -= n
				f.recvLeft -= n
			}
			f.buffered += n
			f.mu.Unlock()
			_, err := st.recv.Write(data)
			close(st.recvNotify)
			st.recvNotify = make(chan struct{})
			st.mu.Unlock()
			return err
		}
		if f.enabled {
			f.mu.Unlock()
			st.mu.Unlock()
			return fmt.Errorf("receive buffer exhausted despite negotiated credit")
		}
		// Legacy has no window updates: retain blocking backpressure,
		// enforcing the actual byte limits rather than a frame count.
		wait := f.changed
		f.mu.Unlock()
		st.mu.Unlock()
		select {
		case <-wait:
		case <-st.done:
		case <-s.done:
			return ErrSessionClosed
		}
	}
}

// markRemoteEOF marks the remote write direction as closed.
func (st *Stream) markRemoteEOF() {
	if st == nil {
		return
	}

	st.eofOnce.Do(func() {
		st.mu.Lock()
		st.remoteClosed = true
		if st.recv.Len() == 0 {
			st.session.consumeLocked(st, 0, true)
		}
		st.mu.Unlock()

		close(st.remoteEOF)
	})
}

// abort terminates both directions of a stream.
//
// It uses its own Once: Close runs inside closeOnce and calls
// abort, and sync.Once is not reentrant, so sharing one Once
// between them deadlocks.
func (st *Stream) abort(err error) {
	if st == nil {
		return
	}

	st.abortOnce.Do(func() {
		st.mu.Lock()

		st.resetErr = err
		st.localClosed = true
		st.remoteClosed = true
		n := st.recv.Len()
		st.recv = bytes.Buffer{}
		st.session.consumeLocked(st, n, true)
		st.mu.Unlock()

		st.eofOnce.Do(func() {
			close(st.remoteEOF)
		})

		close(st.done)
	})
}

// isFullyClosed reports whether both stream directions are closed.
func (st *Stream) isFullyClosed() bool {
	if st == nil {
		return true
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	return st.localClosed && st.remoteClosed && st.recv.Len() == 0
}

// ID returns the logical stream ID.
func (st *Stream) ID() uint32 {
	if st == nil {
		return 0
	}

	return st.id
}

// LocalClosed reports whether the local write direction is closed.
func (st *Stream) LocalClosed() bool {
	if st == nil {
		return true
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	return st.localClosed
}

// RemoteClosed reports whether the remote write direction is closed.
func (st *Stream) RemoteClosed() bool {
	if st == nil {
		return true
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	return st.remoteClosed
}

// Session returns the owning session.
func (st *Stream) Session() *Session {
	if st == nil {
		return nil
	}

	return st.session
}
