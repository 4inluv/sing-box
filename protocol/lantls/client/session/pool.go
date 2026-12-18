package session

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

const (
	DefaultMinWarmSessions      = 2
	DefaultMaxSessions          = 4
	DefaultMaxStreamsPerSession = 64
	DefaultPoolIdleTimeout      = 300 * time.Second
	DefaultPoolCheckInterval    = 5 * time.Second
	DefaultPoolWaitInterval     = 200 * time.Millisecond
)

var (
	ErrPoolClosed = errors.New(
		"session pool is closed",
	)

	ErrPoolAtCapacity = errors.New(
		"session pool capacity reached",
	)

	ErrPoolNoSession = errors.New(
		"no available session",
	)

	ErrPoolInvalidConfig = errors.New(
		"invalid session pool configuration",
	)
)

// SessionFactory creates a new authenticated session.
//
// The factory must perform the complete connection procedure:
// TLS handshake, authentication, Settings negotiation and
// session initialization.
//
// A returned session must already be authenticated and usable.
type SessionFactory func(
	context.Context,
) (*Session, error)

// SessionPoolConfig configures the client-side session pool.
type SessionPoolConfig struct {
	// MinWarmSessions is the number of sessions maintained
	// during normal operation.
	//
	// Allowed range: 1-64 (not above MaxSessions).
	MinWarmSessions int

	// MaxSessions is the maximum number of concurrent sessions.
	//
	// Allowed range: MinWarmSessions-64.
	MaxSessions int

	// MaxStreamsPerSession limits concurrent logical streams
	// allocated by this pool.
	MaxStreamsPerSession int

	// IdleTimeout controls how long an excess idle session
	// may remain unused.
	IdleTimeout time.Duration

	// CheckInterval controls maintenance frequency.
	CheckInterval time.Duration

	// WaitInterval controls how frequently acquisition retries

	// when all sessions are temporarily occupied.
	WaitInterval time.Duration
}

// DefaultSessionPoolConfig returns the recommended configuration.
func DefaultSessionPoolConfig() SessionPoolConfig {
	return SessionPoolConfig{
		MinWarmSessions:      DefaultMinWarmSessions,
		MaxSessions:          DefaultMaxSessions,
		MaxStreamsPerSession: DefaultMaxStreamsPerSession,
		IdleTimeout:          DefaultPoolIdleTimeout,
		CheckInterval:        DefaultPoolCheckInterval,
		WaitInterval:         DefaultPoolWaitInterval,
	}
}

// Validate checks the pool configuration.
func (c SessionPoolConfig) Validate() error {
	if c.MinWarmSessions < 1 ||
		c.MinWarmSessions > 64 {
		return fmt.Errorf(
			"%w: MinWarmSessions must be between 1 and 64",
			ErrPoolInvalidConfig,
		)
	}

	if c.MaxSessions < c.MinWarmSessions ||
		c.MaxSessions > 64 {
		return fmt.Errorf(
			"%w: MaxSessions must be between MinWarmSessions and 64",
			ErrPoolInvalidConfig,
		)
	}

	if c.MaxStreamsPerSession < 1 ||
		uint32(c.MaxStreamsPerSession) > MaxNegotiatedStreams {
		return fmt.Errorf(

			"%w: invalid MaxStreamsPerSession",
			ErrPoolInvalidConfig,
		)
	}

	if c.IdleTimeout <= 0 {
		return fmt.Errorf(
			"%w: IdleTimeout must be positive",
			ErrPoolInvalidConfig,
		)
	}

	if c.CheckInterval <= 0 {
		return fmt.Errorf(
			"%w: CheckInterval must be positive",
			ErrPoolInvalidConfig,
		)
	}

	if c.WaitInterval <= 0 {
		return fmt.Errorf(
			"%w: WaitInterval must be positive",
			ErrPoolInvalidConfig,
		)
	}

	return nil
}

// TrafficClass describes the scheduling class of a stream.
type TrafficClass uint8

const (
	TrafficInteractive TrafficClass = iota
	TrafficBulk
)

// sessionEntry stores a session and its pool scheduling metadata.
type sessionEntry struct {
	id uint64

	session *Session

	// reservations counts streams selected by the pool but
	// not yet reflected in Session.Load().
	//
	// This prevents concurrent callers from over-allocating
	// the same session.
	reservations atomic.Int64

	lastUsed atomic.Int64

	createdAt time.Time
}

// SessionPool maintains multiple authenticated TLS sessions.
type SessionPool struct {
	cfg     SessionPoolConfig
	factory SessionFactory

	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex

	entries map[uint64]*sessionEntry

	nextID uint64

	creating int

	closed bool

	notify chan struct{}

	closeOnce sync.Once

	wg sync.WaitGroup

	lastCreateError atomic.Value
}

// NewSessionPool creates a session pool.
//
// It starts the maintenance goroutine but does not block on
// establishing network connections.
//
// Call Warmup before accepting local proxy traffic.
func NewSessionPool(
	parent context.Context,
	factory SessionFactory,
	cfg SessionPoolConfig,
) (*SessionPool, error) {
	if parent == nil {
		return nil, errors.New(
			"session pool context cannot be nil",
		)
	}

	if factory == nil {
		return nil, errors.New(
			"session factory cannot be nil",
		)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(parent)

	p := &SessionPool{
		cfg:     cfg,
		factory: factory,

		ctx:    ctx,
		cancel: cancel,

		entries: make(
			map[uint64]*sessionEntry,
		),

		notify: make(chan struct{}, 1),
	}

	p.wg.Add(1)

	go p.maintenanceLoop()

	return p, nil
}

// NewDefaultSessionPool creates a pool using default settings.
func NewDefaultSessionPool(
	parent context.Context,
	factory SessionFactory,
) (*SessionPool, error) {
	return NewSessionPool(
		parent,
		factory,
		DefaultSessionPoolConfig(),
	)
}

// signal wakes goroutines waiting for pool state changes.
func (p *SessionPool) signal() {
	select {
	case p.notify <- struct{}{}:

	default:
	}
}

// createSession creates and registers one authenticated session.
//
// reserve controls whether the new session immediately receives
// a stream reservation.
func (p *SessionPool) createSession(
	ctx context.Context,
	reserve bool,
) (*sessionEntry, error) {
	if p == nil {
		return nil, ErrPoolClosed
	}

	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()
		return nil, ErrPoolClosed
	}

	if len(p.entries)+p.creating >= p.cfg.MaxSessions {
		p.mu.Unlock()
		return nil, ErrPoolAtCapacity
	}

	p.creating++

	p.mu.Unlock()

	session, err := p.factory(ctx)

	if err != nil {
		p.mu.Lock()

		p.creating--

		p.mu.Unlock()

		p.signal()

		p.lastCreateError.Store(err.Error())

		return nil, fmt.Errorf(
			"create authenticated session: %w",
			err,
		)
	}

	if session == nil {
		p.mu.Lock()

		p.creating--

		p.mu.Unlock()

		p.signal()

		return nil, errors.New(
			"session factory returned nil session",
		)
	}

	if !session.Healthy() {
		_ = session.Close()

		p.mu.Lock()

		p.creating--

		p.mu.Unlock()

		p.signal()

		return nil, ErrSessionClosed
	}

	now := time.Now()

	entry := &sessionEntry{
		session:   session,
		createdAt: now,
	}

	entry.lastUsed.Store(now.UnixNano())

	p.mu.Lock()

	p.creating--

	if p.closed {
		p.mu.Unlock()

		_ = session.Close()

		p.signal()

		return nil, ErrPoolClosed
	}

	if len(p.entries) >= p.cfg.MaxSessions {
		p.mu.Unlock()

		_ = session.Close()

		p.signal()

		return nil, ErrPoolAtCapacity
	}

	p.nextID++

	entry.id = p.nextID

	if reserve {
		entry.reservations.Store(1)
	}

	p.entries[entry.id] = entry

	p.mu.Unlock()

	p.signal()

	return entry, nil
}

// Warmup establishes the minimum number of authenticated sessions.
//
// The function returns an error if any required session cannot
// be established.
//
// It should be called before the local proxy starts accepting traffic.
func (p *SessionPool) Warmup(
	ctx context.Context,
) error {
	if p == nil {
		return ErrPoolClosed
	}

	if ctx == nil {
		return errors.New(
			"context cannot be nil",
		)
	}

	for {
		p.mu.Lock()

		if p.closed {
			p.mu.Unlock()
			return ErrPoolClosed
		}

		current := len(p.entries) + p.creating

		if current >= p.cfg.MinWarmSessions {
			p.mu.Unlock()
			return nil
		}

		p.mu.Unlock()

		if err := ctx.Err(); err != nil {
			return err
		}

		_, err := p.createSession(ctx, false)
		if err != nil {
			return fmt.Errorf(
				"session pool warmup: %w",
				err,
			)
		}
	}
}

// effectiveLoad returns active streams plus pending reservations.
func (p *SessionPool) effectiveLoad(
	entry *sessionEntry,
) int {
	if entry == nil {
		return 0

	}

	return entry.session.Load() +
		int(entry.reservations.Load())
}

// available checks whether an entry can accept another stream.
func (p *SessionPool) available(
	entry *sessionEntry,
) bool {
	if entry == nil {
		return false
	}

	if !entry.session.Healthy() {
		return false
	}

	if !entry.session.CanOpenStream() {
		return false
	}

	return p.effectiveLoad(entry) <
		p.cfg.MaxStreamsPerSession
}

// selectEntryLocked chooses the least-loaded available session.
//
// Caller must hold p.mu.
func (p *SessionPool) selectEntryLocked(class TrafficClass) *sessionEntry {
	// The class argument remains for API compatibility. Both classes now
	// distribute new streams by count + send debt; existing streams never move.
	_ = class
	var selected *sessionEntry
	var best int64
	for _, entry := range p.entries {
		if !p.available(entry) {
			continue
		}
		score := p.loadScore(entry)
		if selected == nil || score < best || (score == best && entry.id < selected.id) {
			selected, best = entry, score
		}
	}
	return selected
}

func (p *SessionPool) loadScore(entry *sessionEntry) int64 {
	const streamWeight = 256 << 10
	return int64(p.effectiveLoad(entry))*streamWeight + entry.session.UnacknowledgedBytes()
}

// acquire reserves one session for an outgoing logical stream.
func (p *SessionPool) acquire(
	ctx context.Context,
	class TrafficClass,
) (*sessionEntry, error) {
	if p == nil {
		return nil, ErrPoolClosed
	}

	if ctx == nil {
		return nil, errors.New(
			"context cannot be nil",
		)
	}

	if class != TrafficInteractive &&
		class != TrafficBulk {
		return nil, errors.New(
			"invalid traffic class",
		)
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := p.ctx.Err(); err != nil {
			return nil, ErrPoolClosed
		}

		p.mu.Lock()

		if p.closed {
			p.mu.Unlock()
			return nil, ErrPoolClosed
		}

		entry := p.selectEntryLocked(class)
		canCreate := len(p.entries)+p.creating < p.cfg.MaxSessions
		if entry != nil && (!canCreate || p.loadScore(entry) == 0) {
			entry.reservations.Add(1)
			entry.lastUsed.Store(time.Now().UnixNano())
			p.mu.Unlock()
			return entry, nil
		}
		if entry != nil && canCreate {
			p.mu.Unlock()
			newEntry, err := p.createSession(ctx, true)
			if err == nil {
				return newEntry, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// If an extra connection fails, fall back to a healthy existing
			// one instead of rejecting a stream or spinning on repeated dials.
			p.mu.Lock()
			entry = p.selectEntryLocked(class)
			if entry != nil && !p.closed {
				entry.reservations.Add(1)
				entry.lastUsed.Store(time.Now().UnixNano())
				p.mu.Unlock()
				return entry, nil
			}
			p.mu.Unlock()
			if !errors.Is(err, ErrPoolAtCapacity) {
				return nil, err
			}
			continue
		}

		if canCreate {
			p.mu.Unlock()

			newEntry, err := p.createSession(
				ctx,
				true,
			)
			if err == nil {
				return newEntry, nil
			}

			if errors.Is(err, ErrPoolClosed) {
				return nil, err
			}

			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			// Another concurrent caller may have created
			// a usable session. Retry before returning.
			select {
			case <-p.notify:
			default:
			}

			continue
		}

		p.mu.Unlock()

		timer := time.NewTimer(
			p.cfg.WaitInterval,
		)

		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}

			return nil, ctx.Err()

		case <-p.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}

			}

			return nil, ErrPoolClosed

		case <-p.notify:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}

		case <-timer.C:
		}
	}
}

// release removes a reservation after stream creation.
func (p *SessionPool) release(
	entry *sessionEntry,
) {
	if p == nil || entry == nil {
		return
	}

	for {
		current := entry.reservations.Load()

		if current <= 0 {
			break
		}

		if entry.reservations.CompareAndSwap(
			current,
			current-1,
		) {
			break

		}
	}

	entry.lastUsed.Store(time.Now().UnixNano())

	p.signal()
}

// OpenStream opens a TCP stream using the selected session.
//
// The least-loaded session is selected for interactive traffic.
// Bulk traffic is preferentially consolidated into a busier session.
func (p *SessionPool) OpenStream(
	ctx context.Context,
	destination protocol.Address,
) (*Stream, error) {
	return p.OpenStreamWithClass(
		ctx,
		destination,
		TrafficInteractive,
	)
}

// OpenBulkStream opens a TCP stream assigned to the bulk traffic class.
func (p *SessionPool) OpenBulkStream(
	ctx context.Context,
	destination protocol.Address,
) (*Stream, error) {
	return p.OpenStreamWithClass(
		ctx,
		destination,
		TrafficBulk,
	)
}

// OpenStreamWithClass opens a stream using a specified traffic class.
func (p *SessionPool) OpenStreamWithClass(

	ctx context.Context,
	destination protocol.Address,
	class TrafficClass,
) (*Stream, error) {
	if err := destination.Validate(); err != nil {
		return nil, err
	}

	for {
		entry, err := p.acquire(ctx, class)
		if err != nil {
			return nil, err
		}

		stream, openErr := entry.session.OpenStream(
			ctx,
			destination,
		)

		p.release(entry)

		if openErr == nil {
			return stream, nil
		}

		if errors.Is(openErr, ErrSessionClosed) ||
			errors.Is(openErr, ErrSessionExpired) ||
			errors.Is(openErr, ErrSessionCapacity) ||
			errors.Is(openErr, ErrSessionReuseLimit) {

			p.removeEntry(entry.id, true)

			if err := ctx.Err(); err != nil {
				return nil, err
			}

			continue

		}

		return nil, openErr
	}
}

// SelectSession returns the least-loaded healthy session.
//
// Unlike acquire, this method does not reserve a TCP stream slot.
// It is intended for session-level operations such as creating
// independent UDP managers.
func (p *SessionPool) SelectSession() (*Session, error) {
	if p == nil {
		return nil, ErrPoolClosed
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, ErrPoolClosed
	}

	var selected *sessionEntry

	for _, entry := range p.entries {
		if !entry.session.Healthy() {
			continue
		}

		if selected == nil ||
			p.loadScore(entry) <
				p.loadScore(selected) {
			selected = entry
		}
	}

	if selected == nil {
		return nil, ErrPoolNoSession
	}

	selected.lastUsed.Store(time.Now().UnixNano())

	return selected.session, nil
}

// removeEntry removes one session from the pool.
//
// When closeSession is true, the underlying connection is closed.
func (p *SessionPool) removeEntry(
	id uint64,
	closeSession bool,
) {
	if p == nil {
		return
	}

	p.mu.Lock()

	entry := p.entries[id]

	if entry == nil {
		p.mu.Unlock()
		return
	}

	delete(p.entries, id)

	p.mu.Unlock()

	if closeSession {
		_ = entry.session.Close()
	}

	p.signal()
}

// Prune removes expired, unhealthy and excess idle sessions.
func (p *SessionPool) Prune() int {
	if p == nil {
		return 0
	}

	now := time.Now()

	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()
		return 0
	}

	remove := make(
		[]*sessionEntry,
		0,
	)

	for id, entry := range p.entries {
		unhealthy := !entry.session.Healthy()

		idleDuration := now.Sub(
			time.Unix(
				0,
				entry.lastUsed.Load(),
			),
		)

		idle := entry.session.Load() == 0 &&
			entry.reservations.Load() == 0 &&
			idleDuration >= p.cfg.IdleTimeout

		excessIdle := idle && len(p.entries) > p.cfg.MinWarmSessions
		exhausted := entry.session.Load() == 0 && entry.reservations.Load() == 0 &&
			entry.session.TotalStreams() >= entry.session.reuseLimit

		if unhealthy || excessIdle || exhausted {
			delete(p.entries, id)
			remove = append(remove, entry)
		}
	}

	p.mu.Unlock()

	for _, entry := range remove {
		_ = entry.session.Close()
	}

	if len(remove) > 0 {
		p.signal()
	}

	return len(remove)
}

// maintenanceLoop periodically checks session health and idle state.
func (p *SessionPool) maintenanceLoop() {
	defer p.wg.Done()

	ticker := time.NewTicker(
		p.cfg.CheckInterval,
	)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return

		case <-ticker.C:
			p.Prune()
		}
	}
}

// Count returns the number of sessions currently registered.
func (p *SessionPool) Count() int {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.entries)
}

// CreatingCount returns the number of session factories
// currently executing.
func (p *SessionPool) CreatingCount() int {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.creating
}

// ActiveStreamCount returns the total number of active streams.
func (p *SessionPool) ActiveStreamCount() int {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	total := 0

	for _, entry := range p.entries {
		total += entry.session.Load()
	}

	return total
}

// TotalReservationCount returns the number of pending stream
// allocations across all sessions.
func (p *SessionPool) TotalReservationCount() int64 {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	var total int64

	for _, entry := range p.entries {
		total += entry.reservations.Load()
	}

	return total
}

// LastCreateError returns the most recent session creation error.
//
// The returned value is nil if no creation has failed.
func (p *SessionPool) LastCreateError() error {
	if p == nil {
		return ErrPoolClosed

	}

	value := p.lastCreateError.Load()
	if value == nil {
		return nil
	}

	message, ok := value.(string)
	if !ok || message == "" {
		return nil
	}

	return errors.New(message)
}

// Healthy reports whether the pool is open and has at least
// one healthy session.
func (p *SessionPool) Healthy() bool {
	if p == nil {
		return false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return false
	}

	for _, entry := range p.entries {
		if entry.session.Healthy() {
			return true
		}
	}

	return false
}

// Close terminates the pool and closes all underlying sessions.
func (p *SessionPool) Close() error {
	if p == nil {
		return nil
	}

	p.closeOnce.Do(func() {
		p.mu.Lock()

		p.closed = true

		entries := make(
			[]*sessionEntry,
			0,
			len(p.entries),
		)

		for _, entry := range p.entries {
			entries = append(entries, entry)
		}

		clear(p.entries)

		p.mu.Unlock()

		p.cancel()

		p.signal()

		for _, entry := range entries {
			_ = entry.session.Close()
		}

		p.wg.Wait()
	})

	return nil
}
