package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

const (
	DefaultUDPIdleTimeout = 60 * time.Second
	MaxUDPDatagramSize    = 65507
	DefaultUDPQueueSize   = 64
	UDPReadBufferSize     = MaxUDPDatagramSize
)

var (
	ErrUDPManagerClosed = errors.New(
		"UDP manager is closed",
	)

	ErrUDPAssociationClosed = errors.New(
		"UDP association is closed",
	)

	ErrUDPInvalidFrame = errors.New(

		"invalid UDP frame",
	)

	ErrUDPInvalidDatagram = errors.New(
		"invalid UDP datagram",
	)

	ErrUDPAddressMismatch = errors.New(
		"UDP destination address mismatch",
	)

	ErrUDPAssociationExists = errors.New(
		"UDP association already exists",
	)

	ErrUDPAssociationNotFound = errors.New(
		"UDP association not found",
	)

	ErrUDPQueueFull = errors.New(
		"UDP receive queue is full",
	)
)

type udpManagerRole uint8

const (
	udpRoleServer udpManagerRole = iota + 1
	udpRoleClient
)

// UDPManager manages UDP associations multiplexed over a Session.
type UDPManager struct {
	session *Session

	role        udpManagerRole
	idleTimeout time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	mu sync.RWMutex

	associations map[uint32]*UDPAssociation

	closed bool

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// UDPAssociation represents one UDP destination mapped to one
// logical stream ID.
//
// Server-side associations own a connected UDP socket.
//
// Client-side associations receive returned datagrams through
// the recv channel.
type UDPAssociation struct {
	manager *UDPManager

	streamID uint32
	target   protocol.Address

	conn net.Conn

	recv chan []byte

	mu sync.RWMutex

	closed bool

	lastActivity time.Time

	writeMu sync.Mutex

	closeOnce sync.Once

	// abortOnce is separate from closeOnce: Close() calls
	// removeAssociation, which calls abort(); sharing one
	// sync.Once across that nested call deadlocks (found by
	// udp_panic_regression_test.go, 2026-12-18).
	abortOnce sync.Once
}

// NewUDPServerManager creates a server-side UDP forwarding manager.
func NewUDPServerManager(
	session *Session,
	idleTimeout time.Duration,
) (*UDPManager, error) {
	return newUDPManager(
		session,
		udpRoleServer,
		idleTimeout,
	)
}

// NewUDPClientManager creates a client-side UDP association manager.
func NewUDPClientManager(
	session *Session,
	idleTimeout time.Duration,
) (*UDPManager, error) {
	return newUDPManager(
		session,
		udpRoleClient,
		idleTimeout,
	)
}

// newUDPManager initializes the manager.
func newUDPManager(
	session *Session,
	role udpManagerRole,
	idleTimeout time.Duration,
) (*UDPManager, error) {
	if session == nil {
		return nil, errors.New(

			"UDP session cannot be nil",
		)
	}

	if idleTimeout <= 0 {
		return nil, errors.New(
			"UDP idle timeout must be positive",
		)
	}

	if role != udpRoleServer &&
		role != udpRoleClient {
		return nil, errors.New(
			"invalid UDP manager role",
		)
	}

	if !session.Healthy() {
		return nil, ErrSessionClosed
	}

	ctx, cancel := context.WithCancel(session.ctx)

	manager := &UDPManager{
		session:     session,
		role:        role,
		idleTimeout: idleTimeout,

		ctx:    ctx,
		cancel: cancel,

		associations: make(
			map[uint32]*UDPAssociation,
		),
	}

	// Route incoming CmdUDP frames for this session to this
	// manager. Without this, responses are silently dropped by
	// the session frame dispatcher.
	session.AttachUDPManager(manager)

	return manager, nil

}

// OpenClient creates a new client-side UDP association.
//
// The returned stream ID is allocated from the same stream ID
// namespace used by TCP streams.
//
// No explicit SYN frame is sent. The first UDP frame creates
// the server-side association.
func (m *UDPManager) OpenClient(
	ctx context.Context,
	target protocol.Address,
) (*UDPAssociation, error) {
	if m == nil {
		return nil, ErrUDPManagerClosed
	}

	if ctx == nil {
		return nil, errors.New(
			"context cannot be nil",
		)
	}

	if m.role != udpRoleClient {
		return nil, errors.New(
			"OpenClient is only available on client managers",
		)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := target.Validate(); err != nil {
		return nil, err
	}

	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()
		return nil, ErrUDPManagerClosed
	}

	m.mu.Unlock()

	m.session.mu.Lock()

	if m.session.closed {
		m.session.mu.Unlock()
		return nil, ErrSessionClosed
	}

	if time.Since(m.session.createdAt) >=
		m.session.maxLifetime {
		m.session.mu.Unlock()
		return nil, ErrSessionExpired
	}

	if len(m.session.streams)+len(m.associations) >=
		m.session.maxStreams {
		m.session.mu.Unlock()
		return nil, ErrSessionCapacity
	}

	if m.session.totalStreams >=
		m.session.reuseLimit {
		m.session.mu.Unlock()
		return nil, ErrSessionReuseLimit
	}

	streamID := m.session.nextStreamID

	if streamID == 0 ||

		streamID > protocol.MaxStreamID-2 {
		m.session.mu.Unlock()
		return nil, ErrStreamIDExhausted
	}

	m.session.nextStreamID += 2
	m.session.totalStreams++

	m.session.mu.Unlock()

	association := &UDPAssociation{
		manager:  m,
		streamID: streamID,
		target:   target,

		recv: make(
			chan []byte,
			DefaultUDPQueueSize,
		),

		lastActivity: time.Now(),
	}

	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()

		association.abort()

		return nil, ErrUDPManagerClosed
	}

	m.associations[streamID] = association

	m.mu.Unlock()

	return association, nil
}

// HandleFrame dispatches an incoming UDP frame.
//
// Server managers forward datagrams to remote UDP destinations.
//
// Client managers deliver returned datagrams to the corresponding
// UDP association.
func (m *UDPManager) HandleFrame(
	frame *protocol.Frame,
) error {
	if m == nil {
		return ErrUDPManagerClosed
	}

	if frame == nil ||
		frame.Command != protocol.CmdUDP ||
		frame.StreamID == protocol.ControlStreamID {
		return ErrUDPInvalidFrame
	}

	target, datagram, err := DecodeUDPDatagram(
		frame.Payload,
	)
	if err != nil {
		return err
	}

	if m.role == udpRoleServer {
		return m.handleServerDatagram(
			frame.StreamID,
			target,
			datagram,
		)
	}

	return m.handleClientDatagram(
		frame.StreamID,
		target,
		datagram,
	)
}

// handleServerDatagram creates or reuses a remote UDP socket.
func (m *UDPManager) handleServerDatagram(
	streamID uint32,
	target protocol.Address,
	datagram []byte,
) error {
	m.mu.RLock()

	if m.closed {
		m.mu.RUnlock()
		return ErrUDPManagerClosed
	}

	association := m.associations[streamID]

	m.mu.RUnlock()

	if association == nil {
		var err error

		association, err = m.createServerAssociation(
			streamID,
			target,
		)
		if err != nil {
			return err
		}
	} else if !sameUDPAddress(
		association.target,
		target,
	) {
		return ErrUDPAddressMismatch
	}

	return association.writeDatagram(datagram)
}

// createServerAssociation creates a connected UDP socket.
//
// Duplicate creation is handled safely when multiple UDP frames
// for the same stream arrive concurrently.
func (m *UDPManager) createServerAssociation(
	streamID uint32,
	target protocol.Address,
) (*UDPAssociation, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}

	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()
		return nil, ErrUDPManagerClosed
	}

	if existing := m.associations[streamID]; existing != nil {
		m.mu.Unlock()

		if !sameUDPAddress(existing.target, target) {
			return nil, ErrUDPAddressMismatch
		}

		return existing, nil
	}

	if len(m.associations) >= m.session.maxStreams {

		m.mu.Unlock()
		return nil, ErrSessionCapacity
	}

	m.mu.Unlock()

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	conn, err := dialer.DialContext(
		m.ctx,
		"udp",
		target.String(),
	)
	if err != nil {
		return nil, fmt.Errorf(
			"dial UDP destination %s: %w",
			target.String(),
			err,
		)
	}

	association := &UDPAssociation{
		manager: m,
		target:  target,
		conn:    conn,

		streamID: streamID,

		recv: make(
			chan []byte,
			DefaultUDPQueueSize,
		),

		lastActivity: time.Now(),
	}

	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()
		_ = conn.Close()

		return nil, ErrUDPManagerClosed
	}

	if existing := m.associations[streamID]; existing != nil {
		m.mu.Unlock()

		_ = conn.Close()

		if !sameUDPAddress(existing.target, target) {
			return nil, ErrUDPAddressMismatch
		}

		return existing, nil
	}

	m.associations[streamID] = association

	m.wg.Add(1)

	m.mu.Unlock()

	go association.serverReadLoop()

	return association, nil
}

// handleClientDatagram delivers a response to the matching
// client-side association.
func (m *UDPManager) handleClientDatagram(

	streamID uint32,
	target protocol.Address,
	datagram []byte,
) error {
	m.mu.RLock()

	if m.closed {
		m.mu.RUnlock()
		return ErrUDPManagerClosed
	}

	association := m.associations[streamID]

	m.mu.RUnlock()

	if association == nil {
		return ErrUDPAssociationNotFound
	}

	if !sameUDPAddress(
		association.target,
		target,
	) {
		return ErrUDPAddressMismatch
	}

	return association.deliver(datagram)
}

// serverReadLoop receives datagrams from the remote UDP endpoint
// and returns them through the authenticated TLS session.
func (a *UDPAssociation) serverReadLoop() {
	if a == nil {
		return
	}

	// Snapshot the conn once. Close/abort never nil the field
	// (they close the conn instead), and this loop must never
	// dereference a.conn racily: a nil here caused the
	// 2026-12-18 08:57 server panic.
	conn := a.conn
	if conn == nil {
		return
	}

	defer a.manager.wg.Done()

	defer a.manager.removeAssociation(a.streamID)

	buffer := make([]byte, UDPReadBufferSize)

	defer clear(buffer)

	for {
		if err := conn.SetReadDeadline(
			time.Now().Add(a.manager.idleTimeout),
		); err != nil {
			return
		}

		n, err := conn.Read(buffer)

		if err != nil {
			if timeoutErr, ok := err.(net.Error); ok &&
				timeoutErr.Timeout() {
				return
			}

			if errors.Is(err, net.ErrClosed) ||
				errors.Is(err, io.EOF) {
				return
			}

			return
		}

		if n <= 0 || n > MaxUDPDatagramSize {
			continue
		}

		a.touch()

		payload, err := EncodeUDPDatagram(
			a.target,

			buffer[:n],
		)
		if err != nil {
			return
		}

		frame := &protocol.Frame{
			Command:  protocol.CmdUDP,
			StreamID: a.streamID,
			Payload:  payload,
		}

		if err := a.manager.session.sendFrame(
			a.manager.ctx,
			frame,
		); err != nil {
			return
		}
	}
}

// Send sends one UDP datagram to the association's destination.
//
// Datagram boundaries are preserved. One call produces exactly
// one UDP frame.
func (a *UDPAssociation) Send(
	ctx context.Context,
	datagram []byte,
) error {
	if a == nil {
		return ErrUDPAssociationClosed
	}

	if ctx == nil {
		return errors.New(
			"context cannot be nil",
		)

	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return ErrUDPInvalidDatagram
	}

	if a.manager.role != udpRoleClient {
		return errors.New(
			"Send is only available on client associations",
		)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	a.mu.RLock()

	closed := a.closed

	a.mu.RUnlock()

	if closed {
		return ErrUDPAssociationClosed
	}

	payload, err := EncodeUDPDatagram(
		a.target,
		datagram,
	)
	if err != nil {
		return err
	}

	frame := &protocol.Frame{
		Command: protocol.CmdUDP,

		StreamID: a.streamID,
		Payload:  payload,
	}

	if err := a.manager.session.sendFrame(
		ctx,
		frame,
	); err != nil {
		return fmt.Errorf(
			"send UDP frame: %w",
			err,
		)
	}

	a.touch()

	return nil
}

// Receive waits for one complete UDP datagram.
//
// The returned slice belongs to the caller and can be modified.
func (a *UDPAssociation) Receive(
	ctx context.Context,
) ([]byte, error) {
	if a == nil {
		return nil, ErrUDPAssociationClosed
	}

	if ctx == nil {
		return nil, errors.New(
			"context cannot be nil",
		)
	}

	select {
	case data := <-a.recv:

		a.touch()

		return data, nil

	case <-a.manager.ctx.Done():
		return nil, ErrUDPManagerClosed

	case <-a.manager.session.done:
		return nil, ErrSessionClosed

	case <-ctx.Done():
		return nil, ctx.Err()

	case <-a.manager.associationDone(a):
		return nil, ErrUDPAssociationClosed
	}
}

// deliver queues one incoming UDP datagram.
func (a *UDPAssociation) deliver(
	datagram []byte,
) error {
	if a == nil {
		return ErrUDPAssociationClosed
	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return ErrUDPInvalidDatagram
	}

	copyData := append([]byte(nil), datagram...)

	a.mu.Lock()

	if a.closed {
		a.mu.Unlock()

		clear(copyData)

		return ErrUDPAssociationClosed
	}

	a.lastActivity = time.Now()

	a.mu.Unlock()

	select {
	case a.recv <- copyData:
		return nil

	case <-a.manager.ctx.Done():
		clear(copyData)
		return ErrUDPManagerClosed

	default:
		clear(copyData)
		return ErrUDPQueueFull
	}
}

// writeDatagram writes one datagram to the connected UDP socket.
func (a *UDPAssociation) writeDatagram(
	datagram []byte,
) error {
	if a == nil {
		return ErrUDPAssociationClosed
	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return ErrUDPInvalidDatagram
	}

	a.writeMu.Lock()

	defer a.writeMu.Unlock()

	a.mu.RLock()

	closed := a.closed

	conn := a.conn

	a.mu.RUnlock()

	if closed || conn == nil {
		return ErrUDPAssociationClosed
	}

	n, err := conn.Write(datagram)
	if err != nil {
		return fmt.Errorf(
			"write remote UDP datagram: %w",
			err,
		)
	}

	if n != len(datagram) {
		return io.ErrShortWrite
	}

	a.touch()

	return nil
}

// touch updates the association's idle timestamp.
func (a *UDPAssociation) touch() {
	if a == nil {
		return
	}

	a.mu.Lock()

	if !a.closed {
		a.lastActivity = time.Now()
	}

	a.mu.Unlock()
}

// LastActivity returns the last activity time.
func (a *UDPAssociation) LastActivity() time.Time {
	if a == nil {
		return time.Time{}
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.lastActivity
}

// StreamID returns the association's logical stream ID.
func (a *UDPAssociation) StreamID() uint32 {
	if a == nil {
		return 0
	}

	return a.streamID
}

// Destination returns the associated UDP destination.
func (a *UDPAssociation) Destination() protocol.Address {
	if a == nil {
		return protocol.Address{}
	}

	return a.target
}

// Close closes the association and removes it from the manager.
func (a *UDPAssociation) Close() error {
	if a == nil {
		return nil
	}

	a.closeOnce.Do(func() {
		a.mu.Lock()

		a.closed = true

		conn := a.conn

		a.mu.Unlock()

		if conn != nil {
			_ = conn.Close()
		}

		a.manager.removeAssociation(a.streamID)

		for {
			select {
			case data := <-a.recv:
				clear(data)

			default:
				return
			}
		}
	})

	return nil
}

// abort terminates an association without recursively removing it.

func (a *UDPAssociation) abort() {
	if a == nil {
		return
	}

	a.abortOnce.Do(func() {
		a.mu.Lock()

		a.closed = true

		conn := a.conn

		a.mu.Unlock()

		if conn != nil {
			_ = conn.Close()
		}
	})
}

// removeAssociation removes an association from the manager.
func (m *UDPManager) removeAssociation(streamID uint32) {
	if m == nil {
		return
	}

	m.mu.Lock()

	association := m.associations[streamID]

	if association != nil {
		delete(m.associations, streamID)
	}

	m.mu.Unlock()

	if association != nil {
		association.abort()
	}
}

// associationDone returns a channel closed when the association
// is removed or its manager terminates.
func (m *UDPManager) associationDone(
	association *UDPAssociation,
) <-chan struct{} {
	ch := make(chan struct{})

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-m.ctx.Done():
				return

			case <-m.session.done:
				return

			case <-ticker.C:
				m.mu.RLock()

				current := m.associations[association.streamID]

				m.mu.RUnlock()

				if current != association {
					return
				}

				association.mu.RLock()
				closed := association.closed
				association.mu.RUnlock()

				if closed {
					return
				}
			}
		}
	}()

	return ch
}

// SweepIdle removes associations that have been idle longer
// than the configured idle timeout.
//
// This method can be called periodically by a maintenance loop.
func (m *UDPManager) SweepIdle() int {
	if m == nil {
		return 0
	}

	now := time.Now()

	m.mu.RLock()

	stale := make([]*UDPAssociation, 0)

	for _, association := range m.associations {
		association.mu.RLock()

		idle := now.Sub(association.lastActivity)

		association.mu.RUnlock()

		if idle >= m.idleTimeout {

			stale = append(stale, association)
		}
	}

	m.mu.RUnlock()

	for _, association := range stale {
		m.removeAssociation(association.streamID)
	}

	return len(stale)
}

// Count returns the number of active UDP associations.
func (m *UDPManager) Count() int {
	if m == nil {
		return 0
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.associations)
}

// Close closes all UDP associations and terminates the manager.
func (m *UDPManager) Close() error {
	if m == nil {
		return nil
	}

	m.closeOnce.Do(func() {
		m.mu.Lock()

		m.closed = true

		associations := make(

			[]*UDPAssociation,
			0,
			len(m.associations),
		)

		for _, association := range m.associations {
			associations = append(
				associations,
				association,
			)
		}

		clear(m.associations)

		m.mu.Unlock()

		m.cancel()

		for _, association := range associations {
			association.abort()
		}

		m.wg.Wait()
	})

	return nil
}

// EncodeUDPDatagram encodes one UDP datagram.
//
// Format:
//
//	Address + Datagram
//
// The address uses the SOCKS5-compatible encoding implemented
// by protocol.EncodeAddress.
func EncodeUDPDatagram(

	target protocol.Address,
	datagram []byte,
) ([]byte, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return nil, ErrUDPInvalidDatagram
	}

	addressBytes, err := protocol.EncodeAddress(target)
	if err != nil {
		return nil, err
	}

	if len(addressBytes)+len(datagram) >
		16<<20 {
		return nil, ErrUDPInvalidDatagram
	}

	payload := make(
		[]byte,
		0,
		len(addressBytes)+len(datagram),
	)

	payload = append(payload, addressBytes...)
	payload = append(payload, datagram...)

	return payload, nil
}

// DecodeUDPDatagram decodes an address-prefixed UDP datagram.
func DecodeUDPDatagram(
	payload []byte,

) (protocol.Address, []byte, error) {
	if len(payload) < 1 {
		return protocol.Address{},
			nil,
			ErrUDPInvalidFrame
	}

	var addressLength int

	switch payload[0] {
	case protocol.AddressTypeIPv4:
		addressLength = 1 + 4 + 2

	case protocol.AddressTypeIPv6:
		addressLength = 1 + 16 + 2

	case protocol.AddressTypeDomain:
		if len(payload) < 2 {
			return protocol.Address{},
				nil,
				ErrUDPInvalidFrame
		}

		domainLength := int(payload[1])

		if domainLength < 1 ||
			domainLength > protocol.MaxDomainLength {
			return protocol.Address{},
				nil,
				ErrUDPInvalidFrame
		}

		addressLength = 1 + 1 + domainLength + 2

	default:
		return protocol.Address{},
			nil,

			ErrUDPInvalidFrame
	}

	if len(payload) <= addressLength {
		return protocol.Address{},
			nil,
			ErrUDPInvalidDatagram
	}

	target, err := protocol.DecodeAddress(
		payload[:addressLength],
	)
	if err != nil {
		return protocol.Address{},
			nil,
			fmt.Errorf(
				"decode UDP destination: %w",
				err,
			)
	}

	datagram := payload[addressLength:]

	if len(datagram) > MaxUDPDatagramSize {
		return protocol.Address{},
			nil,
			ErrUDPInvalidDatagram
	}

	return target, datagram, nil
}

// sameUDPAddress compares two normalized UDP destinations.
func sameUDPAddress(
	a protocol.Address,
	b protocol.Address,
) bool {

	if a.Port != b.Port {
		return false
	}

	hostA := strings.ToLower(a.Host)
	hostB := strings.ToLower(b.Host)

	ipA := net.ParseIP(hostA)
	ipB := net.ParseIP(hostB)

	if ipA != nil && ipB != nil {
		return ipA.Equal(ipB)
	}

	return hostA == hostB
}
