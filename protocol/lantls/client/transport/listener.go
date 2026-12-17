package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

var (
	ErrListenerClosed = errors.New("TLS listener is closed")
)

// TLSListener wraps a TCP listener with TLS 1.3.
type TLSListener struct {
	listener net.Listener

	config *tls.Config

	handshakeTimeout time.Duration

	mu     sync.RWMutex
	closed bool

	closeOnce sync.Once
	closeErr  error
}

// NewTLSListener creates a TLS listener.
//
// The underlying listener remains owned by TLSListener and will
// be closed when TLSListener.Close is called.
func NewTLSListener(
	listener net.Listener,
	config *tls.Config,
	handshakeTimeout time.Duration,
) (*TLSListener, error) {
	if listener == nil {
		return nil, errors.New("underlying listener cannot be nil")
	}

	if config == nil {
		return nil, errors.New("TLS configuration cannot be nil")
	}

	if handshakeTimeout <= 0 {
		return nil, errors.New("handshake timeout must be positive")
	}

	cloned, err := CloneTLSConfig(config)
	if err != nil {
		return nil, fmt.Errorf(
			"clone TLS configuration: %w",
			err,
		)
	}

	if len(cloned.Certificates) == 0 &&
		cloned.GetCertificate == nil {
		return nil, errors.New(
			"TLS server certificate is not configured",
		)
	}

	return &TLSListener{
		listener:         listener,
		config:           cloned,
		handshakeTimeout: handshakeTimeout,
	}, nil
}

// Accept accepts a TCP connection and completes its TLS handshake.
//
// Connections with failed handshakes are closed and never returned.
func (l *TLSListener) Accept() (net.Conn, error) {
	if l == nil {
		return nil, errors.New("TLS listener is nil")
	}

	l.mu.RLock()
	closed := l.closed
	l.mu.RUnlock()

	if closed {
		return nil, ErrListenerClosed
	}

	rawConn, err := l.listener.Accept()
	if err != nil {
		l.mu.RLock()
		closed = l.closed

		l.mu.RUnlock()

		if closed {
			return nil, ErrListenerClosed
		}

		return nil, err
	}

	l.mu.RLock()
	closed = l.closed
	l.mu.RUnlock()

	if closed {
		_ = rawConn.Close()
		return nil, ErrListenerClosed
	}

	conn := tls.Server(
		rawConn,
		l.config.Clone(),
	)

	if err := conn.SetDeadline(
		time.Now().Add(l.handshakeTimeout),
	); err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"set TLS handshake deadline: %w",
			err,
		)
	}

	if err := conn.Handshake(); err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"TLS handshake: %w",
			err,
		)
	}

	state := conn.ConnectionState()

	if !state.HandshakeComplete {
		_ = conn.Close()

		return nil, errors.New(
			"TLS handshake did not complete",
		)
	}

	if state.Version != tls.VersionTLS13 {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"unsupported TLS version: 0x%04x",
			state.Version,
		)
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf(
			"clear TLS handshake deadline: %w",
			err,
		)
	}

	return conn, nil
}

// Close closes the TLS listener and its underlying TCP listener.
func (l *TLSListener) Close() error {
	if l == nil {
		return nil
	}

	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()

		l.closeErr = l.listener.Close()
	})

	return l.closeErr
}

// Addr returns the underlying listener address.
func (l *TLSListener) Addr() net.Addr {
	if l == nil || l.listener == nil {
		return nil
	}

	return l.listener.Addr()
}

// ServeTLS accepts TLS connections until the context is canceled.
//
// Each successfully accepted connection is passed to handler.
// The handler owns the returned connection and must eventually close it.
//
// Handler errors do not terminate the listener.
func ServeTLS(
	ctx context.Context,
	listener *TLSListener,
	handler func(context.Context, *tls.Conn),
) error {

	if ctx == nil {
		return errors.New("context cannot be nil")
	}

	if listener == nil {
		return errors.New("TLS listener cannot be nil")
	}

	if handler == nil {
		return errors.New("connection handler cannot be nil")
	}

	var (
		mu      sync.Mutex
		workers sync.WaitGroup
		closing bool
	)

	stop := make(chan struct{})

	// Close the listener when the context is canceled.
	go func() {
		select {
		case <-ctx.Done():
			mu.Lock()
			closing = true
			mu.Unlock()

			_ = listener.Close()

		case <-stop:
		}
	}()

	defer func() {
		close(stop)
		_ = listener.Close()

		workers.Wait()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			mu.Lock()
			isClosing := closing
			mu.Unlock()

			if ctx.Err() != nil || isClosing {
				return nil
			}

			if errors.Is(err, net.ErrClosed) {
				return nil
			}

			// Transient accept errors are returned to the caller.
			return fmt.Errorf("accept TLS connection: %w", err)
		}

		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			_ = conn.Close()
			continue
		}

		mu.Lock()

		if closing {
			mu.Unlock()
			_ = conn.Close()
			continue
		}

		workers.Add(1)

		mu.Unlock()

		go func(c *tls.Conn) {
			defer workers.Done()
			handler(ctx, c)
		}(tlsConn)
	}
}
