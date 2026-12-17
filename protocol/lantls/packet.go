package lantls

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	lanprotocol "github.com/sagernet/sing-box/protocol/lantls/client/protocol"
	lansession "github.com/sagernet/sing-box/protocol/lantls/client/session"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	packetUDPIdleTimeout = 60 * time.Second
	packetReadBufferSize = 512
)

type packetData struct {
	data        []byte
	destination M.Socksaddr
}

type packetAssociation struct {
	destination M.Socksaddr
	association *lansession.UDPAssociation
}

// packetConn implements net.PacketConn on top of lantls
// UDP-over-stream associations, mirroring the standalone client's
// UDP proxy semantics: one association per destination, bound to
// one UDP manager on one authenticated session.
type packetConn struct {
	outbound *Outbound

	ctx    context.Context
	cancel context.CancelFunc

	mu             sync.Mutex
	manager        *lansession.UDPManager
	managerSession *lansession.Session
	associations   map[string]*packetAssociation

	readCh chan packetData

	closeOnce sync.Once
	closed    chan struct{}
}

func newPacketConn(ctx context.Context, outbound *Outbound) *packetConn {
	connCtx, cancel := context.WithCancel(ctx)
	return &packetConn{
		outbound:     outbound,
		ctx:          connCtx,
		cancel:       cancel,
		associations: make(map[string]*packetAssociation),
		readCh:       make(chan packetData, packetReadBufferSize),
		closed:       make(chan struct{}),
	}
}

func (c *packetConn) ensureManagerLocked() (*lansession.UDPManager, error) {
	session, err := c.outbound.pool.SelectSession()
	if err != nil {
		if werr := c.outbound.pool.Warmup(c.ctx); werr != nil {
			return nil, werr
		}
		session, err = c.outbound.pool.SelectSession()
		if err != nil {
			return nil, err
		}
	}

	if c.manager != nil && c.managerSession == session && session.Healthy() {
		return c.manager, nil
	}

	// The bound session changed or died: drop all associations.
	for key, entry := range c.associations {
		_ = entry.association.Close()
		delete(c.associations, key)
	}
	if c.manager != nil {
		_ = c.manager.Close()
	}

	manager, err := lansession.NewUDPClientManager(session, packetUDPIdleTimeout)
	if err != nil {
		return nil, err
	}

	c.manager = manager
	c.managerSession = session

	return manager, nil
}

func (c *packetConn) getAssociation(destination M.Socksaddr) (*packetAssociation, error) {
	key := destination.String()

	c.mu.Lock()
	defer c.mu.Unlock()

	if entry := c.associations[key]; entry != nil {
		return entry, nil
	}

	manager, err := c.ensureManagerLocked()
	if err != nil {
		return nil, err
	}

	association, err := manager.OpenClient(c.ctx, lanprotocol.Address{
		Host: destination.AddrString(),
		Port: destination.Port,
	})
	if err != nil {
		return nil, err
	}

	entry := &packetAssociation{
		destination: destination,
		association: association,
	}
	c.associations[key] = entry

	go c.receiveLoop(entry)

	return entry, nil
}

func (c *packetConn) receiveLoop(entry *packetAssociation) {
	for {
		datagram, err := entry.association.Receive(c.ctx)
		if err != nil {
			c.mu.Lock()
			if c.associations[entry.destination.String()] == entry {
				delete(c.associations, entry.destination.String())
			}
			c.mu.Unlock()
			return
		}

		select {
		case c.readCh <- packetData{data: datagram, destination: entry.destination}:
		case <-c.closed:
			return
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	default:
	}

	select {
	case packet := <-c.readCh:
		n := copy(p, packet.data)
		return n, socksaddrToUDPAddr(packet.destination), nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-c.ctx.Done():
		return 0, nil, c.ctx.Err()
	}
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}

	destination := M.ParseSocksaddr(addr.String())
	if !destination.IsValid() {
		return 0, errors.New("lantls: invalid UDP destination")
	}

	entry, err := c.getAssociation(destination)
	if err != nil {
		return 0, err
	}

	payload := append([]byte(nil), p...)

	if err := entry.association.Send(c.ctx, payload); err != nil {
		c.mu.Lock()
		if c.associations[destination.String()] == entry {
			delete(c.associations, destination.String())
		}
		c.mu.Unlock()
		_ = entry.association.Close()
		return 0, err
	}

	return len(p), nil
}

func (c *packetConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.cancel()

		c.mu.Lock()
		for key, entry := range c.associations {
			_ = entry.association.Close()
			delete(c.associations, key)
		}
		if c.manager != nil {
			_ = c.manager.Close()
			c.manager = nil
		}
		c.mu.Unlock()
	})
	return nil
}

func (c *packetConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero}
}

func (c *packetConn) SetDeadline(t time.Time) error      { return nil }
func (c *packetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *packetConn) SetWriteDeadline(t time.Time) error { return nil }

func socksaddrToUDPAddr(destination M.Socksaddr) net.Addr {
	if destination.IsIP() {
		return &net.UDPAddr{
			IP:   destination.Addr.AsSlice(),
			Port: int(destination.Port),
		}
	}
	return &udpAddrString{address: destination.String()}
}

type udpAddrString struct {
	address string
}

func (a *udpAddrString) Network() string { return "udp" }
func (a *udpAddrString) String() string  { return a.address }
