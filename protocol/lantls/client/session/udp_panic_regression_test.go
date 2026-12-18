package session

import (
	"context"
	"net"
	"testing"
	"time"
)

// Regression test for the 2026-12-18 08:57 production panic
// (JP lantls-server, SIGSEGV in UDPAssociation.serverReadLoop
// at udp.go:533): Close/abort used to set a.conn = nil while
// serverReadLoop and writeDatagram dereferenced it without a
// nil check. The fix snapshots the conn and never nils it;
// closing the conn is what terminates the read loop.
//
// This test hammers Close concurrently with the read loop and
// with writers. Before the fix it panics within a few
// iterations; run with -race for the full check.
func TestUDPAssociationCloseDuringReadLoop(t *testing.T) {
	// Silent endpoint: receives datagrams, never replies, so
	// the read loop never reaches the session send path.
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	for i := 0; i < 200; i++ {
		ctx, cancel := context.WithCancel(context.Background())

		m := &UDPManager{
			role:         udpRoleServer,
			idleTimeout:  5 * time.Millisecond,
			ctx:          ctx,
			cancel:       cancel,
			associations: make(map[uint32]*UDPAssociation),
		}

		conn, err := net.Dial("udp", listener.LocalAddr().String())
		if err != nil {
			cancel()
			t.Fatalf("dial: %v", err)
		}

		a := &UDPAssociation{
			manager:      m,
			streamID:     1,
			conn:         conn,
			recv:         make(chan []byte, DefaultUDPQueueSize),
			lastActivity: time.Now(),
		}
		m.associations[1] = a

		m.wg.Add(1)
		go a.serverReadLoop()

		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			for {
				if err := a.writeDatagram([]byte("x")); err != nil {
					return
				}
			}
		}()

		time.Sleep(2 * time.Millisecond)

		if err := a.Close(); err != nil {
			cancel()
			t.Fatalf("close: %v", err)
		}

		loopDone := make(chan struct{})
		go func() {
			m.wg.Wait()
			close(loopDone)
		}()

		select {
		case <-loopDone:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("iteration %d: read loop did not exit after Close", i)
		}

		<-writerDone
		cancel()
	}
}
