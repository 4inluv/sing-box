package session

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

// --- correction path (unit, net.Pipe) ---

// TestOptimisticCorrectionAppliesServerSettings feeds a session
// created from cached parameters a CmdServerSettings correction
// frame and verifies the authoritative values replace the cached
// ones: session limits outright, flow windows by clamped delta,
// and the confirmation channel closes.
func TestOptimisticCorrectionAppliesServerSettings(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	cached := &V2Settings{StreamWindow: 1000, SessionWindow: 4000, MaxFrameSize: 16384, PaddingMode: "prefix"}
	options := sessionOptions{local: cached, peer: cached}

	sess, err := newConfiguredSession(clientEnd, nil, 1<<20, 4, time.Minute, 10, options)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	sess.settingsConfirm = make(chan struct{})
	sess.launch()

	sendLeft := func() int {
		sess.flow.mu.Lock()
		defer sess.flow.mu.Unlock()
		return sess.flow.sendLeft
	}

	if got := sendLeft(); got != 4000 {
		t.Fatalf("initial session sendLeft = %d, want 4000", got)
	}

	authoritative := ServerSettings{
		IdleTimeoutSeconds: 300,
		MaxStreams:         7,
		ReuseLimit:         99,
		V2:                 &V2Settings{StreamWindow: 2500, SessionWindow: 9000, MaxFrameSize: 16384, PaddingMode: "prefix"},
	}

	frame, err := NewServerSettingsFrame(authoritative)
	if err != nil {
		t.Fatalf("build server settings frame: %v", err)
	}

	if err := protocol.WriteFrame(peerEnd, frame, 1<<20); err != nil {
		t.Fatalf("write correction frame: %v", err)
	}

	select {
	case <-sess.settingsConfirm:
	case <-time.After(2 * time.Second):
		t.Fatal("settings confirmation did not arrive")
	}

	if got := sess.peerSettings().StreamWindow; got != 2500 {
		t.Errorf("peer stream window = %d, want 2500", got)
	}

	if got := sendLeft(); got != 9000 {
		t.Errorf("session sendLeft = %d, want 9000 after correction", got)
	}

	sess.mu.Lock()
	maxStreams, reuse := sess.maxStreams, sess.reuseLimit
	sess.mu.Unlock()

	if maxStreams != 7 || reuse != 99 {
		t.Errorf("limits = (%d, %d), want (7, 99)", maxStreams, reuse)
	}

	// A stream created after the correction starts with the
	// authoritative stream window.
	st := newStream(sess, 1)
	if st.sendLeft != 2500 {
		t.Errorf("new stream sendLeft = %d, want 2500", st.sendLeft)
	}
}

// TestServerSettingsIgnoredOnPlainSession verifies the pre-v3
// behaviour is preserved for sessions that are not awaiting a
// correction: a stray CmdServerSettings frame is ignored.
func TestServerSettingsIgnoredOnPlainSession(t *testing.T) {
	clientEnd, peerEnd := net.Pipe()
	defer peerEnd.Close()

	sess, err := NewSession(clientEnd, 1<<20, 4, time.Minute, 10)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	frame, err := NewServerSettingsFrame(ServerSettings{IdleTimeoutSeconds: 300, MaxStreams: 3, ReuseLimit: 5})
	if err != nil {
		t.Fatal(err)
	}

	if err := protocol.WriteFrame(peerEnd, frame, 1<<20); err != nil {
		t.Fatal(err)
	}

	// Give the read loop a chance to process it; the session must
	// stay alive and unchanged.
	time.Sleep(100 * time.Millisecond)

	select {
	case <-sess.Done():
		t.Fatal("session closed by a stray server-settings frame")
	default:
	}

	sess.mu.Lock()
	maxStreams := sess.maxStreams
	sess.mu.Unlock()

	if maxStreams != 4 {
		t.Errorf("maxStreams = %d, want unchanged 4", maxStreams)
	}
}

// --- writeLoop burst coalescing (item 5) ---

type countingConn struct {
	net.Conn
	writes atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

// TestWriteLoopCoalescesBursts enqueues a burst of frames and
// verifies they leave in far fewer connection writes than frames
// (one buffered flush per queue drain), and that a lone frame is
// flushed immediately, without any hold-back delay.
func TestWriteLoopCoalescesBursts(t *testing.T) {
	clientRaw, peerEnd := net.Pipe()
	defer peerEnd.Close()

	conn := &countingConn{Conn: clientRaw}

	sess, err := newConfiguredSession(conn, nil, 1<<20, 64, time.Minute, 1000, defaultSessionOptions(1<<20))
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer sess.Close()

	ctx := context.Background()

	// Enqueue the whole burst before the writer starts, so the
	// writer provably faces a full queue: with coalescing the
	// burst leaves in one buffered flush per drain instead of
	// one write per frame. Control frames are used because the
	// queue deliberately backpressures data frames at two per
	// stream.
	const burst = 48

	for i := 0; i < burst; i++ {
		frame := &protocol.Frame{Command: protocol.CmdHeartRequest, StreamID: protocol.ControlStreamID, Payload: []byte("x")}
		if err := sess.queue.enqueue(ctx, sess.done, nil, frame); err != nil {
			t.Fatalf("enqueue frame %d: %v", i, err)
		}
	}

	sess.launch()

	// Drain the peer side continuously.
	readErr := make(chan error, 1)
	go func() {
		for {
			if _, err := protocol.ReadFrame(peerEnd, 1<<20); err != nil {
				readErr <- err
				return
			}
		}
	}()

	// Wait for the burst to drain.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !sess.queue.hasPending() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	if got := conn.writes.Load(); got >= burst/2 {
		t.Errorf("burst of %d frames took %d connection writes; want coalesced (< %d)", burst, got, burst/2)
	}

	// A lone frame must be flushed promptly: read it back with a
	// tight deadline on a fresh session pair.
	client2, peer2 := net.Pipe()
	defer peer2.Close()

	sess2, err := NewSession(client2, 1<<20, 4, time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()

	frame := &protocol.Frame{Command: protocol.CmdPSH, StreamID: 1, Payload: []byte("y")}
	if err := sess2.sendFrame(ctx, frame); err != nil {
		t.Fatal(err)
	}

	_ = peer2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := protocol.ReadFrame(peer2, 1<<20); err != nil {
		t.Errorf("lone frame not flushed promptly: %v", err)
	}
}

