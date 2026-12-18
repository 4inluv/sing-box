package session

import (
	"context"
	"errors"
	"sync"

	"github.com/sagernet/sing-box/protocol/lantls/client/protocol"
)

// fairQueue bounds queued data frames globally and per stream. Non-data
// frames retain per-stream FIFO ordering (SYN, SYNACK, FIN, RST). Credit
// updates have a separate coalescing lane so readers never block on writers.
// One complete frame is the scheduling quantum. Streams are never migrated.
type fairQueue struct {
	mu           sync.Mutex
	closed       bool
	space        chan struct{}
	wake         chan struct{}
	queues       map[uint32][]*protocol.Frame
	ready        []uint32
	updates      map[uint32]uint32
	dataCount    int
	controlCount int
	controlLimit int
	queuedBytes  int64
}

func newFairQueue(maxStreams int) *fairQueue {
	return &fairQueue{space: make(chan struct{}), wake: make(chan struct{}, 1), queues: make(map[uint32][]*protocol.Frame),
		updates: make(map[uint32]uint32), controlLimit: 4*maxStreams + defaultWriteQueueSize}
}

func (q *fairQueue) notifyWriterLocked() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *fairQueue) notifySpaceLocked() {
	close(q.space)
	q.space = make(chan struct{})
}

func stopped(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (q *fairQueue) enqueue(ctx context.Context, sessionDone, streamDone <-chan struct{}, f *protocol.Frame) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if stopped(sessionDone) {
			return ErrSessionClosed
		}
		if stopped(streamDone) {
			return ErrStreamClosed
		}
		q.mu.Lock()
		if q.closed || stopped(sessionDone) || stopped(streamDone) {
			q.mu.Unlock()
			return ErrSessionClosed
		}
		frames := q.queues[f.StreamID]
		data := f.IsDataFrame()
		if !data || (len(frames) < 2 && q.dataCount < defaultWriteQueueSize) {
			if !data && q.controlCount >= q.controlLimit {
				q.mu.Unlock()
				return errors.New("session control queue limit exceeded")
			}
			if len(frames) == 0 {
				q.ready = append(q.ready, f.StreamID)
			}
			q.queues[f.StreamID] = append(frames, f)
			if data {
				q.dataCount++
				q.queuedBytes += int64(len(f.Payload))
			} else {
				q.controlCount++
			}
			q.notifyWriterLocked()
			q.mu.Unlock()
			return nil
		}
		wake := q.space
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sessionDone:
			return ErrSessionClosed
		case <-streamDone:
			return ErrStreamClosed
		case <-wake:
		}
	}
}

func (q *fairQueue) update(id uint32, n int) {
	if n <= 0 {
		return
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	// Outstanding credit is capped at 256 MiB, so coalesced deltas
	// are bounded below uint32 overflow.
	q.updates[id] += uint32(n)
	q.notifyWriterLocked()
	q.mu.Unlock()
}

func (q *fairQueue) pop() (*protocol.Frame, <-chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, n := range q.updates {
		delete(q.updates, id)
		f, _ := protocol.NewWindowUpdate(id, n)
		return f, q.wake
	}
	if len(q.ready) == 0 {
		return nil, q.wake
	}
	id := q.ready[0]
	frames := q.queues[id]
	f := frames[0]
	frames[0] = nil
	frames = frames[1:]
	q.ready = q.ready[1:]
	if len(frames) == 0 {
		delete(q.queues, id)
	} else {
		q.queues[id] = frames
		q.ready = append(q.ready, id)
	}
	if f.IsDataFrame() {
		q.dataCount--
		q.queuedBytes -= int64(len(f.Payload))
	} else {
		q.controlCount--
	}
	q.notifySpaceLocked()
	return f, q.wake
}

func (q *fairQueue) bytes() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.queuedBytes
}

// release drops queued payload references once the session is closed.
func (q *fairQueue) release() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.queues = nil
	q.ready = nil
	q.updates = nil
	q.queuedBytes = 0
	q.dataCount = 0
	q.controlCount = 0
	q.notifySpaceLocked()
	q.notifyWriterLocked()
}

func (q *fairQueue) hasPending() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ready) > 0 || len(q.updates) > 0
}
