// Package relay centralizes buffer sizing and preserves kernel TCP copy paths.
package relay

import (
	"io"
	"net"
	"sync"
)

const DefaultBufferSize = 256 << 10

var buffers = sync.Pool{New: func() any { b := make([]byte, DefaultBufferSize); return &b }}

type readerOnly struct{ io.Reader }
type writerOnly struct{ io.Writer }

// Copy uses Go's TCPConn WriterTo/ReaderFrom optimizations (splice on
// supported Linux TCP-to-TCP paths). TLS and logical streams cannot use
// splice; hide optional fast interfaces there so they do not silently
// replace our configured buffer with a smaller generic allocation.
func Copy(dst io.Writer, src io.Reader, size int) (int64, error) {
	if _, ok := dst.(*net.TCPConn); ok {
		if _, ok := src.(*net.TCPConn); ok {
			return io.Copy(dst, src)
		}
	}
	if size <= 0 {
		size = DefaultBufferSize
	}
	if size == DefaultBufferSize {
		p := buffers.Get().(*[]byte)
		defer func() { clear(*p); buffers.Put(p) }()
		return io.CopyBuffer(writerOnly{dst}, readerOnly{src}, *p)
	}
	b := make([]byte, size)
	defer clear(b)
	return io.CopyBuffer(writerOnly{dst}, readerOnly{src}, b)
}
