package tailnetd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// A stream begins with one line of JSON, the header, and carries bytes from then on.
//
// On dial.sock ProxyBox sends a DialHeader and reads a StreamReply before the bytes flow.
// On ProxyBox's inbound socket the daemon sends an InboundHeader for each connection a
// node accepted and reads a StreamReply; a refusal closes the connection.

// DialHeader asks for a connection from a node to a target.
type DialHeader struct {
	Node string `json:"node"`
	// Target is host:port; the host may be an address or a name the tailnet resolves.
	Target string `json:"target"`
}

// InboundHeader announces a connection a node accepted.
type InboundHeader struct {
	Node string `json:"node"`
	Port uint16 `json:"port"`
	// Peer is the other end's tailnet address and port.
	Peer string `json:"peer"`
}

// StreamReply answers a header.
type StreamReply struct {
	OK      bool   `json:"ok"`
	Code    string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// Longest header line accepted.
const maxHeader = 4096

// How long the other side has to send its header or reply.
const headerTimeout = 10 * time.Second

// readHeader reads one JSON line into v. What the reader buffered beyond the line is
// left in it, so the same reader must carry the bytes that follow.
func readHeader(conn net.Conn, r *bufio.Reader, v any) error {
	_ = conn.SetReadDeadline(time.Now().Add(headerTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	line, err := r.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return fmt.Errorf("header longer than %d bytes", maxHeader)
		}
		return fmt.Errorf("reading header: %w", err)
	}
	if err := json.Unmarshal(line, v); err != nil {
		return fmt.Errorf("header: %w", err)
	}
	return nil
}

// writeHeader writes v as one JSON line.
func writeHeader(conn net.Conn, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(headerTimeout))
	defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	_, err = conn.Write(append(line, '\n'))
	return err
}

// headerReader is the reader headers are read with; what it buffers past the header
// belongs to the stream, so it must carry the bytes that follow too.
type headerReader = bufio.Reader

// newHeaderReader is sized to the header limit.
func newHeaderReader(conn net.Conn) *headerReader {
	return bufio.NewReaderSize(conn, maxHeader)
}

type closeWriter interface {
	CloseWrite() error
}

// relayEnd is how a relay ended: the bytes carried each way, and what cut a direction
// short, nil when it ended with EOF. When one direction fails, both ends are closed, so
// the other direction fails too; the first error is the one that counts.
type relayEnd struct {
	toB, toA       int64
	errToB, errToA error
}

// failed says whether an error, rather than EOF, ended a direction.
func (e relayEnd) failed() bool {
	return e.errToB != nil || e.errToA != nil
}

// level is the log level for the end: an error is worth knowing about, EOF is routine.
func (e relayEnd) level() slog.Level {
	if e.failed() {
		return slog.LevelInfo
	}
	return slog.LevelDebug
}

// attrs are the end's log attributes, the a-to-b direction named aToB and the other bToA.
func (e relayEnd) attrs(aToB, bToA string) []any {
	attrs := []any{aToB, e.toB, bToA, e.toA}
	if e.errToB != nil {
		attrs = append(attrs, aToB+"_error", e.errToB.Error())
	}
	if e.errToA != nil {
		attrs = append(attrs, bToA+"_error", e.errToA.Error())
	}
	return attrs
}

// relay carries bytes both ways until both directions have ended, and tells how. The end
// of one direction is passed on as a half-close, so that protocols that end a request
// with EOF work; an error closes everything. aRead and bRead stand in for a and b when a
// header reader has bytes buffered; nil means to read the connection itself.
func relay(a net.Conn, aRead io.Reader, b net.Conn, bRead io.Reader) relayEnd {
	if aRead == nil {
		aRead = a
	}
	if bRead == nil {
		bRead = b
	}
	var end relayEnd
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		end.toB, end.errToB = copyThenHalfClose(b, aRead, a)
	}()
	go func() {
		defer wg.Done()
		end.toA, end.errToA = copyThenHalfClose(a, bRead, b)
	}()
	wg.Wait()
	a.Close()
	b.Close()
	return end
}

// copyThenHalfClose copies src into dst until EOF, then tells dst there is no more; on
// an error it closes both ends, which ends the other direction too. It returns the bytes
// copied and the error, if one ended it.
func copyThenHalfClose(dst net.Conn, src io.Reader, srcConn net.Conn) (int64, error) {
	n, err := io.Copy(dst, src)
	if err != nil {
		dst.Close()
		srcConn.Close()
		return n, err
	}
	if cw, ok := dst.(closeWriter); ok {
		if err := cw.CloseWrite(); err == nil {
			return n, nil
		}
	}
	dst.Close()
	return n, nil
}
