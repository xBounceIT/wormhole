package sockstun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingLogger struct {
	mu      sync.Mutex
	entries []string
}

func (l *recordingLogger) Logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, fmt.Sprintf(format, args...))
}

func (l *recordingLogger) contains(value string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(strings.Join(l.entries, "\n"), value)
}

type dialResult struct {
	connection net.Conn
	err        error
	address    string
	dialID     uint64
}

func (d *dialResult) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.address = network + " " + address
	d.dialID, _ = DialIDFromContext(ctx)
	return d.connection, d.err
}

func TestDialIDFromContext(t *testing.T) {
	if _, ok := DialIDFromContext(context.Background()); ok {
		t.Fatal("DialIDFromContext found an absent ID")
	}
	if _, ok := DialIDFromContext(context.WithValue(context.Background(), dialIDContextKey{}, uint64(0))); ok {
		t.Fatal("DialIDFromContext accepted zero")
	}
	if got, ok := DialIDFromContext(context.WithValue(context.Background(), dialIDContextKey{}, uint64(42))); !ok || got != 42 {
		t.Fatalf("DialIDFromContext = %d, %v", got, ok)
	}
}

func TestSanitizeReplyDetail(t *testing.T) {
	if got := sanitizeReplyDetail("  bad\r\nmessage\x7f  "); got != "bad  message" {
		t.Fatalf("sanitizeReplyDetail returned %q", got)
	}
	if got := sanitizeReplyDetail(" \r\n\t "); got != "" {
		t.Fatalf("sanitizeReplyDetail returned %q for whitespace", got)
	}
	long := strings.Repeat("a", 253) + "🔐suffix"
	got := sanitizeReplyDetail(long)
	if got != strings.Repeat("a", 253) {
		t.Fatalf("sanitizeReplyDetail produced invalid truncation of %d bytes", len([]byte(got)))
	}
}

func readExactly(t *testing.T, connection net.Conn, size int) []byte {
	t.Helper()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, size)
	if _, err := io.ReadFull(connection, buffer); err != nil {
		t.Fatalf("read %d bytes: %v", size, err)
	}
	return buffer
}

func runFailedRequest(t *testing.T, ctx context.Context, request []byte, dial Dialer) []byte {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		handle(ctx, server, dial, &recordingLogger{})
	}()

	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	if got := readExactly(t, client, 2); !bytes.Equal(got, []byte{0x05, 0x00}) {
		t.Fatalf("method reply = %v", got)
	}
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	<-done
	return reply
}

func TestHandleRejectsUnsupportedNegotiation(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		handle(context.Background(), server, &dialResult{}, &recordingLogger{})
	}()
	if _, err := client.Write([]byte{0x05, 0x02, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	if got := readExactly(t, client, 2); !bytes.Equal(got, []byte{0x05, 0xff}) {
		t.Fatalf("method rejection = %v", got)
	}
	_ = client.Close()
	<-done
}

func TestHandleRejectsUnsupportedCommandAndAddressType(t *testing.T) {
	reply := runFailedRequest(t, context.Background(), []byte{0x05, 0x02, 0x00, 0x01}, &dialResult{})
	if len(reply) != 10 || reply[1] != 0x07 {
		t.Fatalf("command rejection = %v", reply)
	}
	reply = runFailedRequest(t, context.Background(), []byte{0x05, 0x01, 0x00, 0x09}, &dialResult{})
	if len(reply) != 10 || reply[1] != 0x08 {
		t.Fatalf("address rejection = %v", reply)
	}
}

func TestHandleParsesTargetsAndReportsDialFailure(t *testing.T) {
	tests := []struct {
		name    string
		request []byte
		want    string
	}{
		{name: "IPv4", request: []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb}, want: "tcp 127.0.0.1:443"},
		{name: "domain", request: append([]byte{0x05, 0x01, 0x00, 0x03, 11}, append([]byte("example.com"), 0x00, 0x50)...), want: "tcp example.com:80"},
		{name: "mapped IPv6 on strict endpoint", request: append([]byte{0x05, 0x01, 0x00, 0x04}, append(net.ParseIP("::ffff:1.2.3.4").To16(), 0, 80)...), want: "tcp 1.2.3.4:80"},
		{name: "IPv6", request: append([]byte{0x05, 0x01, 0x00, 0x04}, append(net.ParseIP("::1").To16(), 0x20, 0xfb)...), want: "tcp [::1]:8443"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dial := &dialResult{err: errors.New("unreachable\r\nreason")}
			reply := runFailedRequest(t, context.Background(), test.request, dial)
			if dial.address != test.want || dial.dialID == 0 {
				t.Fatalf("dial = %q id=%d, want %q", dial.address, dial.dialID, test.want)
			}
			if len(reply) < 7 || reply[1] != 0x04 || reply[3] != 0x03 || bytes.ContainsAny(reply[5:len(reply)-2], "\r\n") {
				t.Fatalf("failure reply = %v", reply)
			}
		})
	}
}

func TestBrowserSOCKSPreservesMappedFamilyForPolicy(t *testing.T) {
	request := append([]byte{5, 1, 0, 4}, net.ParseIP("::ffff:1.2.3.4").To16()...)
	dial := &dialResult{err: errors.New("offline")}
	runFailedRequest(t, context.WithValue(context.Background(), browserEndpointKey{}, true), append(request, 0, 80), dial)
	if dial.address != "tcp [::ffff:1.2.3.4]:80" {
		t.Fatal(dial.address)
	}
}

func TestHandleConnectsAndPumpsBothDirections(t *testing.T) {
	client, server := net.Pipe()
	upstream, peer := net.Pipe()
	dial := &dialResult{connection: upstream}
	logger := &recordingLogger{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		handle(ctx, server, dial, logger)
	}()

	_, _ = client.Write([]byte{0x05, 0x01, 0x00})
	readExactly(t, client, 2)
	request := append([]byte{0x05, 0x01, 0x00, 0x03, 9}, append([]byte("host.test"), 0x1f, 0x90)...)
	_, _ = client.Write(request)
	if reply := readExactly(t, client, 10); reply[1] != 0x00 {
		t.Fatalf("success reply = %v", reply)
	}

	clientToPeer := make(chan []byte, 1)
	go func() { clientToPeer <- readExactly(t, peer, 4) }()
	_, _ = client.Write([]byte("ping"))
	if got := <-clientToPeer; string(got) != "ping" {
		t.Fatalf("upstream received %q", got)
	}
	peerToClient := make(chan error, 1)
	go func() {
		_, err := peer.Write([]byte("pong"))
		peerToClient <- err
	}()
	if got := readExactly(t, client, 4); string(got) != "pong" {
		t.Fatalf("client received %q", got)
	}
	if err := <-peerToClient; err != nil {
		t.Fatal(err)
	}
	if dial.address != "tcp host.test:8080" || dial.dialID == 0 || !logger.contains("connected") {
		t.Fatalf("dial=%q id=%d logs=%v", dial.address, dial.dialID, logger.entries)
	}

	cancel()
	_ = client.Close()
	_ = peer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handle did not stop after cancellation")
	}
}

func TestWriteReplyWithDetailFallsBackForEmptyDetail(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		writeReplyWithDetail(server, 0x04, "\r\n")
		_ = server.Close()
	}()
	if got := readExactly(t, client, 10); got[1] != 0x04 || got[3] != 0x01 {
		t.Fatalf("fallback reply = %v", got)
	}
	_ = client.Close()
	<-done
}

func TestServeAcceptsConnectionsUntilListenerCloses(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, listener, &dialResult{}, &recordingLogger{}) }()
	connection, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = connection.Write([]byte{0x04, 0x00})
	_ = connection.Close()
	cancel()
	_ = listener.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestOSDialerConnectsToLocalListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, _ := listener.Accept()
		accepted <- connection
	}()
	connection, err := (OSDialer{}).DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	peer := <-accepted
	if peer == nil {
		t.Fatal("listener did not accept the connection")
	}
	_ = peer.Close()
}

func TestShutdownClosesPartialHandshakeAndHalfClosedStream(t *testing.T) {
	for _, established := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		client, server := net.Pipe()
		upstream, peer := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			handle(ctx, server, &dialResult{connection: upstream}, &recordingLogger{})
		}()
		if established {
			client.Write([]byte{5, 1, 0})
			readExactly(t, client, 2)
			client.Write([]byte{5, 1, 0, 1, 10, 0, 0, 1, 0, 80})
			readExactly(t, client, 10)
			peer.Close()
		} else {
			client.Write([]byte{5})
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("shutdown stalled (established=%v)", established)
		}
		client.Close()
		server.Close()
		peer.Close()
		upstream.Close()
	}
}

// A tunnel can outlive an aborted HTTP or SSH connection. Its other socket
// may remain idle indefinitely, so the relay must not wait for tunnel shutdown.
type brokenReader struct{ net.Conn }

func (brokenReader) Read([]byte) (int, error) { return 0, net.ErrClosed }

func TestPumpReleasesIdlePeerAfterCopyFailure(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		client, server := net.Pipe()
		upstream, peer := net.Pipe()
		defer client.Close()
		defer server.Close()
		defer upstream.Close()
		defer peer.Close()
		if reverse {
			upstream = brokenReader{upstream}
		} else {
			server = brokenReader{server}
		}
		done := make(chan struct{})
		go func() {
			pump(context.Background(), server, upstream)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Errorf("copy failure left the other direction blocked (reverse=%v)", reverse)
		}
	}
}

func TestPumpPreservesReplyAfterRequestEOF(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pair := func() (*net.TCPConn, *net.TCPConn) {
		client, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { server.Close() })
		client.SetDeadline(time.Now().Add(3 * time.Second))
		return client.(*net.TCPConn), server.(*net.TCPConn)
	}
	client, server := pair()
	peer, upstream := pair()
	done := make(chan struct{})
	go func() { pump(context.Background(), server, upstream); close(done) }()
	send := func(from, to *net.TCPConn, data string) {
		if _, err := io.WriteString(from, data); err != nil {
			t.Fatal(err)
		}
		if err := from.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(to); err != nil || string(got) != data {
			t.Fatalf("read %d bytes, want %d: %v", len(got), len(data), err)
		}
	}
	send(client, peer, "request")
	send(peer, client, strings.Repeat("reply", 16384))
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pump did not complete after both EOFs")
	}
}
