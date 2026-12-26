package trusttunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/net/http2"
)

// TestHTTP2Preface reads the client connection preface off the wire.
func TestHTTP2Preface(t *testing.T) {
	serverTLS, clientTLS := newTestTLS(t)
	serverTLS.config.NextProtos = []string{http2.NextProtoTLS}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := NewClient(ClientOptions{
		Dialer:    &testDialer{},
		Server:    M.SocksaddrFromNet(listener.Addr()),
		TLSConfig: clientTLS,
		Username:  testUsername,
		Password:  testPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	type result struct {
		session sessionConn
		err     error
	}
	done := make(chan result, 1)
	go func() {
		session, err := client.connectHTTP2(testContext(t))
		done <- result{session, err}
	}()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tlsConn := tls.Server(conn, serverTLS.config)
	if err = tlsConn.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err = io.ReadFull(tlsConn, preface); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(preface, []byte(http2.ClientPreface)) {
		t.Fatalf("preface %q", preface)
	}
	framer := http2.NewFramer(io.Discard, tlsConn)
	frame, err := framer.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settingsFrame, ok := frame.(*http2.SettingsFrame)
	if !ok {
		t.Fatalf("first frame %v, expected SETTINGS", frame.Header())
	}
	var settings []http2.Setting
	settingsFrame.ForeachSetting(func(setting http2.Setting) error {
		settings = append(settings, setting)
		return nil
	})
	// Chrome sends 1:65536;2:0;4:6291456;6:262144. x/net fixes the order and
	// always adds MAX_FRAME_SIZE (Transport.MaxReadFrameSize unset clips to the
	// spec minimum).
	expected := []http2.Setting{
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingInitialWindowSize, Val: chromeStreamWindow},
		{ID: http2.SettingMaxFrameSize, Val: 16384},
		{ID: http2.SettingMaxHeaderListSize, Val: chromeMaxHeaderListSize},
		{ID: http2.SettingHeaderTableSize, Val: chromeHeaderTableSize},
	}
	if len(settings) != len(expected) {
		t.Fatalf("SETTINGS %v, expected %v", settings, expected)
	}
	for i := range expected {
		if settings[i] != expected[i] {
			t.Fatalf("SETTINGS %v, expected %v", settings, expected)
		}
	}
	frame, err = framer.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	windowUpdate, ok := frame.(*http2.WindowUpdateFrame)
	if !ok {
		t.Fatalf("second frame %v, expected WINDOW_UPDATE", frame.Header())
	}
	if windowUpdate.StreamID != 0 || windowUpdate.Increment != chromeConnectionWindow {
		t.Fatalf("WINDOW_UPDATE stream %d increment %d, expected stream 0 increment %d", windowUpdate.StreamID, windowUpdate.Increment, chromeConnectionWindow)
	}
	t.Logf("SETTINGS %v WINDOW_UPDATE %d", settings, windowUpdate.Increment)
	connected := <-done
	if connected.err != nil {
		t.Fatal(connected.err)
	}
	connected.session.close()
}

func TestAntiDPIConn(t *testing.T) {
	clientRaw, serverConn := net.Pipe()
	defer clientRaw.Close()
	defer serverConn.Close()

	clientConn := &antiDPIConn{Conn: clientRaw}

	type readResult struct {
		data []byte
		at   time.Time
		err  error
	}
	reads := make(chan readResult, 4)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := serverConn.Read(buf)
			if err != nil {
				reads <- readResult{err: err}
				return
			}
			reads <- readResult{data: bytes.Clone(buf[:n]), at: time.Now()}
		}
	}()

	// An empty write must not consume the first-write trigger.
	if n, err := clientConn.Write(nil); err != nil || n != 0 {
		t.Fatalf("empty write: n=%d err=%v", n, err)
	}
	if empty := <-reads; empty.err != nil || len(empty.data) != 0 {
		t.Fatalf("empty read: data=%q err=%v", empty.data, empty.err)
	}

	payload := []byte("hello world")
	n, err := clientConn.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("first write: n=%d err=%v, want n=%d", n, err, len(payload))
	}

	first := <-reads
	if first.err != nil {
		t.Fatalf("first read: %v", first.err)
	}
	if string(first.data) != "h" {
		t.Fatalf("first read = %q, want %q", first.data, "h")
	}

	second := <-reads
	if second.err != nil {
		t.Fatalf("second read: %v", second.err)
	}
	if string(second.data) != "ello world" {
		t.Fatalf("second read = %q, want %q", second.data, "ello world")
	}
	if gap := second.at.Sub(first.at); gap < antiDPIDelay {
		t.Fatalf("pause between first byte and remainder = %s, want >= %s", gap, antiDPIDelay)
	}

	// Subsequent writes pass through without splitting.
	next := []byte("second write")
	if n, err := clientConn.Write(next); err != nil || n != len(next) {
		t.Fatalf("second write: n=%d err=%v", n, err)
	}
	third := <-reads
	if third.err != nil {
		t.Fatalf("third read: %v", third.err)
	}
	if string(third.data) != "second write" {
		t.Fatalf("third read = %q, want %q", third.data, "second write")
	}
}
