//go:build with_utls

package tls

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestUTLSClientRandomGenerator(t *testing.T) {
	t.Parallel()

	wantRandom := bytes.Repeat([]byte{0x42}, 32)
	wantRandom[0] = 0xde
	wantRandom[1] = 0xad
	wantRandom[30] = 0xbe
	wantRandom[31] = 0xef

	for _, alpn := range [][]string{{"h2"}, nil} {
		clientRaw, serverRaw := net.Pipe()

		var wireRandom []byte
		serverDone := make(chan error, 1)
		go func() {
			defer serverRaw.Close()
			buf := make([]byte, 4096)
			n, readErr := serverRaw.Read(buf)
			if readErr != nil {
				serverDone <- readErr
				return
			}
			// TLS record header (5) + Handshake header (4) + LegacyVersion (2) = 11 bytes before Random[32].
			if n >= 43 {
				wireRandom = bytes.Clone(buf[11:43])
			}
			serverDone <- nil
		}()

		clientConfig, err := NewUTLSClient(context.Background(), log.NewNOPFactory().Logger(), "127.0.0.1", option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: "random.test",
			Insecure:   true,
			ALPN:       badoption.Listable[string](alpn),
			UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		})
		require.NoError(t, err)
		clientConfig.(*UTLSClientConfig).SetClientRandomGenerator(func() ([]byte, error) {
			return bytes.Clone(wantRandom), nil
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = ClientHandshake(ctx, clientRaw, clientConfig)
		cancel()
		_ = clientRaw.Close()
		require.NoError(t, <-serverDone)
		require.Equal(t, wantRandom, wireRandom, "alpn=%v: wire ClientHello.Random must match generated 32 bytes", alpn)
	}
}

// TestUTLSClientRandomReconnect verifies that the generator on UTLSClientConfig
// is not cleared after the first connection and produces a fresh ClientHello.Random
// for every subsequent connection from the same config.
func TestUTLSClientRandomReconnect(t *testing.T) {
	t.Parallel()

	clientConfig, err := NewUTLSClient(context.Background(), log.NewNOPFactory().Logger(), "127.0.0.1", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "random.test",
		Insecure:   true,
		ALPN:       badoption.Listable[string]{"h2"},
		UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
	})
	require.NoError(t, err)
	clientConfig.(*UTLSClientConfig).SetClientRandomGenerator(func() ([]byte, error) {
		rnd := make([]byte, 32)
		_, err := rand.Read(rnd)
		if err != nil {
			return nil, err
		}
		rnd[0] = 0xaa
		rnd[1] = 0xbb
		return rnd, nil
	})

	captureRandom := func() []byte {
		clientRaw, serverRaw := net.Pipe()
		var wireRandom []byte
		serverDone := make(chan error, 1)
		go func() {
			defer serverRaw.Close()
			buf := make([]byte, 4096)
			n, readErr := serverRaw.Read(buf)
			if readErr != nil {
				serverDone <- readErr
				return
			}
			if n >= 43 {
				wireRandom = bytes.Clone(buf[11:43])
			}
			serverDone <- nil
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = ClientHandshake(ctx, clientRaw, clientConfig)
		cancel()
		_ = clientRaw.Close()
		require.NoError(t, <-serverDone)
		require.Len(t, wireRandom, 32)
		return wireRandom
	}

	first := captureRandom()
	second := captureRandom()
	require.Equal(t, []byte{0xaa, 0xbb}, first[:2])
	require.Equal(t, []byte{0xaa, 0xbb}, second[:2])
	require.NotEqual(t, first, second, "each connection from the same UTLSClientConfig must get a fresh random")
}
