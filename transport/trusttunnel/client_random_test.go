package trusttunnel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"

	"golang.org/x/crypto/hkdf"
)

func TestParseClientRandomRule(t *testing.T) {
	t.Parallel()

	prefix, mask, err := ParseClientRandomRule("aabbcc")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prefix, []byte{0xaa, 0xbb, 0xcc}) || !bytes.Equal(mask, []byte{0xff, 0xff, 0xff}) {
		t.Fatalf("got prefix=%x mask=%x", prefix, mask)
	}

	prefix, mask, err = ParseClientRandomRule("a0b0/f0f0")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prefix, []byte{0xa0, 0xb0}) || !bytes.Equal(mask, []byte{0xf0, 0xf0}) {
		t.Fatalf("got prefix=%x mask=%x", prefix, mask)
	}

	fullHex := strings.Repeat("ab", ClientRandomSize)
	prefix, mask, err = ParseClientRandomRule(fullHex)
	if err != nil || len(prefix) != ClientRandomSize || len(mask) != ClientRandomSize {
		t.Fatalf("32-byte rule failed: len=%d err=%v", len(prefix), err)
	}

	for _, bad := range []string{
		"",
		"/ff",
		"aabb/",
		"zz",
		"aabb/zz",
		"aabb/ff",
		"abc",
		strings.Repeat("ab", ClientRandomSize+1),
	} {
		if _, _, err := ParseClientRandomRule(bad); err == nil {
			t.Errorf("ParseClientRandomRule(%q) succeeded, want error", bad)
		}
	}
}

func TestClientRandomMaskGenerator(t *testing.T) {
	t.Parallel()

	gen, err := NewClientRandomMaskGenerator("a50f/f00f")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]struct{})
	for i := 0; i < 16; i++ {
		rnd, err := gen()
		if err != nil {
			t.Fatal(err)
		}
		if len(rnd) != ClientRandomSize {
			t.Fatalf("len = %d, want %d", len(rnd), ClientRandomSize)
		}
		if rnd[0]&0xf0 != 0xa0 {
			t.Fatalf("byte 0 = %02x, want high nibble a", rnd[0])
		}
		if rnd[1]&0x0f != 0x0f {
			t.Fatalf("byte 1 = %02x, want low nibble f", rnd[1])
		}
		seen[string(rnd[2:])] = struct{}{}
	}
	if len(seen) < 2 {
		t.Fatal("tail bytes are not random")
	}
}

func TestClientRandomAuthKeyGenerator(t *testing.T) {
	t.Parallel()

	const sni = "vpn.example.com"
	const authKeyHex = "00112233445566778899aabbccddeeff0011"
	authKey, err := hex.DecodeString(authKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	gen, err := NewClientRandomAuthKeyGenerator(authKeyHex, sni)
	if err != nil {
		t.Fatal(err)
	}
	rnd, err := gen()
	if err != nil {
		t.Fatal(err)
	}
	if len(rnd) != ClientRandomSize {
		t.Fatalf("len = %d, want %d", len(rnd), ClientRandomSize)
	}

	// Verify independently: decrypt rnd[16:32] with AES-128-ECB(SHA256(sni)[:16])
	// and compare with HKDF-SHA256(authKey, rnd[:16], nil, 16).
	sniHash := sha256.Sum256([]byte(sni))
	block, err := aes.NewCipher(sniHash[:16])
	if err != nil {
		t.Fatal(err)
	}
	var decrypted [16]byte
	block.Decrypt(decrypted[:], rnd[16:32])

	var expected [16]byte
	if _, err := io.ReadFull(hkdf.New(sha256.New, authKey, rnd[:16], nil), expected[:]); err != nil {
		t.Fatal(err)
	}
	if decrypted != expected {
		t.Fatalf("auth tag mismatch: decrypted=%x expected=%x", decrypted, expected)
	}

	if _, err := NewClientRandomAuthKeyGenerator(authKeyHex, ""); err == nil {
		t.Fatal("empty SNI accepted")
	}
	if _, err := NewClientRandomAuthKeyGenerator("not-hex", sni); err == nil {
		t.Fatal("invalid hex accepted")
	}
	if _, err := NewClientRandomAuthKeyGenerator("", sni); err == nil {
		t.Fatal("empty key accepted")
	}
}

func TestClientRandomPriority(t *testing.T) {
	t.Parallel()

	gen, err := NewClientRandomGenerator("ffffffff", "01020304", "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if gen == nil {
		t.Fatal("expected non-nil generator")
	}
	rnd, err := gen()
	if err != nil {
		t.Fatal(err)
	}
	// Verify it used auth_key (not the 0xffffffff prefix).
	sniHash := sha256.Sum256([]byte("vpn.example.com"))
	block, err := aes.NewCipher(sniHash[:16])
	if err != nil {
		t.Fatal(err)
	}
	var decrypted [16]byte
	block.Decrypt(decrypted[:], rnd[16:32])
	var expected [16]byte
	if _, err := io.ReadFull(hkdf.New(sha256.New, []byte{1, 2, 3, 4}, rnd[:16], nil), expected[:]); err != nil {
		t.Fatal(err)
	}
	if decrypted != expected {
		t.Fatal("auth_key did not take priority over client_random")
	}

	nilGen, err := NewClientRandomGenerator("", "", "vpn.example.com")
	if err != nil || nilGen != nil {
		t.Fatalf("expected nil, nil; got non-nil=%v, err=%v", nilGen != nil, err)
	}
}

type firstRandomReader struct {
	random []byte
	used   bool
}

func (r *firstRandomReader) Read(p []byte) (int, error) {
	if !r.used && len(p) == ClientRandomSize {
		r.used = true
		copy(p, r.random)
		return len(p), nil
	}
	return rand.Read(p)
}

// TestAntiDPIWithClientRandomAuthKey verifies the combined AntiDPI +
// client_random_auth_key flow on a TCP listener: the first TLS ClientHello byte
// arrives alone, the remainder arrives >= 25 ms later, and the reassembled
// ClientHello.Random passes HKDF + AES-128-ECB verification on the server.
func TestAntiDPIWithClientRandomAuthKey(t *testing.T) {
	t.Parallel()

	const sni = "localhost"
	const authKeyHex = "00112233445566778899aabbccddeeff"
	authKey, err := hex.DecodeString(authKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := NewClientRandomAuthKeyGenerator(authKeyHex, sni)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	type chunk struct {
		data []byte
		at   time.Time
	}
	serverResult := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer conn.Close()

		var chunks []chunk
		var assembled bytes.Buffer
		buf := make([]byte, 4096)
		for assembled.Len() < 43 {
			n, readErr := conn.Read(buf)
			if n > 0 {
				chunks = append(chunks, chunk{data: bytes.Clone(buf[:n]), at: time.Now()})
				assembled.Write(buf[:n])
			}
			if readErr != nil {
				break
			}
		}
		if len(chunks) < 2 {
			serverResult <- io.ErrUnexpectedEOF
			return
		}
		if len(chunks[0].data) != 1 || chunks[0].data[0] != 0x16 {
			serverResult <- io.ErrUnexpectedEOF
			return
		}
		if gap := chunks[1].at.Sub(chunks[0].at); gap < antiDPIDelay {
			t.Errorf("pause between first byte and remainder = %s, want >= %s", gap, antiDPIDelay)
		}
		raw := assembled.Bytes()
		if len(raw) < 43 {
			serverResult <- io.ErrUnexpectedEOF
			return
		}
		clientRandom := raw[11:43]
		sniHash := sha256.Sum256([]byte(sni))
		block, cipherErr := aes.NewCipher(sniHash[:16])
		if cipherErr != nil {
			serverResult <- cipherErr
			return
		}
		var decrypted [16]byte
		block.Decrypt(decrypted[:], clientRandom[16:32])
		var expected [16]byte
		if _, hkdfErr := io.ReadFull(hkdf.New(sha256.New, authKey, clientRandom[:16], nil), expected[:]); hkdfErr != nil {
			serverResult <- hkdfErr
			return
		}
		if decrypted != expected {
			t.Errorf("auth_key verification failed: decrypted=%x expected=%x", decrypted, expected)
		}
		serverResult <- nil
	}()

	_, clientTLS := newTestTLS(t)
	client, err := NewClient(ClientOptions{
		Dialer:    &testDialer{},
		Server:    M.SocksaddrFromNet(listener.Addr()),
		TLSConfig: clientTLS,
		Username:  testUsername,
		Password:  testPassword,
		AntiDPI:   true,
		TLSHandshake: func(ctx context.Context, conn net.Conn, config aTLS.Config) (aTLS.Conn, error) {
			rnd, genErr := gen()
			if genErr != nil {
				return nil, genErr
			}
			stdCfg, cfgErr := config.STDConfig()
			if cfgErr != nil {
				return nil, cfgErr
			}
			cloned := stdCfg.Clone()
			cloned.Rand = &firstRandomReader{random: rnd}
			tlsConn := tls.Client(conn, cloned)
			return tlsConn, tlsConn.HandshakeContext(ctx)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = client.connectHTTP2(ctx)

	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}
