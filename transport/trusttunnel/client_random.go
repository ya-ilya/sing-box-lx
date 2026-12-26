package trusttunnel

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/hkdf"
)

// ClientRandomSize is the length of TLS ClientHello.Random in bytes.
const ClientRandomSize = 32

// ParseClientRandomRule parses a TrustTunnel client_random rule in the form
// "<hex_prefix>" or "<hex_prefix>/<hex_mask>" (up to 32 bytes).
func ParseClientRandomRule(rule string) (prefix []byte, mask []byte, err error) {
	prefixHex, maskHex, hasMask := strings.Cut(rule, "/")
	if prefixHex == "" {
		return nil, nil, E.New("trusttunnel: empty client_random prefix")
	}
	prefix, err = hex.DecodeString(prefixHex)
	if err != nil {
		return nil, nil, E.Cause(err, "trusttunnel: invalid client_random prefix")
	}
	if len(prefix) == 0 || len(prefix) > ClientRandomSize {
		return nil, nil, E.New("trusttunnel: client_random prefix length must be 1..", ClientRandomSize, " bytes")
	}
	if hasMask {
		if maskHex == "" {
			return nil, nil, E.New("trusttunnel: empty client_random mask")
		}
		mask, err = hex.DecodeString(maskHex)
		if err != nil {
			return nil, nil, E.Cause(err, "trusttunnel: invalid client_random mask")
		}
		if len(mask) != len(prefix) {
			return nil, nil, E.New("trusttunnel: client_random mask length (", len(mask), ") must match prefix length (", len(prefix), ")")
		}
	} else {
		mask = bytes.Repeat([]byte{0xff}, len(prefix))
	}
	return prefix, mask, nil
}

// NewClientRandomMaskGenerator returns a generator that builds 32-byte
// ClientHello.Random values with the masked prefix bits applied over crypto/rand.
func NewClientRandomMaskGenerator(rule string) (func() ([]byte, error), error) {
	prefix, mask, err := ParseClientRandomRule(rule)
	if err != nil {
		return nil, err
	}
	return func() ([]byte, error) {
		rnd := make([]byte, ClientRandomSize)
		if _, err := rand.Read(rnd); err != nil {
			return nil, err
		}
		for i := range prefix {
			rnd[i] = (rnd[i] &^ mask[i]) | (prefix[i] & mask[i])
		}
		return rnd, nil
	}, nil
}

// NewClientRandomAuthKeyGenerator returns a generator that builds 32-byte
// ClientHello.Random values proving knowledge of authKeyHex for sni:
//   - random[0:16] = crypto/rand
//   - derived = HKDF-SHA256(secret=authKey, salt=random[0:16], info=nil, len=16)
//   - key = SHA256(sni)[0:16]
//   - random[16:32] = AES-128-ECB(key, derived)
func NewClientRandomAuthKeyGenerator(authKeyHex string, sni string) (func() ([]byte, error), error) {
	if sni == "" {
		return nil, E.New("trusttunnel: client_random_auth_key requires non-empty SNI")
	}
	authKey, err := hex.DecodeString(authKeyHex)
	if err != nil {
		return nil, E.Cause(err, "trusttunnel: invalid client_random_auth_key")
	}
	if len(authKey) == 0 {
		return nil, E.New("trusttunnel: empty client_random_auth_key")
	}
	sniHash := sha256.Sum256([]byte(sni))
	block, err := aes.NewCipher(sniHash[:16])
	if err != nil {
		return nil, err
	}
	return func() ([]byte, error) {
		rnd := make([]byte, ClientRandomSize)
		if _, err := rand.Read(rnd[:16]); err != nil {
			return nil, err
		}
		var derived [16]byte
		reader := hkdf.New(sha256.New, authKey, rnd[:16], nil)
		if _, err := io.ReadFull(reader, derived[:]); err != nil {
			return nil, err
		}
		block.Encrypt(rnd[16:32], derived[:])
		return rnd, nil
	}, nil
}

// NewClientRandomGenerator returns the ClientHello.Random generator for the
// given options, or nil when neither is set. authKey takes priority over
// clientRandom when both are provided.
func NewClientRandomGenerator(clientRandom string, authKey string, sni string) (func() ([]byte, error), error) {
	if authKey != "" {
		return NewClientRandomAuthKeyGenerator(authKey, sni)
	}
	if clientRandom != "" {
		return NewClientRandomMaskGenerator(clientRandom)
	}
	return nil, nil
}
