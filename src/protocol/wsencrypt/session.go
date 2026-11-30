// Package wsencrypt implements the "com.microsoft.minecraft.wsencrypt" websocket
// subprotocol that Minecraft Bedrock / Education Edition uses when
// "Require Encrypted Websockets" is turned on.
//
// Protocol summary (reverse engineered, there is no public spec):
//
//  1. The client opens the websocket offering the subprotocol Subprotocol and the
//     server accepts it.
//  2. The server sends, in plaintext, a normal commandRequest whose command line is
//     `/enableencryption "<server public key>" "<salt>"`. The key is a DER (PKIX)
//     P-384 public key and the salt is 16 random bytes, both in UNPADDED base64.
//  3. The client replies, in plaintext, with a commandResponse whose body carries
//     its own base64 DER P-384 public key in "publicKey" (statusCode 0 on success).
//  4. Both sides compute the ECDH shared secret and derive
//     key = SHA-256(salt || sharedSecret), iv = key[:16].
//  5. From then on every message in both directions is AES-256-CFB8 encrypted. Each
//     direction is one continuous stream (the cipher state is NOT reset per message).
//     The ciphertext is sent in websocket TEXT frames, even though it is not valid UTF-8.
//
// The details above were cross-checked against github.com/Sandertv/mcwss, which is
// known to work against the real game client.
package wsencrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Subprotocol is the websocket subprotocol name negotiated for encrypted sessions.
const Subprotocol = "com.microsoft.minecraft.wsencrypt"

// CommandName is the (hidden) command used to start the key exchange.
const CommandName = "enableencryption"

// b64 is the base64 flavour used on the wire: standard alphabet, no padding.
var b64 = base64.RawStdEncoding

// decodeB64 decodes base64 with or without padding, since the client's flavour is
// not something we want to be strict about.
func decodeB64(s string) ([]byte, error) {
	return b64.DecodeString(strings.TrimRight(s, "="))
}

const saltSize = 16

// Mode selects how the ECDH shared secret is fed into the key derivation.
type Mode int

const (
	// ModeStandard hashes the full fixed-width (48 byte) shared secret.
	ModeStandard Mode = iota
	// ModeMCWSS matches github.com/Sandertv/mcwss, which hashes the secret as a
	// big.Int's minimal big-endian bytes, i.e. WITHOUT leading zero bytes. This only
	// differs from ModeStandard in about 1 of 256 handshakes.
	ModeMCWSS
)

// ParseMode converts "standard" (or "") and "mcwss" to a Mode.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "standard":
		return ModeStandard, nil
	case "mcwss":
		return ModeMCWSS, nil
	}
	return ModeStandard, fmt.Errorf("wsencrypt: unknown mode %q (want standard or mcwss)", s)
}

// Session holds the state of one encrypted websocket connection.
//
// Server side: NewSession -> send CommandLine() -> Complete(client public key) -> Encrypt/Decrypt.
// Client side: NewClientSession does the equivalent in one step (used by tests / fake clients).
//
// Encrypt and Decrypt are safe for concurrent use, but callers must make sure that
// "encrypt then write to the socket" happens atomically per connection, otherwise two
// goroutines can put ciphertext on the wire in a different order than it was produced.
type Session struct {
	mu   sync.Mutex
	priv *ecdh.PrivateKey
	salt []byte
	mode Mode
	enc  *cfb8
	dec  *cfb8
}

// ErrNotReady is returned when the key exchange has not finished yet.
var ErrNotReady = errors.New("wsencrypt: key exchange not complete")

// NewSession starts a server side session with a fresh P-384 key and random salt.
func NewSession() (*Session, error) {
	return NewSessionWithMode(ModeStandard)
}

// NewSessionWithMode is NewSession with an explicit shared-secret Mode.
func NewSessionWithMode(mode Mode) (*Session, error) {
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	s := newSession(priv, salt)
	s.mode = mode
	return s, nil
}

func newSession(priv *ecdh.PrivateKey, salt []byte) *Session {
	return &Session{priv: priv, salt: salt}
}

// PublicKey returns the unpadded base64 DER (PKIX) encoding of this session's public key.
func (s *Session) PublicKey() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(s.priv.PublicKey())
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(der), nil
}

// Salt returns the unpadded base64 encoding of the session salt.
func (s *Session) Salt() string {
	return b64.EncodeToString(s.salt)
}

// CommandLine returns the `/enableencryption` command line to send to the client.
func (s *Session) CommandLine() (string, error) {
	pub, err := s.PublicKey()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("/%s %q %q", CommandName, pub, s.Salt()), nil
}

// Complete finishes the key exchange using the client's base64 DER public key and
// switches the session into encrypted mode.
func (s *Session) Complete(peerPublicKey string) error {
	der, err := decodeB64(peerPublicKey)
	if err != nil {
		return fmt.Errorf("wsencrypt: peer public key is not base64: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("wsencrypt: bad peer public key: %w", err)
	}
	ecPub, ok := parsed.(interface {
		ECDH() (*ecdh.PublicKey, error)
	})
	if !ok {
		return errors.New("wsencrypt: peer public key is not an EC key")
	}
	peer, err := ecPub.ECDH()
	if err != nil {
		return fmt.Errorf("wsencrypt: peer public key unusable: %w", err)
	}
	if peer.Curve() != ecdh.P384() {
		return errors.New("wsencrypt: peer public key is not on P-384")
	}
	shared, err := s.priv.ECDH(peer)
	if err != nil {
		return fmt.Errorf("wsencrypt: ECDH failed: %w", err)
	}
	return s.start(shared)
}

func (s *Session) start(shared []byte) error {
	if s.mode == ModeMCWSS {
		shared = bytes.TrimLeft(shared, "\x00")
	}
	h := sha256.New()
	h.Write(s.salt)
	h.Write(shared)
	key := h.Sum(nil) // 32 bytes -> AES-256
	iv := key[:aes.BlockSize]

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enc = newCFB8(block, iv, false)
	s.dec = newCFB8(block, iv, true)
	return nil
}

// Ready reports whether the key exchange has completed.
func (s *Session) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc != nil
}

// Encrypt encrypts a message for sending. It advances the outbound cipher stream.
func (s *Session) Encrypt(plain []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc == nil {
		return nil, ErrNotReady
	}
	out := make([]byte, len(plain))
	s.enc.XORKeyStream(out, plain)
	return out, nil
}

// Decrypt decrypts a received message. It advances the inbound cipher stream, so
// messages must be passed in the order they were received.
func (s *Session) Decrypt(data []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dec == nil {
		return nil, ErrNotReady
	}
	out := make([]byte, len(data))
	s.dec.XORKeyStream(out, data)
	return out, nil
}

// NewClientSession performs the client half of the handshake: given the key and salt
// from an `enableencryption` command it returns a ready session plus the base64 public
// key to send back in the commandResponse. The game client does this itself; this
// exists so the server side can be tested end to end without a game.
func NewClientSession(serverPublicKey, salt string) (*Session, string, error) {
	return NewClientSessionWithMode(serverPublicKey, salt, ModeStandard)
}

// NewClientSessionWithMode is NewClientSession with an explicit shared-secret Mode.
func NewClientSessionWithMode(serverPublicKey, salt string, mode Mode) (*Session, string, error) {
	saltBytes, err := decodeB64(salt)
	if err != nil {
		return nil, "", fmt.Errorf("wsencrypt: salt is not base64: %w", err)
	}
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	s := newSession(priv, saltBytes)
	s.mode = mode
	if err := s.Complete(serverPublicKey); err != nil {
		return nil, "", err
	}
	pub, err := s.PublicKey()
	if err != nil {
		return nil, "", err
	}
	return s, pub, nil
}

// ParseCommandLine extracts the public key and salt from an `/enableencryption "<key>" "<salt>"` line.
func ParseCommandLine(line string) (publicKey, salt string, err error) {
	var cmd string
	line = strings.TrimPrefix(strings.TrimSpace(line), "/")
	if _, err = fmt.Sscanf(line, "%s %q %q", &cmd, &publicKey, &salt); err != nil || cmd != CommandName {
		return "", "", fmt.Errorf("wsencrypt: not an %s command line: %q", CommandName, line)
	}
	return publicKey, salt, nil
}
