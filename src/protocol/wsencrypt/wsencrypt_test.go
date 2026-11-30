package wsencrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Fixtures generated with OpenSSL, independent of this package:
//
//	openssl ecparam -name secp384r1 -genkey            (server + client keys)
//	openssl pkeyutl -derive                            (shared secret)
//	sha256(salt || secret)                             (key; iv = key[:16])
//	printf '{"hello":"world"}' | openssl enc -aes-256-cfb8 -K <key> -iv <iv>
const (
	fxServerPriv = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBFzNwAl9AeiO8Y1nnn0bQEckhjkBGsSMU1UMaIlEoc0AsU5ZnS562u6ACgctosEi+hZANiAAQdmEMhHpgk3oGoJlza6ECOyrD7I3MOvNzVWXJ5fvGl4y4HG2aJ5MR/lyROTVgoE5juUeKOkzR0opiYibZ+lm4kSqSCdI4C65PzNy+yC4yXWusJA2/Cs6D1L/g818nAqsg="
	fxClientPub  = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERDv0nrWhIxUGjxMwc9YAUdXNaFGvJLLaBwHa9TT3BOirpPvi260n/HQpYzbv9Q/YoNYUE9ZCXIa1lOddISwHb9/m3w7zsByrK4L0JTd5Zu0Oa4Ajpe1aE2Cs6BLeXh0S"
	fxSalt       = "/T3rdR2axOqhpH4UdTRT5A=="
	fxPlain      = `{"hello":"world"}`
	fxCipherHex  = "a9483109158281d2a61a799bc375776539"
)

func TestMatchesOpenSSL(t *testing.T) {
	der, _ := base64.StdEncoding.DecodeString(fxServerPriv)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := k.(*ecdsa.PrivateKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	salt, _ := base64.StdEncoding.DecodeString(fxSalt)

	s := newSession(priv, salt)
	if err := s.Complete(fxClientPub); err != nil {
		t.Fatal(err)
	}
	got, err := s.Encrypt([]byte(fxPlain))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != fxCipherHex {
		t.Fatalf("ciphertext mismatch with openssl:\n got %x\nwant %s", got, fxCipherHex)
	}
}

func TestHandshakeAndStreams(t *testing.T) {
	srv, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if srv.Ready() {
		t.Fatal("session must not be ready before the exchange")
	}
	if _, err := srv.Encrypt([]byte("x")); err != ErrNotReady {
		t.Fatalf("want ErrNotReady, got %v", err)
	}

	line, err := srv.CommandLine()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, `/enableencryption "`) || strings.Contains(line, "=") {
		t.Fatalf("command line must start with /enableencryption and use unpadded base64: %s", line)
	}
	pub, salt, err := ParseCommandLine(line)
	if err != nil {
		t.Fatal(err)
	}
	cli, cliPub, err := NewClientSession(pub, salt)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Complete(cliPub); err != nil {
		t.Fatal(err)
	}
	if !srv.Ready() || !cli.Ready() {
		t.Fatal("both sides should be ready")
	}

	// Continuous streams in both directions, many messages of varying length.
	for i := 0; i < 50; i++ {
		msg := []byte(strings.Repeat("a", i*7+1))
		c, _ := srv.Encrypt(msg)
		if i > 0 && bytes.Equal(c, msg) {
			t.Fatal("ciphertext equals plaintext")
		}
		p, _ := cli.Decrypt(c)
		if !bytes.Equal(p, msg) {
			t.Fatalf("server->client mismatch at %d", i)
		}
		c, _ = cli.Encrypt(msg)
		p, _ = srv.Decrypt(c)
		if !bytes.Equal(p, msg) {
			t.Fatalf("client->server mismatch at %d", i)
		}
	}
}

func TestPaddedBase64Accepted(t *testing.T) {
	srv, _ := NewSession()
	// Salt of 16 bytes needs "==" padding in standard base64.
	_, _, err := NewClientSession(mustPub(t, srv), srv.Salt()+"==")
	if err != nil {
		t.Fatalf("padded salt should be accepted: %v", err)
	}
}

func TestRejectsBadPeerKey(t *testing.T) {
	srv, _ := NewSession()
	for _, bad := range []string{"", "!!!", base64.RawStdEncoding.EncodeToString([]byte("not a key"))} {
		if err := srv.Complete(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	if srv.Ready() {
		t.Fatal("session must stay not-ready after a failed exchange")
	}
}

func mustPub(t *testing.T, s *Session) string {
	t.Helper()
	p, err := s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMCWSSModeTrimsLeadingZeros(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, 16)
	shared := append([]byte{0, 0}, bytes.Repeat([]byte{0xAB}, 46)...) // 48 bytes, leading zeros

	enc := func(mode Mode, secret []byte) []byte {
		s := newSession(nil, salt)
		s.mode = mode
		if err := s.start(shared); err != nil {
			t.Fatal(err)
		}
		out, _ := s.Encrypt([]byte("abc"))
		return out
	}
	ref := func(secret []byte) []byte {
		key := sha256.Sum256(append(append([]byte{}, salt...), secret...))
		blk, _ := aes.NewCipher(key[:])
		out := make([]byte, 3)
		newCFB8(blk, key[:16], false).XORKeyStream(out, []byte("abc"))
		return out
	}
	if !bytes.Equal(enc(ModeMCWSS, shared), ref(shared[2:])) {
		t.Fatal("mcwss mode must hash the secret without leading zero bytes")
	}
	if !bytes.Equal(enc(ModeStandard, shared), ref(shared)) {
		t.Fatal("standard mode must hash the full fixed-width secret")
	}
	if bytes.Equal(enc(ModeMCWSS, shared), enc(ModeStandard, shared)) {
		t.Fatal("modes should differ for a secret with leading zeros")
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{"": ModeStandard, "standard": ModeStandard, "MCWSS": ModeMCWSS} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Fatalf("ParseMode(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseMode("bogus"); err == nil {
		t.Fatal("expected error")
	}
}
