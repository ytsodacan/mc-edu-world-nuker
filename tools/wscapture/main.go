// wscapture is a raw capture server for Minecraft Bedrock's encrypted websocket handshake.
//
// It uses NO websocket library and NO third-party modules: it reads the game's HTTP upgrade
// request off a plain TCP socket and prints it byte for byte, then parses websocket frames by
// hand and prints every one (opcode, mask, length, hex, text), including close frames, so
// nothing is hidden by a library being "helpful" or strict.
//
// It also tries to finish the key exchange however the game answers (it looks for a
// "publicKey" anywhere in the reply, whatever messagePurpose or requestId it has) and records
// the key material, so a capture can be analysed offline if the crypto turns out to differ.
//
// Usage:
//
//	cd tools/wscapture
//	ADDRESS=:8099 go run .
//	(in game)  /connect ws://localhost:8099/ws/test1
//
// Environment:
//
//	ADDRESS        listen address                              (default :8099)
//	CAPTURE_FLOW   mcwss   getlocalplayername first, enableencryption after the first reply (default)
//	               direct  enableencryption immediately after the upgrade
//	               passive send nothing, only log what the game sends
//	CAPTURE_SHAPE  min     mcwss-style minimal command packets   (default)
//	               full    packets with origin + messageType fields
//
// The log is written to stdout and to capture-<time>.log in the current directory.
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID      = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	subprotocol = "com.microsoft.minecraft.wsencrypt"
	maxFrame    = 16 << 20
)

var (
	logMu   sync.Mutex
	logFile *os.File
	flow    = "mcwss"
	shape   = "min"
	connSeq int
)

func logf(format string, a ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	line := time.Now().Format("15:04:05.000") + " " + fmt.Sprintf(format, a...)
	fmt.Println(line)
	if logFile != nil {
		fmt.Fprintln(logFile, line)
	}
}

func main() {
	addr := os.Getenv("ADDRESS")
	if addr == "" {
		addr = ":8099"
	}
	if v := os.Getenv("CAPTURE_FLOW"); v != "" {
		flow = v
	}
	if v := os.Getenv("CAPTURE_SHAPE"); v != "" {
		shape = v
	}
	if flow != "mcwss" && flow != "direct" && flow != "passive" {
		fmt.Println("CAPTURE_FLOW must be mcwss, direct or passive")
		os.Exit(2)
	}
	if shape != "min" && shape != "full" {
		fmt.Println("CAPTURE_SHAPE must be min or full")
		os.Exit(2)
	}
	name := "capture-" + time.Now().Format("20060102-150405") + ".log"
	if f, err := os.Create(name); err == nil {
		logFile = f
		defer f.Close()
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	logf("wscapture listening on %s  flow=%s shape=%s  log=%s", addr, flow, shape, name)
	for {
		c, err := ln.Accept()
		if err != nil {
			logf("accept: %v", err)
			continue
		}
		connSeq++
		go (&conn{c: c, r: bufio.NewReaderSize(c, 1<<16), id: connSeq, t0: time.Now()}).serve()
	}
}

// ---------------------------------------------------------------- connection

type conn struct {
	c   net.Conn
	r   *bufio.Reader
	wmu sync.Mutex
	id  int
	t0  time.Time

	encrypted bool // client offered, and we accepted, the wsencrypt subprotocol

	// handshake state
	priv       *ecdh.PrivateKey
	salt       []byte
	pendingReq string
	stage      string // "", "await-first", "await-key", "ready"
	cands      []*cand
	chosen     *cand
	gotFirst   bool
	rxCount    int
}

// cand is one possible key derivation, with its own cipher streams.
type cand struct {
	name string
	key  []byte
	enc  *cfb8
	dec  *cfb8
}

func (c *conn) logf(format string, a ...any) {
	logf("[#%d +%4dms] %s", c.id, time.Since(c.t0).Milliseconds(), fmt.Sprintf(format, a...))
}

func (c *conn) serve() {
	defer c.c.Close()
	c.logf("TCP connection from %s", c.c.RemoteAddr())

	// 1. Read the HTTP request exactly as sent.
	var raw bytes.Buffer
	headers := map[string]string{}
	var requestLine string
	_ = c.c.SetReadDeadline(time.Now().Add(15 * time.Second))
	for {
		line, err := c.r.ReadString('\n')
		raw.WriteString(line)
		if err != nil {
			c.logf("error reading HTTP request: %v (got %d bytes: %q)", err, raw.Len(), raw.String())
			return
		}
		t := strings.TrimRight(line, "\r\n")
		if requestLine == "" {
			requestLine = t
			continue
		}
		if t == "" {
			break
		}
		if i := strings.IndexByte(t, ':'); i > 0 {
			headers[strings.ToLower(strings.TrimSpace(t[:i]))] = strings.TrimSpace(t[i+1:])
		}
	}
	c.logf("RAW HTTP REQUEST (%d bytes):\n%s", raw.Len(), indent(strings.ReplaceAll(raw.String(), "\r\n", "\\r\\n\n")))

	key := headers["sec-websocket-key"]
	if !strings.EqualFold(headers["upgrade"], "websocket") || key == "" {
		body := "wscapture is running. Use /connect ws://<host>:<port>/ws/test1 in Minecraft.\n"
		fmt.Fprintf(c.c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		c.logf("not a websocket upgrade, answered 200")
		return
	}

	// 2. Answer the upgrade, accepting the encryption subprotocol if it was offered.
	sum := sha1.Sum([]byte(key + wsGUID))
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\n"
	offered := headers["sec-websocket-protocol"]
	for _, p := range strings.Split(offered, ",") {
		if strings.TrimSpace(p) == subprotocol {
			c.encrypted = true
			resp += "Sec-WebSocket-Protocol: " + subprotocol + "\r\n"
		}
	}
	resp += "\r\n"
	if _, err := c.c.Write([]byte(resp)); err != nil {
		c.logf("write 101: %v", err)
		return
	}
	c.logf("upgraded. client offered subprotocols %q, encryption=%v", offered, c.encrypted)

	// 3. Start our side of the handshake.
	if c.encrypted && flow != "passive" {
		if err := c.initHandshake(); err != nil {
			c.logf("handshake init failed: %v", err)
			return
		}
	} else if !c.encrypted {
		c.logf("client did not offer encryption: plain websocket, only logging")
	} else {
		c.logf("passive flow: sending nothing, waiting for the client")
	}

	// 4. Frame loop.
	for {
		_ = c.c.SetReadDeadline(time.Now().Add(10 * time.Minute))
		fin, rsv, op, masked, payload, err := readFrame(c.r)
		if err != nil {
			c.logf("READ ERROR: %v", err)
			return
		}
		c.rxCount++
		c.logf("RX frame #%d: fin=%v rsv=%d opcode=%d(%s) masked=%v len=%d", c.rxCount, fin, rsv, op, opName(op), masked, len(payload))
		switch op {
		case 8:
			c.logClose(payload)
			c.writeFrame(8, []byte{0x03, 0xE8})
			return
		case 9:
			c.logf("  ping %s", hex.EncodeToString(payload))
			c.writeFrame(10, payload)
			continue
		case 10:
			continue
		}
		c.onData(op, payload)
	}
}

func (c *conn) logClose(p []byte) {
	if len(p) < 2 {
		c.logf("  CLOSE with %d payload bytes: %s", len(p), hex.EncodeToString(p))
		return
	}
	be := binary.BigEndian.Uint16(p)
	le := binary.LittleEndian.Uint16(p)
	c.logf("  CLOSE payload hex=%s  code(big-endian)=%d code(little-endian)=%d reason=%q", hex.EncodeToString(p), be, le, string(p[2:]))
}

// onData handles one text/binary frame.
func (c *conn) onData(op byte, payload []byte) {
	// Already encrypted: decrypt, then log.
	if c.stage == "ready" {
		c.onEncrypted(payload)
		return
	}
	c.logf("  hex : %s", clip(hex.EncodeToString(payload), 3000))
	c.logf("  text: %s", clip(strconv.Quote(string(payload)), 3000))

	var v any
	if json.Unmarshal(payload, &v) != nil {
		c.logf("  (not JSON)")
		return
	}
	purpose, reqID := headerInfo(v)
	c.logf("  header: messagePurpose=%q requestId=%q (our pending requestId=%q)", purpose, reqID, c.pendingReq)

	if c.stage == "await-first" && !c.gotFirst {
		c.gotFirst = true
		if err := c.sendEnableEncryption(); err != nil {
			c.logf("sendEnableEncryption: %v", err)
		}
		return
	}
	if pk := findString(v, "publicKey"); pk != "" {
		c.logf("  >>> FOUND publicKey in this message (purpose=%q, requestId matches ours: %v)", purpose, strings.EqualFold(reqID, c.pendingReq))
		if c.priv == nil {
			c.logf("  we have not sent our own key (passive flow), cannot finish. Re-run with CAPTURE_FLOW=mcwss.")
			return
		}
		if err := c.completeKey(pk); err != nil {
			c.logf("  key exchange FAILED: %v", err)
		}
	}
}

func (c *conn) onEncrypted(payload []byte) {
	c.logf("  ciphertext hex: %s", clip(hex.EncodeToString(payload), 600))
	if cd := c.getChosen(); cd != nil {
		plain := make([]byte, len(payload))
		cd.dec.XORKeyStream(plain, payload)
		c.logf("  decrypted: %s", clip(string(plain), 2000))
		return
	}
	// Decide which derivation is right by which one yields JSON.
	var pick *cand
	for _, cd := range c.cands {
		plain := make([]byte, len(payload))
		cd.dec.XORKeyStream(plain, payload)
		ok := json.Valid(plain)
		c.logf("  try derivation %-8s -> valid JSON: %v  text: %s", cd.name, ok, clip(strconv.Quote(string(plain)), 400))
		if ok && pick == nil {
			pick = cd
		}
	}
	if pick == nil {
		c.logf("  !!! NO derivation produced JSON. Key material is in the log above; send me this whole log.")
		return
	}
	if c.setChosen(pick) {
		c.logf("  derivation chosen: %s", pick.name)
		c.sendTestCommands()
	}
}

func (c *conn) getChosen() *cand {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.chosen
}

// setChosen records the derivation if none was chosen yet and reports whether it did.
func (c *conn) setChosen(cd *cand) bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.chosen != nil {
		return false
	}
	c.chosen = cd
	return true
}

// ---------------------------------------------------------------- handshake

func (c *conn) initHandshake() error {
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c.priv = priv
	c.salt = make([]byte, 16)
	if _, err := rand.Read(c.salt); err != nil {
		return err
	}
	if flow == "direct" {
		return c.sendEnableEncryption()
	}
	c.stage = "await-first"
	c.logf("flow=mcwss: sending getlocalplayername, enableencryption goes out after the first reply")
	_, err = c.sendCommand("/getlocalplayername")
	return err
}

func (c *conn) sendEnableEncryption() error {
	der, err := x509.MarshalPKIXPublicKey(c.priv.PublicKey())
	if err != nil {
		return err
	}
	b64 := base64.RawStdEncoding
	line := fmt.Sprintf("/enableencryption %q %q", b64.EncodeToString(der), b64.EncodeToString(c.salt))
	c.stage = "await-key"
	c.logf("sending enableencryption (server key %d bytes DER, salt %s)", len(der), hex.EncodeToString(c.salt))
	c.pendingReq, err = c.sendCommand(line)
	return err
}

func (c *conn) completeKey(clientPub string) error {
	der, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(clientPub, "="))
	if err != nil {
		return fmt.Errorf("client public key is not base64: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("client public key does not parse as PKIX DER: %w (%d bytes: %s)", err, len(der), hex.EncodeToString(der))
	}
	ecp, ok := parsed.(interface {
		ECDH() (*ecdh.PublicKey, error)
	})
	if !ok {
		return fmt.Errorf("client public key is %T, not EC", parsed)
	}
	peer, err := ecp.ECDH()
	if err != nil {
		return err
	}
	if peer.Curve() != ecdh.P384() {
		return fmt.Errorf("client public key is not P-384")
	}
	shared, err := c.priv.ECDH(peer)
	if err != nil {
		return err
	}
	// Everything needed to re-derive the keys offline.
	c.logf("  KEYMATERIAL server_priv=%s", hex.EncodeToString(c.priv.Bytes()))
	c.logf("  KEYMATERIAL salt=%s", hex.EncodeToString(c.salt))
	c.logf("  KEYMATERIAL client_pub_der=%s", hex.EncodeToString(der))
	c.logf("  KEYMATERIAL shared_secret=%s", hex.EncodeToString(shared))

	trimmed := bytes.TrimLeft(shared, "\x00")
	c.cands = []*cand{newCand("standard", c.salt, shared)}
	if len(trimmed) != len(shared) {
		c.cands = append(c.cands, newCand("mcwss", c.salt, trimmed))
		c.logf("  shared secret has leading zero bytes: trying both key derivations")
	}
	c.stage = "ready"
	c.logf("  key exchange OK. Everything from the client from now on should be encrypted.")

	if len(c.cands) == 1 {
		// Only one derivation possible: we can speak right away.
		c.setChosen(c.cands[0])
		c.sendTestCommands()
	} else {
		// Wait for the client's first encrypted packet to pick the derivation; fall back after 2s.
		go func() {
			time.Sleep(2 * time.Second)
			if c.setChosen(c.cands[0]) {
				c.logf("no encrypted packet from client after 2s; assuming %s derivation", c.cands[0].name)
				c.sendTestCommands()
			}
		}()
	}
	return nil
}

func newCand(name string, salt, shared []byte) *cand {
	h := sha256.New()
	h.Write(salt)
	h.Write(shared)
	key := h.Sum(nil)
	block, _ := aes.NewCipher(key)
	iv := key[:aes.BlockSize]
	return &cand{name: name, key: key, enc: newCFB8(block, iv, false), dec: newCFB8(block, iv, true)}
}

func (c *conn) sendTestCommands() {
	c.logf("sending encrypted test commands (say + subscribe PlayerMessage)")
	_, _ = c.sendCommand(`/say wscapture: encryption works`)
	id := newUUID()
	msg := fmt.Sprintf(`{"body":{"eventName":"PlayerMessage"},"header":{"requestId":%q,"messagePurpose":"subscribe","version":1}}`, id)
	c.sendData([]byte(msg))
}

// ---------------------------------------------------------------- sending

func (c *conn) sendCommand(line string) (string, error) {
	id := newUUID()
	var msg string
	lineJSON, _ := json.Marshal(line)
	if shape == "full" {
		msg = fmt.Sprintf(`{"body":{"origin":{"type":"player"},"commandLine":%s,"version":1},"header":{"requestId":%q,"messagePurpose":"commandRequest","version":1,"messageType":"commandRequest"}}`, lineJSON, id)
	} else {
		msg = fmt.Sprintf(`{"body":{"commandLine":%s,"version":1},"header":{"requestId":%q,"messagePurpose":"commandRequest","version":1}}`, lineJSON, id)
	}
	return id, c.sendData([]byte(msg))
}

// sendData sends a text frame, encrypting it once a derivation has been chosen.
func (c *conn) sendData(plain []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	out := plain
	if c.stage == "ready" && c.chosen != nil {
		out = make([]byte, len(plain))
		c.chosen.enc.XORKeyStream(out, plain)
		c.logf("TX (encrypted) %s", clip(string(plain), 300))
	} else {
		c.logf("TX (plain) %s", clip(string(plain), 400))
	}
	return c.writeFrameLocked(1, out)
}

func (c *conn) writeFrame(op byte, payload []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.writeFrameLocked(op, payload)
}

func (c *conn) writeFrameLocked(op byte, payload []byte) error {
	var hdr []byte
	n := len(payload)
	switch {
	case n < 126:
		hdr = []byte{0x80 | op, byte(n)}
	case n < 65536:
		hdr = []byte{0x80 | op, 126, byte(n >> 8), byte(n)}
	default:
		hdr = make([]byte, 10)
		hdr[0], hdr[1] = 0x80|op, 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
	}
	_, err := c.c.Write(append(hdr, payload...))
	return err
}

// ---------------------------------------------------------------- frames

func readFrame(r *bufio.Reader) (fin bool, rsv, op byte, masked bool, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	rsv = (h[0] >> 4) & 7
	op = h[0] & 0x0F
	masked = h[1]&0x80 != 0
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > maxFrame {
		err = fmt.Errorf("frame too large: %d", n)
		return
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(r, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return
}

func opName(op byte) string {
	switch op {
	case 0:
		return "continuation"
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	}
	return "?"
}

// ---------------------------------------------------------------- CFB8

// cfb8 is AES-CFB with an 8-bit feedback, the cipher Bedrock uses for encrypted websockets.
type cfb8 struct {
	b   cipher.Block
	iv  []byte
	out []byte
	dec bool
}

func newCFB8(b cipher.Block, iv []byte, dec bool) *cfb8 {
	return &cfb8{b: b, iv: append([]byte(nil), iv...), out: make([]byte, b.BlockSize()), dec: dec}
}

func (x *cfb8) XORKeyStream(dst, src []byte) {
	bs := x.b.BlockSize()
	for i, v := range src {
		x.b.Encrypt(x.out, x.iv)
		c := v ^ x.out[0]
		fb := c
		if x.dec {
			fb = v
		}
		copy(x.iv, x.iv[1:bs])
		x.iv[bs-1] = fb
		dst[i] = c
	}
}

// ---------------------------------------------------------------- helpers

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func headerInfo(v any) (purpose, reqID string) {
	m, _ := v.(map[string]any)
	h, _ := m["header"].(map[string]any)
	purpose, _ = h["messagePurpose"].(string)
	reqID, _ = h["requestId"].(string)
	return
}

// findString returns the first string value stored under key anywhere in a decoded JSON value.
func findString(v any, key string) string {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t[key].(string); ok {
			return s
		}
		for _, x := range t {
			if s := findString(x, key); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range t {
			if s := findString(x, key); s != "" {
				return s
			}
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + fmt.Sprintf("...(+%d more)", len(s)-n)
	}
	return s
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
}
