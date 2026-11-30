package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/commands"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/events"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/wsencrypt"
)

// newTestServer starts a relay whose WebSocketConnect listener immediately sends a
// command (like web.go does) and which reports received PlayerMessage events.
func newTestServer(t *testing.T, encryption bool) (url string, got chan string) {
	t.Helper()
	return newTestServerMode(t, encryption, wsencrypt.ModeStandard)
}

func newTestServerMode(t *testing.T, encryption bool, mode wsencrypt.Mode) (url string, got chan string) {
	t.Helper()
	// The standard-mode tests exercise the direct opening; mcwss mode the captured one.
	return newTestServerOpts(t, encryption, mode, mode == wsencrypt.ModeStandard)
}

func newTestServerOpts(t *testing.T, encryption bool, mode wsencrypt.Mode, direct bool) (url string, got chan string) {
	t.Helper()
	wss := NewWebSocketServer()
	wss.EncryptionEnabled = encryption
	wss.EncryptionMode = mode
	wss.DirectHandshake = direct
	got = make(chan string, 4)

	wss.AddEventListener(events.WebSocketConnect, func(id string, _ []byte, _ map[string]interface{}, _ *events.EventPacket) {
		if err := wss.SendPacket(id, commands.NewCommandPacket("say hi")); err != nil {
			t.Errorf("send on connect: %v", err)
		}
	})
	wss.AddEventListener(events.PlayerMessage, func(_ string, msg []byte, _ map[string]interface{}, _ *events.EventPacket) {
		got <- string(msg)
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/ws/{id}", wss.WSHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/test", got
}

func readCommandLine(t *testing.T, raw []byte) (requestID, commandLine string) {
	t.Helper()
	var p struct {
		Header struct {
			RequestId string `json:"requestId"`
		} `json:"header"`
		Body struct {
			CommandLine string `json:"commandLine"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("not JSON (%q): %v", raw, err)
	}
	return p.Header.RequestId, p.Body.CommandLine
}

const playerMessage = `{"header":{"eventName":"PlayerMessage","messagePurpose":"event","version":1},"body":{"message":"hello"}}`

func TestEncryptedConnection(t *testing.T) {
	url, got := newTestServer(t, true)

	d := websocket.Dialer{Subprotocols: []string{wsencrypt.Subprotocol}}
	c, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Subprotocol() != wsencrypt.Subprotocol {
		t.Fatalf("server did not accept subprotocol, got %q", c.Subprotocol())
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))

	// 1. Server sends enableencryption in plaintext, and nothing else before the reply.
	_, raw, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	reqID, line := readCommandLine(t, raw)
	pub, salt, err := wsencrypt.ParseCommandLine(line)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Client answers with its public key (plaintext), then everything is encrypted.
	session, clientPub, err := wsencrypt.NewClientSession(pub, salt)
	if err != nil {
		t.Fatal(err)
	}
	reply, _ := json.Marshal(map[string]interface{}{
		"header": map[string]interface{}{"requestId": reqID, "messagePurpose": protocol.CommandResponseType, "version": 1},
		"body":   map[string]interface{}{"publicKey": clientPub, "statusCode": 0},
	})
	if err := c.WriteMessage(websocket.TextMessage, reply); err != nil {
		t.Fatal(err)
	}

	// 3. The connect-time command must arrive encrypted, as a text frame.
	msgType, raw, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if msgType != websocket.TextMessage {
		t.Fatalf("encrypted frames must be text frames, got type %d", msgType)
	}
	plain, err := session.Decrypt(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, cmd := readCommandLine(t, plain); cmd != "say hi" {
		t.Fatalf("want decrypted command %q, got %q (raw %q)", "say hi", cmd, plain)
	}

	// 4. Client -> server, encrypted, reaches the event listeners decrypted.
	enc, _ := session.Encrypt([]byte(playerMessage))
	if err := c.WriteMessage(websocket.TextMessage, enc); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m != playerMessage {
			t.Fatalf("event mangled: %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event never reached listener")
	}

	// 5. A second message proves the streams keep their state across messages.
	enc, _ = session.Encrypt([]byte(playerMessage))
	c.WriteMessage(websocket.BinaryMessage, enc) // binary frames are accepted on receive too
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("second event never reached listener")
	}
}

func TestPlainConnectionStillWorks(t *testing.T) {
	url, got := newTestServer(t, true)

	c, _, err := websocket.DefaultDialer.Dial(url, nil) // no subprotocol offered
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))

	_, raw, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if _, cmd := readCommandLine(t, raw); cmd != "say hi" {
		t.Fatalf("plain client should get the command in plaintext, got %q", raw)
	}
	c.WriteMessage(websocket.TextMessage, []byte(playerMessage))
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("plain event never reached listener")
	}
}

func TestEncryptionDisabledDoesNotOfferSubprotocol(t *testing.T) {
	url, _ := newTestServer(t, false)
	d := websocket.Dialer{Subprotocols: []string{wsencrypt.Subprotocol}}
	c, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Subprotocol() != "" {
		t.Fatalf("subprotocol must not be selected when disabled, got %q", c.Subprotocol())
	}
}

func TestClientRefusingEncryptionIsDropped(t *testing.T) {
	url, _ := newTestServer(t, true)
	d := websocket.Dialer{Subprotocols: []string{wsencrypt.Subprotocol}}
	c, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))

	_, raw, _ := c.ReadMessage()
	reqID, _ := readCommandLine(t, raw)
	reply, _ := json.Marshal(map[string]interface{}{
		"header": map[string]interface{}{"requestId": reqID, "messagePurpose": "commandResponse", "version": 1},
		"body":   map[string]interface{}{"statusCode": -2147483648, "statusMessage": "nope"},
	})
	c.WriteMessage(websocket.TextMessage, reply)
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("server should close the connection when the client refuses encryption")
	}
}

func TestMCWSSFlow(t *testing.T) {
	url, got := newTestServerMode(t, true, wsencrypt.ModeMCWSS)
	d := websocket.Dialer{Subprotocols: []string{wsencrypt.Subprotocol}}
	c, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))

	// 1. First frame is a minimal getlocalplayername command, NOT enableencryption.
	_, raw, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if _, cmd := readCommandLine(t, raw); cmd != "/getlocalplayername" {
		t.Fatalf("mcwss flow must start with getlocalplayername, got %q", raw)
	}
	if strings.Contains(string(raw), "origin") || strings.Contains(string(raw), "messageType") {
		t.Fatalf("mcwss flow must use the minimal packet shape: %s", raw)
	}

	// 2. Client answers; only then does the server send enableencryption.
	reply := `{"header":{"requestId":"x","messagePurpose":"commandResponse","version":1},"body":{"localplayername":"Steve","statusCode":0,"statusMessage":"Steve"}}`
	if err := c.WriteMessage(websocket.TextMessage, []byte(reply)); err != nil {
		t.Fatal(err)
	}
	_, raw, err = c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	reqID, line := readCommandLine(t, raw)
	pub, salt, err := wsencrypt.ParseCommandLine(line)
	if err != nil {
		t.Fatalf("expected enableencryption after first reply, got %q", raw)
	}
	if strings.Contains(string(raw), "origin") {
		t.Fatalf("enableencryption must be a minimal packet too: %s", raw)
	}

	// 3. Key exchange in mcwss mode, then an encrypted round trip.
	session, clientPub, err := wsencrypt.NewClientSessionWithMode(pub, salt, wsencrypt.ModeMCWSS)
	if err != nil {
		t.Fatal(err)
	}
	keyReply, _ := json.Marshal(map[string]interface{}{
		"header": map[string]interface{}{"requestId": reqID, "messagePurpose": "commandResponse", "version": 1},
		"body":   map[string]interface{}{"publicKey": clientPub, "statusCode": 0},
	})
	c.WriteMessage(websocket.TextMessage, keyReply)

	_, raw, err = c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := session.Decrypt(raw)
	if _, cmd := readCommandLine(t, plain); cmd != "say hi" {
		t.Fatalf("want decrypted %q, got %q", "say hi", plain)
	}
	enc, _ := session.Encrypt([]byte(playerMessage))
	c.WriteMessage(websocket.TextMessage, enc)
	select {
	case m := <-got:
		if m != playerMessage {
			t.Fatalf("event mangled: %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event never reached listener")
	}
}

func TestExplainReadError(t *testing.T) {
	got := explainReadError(errors.New("websocket: bad close code 59907"))
	if !strings.Contains(got, "1002") {
		t.Fatalf("want little-endian hint with 1002, got %q", got)
	}
}

// TestRealGameTranscript replays what the real game was captured doing (see tools/wscapture):
// getlocalplayername is answered first, the key reply arrives as ws:encrypt, is repeated as a
// plaintext commandResponse, and only then do binary encrypted frames follow.
func TestRealGameTranscript(t *testing.T) {
	url, got := newTestServerOpts(t, true, wsencrypt.ModeStandard, false)
	d := websocket.Dialer{Subprotocols: []string{wsencrypt.Subprotocol}}
	c, _, err := d.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))

	// 1. getlocalplayername first, answered like the game does.
	_, raw, _ := c.ReadMessage()
	id1, line := readCommandLine(t, raw)
	if line != "/getlocalplayername" {
		t.Fatalf("want getlocalplayername first, got %q", line)
	}
	resp1 := `{"body":{"localplayername":"Tester","statusCode":0,"statusMessage":"Tester"},"header":{"messagePurpose":"commandResponse","requestId":"` + id1 + `","version":17104896}}` + "\n"
	c.WriteMessage(websocket.TextMessage, []byte(resp1))

	// 2. enableencryption, answered with ws:encrypt, then a plaintext commandResponse repeat.
	_, raw, _ = c.ReadMessage()
	id2, line := readCommandLine(t, raw)
	pub, salt, err := wsencrypt.ParseCommandLine(line)
	if err != nil {
		t.Fatal(err)
	}
	session, clientPub, err := wsencrypt.NewClientSession(pub, salt)
	if err != nil {
		t.Fatal(err)
	}
	key := `"body":{"publicKey":"` + clientPub + `"},"header":{"messagePurpose":"%s","requestId":"` + id2 + `","version":17104896}}` + "\n"
	c.WriteMessage(websocket.TextMessage, []byte(`{`+strings.Replace(key, "%s", "ws:encrypt", 1)))
	c.WriteMessage(websocket.TextMessage, []byte(`{`+strings.Replace(key, "%s", "commandResponse", 1)))

	// 3. The game's first encrypted frame is its own statusCode reply, sent as a BINARY frame.
	status, _ := session.Encrypt([]byte(`{"body":{"statusCode":0},"header":{"messagePurpose":"commandResponse","requestId":"` + id2 + `","version":17104896}}`))
	c.WriteMessage(websocket.BinaryMessage, status)

	// 4. An encrypted event must still reach its listener intact: the stream was not desynced.
	ev, _ := session.Encrypt([]byte(playerMessage))
	c.WriteMessage(websocket.BinaryMessage, ev)
	select {
	case m := <-got:
		if m != playerMessage {
			t.Fatalf("event arrived mangled: %q", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("encrypted event never reached the server after the real-game handshake")
	}
}
