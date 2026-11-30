package server

import (
	"encoding/json"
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
	wss := NewWebSocketServer()
	wss.EncryptionEnabled = encryption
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
