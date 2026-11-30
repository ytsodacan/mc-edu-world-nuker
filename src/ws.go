package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/commands"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/events"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/wsencrypt"
)

// handshakeTimeout is how long a client has to answer the enableencryption command.
const handshakeTimeout = 10 * time.Second

// ErrEncryptionPending is returned when sending to a connection whose encryption
// handshake has not finished yet.
var ErrEncryptionPending = errors.New("websocket encryption handshake not complete")

type PacketCallback func(id string, msg []byte, packetJSON map[string]interface{}, packet *protocol.Packet)
type CommandCallback func(id string, msg []byte, packetJSON map[string]interface{}, command *commands.CommandResponse)
type EventCallback func(id string, msg []byte, packetJSON map[string]interface{}, event *events.EventPacket)

// wsConn wraps a websocket connection together with its (optional) encryption state.
type wsConn struct {
	ws      *websocket.Conn
	writeMu sync.Mutex // gorilla allows one writer at a time, and the cipher stream must match wire order

	// session is non-nil when the client negotiated com.microsoft.minecraft.wsencrypt.
	session     *wsencrypt.Session
	handshakeID uuid.UUID // requestId of the pending enableencryption command
}

// writePlain sends a text frame without any encryption.
func (c *wsConn) writePlain(msg []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ws.WriteMessage(websocket.TextMessage, msg)
}

// write sends a message, encrypting it first if the connection is encrypted. Like the
// game client (and mcwss), encrypted payloads are sent as text frames.
func (c *wsConn) write(msg []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.session != nil {
		if !c.session.Ready() {
			return ErrEncryptionPending
		}
		enc, err := c.session.Encrypt(msg)
		if err != nil {
			return err
		}
		msg = enc
	}
	return c.ws.WriteMessage(websocket.TextMessage, msg)
}

// WebSocketServer WebSocket relay
type WebSocketServer struct {
	// EncryptionEnabled makes the server offer com.microsoft.minecraft.wsencrypt, so
	// clients with "Require Encrypted Websockets" on can connect. Clients that do not
	// ask for it keep using plain websockets either way.
	EncryptionEnabled bool
	// EncryptionMode picks the key-derivation flavour: wsencrypt.ModeStandard (default) or
	// wsencrypt.ModeMCWSS, which mimics Sandertv/mcwss.
	EncryptionMode wsencrypt.Mode

	connsMu          sync.RWMutex
	conns            map[string]*wsConn
	commands         map[uuid.UUID]commands.CommandName
	commandListeners map[commands.CommandName][]CommandCallback
	eventListeners   map[events.EventName][]EventCallback
}

// NewWebSocketServer Create a new WebSocket relay
func NewWebSocketServer() *WebSocketServer {
	return &WebSocketServer{
		EncryptionEnabled: true,
		conns:             make(map[string]*wsConn),
		commands:          make(map[uuid.UUID]commands.CommandName),
		commandListeners:  make(map[commands.CommandName][]CommandCallback),
		eventListeners:    make(map[events.EventName][]EventCallback),
	}
}

// Add a plain (unencrypted) connection to the relay
func (wss *WebSocketServer) Add(id string, conn *websocket.Conn) {
	wss.addConn(id, &wsConn{ws: conn})
}

// addConn registers a connection. Plain connections are announced right away;
// encrypted ones are announced once their handshake completes (see announceConnect).
func (wss *WebSocketServer) addConn(id string, conn *wsConn) {
	wss.connsMu.Lock()
	wss.conns[id] = conn
	wss.connsMu.Unlock()
	if conn.session == nil {
		wss.announceConnect(id)
	}
}

// announceConnect fires the WebSocketConnect event for a connection that is ready to be used.
func (wss *WebSocketServer) announceConnect(id string) {
	wss.HandleEvent(id, []byte{}, map[string]interface{}{}, &events.EventPacket{
		Header: &events.EventHeader{
			Header: protocol.Header{
				MessagePurpose: protocol.EventType,
				MessageType:    protocol.CommandResponseType,
				Version:        1,
			},
			EventName: events.WebSocketConnect,
		},
	})
}

// Remove a connection from the relay
func (wss *WebSocketServer) Remove(id string) {
	wss.connsMu.Lock()
	delete(wss.conns, id)
	wss.connsMu.Unlock()
}

// Send a message to a connection (encrypting it if the connection is encrypted)
func (wss *WebSocketServer) Send(id string, msg []byte) error {
	wss.connsMu.RLock()
	conn, ok := wss.conns[id]
	wss.connsMu.RUnlock()
	if !ok {
		return nil
	}
	return conn.write(msg)
}

// SendPacket Send a packet to a connection
func (wss *WebSocketServer) SendPacket(id string, packet *protocol.Packet) error {
	msg, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	return wss.Send(id, msg)
}

// AddCommand Add a command to the relay
func (wss *WebSocketServer) AddCommand(id uuid.UUID, command commands.CommandName) {
	wss.commands[id] = command
}

// PopCommand Pop a command from the relay
func (wss *WebSocketServer) PopCommand(id uuid.UUID) (commands.CommandName, bool) {
	command, ok := wss.commands[id]
	if ok {
		delete(wss.commands, id)
	}
	return command, ok
}

// AddCommandListener Add a command listener
func (wss *WebSocketServer) AddCommandListener(command commands.CommandName, callback CommandCallback) {
	wss.commandListeners[command] = append(wss.commandListeners[command], callback)
}

// AddEventListener Add an event listener
func (wss *WebSocketServer) AddEventListener(event events.EventName, callback EventCallback) {
	wss.eventListeners[event] = append(wss.eventListeners[event], callback)
}

// HandleCommand Handle a command packet
func (wss *WebSocketServer) HandleCommand(id string, msg []byte, packetJSON map[string]interface{}, command *commands.CommandResponse, commandName commands.CommandName) {
	for _, callback := range wss.commandListeners[commandName] {
		callback(id, msg, packetJSON, command)
	}
	if wss.commandListeners[commandName] == nil {
		for _, callback := range wss.commandListeners[commands.Unknown] {
			callback(id, msg, packetJSON, command)
		}
	}
}

// HandleEvent Handle an event packet
func (wss *WebSocketServer) HandleEvent(id string, msg []byte, packetJSON map[string]interface{}, event *events.EventPacket) {
	for _, callback := range wss.eventListeners[event.Header.EventName] {
		callback(id, msg, packetJSON, event)
	}
	if wss.eventListeners[event.Header.EventName] == nil {
		for _, callback := range wss.eventListeners[events.Unknown] {
			callback(id, msg, packetJSON, event)
		}
	}
}

// startEncryption begins the com.microsoft.minecraft.wsencrypt handshake by sending the
// plaintext enableencryption command. The reply is handled by completeHandshake.
func (wss *WebSocketServer) startEncryption(conn *wsConn) error {
	session, err := wsencrypt.NewSessionWithMode(wss.EncryptionMode)
	if err != nil {
		return err
	}
	line, err := session.CommandLine()
	if err != nil {
		return err
	}
	packet := commands.NewCommandPacket(line)
	msg, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	conn.session = session
	conn.handshakeID = packet.Header.RequestId
	return conn.writePlain(msg)
}

// completeHandshake checks whether msg is the client's answer to enableencryption and, if
// so, finishes the key exchange. handled is false for messages that are not the answer.
func (wss *WebSocketServer) completeHandshake(conn *wsConn, msg []byte) (handled bool, err error) {
	var resp struct {
		Header struct {
			RequestId string `json:"requestId"`
		} `json:"header"`
		Body struct {
			PublicKey     string `json:"publicKey"`
			StatusCode    int    `json:"statusCode"`
			StatusMessage string `json:"statusMessage"`
		} `json:"body"`
	}
	if json.Unmarshal(msg, &resp) != nil || !strings.EqualFold(resp.Header.RequestId, conn.handshakeID.String()) {
		return false, nil
	}
	if resp.Body.StatusCode != 0 || resp.Body.PublicKey == "" {
		return true, errors.New("client refused encryption: " + resp.Body.StatusMessage)
	}
	return true, conn.session.Complete(resp.Body.PublicKey)
}

// WSHandler Handle a WebSocket connection
func (wss *WebSocketServer) WSHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "ID is required", http.StatusBadRequest)
		return
	}

	upgrader := websocket.Upgrader{}
	if wss.EncryptionEnabled {
		upgrader.Subprotocols = []string{wsencrypt.Subprotocol}
	}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Println(err.Error())
		return
	}
	defer func(ws *websocket.Conn) {
		err := ws.Close()
		if err != nil {
			log.Println(err.Error())
		}
	}(ws)
	defer wss.Remove(id)
	defer log.Printf("[%s] < Disconnected", id)

	conn := &wsConn{ws: ws}
	if ws.Subprotocol() == wsencrypt.Subprotocol {
		log.Printf("[%s] Client requested encrypted websocket, starting handshake", id)
		if err := wss.startEncryption(conn); err != nil {
			log.Printf("[%s] Failed to start encryption: %s", id, err.Error())
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(handshakeTimeout))
	}

	wss.addConn(id, conn)
	log.Printf("[%s] > Connected", id)

	for {
		msgType, msg, err := ws.ReadMessage()
		if err != nil {
			log.Println(err.Error())
			return
		}

		if conn.session != nil {
			if !conn.session.Ready() {
				handled, err := wss.completeHandshake(conn, msg)
				if err != nil {
					log.Printf("[%s] Encryption handshake failed: %s", id, err.Error())
					return
				}
				if handled {
					_ = ws.SetReadDeadline(time.Time{})
					log.Printf("[%s] Encryption enabled", id)
					wss.announceConnect(id)
				}
				continue
			}
			// Encrypted payloads arrive as text or binary frames, depending on the sender.
			msg, err = conn.session.Decrypt(msg)
			if err != nil {
				log.Println(err.Error())
				return
			}
		} else if msgType != websocket.TextMessage {
			log.Println("Message type is not text")
		}
		wss.HandlePacket(id, msg)
	}
}

// HandlePacket Handle a packet
func (wss *WebSocketServer) HandlePacket(id string, msg []byte) {
	packetJSON := make(map[string]interface{})
	err := json.Unmarshal(msg, &packetJSON)
	if err != nil {
		log.Println(err.Error())
		return
	}

	header, ok := packetJSON["header"].(map[string]interface{})
	if !ok {
		log.Println("Header is not an object")
		return
	}
	messagePurpose, ok := header["messagePurpose"].(string)
	if !ok {
		log.Println("MessagePurpose is not a string")
		return
	}
	switch protocol.MessageType(messagePurpose) {
	case protocol.CommandResponseType:
		command := &commands.CommandResponse{}
		err = json.Unmarshal(msg, command)
		if err != nil {
			log.Println(err.Error())
			return
		}
		commandName, ok := wss.PopCommand(command.Header.RequestId)
		if !ok {
			log.Printf("[%s] Command response: %s", id, command.Body.StatusMessage)
			return
		}
		wss.HandleCommand(id, msg, packetJSON, command, commandName)
	case protocol.EventType:
		event := &events.EventPacket{}
		err = json.Unmarshal(msg, event)
		if err != nil {
			log.Println(err.Error())
			return
		}
		wss.HandleEvent(id, msg, packetJSON, event)
	default:
		log.Printf("[%s] %s", id, messagePurpose)
		log.Println(string(msg))
	}
}
