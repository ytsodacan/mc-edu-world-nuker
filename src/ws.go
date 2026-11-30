package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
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

// handshakeStage tracks how far the encryption handshake of a connection has got.
type handshakeStage int

const (
	// stageAwaitKey: the enableencryption command was sent, waiting for the client's public key.
	stageAwaitKey handshakeStage = iota
	// stageAwaitFirstPacket (mcwss flow only): getlocalplayername was sent, and
	// enableencryption goes out once the client sends its first packet.
	stageAwaitFirstPacket
)

// minimalCommand is the command packet shape mcwss sends: no messageType and no origin.
type minimalCommand struct {
	Header struct {
		RequestId      string `json:"requestId"`
		MessagePurpose string `json:"messagePurpose"`
		Version        int    `json:"version"`
	} `json:"header"`
	Body struct {
		CommandLine string `json:"commandLine"`
		Version     int    `json:"version"`
	} `json:"body"`
}

// wsConn wraps a websocket connection together with its (optional) encryption state.
type wsConn struct {
	ws      *websocket.Conn
	writeMu sync.Mutex // gorilla allows one writer at a time, and the cipher stream must match wire order

	// session is non-nil when the client negotiated com.microsoft.minecraft.wsencrypt.
	session     *wsencrypt.Session
	handshakeID uuid.UUID // requestId of the pending enableencryption command
	stage       handshakeStage
	mcwssFlow   bool // mimic mcwss' opening: minimal packets, getlocalplayername first
	// plainEchoes is how many more plaintext replies that repeat the key reply (same
	// requestId) may still follow the handshake. The game sends its public key twice in
	// plaintext, first as ws:encrypt and then as commandResponse, before it starts
	// encrypting, so the second must be dropped and never fed to the cipher.
	plainEchoes int
}

// sendHandshakeCommand sends a plaintext command used during the handshake and returns its requestId.
func (c *wsConn) sendHandshakeCommand(line string) (uuid.UUID, error) {
	var msg []byte
	var err error
	var reqID uuid.UUID
	if c.mcwssFlow {
		reqID = uuid.New()
		var cmd minimalCommand
		cmd.Header.RequestId = reqID.String()
		cmd.Header.MessagePurpose = string(protocol.CommandRequestType)
		cmd.Header.Version = 1
		cmd.Body.CommandLine = line
		cmd.Body.Version = 1
		msg, err = json.Marshal(cmd)
	} else {
		packet := commands.NewCommandPacket(line)
		reqID = packet.Header.RequestId
		msg, err = json.Marshal(packet)
	}
	if err != nil {
		return reqID, err
	}
	return reqID, c.writePlain(msg)
}

// sendEnableEncryption sends the plaintext /enableencryption command and starts waiting for the key.
func (c *wsConn) sendEnableEncryption() error {
	line, err := c.session.CommandLine()
	if err != nil {
		return err
	}
	c.stage = stageAwaitKey
	c.handshakeID, err = c.sendHandshakeCommand(line)
	return err
}

var badCloseCode = regexp.MustCompile(`bad close code (\d+)`)

// explainReadError adds a hint to errors where the client closed with a mangled code. The game
// writes close codes in little-endian, so e.g. 59907 (0xEA03) really is 1002 (protocol error).
func explainReadError(err error) string {
	if m := badCloseCode.FindStringSubmatch(err.Error()); m != nil {
		if n, e := strconv.Atoi(m[1]); e == nil {
			return err.Error() + " (client sent close code " + strconv.Itoa(int(uint16(n)>>8|uint16(n)<<8)) + " in little-endian)"
		}
	}
	return err.Error()
}

// preview renders a message for logging, truncated.
func preview(msg []byte) string {
	const max = 300
	if len(msg) > max {
		return strconv.Quote(string(msg[:max])) + "..."
	}
	return strconv.Quote(string(msg))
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
	// DirectHandshake sends /enableencryption immediately, in the full packet shape. By
	// default the server opens the way the real game was captured accepting it (and the
	// way mcwss does): getlocalplayername first, then /enableencryption after the first
	// reply, using minimal packets.
	DirectHandshake bool

	connsMu          sync.RWMutex
	conns            map[string]*wsConn
	names            map[string]string // connection id -> local player name (host)
	commands         map[uuid.UUID]commands.CommandName
	commandListeners map[commands.CommandName][]CommandCallback
	eventListeners   map[events.EventName][]EventCallback
}

// NewWebSocketServer Create a new WebSocket relay
func NewWebSocketServer() *WebSocketServer {
	return &WebSocketServer{
		EncryptionEnabled: true,
		conns:             make(map[string]*wsConn),
		names:             make(map[string]string),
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
	delete(wss.names, id)
	wss.connsMu.Unlock()
}

// Disconnect politely closes the websocket of a connection (the game then drops it).
func (wss *WebSocketServer) Disconnect(id string) {
	wss.connsMu.RLock()
	conn, ok := wss.conns[id]
	wss.connsMu.RUnlock()
	if !ok {
		return
	}
	_ = conn.ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, "script finished"),
		time.Now().Add(time.Second))
	_ = conn.ws.Close()
}

// SetPlayerName remembers the local (host) player name of a connection.
func (wss *WebSocketServer) SetPlayerName(id, name string) {
	wss.connsMu.Lock()
	wss.names[id] = name
	wss.connsMu.Unlock()
}

// PlayerName returns the local player name of a connection ("" if not known yet).
func (wss *WebSocketServer) PlayerName(id string) string {
	wss.connsMu.RLock()
	defer wss.connsMu.RUnlock()
	return wss.names[id]
}

// extractPlayerName pulls body.localplayername out of a getlocalplayername reply.
func extractPlayerName(msg []byte) string {
	var p struct {
		Body struct {
			Name string `json:"localplayername"`
		} `json:"body"`
	}
	if json.Unmarshal(msg, &p) != nil {
		return ""
	}
	return p.Body.Name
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

// startEncryption begins the com.microsoft.minecraft.wsencrypt handshake. By default it
// sends the plaintext enableencryption command right away. In mcwss mode it first sends
// getlocalplayername, like mcwss does, and sends enableencryption after the first reply.
// The key reply is handled by completeHandshake.
func (wss *WebSocketServer) startEncryption(id string, conn *wsConn) error {
	session, err := wsencrypt.NewSessionWithMode(wss.EncryptionMode)
	if err != nil {
		return err
	}
	conn.session = session
	conn.mcwssFlow = !wss.DirectHandshake
	if conn.mcwssFlow {
		conn.stage = stageAwaitFirstPacket
		log.Printf("[%s] handshake (mcwss flow): sending getlocalplayername first", id)
		_, err = conn.sendHandshakeCommand("/getlocalplayername")
		return err
	}
	log.Printf("[%s] handshake: sending enableencryption", id)
	return conn.sendEnableEncryption()
}

// completeHandshake checks whether msg is the client's answer to enableencryption and, if
// so, finishes the key exchange. handled is false for messages that are not the answer.
// The current game answers with messagePurpose "ws:encrypt" (older ones with
// "commandResponse"); both carry the command's requestId and the key in body.publicKey,
// so the purpose is deliberately not checked.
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

// isHandshakeEcho reports whether msg is a plaintext message answering the pending
// enableencryption request (same requestId), i.e. a repeat of the key reply.
func isHandshakeEcho(msg []byte, id uuid.UUID) bool {
	var p struct {
		Header struct {
			RequestId string `json:"requestId"`
		} `json:"header"`
	}
	return json.Unmarshal(msg, &p) == nil && strings.EqualFold(p.Header.RequestId, id.String())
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
		if err := wss.startEncryption(id, conn); err != nil {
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
			log.Printf("[%s] %s", id, explainReadError(err))
			return
		}

		if conn.session != nil {
			if !conn.session.Ready() {
				log.Printf("[%s] handshake: client sent %s", id, preview(msg))
				if n := extractPlayerName(msg); n != "" {
					wss.SetPlayerName(id, n)
					log.Printf("[%s] host player: %s", id, n)
				}
				if conn.stage == stageAwaitFirstPacket {
					if err := conn.sendEnableEncryption(); err != nil {
						log.Printf("[%s] Failed to send enableencryption: %s", id, err.Error())
						return
					}
					log.Printf("[%s] handshake (mcwss flow): sent enableencryption", id)
					continue
				}
				handled, err := wss.completeHandshake(conn, msg)
				if err != nil {
					log.Printf("[%s] Encryption handshake failed: %s", id, err.Error())
					return
				}
				if handled {
					_ = ws.SetReadDeadline(time.Time{})
					conn.plainEchoes = 3
					log.Printf("[%s] Encryption enabled", id)
					wss.announceConnect(id)
				}
				continue
			}
			if conn.plainEchoes > 0 {
				if isHandshakeEcho(msg, conn.handshakeID) {
					conn.plainEchoes--
					log.Printf("[%s] handshake: ignoring plaintext repeat of the key reply", id)
					continue
				}
				conn.plainEchoes = 0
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
	if n := extractPlayerName(msg); n != "" {
		wss.SetPlayerName(id, n)
	}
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

// Connected reports whether a connection with this id is currently registered.
func (wss *WebSocketServer) Connected(id string) bool {
	wss.connsMu.RLock()
	defer wss.connsMu.RUnlock()
	_, ok := wss.conns[id]
	return ok
}

// ConnIDs lists the ids of all registered connections.
func (wss *WebSocketServer) ConnIDs() []string {
	wss.connsMu.RLock()
	defer wss.connsMu.RUnlock()
	ids := make([]string, 0, len(wss.conns))
	for id := range wss.conns {
		ids = append(ids, id)
	}
	return ids
}
