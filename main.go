package main

import (
	"log"
	"os"

	server "github.com/p0t4t0sandwich/minecraft-be-websocket-api/src"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/events"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/wsencrypt"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/web"
)

func main() {
	address := os.Getenv("ADDRESS")
	useUDS := os.Getenv("USE_UDS") == "true"
	if address == "" && useUDS {
		address = "/tmp/go.socket"
	} else if address == "" {
		address = "0.0.0.0:8080"
	}

	wss := server.NewWebSocketServer()
	// Encrypted websockets (com.microsoft.minecraft.wsencrypt) are on by default. Set
	// DISABLE_WS_ENCRYPTION=true to never offer them and only speak plain websockets.
	wss.EncryptionEnabled = os.Getenv("DISABLE_WS_ENCRYPTION") != "true"
	// WS_ENCRYPTION_MODE=mcwss derives keys the way Sandertv/mcwss does (see wsencrypt.ModeMCWSS).
	mode, err := wsencrypt.ParseMode(os.Getenv("WS_ENCRYPTION_MODE"))
	if err != nil {
		log.Fatal(err)
	}
	wss.EncryptionMode = mode
	// WS_HANDSHAKE=direct sends /enableencryption immediately instead of first asking for
	// the player name (the opening the real game was captured accepting).
	wss.DirectHandshake = os.Getenv("WS_HANDSHAKE") == "direct"
	server := server.NewAPIServer(address, useUDS, wss)
	ws := web.NewWebServer(wss, web.NewConfig())
	server.Router = ws.ApplyRoutes(server.Router)
	wss.AddEventListener(events.WebSocketConnect, ws.HandleWebSocketConnect)
	wss.AddEventListener(events.PlayerJoin, ws.HandlePlayerJoin)
	wss.AddEventListener(events.PlayerLeave, ws.HandlePlayerLeave)
	wss.AddEventListener(events.PlayerTravelled, ws.HandlePlayerTravelled)

	log.Fatal(server.Run())
}
