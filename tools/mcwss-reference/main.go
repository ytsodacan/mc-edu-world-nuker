// Reference server: the unmodified github.com/sandertv/mcwss library, used to check whether the
// game, tunnel and firewall are set up correctly independent of this project's own code.
//
//	ADDRESS=:8099 go run .      then in game:  /connect ws://<host>/ws
package main

import (
	"log"
	"os"

	"github.com/sandertv/mcwss"
)

func main() {
	address := os.Getenv("ADDRESS")
	if address == "" {
		address = ":8099"
	}
	server := mcwss.NewServer(&mcwss.Config{HandlerPattern: "/ws", Address: address})
	server.OnConnection(func(player *mcwss.Player) {
		log.Printf("CONNECTED (encryption established): player %q", player.Name())
		player.Exec("say mcwss reference server connected", nil)
	})
	server.OnDisconnection(func(player *mcwss.Player) {
		log.Printf("DISCONNECTED: player %q", player.Name())
	})
	log.Printf("mcwss reference server listening on %s (path /ws)", address)
	log.Fatal(server.Run())
}
