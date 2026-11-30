package server

import (
	"net"
	"net/http"
	"strings"

	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/middleware"
)

// NewFrontHandler is the public port-80 handler. The game connects here with plain
// ws://host/ws/<id> (no port needed) and nothing sits in between to rewrite headers.
// It also serves the Let's Encrypt HTTP-01 challenge from acmeRoot and redirects every
// other plain-HTTP request to HTTPS, where nginx serves the dashboard.
func NewFrontHandler(wss *WebSocketServer, acmeRoot string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/{id}", wss.WSHandler)
	mux.Handle("/.well-known/acme-challenge/", http.FileServer(http.Dir(acmeRoot)))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		target := "https://" + host + r.URL.RequestURI()
		if r.URL.Path == "/" {
			target = "https://" + host + "/dash/"
		}
		http.Redirect(w, r, strings.TrimSpace(target), http.StatusMovedPermanently)
	})
	return middleware.RequestLoggerMiddleware(mux)
}
