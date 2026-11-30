package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/commands"
	"github.com/p0t4t0sandwich/minecraft-be-websocket-api/src/protocol/events"
)

//go:embed dash.html
var dashHTML []byte

// Script is a saved command script. When a game connects with the id in Bind, it runs automatically.
type Script struct {
	Name string `json:"name"`
	Code string `json:"code"`
	Bind string `json:"bind"`
}

// Dashboard serves the control panel and runs scripts.
type Dashboard struct {
	wss  *WebSocketServer
	file string

	mu      sync.Mutex
	scripts map[string]Script
	runs    map[string]context.CancelFunc // by connection id
	logs    []string
}

// NewDashboard loads saved scripts from DASH_DATA (default scripts.json).
func NewDashboard(wss *WebSocketServer) *Dashboard {
	d := &Dashboard{wss: wss, file: os.Getenv("DASH_DATA"), scripts: map[string]Script{}, runs: map[string]context.CancelFunc{}}
	if d.file == "" {
		d.file = "scripts.json"
	}
	if b, err := os.ReadFile(d.file); err == nil {
		var list []Script
		if json.Unmarshal(b, &list) == nil {
			for _, s := range list {
				d.scripts[s.Name] = s
			}
		}
	}
	return d
}

func (d *Dashboard) logf(format string, a ...any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logs = append(d.logs, time.Now().Format("15:04:05 ")+fmt.Sprintf(format, a...))
	if len(d.logs) > 200 {
		d.logs = d.logs[len(d.logs)-200:]
	}
}

func (d *Dashboard) persist() { // caller holds d.mu
	list := make([]Script, 0, len(d.scripts))
	for _, s := range d.scripts {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	b, _ := json.MarshalIndent(list, "", "  ")
	_ = os.WriteFile(d.file, b, 0o644)
}

// OnConnect runs every script bound to the id of a freshly connected game.
func (d *Dashboard) OnConnect(id string, _ []byte, _ map[string]interface{}, _ *events.EventPacket) {
	d.logf("[%s] connected", id)
	d.mu.Lock()
	var code, name string
	for _, s := range d.scripts {
		if s.Bind == id {
			code, name = s.Code, s.Name
		}
	}
	d.mu.Unlock()
	if name != "" {
		d.logf("[%s] auto-running script %q", id, name)
		d.start(id, code)
	}
}

// start runs code on connection id, replacing any run already going on that id.
func (d *Dashboard) start(id, code string) error {
	prog, err := parseScript(code)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.mu.Lock()
	if old := d.runs[id]; old != nil {
		old()
	}
	d.runs[id] = cancel
	d.mu.Unlock()
	go func() {
		d.waitForName(ctx, id)
		ok := runScript(ctx, prog,
			func(line string) bool {
				line = d.expand(id, line)
				return d.wss.Connected(id) && d.wss.SendPacket(id, commands.NewCommandPacket(line)) == nil
			})
		d.mu.Lock()
		if ctx.Err() == nil {
			delete(d.runs, id)
		}
		d.mu.Unlock()
		if ok {
			d.logf("[%s] script finished, disconnecting", id)
			time.Sleep(500 * time.Millisecond) // let the last commands run first
			d.wss.Disconnect(id)
		} else {
			d.logf("[%s] script stopped", id)
		}
	}()
	return nil
}

// waitForName makes sure the host's player name is known (plain connections do not
// reveal it during a handshake, so ask for it) and waits up to 2 seconds for the reply.
func (d *Dashboard) waitForName(ctx context.Context, id string) {
	if d.wss.PlayerName(id) != "" {
		return
	}
	d.wss.SendPacket(id, commands.NewCommandPacket("getlocalplayername"))
	for i := 0; i < 40 && d.wss.PlayerName(id) == "" && ctx.Err() == nil; i++ {
		time.Sleep(50 * time.Millisecond)
	}
}

// expand fills in the host variables of a script line:
//
//	{player}  the host's player name
//	@host     selector for the host only: @a[name="Name"]  (falls back to @s)
func (d *Dashboard) expand(id, line string) string {
	name := d.wss.PlayerName(id)
	if name == "" {
		return strings.ReplaceAll(line, "@host", "@s")
	}
	line = strings.ReplaceAll(line, "{player}", name)
	return strings.ReplaceAll(line, "@host", `@a[name="`+name+`"]`)
}

// ---------------------------------------------------------------- script language
//
//	say hello            any other line is sent as a command
//	wait 1.5             pause in seconds
//	repeat 10 [as n]     run the block 10 times; {n} (default {i}) is the 1-based counter
//	forever              repeat until stopped or disconnected
//	end                  closes repeat/forever;  # starts a comment
//	{player}, @host      the host's player name / a selector for only the host

type node struct {
	kind string // cmd, wait, repeat, forever
	text string
	n    int
	v    string
	secs float64
	body []*node
}

func parseScript(code string) ([]*node, error) {
	root := &node{}
	stack := []*node{root}
	for i, raw := range strings.Split(code, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		top := stack[len(stack)-1]
		switch strings.ToLower(f[0]) {
		case "wait":
			if len(f) < 2 {
				return nil, fmt.Errorf("line %d: wait needs seconds", i+1)
			}
			s, err := strconv.ParseFloat(f[1], 64)
			if err != nil || s < 0 {
				return nil, fmt.Errorf("line %d: bad wait %q", i+1, f[1])
			}
			top.body = append(top.body, &node{kind: "wait", secs: s})
		case "repeat":
			if len(f) < 2 {
				return nil, fmt.Errorf("line %d: repeat needs a count", i+1)
			}
			n, err := strconv.Atoi(f[1])
			if err != nil || n < 0 {
				return nil, fmt.Errorf("line %d: bad repeat count %q", i+1, f[1])
			}
			v := "i"
			if len(f) >= 4 && strings.EqualFold(f[2], "as") {
				v = f[3]
			}
			nd := &node{kind: "repeat", n: n, v: v}
			top.body = append(top.body, nd)
			stack = append(stack, nd)
		case "forever":
			nd := &node{kind: "forever"}
			top.body = append(top.body, nd)
			stack = append(stack, nd)
		case "end":
			if len(stack) == 1 {
				return nil, fmt.Errorf("line %d: end without repeat/forever", i+1)
			}
			stack = stack[:len(stack)-1]
		default:
			top.body = append(top.body, &node{kind: "cmd", text: strings.TrimPrefix(line, "/")})
		}
	}
	if len(stack) > 1 {
		return nil, fmt.Errorf("missing end for a repeat/forever")
	}
	return root.body, nil
}

// runScript executes prog, calling send for each command (false = connection gone).
// It returns true if the script ran to its end.
func runScript(ctx context.Context, prog []*node, send func(string) bool) bool {
	return execNodes(ctx, prog, map[string]int{}, send)
}

func execNodes(ctx context.Context, nodes []*node, vars map[string]int, send func(string) bool) bool {
	sleep := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	for _, n := range nodes {
		if ctx.Err() != nil {
			return false
		}
		switch n.kind {
		case "cmd":
			line := n.text
			for k, v := range vars {
				line = strings.ReplaceAll(line, "{"+k+"}", strconv.Itoa(v))
			}
			if !send(line) || !sleep(50*time.Millisecond) { // small gap so the game is not flooded
				return false
			}
		case "wait":
			if !sleep(time.Duration(n.secs * float64(time.Second))) {
				return false
			}
		case "repeat":
			for i := 1; i <= n.n; i++ {
				vars[n.v] = i
				if !execNodes(ctx, n.body, vars, send) {
					return false
				}
			}
			delete(vars, n.v)
		case "forever":
			for {
				if !execNodes(ctx, n.body, vars, send) || !sleep(10*time.Millisecond) {
					return false
				}
			}
		}
	}
	return true
}

// ---------------------------------------------------------------- HTTP

// ApplyRoutes mounts the dashboard at /dash/.
func (d *Dashboard) ApplyRoutes(r *http.ServeMux) {
	r.HandleFunc("GET /dash/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(dashHTML)
	})
	r.HandleFunc("GET /dash/api/state", d.state)
	r.HandleFunc("POST /dash/api/scripts", d.save)
	r.HandleFunc("DELETE /dash/api/scripts/{name}", d.del)
	r.HandleFunc("POST /dash/api/run", d.run)
	r.HandleFunc("POST /dash/api/stop", d.stop)
	r.HandleFunc("POST /dash/api/cmd", d.cmd)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (d *Dashboard) state(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list := make([]Script, 0, len(d.scripts))
	for _, s := range d.scripts {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	running := []string{}
	for id := range d.runs {
		running = append(running, id)
	}
	conns := d.wss.ConnIDs()
	sort.Strings(conns)
	logs := d.logs
	if logs == nil {
		logs = []string{}
	}
	reply(w, 200, map[string]any{"conns": conns, "scripts": list, "running": running, "log": logs})
}

func (d *Dashboard) save(w http.ResponseWriter, r *http.Request) {
	var s Script
	if json.NewDecoder(r.Body).Decode(&s) != nil || strings.TrimSpace(s.Name) == "" {
		reply(w, 400, map[string]string{"error": "name required"})
		return
	}
	if _, err := parseScript(s.Code); err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	d.mu.Lock()
	d.scripts[s.Name] = s
	d.persist()
	d.mu.Unlock()
	reply(w, 200, map[string]string{"ok": "saved"})
}

func (d *Dashboard) del(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	delete(d.scripts, r.PathValue("name"))
	d.persist()
	d.mu.Unlock()
	reply(w, 200, map[string]string{"ok": "deleted"})
}

func (d *Dashboard) run(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID, Code string }
	if json.NewDecoder(r.Body).Decode(&b) != nil || !d.wss.Connected(b.ID) {
		reply(w, 400, map[string]string{"error": "pick a connected id"})
		return
	}
	if err := d.start(b.ID, b.Code); err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	d.logf("[%s] script started", b.ID)
	reply(w, 200, map[string]string{"ok": "started"})
}

func (d *Dashboard) stop(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID string }
	json.NewDecoder(r.Body).Decode(&b)
	d.mu.Lock()
	if c := d.runs[b.ID]; c != nil {
		c()
		delete(d.runs, b.ID)
	}
	d.mu.Unlock()
	reply(w, 200, map[string]string{"ok": "stopped"})
}

func (d *Dashboard) cmd(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID, Cmd string }
	if json.NewDecoder(r.Body).Decode(&b) != nil || !d.wss.Connected(b.ID) {
		reply(w, 400, map[string]string{"error": "pick a connected id"})
		return
	}
	if err := d.wss.SendPacket(b.ID, commands.NewCommandPacket(strings.TrimPrefix(b.Cmd, "/"))); err != nil {
		reply(w, 500, map[string]string{"error": err.Error()})
		return
	}
	d.logf("[%s] > %s", b.ID, b.Cmd)
	reply(w, 200, map[string]string{"ok": "sent"})
}
