package server

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestScriptLoops(t *testing.T) {
	prog, err := parseScript("say a\nrepeat 2 as n\n  say b{n}\n  repeat 2\n    say c{n}{i}\n  end\nend\n# x\nsay z")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	runScript(context.Background(), prog, func(s string) bool { got = append(got, s); return true })
	want := []string{"say a", "say b1", "say c11", "say c12", "say b2", "say c21", "say c22", "say z"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if _, err := parseScript("repeat 3\nsay x"); err == nil {
		t.Fatal("want missing-end error")
	}
}

func TestForeverStops(t *testing.T) {
	prog, _ := parseScript("forever\n say x\nend")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	n := 0
	if runScript(ctx, prog, func(string) bool { n++; return true }) || n == 0 {
		t.Fatalf("forever should run then be stopped (n=%d)", n)
	}
}

func TestHostExpand(t *testing.T) {
	wss := NewWebSocketServer()
	d := NewDashboard(wss)
	if got := d.expand("x", "kill @host"); got != "kill @s" {
		t.Fatalf("fallback: %q", got)
	}
	wss.SetPlayerName("x", "Sebastian R")
	if got := d.expand("x", `tp @host ~ ~10 ~; say hi {player}`); got != `tp @a[name="Sebastian R"] ~ ~10 ~; say hi Sebastian R` {
		t.Fatalf("expand: %q", got)
	}
	if extractPlayerName([]byte(`{"body":{"localplayername":"Bob","statusCode":0}}`)) != "Bob" {
		t.Fatal("extract")
	}
}
