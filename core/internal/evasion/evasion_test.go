package evasion

import (
	"fmt"
	"strings"
	"testing"
)

// A network without a key (Android 10+) keeps and gets the tunnel that last
// worked anywhere; a known network keeps its own.
func TestWaysAnyNetwork(t *testing.T) {
	dir, n := t.TempDir(), noNetworks{}
	n.Ready(dir, "", "masque")
	if got := n.Start(dir, ""); got != "masque" {
		t.Fatalf("no key: %q", got)
	}
	n.Ready(dir, "op1", "gool")
	n.Ready(dir, "op2", "plain")
	if a, b, c := n.Start(dir, "op1"), n.Start(dir, "new"), n.Start(dir, ""); a != "gool" || b != "plain" || c != "plain" {
		t.Fatalf("op1=%q new=%q none=%q", a, b, c)
	}
}

// WARP through Mozilla is kept for its own network only, never as the way
// for networks not seen before ("*"): there Mozilla may need WARP itself.
func TestViaMozillaKeptForItsNetworkOnly(t *testing.T) {
	dir := t.TempDir()
	var n noNetworks
	n.Ready(dir, "mci", "fragment")
	n.Ready(dir, "mci", ViaMozilla)
	if got := n.Start(dir, "mci"); got != ViaMozilla {
		t.Fatalf("mci: %q", got)
	}
	if got := n.Start(dir, "new"); got != "fragment" {
		t.Fatalf("an unseen network starts with %q", got)
	}
}

// Remembered tells a network's own tunnel from the one of any network.
func TestRememberedIsTheNetworksOwn(t *testing.T) {
	dir := t.TempDir()
	var n noNetworks
	n.Ready(dir, "modem", "plain")
	n.Ready(dir, "sim", ViaMozilla)
	for key, want := range map[string]string{"modem": "plain", "sim": ViaMozilla, "new": "", "": ""} {
		if got := Remembered(dir, key); got != want {
			t.Fatalf("%q: %q, want %q", key, got, want)
		}
	}
}

// The ladder keeps its first three ways where ways.json expects them, the
// new ones after; the user's server name comes first only when set and
// valid.
func TestTunnelsLadder(t *testing.T) {
	t.Cleanup(func() { SetCustomSNI("") })
	ladder := func() string {
		var out []string
		for _, w := range Tunnels() {
			out = append(out, w.Name+fmt.Sprint(w.Args))
		}
		return strings.Join(out, " ")
	}
	base := "plain[] fragment[--fragment] sni[--fragment --masque-sni consumer-masque.cloudflareclient.com]" +
		" chatgpt[--masque-sni chatgpt.com] chatgpt-fragment[--fragment --masque-sni chatgpt.com] ipv6[-6]"
	if got := ladder(); got != base {
		t.Fatalf("default ladder:\n got %s\nwant %s", got, base)
	}
	if SetCustomSNI("") {
		t.Fatal("empty reported a change")
	}
	if !SetCustomSNI("edge.example-1.com") || SetCustomSNI("edge.example-1.com") {
		t.Fatal("a new name is one change")
	}
	if got, want := ladder(), "custom[--masque-sni edge.example-1.com] "+base; got != want {
		t.Fatalf("custom ladder:\n got %s\nwant %s", got, want)
	}
	for _, bad := range []string{"https://chatgpt.com", "chatgpt.com:443", "chat gpt.com", " chatgpt.com", "-6",
		"--upstream", "a..b", ".chatgpt.com", "chatgpt.com.", "chat_gpt.com", "-a.com", "a-.com",
		strings.Repeat("a.", 126) + "ab", strings.Repeat("a", 64) + ".com", "چت.com"} {
		if ValidSNI(bad) {
			t.Errorf("%q is valid", bad)
		}
		SetCustomSNI(bad)
		if got := ladder(); got != base {
			t.Errorf("%q: %s", bad, got)
		}
	}
	for _, good := range []string{"chatgpt.com", "localhost", "a.b-c.d1", strings.Repeat("a", 63) + ".com"} {
		if !ValidSNI(good) {
			t.Errorf("%q is invalid", good)
		}
	}
}
