package netstate

import "testing"

// Where the networks cannot be read (Android), each report of the host
// names another network.
func TestKeyFollowsReports(t *testing.T) {
	old := readCurrent
	readCurrent = func() (string, bool) { return "", false }
	t.Cleanup(func() { readCurrent = old })
	before, _ := Key()
	Report(true)
	if after, ok := Key(); after == before || ok {
		t.Fatalf("key %q then %q ok=%t", before, after, ok)
	}
	readCurrent = func() (string, bool) { return "eth0 gw", true }
	if key, ok := Key(); key != "eth0 gw" || !ok {
		t.Fatalf("readable: %q %t", key, ok)
	}
}
