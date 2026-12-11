package service

import (
	"context"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
)

// lookupProfile is a profile whose operator lookup always fails, counting
// the lookups.
type lookupProfile struct {
	stubProfile
	lookups *int
}

func (p lookupProfile) NetworkOperator(context.Context, func(context.Context, string) ([]byte, error)) (string, string, string) {
	*p.lookups++
	return "", "", ""
}
func (lookupProfile) NetworkNeeded(string, string) bool   { return false }
func (lookupProfile) NetworkNote(string, string)          {}
func (lookupProfile) NetworkStart(string, string) string  { return "" }
func (lookupProfile) NetworkReady(string, string, string) {}

// A failed operator lookup is not asked again at once on the same network,
// and is after a network change.
func TestFailedOperatorLookupIsKeptUntilNetworkChange(t *testing.T) {
	var lookups int
	evasion.Register(lookupProfile{lookups: &lookups})
	t.Cleanup(func() { evasion.Register(nil) })
	d := newTestDaemon(t)
	d.operator(context.Background())
	d.operator(context.Background())
	if lookups != 1 {
		t.Fatalf("lookups=%d, want 1", lookups)
	}
	d.forgetOperator()
	d.operator(context.Background())
	if lookups != 2 {
		t.Fatalf("lookups=%d after a network change, want 2", lookups)
	}
}

// switchingProfile finds the operator "old", but the network changes while
// it looks (forget), the way modem→SIM does under a lookup in flight.
type switchingProfile struct {
	lookupProfile
	forget func()
}

func (p switchingProfile) NetworkOperator(context.Context, func(context.Context, string) ([]byte, error)) (string, string, string) {
	*p.lookups++
	if *p.lookups == 1 {
		p.forget()
		return "old", "Old operator", "IR"
	}
	return "new", "New operator", "IR"
}

// A lookup that ends after the network changed is not kept for the new
// network.
func TestOperatorLookupAcrossANetworkChangeIsNotKept(t *testing.T) {
	var lookups int
	d := newTestDaemon(t)
	evasion.Register(switchingProfile{lookupProfile: lookupProfile{lookups: &lookups}, forget: d.forgetOperator})
	t.Cleanup(func() { evasion.Register(nil) })
	d.operator(context.Background())
	if got := d.operator(context.Background()).key; got != "new" {
		t.Fatalf("operator=%q after the network changed, want new (lookups=%d)", got, lookups)
	}
}
