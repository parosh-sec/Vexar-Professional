package main

import (
	"strings"
	"testing"
)

func TestTargetsAreSeparateFromRecording(t *testing.T) {
	a := &App{}
	if a.recordMatcher() != nil || a.targetMatcher() != nil {
		t.Fatal("with nothing set, everything is recorded and nothing may be tested")
	}
	if err := a.checkTarget("example.com:443"); err == nil {
		t.Fatal("scanning must need a target")
	}

	// Targets without "record only targets": still record everything, but only
	// targets may be tested.
	a.SetScope(ScopeConfig{Hosts: []string{"https://Example.COM/app", ""}})
	if a.recordMatcher() != nil {
		t.Fatal("recording should stay unfiltered")
	}
	if err := a.checkTarget("api.example.com:443"); err != nil {
		t.Fatalf("subdomain of a target should be testable: %v", err)
	}
	if err := a.checkTarget("other.org:443"); err == nil || !strings.Contains(err.Error(), "not one of your targets") {
		t.Fatalf("other.org should be refused, got %v", err)
	}

	a.SetScope(ScopeConfig{Enabled: true, Hosts: []string{"example.com"}})
	if m := a.recordMatcher(); m == nil || !m("api.example.com") || m("other.org") {
		t.Fatal("record-only-targets should filter recording to targets")
	}

	if got := a.AddTarget("https://shop.test:8443/x").Hosts; len(got) != 2 || got[1] != "shop.test" {
		t.Fatalf("AddTarget = %q", got)
	}
}

func TestBurpStyleScopeIncludeExcludeAndURLTesting(t *testing.T) {
	a := &App{}
	a.AddScopeRule(false, "https://example.com:8443/api")
	a.AddScopeRule(true, "https://example.com:8443/api/logout")

	if res := a.TestScopeURL("https://example.com:8443/api/users"); !res.InScope {
		t.Fatalf("expected /api/users to be in scope, got %+v", res)
	}
	if res := a.TestScopeURL("https://example.com:8443/api/logout"); res.InScope {
		t.Fatalf("expected /api/logout to be excluded, got %+v", res)
	}
	if err := a.checkTargetFlow("https", "example.com:8443", "/api/logout"); err == nil {
		t.Fatal("excluded path should fail checkTargetFlow")
	}
	if err := a.checkTargetFlow("https", "example.com:8443", "/api/users"); err != nil {
		t.Fatalf("included path should pass checkTargetFlow: %v", err)
	}

	removed := a.RemoveTarget("example.com")
	if len(removed.Hosts) != 0 || len(removed.Include) != 0 {
		t.Fatalf("expected RemoveTarget to clear example.com, got %+v", removed)
	}
}
