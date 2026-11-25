package main

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestNetworkSettingsRoundTripAndValidation(t *testing.T) {
	if defaultNetworkSettings().InsecureUpstream {
		t.Fatal("upstream TLS verification must be enabled by default")
	}
	path := filepath.Join(t.TempDir(), "network.json")
	want := NetworkSettings{ListenerAddr: "127.0.0.1:8181", InsecureUpstream: false}
	if err := saveNetworkSettings(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadNetworkSettings(path)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("settings = %+v, %v", got, err)
	}
	for _, invalid := range []string{"", "localhost", ":8080", "127.0.0.1:0", "127.0.0.1:99999"} {
		if err := validateNetworkSettings(NetworkSettings{ListenerAddr: invalid}); err == nil {
			t.Errorf("accepted invalid listener %q", invalid)
		}
	}
}
