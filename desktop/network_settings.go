package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// NetworkSettings are user defaults for the desktop listener and outbound TLS.
// Changing them while the listener is active requires stopping it first.
type NetworkSettings struct {
	ListenerAddr     string                   `json:"listenerAddr"`
	InsecureUpstream bool                     `json:"insecureUpstream"`
	UpstreamProxy    string                   `json:"upstreamProxy,omitempty"`
	UpstreamRules    []proxy.UpstreamRule     `json:"upstreamRules,omitempty"`
	HostOverrides    []proxy.HostOverride     `json:"hostOverrides,omitempty"`
	EnableHTTP2      bool                     `json:"enableHttp2,omitempty"`
	InvisibleProxy   bool                     `json:"invisibleProxy,omitempty"`
	SSLPassThrough   []string                 `json:"sslPassThrough,omitempty"`
	ClientCerts      []proxy.ClientCertConfig `json:"clientCerts,omitempty"`
}

func defaultNetworkSettings() NetworkSettings {
	return NetworkSettings{ListenerAddr: "127.0.0.1:8080", InsecureUpstream: false}
}

func validateNetworkSettings(s NetworkSettings) error {
	host, port, err := net.SplitHostPort(s.ListenerAddr)
	if err != nil {
		return fmt.Errorf("invalid listener address: %w", err)
	}
	if host == "" {
		return fmt.Errorf("listener host is required; use 127.0.0.1 for local access")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("listener port must be between 1 and 65535")
	}
	if err := proxy.ValidateUpstreamURL(s.UpstreamProxy); err != nil {
		return err
	}
	for _, r := range s.UpstreamRules {
		if strings.TrimSpace(r.HostPattern) == "" {
			return fmt.Errorf("upstream rule host pattern is required")
		}
		if err := proxy.ValidateUpstreamURL(r.UpstreamURL); err != nil {
			return err
		}
	}
	for _, o := range s.HostOverrides {
		if err := proxy.ValidateHostOverride(o); err != nil {
			return err
		}
	}
	for _, cc := range s.ClientCerts {
		if err := proxy.ValidateClientCert(cc); err != nil {
			return err
		}
	}
	return nil
}

func networkSettingsPath() string {
	return filepath.Join(configDir(), "network-settings.json")
}

func loadNetworkSettings(path string) (NetworkSettings, error) {
	s := defaultNetworkSettings()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return defaultNetworkSettings(), err
	}
	if err := validateNetworkSettings(s); err != nil {
		return defaultNetworkSettings(), err
	}
	return s, nil
}

func saveNetworkSettings(path string, s NetworkSettings) error {
	if err := validateNetworkSettings(s); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".network-settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (a *App) networkSettingsLocked() NetworkSettings {
	return NetworkSettings{
		ListenerAddr:     a.addr,
		InsecureUpstream: a.insecureUpstream,
		UpstreamProxy:    a.upstreamProxy,
		UpstreamRules:    append([]proxy.UpstreamRule(nil), a.upstreamRules...),
		HostOverrides:    append([]proxy.HostOverride(nil), a.hostOverrides...),
		EnableHTTP2:      a.enableHTTP2,
		InvisibleProxy:   a.invisibleProxy,
		SSLPassThrough:   append([]string(nil), a.sslPassThrough...),
		ClientCerts:      append([]proxy.ClientCertConfig(nil), a.clientCerts...),
	}
}

// GetNetworkSettings returns the persisted desktop network defaults.
func (a *App) GetNetworkSettings() NetworkSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.networkSettingsLocked()
}

// SetNetworkSettings applies defaults after the active listener has stopped.
func (a *App) SetNetworkSettings(s NetworkSettings) (NetworkSettings, error) {
	s.UpstreamProxy = strings.TrimSpace(s.UpstreamProxy)
	if err := validateNetworkSettings(s); err != nil {
		return a.GetNetworkSettings(), err
	}
	a.mu.Lock()
	if a.running {
		current := a.networkSettingsLocked()
		a.mu.Unlock()
		return current,
			fmt.Errorf("stop the proxy before changing network settings")
	}
	if err := saveNetworkSettings(networkSettingsPath(), s); err != nil {
		current := a.networkSettingsLocked()
		a.mu.Unlock()
		return current, err
	}
	a.addr = s.ListenerAddr
	a.insecureUpstream = s.InsecureUpstream
	a.upstreamProxy = s.UpstreamProxy
	a.upstreamRules = append([]proxy.UpstreamRule(nil), s.UpstreamRules...)
	a.hostOverrides = append([]proxy.HostOverride(nil), s.HostOverrides...)
	proxy.SetGlobalRouting(a.upstreamRules, a.hostOverrides)
	a.enableHTTP2 = s.EnableHTTP2
	a.invisibleProxy = s.InvisibleProxy
	a.sslPassThrough = append([]string(nil), s.SSLPassThrough...)
	a.clientCerts = append([]proxy.ClientCertConfig(nil), s.ClientCerts...)
	a.rep.SetInsecureUpstream(s.InsecureUpstream)
	a.rep.SetUpstreamProxy(s.UpstreamProxy)
	if a.raceEngine != nil {
		a.raceEngine.InsecureUpstream = s.InsecureUpstream
		a.raceEngine.UpstreamProxy = s.UpstreamProxy
	}
	if a.sessionEngine != nil {
		a.sessionEngine.UpdateNetwork(s.InsecureUpstream, s.UpstreamProxy)
	}
	a.mu.Unlock()
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "proxy:status", a.GetStatus())
	}
	return s, nil
}
