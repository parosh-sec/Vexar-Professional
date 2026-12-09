package main

import (
	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/oast"
)

func (a *App) ensureOASTLocal() *oast.LocalListener {
	a.mu.Lock()
	if a.oastLocal == nil && a.oastClient != nil {
		ll := oast.NewLocalListener(a.oastClient.Store())
		ll.SetCorrelator(func(raw string) (int64, string, bool) {
			if c := a.getOASTClient(); c != nil {
				return c.Correlate(raw)
			}
			return 0, "", false
		})
		a.oastLocal = ll
	}
	ll := a.oastLocal
	a.mu.Unlock()
	return ll
}

// StartOASTLocal starts the local self-hosted HTTP/DNS OAST listener with custom responder config.
func (a *App) StartOASTLocal(cfg oast.ResponderConfig) (oast.LocalStatus, error) {
	ll := a.ensureOASTLocal()
	if ll == nil {
		return oast.LocalStatus{}, nil
	}
	return ll.Start(cfg)
}

// StopOASTLocal shuts down the local OAST listener.
func (a *App) StopOASTLocal() {
	if ll := a.ensureOASTLocal(); ll != nil {
		ll.Stop()
	}
}

// GetOASTLocalStatus returns the local OAST listener status and bound addresses.
func (a *App) GetOASTLocalStatus() oast.LocalStatus {
	if ll := a.ensureOASTLocal(); ll != nil {
		return ll.Status()
	}
	return oast.LocalStatus{}
}

// SetOASTResponder updates the local OAST custom HTTP response status, headers, and body.
func (a *App) SetOASTResponder(cfg oast.ResponderConfig) {
	if ll := a.ensureOASTLocal(); ll != nil {
		ll.SetConfig(cfg)
	}
}

// GetOASTResponder returns the configured local OAST responder settings.
func (a *App) GetOASTResponder() oast.ResponderConfig {
	if ll := a.ensureOASTLocal(); ll != nil {
		return ll.Config()
	}
	return oast.ResponderConfig{}
}

// ParseJWKSToPEM converts a JWK or JWKS JSON document into PKIX PEM public keys.
func (a *App) ParseJWKSToPEM(input string) ([]string, error) {
	return kjwt.ParseJWKSToPEM(input)
}
