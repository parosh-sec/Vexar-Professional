package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// AuthRoleSpec specifies credentials/headers representing one authorization role for access-control comparison.
type AuthRoleSpec struct {
	Name            string            `json:"name"`
	Cookie          string            `json:"cookie,omitempty"`
	Authorization   string            `json:"authorization,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	StripHeaders    []string          `json:"stripHeaders,omitempty"`
	Unauthenticated bool              `json:"unauthenticated,omitempty"`
}

// RoleOutcome captures one role's replay result for a given flow.
type RoleOutcome struct {
	RoleName        string `json:"roleName"`
	StatusCode      int    `json:"statusCode"`
	Length          int    `json:"length"`
	DeltaLen        int    `json:"deltaLen"`
	Verdict         string `json:"verdict"` // "SAME_ACCESS" | "DENIED" | "DIFF" | "ERROR"
	Reason          string `json:"reason,omitempty"`
	ResponsePreview string `json:"responsePreview,omitempty"`
	Error           string `json:"error,omitempty"`
}

// AuthCompareRow compares baseline access against one or more credentialed roles.
type AuthCompareRow struct {
	FlowID          int64         `json:"flowId"`
	Method          string        `json:"method"`
	URL             string        `json:"url"`
	BaselineStatus  int           `json:"baselineStatus"`
	BaselineLen     int           `json:"baselineLen"`
	BaselinePreview string        `json:"baselinePreview,omitempty"`
	Outcomes        []RoleOutcome `json:"outcomes"`
}

// RunAuthCompare replays selected flows under alternative auth contexts to surface BOLA/BAC discrepancies.
func (a *App) RunAuthCompare(roles []AuthRoleSpec, flowIDs []int64) ([]AuthCompareRow, error) {
	net := a.GetNetworkSettings()
	sender := proxy.NewSender(proxy.SenderConfig{
		Tool:             "authcompare",
		InsecureUpstream: net.InsecureUpstream,
		UpstreamProxy:    net.UpstreamProxy,
		// Do not attach outboundMiddleware(): shared cookie jar / session macros
		// would contaminate Unauthenticated and Low-Priv role replays.
	})
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	coreRoles := make([]authcompare.RoleSpec, len(roles))
	for i, r := range roles {
		coreRoles[i] = authcompare.RoleSpec{
			Name:            r.Name,
			Cookie:          r.Cookie,
			Authorization:   r.Authorization,
			Headers:         r.Headers,
			StripHeaders:    r.StripHeaders,
			Unauthenticated: r.Unauthenticated,
		}
	}

	coreRows, err := authcompare.Run(ctx, authcompare.Options{
		Sender:      sender,
		LookupFlow:  a.store.Get,
		CheckTarget: a.checkTarget,
	}, coreRoles, flowIDs)
	if err != nil {
		return nil, err
	}

	rows := make([]AuthCompareRow, len(coreRows))
	for i, r := range coreRows {
		rows[i] = toAuthCompareRow(r)
	}
	a.recordAuthLeads(coreRows)
	return rows, nil
}

// SavedAuthRole is a persisted authorization role profile for multi-account testing.
type SavedAuthRole struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Cookie          string            `json:"cookie,omitempty"`
	Authorization   string            `json:"authorization,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	StripHeaders    []string          `json:"stripHeaders,omitempty"`
	Unauthenticated bool              `json:"unauthenticated,omitempty"`
	SourceFlowID    int64             `json:"sourceFlowId,omitempty"`
	SourceHost      string            `json:"sourceHost,omitempty"`
	UpdatedAt       int64             `json:"updatedAt,omitempty"`
}

// AuthWatchConfig configures live background authorization replay on proxy traffic.
type AuthWatchConfig struct {
	Enabled        bool           `json:"enabled"`
	InScopeOnly    bool           `json:"inScopeOnly"`
	SkipStatic     bool           `json:"skipStatic"`
	Roles          []AuthRoleSpec `json:"roles"`
	MaxConcurrency int            `json:"maxConcurrency,omitempty"`
}

// AuthWatchStatus summarizes live authorization watcher state and counts.
type AuthWatchStatus struct {
	Enabled     bool `json:"enabled"`
	InScopeOnly bool `json:"inScopeOnly"`
	SkipStatic  bool `json:"skipStatic"`
	RoleCount   int  `json:"roleCount"`
	TotalRows   int  `json:"totalRows"`
	SameAccess  int  `json:"sameAccess"`
	DiffCount   int  `json:"diffCount"`
	DeniedCount int  `json:"deniedCount"`
	ErrorCount  int  `json:"errorCount"`
	QueueDepth  int  `json:"queueDepth"`
}

func toAuthCompareRow(r authcompare.Row) AuthCompareRow {
	outcomes := make([]RoleOutcome, len(r.Outcomes))
	for j, o := range r.Outcomes {
		outcomes[j] = RoleOutcome{
			RoleName:        o.RoleName,
			StatusCode:      o.StatusCode,
			Length:          o.Length,
			DeltaLen:        o.DeltaLen,
			Verdict:         o.Verdict,
			Reason:          o.Reason,
			ResponsePreview: o.ResponsePreview,
			Error:           o.Error,
		}
	}
	return AuthCompareRow{
		FlowID:          r.FlowID,
		Method:          r.Method,
		URL:             r.URL,
		BaselineStatus:  r.BaselineStatus,
		BaselineLen:     r.BaselineLen,
		BaselinePreview: r.BaselinePreview,
		Outcomes:        outcomes,
	}
}

func (a *App) recordAuthLeads(coreRows []authcompare.Row) {
	if a.scanner == nil || len(coreRows) == 0 {
		return
	}
	added := 0
	for _, lead := range authcompare.RowsToLeads(coreRows, func(id int64) string {
		if fl, ok := a.store.Get(id); ok {
			return fl.Host
		}
		return ""
	}) {
		if a.scanner.Add(scanner.Finding{
			RuleID:           "authcompare.bola",
			Severity:         scanner.High,
			Confidence:       "firm",
			ConfidenceReason: lead.Reason,
			Kind:             "issue",
			Title:            lead.Title,
			Detail:           lead.Detail,
			Host:             lead.Host,
			URL:              lead.URL,
			FlowID:           lead.FlowID,
		}) {
			added++
		}
	}
	if added > 0 {
		a.emit("scanner:changed", int64(0))
	}
}

func authRolesPath() string {
	return filepath.Join(configDir(), "auth_roles.json")
}

func (a *App) loadAuthRoles() {
	raw, err := os.ReadFile(authRolesPath())
	if err != nil {
		return
	}
	var roles []SavedAuthRole
	if json.Unmarshal(raw, &roles) == nil {
		a.authRolesMu.Lock()
		a.authRoles = roles
		a.authRolesMu.Unlock()
	}
}

func (a *App) persistAuthRolesLocked() error {
	b, err := json.MarshalIndent(a.authRoles, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(authRolesPath(), b, 0o600)
}

// ListAuthRoles returns all saved authorization role profiles.
func (a *App) ListAuthRoles() []SavedAuthRole {
	a.authRolesMu.RLock()
	defer a.authRolesMu.RUnlock()
	out := make([]SavedAuthRole, len(a.authRoles))
	copy(out, a.authRoles)
	return out
}

// SaveAuthRole creates or updates a saved authorization role profile.
func (a *App) SaveAuthRole(role SavedAuthRole) ([]SavedAuthRole, error) {
	role.Name = strings.TrimSpace(role.Name)
	if role.Name == "" {
		return nil, fmt.Errorf("role name is required")
	}
	if strings.TrimSpace(role.ID) == "" {
		role.ID = fmt.Sprintf("role-%d", time.Now().UnixNano())
	}
	role.UpdatedAt = time.Now().UnixMilli()

	a.authRolesMu.Lock()
	replaced := false
	for i := range a.authRoles {
		if a.authRoles[i].ID == role.ID {
			a.authRoles[i] = role
			replaced = true
			break
		}
	}
	if !replaced {
		a.authRoles = append(a.authRoles, role)
	}
	_ = a.persistAuthRolesLocked()
	out := make([]SavedAuthRole, len(a.authRoles))
	copy(out, a.authRoles)
	a.authRolesMu.Unlock()
	a.emit("authroles:changed", out)
	return out, nil
}

// DeleteAuthRole deletes a saved authorization role profile by ID.
func (a *App) DeleteAuthRole(id string) ([]SavedAuthRole, error) {
	a.authRolesMu.Lock()
	filtered := make([]SavedAuthRole, 0, len(a.authRoles))
	for _, r := range a.authRoles {
		if r.ID != id {
			filtered = append(filtered, r)
		}
	}
	a.authRoles = filtered
	_ = a.persistAuthRolesLocked()
	out := make([]SavedAuthRole, len(a.authRoles))
	copy(out, a.authRoles)
	a.authRolesMu.Unlock()
	a.emit("authroles:changed", out)
	return out, nil
}

// ExtractAuthRoleFromFlow extracts cookies, Authorization, and token headers from a captured flow into a saved role.
func (a *App) ExtractAuthRoleFromFlow(flowID int64, name string) (SavedAuthRole, error) {
	f, ok := a.store.Get(flowID)
	if !ok || f == nil {
		return SavedAuthRole{}, fmt.Errorf("flow #%d not found", flowID)
	}
	spec := authcompare.ExtractRoleFromFlow(f, name)
	role := SavedAuthRole{
		ID:            fmt.Sprintf("role-%d", time.Now().UnixNano()),
		Name:          spec.Name,
		Cookie:        spec.Cookie,
		Authorization: spec.Authorization,
		Headers:       spec.Headers,
		SourceFlowID:  f.ID,
		SourceHost:    f.Host,
		UpdatedAt:     time.Now().UnixMilli(),
	}
	if _, err := a.SaveAuthRole(role); err != nil {
		return SavedAuthRole{}, err
	}
	return role, nil
}

func (a *App) ensureAuthWatch() *authcompare.Watcher {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authWatch != nil {
		return a.authWatch
	}
	net := a.networkSettingsLocked()
	sender := proxy.NewSender(proxy.SenderConfig{
		Tool:             "authcompare",
		InsecureUpstream: net.InsecureUpstream,
		UpstreamProxy:    net.UpstreamProxy,
		// Do not attach outboundMiddleware(): shared cookie jar / session macros
		// would contaminate Unauthenticated and Low-Priv role replays.
	})
	a.authWatch = authcompare.NewWatcher(authcompare.WatchOptions{
		Sender: sender,
		InScope: func(scheme, host, reqPath string) bool {
			return a.inScopeURL(scheme + "://" + host + reqPath)
		},
		CheckTarget: a.checkTarget,
		OnReplay: func(role authcompare.RoleSpec, baseline *proxy.Flow, res *proxy.Flow) {
			if res != nil {
				res.Comment = "AuthWatch: " + role.Name
				a.store.Add(res)
			}
		},
		OnResult: func(row authcompare.Row) {
			a.recordAuthLeads([]authcompare.Row{row})
			a.emit("authwatch:result", toAuthCompareRow(row))
		},
	})
	return a.authWatch
}

func (a *App) onCapturedFlow(f *proxy.Flow) {
	if f == nil {
		return
	}
	if a.sessionEngine != nil && len(f.Response.Headers) > 0 {
		a.sessionEngine.Jar().CaptureFromResponse(f.Scheme, f.Host, f.Response.Headers)
	}
	a.store.Add(f)
	if a.authWatch != nil {
		a.authWatch.Observe(a.ctx, f)
	}
}

// GetAuthWatchStatus returns current Live AuthZ Watch status and counts.
func (a *App) GetAuthWatchStatus() AuthWatchStatus {
	st := a.ensureAuthWatch().Status()
	return AuthWatchStatus{
		Enabled:     st.Enabled,
		InScopeOnly: st.InScopeOnly,
		SkipStatic:  st.SkipStatic,
		RoleCount:   st.RoleCount,
		TotalRows:   st.TotalRows,
		SameAccess:  st.SameAccess,
		DiffCount:   st.DiffCount,
		DeniedCount: st.DeniedCount,
		ErrorCount:  st.ErrorCount,
		QueueDepth:  st.QueueDepth,
	}
}

// ConfigureAuthWatch updates Live AuthZ Watch settings and roles.
func (a *App) ConfigureAuthWatch(cfg AuthWatchConfig) (AuthWatchStatus, error) {
	coreRoles := make([]authcompare.RoleSpec, len(cfg.Roles))
	for i, r := range cfg.Roles {
		coreRoles[i] = authcompare.RoleSpec{
			Name:            r.Name,
			Cookie:          r.Cookie,
			Authorization:   r.Authorization,
			Headers:         r.Headers,
			StripHeaders:    r.StripHeaders,
			Unauthenticated: r.Unauthenticated,
		}
	}
	st := a.ensureAuthWatch().Configure(authcompare.WatchConfig{
		Enabled:        cfg.Enabled,
		InScopeOnly:    cfg.InScopeOnly,
		SkipStatic:     cfg.SkipStatic,
		Roles:          coreRoles,
		MaxConcurrency: cfg.MaxConcurrency,
	})
	out := AuthWatchStatus{
		Enabled:     st.Enabled,
		InScopeOnly: st.InScopeOnly,
		SkipStatic:  st.SkipStatic,
		RoleCount:   st.RoleCount,
		TotalRows:   st.TotalRows,
		SameAccess:  st.SameAccess,
		DiffCount:   st.DiffCount,
		DeniedCount: st.DeniedCount,
		ErrorCount:  st.ErrorCount,
		QueueDepth:  st.QueueDepth,
	}
	a.emit("authwatch:status", out)
	return out, nil
}

// ListAuthWatchResults returns recorded Live AuthZ Watch rows, newest first.
func (a *App) ListAuthWatchResults() []AuthCompareRow {
	coreRows := a.ensureAuthWatch().Results()
	rows := make([]AuthCompareRow, len(coreRows))
	for i, r := range coreRows {
		rows[i] = toAuthCompareRow(r)
	}
	return rows
}

// ClearAuthWatchResults clears recorded Live AuthZ Watch rows and deduplication state.
func (a *App) ClearAuthWatchResults() {
	a.ensureAuthWatch().Clear()
	a.emit("authwatch:status", a.GetAuthWatchStatus())
}

// RunIDORProbe checks selected flows for IDOR/BOLA by perturbing numeric identifiers
// and automatically records verified leads in the scanner findings table.
func (a *App) RunIDORProbe(flowIDs []int64) (int, error) {
	if len(flowIDs) == 0 {
		return 0, fmt.Errorf("select at least one flow ID to probe for IDOR")
	}
	net := a.GetNetworkSettings()
	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: net.InsecureUpstream,
		UpstreamProxy:    net.UpstreamProxy,
		Middleware:       a.outboundMiddleware(),
	})
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	leads, err := authcompare.DetectIDOR(ctx, authcompare.Options{
		Sender:      sender,
		LookupFlow:  a.store.Get,
		CheckTarget: a.checkTarget,
	}, flowIDs)
	if err != nil {
		return 0, err
	}
	added := 0
	if a.scanner != nil {
		for _, lead := range leads {
			if a.scanner.Add(scanner.Finding{
				RuleID:           "authcompare.idor",
				Severity:         scanner.High,
				Confidence:       "firm",
				ConfidenceReason: lead.Reason,
				Kind:             "issue",
				Title:            lead.Title,
				Detail:           lead.Detail,
				Host:             lead.Host,
				URL:              lead.URL,
				FlowID:           lead.FlowID,
			}) {
				added++
			}
		}
	}
	if added > 0 {
		a.emit("scanner:changed", int64(0))
	}
	return added, nil
}
