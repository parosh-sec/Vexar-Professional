package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

func loadCLIProject(
	path string,
	store *history.Store,
	findings *scanner.Scanner,
	rep *repeater.Repeater,
	ruleSet *rules.Set,
	sessEng *session.Engine,
	tamperEng *tamper.Engine,
	scopeMu *sync.RWMutex,
	scopeCfg *scope.Config,
) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil // new project path; will be written on exit
	}
	f, err := project.Load(path)
	if err != nil {
		return err
	}
	if err := ruleSet.Replace(f.Rules); err != nil {
		return fmt.Errorf("load project rules: %w", err)
	}
	store.Clear()
	for _, fl := range f.FlowList() {
		store.Add(fl)
	}
	findings.Restore(f.Findings)
	repTabs := make([]*repeater.Tab, 0, len(f.Repeater))
	for _, d := range f.Repeater {
		t := &repeater.Tab{
			ID: d.ID, Name: d.Name, Scheme: d.Scheme, Host: d.Host,
			Raw: d.Raw, Group: d.Group, Notes: d.Notes,
			Protocol: d.Protocol, FollowRedirects: d.FollowRedirects, PreserveCL: d.PreserveCL,
		}
		for _, sent := range d.History {
			t.History = append(t.History, sent.ToFlow())
		}
		repTabs = append(repTabs, t)
	}
	rep.Restore(repTabs)
	if len(f.BChecks) > 0 {
		_ = activescan.SetBChecks(f.BChecks)
	}
	if len(f.BambdaRules) > 0 {
		_ = store.SetAutoTagRules(f.BambdaRules)
	}
	if len(f.CustomScanRules) > 0 {
		_ = findings.SetCustomRules(f.CustomScanRules)
	}
	if tamperEng != nil {
		if f.TamperScript != "" {
			_ = tamperEng.SetScript(f.TamperScript)
		}
		if len(f.TamperLibrary) > 0 {
			_ = tamperEng.SetLibrary(f.TamperLibrary)
		}
		tamperEng.SetEnabled(f.TamperEnabled)
	}
	_ = sessEng.SetRules(f.SessionRules)
	sessEng.Jar().SetCookies(f.Cookies)
	sessEng.Jar().SetEnabled(f.CookieJarEnabled)

	scopeMu.Lock()
	scopeCfg.Enabled = f.ScopeOn
	scopeCfg.Advanced = f.ScopeAdvanced
	scopeCfg.Hosts = append([]string(nil), f.ScopeHosts...)
	scopeCfg.Include = append([]scope.Rule(nil), f.ScopeInclude...)
	scopeCfg.Exclude = append([]scope.Rule(nil), f.ScopeExclude...)
	scopeMu.Unlock()
	return nil
}

func saveCLIProject(
	path string,
	store *history.Store,
	findings *scanner.Scanner,
	rep *repeater.Repeater,
	ruleSet *rules.Set,
	sessEng *session.Engine,
	tamperEng *tamper.Engine,
	scopeMu *sync.RWMutex,
	scopeCfg *scope.Config,
) error {
	flows := store.Snapshot()
	dtos := make([]project.FlowDTO, 0, len(flows))
	for _, f := range flows {
		if loaded, ok := store.Get(f.ID); ok {
			dtos = append(dtos, project.FromFlow(loaded))
		} else {
			dtos = append(dtos, project.FromFlow(f))
		}
	}
	tabs := rep.Tabs()
	repDTOs := make([]project.RepeaterDTO, 0, len(tabs))
	for _, t := range tabs {
		d := project.RepeaterDTO{
			ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: t.Raw,
			Group: t.Group, Notes: t.Notes, Protocol: t.Protocol,
			FollowRedirects: t.FollowRedirects, PreserveCL: t.PreserveCL,
		}
		for _, hf := range t.History {
			d.History = append(d.History, project.FromFlow(hf))
		}
		repDTOs = append(repDTOs, d)
	}
	var tamperScript string
	var tamperEnabled bool
	if tamperEng != nil {
		tamperScript, tamperEnabled = tamperEng.GetScript()
	}
	scopeMu.RLock()
	sc := *scopeCfg
	sc.Hosts = append([]string(nil), scopeCfg.Hosts...)
	sc.Include = append([]scope.Rule(nil), scopeCfg.Include...)
	sc.Exclude = append([]scope.Rule(nil), scopeCfg.Exclude...)
	scopeMu.RUnlock()

	return project.Save(path, project.File{
		Version:          "2.5.0",
		Flows:            dtos,
		Rules:            ruleSet.List(),
		Findings:         findings.Findings(),
		Repeater:         repDTOs,
		ScopeOn:          sc.Enabled,
		ScopeAdvanced:    sc.Advanced,
		ScopeHosts:       sc.Hosts,
		ScopeInclude:     sc.Include,
		ScopeExclude:     sc.Exclude,
		CustomScanRules:  findings.CustomRules(),
		BChecks:          activescan.GetBChecks(),
		BambdaRules:      store.AutoTagRules(),
		TamperLibrary:    tamperEng.Library(),
		TamperScript:     tamperScript,
		TamperEnabled:    tamperEnabled,
		SessionRules:     sessEng.Rules(),
		Cookies:          sessEng.Jar().Cookies(),
		CookieJarEnabled: sessEng.Jar().Enabled(),
	})
}

type ciScanConfig struct {
	TargetURL  string
	Export     string
	OutPath    string
	FailOn     string
	Aggressive bool
	Plus       bool
	Insecure   bool
	Upstream   string
	Middleware *proxy.SenderMiddleware
	SpecPath   string
	GraphQL    bool
	OASTClient *oast.Client
}

func runOneShotCIScan(ctx context.Context, cfg ciScanConfig) (int, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.TargetURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return 1, fmt.Errorf("invalid -scan URL %q", cfg.TargetURL)
	}
	sc := scanner.New()
	var oastGen func(int64, string) string
	if cfg.OASTClient != nil {
		_ = cfg.OASTClient.Start()
		defer cfg.OASTClient.Stop()
		cfg.OASTClient.Store().Subscribe(func(it oast.Interaction) {
			_ = scanner.PromoteOASTCallback(sc, u.Host, cfg.TargetURL, scanner.OASTCallback{
				FlowID:        it.FlowID,
				RuleID:        it.RuleID,
				Protocol:      string(it.Protocol),
				RemoteAddr:    it.RemoteAddr,
				CorrelationID: it.CorrelationID,
				QName:         it.QName,
				RawQuery:      it.RawQuery,
			})
		})
		oastGen = func(flowID int64, ruleID string) string {
			return cfg.OASTClient.GeneratePayload(flowID, ruleID)
		}
	}

	type targetReq struct {
		scheme string
		host   string
		raw    []byte
	}
	var targets []targetReq
	if cfg.SpecPath != "" {
		specBytes, err := os.ReadFile(cfg.SpecPath)
		if err != nil {
			return 1, fmt.Errorf("read -spec %s: %w", cfg.SpecPath, err)
		}
		var seeds []apischema.Seed
		if cfg.GraphQL {
			seeds, err = apischema.ParseGraphQL(string(specBytes), cfg.TargetURL)
		} else {
			seeds, err = apischema.ParseOpenAPI(string(specBytes))
		}
		if err != nil {
			return 1, fmt.Errorf("parse -spec %s: %w", cfg.SpecPath, err)
		}
		for _, s := range seeds {
			scheme, host := s.Scheme, s.Host
			if scheme == "" {
				scheme = u.Scheme
			}
			if host == "" {
				host = u.Host
			}
			targets = append(targets, targetReq{scheme: scheme, host: host, raw: []byte(s.Raw)})
		}
	}
	if len(targets) == 0 {
		reqPath := u.RequestURI()
		if reqPath == "" {
			reqPath = "/"
		}
		raw := fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-CI/2.0\r\nAccept: */*\r\n\r\n", reqPath, u.Host)
		targets = append(targets, targetReq{scheme: u.Scheme, host: u.Host, raw: raw})
	}

	for _, t := range targets {
		activeFindings, err := activescan.Run(ctx, activescan.Config{
			Scheme:           t.scheme,
			Host:             t.host,
			Raw:              t.raw,
			InsecureUpstream: cfg.Insecure,
			UpstreamProxy:    cfg.Upstream,
			Aggressive:       cfg.Aggressive,
			Plus:             cfg.Plus,
			Middleware:       cfg.Middleware,
			OASTGenerator:    oastGen,
			CanaryTracker:    sc.TrackCanary,
			OnExchange: func(_ string, _ []byte, f *proxy.Flow) int64 {
				if f != nil {
					sc.Inspect(f)
					return f.ID
				}
				return 0
			},
		})
		if err != nil {
			return 1, fmt.Errorf("active scan failed: %w", err)
		}
		for _, af := range activeFindings {
			sc.Add(af)
		}
	}

	all := sc.Findings()
	format := strings.TrimSpace(cfg.Export)
	if format == "" {
		format = "sarif"
	}
	report, err := scanner.ExportReport(all, format)
	if err != nil {
		return 1, err
	}
	if cfg.OutPath != "" {
		if err := os.WriteFile(cfg.OutPath, []byte(report), 0o644); err != nil {
			return 1, fmt.Errorf("write report %s: %w", cfg.OutPath, err)
		}
	} else {
		fmt.Print(report)
	}

	if cfg.FailOn != "" {
		thresh := severityRank(cfg.FailOn)
		if thresh == 0 {
			return 1, fmt.Errorf("invalid -fail-on severity %q (use info, low, medium, high, critical)", cfg.FailOn)
		}
		for _, f := range all {
			if severityRank(string(f.Severity)) >= thresh {
				return 2, nil
			}
		}
	}
	return 0, nil
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}
