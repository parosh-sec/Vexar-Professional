package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/har"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/report"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/tamper"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// ExportHAR prompts for a location and writes the captured history as a HAR
// 1.2 archive. A cancelled dialog is a no-op.
func (a *App) ExportHAR() error {
	generation := a.workspaceGeneration.Load()
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Export HAR",
		DefaultFilename: "vexar-export.har",
		Filters:         []wruntime.FileFilter{{DisplayName: "HAR archive (*.har)", Pattern: "*.har"}},
	})
	if err != nil || path == "" {
		return err
	}
	return a.exportHistoryAt(path, a.store.IDs(), generation)
}

// SaveFindingsCSV saves the filtered CSV prepared by the Findings view.
func (a *App) SaveFindingsCSV(csv string) (string, error) {
	return a.saveCSV(csv, "Export Findings CSV", "vexar-findings.csv")
}

// ExportFindingReportMarkdown renders a redacted, submission-ready Markdown PoC
// report for the given finding ID using captured flow and active-scan evidence.
func (a *App) ExportFindingReportMarkdown(findingID int64) (string, error) {
	var target *scanner.Finding
	for _, f := range a.scanner.Findings() {
		if f.ID == findingID {
			cp := f
			target = &cp
			break
		}
	}
	if target == nil {
		return "", fmt.Errorf("finding %d not found", findingID)
	}
	var ev report.EvidenceInput
	ev.Host = target.Host
	var baseFlowRaw string
	if target.FlowID > 0 {
		if fl, ok := a.store.Get(target.FlowID); ok && fl != nil {
			ev.Scheme = fl.Scheme
			if ev.Host == "" {
				ev.Host = fl.Host
			}
			ev.RawRequest = string(fl.Request.Raw)
			ev.RawResponse = string(fl.Response.Raw)
			baseFlowRaw = string(fl.Response.Raw)
		}
	}
	if target.ScanTrafficID > 0 {
		if rawReq, rawResp, found := a.findScanTxForFinding(*target); found {
			ev.RawRequest = rawReq
			ev.RawResponse = rawResp
			if baseFlowRaw != "" {
				ev.BaselineExcerpt = baseFlowRaw
			}
		}
	}
	return report.FormatFindingMarkdown(*target, ev), nil
}

func (a *App) findScanTxForFinding(f scanner.Finding) (rawReq, rawResp string, ok bool) {
	if f.ScanTaskID != "" {
		if run := a.getScanRun(f.ScanTaskID); run != nil {
			run.mu.Lock()
			for _, tx := range run.txs {
				if tx.TxID == f.ScanTrafficID {
					req, resp := tx.RawRequest, tx.RawResponse
					run.mu.Unlock()
					return req, resp, true
				}
			}
			run.mu.Unlock()
		}
		if db := a.scanDB(); db != nil {
			if tx, found, err := db.GetScanTransaction(f.ScanTaskID, f.ScanTrafficID); err == nil && found {
				return tx.RawRequest, tx.RawResponse, true
			}
		}
		return "", "", false
	}
	a.scanMu.Lock()
	runs := make([]*scanRunState, 0, len(a.scanRuns))
	for _, r := range a.scanRuns {
		runs = append(runs, r)
	}
	a.scanMu.Unlock()
	for i := len(runs) - 1; i >= 0; i-- {
		run := runs[i]
		run.mu.Lock()
		for _, tx := range run.txs {
			if tx.TxID == f.ScanTrafficID && strings.EqualFold(tx.Host, f.Host) && (f.URL == "" || tx.URL == f.URL) {
				req, resp := tx.RawRequest, tx.RawResponse
				run.mu.Unlock()
				return req, resp, true
			}
		}
		run.mu.Unlock()
	}
	if db := a.scanDB(); db != nil {
		if snaps, err := db.ListScanTasks(50); err == nil {
			for _, sn := range snaps {
				if tx, found, err := db.GetScanTransaction(sn.Task.ID, f.ScanTrafficID); err == nil && found {
					if strings.EqualFold(tx.Host, f.Host) && (f.URL == "" || tx.URL == f.URL) {
						return tx.RawRequest, tx.RawResponse, true
					}
				}
			}
		}
	}
	return "", "", false
}

// SaveHistoryExport saves a History export using a native file chooser.
func (a *App) SaveHistoryExport(format, content string) (string, error) {
	switch format {
	case "csv":
		return a.saveCSV(content, "Export History CSV", "vexar-history.csv")
	case "curl":
		return a.saveExport("Export cURL script", "vexar-history.sh", "*.sh", []byte(content))
	case "raw":
		return a.saveExport("Export HTTP exchanges", "vexar-history.txt", "*.txt", []byte(content))
	case "json":
		return a.saveExport("Export History JSON", "vexar-history.json", "*.json", []byte(content))
	case "request", "response":
		return a.saveExport("Save HTTP "+format, "vexar-"+format+".http", "*.http", []byte(content))
	default:
		return "", fmt.Errorf("unknown History export format %q", format)
	}
}

// SaveHistoryHAR uses the same HAR encoder as workspace export.
func (a *App) SaveHistoryHAR(ids []int64) (string, error) {
	generation := a.workspaceGeneration.Load()
	if a.ctx == nil {
		return "", fmt.Errorf("desktop save dialog unavailable")
	}
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title: "Export history HAR", DefaultFilename: "vexar-history.har",
		Filters: []wruntime.FileFilter{{DisplayName: "HAR archive (*.har)", Pattern: "*.har"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := a.exportHistoryAt(path, ids, generation); err != nil {
		return "", err
	}
	return path, nil
}

func (a *App) exportHistoryAt(path string, ids []int64, generation uint64) error {
	a.workspaceFiles.Lock()
	defer a.workspaceFiles.Unlock()
	if generation != a.workspaceGeneration.Load() {
		return fmt.Errorf("workspace changed during export")
	}
	return writeExport(path, func(out *os.File) error {
		return har.Write(out, appVersion, ids, a.store.Get)
	})
}

func (a *App) saveCSV(csv, title, filename string) (string, error) {
	return a.saveExport(title, filename, "*.csv", []byte(csv))
}

func (a *App) saveExport(title, filename, pattern string, data []byte) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("desktop save dialog unavailable")
	}
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           title,
		DefaultFilename: filename,
		Filters:         []wruntime.FileFilter{{DisplayName: pattern, Pattern: pattern}},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := writeExport(path, func(f *os.File) error { _, err := f.Write(data); return err }); err != nil {
		return "", fmt.Errorf("save export: %w", err)
	}
	return path, nil
}

// SaveProject prompts for a location and writes flows, rules, findings and
// scope to a project file. A cancelled dialog is a no-op.
func (a *App) SaveProject() error {
	_, err := a.saveProjectDialog()
	return err
}

func (a *App) saveProjectDialog() (bool, error) {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Save VEXAR project",
		DefaultFilename: "session.vexar.db",
		Filters: []wruntime.FileFilter{
			{DisplayName: "VEXAR SQLite workspace (*.vexar.db)", Pattern: "*.vexar.db"},
			{DisplayName: "Compressed VEXAR project (*.vexar.gz)", Pattern: "*.vexar.gz"},
			{DisplayName: "VEXAR JSON project (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil || path == "" {
		return false, err
	}
	if err := a.saveProjectTo(path); err != nil {
		return false, err
	}
	return true, nil
}

// SaveProjectWithWorkspace first captures unsent Repeater edits from the UI.
func (a *App) SaveProjectWithWorkspace(workspace []RepeaterTabView) (bool, error) {
	a.syncRepeaterWorkspace(workspace)
	return a.saveProjectDialog()
}

func (a *App) syncRepeaterWorkspace(workspace []RepeaterTabView) {
	if workspace == nil {
		return
	}
	tabs := make([]*repeater.Tab, 0, len(workspace))
	for _, t := range workspace {
		policy := proxy.NormalizeRedirectPolicy(t.RedirectPolicy, t.FollowRedirects)
		tabs = append(tabs, &repeater.Tab{
			ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host,
			Raw: []byte(t.Raw), Group: t.Group,
			Notes: t.Notes, Protocol: t.Protocol,
			FollowRedirects: policy != proxy.RedirectPolicyNever,
			RedirectPolicy:  policy,
			MaxRedirects:    proxy.EffectiveMaxRedirects(t.MaxRedirects),
			PreserveCL:      t.PreserveCL,
		})
	}
	a.rep.Sync(tabs)
}

func (a *App) saveProjectTo(path string) error {
	a.workspaceFiles.Lock()
	defer a.workspaceFiles.Unlock()
	before, err := a.projectFingerprint()
	if err != nil {
		return err
	}
	if isSQLiteProjectPath(path) {
		err = a.saveSQLiteWorkspace(path)
	} else {
		var file project.File
		file, err = a.buildProjectFile(true)
		if err == nil {
			err = project.Save(path, file)
		}
	}
	if err == nil {
		a.projectBaselineMu.Lock()
		a.projectBaseline = before
		a.projectBaselineMu.Unlock()
	}
	return err
}

func (a *App) buildProjectFile(includeFlows bool) (project.File, error) {
	var dtos []project.FlowDTO
	if includeFlows {
		flows := a.store.Snapshot()
		dtos = make([]project.FlowDTO, 0, len(flows))
		for _, f := range flows {
			dtos = append(dtos, project.FromFlow(f))
		}
	}
	sc := a.GetScope()
	repTabs := a.rep.Tabs()
	sort.Slice(repTabs, func(i, j int) bool { return repTabs[i].ID < repTabs[j].ID })
	repDTOs := make([]project.RepeaterDTO, 0, len(repTabs))
	for _, t := range repTabs {
		policy := proxy.NormalizeRedirectPolicy(t.RedirectPolicy, t.FollowRedirects)
		d := project.RepeaterDTO{
			ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host,
			Raw: t.Raw, Group: t.Group,
			Notes: t.Notes, Protocol: t.Protocol,
			FollowRedirects: policy != proxy.RedirectPolicyNever,
			RedirectPolicy:  policy,
			MaxRedirects:    proxy.EffectiveMaxRedirects(t.MaxRedirects),
			PreserveCL:      t.PreserveCL,
		}
		for _, sent := range t.History {
			d.History = append(d.History, project.FromFlow(sent))
		}
		repDTOs = append(repDTOs, d)
	}
	a.interceptRulesMu.RLock()
	iRules := append([]proxy.InterceptRule(nil), a.interceptRules...)
	a.interceptRulesMu.RUnlock()
	var tamperLib []tamper.ScriptItem
	var tamperScript string
	var tamperEnabled bool
	if a.tamperEngine != nil {
		tamperLib = a.tamperEngine.Library()
		tamperScript, tamperEnabled = a.tamperEngine.GetScript()
	}
	var oastPayloads []oast.PayloadRecord
	if client := a.getOASTClient(); client != nil {
		oastPayloads = client.Payloads()
	}
	var wsDTOs []project.WSSessionDTO
	if a.ws != nil {
		wsList := a.ws.List()
		wsDTOs = make([]project.WSSessionDTO, 0, len(wsList))
		for _, sess := range wsList {
			sd := project.WSSessionDTO{
				ID: sess.ID, Host: sess.Host, URL: sess.URL, Open: sess.Open,
				OpenedAt: sess.OpenedAt, ClosedAt: sess.ClosedAt,
				Frames: make([]project.WSFrameDTO, 0, len(sess.Frames)),
			}
			for _, fr := range sess.Frames {
				sd.Frames = append(sd.Frames, project.WSFrameDTO{
					Direction: fr.Direction, Opcode: fr.Opcode, Final: fr.Final, Masked: fr.Masked,
					Length: fr.Length, Text: fr.Text, IsText: fr.IsText, DataBase64: fr.DataBase64,
					Truncated: fr.Truncated, At: fr.At,
				})
			}
			wsDTOs = append(wsDTOs, sd)
		}
	}
	sessEng := a.ensureSession()
	return project.File{
		Version:          appVersion,
		Flows:            dtos,
		Rules:            a.rules.List(),
		Findings:         a.scanner.Findings(),
		Repeater:         repDTOs,
		ScopeOn:          sc.Enabled,
		ScopeAdvanced:    sc.Advanced,
		ScopeHosts:       sc.Hosts,
		ScopeInclude:     sc.Include,
		ScopeExclude:     sc.Exclude,
		Organizer:        a.ensureOrg().Snapshot(),
		InterceptRules:   iRules,
		CustomScanRules:  a.scanner.CustomRules(),
		BambdaRules:      a.store.AutoTagRules(),
		TamperLibrary:    tamperLib,
		TamperScript:     tamperScript,
		TamperEnabled:    tamperEnabled,
		SessionRules:     sessEng.Rules(),
		Cookies:          sessEng.Jar().Cookies(),
		CookieJarEnabled: sessEng.Jar().Enabled(),
		OASTPayloads:     oastPayloads,
		WSSessions:       wsDTOs,
	}, nil
}

// LoadProject prompts for a project file, replaces the current session with
// its contents, and tells the frontend to refresh. A cancelled dialog is a
// no-op.
func (a *App) LoadProject() (bool, error) {
	before, err := a.projectFingerprint()
	if err != nil {
		return false, err
	}
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Open VEXAR project",
		Filters: []wruntime.FileFilter{{DisplayName: "VEXAR project (*.vexar.db, *.vexar.gz, *.json)", Pattern: "*.vexar.db;*.db;*.vexar.gz;*.vexar;*.json"}},
	})
	if err != nil || path == "" {
		return false, err
	}
	if err := a.openProjectFrom(path, &before); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) loadProjectFrom(path string) error { return a.openProjectFrom(path, nil) }

func (a *App) openProjectFrom(path string, before *[32]byte) error {
	if isSQLiteProjectPath(path) {
		return a.openSQLiteWorkspace(path, before, false)
	}
	f, err := project.Load(path)
	if err != nil {
		return err
	}
	if err := validateProject(f); err != nil {
		return err
	}
	a.workspaceFiles.Lock()
	defer a.workspaceFiles.Unlock()
	if err := a.checkTransition(before, len(f.Flows)); err != nil {
		return err
	}
	if err := a.applyProjectMetadata(f); err != nil {
		return err
	}
	// Detach and close any active .vexar.db workspace before clearing store so
	// loading a portable archive never deletes rows from an open database file on disk.
	a.closeWorkspaceDB()
	if a.ctx != nil {
		a.initWorkspaceDB()
	}
	a.suppressEvents.Store(true)
	a.store.Clear()
	if a.siteMap != nil {
		a.siteMap.Clear()
	}
	// Restore flows without triggering per-flow UI floods or redundant passive scans.
	for _, fl := range f.FlowList() {
		a.store.Add(fl)
		if a.siteMap != nil {
			a.siteMap.Add(fl)
		}
	}
	a.suppressEvents.Store(false)
	a.markProjectClean()
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "project:loaded", len(f.Flows))
	}
	return nil
}

func (a *App) applyProjectMetadata(f project.File) error {
	a.workspaceGeneration.Add(1)
	a.historyExport.abort()
	a.scanner.Restore(f.Findings)
	a.ensureOrg().Restore(f.Organizer)
	repTabs := make([]*repeater.Tab, 0, len(f.Repeater))
	for _, d := range f.Repeater {
		policy := proxy.NormalizeRedirectPolicy(d.RedirectPolicy, d.FollowRedirects)
		t := &repeater.Tab{
			ID: d.ID, Name: d.Name, Scheme: d.Scheme, Host: d.Host,
			Raw: d.Raw, Group: d.Group,
			Notes: d.Notes, Protocol: d.Protocol,
			FollowRedirects: policy != proxy.RedirectPolicyNever,
			RedirectPolicy:  policy,
			MaxRedirects:    proxy.EffectiveMaxRedirects(d.MaxRedirects),
			PreserveCL:      d.PreserveCL,
		}
		for _, sent := range d.History {
			t.History = append(t.History, sent.ToFlow())
		}
		repTabs = append(repTabs, t)
	}
	a.rep.Restore(repTabs)
	if err := a.rules.Replace(f.Rules); err != nil {
		return fmt.Errorf("load project rules: %w", err)
	}
	a.SetScope(ScopeConfig{
		Enabled:  f.ScopeOn,
		Advanced: f.ScopeAdvanced,
		Hosts:    f.ScopeHosts,
		Include:  f.ScopeInclude,
		Exclude:  f.ScopeExclude,
	})
	if err := a.SetInterceptRules(f.InterceptRules); err != nil {
		return fmt.Errorf("load intercept rules: %w", err)
	}
	if err := a.scanner.SetCustomRules(f.CustomScanRules); err != nil {
		return fmt.Errorf("load custom scan rules: %w", err)
	}
	if err := a.store.SetAutoTagRules(f.BambdaRules); err != nil {
		return fmt.Errorf("load bambda rules: %w", err)
	}
	if a.tamperEngine != nil {
		if err := a.tamperEngine.SetScript(f.TamperScript); err != nil {
			return fmt.Errorf("load tamper script: %w", err)
		}
		hadEnabled := f.TamperEnabled
		libCopy := make([]tamper.ScriptItem, len(f.TamperLibrary))
		for i, item := range f.TamperLibrary {
			if item.Enabled {
				hadEnabled = true
			}
			item.Enabled = false
			libCopy[i] = item
		}
		if err := a.tamperEngine.SetLibrary(libCopy); err != nil {
			return fmt.Errorf("load tamper library: %w", err)
		}
		// Never auto-enable executable JS tamper scripts from an untrusted project file on load.
		a.tamperEngine.SetEnabled(false)
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "tamper:changed")
			if hadEnabled && (strings.TrimSpace(f.TamperScript) != "" || len(libCopy) > 0) {
				wruntime.EventsEmit(a.ctx, "project:tamper-disabled")
			}
		}
	}
	sessEng := a.ensureSession()
	if err := sessEng.SetRules(f.SessionRules); err != nil {
		return fmt.Errorf("load session rules: %w", err)
	}
	sessEng.Jar().SetCookies(f.Cookies)
	sessEng.Jar().SetEnabled(f.CookieJarEnabled)
	if client := a.getOASTClient(); client != nil {
		// Project records are exported newest first. The client stores them oldest first.
		records := append([]oast.PayloadRecord(nil), f.OASTPayloads...)
		for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
			records[i], records[j] = records[j], records[i]
		}
		client.RestorePayloads(records)
		a.mu.Lock()
		a.oastActivePayload = ""
		a.oastActiveCorrelation = ""
		a.mu.Unlock()
	}
	if a.ws != nil {
		restoredWS := make([]WSSession, 0, len(f.WSSessions))
		for _, sd := range f.WSSessions {
			s := WSSession{
				ID: sd.ID, Host: sd.Host, URL: sd.URL, Open: sd.Open,
				OpenedAt: sd.OpenedAt, ClosedAt: sd.ClosedAt,
				Frames: make([]WSFrameView, 0, len(sd.Frames)),
			}
			for _, fr := range sd.Frames {
				s.Frames = append(s.Frames, WSFrameView{
					Direction: fr.Direction, Opcode: fr.Opcode, Final: fr.Final, Masked: fr.Masked,
					Length: fr.Length, Text: fr.Text, IsText: fr.IsText, DataBase64: fr.DataBase64,
					Truncated: fr.Truncated, At: fr.At,
				})
			}
			restoredWS = append(restoredWS, s)
		}
		a.ws.Restore(restoredWS)
	}
	return nil
}

// ImportHAR prompts for a HAR file and loads its entries into the history,
// replacing the current capture (a HAR has no rules/scope of its own). The
// import starts a fresh workspace. A cancelled dialog is a no-op.
func (a *App) ImportHAR() error {
	before, err := a.projectFingerprint()
	if err != nil {
		return err
	}
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Replace workspace from HAR",
		Filters: []wruntime.FileFilter{{DisplayName: "HAR archive (*.har, *.json)", Pattern: "*.har;*.json"}},
	})
	if err != nil || path == "" {
		return err
	}
	return a.readHAR(path, &before)
}

func (a *App) importHARFrom(path string) error { return a.readHAR(path, nil) }
func (a *App) readHAR(path string, before *[32]byte) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return a.replaceWithHAR(data, before)
}

// importHARData replaces the workspace with a HAR. It backs both the file
// dialog path and the MCP import tool.
func (a *App) importHARData(data []byte) error { return a.replaceWithHAR(data, nil) }
func (a *App) replaceWithHAR(data []byte, before *[32]byte) error {
	flows, err := har.Unmarshal(data)
	if err != nil {
		return err
	}
	a.workspaceFiles.Lock()
	defer a.workspaceFiles.Unlock()
	if err := a.checkTransition(before, len(flows)); err != nil {
		return err
	}
	if err := a.applyProjectMetadata(project.File{}); err != nil {
		return err
	}
	// Detach and close any open .vexar.db before clearing captured flows.
	a.closeWorkspaceDB()
	if a.ctx != nil {
		a.initWorkspaceDB()
	}
	a.suppressEvents.Store(true)
	a.store.Clear()
	if a.siteMap != nil {
		a.siteMap.Clear()
	}
	for _, fl := range flows {
		a.store.Add(fl)
		if a.siteMap != nil {
			a.siteMap.Add(fl)
		}
	}
	a.suppressEvents.Store(false)
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "project:loaded", len(flows))
	}
	return nil
}

// ImportCaptureFile prompts for a HAR (.har/.json) or Burp Suite XML (.xml) export
// and appends its HTTP exchanges into the current History and Site Map without
// clearing existing traffic. Returns the number of imported exchanges.
func (a *App) ImportCaptureFile() (int, error) {
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Import HAR or Burp XML into History",
		Filters: []wruntime.FileFilter{{DisplayName: "Capture files (*.har, *.json, *.xml)", Pattern: "*.har;*.json;*.xml"}},
	})
	if err != nil || path == "" {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return a.importCaptureData(data)
}

func (a *App) importCaptureData(data []byte) (int, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return 0, fmt.Errorf("capture file is empty")
	}
	var (
		flows []*proxy.Flow
		err   error
	)
	if strings.HasPrefix(trimmed, "<") {
		flows, err = har.ParseBurpXML(data)
	} else {
		flows, err = har.Unmarshal(data)
	}
	if err != nil {
		return 0, err
	}
	a.suppressEvents.Store(true)
	for _, fl := range flows {
		fl.ID = 0
		a.store.Add(fl)
		if a.siteMap != nil {
			a.siteMap.Add(fl)
		}
	}
	a.suppressEvents.Store(false)
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "history:changed", len(flows))
	}
	return len(flows), nil
}
