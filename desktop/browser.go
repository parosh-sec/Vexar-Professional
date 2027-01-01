package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"github.com/vexar/vexar/extension"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/launcher"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) getAgentBrowser() *crawler.AgentBrowser {
	a.agentBrowserMu.Lock()
	defer a.agentBrowserMu.Unlock()
	if a.agentBrowser == nil {
		a.agentBrowser = crawler.NewAgentBrowser()
	}
	return a.agentBrowser
}

// GetAgentBrowserActive reports whether an MCP CDP browser session is live.
func (a *App) GetAgentBrowserActive() bool {
	a.agentBrowserMu.Lock()
	ab := a.agentBrowser
	a.agentBrowserMu.Unlock()
	return ab != nil && ab.Active()
}

func (a *App) getAgentDebugPort() int {
	a.agentBrowserMu.Lock()
	defer a.agentBrowserMu.Unlock()
	return a.agentDebugPort
}

func (a *App) setAgentDebugPort(port int) {
	a.agentBrowserMu.Lock()
	a.agentDebugPort = port
	a.agentBrowserMu.Unlock()
}

// StopAgentBrowser tears down any active MCP-controlled CDP browser session.
func (a *App) StopAgentBrowser() {
	a.agentBrowserMu.Lock()
	ab := a.agentBrowser
	a.agentDebugPort = 0
	a.agentBrowserMu.Unlock()
	if ab != nil {
		ab.Close()
	}
}

func (a *App) maxHistoryFlowID() int64 {
	if a.store == nil {
		return 0
	}
	var maxID int64
	for _, id := range a.store.IDs() {
		if id > maxID {
			maxID = id
		}
	}
	return maxID
}

func (a *App) historyFlowIDsAfter(beforeID int64) []int64 {
	if a.store == nil {
		return nil
	}
	var out []int64
	for _, id := range a.store.IDs() {
		if id > beforeID {
			out = append(out, id)
		}
	}
	if len(out) > 50 {
		out = out[len(out)-50:]
	}
	return out
}

// OpenBrowser launches Chrome, Edge or Brave in a dedicated VEXAR profile that
// is routed through the proxy and trusts VEXAR's certificates, starting the
// proxy first if needed. It returns the browser's name.
func (a *App) OpenBrowser() (string, error) {
	st, err := a.StartProxy("")
	if err != nil {
		return "", err
	}
	if a.ctx != nil {
		// The proxy may have just been started here rather than from the top bar.
		wruntime.EventsEmit(a.ctx, "proxy:status", st)
	}
	var debugPort int
	if ln, lerr := net.Listen("tcp", "127.0.0.1:0"); lerr == nil {
		debugPort = ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
	}
	b, err := launcher.OpenWithCDP(a.ca, st.Addr, filepath.Join(configDir(), "browser-profile"), debugPort)
	if errors.Is(err, launcher.ErrNoBrowser) {
		return "", fmt.Errorf("no Chrome, Edge, Brave or Chromium found; install one, or use the VEXAR extension in your own browser")
	}
	if err != nil {
		return "", err
	}
	if debugPort > 0 {
		a.setAgentDebugPort(debugPort)
		go func(port int) {
			_ = a.getAgentBrowser().AttachPort(port, func(u string) bool {
				return a.inScopeURL(u)
			})
		}(debugPort)
	}
	return b.Name, nil
}

// ExportExtension writes the bundled browser extension to
// ~/.vexar/browser-extension, replacing any older copy so it matches this app
// version, and opens the folder ready for "Load unpacked". It returns the path.
func (a *App) ExportExtension() (string, error) {
	dir := filepath.Join(configDir(), "browser-extension")
	if err := writeExtension(dir); err != nil {
		return "", err
	}
	_ = launcher.Reveal(dir)
	return dir, nil
}

func writeExtension(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return fs.WalkDir(extension.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := fs.ReadFile(extension.Files, p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}
