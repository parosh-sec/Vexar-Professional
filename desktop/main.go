// Command vexar-desktop is the Wails-based desktop UI for the VEXAR
// intercepting proxy. Build it with the Wails CLI:
//
//	cd desktop && wails dev      # live-reload development
//	cd desktop && wails build    # produce a native binary
//
// The core engine lives in the parent module's internal packages; this module
// only provides the desktop shell and frontend.
package main

import (
	"embed"
	"log"
	"os"

	"github.com/vexar/vexar/internal/mcp"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// WebKitGTK on Linux (X11 / Wayland) can flash the window and black out
	// when hardware GPU compositing fails on Intel/Nvidia/Mesa drivers.
	// Disabling compositing mode ensures clean, stable rendering.
	if os.Getenv("WEBKIT_DISABLE_COMPOSITING_MODE") == "" {
		_ = os.Setenv("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
	}
	if os.Getenv("WEBKIT_DISABLE_DMABUF_RENDERER") == "" {
		_ = os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
	}

	// Claude Desktop launches this binary with "mcp-stdio" to reach the running
	// app's AI endpoint; that mode has no window.
	if len(os.Args) > 1 && os.Args[1] == "mcp-stdio" {
		if err := mcp.RunStdioBridge(configDir(), os.Stdin, os.Stdout); err != nil {
			log.Fatalf("vexar mcp-stdio: %v", err)
		}
		return
	}

	app, err := NewApp()
	if err != nil {
		log.Fatalf("vexar: %v", err)
	}

	err = wails.Run(&options.App{
		Title:            "VEXAR Professional",
		Width:            1280,
		Height:           820,
		MinWidth:         960,
		MinHeight:        600,
		BackgroundColour: &options.RGBA{R: 28, G: 29, B: 34, A: 255},
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup:     app.startup,
		OnShutdown:    app.shutdown,
		OnBeforeClose: app.beforeClose,
		Bind: []any{
			app,
		},
		Linux: &linux.Options{
			ProgramName:      "vexar",
			WebviewGpuPolicy: linux.WebviewGpuPolicyNever,
		},
	})
	if err != nil {
		log.Fatalf("vexar: %v", err)
	}
}
