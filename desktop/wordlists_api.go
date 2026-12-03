package main

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// WordlistFileInfo describes one discovered SecLists or custom wordlist file on disk.
type WordlistFileInfo struct {
	Name     string `json:"name"`
	RelPath  string `json:"relPath"`
	Path     string `json:"path"`
	Category string `json:"category"`
	SizeKB   int64  `json:"sizeKb"`
}

// DetectWordlistsFolders checks standard local locations for SecLists or user wordlist packs.
func (a *App) DetectWordlistsFolders() []string {
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, "SecLists"),
			filepath.Join(home, "seclists"),
			filepath.Join(home, "wordlists", "SecLists"),
			filepath.Join(home, "wordlists"),
			filepath.Join(home, "Downloads", "SecLists"),
		)
	}
	candidates = append(candidates,
		"/usr/share/seclists",
		"/usr/share/wordlists/seclists",
		"/usr/share/wordlists",
		"/opt/SecLists",
		"/opt/seclists",
	)
	var found []string
	seen := make(map[string]bool)
	for _, p := range candidates {
		clean := filepath.Clean(p)
		if seen[clean] {
			continue
		}
		if info, err := os.Stat(clean); err == nil && info.IsDir() {
			seen[clean] = true
			found = append(found, clean)
		}
	}
	if found == nil {
		return []string{}
	}
	return found
}

// ChooseWordlistsFolder opens a native directory picker so the user can point VEXAR to a local SecLists folder.
func (a *App) ChooseWordlistsFolder() (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	return wruntime.OpenDirectoryDialog(a.ctx, wruntime.OpenDialogOptions{
		Title: "Select SecLists or Wordlists Folder",
	})
}

// ScanWordlistsFolder indexes up to 400 wordlist files (.txt, .lst, .dic) under root matching optional search text.
func (a *App) ScanWordlistsFolder(root string, query string) ([]WordlistFileInfo, error) {
	root = filepath.Clean(strings.TrimSpace(root))
	if root == "" {
		return []WordlistFileInfo{}, nil
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var out []WordlistFileInfo
	const maxFiles = 400
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == "node_modules" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".txt" && ext != ".lst" && ext != ".dic" {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = name
		}
		relSlash := filepath.ToSlash(rel)
		if q != "" && !strings.Contains(strings.ToLower(relSlash), q) {
			return nil
		}
		fi, err := d.Info()
		var sizeKB int64
		if err == nil {
			sizeKB = max(1, fi.Size()/1024)
		}
		cat := "Other"
		if parts := strings.SplitN(relSlash, "/", 3); len(parts) >= 2 {
			cat = parts[0] + "/" + parts[1]
		} else if len(parts) == 1 {
			cat = parts[0]
		}
		out = append(out, WordlistFileInfo{
			Name:     name,
			RelPath:  relSlash,
			Path:     p,
			Category: cat,
			SizeKB:   sizeKB,
		})
		if len(out) >= maxFiles {
			return fs.SkipAll
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	if out == nil {
		return []WordlistFileInfo{}, nil
	}
	return out, nil
}

// LoadWordlistFileLines loads up to maxLines non-empty lines from a local wordlist file.
func (a *App) LoadWordlistFileLines(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 || maxLines > 50000 {
		maxLines = 50000
	}
	return intruder.LoadPayloadFile(path, maxLines)
}

// PreviewWordlistFile returns up to 80 sample lines from a local wordlist file for quick inspection.
func (a *App) PreviewWordlistFile(path string) ([]string, error) {
	return intruder.LoadPayloadFile(path, 80)
}

// LoadDiscoveryWordlistFile opens a file selection dialog and returns non-comment lines for Content Discovery.
func (a *App) LoadDiscoveryWordlistFile() ([]string, error) {
	if a.ctx == nil {
		return []string{}, nil
	}
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title: "Open Discovery Wordlist (e.g. SecLists)",
		Filters: []wruntime.FileFilter{
			{DisplayName: "Wordlists (*.txt;*.lst;*.dic)", Pattern: "*.txt;*.lst;*.dic"},
			{DisplayName: "All Files (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || path == "" {
		return []string{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var paths []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		paths = append(paths, line)
		if len(paths) >= 50000 {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return paths, err
	}
	if paths == nil {
		return []string{}, nil
	}
	return paths, nil
}
