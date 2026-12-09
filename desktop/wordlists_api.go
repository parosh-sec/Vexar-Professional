package main

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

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

// WordlistSearchResult holds ranked matching wordlists plus folder index counts.
type WordlistSearchResult struct {
	Items        []WordlistFileInfo `json:"items"`
	TotalMatched int                `json:"totalMatched"`
	TotalIndexed int                `json:"totalIndexed"`
}

type indexedWordlist struct {
	info      WordlistFileInfo
	relLower  string
	nameLower string
	catLower  string
}

var wordlistIndex struct {
	mu          sync.Mutex
	byRoot      map[string][]indexedWordlist
	customRoots map[string]bool
}

func registerWordlistRoot(root string) {
	clean := filepath.Clean(strings.TrimSpace(root))
	if clean == "" {
		return
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = resolved
	}
	wordlistIndex.mu.Lock()
	if wordlistIndex.customRoots == nil {
		wordlistIndex.customRoots = make(map[string]bool)
	}
	wordlistIndex.customRoots[clean] = true
	wordlistIndex.mu.Unlock()
}

// AllowedWordlistRoots returns deduplicated canonical directories permitted for
// wordlist browsing and content discovery (auto-detected SecLists folders plus
// user-selected wordlist directories).
func (a *App) AllowedWordlistRoots() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(dir string) {
		clean := filepath.Clean(strings.TrimSpace(dir))
		if clean == "" {
			return
		}
		if resolved, err := filepath.EvalSymlinks(clean); err == nil {
			clean = resolved
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	for _, d := range a.DetectWordlistsFolders() {
		add(d)
	}
	wordlistIndex.mu.Lock()
	for d := range wordlistIndex.customRoots {
		add(d)
	}
	wordlistIndex.mu.Unlock()
	return out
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
	dir, err := wruntime.OpenDirectoryDialog(a.ctx, wruntime.OpenDialogOptions{
		Title: "Select SecLists or Wordlists Folder",
	})
	if err == nil && strings.TrimSpace(dir) != "" {
		registerWordlistRoot(dir)
	}
	return dir, err
}

func indexWordlistsRoot(root string, refresh bool) ([]indexedWordlist, error) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, err
	}

	wordlistIndex.mu.Lock()
	if wordlistIndex.byRoot == nil {
		wordlistIndex.byRoot = make(map[string][]indexedWordlist)
	}
	if !refresh {
		if cached, ok := wordlistIndex.byRoot[root]; ok {
			wordlistIndex.mu.Unlock()
			return cached, nil
		}
	}
	wordlistIndex.mu.Unlock()

	var indexed []indexedWordlist
	const maxIndexedFiles = 30000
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
		if ext != ".txt" && ext != ".lst" && ext != ".dic" && ext != ".wordlist" {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = name
		}
		relSlash := filepath.ToSlash(rel)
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
		item := WordlistFileInfo{
			Name:     name,
			RelPath:  relSlash,
			Path:     p,
			Category: cat,
			SizeKB:   sizeKB,
		}
		indexed = append(indexed, indexedWordlist{
			info:      item,
			relLower:  strings.ToLower(relSlash),
			nameLower: strings.ToLower(name),
			catLower:  strings.ToLower(cat),
		})
		if len(indexed) >= maxIndexedFiles {
			return fs.SkipAll
		}
		return nil
	})

	sort.Slice(indexed, func(i, j int) bool {
		return indexed[i].relLower < indexed[j].relLower
	})

	wordlistIndex.mu.Lock()
	wordlistIndex.byRoot[root] = indexed
	wordlistIndex.mu.Unlock()
	return indexed, nil
}

func matchesCategoryFilter(item indexedWordlist, cat string) bool {
	if cat == "" || cat == "all" {
		return true
	}
	switch cat {
	case "apis":
		return strings.Contains(item.relLower, "api") ||
			strings.Contains(item.relLower, "swagger") ||
			strings.Contains(item.relLower, "openapi") ||
			strings.Contains(item.relLower, "graphql") ||
			strings.Contains(item.relLower, "rest")
	case "vulns":
		return strings.Contains(item.relLower, "xss") ||
			strings.Contains(item.relLower, "sqli") ||
			strings.Contains(item.relLower, "sql-injection") ||
			strings.Contains(item.relLower, "lfi") ||
			strings.Contains(item.relLower, "ssrf") ||
			strings.Contains(item.relLower, "xxe") ||
			strings.Contains(item.relLower, "ssti") ||
			strings.Contains(item.relLower, "command-injection") ||
			strings.Contains(item.relLower, "fuzzing/")
	default:
		return strings.Contains(item.relLower, cat) || strings.Contains(item.catLower, cat)
	}
}

func scoreWordlistCandidate(item indexedWordlist, tokens []string) (int, bool) {
	score := 0
	for _, tok := range tokens {
		if !strings.Contains(item.relLower, tok) {
			return 0, false
		}
		if item.nameLower == tok || strings.TrimSuffix(item.nameLower, filepath.Ext(item.nameLower)) == tok {
			score += 60
		} else if strings.HasPrefix(item.nameLower, tok) {
			score += 35
		} else if strings.Contains(item.nameLower, tok) {
			score += 22
		} else {
			score += 8
		}
	}
	if strings.Contains(item.relLower, "discovery/web-content/") {
		score += 18
	} else if strings.Contains(item.relLower, "fuzzing/") {
		score += 14
	} else if strings.Contains(item.relLower, "passwords/") || strings.Contains(item.relLower, "usernames/") {
		score += 8
	}
	if len(item.relLower) < 48 {
		score += 4
	}
	return score, true
}

// SearchWordlists indexes all wordlists under root (cached) and performs ranked
// category + multi-token search across paths and filenames.
func (a *App) SearchWordlists(root string, category string, query string, refresh bool) (WordlistSearchResult, error) {
	root = filepath.Clean(strings.TrimSpace(root))
	if root == "" {
		return WordlistSearchResult{Items: []WordlistFileInfo{}}, nil
	}
	indexed, err := indexWordlistsRoot(root, refresh)
	if err != nil {
		return WordlistSearchResult{Items: []WordlistFileInfo{}}, err
	}

	catLower := strings.ToLower(strings.TrimSpace(category))
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(query)))

	type scored struct {
		info  WordlistFileInfo
		score int
	}
	matches := make([]scored, 0, min(len(indexed), 512))
	for _, item := range indexed {
		if !matchesCategoryFilter(item, catLower) {
			continue
		}
		sc, ok := scoreWordlistCandidate(item, tokens)
		if !ok {
			continue
		}
		matches = append(matches, scored{info: item.info, score: sc})
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].info.RelPath < matches[j].info.RelPath
	})

	const maxReturn = 500
	limit := min(len(matches), maxReturn)
	out := make([]WordlistFileInfo, limit)
	for i := 0; i < limit; i++ {
		out[i] = matches[i].info
	}
	return WordlistSearchResult{
		Items:        out,
		TotalMatched: len(matches),
		TotalIndexed: len(indexed),
	}, nil
}

// ScanWordlistsFolder searches wordlists under root using ranked multi-token search.
func (a *App) ScanWordlistsFolder(root string, query string) ([]WordlistFileInfo, error) {
	res, err := a.SearchWordlists(root, "", query, false)
	if err != nil {
		return nil, err
	}
	return res.Items, nil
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
