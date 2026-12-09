package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"

	"github.com/vexar/vexar/internal/rules"
)

// Match & Replace rules and Target Scope used to live only in memory, so every
// restart silently dropped them. They are now written to the config directory
// on every change and restored at startup.

func rulesStatePath() string { return filepath.Join(configDir(), "match-replace-rules.json") }
func scopeStatePath() string { return filepath.Join(configDir(), "target-scope.json") }

// writeJSONFile writes v atomically (temp file + rename).
func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *App) saveRulesState() {
	if a.rules == nil {
		return
	}
	if err := writeJSONFile(rulesStatePath(), a.rules.List()); err != nil {
		log.Printf("vexar: could not persist Match & Replace rules: %v", err)
	}
}

func (a *App) saveScopeState() {
	if err := writeJSONFile(scopeStatePath(), a.GetScope()); err != nil {
		log.Printf("vexar: could not persist Target Scope: %v", err)
	}
}

// restorePersistedState reloads the rules and scope saved by a previous run.
// Invalid files are ignored with a log line rather than failing startup.
func (a *App) restorePersistedState() {
	if data, err := os.ReadFile(rulesStatePath()); err == nil {
		var list []rules.Rule
		if uerr := json.Unmarshal(data, &list); uerr != nil {
			log.Printf("vexar: ignoring invalid persisted rules: %v", uerr)
		} else if rerr := a.rules.Replace(list); rerr != nil {
			log.Printf("vexar: ignoring invalid persisted rules: %v", rerr)
		}
	}
	if data, err := os.ReadFile(scopeStatePath()); err == nil {
		var cfg ScopeConfig
		if uerr := json.Unmarshal(data, &cfg); uerr != nil {
			log.Printf("vexar: ignoring invalid persisted scope: %v", uerr)
		} else {
			a.SetScope(cfg)
		}
	}
}
