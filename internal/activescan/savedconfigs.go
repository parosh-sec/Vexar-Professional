package activescan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SavedConfig is a named, reusable scan configuration containing preset,
// checks, pool, and token settings.
type SavedConfig struct {
	Name    string    `json:"name"`
	Config  Config    `json:"config"`
	SavedAt time.Time `json:"savedAt"`
}

// ConfigStore persists named scan configurations as JSON at Path.
type ConfigStore struct {
	Path string
}

func (s *ConfigStore) load() ([]SavedConfig, error) {
	data, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []SavedConfig
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *ConfigStore) saveAll(list []SavedConfig) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".scan-configs-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, s.Path)
}

// List returns all saved configurations sorted by name.
func (s *ConfigStore) List() ([]SavedConfig, error) {
	list, err := s.load()
	if err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	if list == nil {
		list = []SavedConfig{}
	}
	return list, nil
}

// Save upserts a configuration by name.
func (s *ConfigStore) Save(name string, cfg Config) (SavedConfig, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return SavedConfig{}, fmt.Errorf("scan configuration name is required")
	}
	list, err := s.load()
	if err != nil {
		return SavedConfig{}, err
	}
	saved := SavedConfig{Name: name, Config: cfg, SavedAt: time.Now().UTC()}
	for i, existing := range list {
		if strings.EqualFold(existing.Name, name) {
			list[i] = saved
			return saved, s.saveAll(list)
		}
	}
	list = append(list, saved)
	return saved, s.saveAll(list)
}

// Delete removes a saved configuration by name.
func (s *ConfigStore) Delete(name string) error {
	list, err := s.load()
	if err != nil {
		return err
	}
	out := list[:0]
	for _, existing := range list {
		if !strings.EqualFold(existing.Name, name) {
			out = append(out, existing)
		}
	}
	if len(out) == len(list) {
		return fmt.Errorf("scan configuration %q not found", name)
	}
	return s.saveAll(out)
}

// ValidateForcedPoints returns an error naming the first forced substring
// absent from raw, so launchers fail fast instead of scanning nothing.
func ValidateForcedPoints(raw []byte, forced []string) error {
	s := string(raw)
	for _, sub := range forced {
		if sub != "" && !strings.Contains(s, sub) {
			return fmt.Errorf("forced insertion point %q not found in seed request", sub)
		}
	}
	return nil
}
