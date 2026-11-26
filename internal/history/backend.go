package history

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// FlowBackend is the persistent storage backend interface satisfied by storage.DB.
// Keeping this interface in package history avoids import cycles with internal/project.
type FlowBackend interface {
	EnqueueFlow(f *proxy.Flow)
	GetFlow(id int64) (*proxy.Flow, bool)
	UpdateAnnotation(id int64, comment, highlight string)
	SearchFlowIDsFTS(needle string, limit int) ([]int64, error)
	TruncatedFTSFlowIDs() ([]int64, error)
	PruneOldest(keepMax int) error
	ClearFlows() error
	Flush() error
	Close() error
}

// CleanupOrphanSpools removes stale vexar-spool-*.bin files left behind by
// crashed sessions when older than minAge (default 1 hour when <= 0).
func CleanupOrphanSpools(dir string, minAge time.Duration) int {
	if strings.TrimSpace(dir) == "" {
		return 0
	}
	if minAge <= 0 {
		minAge = time.Hour
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	cutoff := time.Now().Add(-minAge)
	removed := 0
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, "vexar-spool-") || !strings.HasSuffix(name, ".bin") {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			if os.Remove(filepath.Join(dir, name)) == nil {
				removed++
			}
		}
	}
	return removed
}
