package mcp

import "github.com/vexar/vexar/internal/intruder"

// confidenceRank orders confidence labels for min_confidence filtering.
func confidenceRank(label string) int {
	switch label {
	case "confirmed":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func hasSignalKind(signals []intruder.Signal, kind string) bool {
	for _, s := range signals {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

func signalKinds(signals []intruder.Signal) string {
	seen := make(map[string]bool, len(signals))
	out := ""
	for _, s := range signals {
		if seen[s.Kind] {
			continue
		}
		seen[s.Kind] = true
		if out != "" {
			out += ","
		}
		out += s.Kind
	}
	return out
}
