package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// TestPlanItem tracks one concrete security hypothesis in the AI's living attack tree.
type TestPlanItem struct {
	ID         string  `json:"id"`
	ParentID   string  `json:"parent_id,omitempty"`
	Target     string  `json:"target"`
	VulnClass  string  `json:"vuln_class,omitempty"`
	Hypothesis string  `json:"hypothesis"`
	Fallback   string  `json:"fallback,omitempty"`
	Priority   string  `json:"priority,omitempty"` // high|medium|low (default medium)
	Tool       string  `json:"tool,omitempty"`
	Status     string  `json:"status"` // pending|testing|clean|blocked|vulnerable
	Attempts   int     `json:"attempts,omitempty"`
	FlowIDs    []int64 `json:"flow_ids,omitempty"`
	Note       string  `json:"note,omitempty"`
}

type testPlanStore struct {
	mu    sync.Mutex
	seq   int
	items []TestPlanItem
}

func (s *Server) planStore() *testPlanStore {
	s.planOnce.Do(func() {
		s.testPlan = &testPlanStore{}
	})
	return s.testPlan
}

func normalizePlanStatus(st string) string {
	switch strings.ToLower(strings.TrimSpace(st)) {
	case "pending", "testing", "clean", "blocked", "vulnerable":
		return strings.ToLower(strings.TrimSpace(st))
	case "pass", "ok", "safe", "not_vulnerable":
		return "clean"
	case "vuln", "found", "confirmed":
		return "vulnerable"
	case "in_progress":
		return "testing"
	default:
		return "pending"
	}
}

func normalizePlanPriority(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "high", "critical", "p0", "p1":
		return "high"
	case "low", "p3":
		return "low"
	default:
		return "medium"
	}
}

func priorityRank(p string) int {
	switch p {
	case "high":
		return 3
	case "low":
		return 1
	default:
		return 2
	}
}

func (ps *testPlanStore) nextID() string {
	ps.seq++
	return fmt.Sprintf("T%d", ps.seq)
}

func (ps *testPlanStore) appendItems(in []TestPlanItem, defaultParent string) {
	for _, it := range in {
		if strings.TrimSpace(it.ID) == "" {
			it.ID = ps.nextID()
		}
		if strings.TrimSpace(it.ParentID) == "" && defaultParent != "" {
			it.ParentID = defaultParent
		}
		it.Status = normalizePlanStatus(it.Status)
		it.Priority = normalizePlanPriority(it.Priority)
		ps.items = append(ps.items, it)
	}
}

func (s *Server) manageTestPlanTool(args json.RawMessage) toolResult {
	var a struct {
		Action     string         `json:"action"` // list|set|add|update|clear
		Items      []TestPlanItem `json:"items"`
		SpawnItems []TestPlanItem `json:"spawn_items"`
		ID         string         `json:"id"`
		Status     string         `json:"status"`
		Priority   string         `json:"priority"`
		Fallback   string         `json:"fallback"`
		Note       string         `json:"note"`
		FlowIDs    []int64        `json:"flow_ids"`
		Tool       string         `json:"tool"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return errorResult("invalid arguments: %v", err)
		}
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "list"
	}
	ps := s.planStore()
	ps.mu.Lock()
	defer ps.mu.Unlock()

	var hint string
	switch action {
	case "clear":
		ps.items = nil
		ps.seq = 0
		return textResult("Test plan cleared.")
	case "set":
		ps.items = nil
		ps.seq = 0
		ps.appendItems(a.Items, "")
	case "add":
		ps.appendItems(a.Items, "")
		if len(a.SpawnItems) > 0 {
			ps.appendItems(a.SpawnItems, strings.TrimSpace(a.ID))
		}
	case "update":
		targetID := strings.TrimSpace(a.ID)
		if targetID == "" {
			return errorResult("manage_test_plan update requires id")
		}
		idx := -1
		for i := range ps.items {
			if strings.EqualFold(ps.items[i].ID, targetID) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errorResult("test plan item %q not found", a.ID)
		}
		it := &ps.items[idx]
		if a.Status != "" {
			it.Status = normalizePlanStatus(a.Status)
		}
		if a.Priority != "" {
			it.Priority = normalizePlanPriority(a.Priority)
		}
		if a.Fallback != "" {
			it.Fallback = a.Fallback
		}
		if a.Note != "" {
			it.Note = a.Note
		}
		if a.Tool != "" {
			it.Tool = a.Tool
		}
		if len(a.FlowIDs) > 0 {
			it.FlowIDs = append(it.FlowIDs, a.FlowIDs...)
		}
		it.Attempts++
		if len(a.SpawnItems) > 0 {
			ps.appendItems(a.SpawnItems, it.ID)
		} else if it.Status == "blocked" || it.Attempts >= 2 && it.Status != "vulnerable" && it.Status != "clean" {
			if it.Fallback != "" {
				hint = fmt.Sprintf("⚠ %s is %s (attempts=%d) — pivot to fallback: %s (add via spawn_items).", it.ID, it.Status, it.Attempts, it.Fallback)
			} else {
				hint = fmt.Sprintf("⚠ %s is %s (attempts=%d) — try a different angle/encoding/endpoint and expand the tree with spawn_items.", it.ID, it.Status, it.Attempts)
			}
		}
	case "list":
		// fall through
	default:
		return errorResult("unknown action %q (use list|set|add|update|clear)", a.Action)
	}

	counts := map[string]int{}
	var nextPending *TestPlanItem
	for i := range ps.items {
		st := ps.items[i].Status
		counts[st]++
		if st == "pending" {
			if nextPending == nil || priorityRank(ps.items[i].Priority) > priorityRank(nextPending.Priority) {
				cp := ps.items[i]
				nextPending = &cp
			}
		}
	}
	var b strings.Builder
	if len(ps.items) == 0 {
		b.WriteString("Test plan is empty. Use action=\"set\" with items[] to create a living attack tree.")
	} else {
		fmt.Fprintf(&b, "Test plan: %d total (pending=%d testing=%d clean=%d blocked=%d vulnerable=%d)\n",
			len(ps.items), counts["pending"], counts["testing"], counts["clean"], counts["blocked"], counts["vulnerable"])
		for _, it := range ps.items {
			indent := ""
			if it.ParentID != "" {
				indent = "  ↳ [" + it.ParentID + "] "
			}
			prioStr := ""
			if it.Priority == "high" {
				prioStr = " [HIGH]"
			}
			toolStr := ""
			if it.Tool != "" {
				toolStr = " [" + it.Tool + "]"
			}
			flowStr := ""
			if len(it.FlowIDs) > 0 {
				flowStr = fmt.Sprintf(" flows=%v", it.FlowIDs)
			}
			noteStr := ""
			if it.Note != "" {
				noteStr = " — " + it.Note
			}
			fmt.Fprintf(&b, "%s- %s (%s)%s %s %s: %s%s%s%s\n",
				indent, it.ID, strings.ToUpper(it.Status), prioStr, it.VulnClass, it.Target, it.Hypothesis, toolStr, flowStr, noteStr)
		}
		if hint != "" {
			fmt.Fprintf(&b, "\n%s\n", hint)
		}
		if nextPending != nil {
			fmt.Fprintf(&b, "\nNext pending: %s (%s on %s, priority=%s)", nextPending.ID, nextPending.Hypothesis, nextPending.Target, nextPending.Priority)
		}
	}
	itemsCopy := make([]TestPlanItem, len(ps.items))
	copy(itemsCopy, ps.items)
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": strings.TrimRight(b.String(), "\n")}},
		StructuredContent: map[string]any{
			"items":        itemsCopy,
			"counts":       counts,
			"next_pending": nextPending,
			"hint":         hint,
		},
	}
}
