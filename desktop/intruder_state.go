package main

import "github.com/vexar/vexar/internal/intruder"

type IntruderSession struct {
	Config IntruderConfig `json:"config"`
	Status string         `json:"status"`
	Total  int            `json:"total"`
}

type IntruderResultsPage struct {
	Results []intruder.Result `json:"results"`
	Total   int               `json:"total"`
}

func (a *App) GetIntruderSession() IntruderSession {
	a.intruderResultMu.Lock()
	defer a.intruderResultMu.Unlock()
	total := max(a.intruderTotal, len(a.intruderResults))
	return IntruderSession{Config: a.intruderConfig, Status: a.intruderStatus, Total: total}
}

func (a *App) GetIntruderResultsPage(offset, limit int) IntruderResultsPage {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	a.intruderResultMu.Lock()
	runID := a.intruderRunID
	inMemLen := len(a.intruderResults)
	total := max(a.intruderTotal, inMemLen)
	if offset+limit <= inMemLen || a.getWorkspaceDB() == nil || runID == 0 {
		if offset > inMemLen {
			offset = inMemLen
		}
		end := min(offset+limit, inMemLen)
		res := append([]intruder.Result{}, a.intruderResults[offset:end]...)
		a.intruderResultMu.Unlock()
		return IntruderResultsPage{Results: res, Total: total}
	}
	a.intruderResultMu.Unlock()

	if db := a.getWorkspaceDB(); db != nil {
		rows, dbTotal, err := db.ListIntruderResultsPage(runID, offset, limit)
		if err == nil && dbTotal > 0 {
			out := make([]intruder.Result, 0, len(rows))
			for _, r := range rows {
				out = append(out, toIntruderResult(r))
			}
			return IntruderResultsPage{Results: out, Total: max(total, dbTotal)}
		}
	}
	return IntruderResultsPage{Results: []intruder.Result{}, Total: total}
}
