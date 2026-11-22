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
	return IntruderSession{Config: a.intruderConfig, Status: a.intruderStatus, Total: len(a.intruderResults)}
}

func (a *App) GetIntruderResultsPage(offset, limit int) IntruderResultsPage {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	a.intruderResultMu.Lock()
	defer a.intruderResultMu.Unlock()
	total := len(a.intruderResults)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return IntruderResultsPage{Results: append([]intruder.Result{}, a.intruderResults[offset:end]...), Total: total}
}
