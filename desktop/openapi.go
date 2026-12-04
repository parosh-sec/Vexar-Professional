package main

import (
	"github.com/vexar/vexar/internal/apischema"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// parseOpenAPISpec converts an OpenAPI 3.x or Swagger 2.0 JSON spec into Repeater tab seeds.
func parseOpenAPISpec(raw string) ([]RepeaterTabView, error) {
	seeds, err := apischema.ParseOpenAPI(raw)
	if err != nil {
		return nil, err
	}
	tabs := make([]RepeaterTabView, 0, len(seeds))
	for _, s := range seeds {
		tabs = append(tabs, RepeaterTabView{
			Name:   s.Name,
			Scheme: s.Scheme,
			Host:   s.Host,
			Raw:    s.Raw,
			Group:  s.Group,
		})
	}
	return tabs, nil
}

// ImportOpenAPIToRepeater parses an OpenAPI/Swagger JSON specification and creates Repeater tabs.
func (a *App) ImportOpenAPIToRepeater(specJSON string) ([]RepeaterTabView, error) {
	seeds, err := apischema.ParseOpenAPI(specJSON)
	if err != nil {
		return nil, err
	}
	return a.createTabsFromSeeds(seeds), nil
}

// ImportGraphQLToRepeater parses a GraphQL introspection JSON response (__schema) and generates Repeater tabs for queries & mutations.
func (a *App) ImportGraphQLToRepeater(schemaJSON, endpointURL string) ([]RepeaterTabView, error) {
	seeds, err := apischema.ParseGraphQL(schemaJSON, endpointURL)
	if err != nil {
		return nil, err
	}
	return a.createTabsFromSeeds(seeds), nil
}

func (a *App) createTabsFromSeeds(seeds []apischema.Seed) []RepeaterTabView {
	created := make([]RepeaterTabView, 0, len(seeds))
	for _, s := range seeds {
		tab := a.RepeaterNewTab(s.Scheme, s.Host, s.Raw)
		if tab == nil {
			continue
		}
		_ = a.RepeaterUpdateMeta(tab.ID, s.Name, s.Group, "", "auto", false, false)
		tab.Name = s.Name
		tab.Group = s.Group
		created = append(created, *tab)
	}
	if len(created) > 0 && a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "repeater:workspace-changed", nil)
	}
	return created
}
