package main

import (
	"errors"
	"net/url"

	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/proxy"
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

func (a *App) parseSchemaSeeds(schema string, isGraphQL bool, endpointURL string) ([]apischema.Seed, error) {
	if isGraphQL {
		return apischema.ParseGraphQL(schema, endpointURL)
	}
	return apischema.ParseOpenAPI(schema)
}

// PreviewAPISchema parses an OpenAPI/Swagger or GraphQL schema and returns discovered endpoint seeds.
func (a *App) PreviewAPISchema(schema string, isGraphQL bool, endpointURL string) ([]apischema.Seed, error) {
	return a.parseSchemaSeeds(schema, isGraphQL, endpointURL)
}

// SeedSiteMapFromSchema imports authorized API schema seeds into Proxy History & Site Map without scanning.
func (a *App) SeedSiteMapFromSchema(schema string, isGraphQL bool, endpointURL string) (int, error) {
	seeds, err := a.parseSchemaSeeds(schema, isGraphQL, endpointURL)
	if err != nil {
		return 0, err
	}
	if len(seeds) == 0 {
		return 0, errors.New("schema produced zero API request seeds")
	}
	return a.seedSchemaFlows(seeds)
}

func (a *App) seedSchemaFlows(seeds []apischema.Seed) (int, error) {
	if err := a.checkTarget(seeds[0].Host); err != nil {
		return 0, err
	}
	var seeded int
	var lastID int64
	for _, s := range seeds {
		if a.checkTarget(s.Host) != nil {
			continue
		}
		pathVal := "/"
		if pu, err := url.Parse(s.URL); err == nil {
			if reqURI := pu.RequestURI(); reqURI != "" {
				pathVal = reqURI
			}
		}
		fl := &proxy.Flow{
			Scheme: s.Scheme,
			Host:   s.Host,
			Method: s.Method,
			URL:    s.URL,
			Path:   pathVal,
			Request: proxy.Message{
				Raw: []byte(s.Raw),
			},
		}
		a.store.Add(fl)
		lastID = fl.ID
		seeded++
	}
	if seeded == 0 {
		return 0, errors.New("no schema seeds matched an authorized scope target")
	}
	a.emit("history:changed", lastID)
	return seeded, nil
}
