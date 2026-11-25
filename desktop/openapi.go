package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// parseOpenAPISpec converts an OpenAPI 3.x or Swagger 2.0 JSON spec into Repeater tab seeds.
func parseOpenAPISpec(raw string) ([]RepeaterTabView, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("invalid OpenAPI JSON: %w", err)
	}
	pathsRaw, ok := doc["paths"].(map[string]any)
	if !ok || len(pathsRaw) == 0 {
		return nil, errors.New("OpenAPI spec contains no 'paths' object")
	}

	baseURL := "https://example.com"
	if servers, ok := doc["servers"].([]any); ok && len(servers) > 0 {
		if s0, ok := servers[0].(map[string]any); ok {
			if u, ok := s0["url"].(string); ok && strings.HasPrefix(u, "http") {
				baseURL = strings.TrimRight(u, "/")
			}
		}
	} else if hostStr, ok := doc["host"].(string); ok && hostStr != "" {
		scheme := "https"
		if schemes, ok := doc["schemes"].([]any); ok && len(schemes) > 0 {
			if s, ok := schemes[0].(string); ok && s != "" {
				scheme = s
			}
		}
		basePath, _ := doc["basePath"].(string)
		baseURL = scheme + "://" + hostStr + strings.TrimRight(basePath, "/")
	}

	parsedBase, err := url.Parse(baseURL)
	if err != nil || parsedBase.Host == "" {
		parsedBase = &url.URL{Scheme: "https", Host: "example.com"}
	}
	basePrefix := strings.TrimRight(parsedBase.Path, "/")

	pathKeys := make([]string, 0, len(pathsRaw))
	for k := range pathsRaw {
		pathKeys = append(pathKeys, k)
	}
	sort.Strings(pathKeys)

	var tabs []RepeaterTabView
	methodsOrder := []string{"get", "post", "put", "patch", "delete", "options", "head"}
	for _, p := range pathKeys {
		item, ok := pathsRaw[p].(map[string]any)
		if !ok {
			continue
		}
		for _, m := range methodsOrder {
			op, exists := item[m].(map[string]any)
			if !exists {
				continue
			}
			methodUpper := strings.ToUpper(m)
			reqPath := basePrefix + p
			if reqPath == "" {
				reqPath = "/"
			}
			summary, _ := op["summary"].(string)
			name := methodUpper + " " + p
			if summary != "" {
				name = summary
			}

			var headers strings.Builder
			fmt.Fprintf(&headers, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Pro\r\nAccept: */*\r\n", methodUpper, reqPath, parsedBase.Host)
			body := ""
			if m == "post" || m == "put" || m == "patch" {
				if _, hasBody := op["requestBody"]; hasBody {
					body = "{}"
					headers.WriteString("Content-Type: application/json\r\n")
					fmt.Fprintf(&headers, "Content-Length: %d\r\n", len(body))
				}
			}
			headers.WriteString("\r\n")
			headers.WriteString(body)

			tabs = append(tabs, RepeaterTabView{
				Name:   name,
				Scheme: parsedBase.Scheme,
				Host:   parsedBase.Host,
				Raw:    headers.String(),
				Group:  "OpenAPI Import",
			})
		}
	}
	if len(tabs) == 0 {
		return nil, errors.New("no HTTP operations found in OpenAPI paths")
	}
	return tabs, nil
}

// ImportOpenAPIToRepeater parses an OpenAPI/Swagger JSON specification and creates Repeater tabs.
func (a *App) ImportOpenAPIToRepeater(specJSON string) ([]RepeaterTabView, error) {
	seeds, err := parseOpenAPISpec(specJSON)
	if err != nil {
		return nil, err
	}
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
	return created, nil
}

// ImportGraphQLToRepeater parses a GraphQL introspection JSON response (__schema) and generates Repeater tabs for queries & mutations.
func (a *App) ImportGraphQLToRepeater(schemaJSON, endpointURL string) ([]RepeaterTabView, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(schemaJSON), &doc); err != nil {
		return nil, fmt.Errorf("invalid GraphQL introspection JSON: %w", err)
	}
	if data, ok := doc["data"].(map[string]any); ok {
		doc = data
	}
	schemaObj, ok := doc["__schema"].(map[string]any)
	if !ok {
		return nil, errors.New("GraphQL JSON missing '__schema' object")
	}
	u, err := url.Parse(strings.TrimSpace(endpointURL))
	if err != nil || u.Host == "" {
		u = &url.URL{Scheme: "https", Host: "example.com", Path: "/graphql"}
	}
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/graphql"
	}
	queryType := ""
	mutationType := ""
	if qt, ok := schemaObj["queryType"].(map[string]any); ok {
		queryType, _ = qt["name"].(string)
	}
	if mt, ok := schemaObj["mutationType"].(map[string]any); ok {
		mutationType, _ = mt["name"].(string)
	}
	typesRaw, _ := schemaObj["types"].([]any)
	var created []RepeaterTabView
	for _, t := range typesRaw {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		typeName, _ := tm["name"].(string)
		opKind := ""
		if typeName != "" && typeName == queryType {
			opKind = "query"
		} else if typeName != "" && typeName == mutationType {
			opKind = "mutation"
		}
		if opKind == "" {
			continue
		}
		fields, _ := tm["fields"].([]any)
		for _, fl := range fields {
			fm, ok := fl.(map[string]any)
			if !ok {
				continue
			}
			fname, _ := fm["name"].(string)
			if fname == "" {
				continue
			}
			bodyObj := map[string]any{"query": fmt.Sprintf("%s { %s }", opKind, fname)}
			bodyBytes, _ := json.Marshal(bodyObj)
			raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", reqPath, u.Host, len(bodyBytes), string(bodyBytes))
			tab := a.RepeaterNewTab(u.Scheme, u.Host, raw)
			if tab == nil {
				continue
			}
			name := opKind + " " + fname
			_ = a.RepeaterUpdateMeta(tab.ID, name, "GraphQL Import", "", "auto", false, false)
			tab.Name = name
			tab.Group = "GraphQL Import"
			created = append(created, *tab)
		}
	}
	if len(created) == 0 {
		return nil, errors.New("no GraphQL queries or mutations found in introspection schema")
	}
	return created, nil
}
