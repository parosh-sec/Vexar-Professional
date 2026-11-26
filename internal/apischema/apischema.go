// Package apischema parses OpenAPI/Swagger and GraphQL introspection schemas
// into raw HTTP/1.1 request seeds shared across Desktop, CLI, and MCP.
package apischema

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Seed describes a parsed HTTP request ready to import into Repeater or execute via CLI/MCP.
type Seed struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Raw    string `json:"raw"`
	Group  string `json:"group"`
}

// ParseOpenAPI converts an OpenAPI 3.x or Swagger 2.0 JSON spec into HTTP request seeds.
func ParseOpenAPI(raw string) ([]Seed, error) {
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

	var seeds []Seed
	methodsOrder := []string{"get", "post", "put", "patch", "delete", "options", "head"}
	for _, p := range pathKeys {
		item, ok := pathsRaw[p].(map[string]any)
		if !ok {
			continue
		}
		itemParams, _ := item["parameters"].([]any)
		for _, m := range methodsOrder {
			op, exists := item[m].(map[string]any)
			if !exists {
				continue
			}
			methodUpper := strings.ToUpper(m)
			opPath := p
			var queryVals []string
			allParams := append([]any{}, itemParams...)
			if opParams, ok := op["parameters"].([]any); ok {
				allParams = append(allParams, opParams...)
			}
			for _, pr := range allParams {
				pm, ok := pr.(map[string]any)
				if !ok {
					continue
				}
				pname, _ := pm["name"].(string)
				pin, _ := pm["in"].(string)
				if pname == "" {
					continue
				}
				sample := sampleScalarForSchema(pm["schema"], pm["example"], pname)
				switch pin {
				case "path":
					opPath = strings.ReplaceAll(opPath, "{"+pname+"}", url.PathEscape(sample))
				case "query":
					queryVals = append(queryVals, url.QueryEscape(pname)+"="+url.QueryEscape(sample))
				}
			}

			reqPath := basePrefix + opPath
			if reqPath == "" {
				reqPath = "/"
			}
			if len(queryVals) > 0 {
				reqPath += "?" + strings.Join(queryVals, "&")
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
				if rb, hasBody := op["requestBody"].(map[string]any); hasBody {
					body = synthRequestBody(doc, rb)
					headers.WriteString("Content-Type: application/json\r\n")
					fmt.Fprintf(&headers, "Content-Length: %d\r\n", len(body))
				} else if hasBodyParam(allParams) {
					body = "{}"
					headers.WriteString("Content-Type: application/json\r\n")
					fmt.Fprintf(&headers, "Content-Length: %d\r\n", len(body))
				}
			}
			headers.WriteString("\r\n")
			headers.WriteString(body)

			fullURL := parsedBase.Scheme + "://" + parsedBase.Host + reqPath
			seeds = append(seeds, Seed{
				Name:   name,
				Method: methodUpper,
				URL:    fullURL,
				Scheme: parsedBase.Scheme,
				Host:   parsedBase.Host,
				Raw:    headers.String(),
				Group:  "OpenAPI Import",
			})
		}
	}
	if len(seeds) == 0 {
		return nil, errors.New("no HTTP operations found in OpenAPI paths")
	}
	return seeds, nil
}

// ParseGraphQL converts a GraphQL __schema introspection response into executable request seeds.
func ParseGraphQL(schemaJSON, endpointURL string) ([]Seed, error) {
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

	queryType := typeRefName(schemaObj["queryType"])
	mutationType := typeRefName(schemaObj["mutationType"])
	subType := typeRefName(schemaObj["subscriptionType"])

	typesRaw, _ := schemaObj["types"].([]any)
	typeMap := make(map[string]map[string]any, len(typesRaw))
	for _, t := range typesRaw {
		if tm, ok := t.(map[string]any); ok {
			if n, _ := tm["name"].(string); n != "" {
				typeMap[n] = tm
			}
		}
	}

	var seeds []Seed
	for _, t := range typesRaw {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		typeName, _ := tm["name"].(string)
		opKind := ""
		switch {
		case typeName != "" && typeName == queryType:
			opKind = "query"
		case typeName != "" && typeName == mutationType:
			opKind = "mutation"
		case typeName != "" && typeName == subType:
			opKind = "subscription"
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
			if fname == "" || strings.HasPrefix(fname, "__") {
				continue
			}
			argStr := formatGraphQLArgs(fm["args"])
			selStr := formatGraphQLSelection(fm["type"], typeMap)
			qStr := fmt.Sprintf("%s { %s%s%s }", opKind, fname, argStr, selStr)

			bodyObj := map[string]any{"query": qStr}
			bodyBytes, _ := json.Marshal(bodyObj)
			raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
				reqPath, u.Host, len(bodyBytes), string(bodyBytes))
			seeds = append(seeds, Seed{
				Name:   opKind + " " + fname,
				Method: "POST",
				URL:    u.Scheme + "://" + u.Host + reqPath,
				Scheme: u.Scheme,
				Host:   u.Host,
				Raw:    raw,
				Group:  "GraphQL Import",
			})
		}
	}
	if len(seeds) == 0 {
		return nil, errors.New("no GraphQL queries or mutations found in introspection schema")
	}
	return seeds, nil
}

func hasBodyParam(params []any) bool {
	for _, pr := range params {
		if pm, ok := pr.(map[string]any); ok {
			if pin, _ := pm["in"].(string); pin == "body" {
				return true
			}
		}
	}
	return false
}

func sampleScalarForSchema(schemaAny, exampleAny any, name string) string {
	if exampleAny != nil {
		return fmt.Sprint(exampleAny)
	}
	if sm, ok := schemaAny.(map[string]any); ok {
		if ex, exists := sm["example"]; exists && ex != nil {
			return fmt.Sprint(ex)
		}
		if typ, _ := sm["type"].(string); typ == "integer" || typ == "number" {
			return "1"
		}
		if typ, _ := sm["type"].(string); typ == "boolean" {
			return "true"
		}
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "id") {
		return "1"
	}
	return "test"
}

func synthRequestBody(doc, rb map[string]any) string {
	content, ok := rb["content"].(map[string]any)
	if !ok {
		return "{}"
	}
	appJSON, ok := content["application/json"].(map[string]any)
	if !ok {
		return "{}"
	}
	if ex, ok := appJSON["example"]; ok && ex != nil {
		if b, err := json.Marshal(ex); err == nil {
			return string(b)
		}
	}
	if sch, ok := appJSON["schema"].(map[string]any); ok {
		val := synthSchemaValue(doc, sch, 0)
		if b, err := json.Marshal(val); err == nil {
			return string(b)
		}
	}
	return "{}"
}

func synthSchemaValue(doc, sch map[string]any, depth int) any {
	if depth > 3 || sch == nil {
		return map[string]any{}
	}
	if ref, ok := sch["$ref"].(string); ok && strings.HasPrefix(ref, "#/components/schemas/") {
		name := strings.TrimPrefix(ref, "#/components/schemas/")
		if comp, ok := doc["components"].(map[string]any); ok {
			if schemas, ok := comp["schemas"].(map[string]any); ok {
				if target, ok := schemas[name].(map[string]any); ok {
					return synthSchemaValue(doc, target, depth+1)
				}
			}
		}
	}
	if ex, ok := sch["example"]; ok && ex != nil {
		return ex
	}
	if props, ok := sch["properties"].(map[string]any); ok && len(props) > 0 {
		out := make(map[string]any, len(props))
		for k, v := range props {
			if pm, ok := v.(map[string]any); ok {
				out[k] = synthSchemaValue(doc, pm, depth+1)
			}
		}
		return out
	}
	switch sch["type"] {
	case "integer", "number":
		return 1
	case "boolean":
		return true
	case "array":
		if items, ok := sch["items"].(map[string]any); ok {
			return []any{synthSchemaValue(doc, items, depth+1)}
		}
		return []any{}
	case "string":
		return "string"
	default:
		return map[string]any{}
	}
}

func typeRefName(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	n, _ := m["name"].(string)
	return n
}

func formatGraphQLArgs(argsAny any) string {
	list, ok := argsAny.([]any)
	if !ok || len(list) == 0 {
		return ""
	}
	parts := make([]string, 0, len(list))
	for _, a := range list {
		am, ok := a.(map[string]any)
		if !ok {
			continue
		}
		aname, _ := am["name"].(string)
		if aname == "" {
			continue
		}
		val := `"test"`
		tname := unwrapGraphQLType(am["type"])
		switch tname {
		case "Int", "Float", "ID":
			if tname == "ID" {
				val = `"1"`
			} else {
				val = "1"
			}
		case "Boolean":
			val = "true"
		}
		parts = append(parts, aname+": "+val)
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func formatGraphQLSelection(typeAny any, typeMap map[string]map[string]any) string {
	tname := unwrapGraphQLType(typeAny)
	if tname == "" {
		return ""
	}
	tm, ok := typeMap[tname]
	if !ok {
		return ""
	}
	kind, _ := tm["kind"].(string)
	if kind != "OBJECT" && kind != "INTERFACE" {
		return ""
	}
	fields, _ := tm["fields"].([]any)
	var picked []string
	for _, f := range fields {
		fm, ok := f.(map[string]any)
		if !ok {
			continue
		}
		fn, _ := fm["name"].(string)
		if fn == "" || strings.HasPrefix(fn, "__") {
			continue
		}
		subKind := unwrapGraphQLKind(fm["type"], typeMap)
		if subKind == "SCALAR" || subKind == "ENUM" || subKind == "" {
			picked = append(picked, fn)
		}
		if len(picked) >= 6 {
			break
		}
	}
	if len(picked) == 0 {
		return " { __typename }"
	}
	return " { " + strings.Join(picked, " ") + " }"
}

func unwrapGraphQLType(v any) string {
	cur, ok := v.(map[string]any)
	for ok && cur != nil {
		if n, _ := cur["name"].(string); n != "" {
			return n
		}
		next, exists := cur["ofType"].(map[string]any)
		if !exists {
			break
		}
		cur = next
	}
	return ""
}

func unwrapGraphQLKind(v any, typeMap map[string]map[string]any) string {
	cur, ok := v.(map[string]any)
	for ok && cur != nil {
		if k, _ := cur["kind"].(string); k != "" && k != "NON_NULL" && k != "LIST" {
			return k
		}
		if n, _ := cur["name"].(string); n != "" {
			if tm := typeMap[n]; tm != nil {
				if k, _ := tm["kind"].(string); k != "" {
					return k
				}
			}
		}
		next, exists := cur["ofType"].(map[string]any)
		if !exists {
			break
		}
		cur = next
	}
	return ""
}
