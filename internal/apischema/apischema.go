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

// ParseOpenAPI converts an OpenAPI 3.x or Swagger 2.0 JSON/YAML spec into HTTP request seeds.
func ParseOpenAPI(raw string) ([]Seed, error) {
	doc, err := parseYAMLOrJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid OpenAPI spec: %w", err)
	}
	if _, hasOA := doc["openapi"].(string); !hasOA {
		if _, hasSW := doc["swagger"].(string); !hasSW {
			return nil, errors.New("OpenAPI/Swagger validation error: missing 'openapi' or 'swagger' version field")
		}
	}
	pathsRaw, ok := doc["paths"].(map[string]any)
	if !ok || len(pathsRaw) == 0 {
		return nil, errors.New("OpenAPI/Swagger validation error: missing or empty 'paths' object")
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
		item = resolveMapRef(doc, item, nil)
		itemParams, _ := item["parameters"].([]any)
		for _, m := range methodsOrder {
			op, exists := item[m].(map[string]any)
			if !exists {
				continue
			}
			methodUpper := strings.ToUpper(m)
			opPath := p
			var queryVals []string
			var headerPairs [][2]string
			var cookiePairs []string
			var formPairs []string
			var bodyParamSchema map[string]any
			allParams := append([]any{}, itemParams...)
			if opParams, ok := op["parameters"].([]any); ok {
				allParams = append(allParams, opParams...)
			}
			for _, pr := range allParams {
				pm, ok := pr.(map[string]any)
				if !ok {
					continue
				}
				pm = resolveMapRef(doc, pm, nil)
				pname, _ := pm["name"].(string)
				pin, _ := pm["in"].(string)
				if pname == "" && pin != "body" {
					continue
				}
				switch pin {
				case "path":
					sample := sampleScalarForParam(doc, pm)
					opPath = strings.ReplaceAll(opPath, "{"+pname+"}", url.PathEscape(sample))
				case "query":
					sample := sampleScalarForParam(doc, pm)
					queryVals = append(queryVals, url.QueryEscape(pname)+"="+url.QueryEscape(sample))
				case "header":
					hName := sanitizeHeaderToken(pname)
					if hName != "" && !strings.EqualFold(hName, "Host") && !strings.EqualFold(hName, "Content-Length") {
						headerPairs = append(headerPairs, [2]string{hName, sanitizeHeaderToken(sampleScalarForParam(doc, pm))})
					}
				case "cookie":
					cName := sanitizeHeaderToken(pname)
					if cName != "" {
						cookiePairs = append(cookiePairs, cName+"="+sanitizeHeaderToken(sampleScalarForParam(doc, pm)))
					}
				case "formData":
					formPairs = append(formPairs, url.QueryEscape(pname)+"="+url.QueryEscape(sampleScalarForParam(doc, pm)))
				case "body":
					if sch, ok := pm["schema"].(map[string]any); ok {
						bodyParamSchema = sch
					}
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
			for _, hp := range headerPairs {
				fmt.Fprintf(&headers, "%s: %s\r\n", hp[0], hp[1])
			}
			if len(cookiePairs) > 0 {
				fmt.Fprintf(&headers, "Cookie: %s\r\n", strings.Join(cookiePairs, "; "))
			}
			body := ""
			if m == "post" || m == "put" || m == "patch" {
				if rb, hasBody := op["requestBody"].(map[string]any); hasBody {
					rb = resolveMapRef(doc, rb, nil)
					var ct string
					body, ct = synthRequestBodyWithType(doc, rb)
					fmt.Fprintf(&headers, "Content-Type: %s\r\n", ct)
					fmt.Fprintf(&headers, "Content-Length: %d\r\n", len(body))
				} else if bodyParamSchema != nil {
					val := synthSchemaValue(doc, bodyParamSchema, 0, map[string]bool{})
					if b, err := json.Marshal(val); err == nil {
						body = string(b)
					} else {
						body = "{}"
					}
					headers.WriteString("Content-Type: application/json\r\n")
					fmt.Fprintf(&headers, "Content-Length: %d\r\n", len(body))
				} else if len(formPairs) > 0 {
					body = strings.Join(formPairs, "&")
					headers.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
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
			argStr := formatGraphQLArgs(fm["args"], typeMap)
			selStr := formatGraphQLSelection(fm["type"], typeMap, 0, map[string]bool{})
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

func sanitizeHeaderToken(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func resolveRef(doc map[string]any, ref string, seen map[string]bool) map[string]any {
	if doc == nil || !strings.HasPrefix(ref, "#/") {
		return nil
	}
	if seen != nil && seen[ref] {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = doc
	for _, part := range parts {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	res, _ := cur.(map[string]any)
	return res
}

func resolveMapRef(doc, obj map[string]any, seen map[string]bool) map[string]any {
	if obj == nil {
		return nil
	}
	if seen == nil {
		seen = map[string]bool{}
	}
	cur := obj
	for depth := 0; depth < 8; depth++ {
		ref, ok := cur["$ref"].(string)
		if !ok || ref == "" || seen[ref] {
			break
		}
		target := resolveRef(doc, ref, seen)
		if target == nil {
			break
		}
		seen[ref] = true
		cur = target
	}
	return cur
}

func sampleScalarForParam(doc map[string]any, pm map[string]any) string {
	name, _ := pm["name"].(string)
	if ex, exists := pm["example"]; exists && ex != nil {
		return fmt.Sprint(ex)
	}
	if def, exists := pm["default"]; exists && def != nil {
		return fmt.Sprint(def)
	}
	if enum, ok := pm["enum"].([]any); ok && len(enum) > 0 && enum[0] != nil {
		return fmt.Sprint(enum[0])
	}
	if sm, ok := pm["schema"].(map[string]any); ok {
		sm = resolveMapRef(doc, sm, nil)
		if ex, exists := sm["example"]; exists && ex != nil {
			return fmt.Sprint(ex)
		}
		if def, exists := sm["default"]; exists && def != nil {
			return fmt.Sprint(def)
		}
		if enum, ok := sm["enum"].([]any); ok && len(enum) > 0 && enum[0] != nil {
			return fmt.Sprint(enum[0])
		}
		return sampleScalarForSchema(sm, nil, name)
	}
	return sampleScalarForSchema(pm, pm["example"], name)
}

func sampleScalarForSchema(schemaAny, exampleAny any, name string) string {
	if exampleAny != nil {
		return fmt.Sprint(exampleAny)
	}
	if sm, ok := schemaAny.(map[string]any); ok {
		if ex, exists := sm["example"]; exists && ex != nil {
			return fmt.Sprint(ex)
		}
		if def, exists := sm["default"]; exists && def != nil {
			return fmt.Sprint(def)
		}
		if enum, ok := sm["enum"].([]any); ok && len(enum) > 0 && enum[0] != nil {
			return fmt.Sprint(enum[0])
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

func synthRequestBodyWithType(doc, rb map[string]any) (string, string) {
	content, ok := rb["content"].(map[string]any)
	if !ok {
		return "{}", "application/json"
	}
	var appJSON map[string]any
	if m, ok := content["application/json"].(map[string]any); ok {
		appJSON = m
	} else {
		for k, v := range content {
			if strings.Contains(strings.ToLower(k), "json") {
				if m, ok := v.(map[string]any); ok {
					appJSON = m
					break
				}
			}
		}
	}
	if appJSON != nil {
		if ex, ok := appJSON["example"]; ok && ex != nil {
			if b, err := json.Marshal(ex); err == nil {
				return string(b), "application/json"
			}
		}
		if sch, ok := appJSON["schema"].(map[string]any); ok {
			val := synthSchemaValue(doc, sch, 0, map[string]bool{})
			if b, err := json.Marshal(val); err == nil {
				return string(b), "application/json"
			}
		}
		return "{}", "application/json"
	}
	if formObj, ok := content["application/x-www-form-urlencoded"].(map[string]any); ok {
		if sch, ok := formObj["schema"].(map[string]any); ok {
			val := synthSchemaValue(doc, sch, 0, map[string]bool{})
			if m, ok := val.(map[string]any); ok {
				keys := make([]string, 0, len(m))
				for k := range m {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				pairs := make([]string, 0, len(keys))
				for _, k := range keys {
					pairs = append(pairs, url.QueryEscape(k)+"="+url.QueryEscape(fmt.Sprint(m[k])))
				}
				return strings.Join(pairs, "&"), "application/x-www-form-urlencoded"
			}
		}
		return "", "application/x-www-form-urlencoded"
	}
	return "{}", "application/json"
}

func synthSchemaValue(doc, sch map[string]any, depth int, seen map[string]bool) any {
	if depth > 8 || sch == nil {
		return map[string]any{}
	}
	if ref, ok := sch["$ref"].(string); ok && ref != "" {
		if seen[ref] {
			return map[string]any{}
		}
		if target := resolveRef(doc, ref, seen); target != nil {
			nextSeen := make(map[string]bool, len(seen)+1)
			for k, v := range seen {
				nextSeen[k] = v
			}
			nextSeen[ref] = true
			return synthSchemaValue(doc, target, depth+1, nextSeen)
		}
	}
	if ex, ok := sch["example"]; ok && ex != nil {
		return ex
	}
	if def, ok := sch["default"]; ok && def != nil {
		return def
	}
	if enum, ok := sch["enum"].([]any); ok && len(enum) > 0 && enum[0] != nil {
		return enum[0]
	}
	if allOf, ok := sch["allOf"].([]any); ok && len(allOf) > 0 {
		merged := map[string]any{}
		for _, subAny := range allOf {
			sub, ok := subAny.(map[string]any)
			if !ok {
				continue
			}
			val := synthSchemaValue(doc, sub, depth+1, seen)
			if m, ok := val.(map[string]any); ok {
				for k, v := range m {
					merged[k] = v
				}
			}
		}
		if len(merged) > 0 {
			return merged
		}
		if sub0, ok := allOf[0].(map[string]any); ok {
			return synthSchemaValue(doc, sub0, depth+1, seen)
		}
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		if list, ok := sch[key].([]any); ok && len(list) > 0 {
			for _, subAny := range list {
				if sub, ok := subAny.(map[string]any); ok {
					return synthSchemaValue(doc, sub, depth+1, seen)
				}
			}
		}
	}
	if props, ok := sch["properties"].(map[string]any); ok && len(props) > 0 {
		out := make(map[string]any, len(props))
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if pm, ok := props[k].(map[string]any); ok {
				out[k] = synthSchemaValue(doc, pm, depth+1, seen)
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
			return []any{synthSchemaValue(doc, items, depth+1, seen)}
		}
		return []any{}
	case "string":
		switch sch["format"] {
		case "email":
			return "user@example.com"
		case "uuid":
			return "00000000-0000-0000-0000-000000000000"
		case "date-time":
			return "2026-01-01T00:00:00Z"
		case "date":
			return "2026-01-01"
		case "uri", "url":
			return "https://example.com"
		}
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

func formatGraphQLArgs(argsAny any, typeMap map[string]map[string]any) string {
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
		val := formatGraphQLArgValue(am["type"], typeMap, 0, map[string]bool{})
		parts = append(parts, aname+": "+val)
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func isGraphQLList(v any) bool {
	cur, ok := v.(map[string]any)
	for ok && cur != nil {
		if k, _ := cur["kind"].(string); k == "LIST" {
			return true
		}
		next, exists := cur["ofType"].(map[string]any)
		if !exists {
			break
		}
		cur = next
	}
	return false
}

func formatGraphQLArgValue(typeAny any, typeMap map[string]map[string]any, depth int, seen map[string]bool) string {
	val := formatGraphQLSingleArgValue(typeAny, typeMap, depth, seen)
	if isGraphQLList(typeAny) {
		return "[" + val + "]"
	}
	return val
}

func formatGraphQLSingleArgValue(typeAny any, typeMap map[string]map[string]any, depth int, seen map[string]bool) string {
	tname := unwrapGraphQLType(typeAny)
	switch tname {
	case "Int", "Float":
		return "1"
	case "ID":
		return `"1"`
	case "Boolean":
		return "true"
	}
	if tm := typeMap[tname]; tm != nil {
		kind, _ := tm["kind"].(string)
		switch kind {
		case "ENUM":
			if evs, ok := tm["enumValues"].([]any); ok && len(evs) > 0 {
				if ev0, ok := evs[0].(map[string]any); ok {
					if n, _ := ev0["name"].(string); n != "" {
						return n
					}
				}
			}
			return "VALUE"
		case "INPUT_OBJECT":
			if depth >= 3 || seen[tname] {
				return "{}"
			}
			nextSeen := make(map[string]bool, len(seen)+1)
			for k, v := range seen {
				nextSeen[k] = v
			}
			nextSeen[tname] = true
			fields, _ := tm["inputFields"].([]any)
			parts := make([]string, 0, len(fields))
			for _, f := range fields {
				fm, ok := f.(map[string]any)
				if !ok {
					continue
				}
				fn, _ := fm["name"].(string)
				if fn == "" {
					continue
				}
				parts = append(parts, fn+": "+formatGraphQLArgValue(fm["type"], typeMap, depth+1, nextSeen))
			}
			return "{ " + strings.Join(parts, ", ") + " }"
		}
	}
	return `"test"`
}

func formatGraphQLSelection(typeAny any, typeMap map[string]map[string]any, depth int, seen map[string]bool) string {
	if depth > 2 {
		return ""
	}
	tname := unwrapGraphQLType(typeAny)
	if tname == "" || seen[tname] {
		return ""
	}
	tm, ok := typeMap[tname]
	if !ok {
		return ""
	}
	kind, _ := tm["kind"].(string)
	if kind == "UNION" {
		return " { __typename }"
	}
	if kind != "OBJECT" && kind != "INTERFACE" {
		return ""
	}
	nextSeen := make(map[string]bool, len(seen)+1)
	for k, v := range seen {
		nextSeen[k] = v
	}
	nextSeen[tname] = true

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
		} else if (subKind == "OBJECT" || subKind == "INTERFACE" || subKind == "UNION") && depth < 2 {
			subSel := formatGraphQLSelection(fm["type"], typeMap, depth+1, nextSeen)
			if subSel != "" {
				picked = append(picked, fn+subSel)
			}
		}
		if len(picked) >= 8 {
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
