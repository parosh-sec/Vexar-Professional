package apischema

import (
	"strings"
	"testing"
)

func TestParseOpenAPISynthesizesParamsAndBody(t *testing.T) {
	spec := `{
		"openapi": "3.0.0",
		"servers": [{"url": "https://api.example.com/v2"}],
		"paths": {
			"/orders/{orderId}": {
				"post": {
					"summary": "Update Order",
					"parameters": [
						{"name": "orderId", "in": "path", "schema": {"type": "integer", "example": 42}},
						{"name": "dryRun", "in": "query", "schema": {"type": "boolean"}}
					],
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"status": {"type": "string", "example": "paid"}
									}
								}
							}
						}
					}
				}
			}
		}
	}`
	seeds, err := ParseOpenAPI(spec)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("ParseOpenAPI failed: len=%d err=%v", len(seeds), err)
	}
	s := seeds[0]
	if !strings.Contains(s.Raw, "POST /v2/orders/42?dryRun=true HTTP/1.1") {
		t.Fatalf("expected substituted path & query, got:\n%s", s.Raw)
	}
	if !strings.Contains(s.Raw, `"status":"paid"`) {
		t.Fatalf("expected synthesized JSON body, got:\n%s", s.Raw)
	}
}

func TestParseGraphQLSynthesizesArgsAndFields(t *testing.T) {
	schema := `{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"mutationType": {"name": "Mutation"},
				"types": [
					{
						"name": "Query",
						"fields": [{
							"name": "user",
							"args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
							"type": {"kind": "OBJECT", "name": "User"}
						}]
					},
					{
						"name": "Mutation",
						"fields": [{
							"name": "deleteUser",
							"args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "Int"}}}],
							"type": {"kind": "SCALAR", "name": "Boolean"}
						}]
					},
					{
						"name": "User",
						"kind": "OBJECT",
						"fields": [
							{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
							{"name": "email", "type": {"kind": "SCALAR", "name": "String"}}
						]
					}
				]
			}
		}
	}`
	seeds, err := ParseGraphQL(schema, "https://app.example.com/graphql")
	if err != nil || len(seeds) != 2 {
		t.Fatalf("ParseGraphQL failed: len=%d err=%v", len(seeds), err)
	}
	if !strings.Contains(seeds[0].Raw, `user(id: \"1\") { id email }`) {
		t.Fatalf("expected user query with args & fields, got:\n%s", seeds[0].Raw)
	}
	if !strings.Contains(seeds[1].Raw, `mutation { deleteUser(id: 1) }`) {
		t.Fatalf("expected mutation seed, got:\n%s", seeds[1].Raw)
	}
}
