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

func TestParseOpenAPIYAMLRefsCompositionHeadersCookies(t *testing.T) {
	yamlSpec := `
openapi: "3.0.3"
servers:
  - url: https://api.example.com/v3
paths:
  /users/{id}:
    post:
      summary: Create User
      parameters:
        - $ref: "#/components/parameters/UserId"
        - name: X-Tenant
          in: header
          schema:
            type: string
            default: acme
        - name: session_id
          in: cookie
          schema:
            type: string
            example: sess123
      requestBody:
        $ref: "#/components/requestBodies/UserBody"
components:
  parameters:
    UserId:
      name: id
      in: path
      schema:
        type: integer
        example: 7
  requestBodies:
    UserBody:
      content:
        application/json:
          schema:
            $ref: "#/components/schemas/CompositeUser"
  schemas:
    BaseEntity:
      type: object
      properties:
        id:
          type: integer
    CompositeUser:
      allOf:
        - $ref: "#/components/schemas/BaseEntity"
        - type: object
          properties:
            role:
              type: string
              enum: [admin, viewer]
            contact:
              oneOf:
                - type: object
                  properties:
                    email:
                      type: string
                      format: email
`
	seeds, err := ParseOpenAPI(yamlSpec)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("ParseOpenAPI YAML failed: len=%d err=%v", len(seeds), err)
	}
	raw := seeds[0].Raw
	if !strings.Contains(raw, "POST /v3/users/7 HTTP/1.1") {
		t.Fatalf("expected substituted path, got:\n%s", raw)
	}
	if !strings.Contains(raw, "X-Tenant: acme\r\n") {
		t.Fatalf("expected header param, got:\n%s", raw)
	}
	if !strings.Contains(raw, "Cookie: session_id=sess123\r\n") {
		t.Fatalf("expected cookie param, got:\n%s", raw)
	}
	if !strings.Contains(raw, `"role":"admin"`) || !strings.Contains(raw, `"email":"user@example.com"`) {
		t.Fatalf("expected allOf/oneOf/enum/format body synthesis, got:\n%s", raw)
	}
}

func TestParseSwagger2BodyAndFormDataAndValidation(t *testing.T) {
	sw2 := `{
		"swagger": "2.0",
		"host": "legacy.example.com",
		"basePath": "/api",
		"schemes": ["https"],
		"paths": {
			"/items": {
				"post": {
					"parameters": [
						{"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Item"}}
					]
				}
			},
			"/login": {
				"post": {
					"parameters": [
						{"name": "username", "in": "formData", "type": "string", "default": "alice"},
						{"name": "otp", "in": "formData", "type": "integer"}
					]
				}
			}
		},
		"definitions": {
			"Item": {
				"type": "object",
				"properties": {
					"sku": {"type": "string", "example": "ABC-1"}
				}
			}
		}
	}`
	seeds, err := ParseOpenAPI(sw2)
	if err != nil || len(seeds) != 2 {
		t.Fatalf("Swagger 2.0 failed: len=%d err=%v", len(seeds), err)
	}
	if !strings.Contains(seeds[0].Raw, `"sku":"ABC-1"`) {
		t.Fatalf("expected Swagger 2.0 body ref synthesis, got:\n%s", seeds[0].Raw)
	}
	if !strings.Contains(seeds[1].Raw, "Content-Type: application/x-www-form-urlencoded\r\n") || !strings.Contains(seeds[1].Raw, "username=alice&otp=1") {
		t.Fatalf("expected formData synthesis, got:\n%s", seeds[1].Raw)
	}

	if _, err := ParseOpenAPI(`{"paths": {"/x": {"get": {}}}}`); err == nil {
		t.Fatal("expected validation error when openapi/swagger version missing")
	}
}

func TestParseGraphQLNestedInputAndSelection(t *testing.T) {
	schema := `{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"types": [
					{
						"name": "Query",
						"fields": [{
							"name": "searchUsers",
							"args": [
								{"name": "filter", "type": {"kind": "INPUT_OBJECT", "name": "UserFilter"}}
							],
							"type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}
						}]
					},
					{
						"name": "UserFilter",
						"kind": "INPUT_OBJECT",
						"inputFields": [
							{"name": "role", "type": {"kind": "ENUM", "name": "Role"}},
							{"name": "meta", "type": {"kind": "INPUT_OBJECT", "name": "MetaFilter"}}
						]
					},
					{
						"name": "MetaFilter",
						"kind": "INPUT_OBJECT",
						"inputFields": [
							{"name": "active", "type": {"kind": "SCALAR", "name": "Boolean"}}
						]
					},
					{
						"name": "Role",
						"kind": "ENUM",
						"enumValues": [{"name": "ADMIN"}, {"name": "USER"}]
					},
					{
						"name": "User",
						"kind": "OBJECT",
						"fields": [
							{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
							{"name": "profile", "type": {"kind": "OBJECT", "name": "Profile"}}
						]
					},
					{
						"name": "Profile",
						"kind": "OBJECT",
						"fields": [
							{"name": "bio", "type": {"kind": "SCALAR", "name": "String"}}
						]
					}
				]
			}
		}
	}`
	seeds, err := ParseGraphQL(schema, "https://app.example.com/graphql")
	if err != nil || len(seeds) != 1 {
		t.Fatalf("ParseGraphQL nested failed: len=%d err=%v", len(seeds), err)
	}
	raw := seeds[0].Raw
	if !strings.Contains(raw, `filter: { role: ADMIN, meta: { active: true } }`) {
		t.Fatalf("expected nested INPUT_OBJECT + ENUM args, got:\n%s", raw)
	}
	if !strings.Contains(raw, `{ id profile { bio } }`) {
		t.Fatalf("expected nested object selection, got:\n%s", raw)
	}
}
