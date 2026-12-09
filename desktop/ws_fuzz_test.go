package main

import (
	"reflect"
	"testing"
)

func TestExpandWSFuzzTemplate(t *testing.T) {
	cases := []struct {
		name     string
		template string
		payloads []string
		want     []string
	}{
		{"mcp token", `{"message":"{{PAYLOAD}}"}`, []string{"a", "b"}, []string{`{"message":"a"}`, `{"message":"b"}`}},
		{"section pair", `{"message":"§x§"}`, []string{"a"}, []string{`{"message":"a"}`}},
		{"bare section", `{"message":"§"}`, []string{"a"}, []string{`{"message":"a"}`}},
		{"append fallback", `prefix-`, []string{"a"}, []string{"prefix-a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := expandWSFuzzTemplate(c.template, c.payloads); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
