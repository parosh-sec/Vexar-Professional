package intruder

import "testing"

func BenchmarkTemplateParse(b *testing.B) {
	raw := []byte("POST /api/v1/users/§42§/profile HTTP/1.1\r\n" +
		"Host: target.example.com\r\n" +
		"Authorization: Bearer §token§\r\n" +
		"Content-Type: application/json\r\n" +
		"\r\n" +
		`{"role":"§user§","active":true}`)

	b.ReportAllocs()
	for b.Loop() {
		tpl, err := Parse(raw, DefaultMarker)
		if err != nil {
			b.Fatal(err)
		}
		if tpl.Positions() != 3 {
			b.Fatalf("positions = %d, want 3", tpl.Positions())
		}
	}
}

func BenchmarkTemplateRender(b *testing.B) {
	raw := []byte("POST /api/v1/users/§42§/profile HTTP/1.1\r\n" +
		"Host: target.example.com\r\n" +
		"Authorization: Bearer §token§\r\n" +
		"Content-Type: application/json\r\n" +
		"\r\n" +
		`{"role":"§user§","active":true}`)
	tpl, err := Parse(raw, DefaultMarker)
	if err != nil {
		b.Fatal(err)
	}
	vals := []string{"1337", "eyJhbGciOiJIUzI1NiJ9.payload.sig", "admin"}

	b.ReportAllocs()
	for b.Loop() {
		out := tpl.Render(vals)
		if len(out) == 0 {
			b.Fatal("empty render")
		}
	}
}
