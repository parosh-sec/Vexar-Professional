package oast

import "testing"

func TestDecodeDNSExfilAndPayloadHistory(t *testing.T) {
	if got := DecodeDNSExfil("7665786172.session123.oast.live"); got != "hex: vexar" {
		t.Fatalf("DecodeDNSExfil hex = %q", got)
	}
	if got := DecodeDNSExfil("aGVsbG8.session123.oast.live"); got != "b64: hello" {
		t.Fatalf("DecodeDNSExfil b64 = %q", got)
	}

	c, err := NewClient(DefaultConfig(), NewStore(10))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	d1 := c.GeneratePayload(1, "ssrf")
	d2 := c.GeneratePayload(2, "xxe")
	list := c.Payloads()
	if len(list) != 2 || list[0].Domain != d2 || list[1].Domain != d1 {
		t.Fatalf("unexpected payload history: %+v", list)
	}
}
