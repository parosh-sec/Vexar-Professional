package intruder

import (
	"slices"
	"testing"
)

func TestProcessorStepsAndGenerators(t *testing.T) {
	spec := PayloadSpec{
		List: []string{"alice", "skipme", "bob"},
		ProcessorSteps: []ProcessorStep{
			{Op: "skip_regex", Arg1: "^skip"},
			{Op: "prefix", Arg1: "user_"},
			{Op: "suffix", Arg1: "!"},
		},
	}
	got := spec.Generate()
	want := []string{"user_alice!", "user_bob!"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	hmacGot, skip := ApplyProcessorSteps("payload", []ProcessorStep{{Op: "hmac_sha256", Arg1: "secret"}})
	if skip || len(hmacGot) != 64 {
		t.Fatalf("expected 64-hex hmac_sha256, got %q skip=%v", hmacGot, skip)
	}

	iterGot := (PayloadSpec{
		Iterator: &CustomIteratorSpec{
			Separator: ":",
			Sets:      [][]string{{"admin", "user"}, {"1", "2"}},
		},
	}).Generate()
	if !slices.Equal(iterGot, []string{"admin:1", "admin:2", "user:1", "user:2"}) {
		t.Fatalf("iterator = %v", iterGot)
	}

	if u := (PayloadSpec{UsernameGen: &UsernameGenSpec{First: "Jane", Last: "Doe"}}).Generate(); len(u) < 5 || u[0] != "jane.doe" {
		t.Fatalf("username gen = %v", u)
	}
	if f := (PayloadSpec{FrobberSource: "ab"}).Generate(); !slices.Equal(f, []string{"bb", "ac"}) {
		t.Fatalf("frobber = %v", f)
	}

	nulls := (PayloadSpec{NullCount: 4}).Generate()
	if !slices.Equal(nulls, []string{"", "", "", ""}) {
		t.Fatalf("null payloads = %v", nulls)
	}

	blocks := (PayloadSpec{CharBlocks: &CharBlocksSpec{Char: "A", Start: 1, End: 5, Step: 2}}).Generate()
	if !slices.Equal(blocks, []string{"A", "AAA", "AAAAA"}) {
		t.Fatalf("char blocks = %v", blocks)
	}
}
