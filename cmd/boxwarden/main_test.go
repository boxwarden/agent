package main

import (
	"strings"
	"testing"
)

func TestReadEnrollToken(t *testing.T) {
	token, err := readEnrollToken(strings.NewReader("test_token\n"))
	if err != nil || token != "test_token" {
		t.Fatalf("expected the stdin token, got error %v", err)
	}
	for _, input := range []string{" \n", strings.Repeat("a", 4097)} {
		if token, err := readEnrollToken(strings.NewReader(input)); err == nil || token != "" {
			t.Fatal("expected blank or oversized input to be rejected")
		}
	}
}
