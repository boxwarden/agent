package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/boxwarden/agent/finding"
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

func TestOversizedInventoryKeepsLegacyReport(t *testing.T) {
	capturedAt := time.Now().UTC()
	item := strings.Repeat("a", 256)
	report := finding.Report{
		Inventory:           map[string][]finding.InventoryItem{"users": {{ID: item, Label: item}}},
		InventoryCapturedAt: capturedAt,
	}
	if dropOversizedInventory(&report) {
		t.Fatal("an ordinary inventory must be included")
	}
	const limit = 2 << 20
	report.Findings = []finding.Finding{{ID: "test", Detail: strings.Repeat("a", limit-256)}}
	if !dropOversizedInventory(&report) || report.Inventory != nil || !report.InventoryCapturedAt.IsZero() {
		t.Fatal("a report exceeding the size limit must omit inventory and its timestamp")
	}
	body, err := json.Marshal(report)
	if err != nil || len(body) > limit || len(report.Findings) != 1 {
		t.Fatalf("legacy report: size = %d, error = %v", len(body), err)
	}
}
