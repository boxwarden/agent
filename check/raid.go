package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/boxwarden/agent/finding"
)

// RAID reads health for Linux md software RAID arrays. The bool marks incomplete coverage.
func RAID() ([]finding.Finding, bool) { return raid("/") }

func raid(root string) ([]finding.Finding, bool) {
	const block = "sys/block"
	devices, err := os.ReadDir(filepath.Join(root, block))
	if err != nil {
		return nil, true
	}
	const maxArrays = 128
	var findings []finding.Finding
	partial, scanned := false, 0
	for _, device := range devices {
		name := device.Name()
		if !strings.HasPrefix(name, "md") {
			continue
		}
		if scanned == maxArrays {
			return findings, true
		}
		scanned++
		problem, known := raidHealth(root, filepath.Join(block, name, "md"), name)
		partial = partial || !known
		if problem != nil {
			findings = append(findings, *problem)
		}
	}
	return findings, partial
}

func raidHealth(root, path, name string) (*finding.Finding, bool) {
	read := func(attribute string) (string, bool) {
		value, truncated, err := readFileStatus(root, filepath.Join(path, attribute), 64)
		return strings.TrimSpace(value), err == nil && !truncated
	}
	state, ok := read("array_state")
	if !ok {
		return nil, false
	}
	problem := finding.Finding{
		ID:  "raid.health",
		Key: "raid.health|" + name,
		Fix: "Check /proc/mdstat and the kernel log to identify the affected members. Verify your backup before replacing any device.",
	}
	switch state {
	case "clear":
		return nil, true // no configured array
	case "broken":
		problem.Severity = finding.Critical
		problem.Title = "Software RAID array has failed: " + name
		problem.Detail = "The kernel marks the array as broken. The storage may be inaccessible."
		return &problem, true
	case "active", "active-idle", "clean", "read-auto", "readonly", "write-pending":
	default:
		return nil, false
	}
	level, ok := read("level")
	if !ok {
		return nil, false
	}
	switch level {
	case "raid0", "linear", "multipath", "faulty":
		return nil, true // only redundant md levels expose the counter
	case "raid1", "raid4", "raid5", "raid6", "raid10":
		value, ok := read("degraded")
		missing, err := strconv.ParseUint(value, 10, 32)
		if !ok || err != nil {
			return nil, false
		}
		if missing == 0 {
			return nil, true
		}
		problem.Severity = finding.High
		problem.Title = "Software RAID array is degraded: " + name
		problem.Detail = fmt.Sprintf("The kernel counts %d missing or failed members. Redundancy is reduced.", missing)
		return &problem, true
	default:
		return nil, false
	}
}
