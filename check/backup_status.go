package check

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/boxwarden/agent/finding"
)

const backupStatusPath = "etc/boxwarden/backup-status.json"

var backupLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

type backupRepository struct {
	Label             string    `json:"label"`
	LastSuccessAt     time.Time `json:"last_success_at"`
	LastFailureAt     time.Time `json:"last_failure_at"`
	LastRestoreTestAt time.Time `json:"last_restore_test_at"`
}

// BackupStatus reads opt-in metadata reported by the host's backup job.
func BackupStatus() (findings []finding.Finding, configured, partial bool) {
	return backupStatus("/", time.Now())
}

func backupStatus(root string, now time.Time) (findings []finding.Finding, configured, partial bool) {
	text, truncated, err := readFileStatus(root, backupStatusPath, 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, false
	}
	if err != nil || truncated {
		return nil, true, true
	}
	var status struct {
		Version      int                `json:"version"`
		Repositories []backupRepository `json:"repositories"`
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&status) != nil || status.Version != 1 || status.Repositories == nil || len(status.Repositories) > 16 ||
		!errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF) {
		return nil, true, true
	}
	seen := make(map[string]bool, len(status.Repositories))
	futureCutoff := now.Add(5 * time.Minute)
	for _, repo := range status.Repositories {
		if !backupLabel.MatchString(repo.Label) || seen[repo.Label] ||
			repo.LastSuccessAt.IsZero() && repo.LastFailureAt.IsZero() ||
			repo.LastSuccessAt.After(futureCutoff) || repo.LastFailureAt.After(futureCutoff) || repo.LastRestoreTestAt.After(futureCutoff) {
			return nil, true, true
		}
		seen[repo.Label] = true
		findings = append(findings, backupFindings(repo, now)...)
	}
	return findings, true, false
}

func backupFindings(repo backupRepository, now time.Time) []finding.Finding {
	var findings []finding.Finding
	const snapshotMaxAge = 36 * time.Hour
	title, detail := "", ""
	switch {
	case !repo.LastFailureAt.IsZero() && !repo.LastFailureAt.Before(repo.LastSuccessAt):
		title = "Latest backup failed: "
		detail = "The backup job recorded a failure at " + repo.LastFailureAt.UTC().Format(time.RFC3339) + "."
	case now.Sub(repo.LastSuccessAt) > snapshotMaxAge:
		title = "Backup snapshot is overdue: "
		detail = "The last recorded successful snapshot was at " + repo.LastSuccessAt.UTC().Format(time.RFC3339) + ", more than 36 hours ago."
	}
	if title != "" {
		findings = append(findings, finding.Finding{
			ID:       "backup.snapshot",
			Key:      "backup.snapshot|" + repo.Label,
			Severity: finding.High,
			Title:    title + repo.Label,
			Detail:   detail,
			Fix:      "Check the backup job and confirm that it creates a complete snapshot and updates the local Boxwarden backup status.",
		})
	}
	const restoreTestMaxAge = 8 * 24 * time.Hour
	if !repo.LastRestoreTestAt.IsZero() && now.Sub(repo.LastRestoreTestAt) > restoreTestMaxAge {
		findings = append(findings, finding.Finding{
			ID:       "backup.restore-test",
			Key:      "backup.restore-test|" + repo.Label,
			Severity: finding.Medium,
			Title:    "Backup restore test is overdue: " + repo.Label,
			Detail:   "The last recorded successful restore test was at " + repo.LastRestoreTestAt.UTC().Format(time.RFC3339) + ", more than 8 days ago.",
			Fix:      "Run the operator's restore test using a separate test location, verify the restored data and record its success in the status file.",
		})
	}
	return findings
}
