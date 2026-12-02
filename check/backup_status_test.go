package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/boxwarden/agent/finding"
)

func TestBackupStatus(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	if fs, configured, partial := backupStatus(root, now); len(fs) != 0 || configured || partial {
		t.Fatalf("missing status = (%v, %t, %t), want unconfigured", fs, configured, partial)
	}
	write(t, root, backupStatusPath, `{
		"version":1,
		"repositories":[
			{"label":"db", "last_failure_at":"2026-12-02T03:00:00Z"},
			{"label":"web", "last_success_at":"2026-11-30T23:59:59Z", "last_restore_test_at":"2026-11-24T11:59:59Z"},
			{"label":"files", "last_success_at":"2026-12-01T00:00:00Z", "last_failure_at":"2026-11-30T20:00:00Z", "last_restore_test_at":"2026-11-24T12:00:00Z"}
		]
	}`)
	fs, configured, partial := backupStatus(root, now)
	if len(fs) != 3 || !configured || partial {
		t.Fatalf("valid status = (%v, %t, %t), want three findings", fs, configured, partial)
	}
	if fs[0].Key != "backup.snapshot|db" || fs[0].Severity != finding.High || !strings.Contains(fs[0].Title, "failed") ||
		fs[1].Key != "backup.snapshot|web" || fs[1].Severity != finding.High || !strings.Contains(fs[1].Title, "overdue") ||
		fs[2].Key != "backup.restore-test|web" || fs[2].Severity != finding.Medium {
		t.Fatalf("unexpected backup findings: %v", fs)
	}

	write(t, root, backupStatusPath, `{"version":1,"repositories":[{"label":"db","last_success_at":"2026-12-02T05:00:00Z","last_failure_at":"2026-12-02T03:00:00Z"}]}`)
	if fs, configured, partial := backupStatus(root, now); len(fs) != 0 || !configured || partial {
		t.Fatalf("recovered status = (%v, %t, %t)", fs, configured, partial)
	}
	write(t, root, backupStatusPath, `{"version":1,"repositories":[]}`)
	if fs, configured, partial := backupStatus(root, now); len(fs) != 0 || !configured || partial {
		t.Fatalf("explicit opt-out = (%v, %t, %t), want completed empty check", fs, configured, partial)
	}
	for _, text := range []string{
		`{"version":1,"repositories":null}`,
		`{"version":1,"repositories":[]} {}`,
		`{"version":1,"repositories":[{"label":"db"}]}`,
		`{"version":1,"repositories":[{"label":"db","last_failure_at":"2026-12-02T12:06:00Z"}]}`,
		`{"version":1,"repositories":[{"label":"s3:https://private/example","last_failure_at":"2026-12-02T03:00:00Z"}]}`,
		`{"version":1,"repositories":[{"label":"db","last_failure_at":"2026-12-02T03:00:00Z","secret":"private data"}]}`,
		`{"version":1,"repositories":[{"label":"db","last_failure_at":"2026-12-02T03:00:00Z"},{"label":"db","last_failure_at":"2026-12-02T04:00:00Z"}]}`,
		strings.Repeat(" ", 16<<10) + `{"version":1,"repositories":[]}`,
	} {
		write(t, root, backupStatusPath, text)
		if fs, configured, partial := backupStatus(root, now); len(fs) != 0 || !configured || !partial {
			t.Fatalf("invalid status = (%v, %t, %t), want partial", fs, configured, partial)
		}
	}
	path := filepath.Join(root, backupStatusPath)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if fs, configured, partial := backupStatus(root, now); len(fs) != 0 || !configured || !partial {
		t.Fatalf("non-regular status file = (%v, %t, %t), want partial", fs, configured, partial)
	}
}
