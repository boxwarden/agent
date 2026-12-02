package check

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/boxwarden/agent/finding"
)

func TestPostgresImageSeries(t *testing.T) {
	for image, want := range map[string]string{
		"postgres:14":                                 "14",
		"library/postgres:9.6.24-alpine":              "9.6",
		"docker.io/postgres:13.21-bullseye":           "13",
		"docker.io/library/postgres:15.20-alpine3.24": "15",
	} {
		if got, _, ok := postgresImageSeries(image); !ok || got != want {
			t.Errorf("%q: series %q, want %q", image, got, want)
		}
	}
	for _, image := range []string{
		"postgres", "postgres:latest", "postgres:alpine", "postgres:14.999", "postgres:14.1.0", "postgres:14.01",
		"postgres:14-custom", "postgres:14-alpine3.99", "postgres:14-bookworm-alpine", "postgres:20", "postgres:9",
		"ghcr.io/library/postgres:14", "docker.io/vendor/postgres:14", "private.local:5000/postgres:14",
		"postgres@sha256:" + strings.Repeat("a", 64), "postgres:14@sha256:" + strings.Repeat("a", 64),
	} {
		if got, _, ok := postgresImageSeries(image); ok {
			t.Errorf("%q: unrecognized reference matched series %q", image, got)
		}
	}
}

func TestPostgresLifecycleDateBoundary(t *testing.T) {
	end := time.Date(2026, time.November, 12, 0, 0, 0, 0, time.UTC)
	db := dockerContainer{Image: "postgres:14.24", Names: []string{"/db"}}
	if a, ok := postgresLifecycleFinding(db, end.AddDate(0, 0, -91)); ok {
		t.Fatalf("early alert = %+v", a)
	}
	upcoming, ok := postgresLifecycleFinding(db, end.AddDate(0, 0, -90))
	if !ok || upcoming.Severity != finding.Medium || !strings.Contains(upcoming.Detail, "2026-11-12") {
		t.Fatalf("90-day alert = %+v", upcoming)
	}
	if atCutoff, ok := postgresLifecycleFinding(db, end.Add(12*time.Hour)); !ok || atCutoff.Severity != finding.Medium {
		t.Fatalf("final-release day alert = %+v", atCutoff)
	}
	db.Image = "postgres:14.25"
	expired, ok := postgresLifecycleFinding(db, end.AddDate(0, 0, 1))
	if !ok || expired.Severity != finding.High || expired.Key != upcoming.Key || !strings.Contains(expired.Fix, "Confirm the running PostgreSQL version") {
		t.Fatalf("expired series alert = %+v", expired)
	}
	db.Image = "postgres:15"
	if a, ok := postgresLifecycleFinding(db, end.AddDate(0, 0, 1)); ok {
		t.Fatalf("supported series alert = %+v", a)
	}
}

func TestDockerLifecycleWithIncompleteCoverage(t *testing.T) {
	now := time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC)
	id := strings.Repeat("a", 64)
	get := func(path string, out any) error {
		switch path {
		case "/containers/json":
			*out.(*[]dockerContainer) = []dockerContainer{{ID: id, Image: "postgres:14", Names: []string{"/db"}}}
			return nil
		case "/containers/" + id + "/json":
			return errors.New("inspection unavailable")
		default:
			t.Fatalf("unexpected Docker call %q", path)
			return nil
		}
	}
	if fs, partial := dockerFindings(get, now); len(fs) != 1 || !partial || fs[0].ID != "docker.postgres-support" {
		t.Fatalf("valid list with failed inspection = (%v, %t)", fs, partial)
	}
	for name, tc := range map[string]struct {
		list    []dockerContainer
		err     error
		partial bool
	}{
		"unreachable": {err: errors.New("Docker unavailable"), partial: true},
		"null":        {partial: true},
		"empty":       {list: []dockerContainer{}},
	} {
		get := func(path string, out any) error {
			if path != "/containers/json" {
				t.Fatalf("unexpected Docker call %q", path)
			}
			*out.(*[]dockerContainer) = tc.list
			return tc.err
		}
		if fs, partial := dockerFindings(get, now); len(fs) != 0 || partial != tc.partial {
			t.Errorf("Docker list %s = (%v, %t), want partial %t", name, fs, partial, tc.partial)
		}
	}
}
