package check

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/boxwarden/agent/finding"
)

type postgresSupport struct {
	finalRelease   time.Time
	lastKnownMinor int
}

// shortcut: offline snapshot of https://www.postgresql.org/support/versioning/ as of 2026-12-02;
// refresh this table when a series, minor release or final-release date changes.
var postgresSupportBySeries = map[string]postgresSupport{
	"9.4": {time.Date(2020, time.February, 13, 0, 0, 0, 0, time.UTC), 26},
	"9.5": {time.Date(2021, time.February, 11, 0, 0, 0, 0, time.UTC), 25},
	"9.6": {time.Date(2021, time.November, 11, 0, 0, 0, 0, time.UTC), 24},
	"10":  {time.Date(2022, time.November, 10, 0, 0, 0, 0, time.UTC), 23},
	"11":  {time.Date(2023, time.November, 9, 0, 0, 0, 0, time.UTC), 22},
	"12":  {time.Date(2024, time.November, 21, 0, 0, 0, 0, time.UTC), 22},
	"13":  {time.Date(2025, time.November, 13, 0, 0, 0, 0, time.UTC), 23},
	"14":  {time.Date(2026, time.November, 12, 0, 0, 0, 0, time.UTC), 25},
	"15":  {time.Date(2027, time.November, 11, 0, 0, 0, 0, time.UTC), 20},
	"16":  {time.Date(2028, time.November, 9, 0, 0, 0, 0, time.UTC), 16},
	"17":  {time.Date(2029, time.November, 8, 0, 0, 0, 0, time.UTC), 12},
	"18":  {time.Date(2030, time.November, 14, 0, 0, 0, 0, time.UTC), 7},
	"19":  {time.Date(2031, time.November, 19, 0, 0, 0, 0, time.UTC), 0},
}

func postgresImageSeries(image string) (string, postgresSupport, bool) {
	repository, tag, tagged := strings.Cut(image, ":")
	if !tagged || len(tag) > 128 || strings.Contains(tag, "@") {
		return "", postgresSupport{}, false
	}
	switch repository {
	case "postgres", "library/postgres", "docker.io/postgres", "docker.io/library/postgres":
	default:
		return "", postgresSupport{}, false
	}
	version, variant, hasVariant := strings.Cut(tag, "-")
	if hasVariant && !postgresImageVariant(variant) {
		return "", postgresSupport{}, false
	}
	numbers := strings.Split(version, ".")
	series := numbers[0]
	if series == "9" && len(numbers) >= 2 {
		series += "." + numbers[1]
		numbers = numbers[1:]
	}
	support, known := postgresSupportBySeries[series]
	if !known || len(numbers) > 2 {
		return "", postgresSupport{}, false
	}
	if len(numbers) == 2 {
		minor, err := strconv.Atoi(numbers[1])
		if err != nil || minor < 0 || minor > support.lastKnownMinor || strconv.Itoa(minor) != numbers[1] {
			return "", postgresSupport{}, false
		}
	}
	return series, support, true
}

// The official image uses numbered releases and Debian or Alpine variants.
func postgresImageVariant(variant string) bool {
	switch variant {
	case "trixie", "bookworm", "bullseye", "buster", "stretch", "jessie", "alpine":
		return true
	}
	minor, ok := strings.CutPrefix(variant, "alpine3.")
	version, err := strconv.Atoi(minor)
	return ok && err == nil && version >= 4 && version <= 24 && strconv.Itoa(version) == minor
}

func postgresLifecycleFinding(container dockerContainer, now time.Time) (finding.Finding, bool) {
	series, support, recognized := postgresImageSeries(container.Image)
	if !recognized {
		return finding.Finding{}, false
	}
	today := now.UTC().Truncate(24 * time.Hour)
	if today.AddDate(0, 0, 90).Before(support.finalRelease) {
		return finding.Finding{}, false
	}
	name := containerName(container)
	alert := finding.Finding{
		ID:       "docker.postgres-support",
		Key:      "docker.postgres-support|" + name + "|" + series,
		Severity: finding.Medium,
		Title:    "Docker image tag points to PostgreSQL nearing end of support: " + name,
		Detail:   fmt.Sprintf("The tag %q points to PostgreSQL %s. The project lists %s as the final release date for this series.", container.Image, series, support.finalRelease.Format(time.DateOnly)),
		Fix:      "Confirm the running PostgreSQL version. Back up the database, test a restore and plan a supported major upgrade using the PostgreSQL upgrade guide.",
	}
	if today.After(support.finalRelease) {
		alert.Severity = finding.High
		alert.Title = "Docker image tag points to unsupported PostgreSQL: " + name
	}
	return alert, true
}
