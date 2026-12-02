package check

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/boxwarden/agent/finding"
)

func TestDockerServiceHealth(t *testing.T) {
	container := dockerContainer{
		ID:     strings.Repeat("a", 64),
		Names:  []string{"/web.2"},
		Labels: map[string]string{"com.docker.swarm.service.name": "web"},
	}
	for _, tc := range []struct {
		name, inspect, id string
		severity          finding.Severity
		partial           bool
	}{
		{name: "unhealthy", inspect: `{"State":{"Status":"running","Health":{"Status":"unhealthy","Log":[{"Output":"private probe output"}]}}}`, id: "docker.unhealthy", severity: finding.Medium},
		{name: "restarting", inspect: `{"State":{"Status":"restarting","Running":true,"Health":{"Status":"unhealthy"}}}`, id: "docker.restarting", severity: finding.High},
		{name: "starting", inspect: `{"State":{"Status":"running","Health":{"Status":"starting"}}}`},
		{name: "unconfigured", inspect: `{"State":{"Status":"running","Health":null}}`},
		{name: "historical restarts", inspect: `{"State":{"Status":"running","Health":{"Status":"healthy"}},"RestartCount":7}`},
		{name: "paused", inspect: `{"State":{"Status":"paused","Running":true,"Health":{"Status":"unhealthy"}}}`},
		{name: "missing state", inspect: `{}`, partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			get := func(path string, out any) error {
				calls++
				switch path {
				case "/containers/json":
					*out.(*[]dockerContainer) = []dockerContainer{container}
					return nil
				case "/containers/" + container.ID + "/json":
					return json.Unmarshal([]byte(tc.inspect), out)
				default:
					t.Fatalf("unexpected Docker call %q", path)
					return nil
				}
			}
			fs, partial := dockerFindings(get, time.Time{})
			if calls != 2 || partial != tc.partial {
				t.Fatalf("Docker requests = %d, partial = %t, want 2 and partial = %t", calls, partial, tc.partial)
			}
			if tc.id == "" {
				if len(fs) != 0 {
					t.Errorf("unexpected findings: %v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].ID != tc.id || fs[0].Key != tc.id+"|"+container.ID || fs[0].Severity != tc.severity ||
				!strings.HasSuffix(fs[0].Title, ": web.2") || strings.Contains(fs[0].Detail+fs[0].Fix, "private probe output") {
				t.Fatalf("unexpected findings: %v", fs)
			}
		})
	}
}
