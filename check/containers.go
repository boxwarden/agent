package check

import (
	"slices"
	"strings"
	"time"

	"github.com/boxwarden/agent/finding"
)

// containerInspect keeps only security and health metadata from GET /containers/{id}/json.
type containerInspect struct {
	State struct {
		Status string
		Health struct{ Status string }
	}
	HostConfig struct {
		Privileged bool
		CapAdd     []string
	}
	Mounts []struct {
		Type   string
		Source string
		RW     bool
	}
}

// Host paths a container must not write: whoever controls them controls the host.
var hostPaths = []string{"/", "/etc", "/root", "/boot", "/usr", "/bin", "/sbin", "/lib", "/var/lib/docker", "/run", "/var/run", "/proc", "/sys"}

// Docker finds container risks.
func Docker() ([]finding.Finding, error) {
	fs, _ := DockerWithCoverage()
	return fs, nil
}

// DockerWithCoverage also reports an incomplete list or inspection.
func DockerWithCoverage() ([]finding.Finding, bool) {
	return dockerFindings(dockerGet, time.Now())
}

func dockerFindings(get func(string, any) error, now time.Time) ([]finding.Finding, bool) {
	var list []dockerContainer
	if get("/containers/json", &list) != nil || list == nil {
		return nil, true
	}
	var fs []finding.Finding
	partial := false
	seenLifecycle := make(map[string]bool)
	for _, c := range list {
		if alert, ok := postgresLifecycleFinding(c, now); ok && !seenLifecycle[alert.Key] {
			fs = append(fs, alert)
			seenLifecycle[alert.Key] = true
		}
		var in *containerInspect
		if get("/containers/"+c.ID+"/json", &in) != nil || in == nil {
			partial = true
			continue
		}
		partial = partial || in.State.Status == ""
		fs = append(fs, containerRisks(c, *in)...)
	}
	return fs, partial
}

func containerRisks(c dockerContainer, in containerInspect) []finding.Finding {
	name := containerName(c)
	svc := c.Labels["com.docker.compose.service"]
	// fix says where to change it: the compose service if there is one, else the `docker run` flags.
	fix := func(compose, run string) string {
		if svc != "" {
			return "In docker-compose.yml, service " + svc + ": " + compose + ", then: docker compose up -d"
		}
		return "Recreate container " + name + " " + run
	}
	var fs []finding.Finding
	add := func(id string, sev finding.Severity, title, detail, fix string) {
		fs = append(fs, dockerFinding(id, name, name, sev, title, detail, fix))
	}
	label := name
	if len(c.Names) > 0 {
		label = strings.TrimPrefix(c.Names[0], "/")
	}
	switch {
	case in.State.Status == "restarting":
		fs = append(fs, dockerFinding("restarting", c.ID, label, finding.High, "Container is restarting",
			"Docker reports that the container is restarting under its restart policy.",
			"Review the container's local startup logs and restart policy, and check why its process exited."))
	case in.State.Status == "running" && in.State.Health.Status == "unhealthy":
		fs = append(fs, dockerFinding("unhealthy", c.ID, label, finding.Medium, "Container healthcheck is failing",
			"Docker marked the running container unhealthy after the configured consecutive healthcheck failures.",
			"Review Docker's local healthcheck output and verify the probe and application dependencies."))
	}

	caps := slices.DeleteFunc(slices.Clone(in.HostConfig.CapAdd), func(c string) bool {
		c = strings.TrimPrefix(strings.ToUpper(c), "CAP_")
		return c != "ALL" && c != "SYS_ADMIN" && c != "SYS_MODULE"
	})
	switch {
	case in.HostConfig.Privileged:
		add("privileged", finding.High, "Container runs privileged",
			"A privileged container gets every device and capability of the host: a break-in into the app inside it is root on the server.",
			fix(`remove "privileged: true" (grant only what it needs with cap_add)`, "without --privileged"))
	case len(caps) > 0:
		add("capabilities", finding.High, "Container has host-level capabilities",
			"cap_add "+strings.Join(caps, ", ")+" lets a process inside mount host disks or load kernel modules: as good as privileged.",
			fix("remove "+strings.Join(caps, ", ")+" from cap_add", "without --cap-add "+strings.Join(caps, " --cap-add ")))
	}

	for _, m := range in.Mounts {
		src := m.Source
		if src != "/" {
			src = strings.TrimSuffix(src, "/")
		}
		switch {
		case m.Type != "bind":
		case src == "/var/run/docker.sock" || src == "/run/docker.sock":
			add("socket", finding.Medium, "Container can control Docker",
				"The Docker socket is mounted into it, and Docker access is root on the host: a break-in into this container is a break-in into the server. "+
					"Mounting it read-only doesn't help, the API still works. Portainer, Traefik and Watchtower need it; most apps don't.",
				fix("remove the "+src+" volume, or mount a socket proxy (tecnativa/docker-socket-proxy) that allows only the calls it needs",
					"without -v "+src))
		case m.RW && slices.Contains(hostPaths, src):
			add("host-mount", finding.High, "Container can write the host's "+src,
				"Writing "+src+" from inside a container is enough to plant a cron job, a systemd unit or an SSH key on the host.",
				fix("mount "+src+" read-only (:ro) or not at all", "with -v "+src+":…:ro or without it"))
		}
	}
	return fs
}

func dockerFinding(id, key, label string, severity finding.Severity, title, detail, fix string) finding.Finding {
	id = "docker." + id
	return finding.Finding{ID: id, Severity: severity, Title: title + ": " + label, Detail: detail, Fix: fix, Key: id + "|" + key}
}
