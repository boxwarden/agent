package check

import (
	"bufio"
	"context"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/boxwarden/agent/finding"
)

func TestExposed(t *testing.T) {
	ports := []Port{
		{Addr: "0.0.0.0:6379", Port: 6379, Public: true, ServicePort: 6379, Process: "redis-server", Unit: "redis-server.service"},
		{Addr: "[::]:6379", Port: 6379, Public: true, ServicePort: 6379},
		{Addr: "0.0.0.0:55432", Port: 55432, Public: true, ServicePort: 5432, Published: "docker", Container: "app-db-1", Image: "postgres:16"},
		{Addr: "[::]:9443", Port: 9443, Public: true, ServicePort: 9443, Published: "swarm", Container: "portainer_portainer", Service: "https 200 portainer"},
		{Addr: "127.0.0.1:3306", Port: 3306, Public: false, ServicePort: 3306},                                          // local only
		{Addr: "0.0.0.0:443", Port: 443, Public: true, ServicePort: 443, Image: "traefik:v3", Service: "https 404"},     // proxy, not a panel
		{Addr: "0.0.0.0:2377", Port: 2377, Public: true, ServicePort: 2377, Process: "dockerd", Unit: "docker.service"}, // swarm manager
	}
	saved := maps.Clone(noAuth)
	defer func() { noAuth = saved }()
	for id := range noAuth {
		noAuth[id] = func(context.Context, string) bool { return false }
	}
	noAuth["redis"] = func(_ context.Context, addr string) bool { return addr == "127.0.0.1:6379" }

	findings, incomplete := exposed(t.Context(), ports, true)
	if incomplete {
		t.Fatal("expected complete coverage")
	}
	got := map[string]finding.Finding{}
	for _, f := range findings {
		got[f.ID] = f
	}
	if len(got) != 4 {
		t.Fatalf("want redis, postgres, portainer, swarm manager; got %v", got)
	}
	if r := got["exposed.redis"]; r.Severity != finding.Critical || !strings.Contains(r.Detail, "0.0.0.0:6379, [::]:6379 (redis-server (redis-server.service))") {
		t.Errorf("redis: %+v", r)
	}
	if p := got["exposed.postgres"]; p.Title != "PostgreSQL is exposed on port 55432" || !strings.Contains(p.Detail, "ufw does NOT block") ||
		!strings.Contains(p.Detail, "ufw is enabled") || !strings.Contains(p.Fix, `"127.0.0.1:55432:5432"`) {
		t.Errorf("postgres: %+v", p)
	}
	if a := got["exposed.admin-panel"]; a.Title != "Portainer admin panel is exposed on port 9443" || a.Severity != finding.High ||
		!strings.Contains(a.Detail, "Swarm service portainer_portainer") || !strings.Contains(a.Fix, "Remove `ports:`") {
		t.Errorf("portainer: %+v", a)
	}
	if s := got["exposed.swarm-manager"]; s.Severity != finding.Medium {
		t.Errorf("swarm manager: %+v", s)
	}
}

func TestExposedNoAuthLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first = 20000
		ports := make([]Port, maxNoAuthProbes+1)
		for i := range ports {
			port := first + i
			ports[i] = Port{Addr: "0.0.0.0:" + strconv.Itoa(port), Port: port, Public: true, ServicePort: 6379}
		}

		started := make(chan struct{}, len(ports))
		release := make(chan struct{})
		probe := noAuth["redis"]
		noAuth["redis"] = func(context.Context, string) bool {
			started <- struct{}{}
			<-release
			return true
		}
		t.Cleanup(func() { noAuth["redis"] = probe })
		var findings []finding.Finding
		var incomplete bool
		done := make(chan struct{})
		go func() {
			findings, incomplete = exposed(t.Context(), ports, false)
			close(done)
		}()
		synctest.Wait()
		if len(started) != noAuthConcurrency {
			t.Errorf("got %d simultaneous probes, want %d", len(started), noAuthConcurrency)
		}
		close(release)
		<-done
		if !incomplete || len(started) != maxNoAuthProbes || len(findings) != len(ports) {
			t.Fatalf("got %d attempts, %d findings, incomplete=%v", len(started), len(findings), incomplete)
		}
		for i, f := range findings {
			want := finding.Critical
			if i == maxNoAuthProbes {
				want = finding.High
			}
			if f.Severity != want {
				t.Errorf("%q is %s, want %s", f.Title, f.Severity, want)
			}
		}
	})
}

func TestExposedNoAuthCancelsTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	started, closed := make(chan struct{}), make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		if line, _ := r.ReadString('\n'); line == "PING\r\n" {
			close(started)
			r.ReadByte()
			close(closed)
		}
	}()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addr := ln.Addr().(*net.TCPAddr)
	ports := []Port{{Addr: addr.String(), Port: addr.Port, Public: true, ServicePort: 6379}}
	report := make(chan []finding.Finding, 1)
	go func() {
		findings, incomplete := exposed(ctx, ports, false)
		if incomplete {
			report <- findings
			return
		}
		report <- nil
	}()
	select {
	case <-started:
		cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("TCP probe did not start")
	}
	select {
	case findings := <-report:
		if len(findings) != 1 || findings[0].Severity != finding.High {
			t.Fatalf("expected an incomplete check with the static Redis finding, got %v", findings)
		}
	case <-time.After(time.Second):
		t.Fatal("TCP probe did not exit on cancellation")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("canceled TCP probe left its connection open")
	}
}

func TestNoAuthHTTPCancellation(t *testing.T) {
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe := make(chan bool, 1)
	go func() { probe <- httpOpen(ctx, server.Listener.Addr().String(), "/") }()
	select {
	case <-started:
		cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP probe did not start")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("HTTP request did not exit on cancellation")
	}
	select {
	case open := <-probe:
		if open {
			t.Fatal("canceled HTTP probe marked the service open")
		}
	case <-time.After(time.Second):
		t.Fatal("HTTP probe did not exit on cancellation")
	}
}

func TestRedisNoAuth(t *testing.T) {
	for reply, want := range map[string]bool{"+PONG\r\n": true, "-NOAUTH Authentication required.\r\n": false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadString('\n')
			c.Write([]byte(reply))
			c.Close()
		}()
		if got := redisNoAuth(t.Context(), ln.Addr().String()); got != want {
			t.Errorf("reply %q: got %v, want %v", reply, got, want)
		}
		ln.Close()
	}
	if redisNoAuth(t.Context(), "127.0.0.1:1") {
		t.Error("closed port must not count as open redis")
	}
}

func TestClassifyByImage(t *testing.T) {
	for image, want := range map[string]string{
		"confluentinc/cp-kafka:latest":                             "high: Kafka",
		"provectuslabs/kafka-ui:latest":                            "high: Kafka UI admin panel",
		"docker.io/library/redis:7-alpine@sha256:abc":              "high: Redis",
		"prometheuscommunity/postgres-exporter:v0.15":              "",
		"traefik:v3.6.7":                                           "",
		"10e07c83.registry.twcstorage.ru/backend:v2.0.0@sha256:9d": "",
	} {
		p := Port{Public: true, ServicePort: 29092, Image: image}
		if got := p.Risk(); got != want {
			t.Errorf("%s: got %q, want %q", image, got, want)
		}
	}
}

// fakeServer answers every connection with reply after reading the client's first bytes.
func fakeServer(t *testing.T, reply []byte) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Read(make([]byte, 512))
			c.Write(reply)
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestNoAuthProbes(t *testing.T) {
	authOK := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
	scram := []byte{'R', 0, 0, 0, 23, 0, 0, 0, 10, 'S', 'C', 'R', 'A', 'M'}
	if !postgresTrust(t.Context(), fakeServer(t, authOK)) || postgresTrust(t.Context(), fakeServer(t, scram)) {
		t.Error("postgres: trust must be detected, SCRAM must not")
	}
	if !memcachedOpen(t.Context(), fakeServer(t, []byte("VERSION 1.6.21\r\n"))) || memcachedOpen(t.Context(), fakeServer(t, []byte("ERROR\r\n"))) {
		t.Error("memcached")
	}
	if redisNoAuth(t.Context(), fakeServer(t, []byte("-NOAUTH Authentication required.\r\n"))) || !redisNoAuth(t.Context(), fakeServer(t, []byte("+PONG\r\n"))) {
		t.Error("redis")
	}
}
