package check

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/boxwarden/agent/finding"
)

// noAuth probes ask a service a harmless read-only question and report whether it answered without
// credentials. Swapped in tests so they don't depend on local databases.
var noAuth = map[string]func(context.Context, string) bool{
	"redis":         redisNoAuth,
	"postgres":      postgresTrust,
	"memcached":     memcachedOpen,
	"elasticsearch": func(ctx context.Context, addr string) bool { return httpOpen(ctx, addr, "/") },
	"couchdb":       func(ctx context.Context, addr string) bool { return httpOpen(ctx, addr, "/_all_dbs") },
}

var noAuthWhy = map[string]string{
	"redis":         "Redis can also be made to write files: a common way to plant SSH keys and miners.",
	"postgres":      "pg_hba.conf trusts remote connections, and superusers can run shell commands (COPY ... PROGRAM).",
	"elasticsearch": "Bots wipe open clusters and leave a ransom note.",
	"couchdb":       "Bots wipe open databases and leave a ransom note.",
}

// Exposed reports risky services and admin panels listening on public addresses.
// It can't see the firewall, so wording stays "reachable unless blocked"; the external scan confirms.
func Exposed() ([]finding.Finding, error) {
	return ExposedIn(Inventory(true)), nil
}

// ExposedIn is Exposed for an inventory the caller already has, so ports are probed once per scan.
func ExposedIn(ports []Port) []finding.Finding {
	findings, _ := ExposedInWithCoverage(ports)
	return findings
}

const (
	maxNoAuthProbes   = 32
	noAuthConcurrency = 8
	noAuthTimeout     = 10 * time.Second
)

// ExposedInWithCoverage returns findings and whether the no-auth probe budget left coverage incomplete.
func ExposedInWithCoverage(ports []Port) ([]finding.Finding, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), noAuthTimeout)
	defer cancel()
	return exposed(ctx, ports, ufwEnabled("/"))
}

func exposed(ctx context.Context, ports []Port, ufw bool) ([]finding.Finding, bool) {
	// 0.0.0.0:6379 and [::]:6379 are one service: group by port.
	byPort := map[int][]Port{}
	for _, p := range ports {
		if _, _, _, risky := classify(p); risky {
			byPort[p.Port] = append(byPort[p.Port], p)
		}
	}
	if len(byPort) == 0 {
		return nil, false
	}

	var wg sync.WaitGroup
	var incomplete atomic.Bool
	slots := make(chan struct{}, noAuthConcurrency)
	started := 0
	fs := make([]finding.Finding, len(byPort))
	// shortcut: prioritize lower ports, rotate coverage if the budget is routinely exhausted.
	for i, port := range slices.Sorted(maps.Keys(byPort)) {
		ps := byPort[port]
		p := ps[0]
		id, name, sev, _ := classify(p)
		var addrs []string
		for _, q := range ps {
			addrs = append(addrs, q.Addr)
		}
		hp := strconv.Itoa(port)
		f := finding.Finding{
			ID: "exposed." + id, Severity: sev,
			Title:  name + " is exposed on port " + hp,
			Detail: "Listening on " + strings.Join(addrs, ", ") + " (" + p.Owner() + "). Reachable from the internet unless a firewall blocks it.",
			Fix:    "Bind it to 127.0.0.1 in its config, or block port " + hp + " in your provider's cloud firewall",
		}
		if ufw {
			f.Fix = "Bind it to 127.0.0.1 in its config, or block it: sudo ufw deny " + hp
		}
		if id == "admin-panel" {
			f.Fix = "Put it behind your reverse proxy with authentication, or don't publish it and use an SSH tunnel: ssh -L " + hp + ":localhost:" + hp + " root@your-server"
		}
		switch p.Published {
		case "docker":
			mapping := hp + ":" + strconv.Itoa(p.ServicePort)
			f.Detail = "Published by Docker (" + strings.TrimPrefix(p.Owner(), "docker ") + ") on " + strings.Join(addrs, ", ") + ". Docker writes its own iptables rules, so ufw does NOT block this port."
			f.Fix = `In docker-compose.yml publish as "127.0.0.1:` + mapping + `" instead of "` + mapping + `", then: docker compose up -d`
		case "swarm":
			f.Detail = "Published by Swarm service " + p.Container + " on " + strings.Join(addrs, ", ") + ". Swarm's ingress writes its own iptables rules, so ufw does NOT block this port."
			f.Fix = "Remove `ports:` from service " + p.Container + " and reach it over the overlay network or through your reverse proxy; or filter it in the DOCKER-USER iptables chain."
		}
		if p.Published != "" && ufw {
			f.Detail += " ufw is enabled, which makes this look protected when it isn't."
		}
		fs[i] = f
		probe := noAuth[id]
		if probe == nil {
			continue
		}
		if started >= maxNoAuthProbes || ctx.Err() != nil {
			incomplete.Store(true)
			continue
		}
		select {
		case slots <- struct{}{}:
			started++
			wg.Go(func() {
				defer func() { <-slots }()
				if probe(ctx, dialAddr(p.Addr)) {
					fs[i].Severity = finding.Critical
					fs[i].Title += " with no password"
					fs[i].Detail += " It answered without credentials: anyone on the internet can read and change the data. " + noAuthWhy[id]
				} else if ctx.Err() != nil {
					incomplete.Store(true)
				}
			})
		case <-ctx.Done():
			incomplete.Store(true)
		}
	}
	wg.Wait()
	sort.Slice(fs, func(i, j int) bool { return fs[i].Title < fs[j].Title })
	return fs, incomplete.Load()
}

func ufwEnabled(root string) bool {
	for line := range strings.SplitSeq(readFile(root, "etc/ufw/ufw.conf"), "\n") {
		if strings.TrimSpace(line) == "ENABLED=yes" {
			return true
		}
	}
	return false
}

// dialAddr turns a wildcard listen address into one we can connect to locally.
func dialAddr(addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	switch host {
	case "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

func dialNoAuth(ctx context.Context, addr string) (net.Conn, func(), error) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	return conn, func() {
		stop()
		conn.Close()
	}, nil
}

// redisNoAuth sends PING (read-only) and reports whether Redis answered without a password.
func redisNoAuth(ctx context.Context, addr string) bool {
	conn, closeConn, err := dialNoAuth(ctx, addr)
	if err != nil {
		return false
	}
	defer closeConn()
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false
	}
	line, _ := bufio.NewReader(io.LimitReader(conn, 64)).ReadString('\n') // a fake Redis could stream forever
	return strings.HasPrefix(line, "+PONG")
}

// postgresTrust sends a startup packet as "postgres" with no password: AuthenticationOk means trust auth.
func postgresTrust(ctx context.Context, addr string) bool {
	conn, closeConn, err := dialNoAuth(ctx, addr)
	if err != nil {
		return false
	}
	defer closeConn()
	params := "user\x00postgres\x00database\x00postgres\x00\x00"
	msg := binary.BigEndian.AppendUint32(nil, uint32(8+len(params)))
	msg = binary.BigEndian.AppendUint32(msg, 196608) // protocol 3.0
	if _, err := conn.Write(append(msg, params...)); err != nil {
		return false
	}
	var resp [9]byte // 'R', length, auth code
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[0] != 'R' {
		return false
	}
	conn.Write([]byte{'X', 0, 0, 0, 4}) // Terminate
	return binary.BigEndian.Uint32(resp[5:]) == 0
}

func memcachedOpen(ctx context.Context, addr string) bool {
	conn, closeConn, err := dialNoAuth(ctx, addr)
	if err != nil {
		return false
	}
	defer closeConn()
	if _, err := conn.Write([]byte("version\r\n")); err != nil {
		return false
	}
	line, _ := bufio.NewReader(io.LimitReader(conn, 64)).ReadString('\n')
	return strings.HasPrefix(line, "VERSION ")
}

// httpOpen: a GET answered 200 without credentials, over http or https.
func httpOpen(ctx context.Context, addr, path string) bool {
	c := http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // our own host
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer c.CloseIdleConnections()
	for _, scheme := range []string{"http://", "https://"} {
		if ctx.Err() != nil {
			return false
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+addr+path, nil)
		if err != nil {
			continue
		}
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
	}
	return false
}
