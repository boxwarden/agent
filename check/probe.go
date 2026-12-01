package check

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

// fingerprint identifies the service behind addr with harmless probes on our own host:
// read a greeting banner, else one HTTPS then one HTTP GET /. Nothing is sent that changes state.
// Only fixed labels and numeric HTTP statuses go into the port report.
func fingerprint(ctx context.Context, addr string) string {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return incompletePortProbe
		}
		return ""
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	stop()
	conn.Close()
	if n > 0 {
		return banner(buf[:n])
	}
	if s := httpProbe(ctx, "https://"+addr); s != "" {
		return "https " + s
	}
	if s := httpProbe(ctx, "http://"+addr); s != "" {
		return "http " + s
	}
	if ctx.Err() != nil {
		return incompletePortProbe
	}
	return "unknown (no banner, not HTTP)"
}

func banner(b []byte) string {
	if len(b) > 5 && b[4] == 10 { // MySQL handshake: 3-byte length, seq id, protocol version 10
		return "mysql"
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSpace(line)
	for _, r := range line {
		if r < 0x20 || r > 0x7e {
			return "binary protocol"
		}
	}
	switch {
	case strings.HasPrefix(line, "SSH-"):
		return "ssh"
	case strings.HasPrefix(line, "220"):
		return "smtp/ftp"
	}
	return "banner"
}

func httpProbe(ctx context.Context, url string) string {
	if ctx.Err() != nil {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	c := http.Client{
		Timeout: 3 * time.Second,
		// We only identify the service on our own host, we don't trust it: self-signed certs are expected.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer c.CloseIdleConnections()
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if ctx.Err() != nil {
		return ""
	}

	s := strconv.Itoa(resp.StatusCode)
	if m := titleRe.FindSubmatch(body); m != nil {
		if label := adminTitle(strings.Join(strings.Fields(string(m[1])), " ")); label != "" {
			s += " " + label
		}
	}
	return s
}
