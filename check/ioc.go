package check

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/boxwarden/agent/finding"
	"golang.org/x/crypto/ssh"
)

// Snapshot is what "normal" looks like on a host: category -> item -> fingerprint.
// Names and hashes only, never file contents (ADR-0002).
type Snapshot map[string]map[string]string

const BaselinePath = "/var/lib/boxwarden/baseline.json"

const (
	IOCSSHKeysIncomplete = "ioc.ssh-keys-incomplete"
	maxSSHKeyFileBytes   = 256 << 10
	maxSSHKeysPerFile    = 64
	maxSSHKeysPerHost    = 256
)

// Files attackers use for persistence and privilege. /etc/systemd/system is walked separately.
var watchedGlobs = []string{
	"etc/sudoers", "etc/sudoers.d/*",
	"etc/crontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*", "etc/cron.weekly/*", "etc/cron.monthly/*",
	"var/spool/cron/crontabs/*",
	"etc/ld.so.preload", "etc/rc.local", "etc/profile.d/*",
}

// ponytail: SUID walk doesn't detect mount boundaries; this skip list keeps it sane on Docker hosts.
var suidSkip = map[string]bool{"/proc": true, "/sys": true, "/var/lib/docker": true, "/var/lib/containerd": true, "/snap": true}

var iocMeta = map[string]struct {
	sev  finding.Severity
	what string
}{
	"user":        {finding.High, "Login-capable user"},
	"ssh-key":     {finding.High, "SSH authorized key"},
	"sudo-member": {finding.High, "sudo/admin/docker group member"},
	"file":        {finding.High, "Cron/systemd/sudoers/preload file"},
	"suid":        {finding.High, "SUID binary"},
	"port":        {finding.Medium, "Listening port"},
}

const iocFix = "If you didn't make this change, assume compromise: isolate the server, rotate all keys and passwords, rebuild from a clean image. If you did: sudo boxwarden baseline"

// IOC compares the host against the saved baseline and adds live indicators that need no baseline.
func IOC() ([]finding.Finding, error) {
	return ioc("/", BaselinePath)
}

func ioc(root, baselinePath string) ([]finding.Finding, error) {
	snap, sshKeysIncomplete := CollectWithCoverage(root)
	fs := append(Live(root), suidUnusual(root, snap)...)
	if sshKeysIncomplete {
		fs = append(fs, finding.Finding{
			ID: IOCSSHKeysIncomplete, Severity: finding.Medium,
			Title:  "SSH authorized key coverage is incomplete",
			Detail: "The scan reads up to 256 KiB and tracks up to 64 distinct keys per authorized-keys file, with a limit of 256 keys per host.",
			Fix:    "Review the authorized_keys and authorized_keys2 files on this host.",
		})
	}
	base, err := LoadBaseline(baselinePath)
	if errors.Is(err, os.ErrNotExist) {
		return append(fs, finding.Finding{
			ID: "ioc.no-baseline", Severity: finding.Medium,
			Title: "No baseline yet: new users, keys, cron jobs and ports are not tracked",
			Fix:   "sudo boxwarden baseline   # then review its output",
		}), nil
	}
	if err != nil {
		return nil, err
	}
	return append(fs, Diff(base, snap)...), nil
}

func LoadBaseline(path string) (Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	return s, json.Unmarshal(b, &s)
}

func SaveBaseline(path string, s Snapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// Diff reports items added or changed since base. Removals are not alarming and are ignored.
func Diff(base, cur Snapshot) []finding.Finding {
	var fs []finding.Finding
	for cat, items := range cur {
		meta := iocMeta[cat]
		for k, v := range items {
			old, seen := base[cat][k]
			if seen && old == v {
				continue
			}
			sev, verb := meta.sev, "added"
			if seen {
				verb = "changed"
			}
			if cat == "user" && strings.HasPrefix(v, "uid=0 ") {
				sev = finding.Critical
			}
			detail := v
			if cat == "file" {
				detail = "" // a content hash means nothing to a human
			}
			fs = append(fs, finding.Finding{
				ID: "ioc." + cat, Severity: sev,
				Title:  meta.what + " " + verb + " since baseline: " + k,
				Detail: detail,
				Fix:    iocFix,
			})
		}
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].Title < fs[j].Title })
	return fs
}

// Collect snapshots the host under root ("/" in production, a temp dir in tests).
func Collect(root string) Snapshot {
	snap, _ := CollectWithCoverage(root)
	return snap
}

// CollectWithCoverage also reports incomplete SSH key coverage.
func CollectWithCoverage(root string) (Snapshot, bool) {
	s := Snapshot{"user": {}, "ssh-key": {}, "sudo-member": {}, "file": {}, "suid": {}, "port": {}}

	sshKeysIncomplete := collectSSHKeys(root, collectUsers(root, s["user"]), s["ssh-key"])
	collectSudoMembers(root, s["sudo-member"])

	for _, g := range watchedGlobs {
		matches, _ := filepath.Glob(filepath.Join(root, g))
		for _, p := range matches {
			hashInto(root, p, s["file"])
		}
	}
	// Enabling a unit adds a symlink under *.wants, so symlinks are recorded by target.
	filepath.WalkDir(filepath.Join(root, "etc/systemd/system"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || ownUnits[rel(root, p)] {
			return nil // the agent's own units are checked by content instead (ownUnitFindings)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, _ := os.Readlink(p)
			s["file"][rel(root, p)] = "-> " + target
		} else if d.Type().IsRegular() {
			hashInto(root, p, s["file"])
		}
		return nil
	})

	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && suidSkip[rel(root, p)] {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil && info.Mode()&fs.ModeSetuid != 0 {
				s["suid"][rel(root, p)] = ""
			}
		}
		return nil
	})

	socks := listening(root)
	skip := orchestratorPorts(root, socks)
	for _, sock := range socks {
		if !skip[sock.addr] {
			s["port"]["tcp "+sock.addr] = ""
		}
	}
	return s, sshKeysIncomplete
}

type socket struct{ addr, inode string }

// listening returns TCP sockets in LISTEN state. The inode links a socket to its process (see ports.go).
// ponytail: TCP only; add UDP when a check needs it.
func listening(root string) []socket {
	var socks []socket
	for _, proto := range []string{"tcp", "tcp6"} {
		parsed, _ := parseListening(readFile(root, "proc/net/"+proto))
		socks = append(socks, parsed...)
	}
	return socks
}

func parseListening(text string) ([]socket, bool) {
	var socks []socket
	header, valid := false, true
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case len(fields) >= 4 && fields[0] == "sl" && fields[1] == "local_address":
			header = true
		case len(fields) < 4:
			valid = false
		case fields[3] == "0A":
			s := socket{addr: procAddr(fields[1])}
			if s.addr == "" {
				valid = false
				continue
			}
			if len(fields) > 9 {
				s.inode = fields[9]
			}
			socks = append(socks, s)
		}
	}
	return socks, header && valid
}

// World-writable places nothing legit runs from. Homes aren't here: people run their own tools there.
var tempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/", "/run/lock/", "/var/lock/", "/dev/mqueue/"}

// Live finds indicators that are suspicious on their own, without a baseline.
func Live(root string) []finding.Finding {
	var fs []finding.Finding

	if strings.TrimSpace(readFile(root, "etc/ld.so.preload")) != "" {
		fs = append(fs, finding.Finding{
			ID: "ioc.ld-preload", Severity: finding.High,
			Title:  "/etc/ld.so.preload is not empty",
			Detail: "Every process loads these libraries — a classic rootkit technique. Legit uses are rare.",
			Fix:    "cat /etc/ld.so.preload  # if you didn't add it, assume compromise",
		})
	}

	pids := map[string][]string{} // exe -> pids
	entries, _ := os.ReadDir(filepath.Join(root, "proc"))
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		exe, err := os.Readlink(filepath.Join(root, "proc", e.Name(), "exe"))
		if err != nil {
			continue
		}
		pids[exe] = append(pids[exe], e.Name())
	}
	for exe, ps := range pids {
		f := finding.Finding{
			ID: "ioc.suspicious-process", Severity: finding.High,
			Fix: "cat /proc/" + ps[0] + "/cmdline | tr '\\0' ' '; ls -l /proc/" + ps[0] + "/cwd",
		}
		inTmp := false
		for _, d := range tempDirs {
			inTmp = inTmp || strings.HasPrefix(exe, d)
		}
		switch {
		case strings.HasPrefix(exe, "/tmp/go-build"), exe == "/usr/local/bin/boxwarden (deleted)":
			continue // `go run`; a scan still running on the agent binary an update just replaced
		case inTmp:
			f.Title = "Process running from a temp dir: " + exe
			f.Detail = "PIDs " + strings.Join(ps, ", ") + ". Miners and backdoors live in /tmp and /dev/shm."
		case strings.HasPrefix(exe, "/memfd:") && !strings.Contains(exe, "runc"):
			f.Title = "Process running from memory, with no file on disk: " + exe
			f.Detail = "PIDs " + strings.Join(ps, ", ") + ". Fileless malware runs this way to leave nothing to scan. runc does it too, which is excluded."
		case strings.HasSuffix(exe, " (deleted)"):
			f.Severity = finding.Low
			f.Title = "Process running from a deleted binary: " + exe
			f.Detail = "PIDs " + strings.Join(ps, ", ") + ". Usually an upgrade replaced it and the service needs a restart to run the fixed code; if no upgrade touched it, malware is hiding its file."
		default:
			continue
		}
		fs = append(fs, f)
	}
	fs = append(fs, processIndicators(root)...)
	fs = append(fs, poolConnections(root)...)
	fs = append(fs, ownUnitFindings(root)...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].Title < fs[j].Title })
	return fs
}

// suidUnusual: a root SUID binary where only users write is a planted root shell; no baseline needed.
func suidUnusual(root string, snap Snapshot) []finding.Finding {
	var fs []finding.Finding
	for p := range snap["suid"] {
		unusual := strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/var/www/") || strings.HasPrefix(p, "/srv/")
		for _, d := range tempDirs {
			unusual = unusual || strings.HasPrefix(p, d)
		}
		info, err := os.Lstat(filepath.Join(root, p))
		if !unusual || err != nil || ownerUID(info) != rootUID {
			continue
		}
		fs = append(fs, finding.Finding{
			ID: "ioc.suid-unusual", Severity: finding.Critical,
			Title:  "Root SUID binary in a user-writable place: " + p,
			Detail: "Anyone who runs it becomes root. Attackers leave these behind to get root back.",
			Fix:    "ls -l " + shQuote(p) + "; sudo rm " + shQuote(p) + "   # then assume compromise",
		})
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].Title < fs[j].Title })
	return fs
}

func collectUsers(root string, users map[string]string) (homes map[string]string) {
	homes, _ = parseUsers(readFile(root, "etc/passwd"), users)
	return homes
}

func parseUsers(text string, users map[string]string) (homes map[string]string, complete bool) {
	homes = map[string]string{}
	complete = true
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Split(line, ":")
		if line != "" && line[0] != '#' && line[0] != '+' && line[0] != '-' {
			if len(f) != 7 || f[0] == "" {
				complete = false
			} else if _, err := strconv.ParseUint(f[2], 10, 32); err != nil {
				complete = false
			}
		}
		if len(f) < 7 {
			continue
		}
		homes[f[0]] = f[5] // keys of nologin users still allow tunnels, so collect all homes
		if f[2] == "0" || !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false") {
			users[f[0]] = "uid=" + f[2] + " shell=" + f[6]
		}
	}
	return homes, complete && len(homes) != 0
}

func collectSudoMembers(root string, m map[string]string) {
	parseSudoMembers(readFile(root, "etc/group"), m)
}

func parseSudoMembers(text string, m map[string]string) bool {
	complete := strings.TrimSpace(text) != ""
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Split(line, ":")
		if len(f) != 4 && line != "" && line[0] != '#' && line[0] != '+' && line[0] != '-' {
			complete = false
		}
		// docker group can mount / into a container, so it is root too.
		if len(f) < 4 || f[0] != "sudo" && f[0] != "wheel" && f[0] != "admin" && f[0] != "docker" || f[3] == "" {
			continue
		}
		for u := range strings.SplitSeq(f[3], ",") {
			m[f[0]+":"+u] = ""
		}
	}
	return complete
}

func collectSSHKeys(root string, homes, keys map[string]string) (incomplete bool) {
	return collectSSHKeysFrom(homes, keys, func(path string) (string, bool) {
		return readFileLimit(root, path, maxSSHKeyFileBytes)
	})
}

func collectSSHKeysFrom(homes, keys map[string]string, read func(string) (string, bool)) (incomplete bool) {
	for _, user := range slices.Sorted(maps.Keys(homes)) {
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			path := filepath.Join(homes[user], ".ssh", name)
			text, truncated := read(path)
			if truncated {
				incomplete = true
				// The last line can be cut in the middle of a key or option.
				text = text[:strings.LastIndexByte(text, '\n')+1]
			}
			count := 0
			for line := range strings.SplitSeq(text, "\n") {
				fp := keyFingerprint(line)
				if fp == "" {
					continue
				}
				id := user + " " + fp
				previous, seen := keys[id]
				if previous == path {
					continue
				}
				if count == maxSSHKeysPerFile {
					incomplete = true
					break
				}
				if !seen && len(keys) >= maxSSHKeysPerHost {
					return true
				}
				keys[id] = path
				count++
			}
		}
	}
	return incomplete
}

func keyFingerprint(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return ""
	}
	kind, tail := cutAuthorizedKeyField(line)
	if !strings.HasPrefix(kind, "ssh-") && !strings.HasPrefix(kind, "sk-") && !strings.HasPrefix(kind, "ecdsa-") {
		kind, tail = cutAuthorizedKeyField(tail) // an optional, possibly quoted options field
	}
	// Bound what the parser can allocate, regardless of comments or options in the file.
	encoded, _ := cutAuthorizedKeyField(tail)
	if encoded == "" || len(encoded) > maxSSHKeyFileBytes {
		return ""
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}
	switch kind {
	case "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com":
		// This OpenSSH hybrid type is not recognized by the Go 1.25-compatible parser.
		var key struct {
			Kind string
			Data []byte
		}
		if ssh.Unmarshal(blob, &key) != nil || key.Kind != kind || len(key.Data) != 1312+32 {
			return ""
		}
	default:
		key, err := ssh.ParsePublicKey(blob)
		if err != nil || key.Type() != kind {
			return ""
		}
	}
	// Hash the original blob so valid keys in existing baselines keep the same fingerprint.
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func cutAuthorizedKeyField(line string) (field, rest string) {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			if i+1 < len(line) && line[i+1] == '"' {
				i++
			}
		case '"':
			quoted = !quoted
		case ' ', '\t':
			if !quoted {
				return line[:i], strings.TrimLeft(line[i+1:], " \t")
			}
		}
	}
	return line, ""
}

// procAddr decodes /proc/net/tcp "0100007F:0016" (little-endian 32-bit words) into "127.0.0.1:22".
func procAddr(s string) string {
	ipHex, portHex, _ := strings.Cut(s, ":")
	raw, err := hex.DecodeString(ipHex)
	port, perr := strconv.ParseUint(portHex, 16, 16)
	if err != nil || perr != nil || len(raw) != 4 && len(raw) != 16 {
		return ""
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.JoinHostPort(net.IP(raw).String(), strconv.FormatUint(port, 10))
}

func hashInto(root, p string, m map[string]string) {
	b := readFile(root, rel(root, p))
	sum := sha256.Sum256([]byte(b))
	m[rel(root, p)] = hex.EncodeToString(sum[:])
}

func rel(root, p string) string {
	r, _ := filepath.Rel(root, p)
	return filepath.Clean("/" + r)
}
