package check

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/boxwarden/agent/finding"
)

const (
	maxInventoryItems = 512
	maxInventoryText  = 256
	maxInventoryFile  = 256 << 10
)

// HostInventory captures read-only metadata for change history. Unavailable sources are omitted.
func HostInventory() map[string][]finding.InventoryItem {
	return hostInventory("/", func(out *[]dockerContainer) error { return dockerGet("/containers/json", out) })
}

func hostInventory(root string, readContainers func(*[]dockerContainer) error) map[string][]finding.InventoryItem {
	out := make(map[string][]finding.InventoryItem)
	add := func(category string, revisions map[string]string) {
		if revisions == nil || len(revisions) > maxInventoryItems {
			return
		}
		items := make([]finding.InventoryItem, 0, len(revisions))
		for _, id := range slices.Sorted(maps.Keys(revisions)) {
			if id == "" || len(id) > maxInventoryText || !utf8.ValidString(id) || strings.ContainsFunc(id, unicode.IsControl) {
				return
			}
			items = append(items, finding.InventoryItem{ID: id, Label: id, Revision: revisions[id]})
		}
		out[category] = items
	}
	add("ports", inventoryPorts(root))
	add("containers", inventoryContainers(readContainers))

	users := make(map[string]string)
	passwd, truncated, err := readFileStatus(root, "etc/passwd", maxInventoryFile)
	if homes, valid := parseUsers(passwd, users); err == nil && !truncated && valid {
		for name := range homes {
			if strings.HasPrefix(name, "+") || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "#") {
				delete(homes, name)
				delete(users, name)
			}
		}
		for name, revision := range users {
			users[name] = inventoryDigest(revision)
		}
		add("users", users)

		keys := make(map[string]string)
		if !collectSSHKeysFrom(homes, keys, func(path string) (string, bool) {
			text, truncated, err := readFileStatus(root, path, maxSSHKeyFileBytes)
			return text, truncated || err != nil && !errors.Is(err, os.ErrNotExist)
		}) {
			for id := range keys {
				keys[id] = "" // the ID has the user and fingerprint; the local key path stays local
			}
			add("ssh_keys", keys)
		}
	}
	sudo := make(map[string]string)
	group, truncated, err := readFileStatus(root, "etc/group", maxInventoryFile)
	if err == nil && !truncated && parseSudoMembers(group, sudo) && collectInventoryFiles(root, sudo, "etc/sudoers", "etc/sudoers.d") {
		add("sudo", sudo)
	}
	cron := make(map[string]string)
	if collectInventoryFiles(root, cron, "etc/crontab", "etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "var/spool/cron", "var/spool/cron/crontabs") {
		add("cron", cron)
	}
	return out
}

func inventoryPorts(root string) map[string]string {
	ports := make(map[string]string)
	for _, proto := range []string{"tcp", "tcp6"} {
		text, truncated, err := readFileStatus(root, "proc/net/"+proto, maxRead)
		if proto == "tcp6" && errors.Is(err, os.ErrNotExist) {
			continue // a kernel without IPv6 has no tcp6 table
		}
		sockets, valid := parseListening(text)
		if err != nil || truncated || !valid {
			return nil
		}
		for _, socket := range sockets {
			ports[socket.addr] = ""
		}
	}
	return ports
}

func inventoryContainers(read func(*[]dockerContainer) error) map[string]string {
	var containers []dockerContainer
	if err := read(&containers); err != nil || containers == nil || len(containers) > maxInventoryItems {
		return nil
	}
	out := make(map[string]string, len(containers))
	for _, container := range containers {
		if len(container.ID) != sha256.Size*2 {
			return nil
		}
		if _, err := hex.DecodeString(container.ID); err != nil {
			return nil
		}
		name := container.ID[:12]
		if len(container.Names) != 0 {
			name = strings.TrimPrefix(container.Names[0], "/")
		}
		if _, duplicate := out[name]; duplicate {
			return nil
		}
		out[name] = container.ID
	}
	return out
}

func inventoryDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func collectInventoryFiles(root string, out map[string]string, file string, dirs ...string) bool {
	r, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer r.Close()
	add := func(path string, info os.FileInfo) bool {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o444 == 0 || len(out) >= maxInventoryItems {
			return false
		}
		// shortcut: edits preserving both size and mtime would need a locally keyed revision.
		mtime := info.ModTime()
		out["/"+path] = inventoryDigest(fmt.Sprintf("%d:%d:%d", info.Size(), mtime.Unix(), mtime.Nanosecond()))
		return true
	}
	info, err := r.Lstat(file)
	if !errors.Is(err, os.ErrNotExist) && (err != nil || !add(file, info)) {
		return false
	}
	for _, dir := range dirs {
		if !collectInventoryDir(r, dir, add) {
			return false
		}
	}
	return true
}

func collectInventoryDir(root *os.Root, dir string, add func(string, os.FileInfo) bool) bool {
	before, err := root.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil || !before.IsDir() {
		return false
	}
	// Require a directory at open time too, so a race cannot open a device or FIFO.
	f, err := root.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	unchanged := func(info os.FileInfo, err error) bool {
		return err == nil && os.SameFile(before, info) && before.ModTime().Equal(info.ModTime())
	}
	if !unchanged(f.Stat()) {
		return false
	}
	names, err := f.Readdirnames(maxInventoryItems + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > maxInventoryItems {
		return false
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		info, err := root.Lstat(path)
		if err != nil || !info.IsDir() && !add(path, info) {
			return false
		}
	}
	return unchanged(root.Lstat(dir))
}
