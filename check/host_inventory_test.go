package check

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/boxwarden/agent/finding"
)

func TestHostInventoryMetadata(t *testing.T) {
	root := t.TempDir()
	const (
		sudoFixture = "alice ALL=(ALL) /root/private-sudo-command\n"
		cronFixture = "0 3 * * * /root/private-cron-command\n"
	)
	write(t, root, "etc/passwd", "alice:x:1000:1000:private account comment:/home/alice:/bin/bash\n")
	write(t, root, "etc/group", "sudo:x:27:alice\n")
	key, fingerprint := testAuthorizedKey(t, 5)
	write(t, root, "home/alice/.ssh/authorized_keys", strings.TrimSpace(key)+" private SSH key comment\n")
	write(t, root, "etc/sudoers.d/alice", sudoFixture)
	write(t, root, "var/spool/cron/alice", cronFixture)
	cronFile := filepath.Join(root, "var/spool/cron/alice")
	mtime := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)
	if err := os.Chtimes(cronFile, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	write(t, root, "proc/net/tcp", tcpHeader+"0: 00000000:0016 00000000:0000 0A\n")
	containerID := strings.Repeat("a", 64)
	readContainers := func(out *[]dockerContainer) error {
		*out = []dockerContainer{{ID: containerID, Names: []string{"/db"}, Image: "private-image-name"}}
		return nil
	}
	snapshot := hostInventory(root, readContainers)
	wantIDs := map[string][]string{
		"ports":      {"0.0.0.0:22"},
		"containers": {"db"},
		"users":      {"alice"},
		"ssh_keys":   {"alice " + fingerprint},
		"sudo":       {"/etc/sudoers.d/alice", "sudo:alice"},
		"cron":       {"/var/spool/cron/alice"},
	}
	for category, ids := range wantIDs {
		items := snapshot[category]
		if len(items) != len(ids) {
			t.Fatalf("%s: %v, want %v", category, items, ids)
		}
		for i, id := range ids {
			if items[i].ID != id || items[i].Label != id {
				t.Errorf("%s: got %+v, want ID and label %q", category, items[i], id)
			}
		}
	}
	if got := snapshot["containers"][0].Revision; got != containerID {
		t.Errorf("container revision = %q, want %q", got, containerID)
	}
	if got := snapshot["ssh_keys"][0].Revision; got != "" {
		t.Errorf("SSH key revision contains private host data: %q", got)
	}
	encoded, err := json.Marshal(finding.Report{Inventory: snapshot, InventoryCapturedAt: time.Date(2026, 12, 2, 1, 2, 3, 5, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"private account comment", "/home/alice", strings.TrimSpace(key), "private SSH key comment", "private-sudo-command", "private-cron-command", "private-image-name"} {
		if strings.Contains(string(encoded), text) {
			t.Errorf("inventory included raw metadata source %q", text)
		}
	}
	if !strings.Contains(string(encoded), `"inventory_captured_at":"2026-12-02T01:02:03.000000005Z"`) {
		t.Errorf("inventory capture time missing or rounded: %s", encoded)
	}
	before := snapshot["cron"][0].Revision
	if before == "" || before == inventoryDigest(cronFixture) || snapshot["sudo"][0].Revision == inventoryDigest(sudoFixture) {
		t.Fatal("an inventory revision must not derive from source contents")
	}
	write(t, root, "var/spool/cron/alice", "0 4 * * * /root/private-cron-command\n")
	if err := os.Chtimes(cronFile, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if got := hostInventory(root, readContainers)["cron"][0].Revision; got != before {
		t.Fatal("same-size content edit with preserved mtime changed the revision")
	}
	if err := os.Chtimes(cronFile, mtime, mtime.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := hostInventory(root, readContainers)["cron"][0].Revision; got == before {
		t.Fatal("mtime change must update the revision")
	}
	if err := os.Remove(cronFile); err != nil {
		t.Fatal(err)
	}
	write(t, root, "etc/cron.daily/large", strings.Repeat("x", maxInventoryFile+1))
	if items := hostInventory(root, readContainers)["cron"]; len(items) != 1 || items[0].ID != "/etc/cron.daily/large" {
		t.Fatalf("added large script and removed cron entry must both be observed: %v", items)
	}
}

func TestInventoryFileSourceRejectsUnreadableAndSymlink(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/cron.d/task", "fixture")
	file := filepath.Join(root, "etc/cron.d/task")
	if err := os.Chmod(file, 0); err != nil {
		t.Fatal(err)
	}
	if collectInventoryFiles(root, map[string]string{}, "etc/crontab", "etc/cron.d") {
		t.Fatal("cron with unreadable file appeared complete")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), file); err != nil {
		t.Fatal(err)
	}
	if collectInventoryFiles(root, map[string]string{}, "etc/crontab", "etc/cron.d") {
		t.Fatal("cron with a symlink outside the collection root appeared complete")
	}
}

func TestHostInventoryCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n")
	write(t, root, "etc/group", "users:x:100:alice\n")
	write(t, root, "proc/net/tcp", tcpHeader)
	write(t, root, "home/alice/.ssh/authorized_keys", strings.Repeat("x", maxSSHKeyFileBytes+1))
	if err := os.Mkdir(filepath.Join(root, "etc/crontab"), 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot := hostInventory(root, func(*[]dockerContainer) error { return errors.New("Docker unavailable") })
	for _, category := range []string{"ssh_keys", "containers", "cron"} {
		if _, present := snapshot[category]; present {
			t.Errorf("unavailable %s bucket was reported as observed", category)
		}
	}
	for _, category := range []string{"ports", "sudo"} {
		items := snapshot[category]
		if items == nil || len(items) != 0 {
			t.Errorf("%s: want explicit empty slice, got %#v", category, items)
		}
	}
	if len(snapshot["users"]) != 1 {
		t.Errorf("unavailable SSH keys suppressed valid account state")
	}
	write(t, root, "proc/net/tcp", "invalid TCP source\n")
	write(t, root, "etc/passwd", "invalid account source\n")
	snapshot = hostInventory(root, func(out *[]dockerContainer) error {
		*out = []dockerContainer{}
		return nil
	})
	for _, category := range []string{"ports", "users", "ssh_keys"} {
		if _, present := snapshot[category]; present {
			t.Errorf("malformed %s source was reported as observed", category)
		}
	}
	if items := snapshot["containers"]; items == nil || len(items) != 0 {
		t.Errorf("successful empty Docker list = %#v, want []", items)
	}
	encoded, err := json.Marshal(finding.Report{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "inventory") {
		t.Errorf("legacy report must omit empty inventory fields: %s", encoded)
	}
}
