package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/boxwarden/agent/finding"
)

func TestRAIDCoverage(t *testing.T) {
	root := t.TempDir()
	if fs, partial := raid(root); len(fs) != 0 || !partial {
		t.Fatalf("missing sysfs = (%v, %t), want no findings and partial coverage", fs, partial)
	}
	if err := os.MkdirAll(filepath.Join(root, "sys/block"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, partial := raid(root); len(fs) != 0 || partial {
		t.Fatalf("no md arrays = (%v, %t), want no findings and complete coverage", fs, partial)
	}
	write(t, root, "sys/block/md0/md/array_state", "clean\n")
	write(t, root, "sys/block/md0/md/level", "raid1\n")
	write(t, root, "sys/block/md0/md/degraded", "1\n")
	write(t, root, "sys/block/md0/device/serial", "must-stay-local\n")
	write(t, root, "sys/block/md1/md/array_state", "inactive\n")
	write(t, root, "sys/block/md2/md/array_state", "active\n")
	write(t, root, "sys/block/md2/md/level", "raid0\n")
	write(t, root, "sys/block/md3/md/array_state", "read-auto\n")
	write(t, root, "sys/block/md3/md/level", "raid6\n")
	write(t, root, "sys/block/md3/md/degraded", "invalid\n")
	fs, partial := raid(root)
	if len(fs) != 1 || !partial || fs[0].Severity != finding.High || fs[0].Key != "raid.health|md0" ||
		!strings.Contains(fs[0].Detail, "1 missing") || strings.Contains(fs[0].Title+fs[0].Detail+fs[0].Fix, "must-stay-local") {
		t.Fatalf("mixed RAID state = (%v, %t)", fs, partial)
	}

	write(t, root, "sys/block/md3/md/degraded", "0\n")
	if fs, partial := raid(root); len(fs) != 1 || !partial {
		t.Fatalf("inactive array = (%v, %t), want partial coverage", fs, partial)
	}
	write(t, root, "sys/block/md1/md/array_state", "clear\n")
	write(t, root, "sys/block/md0/md/array_state", "broken\n")
	updated, partial := raid(root)
	if len(updated) != 1 || partial || updated[0].Severity != finding.Critical || updated[0].Key != fs[0].Key {
		t.Fatalf("broken array = (%v, %t)", updated, partial)
	}
	write(t, root, "sys/block/md0/md/array_state", "active\n")
	write(t, root, "sys/block/md0/md/degraded", "0\n")
	if fs, partial := raid(root); len(fs) != 0 || partial {
		t.Fatalf("restored array = (%v, %t), want no findings and complete coverage", fs, partial)
	}
}
