package check

import (
	"os"
	"strconv"
	"syscall"
)

// oPath is O_PATH, which the frozen syscall package lacks on amd64. Same value on amd64 and arm64,
// the only architectures released.
const oPath = 0x200000

// openRegularStatus resolves the path with O_PATH, which touches no device, checks that it ended at a
// regular file, and only then opens that same inode for reading through /proc/self/fd: no race.
func openRegularStatus(open func(flags int) (*os.File, error)) (*os.File, error) {
	p, err := open(oPath | syscall.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	info, err := p.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	return os.OpenFile("/proc/self/fd/"+strconv.Itoa(int(p.Fd())), os.O_RDONLY|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
}
