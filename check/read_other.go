//go:build !linux

package check

import (
	"os"
	"syscall"
)

// openRegularStatus without O_PATH: check, then open. This branch is for non-Linux tests.
func openRegularStatus(open func(flags int) (*os.File, error)) (*os.File, error) {
	f, err := open(os.O_RDONLY | syscall.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}
