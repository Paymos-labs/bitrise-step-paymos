//go:build unix

package paymos

import (
	"errors"
	"os"
	"syscall"
)

// openRegularNoFollow opens path read-only without following symlinks and without blocking
// on FIFOs/named pipes, eliminating TOCTOU symlink swaps and FIFO hangs on Unix runners.
func openRegularNoFollow(path string) (*os.File, error) {
	for {
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err == nil {
			return os.NewFile(uintptr(fd), path), nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
}
