//go:build windows

package paymos

import "os"

func openRegularNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
