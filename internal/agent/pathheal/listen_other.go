//go:build !linux

package pathheal

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// listenUnix is implemented for Linux only, like the agent itself; the
// engine and the event format build everywhere.
func listenUnix(path string, _ os.FileMode) (net.Listener, error) {
	return nil, fmt.Errorf("path healing socket %s: %w", path, errors.ErrUnsupported)
}

func peerCred(net.Conn) (pid int32, uid, gid uint32, ok bool) {
	return 0, 0, 0, false
}
