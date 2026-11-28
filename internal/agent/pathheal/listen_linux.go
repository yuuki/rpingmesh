//go:build linux

package pathheal

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// listenBacklog is the accept backlog. Consumers are few and connect rarely.
const listenBacklog = 16

// listenUnix creates a listening Unix stream socket at path with the given
// permission bits. It binds, sets the mode, and only then listens: a
// connection attempt before listen(2) is refused, so no consumer is ever
// accepted under the bits bind(2) derived from the process umask.
func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	return listenSocket(path, mode, unix.SOCK_STREAM)
}

// listenSocket is listenUnix for a socket type. The agent uses stream
// sockets only; a test passes a type that cannot listen, to see that a
// failure after bind(2) leaves no socket file behind.
func listenSocket(path string, mode os.FileMode, sockType int) (net.Listener, error) {
	if err := checkSocketDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_UNIX, sockType|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("create socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close() // net.FileListener keeps a duplicate

	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return nil, fmt.Errorf("bind %s: %w", path, err)
	}
	fail := func(err error) (net.Listener, error) {
		os.Remove(path)
		return nil, err
	}
	if err := os.Chmod(path, mode.Perm()); err != nil {
		return fail(fmt.Errorf("set mode of %s: %w", path, err))
	}
	if err := unix.Listen(fd, listenBacklog); err != nil {
		return fail(fmt.Errorf("listen on %s: %w", path, err))
	}
	ln, err := net.FileListener(f)
	if err != nil {
		return fail(fmt.Errorf("listen on %s: %w", path, err))
	}
	return ln, nil
}

// checkSocketDir requires that only this process's user and root can put a
// socket at a path in dir, now or later.
//
// The directory itself must belong to this user or root and be writable by
// its owner only: whoever can write it can replace the socket. Every
// directory above it must belong to this user or root as well and must not
// be writable by group or others, unless it has the sticky bit (like /tmp):
// whoever can write a directory without that bit can rename the directory
// below it away and put one of its own in its place. The directories are
// checked on the path as it is given and on the path with every symbolic
// link resolved, and a symbolic link on the way must itself belong to this
// user or root, because its owner can point it elsewhere.
//
// The check reads owners and mode bits. It does not read access control
// lists, and it holds for the moment the agent starts.
func checkSocketDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	if err := checkDirOwnerAndMode(resolved, false); err != nil {
		return err
	}
	for _, path := range []string{resolved, abs} {
		for p := path; ; p = filepath.Dir(p) {
			if p != resolved {
				if err := checkAncestor(p); err != nil {
					return err
				}
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return nil
}

// checkAncestor checks one directory on the way to the socket's directory:
// the directory p names, and p itself when it is a symbolic link.
func checkAncestor(p string) error {
	link, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	if link.Mode()&os.ModeSymlink != 0 {
		if err := checkOwner(p, link, "symbolic link"); err != nil {
			return err
		}
	}
	return checkDirOwnerAndMode(p, true)
}

// checkDirOwnerAndMode requires dir to be a directory of this process's
// user or root that group and others cannot write. With stickyOK, a
// directory they can write is accepted when it has the sticky bit.
func checkDirOwnerAndMode(dir string, stickyOK bool) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("socket directory: %s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 && (!stickyOK || info.Mode()&os.ModeSticky == 0) {
		if stickyOK {
			return fmt.Errorf("socket directory: %s, a directory above it, has mode %04o: it must not be writable by group or others unless it has the sticky bit", dir, perm)
		}
		return fmt.Errorf("socket directory %s has mode %04o: it must not be writable by group or others", dir, perm)
	}
	return checkOwner(dir, info, "directory")
}

// checkOwner requires the file to belong to this process's user or root.
func checkOwner(path string, info os.FileInfo, what string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("socket directory: cannot read the owner of %s", path)
	}
	if uid := uint32(os.Geteuid()); st.Uid != uid && st.Uid != 0 {
		return fmt.Errorf("socket directory: the %s %s belongs to uid %d: it must belong to uid %d or root", what, path, st.Uid, uid)
	}
	return nil
}

// removeStaleSocket removes a socket file nobody listens on, left behind by
// an agent that was killed. It refuses to touch anything else.
func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("socket path: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(context.Background(), "unix", path)
	if err == nil {
		conn.Close()
		return fmt.Errorf("%s is in use by another process", path)
	}
	if !errors.Is(err, unix.ECONNREFUSED) {
		return fmt.Errorf("%s exists and cannot be checked: %w", path, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	return nil
}

// peerCred returns the process, user and group of the consumer at the other
// end of conn (SO_PEERCRED), for the connection log.
func peerCred(conn net.Conn) (pid int32, uid, gid uint32, ok bool) {
	uc, isUnix := conn.(*net.UnixConn)
	if !isUnix {
		return 0, 0, 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, 0, false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil {
		return 0, 0, 0, false
	}
	return cred.Pid, cred.Uid, cred.Gid, true
}
