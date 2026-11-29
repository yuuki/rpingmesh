package rnicstat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ethSSStats is ETH_SS_STATS of enum ethtool_stringset: the string set that
// names the values of ETHTOOL_GSTATS.
const ethSSStats = 1

// Sizes of the fixed parts of the ethtool requests.
const (
	ssetInfoLen    = 16 + 4 // struct ethtool_sset_info and one count
	gstringsHdrLen = 12     // struct ethtool_gstrings
	statsHdrLen    = 8      // struct ethtool_stats
)

// ioctlEthtool reads ethtool statistics with the SIOCETHTOOL ioctl, as
// `ethtool -S` does. The three commands it uses (ETHTOOL_GSSET_INFO,
// ETHTOOL_GSTRINGS, ETHTOOL_GSTATS) need no capability.
type ioctlEthtool struct {
	// mu guards the buffers. They are kept between calls: a reply is up to
	// maxEthtoolStats names and values, about 1.3 MiB, whatever the netdev
	// has.
	mu      sync.Mutex
	names   []byte
	before  []byte
	values  []byte
	request [ssetInfoLen]byte
}

// NewEthtoolReader returns the reader of the real ethtool statistics.
func NewEthtoolReader() EthtoolReader {
	return &ioctlEthtool{}
}

// ifreqData is struct ifreq with the data pointer of its union.
type ifreqData struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [unsafe.Sizeof(unix.Ifreq{}) - unix.IFNAMSIZ - unsafe.Sizeof(uintptr(0))]byte
}

// ethtoolIoctl runs one SIOCETHTOOL command whose request and reply are in
// buf.
func ethtoolIoctl(fd int, netdev string, buf []byte) error {
	var ifr ifreqData
	copy(ifr.name[:unix.IFNAMSIZ-1], netdev)
	ifr.data = unsafe.Pointer(&buf[0])
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(buf)
	if errno != 0 {
		return errno
	}
	return nil
}

// Stats implements EthtoolReader.
func (e *ioctlEthtool) Stats(netdev string, want []string) (EthtoolStats, error) {
	if netdev == "" || len(netdev) >= unix.IFNAMSIZ {
		return EthtoolStats{}, fmt.Errorf("netdev name %q is not an interface name", netdev)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		// A host without IPv4: any socket carries the ioctl.
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	}
	if err != nil {
		return EthtoolStats{}, fmt.Errorf("open a socket for the ethtool ioctl: %w", err)
	}
	defer unix.Close(fd)

	ifr, err := unix.NewIfreq(netdev)
	if err != nil {
		return EthtoolStats{}, fmt.Errorf("netdev name %q: %w", netdev, err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, ifr); err != nil {
		return EthtoolStats{}, fmt.Errorf("interface index of %s: %w", netdev, err)
	}
	ifindex := int(ifr.Uint32())

	e.mu.Lock()
	defer e.mu.Unlock()

	// How many statistics the netdev has.
	req := e.request[:]
	clear(req)
	binary.NativeEndian.PutUint32(req[0:], unix.ETHTOOL_GSSET_INFO)
	binary.NativeEndian.PutUint64(req[8:], 1<<ethSSStats)
	if err := ethtoolIoctl(fd, netdev, req); err != nil {
		return EthtoolStats{}, ethtoolError(netdev, "ETHTOOL_GSSET_INFO", err)
	}
	if binary.NativeEndian.Uint64(req[8:])&(1<<ethSSStats) == 0 {
		return EthtoolStats{}, fmt.Errorf("%s: %w", netdev, ErrEthtoolUnsupported)
	}
	count := int(binary.NativeEndian.Uint32(req[16:]))
	if count == 0 {
		// A netdev without statistics: none of the wanted names exists.
		return EthtoolStats{Ifindex: ifindex, Values: map[string]uint64{}}, nil
	}
	if count > maxEthtoolStats {
		return EthtoolStats{}, fmt.Errorf("%s has %d ethtool statistics, more than the %d supported", netdev, count, maxEthtoolStats)
	}

	// The kernel writes as many names and values as the driver has at the
	// time of each call, whatever the request says. The buffers therefore
	// always hold maxEthtoolStats, and the counts of the three replies are
	// compared.
	if e.names == nil {
		e.names = make([]byte, gstringsHdrLen+maxEthtoolStats*ethGStringLen)
		e.before = make([]byte, 0, 4096)
		e.values = make([]byte, statsHdrLen+maxEthtoolStats*8)
	}

	table, err := e.readNames(fd, netdev)
	if err != nil {
		return EthtoolStats{}, err
	}
	// Keep the first table: the buffer is used again below.
	e.before = append(e.before[:0], table...)

	clear(e.values[:statsHdrLen])
	binary.NativeEndian.PutUint32(e.values[0:], unix.ETHTOOL_GSTATS)
	binary.NativeEndian.PutUint32(e.values[4:], uint32(len(e.before)/ethGStringLen))
	if err := ethtoolIoctl(fd, netdev, e.values); err != nil {
		return EthtoolStats{}, ethtoolError(netdev, "ETHTOOL_GSTATS", err)
	}
	valueCount := int(binary.NativeEndian.Uint32(e.values[4:]))
	if valueCount > maxEthtoolStats {
		return EthtoolStats{}, fmt.Errorf("%s has %d ethtool statistics, more than the %d supported", netdev, valueCount, maxEthtoolStats)
	}

	after, err := e.readNames(fd, netdev)
	if err != nil {
		return EthtoolStats{}, err
	}
	if valueCount != len(e.before)/ethGStringLen || !sameWantedNames(e.before, after, want) {
		return EthtoolStats{}, fmt.Errorf("%s: the set of ethtool statistics changed while it was read", netdev)
	}

	stats, err := DecodeEthtoolStats(e.before, e.values[statsHdrLen:statsHdrLen+valueCount*8], want)
	if err != nil {
		return EthtoolStats{}, fmt.Errorf("%s: %w", netdev, err)
	}
	stats.Ifindex = ifindex
	return stats, nil
}

// readNames reads the names of the statistics into e.names and returns the
// string table.
func (e *ioctlEthtool) readNames(fd int, netdev string) ([]byte, error) {
	clear(e.names[:gstringsHdrLen])
	binary.NativeEndian.PutUint32(e.names[0:], unix.ETHTOOL_GSTRINGS)
	binary.NativeEndian.PutUint32(e.names[4:], ethSSStats)
	if err := ethtoolIoctl(fd, netdev, e.names); err != nil {
		return nil, ethtoolError(netdev, "ETHTOOL_GSTRINGS", err)
	}
	count := int(binary.NativeEndian.Uint32(e.names[8:]))
	if count > maxEthtoolStats {
		return nil, fmt.Errorf("%s has %d ethtool statistics, more than the %d supported", netdev, count, maxEthtoolStats)
	}
	return e.names[gstringsHdrLen : gstringsHdrLen+count*ethGStringLen], nil
}

// ethtoolError classifies the error of an ethtool command. It wraps the
// classification with the kernel's error, so that errors.Is sees both.
func ethtoolError(netdev, command string, err error) error {
	switch {
	case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOTTY), errors.Is(err, unix.EINVAL):
		return fmt.Errorf("%s: %s: %w: %w", netdev, command, ErrEthtoolUnsupported, err)
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return fmt.Errorf("%s: %s: %w: %w", netdev, command, fs.ErrPermission, err)
	default:
		return fmt.Errorf("%s: %s: %w", netdev, command, err)
	}
}
