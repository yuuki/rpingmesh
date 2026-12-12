package servicetrace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/yuuki/rpingmesh/internal/probe"
)

// DefaultSysfsRoot is where sysfs is mounted.
const DefaultSysfsRoot = "/sys"

// MakeDev encodes a device number the way the kernel's struct inode stores
// it (new_encode_dev: 12-bit major above a 20-bit minor), which is the form
// the tracer reports in Event.Dev.
func MakeDev(major, minor uint32) uint32 {
	return major<<20 | minor
}

// UverbsDevices maps the device number of every uverbs node
// (/sys/class/infiniband_verbs/uverbsN) to the name of the RDMA device it
// belongs to, so that Event.Dev can be resolved to an RDMA device name.
func UverbsDevices(sysfsRoot string) (map[uint32]string, error) {
	if sysfsRoot == "" {
		sysfsRoot = DefaultSysfsRoot
	}
	classDir := filepath.Join(sysfsRoot, "class", "infiniband_verbs")
	entries, err := os.ReadDir(classDir)
	if err != nil {
		return nil, err
	}
	out := make(map[uint32]string, len(entries))
	for _, e := range entries {
		dir := filepath.Join(classDir, e.Name())
		devText, err := os.ReadFile(filepath.Join(dir, "dev"))
		if err != nil {
			continue
		}
		var major, minor uint32
		if _, err := fmt.Sscanf(strings.TrimSpace(string(devText)), "%d:%d", &major, &minor); err != nil {
			continue
		}
		ibdev, err := os.ReadFile(filepath.Join(dir, "ibdev"))
		if err != nil {
			continue
		}
		if name := strings.TrimSpace(string(ibdev)); name != "" {
			out[MakeDev(major, minor)] = name
		}
	}
	return out, nil
}

// LocalGIDs returns every GID in the GID tables of the host's RDMA devices
// (/sys/class/infiniband/<device>/ports/<port>/gids/<index>), whether or not
// the agent probes from the device: the set a flow's remote GID is compared
// with to tell that its peer is on this host. Empty table slots (the all-zero
// GID), malformed entries and devices that disappear during the scan are
// skipped. Other read failures return the readable subset and the first
// error so the monitor can retain its previous snapshot.
func LocalGIDs(sysfsRoot string) (map[[16]byte]struct{}, error) {
	if sysfsRoot == "" {
		sysfsRoot = DefaultSysfsRoot
	}
	classDir := filepath.Join(sysfsRoot, "class", "infiniband")
	devices, err := os.ReadDir(classDir)
	if err != nil {
		return nil, err
	}
	out := make(map[[16]byte]struct{})
	var readErr error
	recordError := func(err error) {
		if readErr == nil && !errors.Is(err, os.ErrNotExist) {
			readErr = err
		}
	}
	for _, dev := range devices {
		portsDir := filepath.Join(classDir, dev.Name(), "ports")
		ports, err := os.ReadDir(portsDir)
		if err != nil {
			recordError(err)
			continue
		}
		for _, port := range ports {
			gidsDir := filepath.Join(portsDir, port.Name(), "gids")
			entries, err := os.ReadDir(gidsDir)
			if err != nil {
				recordError(err)
				continue
			}
			for _, e := range entries {
				b, err := os.ReadFile(filepath.Join(gidsDir, e.Name()))
				if err != nil {
					recordError(err)
					continue
				}
				gid, err := probe.ParseGID(strings.TrimSpace(string(b)))
				if err != nil || gid == ([16]byte{}) {
					continue
				}
				out[gid] = struct{}{}
			}
		}
	}
	return out, readErr
}

// PortGID reads the GID at index of an RDMA device port from sysfs
// (/sys/class/infiniband/<device>/ports/<port>/gids/<index>), the source GID
// a connection's sgid_index refers to.
func PortGID(sysfsRoot, device string, port, index uint8) ([16]byte, error) {
	if sysfsRoot == "" {
		sysfsRoot = DefaultSysfsRoot
	}
	path := filepath.Join(sysfsRoot, "class", "infiniband", device, "ports", fmt.Sprint(port), "gids", fmt.Sprint(index))
	b, err := os.ReadFile(path)
	if err != nil {
		return [16]byte{}, err
	}
	gid, err := probe.ParseGID(strings.TrimSpace(string(b)))
	if err != nil {
		return [16]byte{}, fmt.Errorf("%s: %w", path, err)
	}
	return gid, nil
}
