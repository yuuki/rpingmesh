//go:build !linux

package rnicstat

import "fmt"

// unsupportedEthtool is the EthtoolReader of platforms without the ethtool
// ioctl: every netdev's statistics are unknown.
type unsupportedEthtool struct{}

// NewEthtoolReader returns the reader of the real ethtool statistics. On
// this platform there are none.
func NewEthtoolReader() EthtoolReader {
	return unsupportedEthtool{}
}

// Stats implements EthtoolReader.
func (unsupportedEthtool) Stats(netdev string, _ []string) (EthtoolStats, error) {
	return EthtoolStats{}, fmt.Errorf("%s: %w", netdev, ErrEthtoolUnsupported)
}
