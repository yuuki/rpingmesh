package pathheal

import (
	"testing"

	"github.com/rs/zerolog"
	"go.uber.org/goleak"
)

// TestMain fails the package if a goroutine of a publisher or a service is
// still running once the tests have finished. It also silences the
// connection and advisory logs, which the tests would otherwise write by
// the thousand.
func TestMain(m *testing.M) {
	zerolog.SetGlobalLevel(zerolog.Disabled)
	goleak.VerifyTestMain(m)
}
