package registry

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// Overlapping and late registrations of one agent. The tests state what the
// registry does today where the model specs/registration.qnt shows a deviation
// from its contract (see Findings in specs/CONTROLLER.md): a change that repairs
// one makes its test fail, and then the test and the model have to follow.

// TestPostgres_LateRegistrationWins checks that a registration which
// reaches the database late replaces a newer one: the registry has no order
// between the processes of an agent. The next heartbeat repairs it.
func TestPostgres_LateRegistrationWins(t *testing.T) {
	db := newPgTestDB(t)
	now := time.Unix(testNowUnix, 0)
	reg := db.open(t, &now)
	ctx := context.Background()
	register := func(qpn uint32) {
		t.Helper()
		if skipped, err := reg.RegisterRNICs(ctx, "agent-a", "192.0.2.1", []*controller_agent.RnicInfo{pgRnic("fe80::a1", "tor-a", "host-a", qpn)}); err != nil || len(skipped) > 0 {
			t.Fatalf("RegisterRNICs = %v, %v", skipped, err)
		}
	}
	newer, older := uint32(2), uint32(1)
	register(newer)
	register(older) // sent before, by the process that has ended
	requireQPNs(t, reg, map[string]uint32{"fe80::a1": older})
	register(newer)
	requireQPNs(t, reg, map[string]uint32{"fe80::a1": newer})
}

// TestPostgres_OverlappingRegistrations runs two registrations of one agent at
// the same time. Under READ COMMITTED the DELETE of the second waits for the
// first, and then sees neither the rows that the first deleted nor those that it
// inserted. rqlite runs them one after another, which ends with the second set.
func TestPostgres_OverlappingRegistrations(t *testing.T) {
	const blocker = "fe80::b1" // held by a transaction of the test
	for _, tc := range []struct {
		name          string
		first, second map[string]uint32
		wantSkipped   []string
		want          map[string]uint32
	}{
		{
			name:  "own row refuses the new queue pair",
			first: map[string]uint32{"fe80::a1": 2}, second: map[string]uint32{"fe80::a1": 3},
			// Reported as an RNIC of another active agent.
			wantSkipped: []string{"fe80::a1"},
			want:        map[string]uint32{"fe80::a1": 2, blocker: 9},
		},
		{
			name:  "rows of both sets stay",
			first: map[string]uint32{"fe80::a1": 2}, second: map[string]uint32{"fe80::a2": 3},
			want: map[string]uint32{"fe80::a1": 2, "fe80::a2": 3, blocker: 9},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newPgTestDB(t)
			app := "rpm-" + db.schema
			db.uri = withParam(t, db.uri, "application_name", app)
			now := time.Unix(testNowUnix, 0)
			reg := db.open(t, &now)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			// Rows of an earlier heartbeat, and one that the test locks.
			for agent, rnics := range map[string]map[string]uint32{"agent-a": {"fe80::a1": 1}, "agent-b": {blocker: 9}} {
				if _, err := reg.RegisterRNICs(ctx, agent, "192.0.2.1", rnicsOf(rnics)); err != nil {
					t.Fatal(err)
				}
			}
			lock, err := db.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback(context.Background()) }()
			if _, err := lock.Exec(ctx, "SELECT 1 FROM "+db.schema+".rnics WHERE rnic_gid = $1 FOR UPDATE", blocker); err != nil {
				t.Fatal(err)
			}

			type result struct {
				skipped []string
				err     error
			}
			start := func(rnics []*controller_agent.RnicInfo) <-chan result {
				done := make(chan result, 1)
				go func() {
					skipped, err := reg.RegisterRNICs(ctx, "agent-a", "192.0.2.1", rnics)
					done <- result{skipped, err}
				}()
				return done
			}
			// The first has written its RNIC and waits for the locked row of agent-b;
			// the second waits for the first.
			first := start(append(rnicsOf(tc.first), pgRnic(blocker, "tor-a", "host-a", 2)))
			db.waitForBlocked(t, app, 1)
			second := start(rnicsOf(tc.second))
			db.waitForBlocked(t, app, 2)
			if err := lock.Commit(ctx); err != nil {
				t.Fatal(err)
			}

			if r := <-first; r.err != nil || !slices.Equal(r.skipped, []string{blocker}) {
				t.Fatalf("first registration = %v, %v", r.skipped, r.err)
			}
			if r := <-second; r.err != nil || !slices.Equal(r.skipped, tc.wantSkipped) {
				t.Errorf("second registration skipped %v, %v; want %v", r.skipped, r.err, tc.wantSkipped)
			}
			requireQPNs(t, reg, tc.want)

			// The next heartbeat repairs both.
			if skipped, err := reg.RegisterRNICs(ctx, "agent-a", "192.0.2.1", rnicsOf(tc.second)); err != nil || len(skipped) > 0 {
				t.Fatalf("heartbeat = %v, %v", skipped, err)
			}
			repaired := map[string]uint32{blocker: 9}
			for gid, qpn := range tc.second {
				repaired[gid] = qpn
			}
			requireQPNs(t, reg, repaired)
		})
	}
}

func rnicsOf(qpns map[string]uint32) []*controller_agent.RnicInfo {
	var rnics []*controller_agent.RnicInfo
	for gid, qpn := range qpns {
		rnics = append(rnics, pgRnic(gid, "tor-a", "host-a", qpn))
	}
	return rnics
}

// waitForBlocked waits until n sessions of application app wait for a lock.
func (db *pgTestDB) waitForBlocked(t *testing.T, app string, n int) {
	t.Helper()
	var got int
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		// Inside the transaction of the test: pg_stat_activity is read again only
		// after the snapshot is cleared.
		err := db.admin.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity, pg_stat_clear_snapshot()
			WHERE application_name = $1 AND wait_event_type = 'Lock'`, app).Scan(&got)
		if err != nil {
			t.Fatal(err)
		}
		if got == n {
			return
		}
	}
	t.Fatalf("%d sessions wait for a lock, want %d", got, n)
}

// requireQPNs checks the active RNICs of tor-a and their queue pairs.
func requireQPNs(t *testing.T, reg *RnicRegistry, want map[string]uint32) {
	t.Helper()
	rnics, err := reg.GetRNICsByToR(context.Background(), "tor-a")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint32{}
	for _, r := range rnics {
		got[r.GetGid()] = r.GetQpn()
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("registered = %v, want %v", got, want)
	}
}
