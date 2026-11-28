// Package pathheal implements the opt-in ECMP path healing advice of the
// agent (issue #146, docs/design/ecmp-path-healing.md).
//
// The agent probes every traced service flow with the flow's own flow label
// (internal/agent/servicetrace). This package watches those probe results
// per (local RNIC, destination RNIC, flow label) and, when the path of a
// traced flow stays degraded while other flow labels between the same two
// RNICs stay healthy over the same windows, publishes an advisory event on a
// local Unix socket. The owner of the queue pair (an NCCL net plugin, a host
// daemon) decides whether and how to move the flow: the agent never changes
// a queue pair it does not own.
//
// The package has three parts and no RDMA, Cgo or eBPF dependency:
//
//   - Engine: the decision logic. It is a pure state machine driven by
//     Observe (one probe result) and Advance (the clock), so its tests need
//     neither goroutines nor real time.
//   - The event format (event.go): versioned, newline-delimited JSON. It is
//     a compatibility contract; golden files under testdata/ pin its bytes.
//   - Publisher: the Unix socket server. Every consumer has a bounded queue
//     and a write deadline, so a slow, stalled or absent consumer costs the
//     engine one non-blocking channel send and nothing else.
//
// Service ties them together on one goroutine and is what the agent starts.
package pathheal
