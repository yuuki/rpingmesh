package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/yuuki/rpingmesh/internal/controller/pinglist"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// registryClient is the subset of registry.RnicRegistry's API used directly
// by ControllerService (RegisterRNICs) and, via the embedded
// PinglistGenerator, its read methods (GetRNICsByToR,
// GetActiveRNICsInOtherToRs, GetRNICByGID). It is declared here, at the
// point of use, so that RegisterAgent and GetPinglist can be unit tested
// against a fake instead of a real database-backed registry.
type registryClient interface {
	pinglist.RnicSource
	// RegisterRNICs replaces agentID's RNIC set and returns the GIDs it
	// skipped because another agent holds an active registration for them.
	RegisterRNICs(ctx context.Context, agentID, agentIP string, rnics []*controller_agent.RnicInfo) ([]string, error)
}

// probeAnalyzer is the subset of the analyzer used by ReportProbeAnalysis,
// declared at the point of use so the service can be unit tested against a
// fake and so the controller package does not hard-depend on the analyzer's
// concrete type. Ingest returns the number of SLO-violating summaries.
type probeAnalyzer interface {
	Ingest(ctx context.Context, report *controller_agent.ProbeAnalysisReport) int
}

// responderObserver is implemented by an analyzer that wants to know when
// an agent registers new responder queue pairs: the probes that other
// agents send to those RNICs are lost until they refresh their pinglists,
// which is no fault of the network.
type responderObserver interface {
	ResponderChanged(gids []string, since, at time.Time)
}

// ControllerService implements the gRPC ControllerService defined in
// controller_agent.proto. It handles agent registration and pinglist
// distribution.
type ControllerService struct {
	controller_agent.UnimplementedControllerServiceServer
	registry registryClient
	pinglist *pinglist.PinglistGenerator
	// analyzer ingests reported per-path summaries and detects SLO violations.
	// nil when the analyzer is disabled, in which case ReportProbeAnalysis
	// accepts-and-drops.
	analyzer probeAnalyzer
	// now is the clock used to bound reported window starts (time.Now;
	// injectable in tests).
	now func() time.Time

	// sources records which agent registered each RNIC with this controller
	// process (see HoldsRNIC). It is nil unless TrackSources was called: only
	// fault localization uses the record, and without it RegisterAgent keeps
	// no state in this process.
	sources *sourceTable
}

// sourceOwner is the agent that registered an RNIC, with which responder
// queue pair and when, and until when the record counts.
type sourceOwner struct {
	agentID    string
	qpn        uint32
	qpnSince   uint64 // first registration of this responder, unchanged by heartbeats
	registered time.Time
	expires    time.Time
}

const (
	// sourceOwnerTTL is how long a served registration vouches for an
	// agent's reports: five heartbeats (agents re-register every 60 s),
	// the default active_threshold_sec.
	sourceOwnerTTL = 5 * time.Minute
	// maxSourceOwners bounds the table against a flood of registrations.
	maxSourceOwners = 1 << 18
	// sourceTableWarnInterval is the least time between two warnings that
	// the table is full.
	sourceTableWarnInterval = time.Minute
)

// sourceTable is the record of the registrations this process served: for
// each RNIC, the agent that registered it, with which responder queue pair
// and when. It holds at most max records, and a call costs time in
// proportion to the RNICs of that call, whatever the table holds.
//
// Expired records are dropped a generation at a time, never by a scan. A
// record is written to cur. Once cur is sourceOwnerTTL old it becomes prev,
// and when the next generation ends in turn, every record still in prev was
// written more than sourceOwnerTTL ago and has expired: prev is dropped as a
// whole. An expired record so leaves the table within two sourceOwnerTTL. A
// record that is written again moves to cur, so an RNIC is in one
// generation only.
//
// When the table is full, an RNIC that is not in it is not recorded.
// Evicting a record instead would let a flood of registrations push out the
// records of the real agents.
type sourceTable struct {
	mu        sync.Mutex
	max       int
	cur, prev map[[16]byte]sourceOwner
	// rotateAt is when cur becomes prev.
	rotateAt time.Time

	// fullAt is the last time an RNIC was not recorded because the table was
	// full, and unrecorded how many were not. warned and warnedAt are their
	// values at the last warning.
	fullAt     time.Time
	unrecorded uint64
	warned     uint64
	warnedAt   time.Time

	// touched counts the records read and written. Every access to a record
	// goes through get and put, so it measures the work a call does; the
	// tests hold it to the RNICs of the call.
	touched uint64
}

// rotate starts a new generation when the current one is sourceOwnerTTL old.
func (t *sourceTable) rotate(now time.Time) {
	if now.Before(t.rotateAt) {
		return
	}
	t.prev = t.cur
	t.cur = make(map[[16]byte]sourceOwner)
	t.rotateAt = now.Add(sourceOwnerTTL)
}

// get returns the record of gid, expired or not.
func (t *sourceTable) get(gid [16]byte) (sourceOwner, bool) {
	t.touched++
	if owner, ok := t.cur[gid]; ok {
		return owner, true
	}
	owner, ok := t.prev[gid]
	return owner, ok
}

// put writes the record of gid to the current generation.
func (t *sourceTable) put(gid [16]byte, owner sourceOwner) {
	t.touched++
	delete(t.prev, gid)
	t.cur[gid] = owner
}

// len is the number of records held, expired ones included.
func (t *sourceTable) len() int {
	return len(t.cur) + len(t.prev)
}

// record notes that agentID registered the given RNICs at now, except those
// in skip. It returns the RNICs whose responder may have changed and since
// when (see ControllerService.recordSources), and, when a warning is due,
// how many RNICs the full table did not record since the last warning.
func (t *sourceTable) record(now time.Time, agentID string, rnics []*controller_agent.RnicInfo, skip map[string]struct{}) (changed []string, since time.Time, warn uint64) {
	since = now
	unknownSince := now.Add(-sourceOwnerTTL)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rotate(now)
	for _, rnic := range rnics {
		if _, skipped := skip[rnic.GetGid()]; skipped {
			continue
		}
		gid, err := probe.ParseGID(rnic.GetGid())
		if err != nil {
			continue
		}
		old, present := t.get(gid)
		if !present && t.len() >= t.max {
			// No room. Nothing will tell when this RNIC's responder changes,
			// so it counts as changed at every registration.
			t.fullAt = now
			t.unrecorded++
			changed = append(changed, rnic.GetGid())
			since = unknownSince
			continue
		}
		qpnSince := old.qpnSince
		if known := present && !now.After(old.expires); !known || old.agentID != agentID || old.qpn != rnic.GetQpn() {
			changed = append(changed, rnic.GetGid())
			qpnSince = uint64(max(now.UnixNano(), 0))
			last := unknownSince
			if known {
				last = old.registered
			}
			if last.Before(since) {
				since = last
			}
		}
		t.put(gid, sourceOwner{agentID: agentID, qpn: rnic.GetQpn(), qpnSince: qpnSince, registered: now, expires: now.Add(sourceOwnerTTL)})
	}
	if t.unrecorded > t.warned && (t.warnedAt.IsZero() || now.Sub(t.warnedAt) >= sourceTableWarnInterval) {
		warn = t.unrecorded - t.warned
		t.warned, t.warnedAt = t.unrecorded, now
	}
	return changed, since, warn
}

// TrackSources makes the service record which agent registered each RNIC
// with it (see HoldsRNIC and recordSources). The controller calls it when
// fault localization is enabled, which is the record's only use. Call
// before serving.
func (s *ControllerService) TrackSources() {
	if s.sources == nil {
		s.sources = &sourceTable{max: maxSourceOwners}
	}
}

// recordSources notes that agentID holds the registration of the given
// RNICs, except those the registry skipped because another agent holds them.
// It returns the RNICs whose responder queue pair is not the one this
// process last saw registered for them, and the time of that earlier
// registration: the agent restarted (or re-created the RNIC's queues) at
// some time after it. An RNIC this process has no record of counts as
// changed since sourceOwnerTTL ago: after a controller restart nothing
// tells whether its agent restarted meanwhile. That includes an RNIC the
// full table could not record (see SourcesUnrecorded).
//
// Without TrackSources it does nothing.
func (s *ControllerService) recordSources(agentID string, rnics []*controller_agent.RnicInfo, skipped []string) (changed []string, since time.Time) {
	if s.sources == nil {
		return nil, time.Time{}
	}
	skip := make(map[string]struct{}, len(skipped))
	for _, gid := range skipped {
		skip[gid] = struct{}{}
	}
	changed, since, unrecorded := s.sources.record(s.now(), agentID, rnics, skip)
	if unrecorded > 0 {
		log.Warn().
			Uint64("rnics", unrecorded).
			Int("records", maxSourceOwners).
			Msg("The record of served registrations is full: these RNICs were not recorded. Fault localization refuses their agents' reports (reason unrecorded) and leaves out the probes sent to them until expired records make room")
	}
	return changed, since
}

// HoldsRNIC reports whether agentID registered the RNIC gid with this
// controller process within sourceOwnerTTL. Fault localization uses it to
// take a path summary as evidence only from the agent that holds the
// summary's source RNIC (analyzer.LocalizationConfig.VerifySource), so that
// a report cannot add probes and losses to the paths of other agents' RNICs,
// nor to RNICs that no agent registered. It is false for every RNIC unless
// TrackSources was called.
//
// The record is this process's memory of the registrations it served, not a
// registry query: a report costs no database round trip. After a controller
// restart an agent's summaries are therefore not used until its next
// heartbeat (60 s). With several controllers behind a proxy that sends an
// agent's registrations and reports to different controllers, the reports
// are never confirmed; agents keep one connection, so they reach one
// controller unless a proxy balances per call.
//
// It is not authentication. agent_id is what the caller states, and anyone
// who can call RegisterAgent holds the RNICs it registers.
func (s *ControllerService) HoldsRNIC(agentID, gid string) bool {
	owner, ok := s.liveOwner(gid)
	return ok && owner.agentID == agentID
}

// TargetQPN returns the registered QPN for a window starting in the current
// responder's lifetime. Zero means unknown. A late report from an earlier
// generation is covered by the restart interval, not the new QPN.
func (s *ControllerService) TargetQPN(gid string, startNs uint64) uint32 {
	owner, ok := s.liveOwner(gid)
	if !ok || startNs < owner.qpnSince {
		return 0
	}
	return owner.qpn
}

func (s *ControllerService) liveOwner(gid string) (sourceOwner, bool) {
	t := s.sources
	if t == nil {
		return sourceOwner{}, false
	}
	parsed, err := probe.ParseGID(gid)
	if err != nil {
		return sourceOwner{}, false
	}
	now := s.now()
	t.mu.Lock()
	owner, known := t.get(parsed)
	t.mu.Unlock()
	return owner, known && !now.After(owner.expires)
}

// SourcesUnrecorded reports whether, within the last sourceOwnerTTL, an RNIC
// was not recorded because the table of registrations was full. While it
// is, an agent whose RNIC HoldsRNIC does not confirm may be one that
// registered and could not be recorded
// (analyzer.LocalizationConfig.SourcesUnrecorded).
func (s *ControllerService) SourcesUnrecorded() bool {
	t := s.sources
	if t == nil {
		return false
	}
	now := s.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.fullAt.IsZero() && now.Sub(t.fullAt) <= sourceOwnerTTL
}

// NewControllerService creates a new ControllerService backed by the given
// RNIC registry. A PinglistGenerator is automatically created from the
// registry, the ECMP config (which sizes how many distinct flow labels each
// target is probed with, Eq.(1) coverage), interTorSampleSize (the number
// of distinct foreign ToRs sampled per inter-ToR pinglist), and
// unspecifiedMeshMax (the ToR-mesh cap for untagged agents; 0 = unlimited).
func NewControllerService(reg registryClient, ecmp pinglist.ECMPConfig, interTorSampleSize, unspecifiedMeshMax int) *ControllerService {
	return &ControllerService{
		registry: reg,
		pinglist: pinglist.NewPinglistGenerator(reg, ecmp, interTorSampleSize, unspecifiedMeshMax),
		now:      time.Now,
	}
}

// SetAnalyzer wires an analyzer into the service so ReportProbeAnalysis ingests
// reported summaries. It is optional: with no analyzer set, ReportProbeAnalysis
// accepts-and-drops. Call before serving.
func (s *ControllerService) SetAnalyzer(a probeAnalyzer) {
	s.analyzer = a
}

// RegisterAgent registers an agent and all of its RNICs with the controller.
// agent_id is required. tor_id is optional: empty or whitespace-only values are
// stored as "" (one virtual rack of untagged agents). The display label
// reserved for unset ToRs (probe.UnspecifiedTorLabel) is rejected so it cannot
// collide with untagged metric series. For each RNIC in the request, the
// top-level hostname is applied, and the RNIC's own canonical tor_id is kept
// when set (falling back to the top-level tor_id) before registration.
func (s *ControllerService) RegisterAgent(
	ctx context.Context,
	req *controller_agent.AgentRegistrationRequest,
) (*controller_agent.AgentRegistrationResponse, error) {
	// Validate required fields.
	if req.GetAgentId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "agent_id is required")
	}
	if err := validateRegistration(req); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	torID := probe.CanonicalTorID(req.GetTorId())
	if probe.IsReservedTorID(torID) {
		return nil, status.Errorf(codes.InvalidArgument, "tor_id %q is reserved for untagged agents", probe.UnspecifiedTorLabel)
	}

	log.Info().
		Str("agentID", req.GetAgentId()).
		Str("agentIP", req.GetAgentIp()).
		Str("hostname", req.GetHostname()).
		Str("torID", torID).
		Int("rnicCount", len(req.GetRnics())).
		Msg("Agent registration request")

	// Apply the hostname from the top-level request to every RNIC. An RNIC's
	// own tor_id wins over the request-wide one: on rail-optimized multi-rail
	// hosts each RNIC is cabled to a different leaf switch, so the agent
	// reports a ToR per RNIC. Agents that predate per-RNIC ToRs send the same
	// value in both places, so they are unaffected.
	rnics := req.GetRnics()
	for _, rnic := range rnics {
		rnic.HostName = req.GetHostname()
		rnicTor := probe.CanonicalTorID(rnic.GetTorId())
		if probe.IsReservedTorID(rnicTor) {
			return nil, status.Errorf(codes.InvalidArgument,
				"rnic %s tor_id %q is reserved for untagged agents", rnic.GetGid(), probe.UnspecifiedTorLabel)
		}
		if rnicTor == "" {
			rnicTor = torID
		}
		rnic.TorId = rnicTor
		// The plane is per RNIC only; there is no request-wide fallback.
		rnic.PlaneId = probe.CanonicalPlaneID(rnic.GetPlaneId())
	}

	// Register all RNICs for this agent as a single atomic operation. A
	// partial failure (e.g. one malformed RNIC) must not silently leave
	// some of the agent's RNICs registered while others are dropped, so any
	// error here fails the whole registration rather than being swallowed.
	skipped, err := s.registry.RegisterRNICs(ctx, req.GetAgentId(), req.GetAgentIp(), rnics)
	if err != nil {
		log.Error().Err(err).
			Str("agentID", req.GetAgentId()).
			Int("rnicCount", len(rnics)).
			Msg("Failed to register RNICs")

		return &controller_agent.AgentRegistrationResponse{
			Success: false,
			Message: fmt.Sprintf("failed to register RNICs: %s", err.Error()),
		}, status.Errorf(codes.Internal, "failed to register RNICs: %v", err)
	}

	if changed, since := s.recordSources(req.GetAgentId(), rnics, skipped); len(changed) > 0 {
		if observer, ok := s.analyzer.(responderObserver); ok {
			observer.ResponderChanged(changed, since, s.now())
		}
	}

	message := "Successfully registered agent"
	if len(skipped) > 0 {
		// Another agent_id holds an active row for these GIDs. Taking them
		// over would let any client that can reach the controller redirect
		// every prober's traffic for a victim RNIC; a genuine move (a host
		// renamed, an RNIC moved) takes effect on a heartbeat once the old
		// row leaves the active window.
		log.Warn().
			Str("agentID", req.GetAgentId()).
			Strs("gids", skipped).
			Msg("Skipped RNICs already registered by another active agent")
		message = fmt.Sprintf("registered agent; skipped %d RNIC(s) registered by another active agent", len(skipped))
	}

	log.Info().
		Str("agentID", req.GetAgentId()).
		Int("rnicCount", len(req.GetRnics())-len(skipped)).
		Msg("Agent registered successfully")

	return &controller_agent.AgentRegistrationResponse{
		Success:        true,
		Message:        message,
		PerRnicTorId:   true,
		PerRnicPlaneId: true,
		// The analyzer evaluates SERVICE_TRACING path summaries against the
		// service-network thresholds, so agents may report them.
		ServicePathSummaries: true,
	}, nil
}

// GetPinglist returns a list of probe targets for the requesting agent. The
// type field determines whether intra-ToR (TOR_MESH) or inter-ToR (INTER_TOR)
// targets are returned.
func (s *ControllerService) GetPinglist(
	ctx context.Context,
	req *controller_agent.PinglistRequest,
) (*controller_agent.PinglistResponse, error) {
	// Validate required fields.
	if req.GetAgentId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "agent_id is required")
	}
	if req.GetRequesterGid() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "requester_gid is required")
	}
	if err := validateGID("requester_gid", req.GetRequesterGid()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	// The ToR is a query parameter of the registry lookups.
	if err := checkNoNUL("tor_id", req.GetTorId()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}

	torID := probe.CanonicalTorID(req.GetTorId())
	planeID := probe.CanonicalPlaneID(req.GetPlaneId())

	log.Info().
		Str("agentID", req.GetAgentId()).
		Str("requesterGID", req.GetRequesterGid()).
		Str("torID", torID).
		Str("requestPlaneID", planeID).
		Str("type", req.GetType().String()).
		Msg("Pinglist request")

	var targets []*controller_agent.PingTarget
	var err error

	switch req.GetType() {
	case controller_agent.PinglistType_TOR_MESH:
		targets, err = s.pinglist.GenerateTorMeshPinglist(ctx, req.GetRequesterGid(), torID, planeID)
	case controller_agent.PinglistType_INTER_TOR:
		targets, err = s.pinglist.GenerateInterTorPinglist(ctx, req.GetRequesterGid(), torID, planeID)
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown pinglist type: %s", req.GetType().String())
	}

	if err != nil {
		log.Error().Err(err).
			Str("agentID", req.GetAgentId()).
			Str("type", req.GetType().String()).
			Msg("Failed to generate pinglist")

		return nil, status.Errorf(codes.Internal, "failed to generate pinglist: %v", err)
	}

	return &controller_agent.PinglistResponse{
		Targets: targets,
		Type:    req.GetType(),
	}, nil
}

// MaxTargetRnicInfoGIDs caps the GIDs one GetTargetRnicInfo request may
// carry: an agent resolves the flows of one RNIC per request, so a larger
// batch is almost certainly a bug.
const MaxTargetRnicInfoGIDs = 4096

// GetTargetRnicInfo resolves the destination GIDs of traced service flows
// into SERVICE_TRACING probe targets (see
// pinglist.PinglistGenerator.GenerateServiceTargets). GIDs that are not
// registered or that the requester must not probe are omitted from the
// response rather than reported as errors, because an RNIC without an agent
// is a normal sight in a service network.
func (s *ControllerService) GetTargetRnicInfo(
	ctx context.Context,
	req *controller_agent.TargetRnicInfoRequest,
) (*controller_agent.TargetRnicInfoResponse, error) {
	if req.GetAgentId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "agent_id is required")
	}
	if req.GetRequesterGid() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "requester_gid is required")
	}
	if err := validateGID("requester_gid", req.GetRequesterGid()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	if n := len(req.GetTargetGids()); n > MaxTargetRnicInfoGIDs {
		return nil, status.Errorf(codes.InvalidArgument,
			"too many target_gids: %d (max %d)", n, MaxTargetRnicInfoGIDs)
	}

	log.Debug().
		Str("agentID", req.GetAgentId()).
		Str("requesterGID", req.GetRequesterGid()).
		Int("targetGIDs", len(req.GetTargetGids())).
		Msg("Target RNIC info request")

	targets, err := s.pinglist.GenerateServiceTargets(ctx, req.GetRequesterGid(), req.GetTargetGids())
	if err != nil {
		log.Error().Err(err).
			Str("agentID", req.GetAgentId()).
			Msg("Failed to resolve service tracing targets")
		return nil, status.Errorf(codes.Internal, "failed to resolve target RNICs: %v", err)
	}
	return &controller_agent.TargetRnicInfoResponse{Targets: targets}, nil
}

// ReportProbeAnalysis ingests a batch of per-path window summaries reported by
// an agent and returns an ack carrying the number of SLO-violating summaries
// the analyzer detected. When no analyzer is configured, it accepts-and-drops
// (Accepted=false) so agents (which treat reporting as best-effort) are not
// forced to error.
func (s *ControllerService) ReportProbeAnalysis(
	ctx context.Context,
	req *controller_agent.ProbeAnalysisReport,
) (*controller_agent.ProbeAnalysisAck, error) {
	if req.GetAgentId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "agent_id is required")
	}
	// Only localization retains agent IDs alongside RNIC evidence.
	if s.sources != nil {
		if err := checkText("agent_id", req.GetAgentId(), maxFieldLen); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
	}

	if s.analyzer == nil {
		log.Debug().
			Str("agentID", req.GetAgentId()).
			Int("summaryCount", len(req.GetSummaries())).
			Msg("ReportProbeAnalysis received but analyzer is disabled; dropping")
		return &controller_agent.ProbeAnalysisAck{Accepted: false}, nil
	}

	if n := len(req.GetSummaries()); n > MaxSummariesPerReport {
		return nil, status.Errorf(codes.InvalidArgument,
			"too many summaries: %d (max %d)", n, MaxSummariesPerReport)
	}
	now := s.now()
	kept := make([]*controller_agent.PathSummary, 0, len(req.GetSummaries()))
	for _, sum := range req.GetSummaries() {
		if summaryAcceptable(sum, now) {
			kept = append(kept, sum)
		}
	}
	if dropped := len(req.GetSummaries()) - len(kept); dropped > 0 {
		log.Warn().
			Str("agentID", req.GetAgentId()).
			Int("dropped", dropped).
			Msg("Dropped malformed probe analysis summaries (oversized fields or future window)")
	}
	req.Summaries = kept

	violations := s.analyzer.Ingest(ctx, req)

	log.Debug().
		Str("agentID", req.GetAgentId()).
		Int("summaryCount", len(req.GetSummaries())).
		Int("sloViolations", violations).
		Msg("Ingested probe analysis report")

	return &controller_agent.ProbeAnalysisAck{
		Accepted:      true,
		SloViolations: uint32(violations),
	}, nil
}
