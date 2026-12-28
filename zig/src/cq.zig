// cq.zig - CQ polling thread and completion processing.
//
// This module implements the dedicated CQ poller thread that runs per queue.
// The poller is event-driven: it arms the CQ (ibv_req_notify_cq), drains it,
// and then sleeps in poll() on the queue's completion channel until the
// hardware raises the next completion event. An idle agent therefore costs
// no CPU here, and a completion is handled one interrupt/wakeup after it
// lands instead of up to one sleep interval later.
//
// If the provider cannot create a completion channel or arm the CQ, the
// poller falls back to busy polling with a ~50 microsecond sleep between
// polls (the pre-event-driven behavior), which costs ~1% of a CPU per queue.
//
// For receive completions, the poller parses the GRH and probe payload, builds
// a CompletionEvent, and pushes it into the SPSC ring buffer for consumption
// by the Go side. After each poll of the CQ that produced events it signals
// the ring's eventfd so the Go consumer can sleep instead of polling.
//
// For send completions, the poller extracts the timestamp and either signals
// the waiting sender thread via atomic variables on the UdQueue struct
// (synchronous sends), or, for the first ACK of an asynchronous ACK pair,
// writes the timestamp as T4 into the second ACK staged in the same send slot
// and posts it (see types.SendSlotMode and packet.zig sendAckPair).

const std = @import("std");
const types = @import("types.zig");
const wire = @import("wire.zig");
const ring = @import("ring.zig");
const memory = @import("memory.zig");
const c = types.c;

/// Scoped logger for CQ poller diagnostics. These are std.log.debug calls
/// (not std.debug.print), so by default (ReleaseSafe/ReleaseFast/ReleaseSmall,
/// which use log level .info) they compile out entirely -- logEnabled() is
/// evaluated at comptime, so there is zero per-completion runtime cost in
/// production builds. Only Debug builds (log level .debug) emit them.
const log = std.log.scoped(.cq_poller);

// ---------------------------------------------------------------------------
// GRH parsing
// ---------------------------------------------------------------------------

/// What the CQ poller needs from a Global Routing Header (GRH): the 40
/// bytes the hardware prepends to every UD receive buffer, in IPv6 header
/// format.
pub const GRHInfo = struct {
    /// Source GID (16 bytes) identifying the sender.
    source_gid: [16]u8,

    /// Flow label from the IPv6 header (lower 20 bits of the first 4-byte word).
    /// Used for ECMP path pinning in the R-Pingmesh protocol.
    flow_label: u32,
};

/// Parse the 40-byte GRH at the start of a UD receive buffer.
///
/// Standard GRH layout (IPv6 header format):
///   Bytes 0-3:   Version (4 bits) | Traffic Class (8 bits) | Flow Label (20 bits)
///   Bytes 4-5:   Payload Length
///   Byte  6:     Next Header
///   Byte  7:     Hop Limit
///   Bytes 8-23:  Source GID (128 bits)
///   Bytes 24-39: Destination GID (128 bits)
///
/// RoCEv2 over IPv4 fills the same 40 bytes differently: bytes 0-19 are zero
/// and bytes 20-39 hold the IPv4 header (source address at 32-35,
/// destination at 36-39). This is the RoCEv2/IPv4 layout in general, not a
/// soft-RoCE quirk: rdma_rxe and mlx5 both deliver it, and reading byte 0 as
/// an IP version nibble fails on both. The layout is detected by bytes 0-7
/// being zero and byte 20 carrying an IPv4 version nibble, and the source GID
/// is then built as the IPv4-mapped IPv6 address ::ffff:a.b.c.d. IPv4 has no
/// flow label, so the receiver always sees 0.
pub fn parseGRH(buf: [*]const u8) GRHInfo {
    const is_ipv4 = std.mem.allEqual(u8, buf[0..8], 0) and (buf[20] & 0xF0) == 0x40;
    if (is_ipv4) {
        var source_gid: [16]u8 = @splat(0);
        source_gid[10] = 0xff;
        source_gid[11] = 0xff;
        @memcpy(source_gid[12..16], buf[32..36]);
        return GRHInfo{ .source_gid = source_gid, .flow_label = 0 };
    }

    // The flow label is the low 20 bits of the first big-endian word.
    const word0 = std.mem.readInt(u32, buf[0..4], .big);
    return GRHInfo{
        .source_gid = buf[8..24].*,
        .flow_label = word0 & 0x000FFFFF,
    };
}

// ---------------------------------------------------------------------------
// Receive sanity checks
// ---------------------------------------------------------------------------

/// True when the UD completion is long enough to hold a GRH plus a full
/// 40-byte probe payload. Short completions can still succeed with the
/// configured QKEY; reading past byte_len would interpret stale slot bytes.
fn recvByteLenOK(byte_len: u32) bool {
    return byte_len >= types.GRH_SIZE + types.PROBE_PACKET_SIZE;
}

/// Return a recv slot to the hardware. Every recv completion, delivered or
/// dropped, ends here; a slot that cannot be reposted is lost until the
/// queue is recreated.
fn repostRecv(queue: *types.UdQueue, slot_index: u32) void {
    memory.postRecvBuffer(queue.qp, queue.recv_bufs.mr, queue.recv_bufs.buf, slot_index) catch {
        log.warn("@{x} failed to repost recv slot={d}", .{ @intFromPtr(queue), slot_index });
    };
}

// ---------------------------------------------------------------------------
// CQ poller thread management
// ---------------------------------------------------------------------------

/// Start the CQ poller thread for the given queue.
///
/// Sets queue.running to true and spawns a std.Thread that runs cqPollerLoop.
/// The thread handle is stored in queue.cq_thread for later joining.
pub fn startCqPollerThread(queue: *types.UdQueue) !void {
    queue.running.store(true, .release);
    queue.cq_thread = try std.Thread.spawn(.{}, cqPollerLoop, .{queue});
}

/// Stop the CQ poller thread and wait for it to exit.
///
/// Sets queue.running to false, wakes the poller out of poll() through
/// wake_fd, and joins the thread. Without a wake_fd the event-mode poller
/// still exits within CQ_EVENT_WAIT_TIMEOUT_MS; the busy-poll fallback exits
/// after its next ~50 microsecond sleep.
pub fn stopCqPollerThread(queue: *types.UdQueue) void {
    queue.running.store(false, .release);
    if (queue.wake_fd >= 0) {
        const one: u64 = 1;
        _ = c.write(queue.wake_fd, &one, @sizeOf(u64));
    }

    if (queue.cq_thread) |thread| {
        thread.join();
        queue.cq_thread = null;
    }
}

// ---------------------------------------------------------------------------
// CQ poller loop (thread entry point)
// ---------------------------------------------------------------------------

/// Upper bound on one poll() sleep in event mode. Completions never wait for
/// this timeout -- they wake the poller through the completion channel. It
/// is a safety net: if a provider ever failed to raise an event for an armed
/// CQ, the poller still re-arms and drains the CQ this often. 100 ms keeps
/// that cost at 10 wakeups/s per queue while bounding the damage well under
/// the 1 s send/ACK timeouts used by the Go side.
const CQ_EVENT_WAIT_TIMEOUT_MS: c_int = 100;

/// Sleep between polls in the busy-poll fallback.
const BUSY_POLL_SLEEP_NS: c_long = 50_000;

/// Main loop for the CQ poller thread.
///
/// Runs the event-driven loop when the queue has a usable completion
/// channel, otherwise the busy-poll fallback. Either loop continues until
/// queue.running is set to false.
fn cqPollerLoop(queue: *types.UdQueue) void {
    log.debug("thread started for queue @{x} (cq_events={})", .{ @intFromPtr(queue), queue.uses_cq_events.load(.monotonic) });
    if (queue.uses_cq_events.load(.monotonic)) {
        eventPollerLoop(queue);
    }
    // Event mode returns early only when re-arming failed; finish the
    // queue's lifetime in busy-poll mode so completions keep flowing.
    if (queue.running.load(.acquire)) {
        busyPollerLoop(queue);
    }
    log.debug("@{x} exiting", .{@intFromPtr(queue)});
}

/// Event-driven poller loop.
///
/// Each iteration arms the CQ BEFORE draining it. Any completion that lands
/// after the arm -- including one racing with the final empty poll --
/// raises a channel event, so the poll() below cannot sleep through it (no
/// lost wakeup). Completions that arrived before the arm are drained here
/// and may also produce one spurious event, which costs a single extra
/// wakeup that finds the CQ empty.
///
/// Returns when queue.running becomes false, or (after clearing
/// queue.uses_cq_events) when the provider refuses to re-arm the CQ.
fn eventPollerLoop(queue: *types.UdQueue) void {
    const base_cq = c.ibv_cq_ex_to_cq(queue.cq) orelse {
        queue.uses_cq_events.store(false, .monotonic);
        return;
    };
    const channel = queue.comp_channel orelse {
        queue.uses_cq_events.store(false, .monotonic);
        return;
    };

    while (queue.running.load(.acquire)) {
        if (c.ibv_req_notify_cq(base_cq, 0) != 0) {
            log.warn("@{x} ibv_req_notify_cq failed; falling back to busy polling", .{@intFromPtr(queue)});
            queue.uses_cq_events.store(false, .monotonic);
            return;
        }

        // Do not sleep after a drain that a stop cut short: the CQ may not
        // be empty then.
        if (!drainCq(queue)) return;

        waitForCqEvent(queue, channel);
    }
}

/// Sleep until the CQ raises a completion event, the shutdown eventfd is
/// written, or CQ_EVENT_WAIT_TIMEOUT_MS elapses. A consumed CQ event is
/// acknowledged immediately so ibv_destroy_cq() never blocks on unacked
/// events at teardown.
fn waitForCqEvent(queue: *types.UdQueue, channel: *c.ibv_comp_channel) void {
    var fds = [2]c.struct_pollfd{
        .{ .fd = channel.fd, .events = c.POLLIN, .revents = 0 },
        // A negative fd is ignored by poll(), so a missing wake_fd only
        // delays shutdown until the timeout.
        .{ .fd = queue.wake_fd, .events = c.POLLIN, .revents = 0 },
    };
    const ready = c.poll(&fds, fds.len, CQ_EVENT_WAIT_TIMEOUT_MS);
    if (ready <= 0) {
        // Timeout or EINTR: the caller re-arms and drains, which is always
        // safe.
        return;
    }
    if ((fds[0].revents & c.POLLIN) != 0) {
        var ev_cq: ?*c.ibv_cq = null;
        var ev_ctx: ?*anyopaque = null;
        // The channel fd is non-blocking (queue.zig createCompChannel), so a
        // spurious readiness returns -1/EAGAIN instead of blocking.
        if (c.ibv_get_cq_event(channel, &ev_cq, &ev_ctx) == 0) {
            if (ev_cq) |cq_ptr| c.ibv_ack_cq_events(cq_ptr, 1);
        }
    }
}

/// Drain every available completion from the queue's CQ. Returns true once
/// the CQ was found empty, or false if queue.running became false first.
///
/// Each poll consumes at most MAX_POLL_BATCH completions. After it, the Go
/// consumer is woken if the poll pushed any event into the ring, and running
/// is checked. Neither may wait until the CQ is empty: while completions
/// arrive as fast as they are read, that never happens, and the consumer
/// would sleep beside a filling ring and a stop would not end.
///
/// The notification is sent in busy mode too: a queue that started in event
/// mode and fell back at runtime still has a Go consumer blocked on the
/// eventfd, and the write costs one syscall per poll that
/// produced events, not one per event.
fn drainCq(queue: *types.UdQueue) bool {
    while (queue.running.load(.acquire)) {
        const produced_before: u64 = if (queue.event_ring) |r| r.producedCount() else 0;
        const consumed = pollCqCompletions(queue, queue.cq);
        if (queue.event_ring) |r| {
            if (r.producedCount() != produced_before) r.notify();
        }
        if (consumed == 0) return true;
    }
    return false;
}

/// Busy-poll fallback loop, used when CQ events are unavailable.
///
/// Polls the CQ, then sleeps ~50 microseconds. Costs roughly 1% of a CPU
/// per queue even when idle, which is why event mode is preferred.
fn busyPollerLoop(queue: *types.UdQueue) void {
    while (queue.running.load(.acquire)) {
        if (!drainCq(queue)) return;

        // libc nanosleep: std.Thread.sleep was removed in Zig 0.16 (sleeping
        // now goes through std.Io, which this C-ABI library does not carry).
        const req: types.c.struct_timespec = .{ .tv_sec = 0, .tv_nsec = BUSY_POLL_SLEEP_NS };
        _ = types.c.nanosleep(&req, null);
    }
}

/// Poll a single CQ for all available completions.
///
/// With hardware timestamps the extended API (ibv_start_poll / ibv_next_poll
/// / ibv_end_poll) is used so ibv_wc_read_completion_wallclock_ns() can read
/// them. With software timestamps the classic ibv_poll_cq() is used instead:
/// some rdma_rxe versions re-deliver a completion on every ibv_start_poll()
/// because ibv_end_poll() does not consume it.
///
/// Returns the number of work completions consumed (0 when the CQ is empty).
fn pollCqCompletions(queue: *types.UdQueue, cq: *c.ibv_cq_ex) usize {
    var pending = PendingSecondAcks{};
    const n = if (queue.uses_sw_timestamps)
        pollCqClassic(queue, cq, &pending)
    else
        pollCqExtended(queue, cq, &pending);
    // Post the second ACKs only after the poll session has ended
    // (ibv_end_poll in the extended path), so no send is posted while the
    // provider is in the middle of iterating the CQ.
    finishPoll(queue, &pending, Verbs);
    return n;
}

/// Do what a poll left behind. The send queue is repaired first: a second ACK
/// posted before that would only be flushed.
fn finishPoll(queue: *types.UdQueue, pending: *const PendingSecondAcks, comptime verbs: type) void {
    if (pending.send_failed) repairSendQueue(queue, verbs);
    flushPendingSecondAcks(queue, pending);
}

// ---------------------------------------------------------------------------
// Send queue repair
// ---------------------------------------------------------------------------

/// The verbs repairSendQueue() calls; its tests pass a substitute.
const Verbs = struct {
    fn queryQp(qp: *c.ibv_qp, attr: *c.ibv_qp_attr, mask: c_int, init_attr: *c.ibv_qp_init_attr) c_int {
        return c.ibv_query_qp(qp, attr, mask, init_attr);
    }
    fn modifyQp(qp: *c.ibv_qp, attr: *c.ibv_qp_attr, mask: c_int) c_int {
        return c.ibv_modify_qp(qp, attr, mask);
    }
};

/// Move the QP back to RTS if a failed send stopped its send queue.
///
/// A send that completes with an error can take a UD QP to the send queue
/// error state (SQE). It still receives there, but every later send is
/// flushed with an error until somebody moves the QP back, so without this
/// the queue would stay mute for good. Receives, the QPN and the CQ are not
/// touched. A send that fails before the repair completes with an error, too,
/// which leads here again: so a failed repair, or a query that is ahead of
/// the state change, is retried with the next send.
///
/// The transition names SQE as the current state because the driver may still
/// believe that the QP is in RTS. The sender thread may post at the same time;
/// verbs calls on one QP are thread-safe.
///
/// A QP in the error state (ERR) is not repaired: that needs a reset, which
/// loses the posted receives. It is logged once.
fn repairSendQueue(queue: *types.UdQueue, comptime verbs: type) void {
    if (queue.qp_failed) return;

    var attr = std.mem.zeroes(c.ibv_qp_attr);
    var init_attr = std.mem.zeroes(c.ibv_qp_init_attr);
    const query_ret = verbs.queryQp(queue.qp, &attr, c.IBV_QP_STATE, &init_attr);
    if (query_ret != 0) {
        log.debug("@{x} ibv_query_qp() failed with errno={d}", .{ @intFromPtr(queue), query_ret });
        return;
    }
    if (attr.qp_state == c.IBV_QPS_ERR) {
        queue.qp_failed = true;
        log.warn("QP {d} is in the error state after a failed send; it stays unusable until the agent restarts", .{queue.qpn});
        return;
    }
    if (attr.qp_state != c.IBV_QPS_SQE) return;

    attr = std.mem.zeroes(c.ibv_qp_attr);
    attr.qp_state = c.IBV_QPS_RTS;
    attr.cur_qp_state = c.IBV_QPS_SQE;
    const modify_ret = verbs.modifyQp(queue.qp, &attr, c.IBV_QP_STATE | c.IBV_QP_CUR_STATE);

    // Log the 1st, 2nd, 4th, 8th, ... time: every send may fail.
    queue.send_queue_repairs += 1;
    if (std.math.isPowerOfTwo(queue.send_queue_repairs)) {
        if (modify_ret == 0) {
            log.warn("QP {d}: a failed send stopped the send queue; restarted it (attempt {d})", .{ queue.qpn, queue.send_queue_repairs });
        } else {
            log.warn("QP {d}: a failed send stopped the send queue; restarting it failed with errno={d} (attempt {d})", .{ queue.qpn, modify_ret, queue.send_queue_repairs });
        }
    }
}

// ---------------------------------------------------------------------------
// Asynchronous ACK pairs
// ---------------------------------------------------------------------------

/// What one CQ poll leaves to do once it ends: the second ACKs whose first ACK
/// completed, and a look at the QP if a send failed. A slot has at most one WR in flight and its
/// second ACK is posted only by the flush, so a slot appears at most once
/// and NUM_SEND_SLOTS entries always suffice.
pub const PendingSecondAcks = struct {
    slots: [types.NUM_SEND_SLOTS]u32 = undefined,
    t4_ns: [types.NUM_SEND_SLOTS]u64 = undefined,
    len: usize = 0,
    /// A send completed with an error (see repairSendQueue).
    send_failed: bool = false,

    /// Queue slot's second ACK with T4 = t4_ns. Returns false when full,
    /// which the invariant above rules out; the caller then fails the pair.
    pub fn add(self: *PendingSecondAcks, slot: u32, t4_ns: u64) bool {
        if (self.len >= self.slots.len) return false;
        self.slots[self.len] = slot;
        self.t4_ns[self.len] = t4_ns;
        self.len += 1;
        return true;
    }
};

/// Write t4_ns into the T4 field of the second ACK staged in a send slot.
pub fn stampStagedSecondAck(slot_ptr: [*]u8, t4_ns: u64) void {
    wire.writeT4(@ptrCast(slot_ptr + types.SECOND_ACK_SLOT_OFFSET), t4_ns);
}

/// Post every queued second ACK: stamp T4, switch the slot to
/// AsyncSecondAck and post the staged packet on the slot's AH. A pair whose
/// second ACK cannot be posted is counted as failed and its slot reclaimed.
fn flushPendingSecondAcks(queue: *types.UdQueue, pending: *const PendingSecondAcks) void {
    for (pending.slots[0..pending.len], pending.t4_ns[0..pending.len]) |slot, t4_ns| {
        const slot_ptr = memory.getSlotPtr(queue.send_bufs.buf, slot, types.NUM_SEND_SLOTS) catch {
            failAsyncAck(queue, slot);
            continue;
        };
        const ah = queue.sendSlotAh(slot) orelse {
            failAsyncAck(queue, slot);
            continue;
        };
        stampStagedSecondAck(slot_ptr, t4_ns);
        queue.setSendSlotMode(slot, .AsyncSecondAck);
        memory.postUdSend(
            queue.qp,
            queue.send_bufs.mr,
            slot_ptr + types.SECOND_ACK_SLOT_OFFSET,
            slot,
            ah,
            queue.send_slot_remote_qpn[slot],
        ) catch {
            log.debug("@{x} failed to post second ACK on slot={d}", .{ @intFromPtr(queue), slot });
            failAsyncAck(queue, slot);
        };
    }
}

/// Count a failed asynchronous ACK pair and release its slot and AH.
fn failAsyncAck(queue: *types.UdQueue, slot: u32) void {
    _ = queue.async_ack_failures.fetchAdd(1, .monotonic);
    queue.releaseSendSlot(slot);
}

/// Maximum completions consumed by one poll session (classic ibv_poll_cq call
/// or extended start/next/end sequence). Bounding it lets pollCqCompletions
/// post the second ACKs queued during the session, and drainCq wake the Go
/// consumer and see a stop, promptly under sustained load, instead of only
/// once the CQ runs empty.
const MAX_POLL_BATCH = 32;

/// Classic CQ polling using ibv_poll_cq().
///
/// Converts the extended CQ handle to a base CQ, calls ibv_poll_cq() to
/// drain up to 32 completions at once, and dispatches each to
/// dispatchClassicWc().
fn pollCqClassic(queue: *types.UdQueue, cq: *c.ibv_cq_ex, pending: *PendingSecondAcks) usize {
    const base_cq = c.ibv_cq_ex_to_cq(cq) orelse return 0;
    var wc_buf: [MAX_POLL_BATCH]c.ibv_wc = undefined;
    const n = c.ibv_poll_cq(base_cq, MAX_POLL_BATCH, &wc_buf[0]);
    if (n <= 0) return 0;
    const count: usize = @intCast(n);
    var i: usize = 0;
    while (i < count) : (i += 1) {
        dispatchClassicWc(queue, &wc_buf[i], pending);
    }
    return count;
}

/// Dispatch a classic ibv_wc completion to the appropriate handler.
///
/// Completions are classified by wr_id (types.isSendWrId), never by opcode:
/// libibverbs leaves wc.opcode undefined unless status == IBV_WC_SUCCESS, so
/// a flushed or errored CQE must still reach signalSendCompletion (which
/// fails a synchronous sender fast and reclaims an asynchronous ACK pair's
/// slot) or the recv repost path.
fn dispatchClassicWc(queue: *types.UdQueue, wc: *const c.ibv_wc, pending: *PendingSecondAcks) void {
    const status: i32 = @intCast(wc.status);
    if (types.isSendWrId(wc.wr_id)) {
        log.debug("@{x} SEND (classic) status={d}", .{ @intFromPtr(queue), status });
        signalSendCompletion(queue, wc.wr_id, types.monotonicNs(), status, pending);
    } else if (wc.status == c.IBV_WC_SUCCESS) {
        log.debug("@{x} RECV (classic) status={d}", .{ @intFromPtr(queue), status });
        processRecvClassic(queue, wc);
    } else {
        repostFailedRecv(queue, wc.wr_id, status);
    }
}

/// Repost the slot of a failed recv completion (e.g. IBV_WC_WR_FLUSH_ERR on
/// teardown, or a transient link error). The completion still owns one of
/// NUM_RECV_SLOTS; without the repost that slot is lost until the queue is
/// recreated, and repeated errors would starve the recv queue.
fn repostFailedRecv(queue: *types.UdQueue, wr_id: u64, status: i32) void {
    const slot_index = types.wrIdSlot(wr_id);
    log.warn("@{x} RECV completion error status={d}, reposting slot={d}", .{ @intFromPtr(queue), status, slot_index });
    repostRecv(queue, slot_index);
}

/// Process a successful receive completion from the classic ibv_wc path.
fn processRecvClassic(queue: *types.UdQueue, wc: *const c.ibv_wc) void {
    deliverRecv(queue, .{
        .slot_index = types.wrIdSlot(wc.wr_id),
        .timestamp_ns = types.monotonicNs(),
        .src_qp = wc.src_qp,
        .has_grh = (wc.wc_flags & c.IBV_WC_GRH) != 0,
        .byte_len = wc.byte_len,
    });
}

/// Extended CQ polling using ibv_start_poll / ibv_next_poll / ibv_end_poll.
///
/// Used only when the device supports hardware wallclock timestamps
/// (uses_sw_timestamps == false).
fn pollCqExtended(queue: *types.UdQueue, cq: *c.ibv_cq_ex, pending: *PendingSecondAcks) usize {
    var poll_attr = std.mem.zeroes(c.ibv_poll_cq_attr);

    const ret_start = c.ibv_start_poll(cq, &poll_attr);
    if (ret_start != 0) {
        // ENOENT means no completions available - this is normal
        return 0;
    }

    // Process the first completion
    dispatchCompletion(queue, cq, pending);
    var count: usize = 1;

    // Process remaining completions, at most MAX_POLL_BATCH per poll
    // session: the session must end (and the queued second ACKs be posted)
    // even if completions keep arriving faster than they are drained.
    // drainCq() polls again until the CQ is empty.
    while (count < MAX_POLL_BATCH and c.ibv_next_poll(cq) == 0) {
        dispatchCompletion(queue, cq, pending);
        count += 1;
    }

    c.ibv_end_poll(cq);
    return count;
}

/// Dispatch a single extended-CQ work completion to the appropriate handler.
/// Classified by wr_id for the same reason as dispatchClassicWc.
fn dispatchCompletion(queue: *types.UdQueue, cq: *c.ibv_cq_ex, pending: *PendingSecondAcks) void {
    const status: i32 = @intCast(cq.status);
    if (types.isSendWrId(cq.wr_id)) {
        log.debug("@{x} SEND completion status={d}", .{ @intFromPtr(queue), status });
        processSendCompletion(queue, cq, pending);
    } else if (status == c.IBV_WC_SUCCESS) {
        log.debug("@{x} RECV completion status={d}", .{ @intFromPtr(queue), status });
        processRecvCompletion(queue, cq);
    } else {
        repostFailedRecv(queue, cq.wr_id, status);
    }
}

// ---------------------------------------------------------------------------
// Receive completion processing
// ---------------------------------------------------------------------------

/// Process a successful receive completion from the extended CQ path.
///
/// src_qp and byte_len are CQE fields requested at CQ creation
/// (IBV_WC_EX_WITH_SRC_QP / _BYTE_LEN); wc_flags is a core field that
/// ibv_wc_read_wc_flags() reads unconditionally.
fn processRecvCompletion(queue: *types.UdQueue, cq: *c.ibv_cq_ex) void {
    deliverRecv(queue, .{
        .slot_index = types.wrIdSlot(cq.wr_id),
        .timestamp_ns = getCompletionTimestamp(queue, cq),
        .src_qp = c.ibv_wc_read_src_qp(cq),
        .has_grh = (c.ibv_wc_read_wc_flags(cq) & c.IBV_WC_GRH) != 0,
        .byte_len = c.ibv_wc_read_byte_len(cq),
    });
}

/// The inputs of a successful recv completion that the classic and extended
/// CQ APIs expose differently. Everything after reading them is shared.
const RecvCompletion = struct {
    slot_index: u32,
    /// HW wallclock or SW CLOCK_MONOTONIC timestamp of the completion.
    timestamp_ns: u64,
    src_qp: u32,
    /// IBV_WC_GRH: the driver wrote a GRH into the slot. Without it the
    /// sender's GID is unknown.
    has_grh: bool,
    byte_len: u32,
};

/// Deliver a successful recv completion to Go: parse the GRH and the probe
/// payload, push a CompletionEvent into the event ring, and repost the slot.
/// A completion without a GRH, shorter than GRH + packet (the rest of the
/// slot would be stale bytes from an earlier recv) or with an unknown wire
/// version is dropped; its slot is reposted all the same.
fn deliverRecv(queue: *types.UdQueue, rc: RecvCompletion) void {
    const slot_ptr = memory.getSlotPtr(queue.recv_bufs.buf, rc.slot_index, types.NUM_RECV_SLOTS) catch return;
    defer repostRecv(queue, rc.slot_index);

    if (!rc.has_grh or !recvByteLenOK(rc.byte_len)) return;
    const grh_info = parseGRH(slot_ptr);
    const pkt = wire.deserializeProbePacket(@ptrCast(slot_ptr + types.GRH_SIZE)) orelse return;

    const event = recvEvent(&pkt, &grh_info, &rc);
    if (queue.event_ring) |event_ring| {
        _ = event_ring.push(&event);
    }
}

/// Build the event Go receives for a probe or ACK.
fn recvEvent(pkt: *const wire.ProbePacket, grh_info: *const GRHInfo, rc: *const RecvCompletion) ring.CompletionEvent {
    return ring.CompletionEvent{
        .sequence_num = pkt.sequence_num,
        .t1 = pkt.t1,
        .t3 = pkt.t3,
        .t4 = pkt.t4,
        .is_ack = pkt.msg_type,
        .ack_type = pkt.ack_type,
        .flags = 0,
        ._pad = 0,
        .timestamp_ns = rc.timestamp_ns,
        .source_gid = .{ .raw = grh_info.source_gid },
        .source_qpn = rc.src_qp,
        .flow_label = grh_info.flow_label,
        .status = c.IBV_WC_SUCCESS,
        .is_send = 0,
        ._pad2 = [_]u8{ 0, 0, 0 },
    };
}

// ---------------------------------------------------------------------------
// Send completion processing
// ---------------------------------------------------------------------------

/// Process a single send completion (extended CQ path).
///
/// Extracts the timestamp, status, and wr_id from the completion and hands
/// them to signalSendCompletion().
pub fn processSendCompletion(queue: *types.UdQueue, cq: *c.ibv_cq_ex, pending: *PendingSecondAcks) void {
    const timestamp_ns: u64 = getCompletionTimestamp(queue, cq);
    const status: i32 = @intCast(cq.status);
    signalSendCompletion(queue, cq.wr_id, timestamp_ns, status, pending);
}

/// Handle a send completion according to its slot's SendSlotMode.
///
/// AsyncFirstAck: on success, queue the slot's staged second ACK with
/// T4 = timestamp_ns; the slot and AH stay allocated for it. On error, count
/// the pair as failed and reclaim the slot.
/// AsyncSecondAck: reclaim the slot (counting an error status as a failure).
/// Neither touches the mailbox, so asynchronous pairs never disturb a
/// synchronous waiter on the same queue.
/// Sync: publish the completed send's result to the waiting sender, then
/// free its slot, as follows.
///
/// The slot is freed here (not by the sender) so that a late completion for a
/// timed-out send still returns its slot for reuse. The completed wr_id is
/// stored after the timestamp/status with release ordering: the waiter in
/// waitSendCompletion() spins on send_completion_wr_id with acquire ordering,
/// so it only observes the timestamp/status once its own wr_id is published.
///
/// The slot is freed only after that. Freed first, a late completion of a
/// timed-out send could lose the CPU between the two: the sender would take
/// the same slot for its next send, reset the mailbox and post, and the late
/// completion would then publish that slot's wr_id, which the new waiter
/// matches, returning the old send's T2 and status as its own. See the
/// mailbox invariant comment in types.zig.
fn signalSendCompletion(queue: *types.UdQueue, wr_id: u64, timestamp_ns: u64, status: i32, pending: *PendingSecondAcks) void {
    const slot_index = types.wrIdSlot(wr_id);
    if (status != 0) pending.send_failed = true;
    switch (queue.sendSlotMode(slot_index)) {
        .AsyncFirstAck => {
            if (status == 0 and pending.add(slot_index, timestamp_ns)) return;
            log.debug("@{x} first ACK completion status={d} on slot={d}", .{ @intFromPtr(queue), status, slot_index });
            failAsyncAck(queue, slot_index);
            return;
        },
        .AsyncSecondAck => {
            if (status != 0) {
                log.debug("@{x} second ACK completion status={d} on slot={d}", .{ @intFromPtr(queue), status, slot_index });
                _ = queue.async_ack_failures.fetchAdd(1, .monotonic);
            }
            queue.releaseSendSlot(slot_index);
            return;
        },
        .Sync => {},
    }
    queue.send_completion_timestamp.store(timestamp_ns, .monotonic);
    queue.send_completion_status.store(status, .monotonic);
    // This release pairs with the sender's acquire load and makes the
    // timestamp/status above visible once the wr_id matches.
    queue.send_completion_wr_id.store(wr_id, .release);

    // This is the matching completion for the posted WR, so the AH is no
    // longer referenced and the slot can be released: only now, after the
    // result is published, may a new send reuse the slot and its wr_id.
    queue.releaseSendSlot(slot_index);
}

// ---------------------------------------------------------------------------
// Timestamp helpers
// ---------------------------------------------------------------------------

/// The completion's timestamp: the NIC wallclock from the extended CQ, or
/// CLOCK_MONOTONIC at poll time (same domain as T1 and the Go side's T6)
/// when the queue fell back to software timestamps.
fn getCompletionTimestamp(queue: *types.UdQueue, cq: *c.ibv_cq_ex) u64 {
    if (queue.uses_sw_timestamps) return types.monotonicNs();
    return c.ibv_wc_read_completion_wallclock_ns(cq);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "parseGRH extracts source and dest GID" {
    // Construct a minimal 40-byte GRH
    var grh: [40]u8 = @splat(0);

    // Version=6, TC=0, Flow Label=0x12345
    // First 4 bytes: 0110 0000 | 0000 0001 | 0010 0011 | 0100 0101
    grh[0] = 0x60; // version=6, tc high=0
    grh[1] = 0x01; // tc low=0, flow label high=1
    grh[2] = 0x23; // flow label mid
    grh[3] = 0x45; // flow label low

    // Source GID: fe80::1 (bytes 8-23)
    grh[8] = 0xfe;
    grh[9] = 0x80;
    grh[23] = 0x01;

    // Dest GID: fe80::2 (bytes 24-39)
    grh[24] = 0xfe;
    grh[25] = 0x80;
    grh[39] = 0x02;

    const info = parseGRH(&grh);

    // Check flow label (lower 20 bits of 0x60012345 = 0x12345)
    try std.testing.expectEqual(@as(u32, 0x12345), info.flow_label);

    // Check source GID
    try std.testing.expectEqual(@as(u8, 0xfe), info.source_gid[0]);
    try std.testing.expectEqual(@as(u8, 0x80), info.source_gid[1]);
    try std.testing.expectEqual(@as(u8, 0x01), info.source_gid[15]);
    try std.testing.expectEqual(@as(u8, 0x00), info.source_gid[14]);
}

test "parseGRH decodes a RoCEv2-over-IPv4 header as an IPv4-mapped GID" {
    var grh: [40]u8 = @splat(0);
    grh[20] = 0x45; // IPv4, IHL 5
    grh[32] = 10; // source 10.200.0.2
    grh[33] = 200;
    grh[34] = 0;
    grh[35] = 2;
    grh[36] = 10; // destination 10.200.0.1
    grh[37] = 200;
    grh[38] = 0;
    grh[39] = 1;

    const info = parseGRH(&grh);
    const want = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 200, 0, 2 };
    try std.testing.expectEqualSlices(u8, &want, &info.source_gid);
    try std.testing.expectEqual(@as(u32, 0), info.flow_label);
}

test "parseGRH flow label zero" {
    var grh: [40]u8 = @splat(0);
    grh[0] = 0x60; // version=6

    const info = parseGRH(&grh);
    try std.testing.expectEqual(@as(u32, 0), info.flow_label);
}

test "parseGRH flow label max (20 bits)" {
    var grh: [40]u8 = @splat(0);
    // Flow label = 0xFFFFF (20 bits all set)
    // First 4 bytes: 0110 0000 | 0000 1111 | 1111 1111 | 1111 1111
    grh[0] = 0x60;
    grh[1] = 0x0F;
    grh[2] = 0xFF;
    grh[3] = 0xFF;

    const info = parseGRH(&grh);
    try std.testing.expectEqual(@as(u32, 0xFFFFF), info.flow_label);
}

test "recvByteLenOK requires GRH plus probe payload" {
    const need: u32 = types.GRH_SIZE + types.PROBE_PACKET_SIZE;
    try std.testing.expect(!recvByteLenOK(need - 1));
    try std.testing.expect(recvByteLenOK(need));
    try std.testing.expect(recvByteLenOK(need + 16));
}

test "PendingSecondAcks holds one entry per send slot" {
    var pending = PendingSecondAcks{};
    var i: u32 = 0;
    while (i < types.NUM_SEND_SLOTS) : (i += 1) {
        try std.testing.expect(pending.add(i, 1000 + i));
    }
    try std.testing.expect(!pending.add(0, 1));
    try std.testing.expectEqual(@as(usize, types.NUM_SEND_SLOTS), pending.len);
    try std.testing.expectEqual(@as(u32, 3), pending.slots[3]);
    try std.testing.expectEqual(@as(u64, 1003), pending.t4_ns[3]);
}

test "stampStagedSecondAck writes T4 big-endian into the staged packet only" {
    var slot: [types.SLOT_SIZE]u8 = @splat(0xAA);
    stampStagedSecondAck(&slot, 0x0102030405060708);
    const at = types.SECOND_ACK_SLOT_OFFSET + wire.OFFSET_T4;
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), std.mem.readInt(u64, slot[at..][0..8], .big));
    // The first ACK and the rest of the staged packet are untouched.
    for (slot[0..at]) |b| try std.testing.expectEqual(@as(u8, 0xAA), b);
    for (slot[at + 8 ..]) |b| try std.testing.expectEqual(@as(u8, 0xAA), b);
}

/// A UdQueue for dispatch tests: every send slot free, no verbs objects.
/// Only paths that never touch qp/MRs may run on it (send-side bookkeeping;
/// destroySendSlotAh is a no-op while no AH is stored).
fn testQueue() types.UdQueue {
    var queue: types.UdQueue = undefined;
    queue.send_slot_ah = @splat(std.atomic.Value(usize).init(0));
    queue.send_slot_states = @splat(std.atomic.Value(u8).init(@backingInt(types.SlotState.Free)));
    queue.send_slot_modes = @splat(std.atomic.Value(u8).init(@backingInt(types.SendSlotMode.Sync)));
    queue.send_slot_remote_qpn = @splat(0);
    queue.async_ack_failures = std.atomic.Value(u64).init(0);
    queue.send_queue_repairs = 0;
    queue.qp_failed = false;
    queue.qpn = 7;
    queue.send_completion_wr_id = std.atomic.Value(u64).init(types.SEND_WR_ID_NONE);
    queue.send_completion_timestamp = std.atomic.Value(u64).init(0);
    queue.send_completion_status = std.atomic.Value(i32).init(0);
    return queue;
}

fn slotState(queue: *types.UdQueue, slot: u32) types.SlotState {
    return @fromBackingInt(queue.send_slot_states[slot].load(.acquire));
}

test "an errored send completion with an unset opcode still reaches the mailbox" {
    var queue = testQueue();
    const slot = queue.allocSendSlot() orelse return error.TestUnexpectedResult;
    queue.setSendSlotMode(slot, .Sync);

    var wc = std.mem.zeroes(c.ibv_wc);
    wc.wr_id = types.sendWrId(slot);
    wc.status = c.IBV_WC_WR_FLUSH_ERR;
    // The provider leaves opcode undefined on error; make it the value that
    // would misroute the completion if the dispatcher looked at it.
    wc.opcode = c.IBV_WC_RECV;
    var pending = PendingSecondAcks{};
    dispatchClassicWc(&queue, &wc, &pending);

    try std.testing.expectEqual(types.SlotState.Free, slotState(&queue, slot));
    try std.testing.expectEqual(wc.wr_id, queue.send_completion_wr_id.load(.acquire));
    try std.testing.expectEqual(@as(i32, @intCast(c.IBV_WC_WR_FLUSH_ERR)), queue.send_completion_status.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), pending.len);
}

test "an errored first-ACK completion fails the pair and reclaims its slot" {
    var queue = testQueue();
    const slot = queue.allocSendSlot() orelse return error.TestUnexpectedResult;
    queue.setSendSlotMode(slot, .AsyncFirstAck);

    var wc = std.mem.zeroes(c.ibv_wc);
    wc.wr_id = types.sendWrId(slot);
    wc.status = c.IBV_WC_WR_FLUSH_ERR;
    wc.opcode = c.IBV_WC_RECV;
    var pending = PendingSecondAcks{};
    dispatchClassicWc(&queue, &wc, &pending);

    try std.testing.expectEqual(types.SlotState.Free, slotState(&queue, slot));
    try std.testing.expectEqual(types.SendSlotMode.Sync, queue.sendSlotMode(slot));
    try std.testing.expectEqual(@as(u64, 1), queue.async_ack_failures.load(.monotonic));
    // The poll ends with a look at the state of the QP.
    try std.testing.expect(pending.send_failed);
    // Asynchronous pairs never touch the mailbox.
    try std.testing.expectEqual(types.SEND_WR_ID_NONE, queue.send_completion_wr_id.load(.acquire));
}

test "a successful first-ACK completion queues the second ACK and keeps the slot" {
    var queue = testQueue();
    const slot = queue.allocSendSlot() orelse return error.TestUnexpectedResult;
    queue.setSendSlotMode(slot, .AsyncFirstAck);

    var wc = std.mem.zeroes(c.ibv_wc);
    wc.wr_id = types.sendWrId(slot);
    wc.status = c.IBV_WC_SUCCESS;
    wc.opcode = c.IBV_WC_SEND;
    var pending = PendingSecondAcks{};
    dispatchClassicWc(&queue, &wc, &pending);

    try std.testing.expectEqual(types.SlotState.InUse, slotState(&queue, slot));
    try std.testing.expectEqual(@as(usize, 1), pending.len);
    try std.testing.expectEqual(slot, pending.slots[0]);
    try std.testing.expect(!pending.send_failed);
    try std.testing.expectEqual(@as(u64, 0), queue.async_ack_failures.load(.monotonic));
}

/// A QP in a given state for repairSendQueue().
const FakeVerbs = struct {
    var state: c_uint = 0;
    var query_ret: c_int = 0;
    var modify_ret: c_int = 0;
    var queries: usize = 0;
    var modifies: usize = 0;

    fn reset(qp_state: c_uint) void {
        state = qp_state;
        query_ret = 0;
        modify_ret = 0;
        queries = 0;
        modifies = 0;
    }

    fn queryQp(_: *c.ibv_qp, attr: *c.ibv_qp_attr, mask: c_int, _: *c.ibv_qp_init_attr) c_int {
        queries += 1;
        if (query_ret != 0) return query_ret;
        std.debug.assert(mask & c.IBV_QP_STATE != 0);
        attr.qp_state = state;
        return 0;
    }

    /// Accepts only the one transition the repair may ask for.
    fn modifyQp(_: *c.ibv_qp, attr: *c.ibv_qp_attr, mask: c_int) c_int {
        modifies += 1;
        if (modify_ret != 0) return modify_ret;
        if (mask != c.IBV_QP_STATE | c.IBV_QP_CUR_STATE or attr.cur_qp_state != state or
            state != c.IBV_QPS_SQE or attr.qp_state != c.IBV_QPS_RTS) return 22;
        state = attr.qp_state;
        return 0;
    }

    /// The state in which the last send was posted.
    var posted_in: ?c_uint = null;

    fn postSend(_: [*c]c.ibv_qp, _: [*c]c.ibv_send_wr, _: [*c][*c]c.ibv_send_wr) callconv(.c) c_int {
        posted_in = state;
        return 0;
    }
};

test "a failed send of a poll is repaired before the second ACKs are posted" {
    std.testing.log_level = .err;
    var queue = testQueue();
    var ctx = std.mem.zeroes(c.ibv_context);
    ctx.ops.post_send = FakeVerbs.postSend;
    var qp = std.mem.zeroes(c.ibv_qp);
    qp.context = &ctx;
    queue.qp = &qp;
    var mr = std.mem.zeroes(c.ibv_mr);
    const bufs = try std.heap.page_allocator.alignedAlloc(u8, .fromByteUnits(types.PAGE_SIZE), types.NUM_SEND_SLOTS * types.SLOT_SIZE);
    defer std.heap.page_allocator.free(bufs);
    queue.send_bufs = .{ .buf = bufs.ptr, .mr = &mr, .num_slots = types.NUM_SEND_SLOTS, .size = bufs.len };

    var ah = std.mem.zeroes(c.ibv_ah);
    var pending = PendingSecondAcks{};
    // Both first ACKs complete in one poll; the second of them fails.
    for ([_]c_uint{ c.IBV_WC_SUCCESS, c.IBV_WC_LOC_QP_OP_ERR }) |status| {
        const slot = queue.allocSendSlot() orelse return error.TestUnexpectedResult;
        queue.setSendSlotMode(slot, .AsyncFirstAck);
        if (status == c.IBV_WC_SUCCESS) queue.setSendSlotAh(slot, &ah);
        var wc = std.mem.zeroes(c.ibv_wc);
        wc.wr_id = types.sendWrId(slot);
        wc.status = status;
        dispatchClassicWc(&queue, &wc, &pending);
    }
    FakeVerbs.reset(c.IBV_QPS_SQE);
    FakeVerbs.posted_in = null;
    finishPoll(&queue, &pending, FakeVerbs);
    try std.testing.expectEqual(@as(?c_uint, c.IBV_QPS_RTS), FakeVerbs.posted_in);

    // Without a failed send, nobody asks for the state of the QP.
    FakeVerbs.reset(c.IBV_QPS_RTS);
    finishPoll(&queue, &PendingSecondAcks{}, FakeVerbs);
    try std.testing.expectEqual(@as(usize, 0), FakeVerbs.queries);
}

test "repairSendQueue moves a QP from SQE to RTS, and again after a failed attempt" {
    std.testing.log_level = .err;
    var queue = testQueue();
    var qp = std.mem.zeroes(c.ibv_qp);
    queue.qp = &qp;

    FakeVerbs.reset(c.IBV_QPS_SQE);
    FakeVerbs.modify_ret = 5;
    repairSendQueue(&queue, FakeVerbs);
    try std.testing.expectEqual(@as(c_uint, c.IBV_QPS_SQE), FakeVerbs.state);

    FakeVerbs.modify_ret = 0;
    repairSendQueue(&queue, FakeVerbs);
    try std.testing.expectEqual(@as(c_uint, c.IBV_QPS_RTS), FakeVerbs.state);
    try std.testing.expectEqual(@as(u64, 2), queue.send_queue_repairs);
}

test "repairSendQueue leaves a QP alone that is not in SQE" {
    std.testing.log_level = .err;
    var queue = testQueue();
    var qp = std.mem.zeroes(c.ibv_qp);
    queue.qp = &qp;

    // An error need not stop the send queue.
    FakeVerbs.reset(c.IBV_QPS_RTS);
    repairSendQueue(&queue, FakeVerbs);
    // An unknown state is no reason to change it.
    FakeVerbs.query_ret = 5;
    repairSendQueue(&queue, FakeVerbs);
    try std.testing.expectEqual(@as(usize, 2), FakeVerbs.queries);
    try std.testing.expectEqual(@as(usize, 0), FakeVerbs.modifies);

    // ERR is final: it is looked at once, although each send fails from now on.
    FakeVerbs.reset(c.IBV_QPS_ERR);
    repairSendQueue(&queue, FakeVerbs);
    repairSendQueue(&queue, FakeVerbs);
    try std.testing.expectEqual(@as(usize, 1), FakeVerbs.queries);
    try std.testing.expectEqual(@as(usize, 0), FakeVerbs.modifies);
    try std.testing.expectEqual(@as(u64, 0), queue.send_queue_repairs);
}

test "recvEvent maps the packet, GRH and completion onto the Go-facing event" {
    const pkt = wire.ProbePacket{
        .version = wire.PACKET_VERSION,
        .msg_type = wire.MSG_TYPE_ACK,
        .ack_type = wire.ACK_TYPE_SECOND,
        .flags = 0x55,
        .sequence_num = 0x1122334455667788,
        .t1 = 1,
        .t3 = 3,
        .t4 = 4,
    };
    var grh_info = GRHInfo{ .source_gid = @splat(0), .flow_label = 0xABCDE };
    grh_info.source_gid[15] = 9;
    const rc = RecvCompletion{ .slot_index = 7, .timestamp_ns = 555, .src_qp = 0x2A, .has_grh = true, .byte_len = 80 };

    const ev = recvEvent(&pkt, &grh_info, &rc);
    try std.testing.expectEqual(pkt.sequence_num, ev.sequence_num);
    try std.testing.expectEqual(@as(u64, 1), ev.t1);
    try std.testing.expectEqual(@as(u64, 3), ev.t3);
    try std.testing.expectEqual(@as(u64, 4), ev.t4);
    try std.testing.expectEqual(wire.MSG_TYPE_ACK, ev.is_ack);
    try std.testing.expectEqual(wire.ACK_TYPE_SECOND, ev.ack_type);
    try std.testing.expectEqual(@as(u64, 555), ev.timestamp_ns);
    try std.testing.expectEqual(@as(u32, 0x2A), ev.source_qpn);
    try std.testing.expectEqual(@as(u32, 0xABCDE), ev.flow_label);
    try std.testing.expectEqual(@as(u8, 9), ev.source_gid.raw[15]);
    try std.testing.expectEqual(@as(i32, 0), ev.status);
    try std.testing.expectEqual(@as(u8, 0), ev.is_send);
}

/// A provider whose CQ never runs empty: every poll finds a receive
/// completion for the next slot. It clears `running` once `stop_after`
/// completions were read, as a concurrent stopCqPollerThread() would.
const EndlessCq = struct {
    cq: c.ibv_cq_ex,
    qp: c.ibv_qp,
    ctx: c.ibv_context,
    mr: c.ibv_mr,
    queue: *types.UdQueue,
    produced: u64 = 0,
    stop_after: u64,
    /// Completions read before the ring's eventfd was first seen readable.
    notified_after: ?u64 = null,

    fn of(cq: [*c]c.ibv_cq_ex) *EndlessCq {
        return @alignCast(@fieldParentPtr("cq", @as(*c.ibv_cq_ex, @ptrCast(cq))));
    }

    fn init(self: *EndlessCq, queue: *types.UdQueue, stop_after: u64) void {
        self.* = .{
            .cq = std.mem.zeroes(c.ibv_cq_ex),
            .qp = std.mem.zeroes(c.ibv_qp),
            .ctx = std.mem.zeroes(c.ibv_context),
            .mr = std.mem.zeroes(c.ibv_mr),
            .queue = queue,
            .stop_after = stop_after,
        };
        self.cq.start_poll = startPoll;
        self.cq.next_poll = nextPoll;
        self.cq.end_poll = endPoll;
        self.cq.read_completion_wallclock_ns = readWallclock;
        self.cq.read_src_qp = readSrcQp;
        self.cq.read_wc_flags = readWcFlags;
        self.cq.read_byte_len = readByteLen;
        self.ctx.ops.post_recv = postRecv;
        self.qp.context = &self.ctx;
        queue.cq = &self.cq;
        queue.qp = &self.qp;
        queue.recv_bufs.mr = &self.mr;
    }

    fn next(self: *EndlessCq) void {
        self.cq.wr_id = self.produced % types.NUM_RECV_SLOTS;
        self.cq.status = c.IBV_WC_SUCCESS;
        self.produced += 1;
        if (self.produced == self.stop_after) self.queue.running.store(false, .release);
    }

    fn startPoll(cq: [*c]c.ibv_cq_ex, _: [*c]c.ibv_poll_cq_attr) callconv(.c) c_int {
        const self = of(cq);
        var counter: u64 = 0;
        const fd = self.queue.event_ring.?.notify_fd;
        if (self.notified_after == null and c.read(fd, &counter, @sizeOf(u64)) > 0) {
            self.notified_after = self.produced;
        }
        self.next();
        return 0;
    }

    fn nextPoll(cq: [*c]c.ibv_cq_ex) callconv(.c) c_int {
        of(cq).next();
        return 0;
    }

    fn endPoll(_: [*c]c.ibv_cq_ex) callconv(.c) void {}

    fn readWallclock(_: [*c]c.ibv_cq_ex) callconv(.c) u64 {
        return 1;
    }

    fn readSrcQp(_: [*c]c.ibv_cq_ex) callconv(.c) u32 {
        return 7;
    }

    fn readWcFlags(_: [*c]c.ibv_cq_ex) callconv(.c) c_uint {
        return c.IBV_WC_GRH;
    }

    fn readByteLen(_: [*c]c.ibv_cq_ex) callconv(.c) u32 {
        return types.GRH_SIZE + types.PROBE_PACKET_SIZE;
    }

    fn postRecv(_: [*c]c.ibv_qp, _: [*c]c.ibv_recv_wr, _: [*c][*c]c.ibv_recv_wr) callconv(.c) c_int {
        return 0;
    }
};

test "a drain that never empties the CQ still notifies the consumer and sees a stop" {
    const r = ring.EventRing.create(1024) orelse return error.TestUnexpectedResult;
    defer r.destroy();
    const bufs = try std.heap.page_allocator.alignedAlloc(u8, .fromByteUnits(4096), types.NUM_RECV_SLOTS * types.SLOT_SIZE);
    defer std.heap.page_allocator.free(bufs);
    @memset(bufs, 0);
    const pkt = wire.ProbePacket{
        .version = wire.PACKET_VERSION,
        .msg_type = wire.MSG_TYPE_PROBE,
        .ack_type = 0,
        .flags = 0,
        .sequence_num = 1,
        .t1 = 0,
        .t3 = 0,
        .t4 = 0,
    };
    for (0..types.NUM_RECV_SLOTS) |slot| {
        wire.serializeProbePacket(&pkt, @ptrCast(bufs.ptr + slot * types.SLOT_SIZE + types.GRH_SIZE));
    }

    var queue = testQueue();
    queue.running = std.atomic.Value(bool).init(true);
    queue.uses_sw_timestamps = false;
    queue.event_ring = r;
    queue.recv_bufs.buf = bufs.ptr;
    var endless: EndlessCq = undefined;
    // Stop in the middle of the fourth poll.
    endless.init(&queue, 3 * MAX_POLL_BATCH + 1);

    // Without the check of running this call would not return.
    try std.testing.expect(!drainCq(&queue));
    // The poll that was under way is finished, and no other is started.
    try std.testing.expectEqual(@as(u64, 4 * MAX_POLL_BATCH), endless.produced);
    try std.testing.expectEqual(endless.produced, r.producedCount());
    // The first poll already woke the consumer.
    try std.testing.expectEqual(@as(?u64, MAX_POLL_BATCH), endless.notified_after);
}
