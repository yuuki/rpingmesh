// ring_trace.zig - What the event ring does, step by step, in tests.
//
// The producer and the consumer of a ring each record their accesses to shared
// memory in the order of their own program. With `zig build test -Dtrace-dir=...`
// the test below writes the two records to a file, and `make test-trace` has the
// Lean model of the ring (lean/Verification/EventRing) look for an execution
// that explains both. See docs/verification.md.
//
// Outside tests record() is empty.

const std = @import("std");
const builtin = @import("builtin");
const c = @import("c");
const ring = @import("ring.zig");

pub const Step = enum {
    // Producer.
    load_tail,
    write_slot,
    store_head,
    count_drop,
    end_poll,
    notify,
    // Consumer.
    load_head,
    copy_slot,
    store_tail,
    wake,
};

const Entry = struct { step: Step, value: u64, seq: u64 };

const Recorder = struct {
    entries: std.ArrayList(Entry) = .empty,
    random: std.Random.DefaultPrng,

    /// The recorder of the calling thread, if it takes part in a test.
    threadlocal var current: ?*Recorder = null;

    fn add(self: *Recorder, entry: Entry) void {
        self.entries.append(std.heap.page_allocator, entry) catch @panic("out of memory");
        // Give the other thread a chance between any two steps.
        if (self.random.random().uintLessThan(u8, 8) == 0) std.Thread.yield() catch {};
    }
};

/// Record a step of the calling thread: a counter or the index of a slot, and
/// the sequence number of the event in the slot.
pub inline fn record(step: Step, value: u64, seq: u64) void {
    if (!builtin.is_test) return;
    if (Recorder.current) |r| r.add(.{ .step = step, .value = value, .seq = seq });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const Case = struct {
    name: []const u8,
    capacity: u32,
    /// Events that one poll of the ring takes.
    consumer_batch: i32,
    /// Events of one poll of the CQ, at most.
    poll_batch: u64,
    /// The consumer sleeps on the eventfd; else it looks again and again.
    on_eventfd: bool,
    seed: u64,
};

const OFFERS = 2000;

/// The CQ poller: polls with a few events each, and a notification after each poll that
/// published one, as drainCq() in cq.zig does.
fn produce(r: *ring.EventRing, case: *const Case, recorder: *Recorder, done: *std.atomic.Value(bool)) void {
    Recorder.current = recorder;
    defer Recorder.current = null;
    defer done.store(true, .release);
    const random = recorder.random.random();
    var event = std.mem.zeroes(ring.CompletionEvent);
    while (event.sequence_num < OFFERS) {
        const before = r.producedCount();
        const events = @min(random.intRangeAtMost(u64, 1, case.poll_batch), OFFERS - event.sequence_num);
        for (0..events) |_| {
            event.sequence_num += 1;
            _ = r.push(&event);
        }
        record(.end_poll, 0, 0);
        if (r.producedCount() != before) r.notify();
        // Let the consumer catch up now and then, so that it also sleeps.
        if (random.uintLessThan(u8, 4) == 0) {
            for (0..random.uintLessThan(usize, 50)) |_| std.Thread.yield() catch {};
        }
    }
}

/// What the consumer got: the number of events, and whether they were in order.
const Received = struct { events: u64 = 0, last: u64 = 0, in_order: bool = true };

fn consume(r: *ring.EventRing, case: *const Case, recorder: *Recorder, done: *std.atomic.Value(bool)) Received {
    Recorder.current = recorder;
    defer Recorder.current = null;
    var got = Received{};
    var out: [64]ring.CompletionEvent = undefined;
    while (true) {
        // Loaded before the look at the ring: nothing is published after it.
        const last_look = done.load(.acquire);
        const n = r.poll(&out, case.consumer_batch);
        for (out[0..@intCast(n)]) |event| {
            got.in_order = got.in_order and event.sequence_num > got.last;
            got.last = event.sequence_num;
            got.events += 1;
        }
        if (n > 0) continue;
        if (!case.on_eventfd) {
            if (last_look) return got;
            continue;
        }
        // As the netpoller of Go: sleep until the eventfd is readable. When the producer
        // has ended and there is no notification, the ring must be empty.
        var count: u64 = 0;
        while (c.read(r.notify_fd, &count, @sizeOf(u64)) != @sizeOf(u64)) {
            if (done.load(.acquire)) {
                if (c.read(r.notify_fd, &count, @sizeOf(u64)) == @sizeOf(u64)) break;
                return got;
            }
            var fds = [1]c.pollfd{.{ .fd = r.notify_fd, .events = c.POLLIN, .revents = 0 }};
            _ = c.poll(&fds, 1, 1);
        }
        record(.wake, count, 0);
    }
}

const File = struct {
    fd: c_int,

    fn print(self: File, comptime format: []const u8, args: anytype) !void {
        var buf: [512]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, format ++ "\n", args);
        if (c.write(self.fd, line.ptr, line.len) != line.len) return error.WriteFailed;
    }
};

fn writeTrace(dir: []const u8, case: *const Case, producer: *const Recorder, consumer: *const Recorder, drops: u64) !void {
    var buf: [1024]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, "{s}/{s}.jsonl", .{ dir, case.name }, 0);
    const file = File{ .fd = c.open(path.ptr, c.O_WRONLY | c.O_CREAT | c.O_TRUNC, @as(c_uint, 0o644)) };
    if (file.fd < 0) return error.OpenFailed;
    defer _ = c.close(file.fd);
    try file.print(
        "{{\"trace\":\"event_ring\",\"version\":1,\"capacity\":{d},\"consumer_batch\":{d},\"poll_batch\":{d},\"on_eventfd\":{}," ++
            "\"head_store\":\"{t}\",\"head_load\":\"{t}\",\"tail_store\":\"{t}\",\"tail_load\":\"{t}\",\"drops\":{d}}}",
        .{ case.capacity, case.consumer_batch, case.poll_batch, case.on_eventfd, ring.HEAD_STORE, ring.HEAD_LOAD, ring.TAIL_STORE, ring.TAIL_LOAD, drops },
    );
    for ([_]*const Recorder{ producer, consumer }) |recorder| {
        for (recorder.entries.items) |e| {
            try file.print("{{\"step\":\"{t}\",\"value\":{d},\"seq\":{d}}}", .{ e.step, e.value, e.seq });
        }
    }
}

test "two threads hand over every event that was not dropped, in order" {
    const cases = [_]Case{
        .{ .name = "two_slots_eventfd", .capacity = 2, .consumer_batch = 32, .poll_batch = 3, .on_eventfd = true, .seed = 1 },
        .{ .name = "two_slots_timer", .capacity = 2, .consumer_batch = 1, .poll_batch = 3, .on_eventfd = false, .seed = 2 },
        .{ .name = "eight_slots_eventfd", .capacity = 8, .consumer_batch = 3, .poll_batch = 32, .on_eventfd = true, .seed = 3 },
        .{ .name = "many_slots_eventfd", .capacity = 64, .consumer_batch = 32, .poll_batch = 32, .on_eventfd = true, .seed = 4 },
    };
    for (&cases) |*case| {
        const r = ring.EventRing.create(case.capacity) orelse return error.TestUnexpectedResult;
        defer r.destroy();
        var producer = Recorder{ .random = .init(case.seed) };
        defer producer.entries.deinit(std.heap.page_allocator);
        var consumer = Recorder{ .random = .init(~case.seed) };
        defer consumer.entries.deinit(std.heap.page_allocator);
        var done = std.atomic.Value(bool).init(false);

        const thread = try std.Thread.spawn(.{}, produce, .{ r, case, &producer, &done });
        const got = consume(r, case, &consumer, &done);
        thread.join();

        if (std.c.getenv("RPINGMESH_TRACE_DIR")) |dir| {
            try writeTrace(std.mem.span(dir), case, &producer, &consumer, r.getDropCount());
        }
        try std.testing.expect(got.in_order);
        try std.testing.expectEqual(r.producedCount(), got.events);
        try std.testing.expectEqual(@as(u64, OFFERS), got.events + r.getDropCount());
    }
}
