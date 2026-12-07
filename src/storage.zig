const std = @import("std");
const linux = std.os.linux;
const vault = @import("vault.zig");
const Hash = std.crypto.hash.sha2.Sha256;
pub const Digest = [Hash.digest_length]u8;

pub fn digest(bytes: []const u8) Digest {
    var result: Digest = undefined;
    Hash.hash(bytes, &result, .{});
    return result;
}

/// Opens only regular files and detects size changes during the read.
pub fn read(io: std.Io, gpa: std.mem.Allocator, path: [:0]const u8, limit: usize) ![]u8 {
    const file = try openInput(path);
    defer file.close(io);
    const before = try file.stat(io);
    if (before.kind != .file) return error.InputNotRegular;
    if (before.size > limit) return error.InputTooLarge;
    const bytes = try gpa.alloc(u8, @intCast(before.size));
    errdefer vault.wipeFree(gpa, bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.InputChanged;
    if (!sameSnapshot(before, try file.stat(io))) return error.InputChanged;
    return bytes;
}

pub const HeaderRead = struct { count: usize, file_size: usize };

pub fn readHeader(
    io: std.Io,
    path: [:0]const u8,
    limit: usize,
    prefix: []u8,
) !HeaderRead {
    const file = try openInput(path);
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.InputNotRegular;
    if (stat.size > limit) return error.InputTooLarge;
    const length = @min(stat.size, prefix.len);
    const count = try file.readPositionalAll(io, prefix[0..@intCast(length)], 0);
    if (count != length) return error.InputChanged;
    return .{ .count = count, .file_size = @intCast(stat.size) };
}

fn openInput(path: [:0]const u8) !std.Io.File {
    const result = linux.openat(linux.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    }, 0);
    switch (linux.errno(result)) {
        .SUCCESS => {},
        .NOENT => return error.FileNotFound,
        .LOOP => return error.SymlinkInput,
        else => return error.InputOpenFailed,
    }
    return .{ .handle = @intCast(result), .flags = .{ .nonblocking = true } };
}

/// Publishes a new private file. Callers must handle a directory-sync failure
/// as uncertain durability because the destination is already visible.
pub fn create(io: std.Io, path: []const u8, bytes: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const parent_path = std.fs.path.dirname(path) orelse ".";
    const basename = std.fs.path.basename(path);
    if (basename.len == 0 or std.mem.eql(u8, basename, ".") or
        std.mem.eql(u8, basename, "..")) return error.InvalidOutputPath;
    const parent = try cwd.openDir(io, parent_path, .{ .iterate = true });
    defer parent.close(io);
    var pending = try parent.createFileAtomic(io, basename, .{
        .permissions = std.Io.File.Permissions.fromMode(0o600),
    });
    defer pending.deinit(io);
    try pending.file.writeStreamingAll(io, bytes);
    try pending.file.sync(io);
    try pending.link(io);
    if (linux.errno(linux.fsync(parent.handle)) != .SUCCESS) return error.OutputDirectorySyncFailed;
}

pub const Commit = enum { durable, directory_sync_failed };

/// Serializes writers that use this API. The destination directory must be trusted.
pub fn replace(
    io: std.Io,
    gpa: std.mem.Allocator,
    path: [:0]const u8,
    previous: Digest,
    bytes: []const u8,
) !Commit {
    const parent_path = std.fs.path.dirname(path) orelse ".";
    const basename = std.fs.path.basename(path);
    const parent = try std.Io.Dir.cwd().openDir(io, parent_path, .{ .iterate = true });
    defer parent.close(io);
    const exclusive_nonblocking = 2 | 4;
    switch (linux.errno(linux.flock(parent.handle, exclusive_nonblocking))) {
        .SUCCESS => {},
        .AGAIN => return error.VaultBusy,
        else => return error.VaultLockFailed,
    }

    const backup_name = try gpa.print("{s}.bak", .{basename});
    defer gpa.free(backup_name);
    {
        var backup = try parent.createFileAtomic(io, backup_name, .{
            .permissions = std.Io.File.Permissions.fromMode(0o600),
            .replace = true,
        });
        defer backup.deinit(io);
        try checkedSnapshot(io, path, previous, backup.file);
        try backup.file.sync(io);
        try backup.replace(io);
    }
    if (linux.errno(linux.fsync(parent.handle)) != .SUCCESS) return error.BackupSyncFailed;

    var pending = try parent.createFileAtomic(io, basename, .{
        .permissions = std.Io.File.Permissions.fromMode(0o600),
        .replace = true,
    });
    defer pending.deinit(io);
    try pending.file.writeStreamingAll(io, bytes);
    try pending.file.sync(io);
    try checkedSnapshot(io, path, previous, null);
    try pending.replace(io);
    return if (linux.errno(linux.fsync(parent.handle)) == .SUCCESS)
        .durable
    else
        .directory_sync_failed;
}

fn checkedSnapshot(
    io: std.Io,
    path: [:0]const u8,
    previous: Digest,
    backup: ?std.Io.File,
) !void {
    const file = openInput(path) catch |err| switch (err) {
        error.FileNotFound, error.SymlinkInput => return error.VaultChanged,
        else => return err,
    };
    defer file.close(io);
    const before = try file.stat(io);
    if (before.kind != .file) return error.VaultChanged;
    if (before.size > vault.file_max) return error.InputTooLarge;

    var hash = Hash.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (offset < before.size) {
        const chunk = buffer[0..@intCast(@min(buffer.len, before.size - offset))];
        if (try file.readPositionalAll(io, chunk, offset) != chunk.len) return error.VaultChanged;
        hash.update(chunk);
        if (backup) |output| try output.writeStreamingAll(io, chunk);
        offset += chunk.len;
    }
    if (!sameSnapshot(before, try file.stat(io))) return error.VaultChanged;
    if (!std.crypto.timing_safe.eql(Digest, previous, hash.finalResult())) return error.VaultChanged;
}

fn sameSnapshot(before: std.Io.File.Stat, after: std.Io.File.Stat) bool {
    return before.size == after.size and before.mtime.nanoseconds == after.mtime.nanoseconds and
        before.ctime.nanoseconds == after.ctime.nanoseconds;
}

test "a killed writer cannot publish a staged vault and the next save retains recovery data" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{ .iterate = true });
    defer temporary.cleanup();
    const path = try gpa.printSentinel(".zig-cache/tmp/{s}/fixture.sol", .{temporary.sub_path}, 0);
    defer gpa.free(path);
    const backup = try gpa.printSentinel("{s}.bak", .{path}, 0);
    defer gpa.free(backup);
    const factors: vault.Factors = .{ .password = "synthetic crash test password" };
    const cost: vault.Cost = .{ .memory_kib = 19 * 1024, .iterations = 2 };
    // Ensure the backup spans several full chunks and a short final chunk.
    const original = try gpa.alloc(u8, 130 * 1024 + 13);
    defer gpa.free(original);
    for (original, 0..) |*byte, index| byte.* = @truncate(index / 256);
    const before = try vault.seal(gpa, io, factors, cost, original);
    defer gpa.free(before);
    const after = try vault.seal(gpa, io, factors, cost, "new snapshot");
    defer gpa.free(after);
    try create(io, path, before);

    const child = linux.fork();
    if (linux.errno(child) != .SUCCESS) return error.CouldNotFork;
    if (child == 0) {
        var local_io = std.Io.Threaded.init_single_threaded;
        const child_io = local_io.io();
        const pending = temporary.dir.createFileAtomic(child_io, "fixture.sol", .{
            .permissions = std.Io.File.Permissions.fromMode(0o600),
            .replace = true,
        }) catch linux.exit(2);
        pending.file.writeStreamingAll(child_io, after) catch linux.exit(3);
        pending.file.sync(child_io) catch linux.exit(4);
        if (linux.errno(linux.kill(linux.getpid(), .KILL)) != .SUCCESS) linux.exit(5);
        linux.exit(6);
    }
    var status: i32 = 0;
    for (0..32) |_| {
        const waited = linux.waitpid(@intCast(child), &status, 0);
        if (linux.errno(waited) == .INTR) continue;
        if (waited != child) return error.WaitForWriterFailed;
        break;
    } else return error.WaitForWriterFailed;
    try std.testing.expect(linux.W.IFSIGNALED(@bitCast(status)));
    try std.testing.expectEqual(linux.SIG.KILL, linux.W.TERMSIG(@bitCast(status)));
    const still_live = try read(io, gpa, path, vault.file_max);
    defer gpa.free(still_live);
    try std.testing.expectEqualSlices(u8, before, still_live);
    try std.testing.expectEqual(Commit.durable, try replace(io, gpa, path, digest(before), after));
    const previous = try read(io, gpa, backup, vault.file_max);
    defer gpa.free(previous);
    const plaintext = try vault.open(gpa, io, factors, previous);
    defer vault.wipeFree(gpa, plaintext);
    try std.testing.expectEqualSlices(u8, original, plaintext);
}
