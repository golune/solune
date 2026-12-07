const std = @import("std");
const vault = @import("vault.zig");
const generator = @import("generator.zig");
const storage = @import("storage.zig");

const usage =
    \\Usage:
    \\  solune seal INPUT OUTPUT.sol [KEYFILE]
    \\  solune verify INPUT.sol [KEYFILE]
    \\  solune export INPUT.sol NEW-PLAINTEXT-FILE [KEYFILE]
    \\  solune keyfile NEW-KEYFILE
    \\  solune password LENGTH OUTPUT.sol [ALPHABET] [EXCLUSIONS]
    \\
    \\Provide password bytes through redirected standard input, ending at EOF.
    \\Empty standard input selects keyfile-only authentication.
    \\Export explicitly creates a plaintext file. Outputs never replace existing files.
    \\
;

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        var buffer: [128]u8 = undefined;
        const message = std.fmt.bufPrint(&buffer, "Solune: {s}\n", .{@errorName(err)}) catch
            "Solune: operation failed\n";
        std.Io.File.stderr().writeStreamingAll(init.io, message) catch std.process.exit(1);
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 1 or (args.len == 2 and std.mem.eql(u8, args[1], "--help"))) {
        return std.Io.File.stdout().writeStreamingAll(io, usage);
    }
    _ = try std.posix.prctl(.SET_DUMPABLE, .{@as(c_ulong, 0)});
    if (args.len == 3 and std.mem.eql(u8, args[1], "keyfile")) {
        var keyfile: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &keyfile);
        try io.randomSecure(&keyfile);
        return storage.create(io, args[2], &keyfile);
    }

    var password: [vault.password_max + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &password);
    if (std.mem.eql(u8, args[1], "password")) {
        if (args.len < 4 or args.len > 6) return error.InvalidArguments;
        const length = try std.fmt.parseUnsigned(usize, args[2], 10);
        if (length == 0 or length > generator.length_max) return error.InvalidLength;
        var generated: [generator.length_max]u8 = undefined;
        defer std.crypto.secureZero(u8, &generated);
        const alphabet = if (args.len >= 5) args[4] else generator.password_alphabet;
        const exclusions = if (args.len == 6) args[5] else "";
        const factors = try readFactors(io, &password, null);
        try generator.password(io, generated[0..length], alphabet, exclusions);
        const file = try vault.seal(gpa, io, factors, .{}, generated[0..length]);
        defer gpa.free(file);
        return storage.create(io, args[3], file);
    }

    const Command = enum { seal, verify, @"export" };
    const command = std.meta.stringToEnum(Command, args[1]) orelse return error.InvalidCommand;
    const required: usize = if (command == .verify) 3 else 4;
    if (args.len < required or args.len > required + 1) return error.InvalidArguments;
    const keyfile = if (args.len > required)
        try storage.read(io, gpa, args[required], vault.keyfile_max)
    else
        null;
    defer if (keyfile) |bytes| vault.wipeFree(gpa, bytes);
    const factors = try readFactors(io, &password, keyfile);

    switch (command) {
        .seal => {
            const plaintext = try storage.read(io, gpa, args[2], vault.payload_max);
            defer vault.wipeFree(gpa, plaintext);
            const file = try vault.seal(gpa, io, factors, .{}, plaintext);
            defer gpa.free(file);
            try storage.create(io, args[3], file);
        },
        .verify, .@"export" => {
            const file = try storage.read(io, gpa, args[2], vault.file_max);
            defer gpa.free(file);
            const plaintext = try vault.open(gpa, io, factors, file);
            defer vault.wipeFree(gpa, plaintext);
            if (command == .@"export") {
                try std.Io.File.stderr().writeStreamingAll(io, "Writing plaintext export.\n");
                try storage.create(io, args[3], plaintext);
            }
        },
    }
}

fn readFactors(
    io: std.Io,
    password: *[vault.password_max + 1]u8,
    keyfile: ?[]const u8,
) !vault.Factors {
    const input = std.Io.File.stdin();
    if (try input.isTty(io)) return error.RedirectPasswordInput;
    var reader = input.readerStreaming(io, &.{});
    const password_len = try reader.interface.readSliceShort(password);
    if (password_len > vault.password_max) return error.PasswordTooLong;
    return .{ .password = password[0..password_len], .keyfile = keyfile };
}
