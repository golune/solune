const std = @import("std");
const threefish = @import("crypto/threefish.zig");
const crypto = std.crypto;
const mem = std.mem;
const Aes = crypto.aead.aes_gcm_siv.Aes256GcmSiv;
const Argon = crypto.pwhash.argon2;
const Hkdf = crypto.kdf.hkdf.HkdfSha512;
const Hmac = crypto.auth.hmac.sha2.HmacSha256;

const magic = "SOLUNE\r\n";
const header_size = 108;
pub const hardware_header_size = 144;
const trailer_size = Aes.tag_length + Hmac.mac_length;
const overhead = header_size + trailer_size;
pub const payload_max = 64 * 1024 * 1024;
pub const file_max = payload_max + hardware_header_size + trailer_size;
pub const password_max = 4096;
pub const keyfile_max = 16 * 1024 * 1024;

pub const HardwareSpec = extern struct {
    challenge: [32]u8,
    flags: u8,
    slot: u8,

    fn validate(self: HardwareSpec) !void {
        if (self.flags > 3 or self.slot < 1 or self.slot > 2)
            return error.InvalidHardwareHeader;
    }
};

pub const Hardware = struct { spec: HardwareSpec, response: *const [20]u8 };

pub const Factors = struct {
    password: []const u8,
    keyfile: ?[]const u8 = null,
    hardware: ?Hardware = null,

    pub fn flags(password: bool, keyfile: bool) u8 {
        return @as(u8, @intFromBool(password)) | (@as(u8, @intFromBool(keyfile)) << 1);
    }

    fn validate(self: Factors) !void {
        if (self.password.len > password_max) return error.InvalidFactors;
        if (self.keyfile) |keyfile| {
            if (keyfile.len == 0 or keyfile.len > keyfile_max) return error.InvalidFactors;
        } else if (self.password.len == 0 and self.hardware == null) return error.InvalidFactors;
        if (self.hardware) |hardware| {
            try hardware.spec.validate();
            if (hardware.spec.flags != flags(self.password.len != 0, self.keyfile != null))
                return error.InvalidFactors;
        }
    }
};

pub const Cost = extern struct {
    memory_kib: u32 = 64 * 1024,
    iterations: u32 = 3,
    lanes: u32 = 1,

    fn validate(self: Cost) !void {
        if (self.memory_kib < 19 * 1024 or self.memory_kib > 256 * 1024)
            return error.UnsupportedCost;
        if (self.iterations < 2 or self.iterations > 8) return error.UnsupportedCost;
        if (self.lanes < 1 or self.lanes > 8) return error.UnsupportedCost;
    }
};

const Keys = struct {
    aes: [Aes.key_length]u8,
    threefish: [128]u8,
    mac: [32]u8,

    fn init(
        self: *Keys,
        gpa: mem.Allocator,
        io: std.Io,
        factors: Factors,
        header: []const u8,
        cost: Cost,
    ) !void {
        var keyfile_hash: [64]u8 = undefined;
        defer crypto.secureZero(u8, &keyfile_hash);
        if (factors.keyfile) |keyfile| {
            crypto.hash.sha2.Sha512.hash(keyfile, &keyfile_hash, .{});
        }
        var hardware_secret: [64]u8 = undefined;
        defer crypto.secureZero(u8, &hardware_secret);
        const secret: ?[]const u8 = if (factors.hardware) |hardware| secret: {
            const Sha512 = crypto.hash.sha2.Sha512;
            var hash = Sha512.init(.{});
            defer crypto.secureZero(u8, mem.asBytes(&hash));
            hash.update("solune/v2/yubikey-hmac-secret");
            hash.update(header[108..142]);
            hash.update(hardware.response);
            if (factors.keyfile != null) hash.update(&keyfile_hash);
            hash.final(&hardware_secret);
            break :secret &hardware_secret;
        } else if (factors.keyfile != null) &keyfile_hash else null;
        const params: Argon.Params = .{
            .m = cost.memory_kib,
            .t = cost.iterations,
            .p = @intCast(cost.lanes),
            .secret = secret,
        };
        const workspace = try gpa.alignedAlloc(u8, .of(u64), Argon.calcSize(params));
        defer {
            crypto.secureZero(u8, workspace);
            gpa.free(workspace);
        }
        var scratch = std.heap.FixedBufferAllocator.init(workspace);
        var root: [64]u8 = undefined;
        defer crypto.secureZero(u8, &root);
        try Argon.kdf(
            scratch.allocator(),
            &root,
            factors.password,
            header[32..64],
            params,
            .argon2id,
            io,
        );
        if (factors.hardware == null) {
            Hkdf.expand(&self.aes, "solune/v1/suite1/aes-256-gcm-siv", root);
            Hkdf.expand(&self.threefish, "solune/v1/suite1/threefish-1024-ctr", root);
            Hkdf.expand(&self.mac, "solune/v1/suite1/hmac-sha256", root);
        } else {
            Hkdf.expand(&self.aes, "solune/v2/suite1/aes-256-gcm-siv", root);
            Hkdf.expand(&self.threefish, "solune/v2/suite1/threefish-1024-ctr", root);
            Hkdf.expand(&self.mac, "solune/v2/suite1/hmac-sha256", root);
        }
    }

    fn deinit(self: *Keys) void {
        crypto.secureZero(u8, mem.asBytes(self));
    }
};

const Layout = struct { header_length: usize, cost: Cost, hardware: ?HardwareSpec };

fn layout(file: []const u8) !Layout {
    return layoutFromPrefix(file, file.len);
}

fn layoutFromPrefix(file: []const u8, file_size: usize) !Layout {
    if (file.len < header_size or file_size < overhead or file_size > file_max)
        return error.InvalidLength;
    const header = file[0..header_size];
    if (!mem.eql(u8, header[0..8], magic)) return error.InvalidMagic;
    const length: usize = switch (mem.readInt(u16, header[8..10], .little)) {
        1 => header_size,
        2 => hardware_header_size,
        else => return error.UnsupportedVersion,
    };
    if (mem.readInt(u16, header[10..12], .little) != 1) return error.UnsupportedSuite;
    if (file.len < length or file_size < length + trailer_size) return error.InvalidLength;
    const body = file_size - length - trailer_size;
    if (body > payload_max or mem.readInt(u64, header[24..32], .little) != body)
        return error.InvalidLength;
    const cost: Cost = .{
        .memory_kib = mem.readInt(u32, header[12..16], .little),
        .iterations = mem.readInt(u32, header[16..20], .little),
        .lanes = mem.readInt(u32, header[20..24], .little),
    };
    try cost.validate();
    if (length == header_size) return .{
        .header_length = length,
        .cost = cost,
        .hardware = null,
    };
    if (file[142] != 0 or file[143] != 0) return error.InvalidHardwareHeader;
    const hardware: HardwareSpec = .{
        .challenge = file[108..140].*,
        .flags = file[140],
        .slot = file[141],
    };
    try hardware.validate();
    return .{ .header_length = length, .cost = cost, .hardware = hardware };
}

pub fn readCost(file: []const u8) !Cost {
    return (try layout(file)).cost;
}

pub fn hardwareSpec(file: []const u8) !?HardwareSpec {
    return (try layout(file)).hardware;
}

pub fn hardwareSpecFromPrefix(prefix: []const u8, file_size: usize) !?HardwareSpec {
    return (try layoutFromPrefix(prefix, file_size)).hardware;
}

pub fn seal(
    gpa: mem.Allocator,
    io: std.Io,
    factors: Factors,
    cost: Cost,
    plaintext: []const u8,
) ![]u8 {
    try factors.validate();
    try cost.validate();
    if (plaintext.len > payload_max) return error.InvalidLength;
    const length: usize = if (factors.hardware != null) hardware_header_size else header_size;
    const file = try gpa.alloc(u8, plaintext.len + length + trailer_size);
    errdefer gpa.free(file);
    const header = file[0..length];
    header[0..8].* = magic.*;
    mem.writeInt(u16, header[8..10], if (factors.hardware != null) 2 else 1, .little);
    mem.writeInt(u16, header[10..12], 1, .little);
    mem.writeInt(u32, header[12..16], cost.memory_kib, .little);
    mem.writeInt(u32, header[16..20], cost.iterations, .little);
    mem.writeInt(u32, header[20..24], cost.lanes, .little);
    mem.writeInt(u64, header[24..32], plaintext.len, .little);
    try io.randomSecure(header[32..108]);
    if (factors.hardware) |hardware| {
        header[108..140].* = hardware.spec.challenge;
        header[140] = hardware.spec.flags;
        header[141] = hardware.spec.slot;
        header[142..144].* = @splat(0);
    }
    var keys: Keys = undefined;
    defer keys.deinit();
    try keys.init(gpa, io, factors, header, cost);
    const mac_offset = file.len - Hmac.mac_length;
    const wrapped = file[length..mac_offset];
    Aes.encrypt(
        wrapped[0..plaintext.len],
        wrapped[plaintext.len..][0..Aes.tag_length],
        plaintext,
        header,
        header[64..76].*,
        keys.aes,
    );
    threefish.ctr(wrapped, &keys.threefish, header[76..92], header[92..108]);
    Hmac.create(file[mac_offset..][0..Hmac.mac_length], file[0..mac_offset], &keys.mac);
    return file;
}

/// The caller owns the returned secret and must wipe it before freeing it.
pub fn open(gpa: mem.Allocator, io: std.Io, factors: Factors, file: []const u8) ![]u8 {
    const parsed = try layout(file);
    if (parsed.hardware) |expected| {
        const supplied = factors.hardware orelse return error.HardwareRequired;
        if (supplied.spec.slot != expected.slot or supplied.spec.flags != expected.flags or
            !mem.eql(u8, &supplied.spec.challenge, &expected.challenge))
            return error.HardwareChallengeChanged;
    } else if (factors.hardware != null) return error.UnexpectedHardwareFactor;
    try factors.validate();
    const header = file[0..parsed.header_length];
    var keys: Keys = undefined;
    defer keys.deinit();
    try keys.init(gpa, io, factors, header, parsed.cost);
    const mac_offset = file.len - Hmac.mac_length;
    var expected: [Hmac.mac_length]u8 = undefined;
    Hmac.create(&expected, file[0..mac_offset], &keys.mac);
    if (!crypto.timing_safe.eql(
        [Hmac.mac_length]u8,
        expected,
        file[mac_offset..][0..Hmac.mac_length].*,
    )) return error.AuthenticationFailed;
    const inner = try gpa.dupe(u8, file[parsed.header_length..mac_offset]);
    defer wipeFree(gpa, inner);
    threefish.ctr(inner, &keys.threefish, header[76..92], header[92..108]);
    const size = inner.len - Aes.tag_length;
    const plaintext = try gpa.alloc(u8, size);
    errdefer wipeFree(gpa, plaintext);
    try Aes.decrypt(
        plaintext,
        inner[0..size],
        inner[size..][0..Aes.tag_length].*,
        header,
        header[64..76].*,
        keys.aes,
    );
    return plaintext;
}

pub fn wipeFree(gpa: mem.Allocator, bytes: []u8) void {
    crypto.secureZero(u8, bytes);
    gpa.free(bytes);
}

test {
    _ = threefish;
    _ = @import("generator.zig");
}

test "composite credentials and authenticated envelope boundaries" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const factors: Factors = .{ .password = "test password", .keyfile = "example fixture" };
    const cost: Cost = .{ .memory_kib = 19 * 1024, .iterations = 2, .lanes = 2 };
    const data: [140]u8 = @splat(0xac);
    const file = try seal(gpa, io, factors, cost, &data);
    defer gpa.free(file);
    const opened = try open(gpa, io, factors, file);
    defer wipeFree(gpa, opened);
    try std.testing.expectEqualSlices(u8, &data, opened);
    try std.testing.expectError(error.AuthenticationFailed, open(gpa, io, .{
        .password = factors.password,
    }, file));
    const truncated = file[0 .. file.len - 1];
    try std.testing.expectError(error.InvalidLength, open(gpa, io, factors, truncated));
    for ([_]usize{ 32, 64, 76, 92, header_size, file.len - 1 }) |offset| {
        file[offset] ^= 1;
        try std.testing.expectError(error.AuthenticationFailed, open(gpa, io, factors, file));
        file[offset] ^= 1;
    }
    mem.writeInt(u32, file[12..16], 0xffffffff, .little);
    try std.testing.expectError(error.UnsupportedCost, open(gpa, io, factors, file));
}

test "RFC 8452 C.2 AES-256-GCM-SIV empty message" {
    var key: [32]u8 = @splat(0);
    key[0] = 1;
    var nonce: [12]u8 = @splat(0);
    nonce[0] = 3;
    var tag: [16]u8 = undefined;
    Aes.encrypt(&.{}, &tag, "", "", nonce, key);
    var expected: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "07f5f4169bbf55a8400cd47ea6fd400f");
    try std.testing.expectEqual(expected, tag);
}

test "fuzz header validity and length invariants" {
    try std.testing.fuzz({}, fuzzHeader, .{});
}

fn fuzzHeader(_: void, smith: *std.testing.Smith) !void {
    var input: [512]u8 = undefined;
    const length = smith.slice(&input);
    if (length >= overhead) {
        if (smith.value(bool)) input[0..12].* = "SOLUNE\r\n\x01\x00\x01\x00".*;
        if (smith.value(bool)) {
            mem.writeInt(u32, input[12..16], 19 * 1024, .little);
            mem.writeInt(u32, input[16..20], 2, .little);
            mem.writeInt(u32, input[20..24], 1, .little);
        }
        if (smith.value(bool)) mem.writeInt(u64, input[24..32], length - overhead, .little);
    }
    if (layout(input[0..length])) |parsed| {
        try parsed.cost.validate();
        try std.testing.expect(length >= parsed.header_length + trailer_size);
        try std.testing.expectEqual(@as(u64, length - parsed.header_length - trailer_size), mem.readInt(
            u64,
            input[24..32],
            .little,
        ));
    } else |_| {}
}

test "hardware envelope requires its enrolled challenge, response and composite factors" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var response: [20]u8 = undefined;
    const spec: HardwareSpec = .{ .challenge = @splat(0xa5), .flags = 3, .slot = 2 };
    crypto.auth.hmac.HmacSha1.create(&response, &spec.challenge, "synthetic token probe");
    var factors: Factors = .{
        .password = "test phrase",
        .keyfile = "test keyfile",
        .hardware = .{ .spec = spec, .response = &response },
    };
    const cost: Cost = .{ .memory_kib = 19 * 1024, .iterations = 2 };
    const envelope = try seal(gpa, io, factors, cost, "synthetic entry");
    defer gpa.free(envelope);
    try std.testing.expectEqual(spec, (try hardwareSpec(envelope)).?);
    const plaintext = try open(gpa, io, factors, envelope);
    defer wipeFree(gpa, plaintext);
    try std.testing.expectEqualStrings("synthetic entry", plaintext);
    try std.testing.expectError(error.HardwareRequired, open(gpa, io, .{
        .password = factors.password,
        .keyfile = factors.keyfile,
    }, envelope));
    response[0] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, open(gpa, io, factors, envelope));
    response[0] ^= 1;
    envelope[108] ^= 1;
    try std.testing.expectError(error.HardwareChallengeChanged, open(gpa, io, factors, envelope));
    envelope[108] ^= 1;
    factors.password = "";
    try std.testing.expectError(error.InvalidFactors, open(gpa, io, factors, envelope));
}

test "open independent OpenSSL and threefishcipher envelope" {
    const hex = "534f4c554e450d0a01000100004c000002000000010000001a00000000000000" ++
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" ++
        "606162636465666768696a6b12cf8cafb3594cdfe29d719bcf8c9044b4ea90a0" ++
        "0dc05020cdce4cb81b79d671cf9b08fbcc26728aa4118bccf384fac30a6bb94c" ++
        "7b79187f8c293d6c89e7a2237f362d27dd5031b3d6fc";
    var file: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&file, hex);
    const gpa = std.testing.allocator;
    const plaintext = try open(gpa, std.testing.io, .{
        .password = "fake master",
        .keyfile = "fake keyfile",
    }, &file);
    defer wipeFree(gpa, plaintext);
    try std.testing.expectEqualStrings("Solune independent fixture", plaintext);
}

test "open independent version 2 hardware envelope" {
    const hex = "534f4c554e450d0a02000100004c000002000000010000001a00000000000000" ++
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" ++
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" ++
        "808182838485868788898a8b03020000be2b00a891f7f7405af0517810595ef5" ++
        "cb17db69883f411757a2a13db9561a5d7acf2d27fa825e533245d6db2499884a" ++
        "8a4e04144218b519eb0fabad48b7b69a6f9fe6afc4345bd1a9b2";
    var file: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&file, hex);
    var response: [20]u8 = undefined;
    for (&response, 0..) |*byte, index| byte.* = @intCast(index + 77);
    const gpa = std.testing.allocator;
    const spec = (try hardwareSpec(&file)).?;
    const plaintext = try open(gpa, std.testing.io, .{
        .password = "fake master",
        .keyfile = "fake keyfile",
        .hardware = .{ .spec = spec, .response = &response },
    }, &file);
    defer wipeFree(gpa, plaintext);
    try std.testing.expectEqualStrings("Solune independent fixture", plaintext);
}
