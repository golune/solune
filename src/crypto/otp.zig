const std = @import("std");
const hmac = std.crypto.auth.hmac;

pub const Algorithm = enum { sha1, sha256, sha512 };

pub fn code(seed: []const u8, counter: u64) ![6]u8 {
    var output: [6]u8 = undefined;
    try generate(seed, counter, .sha1, &output);
    return output;
}

pub fn generate(seed: []const u8, counter: u64, algorithm: Algorithm, output: []u8) !void {
    if (output.len != 6 and output.len != 8) return error.InvalidOtpDigits;
    if (seed.len == 0 or seed.len > 4096) return error.InvalidOtpSeed;
    var key: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    var length: usize = 0;
    var bits: u4 = 0;
    var accumulator: u16 = 0;
    var padded = false;
    for (seed) |byte| {
        if (std.ascii.isWhitespace(byte)) continue;
        if (byte == 61) {
            padded = true;
            continue;
        }
        if (padded) return error.InvalidOtpSeed;
        const upper = std.ascii.toUpper(byte);
        const value: u16 = switch (upper) {
            65...90 => upper - 65,
            50...55 => upper - 50 + 26,
            else => return error.InvalidOtpSeed,
        };
        accumulator = (accumulator << 5) | value;
        bits += 5;
        if (bits >= 8) {
            if (length == key.len) return error.InvalidOtpSeed;
            bits -= 8;
            key[length] = @truncate(accumulator >> bits);
            length += 1;
        }
    }
    if (length == 0 or bits >= 5 or (accumulator & ((@as(u16, 1) << bits) - 1)) != 0)
        return error.InvalidOtpSeed;
    var message: [8]u8 = undefined;
    std.mem.writeInt(u64, &message, counter, .big);
    var digest: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    const hash: []const u8 = switch (algorithm) {
        .sha1 => hash: {
            hmac.HmacSha1.create(digest[0..20], &message, key[0..length]);
            break :hash digest[0..20];
        },
        .sha256 => hash: {
            hmac.sha2.HmacSha256.create(digest[0..32], &message, key[0..length]);
            break :hash digest[0..32];
        },
        .sha512 => hash: {
            hmac.sha2.HmacSha512.create(&digest, &message, key[0..length]);
            break :hash &digest;
        },
    };
    const offset = hash[hash.len - 1] & 15;
    const modulus: u32 = if (output.len == 8) 100_000_000 else 1_000_000;
    var number = (std.mem.readInt(u32, hash[offset..][0..4], .big) & 0x7fffffff) % modulus;
    for (0..output.len) |index| {
        output[output.len - 1 - index] = @as(u8, @intCast(number % 10)) + 48;
        number /= 10;
    }
}

pub const Settings = struct {
    algorithm: Algorithm = .sha1,
    digits: u8 = 6,
    period: u64 = 30,
    counter: u64 = 0,

    pub fn parse(value: []const u8, hotp: bool) !Settings {
        var config: Settings = .{};
        if (value.len == 0) return config;
        var parts = std.mem.splitScalar(u8, value, 58);
        if (hotp) {
            config.counter = std.fmt.parseUnsigned(u64, parts.next().?, 10) catch
                return error.InvalidOtpCounter;
        }
        const algorithm = parts.next() orelse return config;
        config.algorithm = if (std.ascii.eqlIgnoreCase(algorithm, "SHA1")) .sha1 else if (std.ascii.eqlIgnoreCase(algorithm, "SHA256")) .sha256 else if (std.ascii.eqlIgnoreCase(algorithm, "SHA512")) .sha512 else return error.InvalidOtpAlgorithm;
        const digits = parts.next() orelse return error.InvalidOtpDigits;
        config.digits = std.fmt.parseUnsigned(u8, digits, 10) catch return error.InvalidOtpDigits;
        if (config.digits != 6 and config.digits != 8) return error.InvalidOtpDigits;
        if (!hotp) {
            const period = parts.next() orelse return error.InvalidOtpPeriod;
            config.period = std.fmt.parseUnsigned(u64, period, 10) catch return error.InvalidOtpPeriod;
            if (config.period < 1 or config.period > 86400) return error.InvalidOtpPeriod;
        }
        if (parts.next() != null) return error.InvalidOtpSettings;
        return config;
    }
};

test "RFC 4226 HOTP counters and RFC 6238 six-digit truncation" {
    const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    try std.testing.expectEqualStrings("755224", &(try code(seed, 0)));
    try std.testing.expectEqualStrings("287082", &(try code(seed, 1)));
    try std.testing.expectError(error.InvalidOtpSeed, code("ZZ", 1));
    var additional: [8]u8 = undefined;
    try generate(seed, 1, .sha1, &additional);
    try std.testing.expectEqualStrings("94287082", &additional);
    const sha256_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    try generate(sha256_seed, 1, .sha256, &additional);
    try std.testing.expectEqualStrings("46119246", &additional);
    const options = try Settings.parse("45:SHA512:8", true);
    try std.testing.expectEqual(@as(u64, 45), options.counter);
    try std.testing.expectEqual(Algorithm.sha512, options.algorithm);
}
