const std = @import("std");

pub const password_alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-=?@^_";
pub const length_max = 4096;
pub const RawFormat = enum(u8) { hex, base64, base32, recovery };

/// Sample unique printable ASCII characters without modulo bias.
pub fn password(
    io: std.Io,
    output: []u8,
    alphabet: []const u8,
    exclusions: []const u8,
) !void {
    if (output.len == 0 or output.len > length_max) return error.InvalidLength;
    if (alphabet.len > 95 or exclusions.len > 95) return error.InvalidAlphabet;
    var allowed: [95]u8 = undefined;
    var count: usize = 0;
    for (alphabet) |character| {
        if (character < 32 or character > 126) return error.InvalidAlphabet;
        if (std.mem.indexOfScalar(u8, exclusions, character) != null) continue;
        if (std.mem.indexOfScalar(u8, allowed[0..count], character) != null) continue;
        allowed[count] = character;
        count += 1;
    }
    if (count < 2) return error.InvalidAlphabet;
    const accept_below = 256 - 256 % count;
    var randomness: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &randomness);
    errdefer std.crypto.secureZero(u8, output);
    var generated: usize = 0;
    // More than twice the expected byte budget even for the largest rejection rate.
    for (0..(output.len / randomness.len + 1) * 4) |_| {
        try io.randomSecure(&randomness);
        for (randomness) |byte| {
            if (byte >= accept_below) continue;
            output[generated] = allowed[byte % count];
            generated += 1;
            if (generated == output.len) return;
        }
    }
    return error.RandomSamplingLimit;
}

pub fn encoded(
    io: std.Io,
    output: []u8,
    format: RawFormat,
    byte_count: usize,
) ![]u8 {
    var secret: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    errdefer std.crypto.secureZero(u8, output);
    if (byte_count == 0 or byte_count > secret.len) return error.InvalidLength;
    if (format == .recovery and byte_count > 64) return error.InvalidLength;
    const received = if (format == .recovery) byte_count * 10 else byte_count;
    try io.randomSecure(secret[0..received]);
    const data = secret[0..received];
    switch (format) {
        .hex => {
            const alphabet = "0123456789abcdef";
            if (output.len < data.len * 2) return error.OutputTooShort;
            for (data, 0..) |byte, index| {
                output[index * 2] = alphabet[byte >> 4];
                output[index * 2 + 1] = alphabet[byte & 15];
            }
            return output[0 .. data.len * 2];
        },
        .base64 => {
            const encoder = std.base64.standard.Encoder;
            if (output.len < encoder.calcSize(data.len)) return error.OutputTooShort;
            return @constCast(encoder.encode(output, data));
        },
        .base32 => return writeBase32(output, data),
        .recovery => {
            const code_chars = @divCeil(80, 5);
            if (output.len < byte_count * (code_chars + 1) - 1) return error.OutputTooShort;
            var offset: usize = 0;
            for (0..byte_count) |index| {
                if (index > 0) {
                    output[offset] = 10;
                    offset += 1;
                }
                const source = index * 10;
                offset += (try writeBase32(output[offset..], data[source..][0..10])).len;
            }
            return output[0..offset];
        },
    }
}

fn writeBase32(output: []u8, data: []const u8) ![]u8 {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if (output.len < @divCeil(data.len * 8, 5)) return error.OutputTooShort;
    var offset: usize = 0;
    var remaining: u4 = 0;
    var bits: u16 = 0;
    for (data) |byte| {
        bits = (bits << 8) | byte;
        remaining += 8;
        while (remaining >= 5) {
            remaining -= 5;
            output[offset] = alphabet[(bits >> remaining) & 31];
            offset += 1;
        }
    }
    if (remaining > 0) {
        output[offset] = alphabet[(bits << (5 - remaining)) & 31];
        offset += 1;
    }
    return output[0..offset];
}

pub fn passphrase(
    gpa: std.mem.Allocator,
    io: std.Io,
    output: []u8,
    wordlist: []const u8,
    word_count: usize,
) ![]u8 {
    if (word_count < 3 or word_count > 32) return error.InvalidLength;
    if (wordlist.len > 2 * 1024 * 1024) return error.WordlistTooLarge;
    var words: std.ArrayList([]const u8) = .empty;
    defer words.deinit(gpa);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(gpa);
    var lines = std.mem.splitScalar(u8, wordlist, 10);
    while (lines.next()) |line| {
        const word = std.mem.trim(u8, line, " \t\r");
        if (word.len == 0) continue;
        if (word.len > 48 or words.items.len >= 50_000) return error.InvalidWordlist;
        for (word, 0..) |byte, index| {
            if (std.ascii.isAlphabetic(byte)) continue;
            if (byte != 45 or index == 0 or index + 1 == word.len or word[index - 1] == 45)
                return error.InvalidWordlist;
        }
        const result = try seen.getOrPut(gpa, word);
        if (result.found_existing) return error.DuplicateWord;
        try words.append(gpa, word);
    }
    if (words.items.len < 2048) return error.WordlistTooSmall;
    errdefer std.crypto.secureZero(u8, output);
    var position: usize = 0;
    for (0..word_count) |index| {
        const limit: u64 = 1 << 32;
        const acceptable = limit - limit % words.items.len;
        const random = uniform: {
            for (0..32) |_| {
                var sample: u32 = undefined;
                try io.randomSecure(std.mem.asBytes(&sample));
                if (sample < acceptable) break :uniform sample;
            }
            return error.RandomSamplingLimit;
        };
        const word = words.items[random % words.items.len];
        if (word.len + @intFromBool(index > 0) > output.len - position)
            return error.OutputTooShort;
        if (index > 0) {
            output[position] = 32;
            position += 1;
        }
        @memcpy(output[position..][0..word.len], word);
        position += word.len;
    }
    return output[0..position];
}

test "base32 uses standard unpadded vectors" {
    var output: [16]u8 = undefined;
    try std.testing.expectEqualStrings("MZXW6YTBOI", try writeBase32(&output, "foobar"));
}

test "password generation excludes requested bytes and avoids degenerate alphabets" {
    var output: [length_max]u8 = undefined;
    try password(std.testing.io, &output, "abcde", "bde");
    for (output) |character| {
        try std.testing.expect(character == 97 or character == 99);
    }
    try std.testing.expectError(
        error.InvalidAlphabet,
        password(std.testing.io, &output, "aaab", "b"),
    );
}
