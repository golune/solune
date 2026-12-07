const std = @import("std");

const rotations = [8][8]u6{
    .{ 24, 13, 8, 47, 8, 17, 22, 37 },
    .{ 38, 19, 10, 55, 49, 18, 23, 52 },
    .{ 33, 4, 51, 13, 34, 41, 59, 17 },
    .{ 5, 20, 48, 41, 47, 28, 16, 25 },
    .{ 41, 9, 37, 31, 12, 47, 44, 30 },
    .{ 16, 34, 56, 51, 4, 53, 42, 41 },
    .{ 31, 44, 47, 46, 19, 42, 44, 25 },
    .{ 9, 48, 35, 52, 23, 31, 37, 20 },
};
const permutation = [16]u8{ 0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1 };
pub const block_size = 128;

pub const Schedule = struct {
    subkeys: [21][16]u64,

    pub fn init(self: *Schedule, key: *const [128]u8, tweak: *const [16]u8) void {
        var words: [17]u64 = undefined;
        defer std.crypto.secureZero(u64, &words);
        words[16] = 0x1bd11bdaa9fc1a22;
        for (0..16) |index| {
            words[index] = std.mem.readInt(u64, key[index * 8 ..][0..8], .little);
            words[16] ^= words[index];
        }

        const low = std.mem.readInt(u64, tweak[0..8], .little);
        const high = std.mem.readInt(u64, tweak[8..16], .little);
        const tweaks = [3]u64{ low, high, low ^ high };
        for (&self.subkeys, 0..) |*subkey, round| {
            for (subkey, 0..) |*word, index| word.* = words[(round + index) % 17];
            subkey[13] +%= tweaks[round % 3];
            subkey[14] +%= tweaks[(round + 1) % 3];
            subkey[15] +%= round;
        }
    }

    pub fn deinit(self: *Schedule) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    pub fn encrypt(self: *const Schedule, block: *[block_size]u8) void {
        var state: [16]u64 = undefined;
        defer std.crypto.secureZero(u64, &state);
        var mixed: [16]u64 = undefined;
        defer std.crypto.secureZero(u64, &mixed);
        for (&state, 0..) |*word, index| {
            word.* = std.mem.readInt(u64, block[index * 8 ..][0..8], .little);
        }
        for (0..10) |cycle| {
            inline for (0..8) |round| {
                if (round % 4 == 0) {
                    const subkey = &self.subkeys[cycle * 2 + round / 4];
                    inline for (0..16) |index| state[index] +%= subkey[index];
                }
                inline for (0..8) |pair| {
                    const even = pair * 2;
                    mixed[even] = state[even] +% state[even + 1];
                    mixed[even + 1] =
                        std.math.rotl(u64, state[even + 1], rotations[round][pair]) ^ mixed[even];
                }
                inline for (permutation, 0..) |source, index| state[index] = mixed[source];
            }
        }
        for (state, self.subkeys[20], 0..) |value, key_word, index| {
            std.mem.writeInt(u64, block[index * 8 ..][0..8], value +% key_word, .little);
        }
    }
};

pub fn ctr(bytes: []u8, key: *const [128]u8, prefix: *const [16]u8, tweak: *const [16]u8) void {
    var schedule: Schedule = undefined;
    schedule.init(key, tweak);
    defer schedule.deinit();
    var stream: [block_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &stream);
    for (0..std.math.divCeil(usize, bytes.len, block_size) catch unreachable) |index| {
        stream = @splat(0);
        stream[0..16].* = prefix.*;
        std.mem.writeInt(u64, stream[16..24], index, .little);
        schedule.encrypt(&stream);
        const offset = index * block_size;
        for (bytes[offset..][0..@min(block_size, bytes.len - offset)], 0..) |*byte, inner| {
            byte.* ^= stream[inner];
        }
    }
}

test "Skein 1.3 Threefish-1024 zero key, tweak and plaintext KAT" {
    var schedule: Schedule = undefined;
    schedule.init(&@splat(0), &@splat(0));
    defer schedule.deinit();
    var block: [block_size]u8 = @splat(0);
    schedule.encrypt(&block);
    const hex = "f05c3d0a3d05b304f785ddc7d1e036015c8aa76e2f217b06c6e1544c0bc1a90d" ++
        "f0accb9473c24e0fd54fea68057f43329cb454761d6df5cf7b2e9b3614fbd5a2" ++
        "0b2e4760b40603540d82eabc5482c171c832afbe68406bc39500367a592943fa" ++
        "9a5b4a43286ca3c4cf46104b443143d560a4b230488311df4feef7e1dfe8391e";
    var expected: [block_size]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, hex);
    try std.testing.expectEqualSlices(u8, &expected, &block);
}

test "Threefish-1024 nonzero key, tweak and plaintext match the C reference" {
    var key: [128]u8 = undefined;
    var tweak: [16]u8 = undefined;
    var block: [block_size]u8 = undefined;
    for (&key, 0..) |*byte, index| byte.* = @intCast(0x10 + index);
    for (&tweak, 0..) |*byte, index| byte.* = @intCast(index);
    for (&block, 0..) |*byte, index| byte.* = @intCast(0xff - index);

    var schedule: Schedule = undefined;
    schedule.init(&key, &tweak);
    defer schedule.deinit();
    schedule.encrypt(&block);

    const hex = "a6654ddbd73cc3b05dd777105aa849bce49372eaaffc5568d254771bab85531c94" ++
        "f780e7ffaae430d5d8af8c70eebbe1760f3b42b737a89cb363490d670314bd8a" ++
        "a41ee63c2e1f45fbd477922f8360b388d6125ea6c7af0ad7056d01796e90c833" ++
        "13f4150a5716b30ed5f569288ae974ce2b4347926fce57de44512177dd7cde";
    var expected: [block_size]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, hex);
    try std.testing.expectEqualSlices(u8, &expected, &block);
}
