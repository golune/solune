const std = @import("std");
const linux = std.os.linux;

pub fn main(init: std.process.Init) void {
    _ = std.posix.prctl(.SET_DUMPABLE, .{@as(c_ulong, 0)}) catch std.process.exit(1);
    var response: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &response);
    const result = linux.pread(3, &response, response.len, 0);
    if (linux.errno(result) != .SUCCESS or result == 0 or result > response.len or
        response[result - 1] != 10 or
        std.mem.indexOfScalar(u8, response[0 .. result - 1], 10) != null)
    {
        std.crypto.secureZero(u8, &response);
        std.process.exit(1);
    }
    std.Io.File.stdout().writeStreamingAll(init.io, response[0..result]) catch {
        std.crypto.secureZero(u8, &response);
        std.process.exit(1);
    };
}
