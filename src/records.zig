const std = @import("std");
const vault = @import("vault.zig");
const mem = std.mem;

pub const fields_count = 9;
pub const count_max = 100_000;
const field_max = 256 * 1024;
const magic_v1 = "SOLREC\x01\x00";
const magic_v2 = "SOLREC\x02\x00";
const magic_v3 = "SOLREC\x03\x00";
const magic = "SOLREC\x04\x00";
const header_length = magic.len + 4 + 8 + 4 + 4 + 4;
const row_overhead = 8 + 4 + 4 * 8 + fields_count * 4;
const attachment_overhead = 8 + 4 + 4;
const attachment_max = 32 * 1024 * 1024;
const attachment_count_max = 8192;
const history_limit = 10;
const history_count_max = 100_000;
const custom_overhead: usize = 8 + 1 + 4 + 4;
const custom_count_max = 100_000;

pub const Kind = enum(u8) {
    website,
    email,
    ssh,
    pgp,
    signing,
    totp,
    hotp,
    api_key,
    access_token,
    recovery_codes,
    note,
    certificate,
    symmetric_key,
    wifi,
    database,
    custom,
};

pub const Field = enum(u8) {
    title,
    account,
    target,
    public_data,
    folder,
    tags,
    secret,
    auxiliary,
    notes,
};

pub const Status = enum(u8) { active, archived, trashed };

pub const View = struct {
    id: u64 = 0,
    kind: Kind = .website,
    status: Status = .active,
    favorite: bool = false,
    created: i64 = 0,
    modified: i64 = 0,
    accessed: i64 = 0,
    expiration: i64 = 0,
    fields: [fields_count][]const u8 = @splat(""),

    pub fn field(self: View, index: Field) []const u8 {
        return self.fields[@backingInt(index)];
    }

    fn validate(self: View) !void {
        if (self.id == 0 or self.id >= std.math.maxInt(i64)) return error.InvalidIdentifier;
        if (mem.trim(u8, self.field(.title), " \t\r\n").len == 0) return error.RequiredTitle;
        if (self.expiration < 0) return error.InvalidExpiration;
        for (self.fields) |value| {
            if (value.len > field_max) return error.FieldTooLarge;
            if (mem.indexOfScalar(u8, value, 0) != null or !std.unicode.utf8ValidateSlice(value))
                return error.InvalidText;
        }
        const folder = self.field(.folder);
        if (folder.len > 1024) return error.InvalidFolder;
        if (folder.len > 0) {
            var parts = mem.splitScalar(u8, folder, 47);
            var depth: u8 = 0;
            while (parts.next()) |part| {
                depth += 1;
                if (depth > 16 or part.len == 0 or mem.eql(u8, part, ".") or mem.eql(u8, part, ".."))
                    return error.InvalidFolder;
            }
        }
    }
};

const Entry = struct {
    view: View,
    owned: []u8,

    fn init(gpa: mem.Allocator, view: View) !Entry {
        try view.validate();
        var length: usize = 0;
        for (view.fields) |value| length += value.len;
        const owned = try gpa.alloc(u8, length);
        var result: Entry = .{ .view = view, .owned = owned };
        var position: usize = 0;
        for (view.fields, &result.view.fields) |value, *dest| {
            @memcpy(owned[position..][0..value.len], value);
            dest.* = owned[position..][0..value.len];
            position += value.len;
        }
        return result;
    }

    fn deinit(self: Entry, gpa: mem.Allocator) void {
        vault.wipeFree(gpa, self.owned);
    }
};

pub const Attachment = struct {
    owner: u64,
    name: []const u8,
    data: []const u8,
    owned: []u8,

    fn deinit(self: Attachment, gpa: mem.Allocator) void {
        vault.wipeFree(gpa, self.owned);
    }
};

pub const CustomField = struct {
    owner: u64,
    name: []const u8,
    value: []const u8,
    sensitive: bool,
    owned: []u8,

    fn deinit(self: CustomField, gpa: mem.Allocator) void {
        vault.wipeFree(gpa, self.owned);
    }
};

pub const Records = struct {
    gpa: mem.Allocator,
    entries: std.ArrayList(Entry) = .empty,
    attachments: std.ArrayList(Attachment) = .empty,
    revisions: std.ArrayList(Entry) = .empty,
    custom_fields: std.ArrayList(CustomField) = .empty,
    next_id: u64 = 1,
    serialized_length: usize = header_length,

    pub fn deinit(self: *Records) void {
        for (self.entries.items) |entry| entry.deinit(self.gpa);
        self.entries.deinit(self.gpa);
        for (self.attachments.items) |attachment| attachment.deinit(self.gpa);
        self.attachments.deinit(self.gpa);
        for (self.revisions.items) |item| item.deinit(self.gpa);
        self.revisions.deinit(self.gpa);
        for (self.custom_fields.items) |item| item.deinit(self.gpa);
        self.custom_fields.deinit(self.gpa);
        self.* = undefined;
    }

    pub fn len(self: Records) usize {
        return self.entries.items.len;
    }

    pub fn at(self: Records, index: usize) ?View {
        if (index >= self.len()) return null;
        return self.entries.items[index].view;
    }

    fn find(self: Records, id: u64) ?usize {
        var low: usize = 0;
        var high = self.len();
        while (low < high) {
            const mid = low + (high - low) / 2;
            const current = self.entries.items[mid].view.id;
            if (current < id) {
                low = mid + 1;
            } else if (current > id) {
                high = mid;
            } else return mid;
        }
        return null;
    }

    pub fn get(self: Records, id: u64) ?View {
        return self.at(self.find(id) orelse return null);
    }

    pub fn put(self: *Records, input: View, now: i64) !u64 {
        return self.putWithHistory(input, now, true);
    }

    pub fn putWithHistory(self: *Records, input: View, now: i64, record_history: bool) !u64 {
        var view = input;
        view.modified = now;
        if (input.id == 0) {
            view.id = self.next_id;
            view.created = now;
            view.accessed = 0;
            try self.append(view);
        } else {
            const index = self.find(input.id) orelse return error.UnknownEntry;
            const old = self.entries.items[index];
            view.created = old.view.created;
            view.accessed = old.view.accessed;
            const replacement = try Entry.init(self.gpa, view);
            errdefer replacement.deinit(self.gpa);
            var size = self.serialized_length - old.owned.len + replacement.owned.len;
            var prune: ?usize = null;
            if (record_history) {
                prune = self.oldestIfFull(view.id);
                size += row_overhead + old.owned.len;
                if (prune) |removed| size -= row_overhead + self.revisions.items[removed].owned.len;
            }
            if (size > vault.payload_max) return error.PayloadTooLarge;
            if (record_history) {
                if (prune == null) {
                    if (self.revisions.items.len >= history_count_max)
                        return error.TooManyRevisions;
                    try self.revisions.ensureUnusedCapacity(self.gpa, 1);
                } else {
                    self.revisions.orderedRemove(prune.?).deinit(self.gpa);
                }
                self.revisions.appendAssumeCapacity(old);
            } else old.deinit(self.gpa);
            self.entries.items[index] = replacement;
            self.serialized_length = size;
        }
        return view.id;
    }

    fn oldestIfFull(self: *const Records, id: u64) ?usize {
        var seen: usize = 0;
        var first: usize = 0;
        for (self.revisions.items, 0..) |item, index| {
            if (item.view.id != id) continue;
            if (seen == 0) first = index;
            seen += 1;
            if (seen == history_limit) return first;
        }
        return null;
    }

    pub fn revision(self: *const Records, id: u64, index: usize) ?View {
        if (index >= self.revisions.items.len) return null;
        const view = self.revisions.items[index].view;
        return if (view.id == id) view else null;
    }

    pub fn revisionOwner(self: *const Records, index: usize) ?u64 {
        if (index >= self.revisions.items.len) return null;
        return self.revisions.items[index].view.id;
    }

    pub fn restore(self: *Records, id: u64, index: usize, now: i64) !void {
        var view = self.revision(id, index) orelse return error.UnknownRevision;
        const current = self.get(id) orelse return error.UnknownEntry;
        if (view.kind == .hotp or current.kind == .hotp) return error.HotpHistoryRestoreUnsupported;
        view.status = current.status;
        _ = try self.put(view, now);
    }

    pub fn clearHistory(self: *Records, id: u64) void {
        var index = self.revisions.items.len;
        while (index > 0) {
            index -= 1;
            if (self.revisions.items[index].view.id != id) continue;
            const removed = self.revisions.orderedRemove(index);
            self.serialized_length -= row_overhead + removed.owned.len;
            removed.deinit(self.gpa);
        }
    }

    pub fn importRevision(self: *Records, owner: u64, input: View) !void {
        if (self.find(owner) == null) return error.UnknownEntry;
        if (self.revisions.items.len >= history_count_max or self.oldestIfFull(owner) != null)
            return error.TooManyRevisions;
        var view = input;
        view.id = owner;
        const entry = try Entry.init(self.gpa, view);
        errdefer entry.deinit(self.gpa);
        const size = self.serialized_length + row_overhead + entry.owned.len;
        if (size > vault.payload_max) return error.PayloadTooLarge;
        try self.revisions.append(self.gpa, entry);
        self.serialized_length = size;
    }

    fn append(self: *Records, view: View) !void {
        if (self.len() >= count_max) return error.TooManyEntries;
        if (view.id < self.next_id) return error.InvalidIdentifier;
        const entry = try Entry.init(self.gpa, view);
        errdefer entry.deinit(self.gpa);
        const size = self.serialized_length + row_overhead + entry.owned.len;
        if (size > vault.payload_max) return error.PayloadTooLarge;
        try self.entries.append(self.gpa, entry);
        self.serialized_length = size;
        self.next_id = view.id + 1;
    }

    pub fn appendImported(self: *Records, input: View, timestamp: i64) !void {
        var view = input;
        view.id = self.next_id;
        if (view.created == 0) view.created = timestamp;
        if (view.modified == 0) view.modified = view.created;
        try self.append(view);
    }

    pub fn rollBackAppend(self: *Records, previous_count: usize, previous_next: u64) void {
        std.debug.assert(previous_count <= self.len());
        for (self.entries.items[previous_count..]) |entry| {
            self.serialized_length -= row_overhead + entry.owned.len;
            entry.deinit(self.gpa);
        }
        self.entries.shrinkRetainingCapacity(previous_count);
        var index = self.attachments.items.len;
        while (index > 0) {
            index -= 1;
            const item = self.attachments.items[index];
            if (item.owner >= previous_next) self.detach(item.owner, index) catch unreachable;
        }
        index = self.revisions.items.len;
        while (index > 0) {
            index -= 1;
            const item = self.revisions.items[index];
            if (item.view.id < previous_next) continue;
            self.serialized_length -= row_overhead + item.owned.len;
            self.revisions.orderedRemove(index).deinit(self.gpa);
        }
        index = self.custom_fields.items.len;
        while (index > 0) {
            index -= 1;
            const item = self.custom_fields.items[index];
            if (item.owner >= previous_next) self.removeCustom(item.owner, index) catch unreachable;
        }
        self.next_id = previous_next;
    }

    pub fn touch(self: *Records, id: u64, now: i64) bool {
        const index = self.find(id) orelse return false;
        self.entries.items[index].view.accessed = now;
        return true;
    }

    pub fn changeStatus(self: *Records, id: u64, status: Status, now: i64) !void {
        const index = self.find(id) orelse return error.UnknownEntry;
        const view = &self.entries.items[index].view;
        view.status = status;
        view.modified = now;
    }

    pub fn purge(self: *Records, id: u64) !void {
        const index = self.find(id) orelse return error.UnknownEntry;
        if (self.entries.items[index].view.status != .trashed) return error.EntryNotTrashed;
        const removed = self.entries.orderedRemove(index);
        self.serialized_length -= row_overhead + removed.owned.len;
        removed.deinit(self.gpa);
        self.clearHistory(id);
        var index_custom = self.custom_fields.items.len;
        while (index_custom > 0) {
            index_custom -= 1;
            if (self.custom_fields.items[index_custom].owner == id)
                self.removeCustom(id, index_custom) catch unreachable;
        }
        var index_attachment = self.attachments.items.len;
        while (index_attachment > 0) {
            index_attachment -= 1;
            if (self.attachments.items[index_attachment].owner == id) {
                self.detach(id, index_attachment) catch unreachable;
            }
        }
    }

    pub fn attach(self: *Records, owner: u64, name: []const u8, data: []const u8) !void {
        if (self.find(owner) == null) return error.UnknownEntry;
        if (self.attachments.items.len >= attachment_count_max) return error.TooManyAttachments;
        if (name.len == 0 or name.len > 1024 or !std.unicode.utf8ValidateSlice(name))
            return error.InvalidAttachmentName;
        if (mem.indexOfAny(u8, name, "\x00/\\\r\n") != null)
            return error.InvalidAttachmentName;
        if (mem.eql(u8, name, ".") or mem.eql(u8, name, "..")) return error.InvalidAttachmentName;
        if (data.len > attachment_max) return error.AttachmentTooLarge;
        const size = self.serialized_length + attachment_overhead + name.len + data.len;
        if (size > vault.payload_max) return error.PayloadTooLarge;
        const owned = try self.gpa.alloc(u8, name.len + data.len);
        errdefer vault.wipeFree(self.gpa, owned);
        @memcpy(owned[0..name.len], name);
        @memcpy(owned[name.len..], data);
        try self.attachments.append(self.gpa, .{
            .owner = owner,
            .name = owned[0..name.len],
            .data = owned[name.len..],
            .owned = owned,
        });
        self.serialized_length = size;
    }

    pub fn detach(self: *Records, owner: u64, index: usize) !void {
        if (index >= self.attachments.items.len) return error.UnknownAttachment;
        if (self.attachments.items[index].owner != owner) return error.UnknownAttachment;
        const removed = self.attachments.orderedRemove(index);
        self.serialized_length -= attachment_overhead + removed.owned.len;
        removed.deinit(self.gpa);
    }

    pub fn setCustom(
        self: *Records,
        id: u64,
        index: ?usize,
        name: []const u8,
        value: []const u8,
        sensitive: bool,
    ) !void {
        if (self.find(id) == null) return error.UnknownEntry;
        const old = if (index) |item| replace: {
            if (item >= self.custom_fields.items.len) return error.UnknownCustomField;
            const field = self.custom_fields.items[item];
            if (field.owner != id) return error.UnknownCustomField;
            break :replace field;
        } else null;
        if (old == null and self.custom_fields.items.len >= custom_count_max)
            return error.TooManyCustomFields;
        if (mem.trim(u8, name, " \t\r\n").len == 0 or name.len > 1024)
            return error.InvalidCustomFieldName;
        if (value.len > field_max) return error.FieldTooLarge;
        for ([_][]const u8{ name, value }) |input| {
            if (mem.indexOfScalar(u8, input, 0) != null or !std.unicode.utf8ValidateSlice(input))
                return error.InvalidText;
        }
        const adjustment = if (old) |item| item.owned.len else 0;
        const size = self.serialized_length - adjustment + name.len + value.len +
            (if (old == null) custom_overhead else 0);
        if (size > vault.payload_max) return error.PayloadTooLarge;
        const owned = try self.gpa.alloc(u8, name.len + value.len);
        errdefer vault.wipeFree(self.gpa, owned);
        @memcpy(owned[0..name.len], name);
        @memcpy(owned[name.len..], value);
        const field: CustomField = .{
            .owner = id,
            .name = owned[0..name.len],
            .value = owned[name.len..],
            .sensitive = sensitive,
            .owned = owned,
        };
        if (old) |item| {
            self.custom_fields.items[index.?] = field;
            item.deinit(self.gpa);
        } else try self.custom_fields.append(self.gpa, field);
        self.serialized_length = size;
    }

    pub fn removeCustom(self: *Records, id: u64, index: usize) !void {
        if (index >= self.custom_fields.items.len) return error.UnknownCustomField;
        if (self.custom_fields.items[index].owner != id) return error.UnknownCustomField;
        const removed = self.custom_fields.orderedRemove(index);
        self.serialized_length -= custom_overhead + removed.owned.len;
        removed.deinit(self.gpa);
    }

    pub fn encode(self: Records) ![]u8 {
        const required = self.serialized_length;
        const bytes = try self.gpa.alloc(u8, required);
        var writer = std.Io.Writer.fixed(bytes);
        writer.writeAll(magic) catch unreachable;
        writer.writeInt(u32, @intCast(self.len()), .little) catch unreachable;
        writer.writeInt(u64, self.next_id, .little) catch unreachable;
        for (self.entries.items) |entry| writeView(&writer, entry.view) catch unreachable;
        writer.writeInt(u32, @intCast(self.attachments.items.len), .little) catch unreachable;
        for (self.attachments.items) |attachment| {
            writer.writeInt(u64, attachment.owner, .little) catch unreachable;
            writer.writeInt(u32, @intCast(attachment.name.len), .little) catch unreachable;
            writer.writeInt(u32, @intCast(attachment.data.len), .little) catch unreachable;
            writer.writeAll(attachment.name) catch unreachable;
            writer.writeAll(attachment.data) catch unreachable;
        }
        writer.writeInt(u32, @intCast(self.revisions.items.len), .little) catch unreachable;
        for (self.revisions.items) |item| writeView(&writer, item.view) catch unreachable;
        writer.writeInt(u32, @intCast(self.custom_fields.items.len), .little) catch unreachable;
        for (self.custom_fields.items) |item| {
            writer.writeInt(u64, item.owner, .little) catch unreachable;
            writer.writeByte(@intFromBool(item.sensitive)) catch unreachable;
            writer.writeInt(u32, @intCast(item.name.len), .little) catch unreachable;
            writer.writeInt(u32, @intCast(item.value.len), .little) catch unreachable;
            writer.writeAll(item.name) catch unreachable;
            writer.writeAll(item.value) catch unreachable;
        }
        std.debug.assert(writer.end == required);
        return bytes;
    }

    pub fn decode(gpa: mem.Allocator, bytes: []const u8) !Records {
        if (bytes.len > vault.payload_max) return error.PayloadTooLarge;
        var reader: std.Io.Reader = .fixed(bytes);
        const marker = reader.take(magic.len) catch return error.UnsupportedPayload;
        const version: u8 = for ([_]*const [8]u8{ magic_v1, magic_v2, magic_v3, magic }, 1..) |candidate, number| {
            if (mem.eql(u8, marker, candidate)) break @intCast(number);
        } else return error.UnsupportedPayload;
        const count = try reader.takeInt(u32, .little);
        if (count > count_max) return error.TooManyEntries;
        const next_id = try reader.takeInt(u64, .little);
        var result: Records = .{ .gpa = gpa };
        errdefer result.deinit();
        for (0..count) |_| try result.append(try readView(&reader));
        if (next_id < result.next_id or next_id > std.math.maxInt(i64))
            return error.InvalidIdentifier;
        if (version >= 2) {
            const attachments = try reader.takeInt(u32, .little);
            if (attachments > attachment_count_max) return error.TooManyAttachments;
            for (0..attachments) |_| {
                const owner = try reader.takeInt(u64, .little);
                const name_len = try reader.takeInt(u32, .little);
                const data_len = try reader.takeInt(u32, .little);
                if (data_len > attachment_max or name_len > 1024) return error.AttachmentTooLarge;
                const name = try reader.take(name_len);
                const data = try reader.take(data_len);
                try result.attach(owner, name, data);
            }
        }
        if (version >= 3) {
            const revisions = try reader.takeInt(u32, .little);
            if (revisions > history_count_max) return error.TooManyRevisions;
            const per_entry = try gpa.alloc(u8, count);
            defer gpa.free(per_entry);
            @memset(per_entry, 0);
            for (0..revisions) |_| {
                const view = try readView(&reader);
                const index = result.find(view.id) orelse return error.UnknownEntry;
                if (per_entry[index] >= history_limit) return error.TooManyRevisions;
                per_entry[index] += 1;
                const owned = try Entry.init(gpa, view);
                errdefer owned.deinit(gpa);
                try result.revisions.append(gpa, owned);
                result.serialized_length += row_overhead + owned.owned.len;
            }
        }
        if (version >= 4) {
            const customs = try reader.takeInt(u32, .little);
            if (customs > custom_count_max) return error.TooManyCustomFields;
            for (0..customs) |_| {
                const owner = try reader.takeInt(u64, .little);
                const flags = try reader.takeByte();
                if (flags > 1) return error.InvalidEntryFlags;
                const name_length = try reader.takeInt(u32, .little);
                const value_length = try reader.takeInt(u32, .little);
                if (name_length > 1024 or value_length > field_max) return error.FieldTooLarge;
                const name = try reader.take(name_length);
                const value = try reader.take(value_length);
                try result.setCustom(owner, null, name, value, flags == 1);
            }
        }
        if (reader.seek != reader.end) return error.TrailingPayload;
        result.next_id = next_id;
        return result;
    }
};

fn writeView(writer: *std.Io.Writer, view: View) !void {
    try writer.writeInt(u64, view.id, .little);
    try writer.writeAll(&.{
        @backingInt(view.kind), @backingInt(view.status), @intFromBool(view.favorite), 0,
    });
    for ([_]i64{ view.created, view.modified, view.accessed, view.expiration }) |time|
        try writer.writeInt(i64, time, .little);
    for (view.fields) |value| {
        try writer.writeInt(u32, @intCast(value.len), .little);
        try writer.writeAll(value);
    }
}

fn readView(reader: *std.Io.Reader) !View {
    var view: View = .{ .id = try reader.takeInt(u64, .little) };
    const attrs = try reader.take(4);
    view.kind = std.enums.fromInt(Kind, attrs[0]) orelse return error.UnsupportedEntryKind;
    view.status = std.enums.fromInt(Status, attrs[1]) orelse return error.InvalidStatus;
    if (attrs[2] > 1 or attrs[3] != 0) return error.InvalidEntryFlags;
    view.favorite = attrs[2] == 1;
    view.created = try reader.takeInt(i64, .little);
    view.modified = try reader.takeInt(i64, .little);
    view.accessed = try reader.takeInt(i64, .little);
    view.expiration = try reader.takeInt(i64, .little);
    for (&view.fields) |*value| {
        const length = try reader.takeInt(u32, .little);
        if (length > field_max) return error.FieldTooLarge;
        value.* = try reader.take(length);
    }
    return view;
}

test "record storage preserves types, nested folders and deleted identifier history" {
    const gpa = std.testing.allocator;
    var records: Records = .{ .gpa = gpa };
    defer records.deinit();
    var view: View = .{ .kind = .ssh, .favorite = true };
    view.fields[@backingInt(Field.title)] = "Work key";
    view.fields[@backingInt(Field.folder)] = "Work/Hosts";
    view.fields[@backingInt(Field.secret)] = "synthetic key";
    const keep = try records.put(view, 100);
    try records.attach(keep, "specification.bin", &.{ 0, 255, 42 });
    try records.setCustom(keep, null, "Token", "sensitive fixture", true);
    var changed = records.get(keep).?;
    changed.fields[@backingInt(Field.secret)] = "replacement key";
    _ = try records.put(changed, 101);
    const deleted = try records.put(view, 101);
    try std.testing.expectError(error.EntryNotTrashed, records.purge(deleted));
    try records.changeStatus(deleted, .trashed, 102);
    try records.purge(deleted);
    const bytes = try records.encode();
    defer vault.wipeFree(gpa, bytes);
    var reopened = try Records.decode(gpa, bytes);
    defer reopened.deinit();
    try std.testing.expectEqual(Kind.ssh, reopened.get(keep).?.kind);
    try std.testing.expectEqualStrings("Work/Hosts", reopened.get(keep).?.field(.folder));
    try std.testing.expectEqualStrings("replacement key", reopened.get(keep).?.field(.secret));
    try reopened.restore(keep, 0, 104);
    try std.testing.expectEqualStrings("synthetic key", reopened.get(keep).?.field(.secret));
    try std.testing.expectEqualSlices(u8, &.{ 0, 255, 42 }, reopened.attachments.items[0].data);
    try std.testing.expectEqualStrings("sensitive fixture", reopened.custom_fields.items[0].value);
    try std.testing.expect((try reopened.put(view, 103)) > deleted);
    for (0..bytes.len) |length| {
        if (Records.decode(gpa, bytes[0..length])) |decoded| {
            var unexpected = decoded;
            unexpected.deinit();
            return error.AcceptedTruncation;
        } else |_| {}
    }
}

test "fuzz desktop payload reader" {
    try std.testing.fuzz({}, fuzzRecords, .{});
}

fn fuzzRecords(_: void, smith: *std.testing.Smith) !void {
    var input: [1024]u8 = undefined;
    const length = smith.slice(&input);
    if (length >= magic.len and smith.value(bool)) input[0..magic.len].* = magic.*;
    const allocator = std.testing.allocator;
    if (Records.decode(allocator, input[0..length])) |open_records| {
        var records = open_records;
        defer records.deinit();
        const encoded = try records.encode();
        defer vault.wipeFree(allocator, encoded);
        var reopened = try Records.decode(allocator, encoded);
        defer reopened.deinit();
        try std.testing.expectEqual(records.len(), reopened.len());
    } else |_| {}
}
