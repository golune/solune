const std = @import("std");
const storage = @import("storage.zig");
const vault = @import("vault.zig");
const model = @import("records.zig");
const generator = @import("generator.zig");
const otp = @import("crypto/otp.zig");
const openssl = @import("crypto/openssl.zig");
const gpa = std.heap.smp_allocator;
const page_allocator = std.heap.page_allocator;
const linux = std.os.linux;

var threaded: std.Io.Threaded = undefined;
var io: std.Io = undefined;

const Bytes = extern struct {
    pointer: ?[*]const u8 = null,
    length: usize = 0,

    fn slice(self: Bytes) []const u8 {
        return if (self.length == 0) "" else self.pointer.?[0..self.length];
    }

    fn init(bytes: []const u8) Bytes {
        return .{ .pointer = bytes.ptr, .length = bytes.len };
    }
};

const Entry = extern struct {
    id: u64 = 0,
    created: i64 = 0,
    modified: i64 = 0,
    accessed: i64 = 0,
    expiration: i64 = 0,
    kind: u8 = 0,
    status: u8 = 0,
    favorite: u8 = 0,
    fields: [model.fields_count]Bytes = @splat(.{}),
};

const ImportResource = extern struct {
    row: usize,
    name: Bytes,
    data: Bytes,
    kind: u8,
};

const ImportRevision = extern struct { row: usize, view: Entry };

const ImportDetails = extern struct {
    resources: ?[*]const ImportResource,
    resource_count: usize,
    revisions: ?[*]const ImportRevision,
    revision_count: usize,
};
const HardwareKey = extern struct { spec: vault.HardwareSpec, response: [20]u8 };

const Factors = struct {
    bytes: []u8,
    password_length: usize,
    keyfile_length: usize,
    hardware: ?vault.HardwareSpec,
    pinned: bool,

    fn init(
        password: []const u8,
        keyfile_path: ?[*:0]const u8,
        hardware: ?*const HardwareKey,
    ) !Factors {
        if (password.len > vault.password_max) return error.InvalidFactors;
        const key = if (keyfile_path) |path|
            try storage.read(io, page_allocator, std.mem.span(path), vault.keyfile_max)
        else
            null;
        defer if (key) |bytes| vault.wipeFree(page_allocator, bytes);
        if (key) |bytes| if (bytes.len == 0) return error.InvalidFactors;
        const key_length = if (key) |bytes| bytes.len else 0;
        const hardware_length: usize = if (hardware != null) 20 else 0;
        if (password.len + key_length + hardware_length == 0) return error.InvalidFactors;
        const bytes = try page_allocator.alloc(u8, password.len + key_length + hardware_length);
        const pinned = linux.errno(linux.mlock(bytes.ptr, bytes.len)) == .SUCCESS;
        @memcpy(bytes[0..password.len], password);
        if (key) |material| @memcpy(bytes[password.len..][0..key_length], material);
        if (hardware) |token| @memcpy(bytes[password.len + key_length ..], &token.response);
        return .{
            .bytes = bytes,
            .password_length = password.len,
            .keyfile_length = key_length,
            .hardware = if (hardware) |token| token.spec else null,
            .pinned = pinned,
        };
    }

    fn view(self: Factors) vault.Factors {
        const key = self.bytes[self.password_length..][0..self.keyfile_length];
        return .{
            .password = self.bytes[0..self.password_length],
            .keyfile = if (key.len == 0) null else key,
            .hardware = if (self.hardware) |spec| .{
                .spec = spec,
                .response = self.bytes[self.password_length + self.keyfile_length ..][0..20],
            } else null,
        };
    }

    fn deinit(self: Factors) void {
        std.crypto.secureZero(u8, self.bytes);
        // Unmapping the dedicated allocation also releases any memory lock.
        page_allocator.free(self.bytes);
    }
};

const Session = struct {
    path: [:0]u8,
    digest: storage.Digest,
    factors: Factors,
    cost: vault.Cost,
    records: model.Records,
};

fn now() i64 {
    return std.Io.Clock.real.now(io).toSeconds();
}

fn errorMessage(err: anyerror) [*:0]const u8 {
    return @errorName(err);
}

export fn solune_init() ?[*:0]const u8 {
    _ = std.posix.prctl(.SET_DUMPABLE, .{@as(c_ulong, 0)}) catch |err|
        return errorMessage(err);
    threaded = .init(gpa, .{ .async_limit = .limited(8) });
    io = threaded.io();
    return null;
}

export fn solune_shutdown() void {
    threaded.deinit();
}

export fn solune_open(
    path: [*:0]const u8,
    password: Bytes,
    keyfile: ?[*:0]const u8,
    create: bool,
    cost: vault.Cost,
    result: *?*Session,
) ?[*:0]const u8 {
    return solune_open_with_hardware(path, password, keyfile, null, create, cost, result);
}

export fn solune_open_with_hardware(
    path: [*:0]const u8,
    password: Bytes,
    keyfile: ?[*:0]const u8,
    hardware: ?*const HardwareKey,
    create: bool,
    cost: vault.Cost,
    result: *?*Session,
) ?[*:0]const u8 {
    result.* = null;
    result.* = openSession(std.mem.span(path), password.slice(), keyfile, hardware, create, cost) catch |err| return errorMessage(err);
    return null;
}

fn openSession(
    path: [:0]const u8,
    password: []const u8,
    keyfile: ?[*:0]const u8,
    hardware: ?*const HardwareKey,
    create: bool,
    cost: vault.Cost,
) !*Session {
    const session = try gpa.create(Session);
    errdefer gpa.destroy(session);
    const path_copy = try gpa.dupeSentinel(u8, path, 0);
    errdefer gpa.free(path_copy);
    const factors = try Factors.init(password, keyfile, hardware);
    errdefer factors.deinit();
    var records: model.Records = .{ .gpa = gpa };
    errdefer records.deinit();
    const envelope = if (create) envelope: {
        const serialized = try records.encode();
        defer vault.wipeFree(gpa, serialized);
        const encrypted = try vault.seal(gpa, io, factors.view(), cost, serialized);
        errdefer gpa.free(encrypted);
        try storage.create(io, path_copy, encrypted);
        break :envelope encrypted;
    } else try storage.read(io, gpa, path_copy, vault.file_max);
    defer gpa.free(envelope);
    var used_cost = cost;
    if (!create) {
        const plaintext = try vault.open(gpa, io, factors.view(), envelope);
        defer vault.wipeFree(gpa, plaintext);
        used_cost = try vault.readCost(envelope);
        records = try model.Records.decode(gpa, plaintext);
    }
    session.* = .{
        .path = path_copy,
        .digest = storage.digest(envelope),
        .factors = factors,
        .cost = used_cost,
        .records = records,
    };
    return session;
}

export fn solune_close(session: *Session) void {
    session.records.deinit();
    session.factors.deinit();
    gpa.free(session.path);
    gpa.destroy(session);
}

export fn solune_cost(session: *const Session, result: *vault.Cost) void {
    result.* = session.cost;
}

export fn solune_pinned(session: *const Session) bool {
    return session.factors.pinned;
}

fn save(session: *Session, factors: Factors, cost: vault.Cost) !storage.Commit {
    const payload = try session.records.encode();
    defer vault.wipeFree(gpa, payload);
    const envelope = try vault.seal(gpa, io, factors.view(), cost, payload);
    defer gpa.free(envelope);
    const committed = try storage.replace(io, gpa, session.path, session.digest, envelope);
    session.digest = storage.digest(envelope);
    return committed;
}

export fn solune_save(session: *Session, uncertain: *bool) ?[*:0]const u8 {
    const committed = save(session, session.factors, session.cost) catch |err|
        return errorMessage(err);
    uncertain.* = committed == .directory_sync_failed;
    return null;
}

export fn solune_rotate(
    session: *Session,
    password: Bytes,
    keyfile: ?[*:0]const u8,
    cost: vault.Cost,
    uncertain: *bool,
) ?[*:0]const u8 {
    return solune_rotate_with_hardware(session, password, keyfile, null, cost, uncertain);
}

export fn solune_rotate_with_hardware(
    session: *Session,
    password: Bytes,
    keyfile: ?[*:0]const u8,
    hardware: ?*const HardwareKey,
    cost: vault.Cost,
    uncertain: *bool,
) ?[*:0]const u8 {
    const factors = Factors.init(password.slice(), keyfile, hardware) catch |err|
        return errorMessage(err);
    const committed = save(session, factors, cost) catch |err| {
        factors.deinit();
        return errorMessage(err);
    };
    session.factors.deinit();
    session.factors = factors;
    session.cost = cost;
    uncertain.* = committed == .directory_sync_failed;
    return null;
}

export fn solune_hardware_probe(
    path: [*:0]const u8,
    spec: *vault.HardwareSpec,
    required: *bool,
) ?[*:0]const u8 {
    var data: [vault.hardware_header_size]u8 = undefined;
    const info = storage.readHeader(io, std.mem.span(path), vault.file_max, &data) catch |err|
        return errorMessage(err);
    const token = vault.hardwareSpecFromPrefix(data[0..info.count], info.file_size) catch |err|
        return errorMessage(err);
    required.* = token != null;
    if (token) |value| spec.* = value;
    return null;
}

export fn solune_hardware_session(session: *const Session, spec: *vault.HardwareSpec) bool {
    spec.* = session.factors.hardware orelse return false;
    return true;
}

export fn solune_hardware_new(
    slot: u8,
    password: bool,
    keyfile: bool,
    spec: *vault.HardwareSpec,
) ?[*:0]const u8 {
    if (slot < 1 or slot > 2) return "InvalidHardwareSlot";
    io.randomSecure(&spec.challenge) catch |err| return errorMessage(err);
    spec.flags = vault.Factors.flags(password, keyfile);
    spec.slot = slot;
    return null;
}

export fn solune_backup(session: *Session, path: [*:0]const u8) ?[*:0]const u8 {
    backup(session, std.mem.span(path), session.factors, session.cost) catch |err|
        return errorMessage(err);
    return null;
}

export fn solune_recovery_copy(
    session: *Session,
    path: [*:0]const u8,
    password: Bytes,
    keyfile: ?[*:0]const u8,
    cost: vault.Cost,
) ?[*:0]const u8 {
    const factors = Factors.init(password.slice(), keyfile, null) catch |err|
        return errorMessage(err);
    defer factors.deinit();
    backup(session, std.mem.span(path), factors, cost) catch |err| return errorMessage(err);
    return null;
}

fn backup(session: *Session, path: []const u8, factors: Factors, cost: vault.Cost) !void {
    const payload = try session.records.encode();
    defer vault.wipeFree(gpa, payload);
    const envelope = try vault.seal(gpa, io, factors.view(), cost, payload);
    defer gpa.free(envelope);
    try storage.create(io, path, envelope);
}

export fn solune_keyfile(path: [*:0]const u8) ?[*:0]const u8 {
    var secret: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    io.randomSecure(&secret) catch |err| return errorMessage(err);
    storage.create(io, std.mem.span(path), &secret) catch |err| return errorMessage(err);
    return null;
}

export fn solune_count(session: *const Session) usize {
    return session.records.len();
}

fn copyEntry(view: model.View, result: *Entry, secret: bool) void {
    result.* = .{
        .id = view.id,
        .created = view.created,
        .modified = view.modified,
        .accessed = view.accessed,
        .expiration = view.expiration,
        .kind = @backingInt(view.kind),
        .status = @backingInt(view.status),
        .favorite = @intFromBool(view.favorite),
    };
    const visible: usize = if (secret) model.fields_count else @backingInt(model.Field.secret);
    for (view.fields[0..visible], result.fields[0..visible]) |value, *dest| {
        dest.* = .init(value);
    }
}

export fn solune_at(session: *const Session, index: usize, result: *Entry) bool {
    const view = session.records.at(index) orelse return false;
    copyEntry(view, result, false);
    return true;
}

export fn solune_get(session: *const Session, id: u64, result: *Entry) bool {
    const view = session.records.get(id) orelse return false;
    copyEntry(view, result, true);
    return true;
}

export fn solune_put(session: *Session, entry: *const Entry, id: *u64) ?[*:0]const u8 {
    const view = entryView(entry) catch |err| return errorMessage(err);
    id.* = session.records.put(view, now()) catch |err| return errorMessage(err);
    return null;
}

fn entryView(entry: *const Entry) !model.View {
    var view: model.View = .{
        .id = entry.id,
        .created = entry.created,
        .modified = entry.modified,
        .accessed = entry.accessed,
        .kind = std.enums.fromInt(model.Kind, entry.kind) orelse return error.UnsupportedEntryKind,
        .status = std.enums.fromInt(model.Status, entry.status) orelse return error.InvalidStatus,
        .favorite = entry.favorite != 0,
        .expiration = entry.expiration,
    };
    for (entry.fields, &view.fields) |source, *dest| dest.* = source.slice();
    return view;
}

export fn solune_import(
    session: *Session,
    entries: ?[*]const Entry,
    count: usize,
) ?[*:0]const u8 {
    if (count > model.count_max - session.records.len()) return "TooManyEntries";
    const values = if (entries) |pointer| pointer[0..count] else if (count == 0) &.{} else return "InvalidImport";
    importEntries(session, values) catch |err| return errorMessage(err);
    return null;
}

fn importEntries(session: *Session, entries: []const Entry) !void {
    const previous_count = session.records.len();
    const previous_next = session.records.next_id;
    errdefer session.records.rollBackAppend(previous_count, previous_next);
    const timestamp = now();
    for (entries) |*entry| {
        const view = try entryView(entry);
        try session.records.appendImported(view, timestamp);
    }
}

export fn solune_import_kdbx(
    session: *Session,
    entries: ?[*]const Entry,
    count: usize,
    archive_title: Bytes,
    source_xml: Bytes,
    source_database: Bytes,
    details: *const ImportDetails,
) ?[*:0]const u8 {
    if (count >= model.count_max - session.records.len()) return "TooManyEntries";
    const values = if (entries) |pointer| pointer[0..count] else if (count == 0) &.{} else return "InvalidImport";
    importKdbx(
        session,
        values,
        archive_title.slice(),
        source_xml.slice(),
        source_database.slice(),
        details,
    ) catch |err| return errorMessage(err);
    return null;
}

fn importKdbx(
    session: *Session,
    entries: []const Entry,
    title: []const u8,
    source_xml: []const u8,
    source_database: []const u8,
    details: *const ImportDetails,
) !void {
    const previous_count = session.records.len();
    const previous_next = session.records.next_id;
    errdefer session.records.rollBackAppend(previous_count, previous_next);
    try importEntries(session, entries);
    if (details.resource_count > model.count_max or
        details.revision_count > @min(entries.len * 10, model.count_max))
        return error.InvalidImport;
    if (details.resources) |resources| {
        for (resources[0..details.resource_count]) |item| {
            if (item.row >= entries.len) return error.InvalidImport;
            const id = previous_next + item.row;
            switch (item.kind) {
                0 => try session.records.attach(id, item.name.slice(), item.data.slice()),
                1, 2 => try session.records.setCustom(
                    id,
                    null,
                    item.name.slice(),
                    item.data.slice(),
                    item.kind == 2,
                ),
                else => return error.InvalidImport,
            }
        }
    } else if (details.resource_count != 0) return error.InvalidImport;
    if (details.revisions) |revisions| {
        for (revisions[0..details.revision_count]) |*item| {
            if (item.row >= entries.len) return error.InvalidImport;
            try session.records.importRevision(previous_next + item.row, try entryView(&item.view));
        }
    } else if (details.revision_count != 0) return error.InvalidImport;
    var archive: model.View = .{ .kind = .note };
    archive.fields[@backingInt(model.Field.title)] = title;
    archive.fields[@backingInt(model.Field.folder)] = "Imports";
    archive.fields[@backingInt(model.Field.notes)] =
        "Original KDBX and KeePass XML export, sealed in this vault.";
    const archive_id = try session.records.put(archive, now());
    try session.records.attach(archive_id, "keepass-import.xml", source_xml);
    try session.records.attach(archive_id, "original-database.kdbx", source_database);
}

export fn solune_attachment_count(session: *const Session) usize {
    return session.records.attachments.items.len;
}

export fn solune_attachment_data(
    session: *const Session,
    index: usize,
    owner: *u64,
    name: *Bytes,
    result: *Bytes,
) bool {
    if (index >= session.records.attachments.items.len) return false;
    const attachment = session.records.attachments.items[index];
    owner.* = attachment.owner;
    name.* = .init(attachment.name);
    result.* = .init(attachment.data);
    return true;
}

export fn solune_history_count(session: *const Session) usize {
    return session.records.revisions.items.len;
}

export fn solune_history_owner(session: *const Session, index: usize, owner: *u64) bool {
    owner.* = session.records.revisionOwner(index) orelse return false;
    return true;
}

export fn solune_history_at(
    session: *const Session,
    id: u64,
    index: usize,
    result: *Entry,
    include_secret: bool,
) bool {
    const view = session.records.revision(id, index) orelse return false;
    copyEntry(view, result, include_secret);
    return true;
}

export fn solune_history_restore(session: *Session, id: u64, index: usize) ?[*:0]const u8 {
    session.records.restore(id, index, now()) catch |err| return errorMessage(err);
    return null;
}

export fn solune_history_clear(session: *Session, id: u64) void {
    session.records.clearHistory(id);
}

export fn solune_custom_count(session: *const Session) usize {
    return session.records.custom_fields.items.len;
}

export fn solune_custom_at(
    session: *const Session,
    index: usize,
    owner: *u64,
    name: *Bytes,
    value: *Bytes,
    secret: *bool,
    include_secret: bool,
) bool {
    if (index >= session.records.custom_fields.items.len) return false;
    const record = session.records.custom_fields.items[index];
    owner.* = record.owner;
    name.* = .init(record.name);
    value.* = if (!record.sensitive or include_secret) .init(record.value) else .{};
    secret.* = record.sensitive;
    return true;
}

export fn solune_custom_set(
    session: *Session,
    owner: u64,
    index: usize,
    name: Bytes,
    value: Bytes,
    secret: bool,
) ?[*:0]const u8 {
    const update = if (index == std.math.maxInt(usize)) null else index;
    session.records.setCustom(owner, update, name.slice(), value.slice(), secret) catch |err|
        return errorMessage(err);
    return null;
}

export fn solune_custom_remove(session: *Session, owner: u64, index: usize) ?[*:0]const u8 {
    session.records.removeCustom(owner, index) catch |err| return errorMessage(err);
    return null;
}

export fn solune_attachment_at(
    session: *const Session,
    owner: u64,
    index: usize,
    name: *Bytes,
    size: *usize,
) bool {
    if (index >= session.records.attachments.items.len) return false;
    const attachment = session.records.attachments.items[index];
    if (attachment.owner != owner) return false;
    name.* = .init(attachment.name);
    size.* = attachment.data.len;
    return true;
}

export fn solune_attach(
    session: *Session,
    owner: u64,
    name: Bytes,
    path: [*:0]const u8,
) ?[*:0]const u8 {
    const data = storage.read(io, gpa, std.mem.span(path), 32 * 1024 * 1024) catch |err|
        return errorMessage(err);
    defer vault.wipeFree(gpa, data);
    session.records.attach(owner, name.slice(), data) catch |err| return errorMessage(err);
    return null;
}

export fn solune_detach(session: *Session, owner: u64, index: usize) ?[*:0]const u8 {
    session.records.detach(owner, index) catch |err| return errorMessage(err);
    return null;
}

export fn solune_extract(
    session: *const Session,
    owner: u64,
    index: usize,
    path: [*:0]const u8,
) ?[*:0]const u8 {
    if (index >= session.records.attachments.items.len) return "UnknownAttachment";
    const attachment = session.records.attachments.items[index];
    if (attachment.owner != owner) return "UnknownAttachment";
    storage.create(io, std.mem.span(path), attachment.data) catch |err| return errorMessage(err);
    return null;
}

export fn solune_exchange_read(path: [*:0]const u8, result: *Bytes) ?[*:0]const u8 {
    const data = storage.read(io, gpa, std.mem.span(path), 32 * 1024 * 1024) catch |err|
        return errorMessage(err);
    result.* = .init(data);
    return null;
}

export fn solune_exchange_free(bytes: Bytes) void {
    if (bytes.pointer) |pointer| vault.wipeFree(gpa, @constCast(pointer[0..bytes.length]));
}

export fn solune_exchange_write(path: [*:0]const u8, bytes: Bytes) ?[*:0]const u8 {
    storage.create(io, std.mem.span(path), bytes.slice()) catch |err| return errorMessage(err);
    return null;
}

export fn solune_touch(session: *Session, id: u64) void {
    _ = session.records.touch(id, now());
}

export fn solune_status(session: *Session, id: u64, raw_status: u8) ?[*:0]const u8 {
    const status = std.enums.fromInt(model.Status, raw_status) orelse return "InvalidStatus";
    session.records.changeStatus(id, status, now()) catch |err| return errorMessage(err);
    return null;
}

export fn solune_purge(session: *Session, id: u64) ?[*:0]const u8 {
    session.records.purge(id) catch |err| return errorMessage(err);
    return null;
}

export fn solune_generate(
    output: [*]u8,
    length: usize,
    alphabet: Bytes,
    exclusions: Bytes,
) ?[*:0]const u8 {
    const characters = if (alphabet.length == 0) generator.password_alphabet else alphabet.slice();
    generator.password(io, output[0..length], characters, exclusions.slice()) catch |err|
        return errorMessage(err);
    return null;
}

export fn solune_generate_encoded(
    output: [*]u8,
    capacity: usize,
    mode: u8,
    length: usize,
    wordlist: ?[*:0]const u8,
    produced: *usize,
) ?[*:0]const u8 {
    const value = generateEncoded(output[0..capacity], mode, length, wordlist) catch |err|
        return errorMessage(err);
    produced.* = value.len;
    return null;
}

fn generateEncoded(
    output: []u8,
    mode: u8,
    length: usize,
    wordlist: ?[*:0]const u8,
) ![]u8 {
    if (mode == 0) {
        if (length > output.len) return error.OutputTooShort;
        try generator.password(io, output[0..length], "0123456789", "");
        return output[0..length];
    }
    if (mode == 5) {
        const path = wordlist orelse return error.WordlistRequired;
        const words = try storage.read(io, gpa, std.mem.span(path), 2 * 1024 * 1024);
        defer vault.wipeFree(gpa, words);
        return generator.passphrase(gpa, io, output, words, length);
    }
    const format = std.enums.fromInt(generator.RawFormat, mode - 1) orelse
        return error.UnsupportedGenerator;
    return generator.encoded(io, output, format, length);
}

export fn solune_pad(
    session: *Session,
    id: u64,
    length: usize,
) ?[*:0]const u8 {
    if (length == 0 or length > 32 * 1024 * 1024) return "InvalidLength";
    const material = gpa.alloc(u8, length) catch |err| return errorMessage(err);
    defer vault.wipeFree(gpa, material);
    io.randomSecure(material) catch |err| return errorMessage(err);
    session.records.attach(id, "one-time-pad.bin", material) catch |err| return errorMessage(err);
    return null;
}

export fn solune_otp(
    session: *const Session,
    id: u64,
    output: *[8]u8,
    digits: *u8,
    next_counter: *u64,
) ?[*:0]const u8 {
    const entry = session.records.get(id) orelse return "UnknownEntry";
    const settings = otp.Settings.parse(entry.field(.auxiliary), entry.kind == .hotp) catch |err|
        return errorMessage(err);
    const counter = switch (entry.kind) {
        .totp => @as(u64, @intCast(@max(0, now()))) / settings.period,
        .hotp => settings.counter,
        else => return "EntryIsNotAuthenticator",
    };
    if (entry.kind == .hotp and counter == std.math.maxInt(u64)) return "OtpCounterExhausted";
    otp.generate(entry.field(.secret), counter, settings.algorithm, output[0..settings.digits]) catch |err| return errorMessage(err);
    digits.* = settings.digits;
    next_counter.* = if (entry.kind == .hotp) counter + 1 else 0;
    return null;
}

export fn solune_advance_hotp(session: *Session, id: u64, counter: u64) ?[*:0]const u8 {
    var entry = session.records.get(id) orelse return "UnknownEntry";
    if (entry.kind != .hotp) return "EntryIsNotAuthenticator";
    const settings = otp.Settings.parse(entry.field(.auxiliary), true) catch |err|
        return errorMessage(err);
    var buffer: [40]u8 = undefined;
    entry.fields[@backingInt(model.Field.auxiliary)] =
        std.fmt.bufPrint(&buffer, "{d}:{t}:{d}", .{ counter, settings.algorithm, settings.digits }) catch unreachable;
    _ = session.records.putWithHistory(entry, now(), false) catch |err|
        return errorMessage(err);
    return null;
}

export fn solune_wipe(bytes: [*]u8, length: usize) void {
    std.crypto.secureZero(u8, bytes[0..length]);
}

export fn solune_signing_available(raw: u8) bool {
    const algorithm = std.enums.fromInt(openssl.Algorithm, raw) orelse return false;
    return openssl.available(algorithm);
}

export fn solune_signing_create(
    session: *Session,
    algorithm_id: u8,
    title: Bytes,
    password: Bytes,
    id: *u64,
) ?[*:0]const u8 {
    const algorithm = std.enums.fromInt(openssl.Algorithm, algorithm_id) orelse
        return "UnsupportedSigningKey";
    const key = openssl.generate(algorithm) catch |err| return errorMessage(err);
    defer openssl.free(key);
    id.* = addSigningKey(session, title.slice(), password.slice(), key, true, null) catch |err|
        return errorMessage(err);
    return null;
}

export fn solune_signing_import(
    session: *Session,
    title: Bytes,
    password: Bytes,
    source: Bytes,
    id: *u64,
) ?[*:0]const u8 {
    id.* = importSigningKey(session, title.slice(), password.slice(), source.slice()) catch |err|
        return errorMessage(err);
    return null;
}

fn importSigningKey(
    session: *Session,
    title: []const u8,
    password: []const u8,
    source: []const u8,
) !u64 {
    if (openssl.readBundle(gpa, source, password)) |bundle| {
        defer openssl.free(bundle.key);
        defer gpa.free(bundle.certificate);
        const before = session.records.len();
        const next = session.records.next_id;
        errdefer session.records.rollBackAppend(before, next);
        const id = try addSigningKey(session, title, password, bundle.key, true, bundle.certificate);
        try session.records.attach(id, "original-container.p12", source);
        return id;
    } else |err| if (err != error.NotPKCS12) return err;
    if (openssl.readPrivate(source, password)) |key| {
        defer openssl.free(key);
        return addSigningKey(session, title, password, key, true, null);
    } else |err| if (err != error.PrivateKeyImportFailed) return err;
    const key = try openssl.readPublic(source);
    defer openssl.free(key);
    const certificate = if (openssl.certificateFormat(gpa, source, false)) |cert| cert else |err| switch (err) {
        error.CertificateImportFailed => null,
        else => return err,
    };
    defer if (certificate) |cert| gpa.free(cert);
    return addSigningKey(session, title, "", key, false, certificate);
}

fn addSigningKey(
    session: *Session,
    title: []const u8,
    password: []const u8,
    key: *openssl.Key,
    private: bool,
    certificate: ?[]const u8,
) !u64 {
    const public_key = try openssl.publicPem(gpa, key);
    defer gpa.free(public_key);
    const private_key = if (private) try openssl.privatePem(gpa, key, password) else null;
    defer if (private_key) |bytes| vault.wipeFree(gpa, bytes);
    const fingerprint = std.fmt.bytesToHex(try openssl.fingerprint(gpa, key), .lower);
    var entry: model.View = .{ .kind = if (certificate != null) .certificate else .signing };
    entry.fields[@backingInt(model.Field.title)] = title;
    entry.fields[@backingInt(model.Field.account)] = openssl.keyAlgorithm(key);
    entry.fields[@backingInt(model.Field.target)] = &fingerprint;
    entry.fields[@backingInt(model.Field.public_data)] = certificate orelse public_key;
    entry.fields[@backingInt(model.Field.secret)] = private_key orelse "";
    entry.fields[@backingInt(model.Field.auxiliary)] = password;
    return session.records.put(entry, now());
}

const SignatureOperation = enum(u8) {
    sign,
    verify,
    certificate,
    csr,
    certificate_info,
    cert_der,
    bundle,
};

export fn solune_signing_run(
    session: *Session,
    id: u64,
    operation_id: u8,
    input: Bytes,
    auxiliary: Bytes,
    days: u32,
    result: *Bytes,
    verified: *bool,
) ?[*:0]const u8 {
    const operation = std.enums.fromInt(SignatureOperation, operation_id) orelse
        return "UnsupportedSignatureOperation";
    const entry = session.records.get(id) orelse return "UnknownEntry";
    if (entry.kind != .signing and entry.kind != .certificate) return "UnsupportedEntryKind";
    const bytes = performSigning(entry, operation, input.slice(), auxiliary.slice(), days, verified) catch |err| return errorMessage(err);
    result.* = if (bytes) |value| .init(value) else .{};
    return null;
}

fn performSigning(
    entry: model.View,
    operation: SignatureOperation,
    input: []const u8,
    auxiliary: []const u8,
    days: u32,
    verified: *bool,
) !?[]u8 {
    const public = entry.field(.public_data);
    verified.* = false;
    switch (operation) {
        .sign, .certificate, .csr, .bundle => {
            const secret = entry.field(.secret);
            if (secret.len == 0) return error.PrivateKeyRequired;
            const key = try openssl.readPrivate(secret, entry.field(.auxiliary));
            defer openssl.free(key);
            if (operation == .sign) return try openssl.sign(gpa, key, input);
            if (operation == .bundle) {
                if (entry.kind == .certificate)
                    return try openssl.writeBundle(gpa, key, public, auxiliary);
                const cert = try openssl.makeCertificate(gpa, io, key, input, days, false);
                defer gpa.free(cert);
                return try openssl.writeBundle(gpa, key, cert, auxiliary);
            }
            return try openssl.makeCertificate(gpa, io, key, input, days, operation == .csr);
        },
        .verify => {
            const public_key = try openssl.readPublic(public);
            defer openssl.free(public_key);
            verified.* = try openssl.verify(public_key, input, auxiliary);
            return null;
        },
        .certificate_info => return try openssl.certificateInfo(gpa, public),
        .cert_der => return try openssl.certificateFormat(gpa, public, true),
    }
}

test {
    _ = storage;
    _ = model;
    _ = otp;
    _ = openssl;
}
