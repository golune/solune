const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Key = opaque {};
const Bio = opaque {};
const BioMethod = opaque {};
const Cipher = opaque {};
const Digest = opaque {};
const DigestContext = opaque {};
const Certificate = opaque {};
const CertificateRequest = opaque {};
const Name = opaque {};
const AsnInteger = opaque {};
const AsnTime = opaque {};
const Extension = opaque {};
const PKCS12 = opaque {};
const PasswordCallback =
    *const fn ([*]u8, c_int, c_int, ?*anyopaque) callconv(.c) c_int;

extern "c" fn BIO_s_mem() *const BioMethod;
extern "c" fn BIO_new(*const BioMethod) ?*Bio;
extern "c" fn BIO_new_mem_buf(*const anyopaque, c_int) ?*Bio;
extern "c" fn BIO_free(*Bio) c_int;
extern "c" fn BIO_ctrl(*Bio, c_int, c_long, *[*]u8) c_long;
extern "c" fn EVP_PKEY_Q_keygen(?*anyopaque, ?[*:0]const u8, [*:0]const u8, ...) ?*Key;
extern "c" fn EVP_PKEY_free(*Key) void;
extern "c" fn EVP_PKEY_get0_type_name(*const Key) ?[*:0]const u8;
extern "c" fn EVP_PKEY_get_security_bits(*const Key) c_int;
extern "c" fn EVP_PKEY_is_a(*const Key, [*:0]const u8) c_int;
extern "c" fn EVP_PKEY_CTX_new_from_name(
    ?*anyopaque,
    [*:0]const u8,
    ?[*:0]const u8,
) ?*anyopaque;
extern "c" fn EVP_PKEY_CTX_free(*anyopaque) void;
extern "c" fn EVP_aes_256_cbc() *const Cipher;
extern "c" fn EVP_sha256() *const Digest;
extern "c" fn EVP_MD_CTX_new() ?*DigestContext;
extern "c" fn EVP_MD_CTX_free(*DigestContext) void;
extern "c" fn EVP_DigestSignInit_ex(
    *DigestContext,
    ?*?*anyopaque,
    ?[*:0]const u8,
    ?*anyopaque,
    ?[*:0]const u8,
    *Key,
    ?*anyopaque,
) c_int;
extern "c" fn EVP_DigestVerifyInit_ex(
    *DigestContext,
    ?*?*anyopaque,
    ?[*:0]const u8,
    ?*anyopaque,
    ?[*:0]const u8,
    *Key,
    ?*anyopaque,
) c_int;
extern "c" fn EVP_DigestSign(*DigestContext, ?[*]u8, *usize, [*]const u8, usize) c_int;
extern "c" fn EVP_DigestVerify(*DigestContext, [*]const u8, usize, [*]const u8, usize) c_int;
extern "c" fn PEM_write_bio_PUBKEY(*Bio, *const Key) c_int;
extern "c" fn PEM_write_bio_PKCS8PrivateKey(
    *Bio,
    *const Key,
    ?*const Cipher,
    ?[*]const u8,
    c_int,
    ?PasswordCallback,
    ?*anyopaque,
) c_int;
extern "c" fn PEM_read_bio_PrivateKey(*Bio, ?*?*Key, PasswordCallback, ?*anyopaque) ?*Key;
extern "c" fn PEM_read_bio_PUBKEY(*Bio, ?*?*Key, PasswordCallback, ?*anyopaque) ?*Key;
extern "c" fn d2i_AutoPrivateKey(?*?*Key, *[*]const u8, c_long) ?*Key;
extern "c" fn d2i_PKCS8PrivateKey_bio(*Bio, ?*?*Key, PasswordCallback, ?*anyopaque) ?*Key;
extern "c" fn d2i_PUBKEY(?*?*Key, *[*]const u8, c_long) ?*Key;
extern "c" fn i2d_PUBKEY(*const Key, ?*[*]u8) c_int;
extern "c" fn X509_new() ?*Certificate;
extern "c" fn X509_free(*Certificate) void;
extern "c" fn X509_get_serialNumber(*Certificate) ?*AsnInteger;
extern "c" fn ASN1_INTEGER_set_uint64(*AsnInteger, u64) c_int;
extern "c" fn X509_get_subject_name(*const Certificate) ?*Name;
extern "c" fn X509_get_issuer_name(*const Certificate) ?*Name;
extern "c" fn X509_get0_notBefore(*const Certificate) ?*const AsnTime;
extern "c" fn X509_get0_notAfter(*const Certificate) ?*const AsnTime;
extern "c" fn X509_getm_notBefore(*const Certificate) ?*AsnTime;
extern "c" fn X509_getm_notAfter(*const Certificate) ?*AsnTime;
extern "c" fn X509_gmtime_adj(*AsnTime, c_long) ?*AsnTime;
extern "c" fn X509_set_issuer_name(*Certificate, *const Name) c_int;
extern "c" fn X509_set_version(*Certificate, c_long) c_int;
extern "c" fn X509_add_ext(*Certificate, *const Extension, c_int) c_int;
extern "c" fn X509V3_EXT_conf(
    ?*anyopaque,
    ?*anyopaque,
    [*:0]const u8,
    [*:0]const u8,
) ?*Extension;
extern "c" fn X509_EXTENSION_free(*Extension) void;
extern "c" fn X509_set_pubkey(*Certificate, *Key) c_int;
extern "c" fn X509_sign(*Certificate, *Key, ?*const Digest) c_int;
extern "c" fn X509_get_pubkey(*Certificate) ?*Key;
extern "c" fn X509_digest(*const Certificate, *const Digest, *[32]u8, *c_uint) c_int;
extern "c" fn X509_NAME_add_entry_by_txt(
    *Name,
    [*:0]const u8,
    c_int,
    [*]const u8,
    c_int,
    c_int,
    c_int,
) c_int;
extern "c" fn X509_NAME_print_ex(*Bio, *const Name, c_int, c_ulong) c_int;
extern "c" fn ASN1_TIME_print(*Bio, *const AsnTime) c_int;
extern "c" fn PEM_write_bio_X509(*Bio, *const Certificate) c_int;
extern "c" fn PEM_read_bio_X509(
    *Bio,
    ?*?*Certificate,
    PasswordCallback,
    ?*anyopaque,
) ?*Certificate;
extern "c" fn d2i_X509(?*?*Certificate, *[*]const u8, c_long) ?*Certificate;
extern "c" fn i2d_X509_bio(*Bio, *const Certificate) c_int;
extern "c" fn X509_check_private_key(*const Certificate, *const Key) c_int;
extern "c" fn X509_REQ_new() ?*CertificateRequest;
extern "c" fn X509_REQ_free(*CertificateRequest) void;
extern "c" fn X509_REQ_get_subject_name(*const CertificateRequest) ?*Name;
extern "c" fn X509_REQ_set_pubkey(*CertificateRequest, *Key) c_int;
extern "c" fn X509_REQ_sign(*CertificateRequest, *Key, ?*const Digest) c_int;
extern "c" fn PEM_write_bio_X509_REQ(*Bio, *const CertificateRequest) c_int;
extern "c" fn d2i_PKCS12(?*?*PKCS12, *[*]const u8, c_long) ?*PKCS12;
extern "c" fn PKCS12_free(*PKCS12) void;
extern "c" fn PKCS12_parse(*PKCS12, [*:0]const u8, *?*Key, *?*Certificate, ?*anyopaque) c_int;
extern "c" fn PKCS12_create(
    [*:0]const u8,
    [*:0]const u8,
    *Key,
    *Certificate,
    ?*anyopaque,
    c_int,
    c_int,
    c_int,
    c_int,
    c_int,
) ?*PKCS12;
extern "c" fn i2d_PKCS12_bio(*Bio, *const PKCS12) c_int;
extern "c" fn ERR_clear_error() void;

pub const Algorithm = enum(u8) { ed25519, p256, rsa3072, ml_dsa_65 };

pub fn available(algorithm: Algorithm) bool {
    const name = switch (algorithm) {
        .ed25519 => "ED25519",
        .p256 => "EC",
        .rsa3072 => "RSA",
        .ml_dsa_65 => "ML-DSA-65",
    };
    defer ERR_clear_error();
    const ctx = EVP_PKEY_CTX_new_from_name(null, name, null) orelse return false;
    EVP_PKEY_CTX_free(ctx);
    return true;
}

pub fn generate(algorithm: Algorithm) !*Key {
    defer ERR_clear_error();
    return (switch (algorithm) {
        .ed25519 => EVP_PKEY_Q_keygen(null, null, "ED25519"),
        .p256 => EVP_PKEY_Q_keygen(null, null, "EC", @as([*:0]const u8, "prime256v1")),
        .rsa3072 => EVP_PKEY_Q_keygen(null, null, "RSA", @as(usize, 3072)),
        .ml_dsa_65 => EVP_PKEY_Q_keygen(null, null, "ML-DSA-65"),
    }) orelse error.KeyGenerationFailed;
}

pub fn free(key: *Key) void {
    EVP_PKEY_free(key);
}

pub fn keyAlgorithm(key: *const Key) []const u8 {
    return std.mem.span(EVP_PKEY_get0_type_name(key) orelse "Unknown");
}

/// Determine the OpenSSL digest argument and enforce the signing policy.
fn digestName(key: *const Key) !?[*:0]const u8 {
    if (EVP_PKEY_is_a(key, "ED25519") == 1 or EVP_PKEY_is_a(key, "ED448") == 1 or
        EVP_PKEY_is_a(key, "ML-DSA-44") == 1 or EVP_PKEY_is_a(key, "ML-DSA-65") == 1 or
        EVP_PKEY_is_a(key, "ML-DSA-87") == 1) return null;
    if (EVP_PKEY_get_security_bits(key) < 128) return error.WeakSigningKey;
    if (EVP_PKEY_is_a(key, "EC") != 1 and EVP_PKEY_is_a(key, "RSA") != 1 and
        EVP_PKEY_is_a(key, "RSA-PSS") != 1) return error.UnsupportedSigningKey;
    return "SHA256";
}

fn passwordCallback(buffer: [*]u8, capacity: c_int, _: c_int, state: ?*anyopaque) callconv(.c) c_int {
    const password: *const []const u8 = @ptrCast(@alignCast(state orelse return 0));
    if (capacity < 0 or password.len > @as(usize, @intCast(capacity))) return -1;
    @memcpy(buffer[0..password.len], password.*);
    return @intCast(password.len);
}

fn bioInput(data: []const u8) !*Bio {
    if (data.len == 0 or data.len > 256 * 1024) return error.InvalidKeyLength;
    return BIO_new_mem_buf(data.ptr, @intCast(data.len)) orelse error.OpenSSLAllocationFailed;
}

fn bioBytes(bio: *Bio) ![]u8 {
    var pointer: [*]u8 = undefined;
    const n = BIO_ctrl(bio, 3, 0, &pointer);
    if (n <= 0 or n > 256 * 1024) return error.InvalidOpenSSLOutput;
    return pointer[0..@intCast(n)];
}

pub fn readPrivate(data: []const u8, password: []const u8) !*Key {
    var pass = password;
    defer ERR_clear_error();
    const input = try bioInput(data);
    defer _ = BIO_free(input);
    if (PEM_read_bio_PrivateKey(input, null, passwordCallback, @ptrCast(&pass))) |private| {
        errdefer free(private);
        _ = try digestName(private);
        return private;
    }
    const encrypted = try bioInput(data);
    defer _ = BIO_free(encrypted);
    if (d2i_PKCS8PrivateKey_bio(encrypted, null, passwordCallback, @ptrCast(&pass))) |private| {
        errdefer free(private);
        _ = try digestName(private);
        return private;
    }
    var cursor = data.ptr;
    const private = d2i_AutoPrivateKey(null, &cursor, @intCast(data.len)) orelse
        return error.PrivateKeyImportFailed;
    errdefer free(private);
    if (cursor != data.ptr + data.len) return error.TrailingKeyData;
    _ = try digestName(private);
    return private;
}

fn readCertificate(data: []const u8) !*Certificate {
    const input = try bioInput(data);
    defer _ = BIO_free(input);
    if (PEM_read_bio_X509(input, null, passwordCallback, null)) |cert| return cert;
    var cursor = data.ptr;
    const cert = d2i_X509(null, &cursor, @intCast(data.len)) orelse
        return error.CertificateImportFailed;
    errdefer X509_free(cert);
    if (cursor != data.ptr + data.len) return error.TrailingKeyData;
    return cert;
}

pub fn readPublic(data: []const u8) !*Key {
    defer ERR_clear_error();
    const input = try bioInput(data);
    defer _ = BIO_free(input);
    if (PEM_read_bio_PUBKEY(input, null, passwordCallback, null)) |public| {
        errdefer free(public);
        _ = try digestName(public);
        return public;
    }
    var cursor = data.ptr;
    if (d2i_PUBKEY(null, &cursor, @intCast(data.len))) |public| {
        errdefer free(public);
        if (cursor != data.ptr + data.len) return error.TrailingKeyData;
        _ = try digestName(public);
        return public;
    }
    const cert = try readCertificate(data);
    defer X509_free(cert);
    const public = X509_get_pubkey(cert) orelse return error.PublicKeyImportFailed;
    errdefer free(public);
    _ = try digestName(public);
    return public;
}

pub fn publicPem(gpa: Allocator, key: *Key) ![]u8 {
    defer ERR_clear_error();
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    if (PEM_write_bio_PUBKEY(output, key) != 1) return error.PublicKeyExportFailed;
    return gpa.dupe(u8, try bioBytes(output));
}

pub fn privatePem(gpa: Allocator, key: *Key, password: []const u8) ![]u8 {
    if (password.len > 4096) return error.PasswordTooLong;
    defer ERR_clear_error();
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    const cipher = if (password.len > 0) EVP_aes_256_cbc() else null;
    const ok = PEM_write_bio_PKCS8PrivateKey(
        output,
        key,
        cipher,
        password.ptr,
        @intCast(password.len),
        null,
        null,
    );
    const bytes = try bioBytes(output);
    defer std.crypto.secureZero(u8, bytes);
    if (ok != 1) return error.PrivateKeyExportFailed;
    return gpa.dupe(u8, bytes);
}

pub fn fingerprint(gpa: Allocator, key: *Key) ![32]u8 {
    defer ERR_clear_error();
    const n = i2d_PUBKEY(key, null);
    if (n <= 0 or n > 256 * 1024) return error.PublicKeyExportFailed;
    const bytes = try gpa.alloc(u8, @intCast(n));
    defer gpa.free(bytes);
    var out = bytes.ptr;
    if (i2d_PUBKEY(key, &out) != n) return error.PublicKeyExportFailed;
    var result: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &result, .{});
    return result;
}

pub fn sign(gpa: Allocator, key: *Key, message: []const u8) ![]u8 {
    defer ERR_clear_error();
    const ctx = EVP_MD_CTX_new() orelse return error.OpenSSLAllocationFailed;
    defer EVP_MD_CTX_free(ctx);
    const digest = try digestName(key);
    if (EVP_DigestSignInit_ex(ctx, null, digest, null, null, key, null) != 1)
        return error.SignatureInitializationFailed;
    var size: usize = 0;
    if (EVP_DigestSign(ctx, null, &size, message.ptr, message.len) != 1)
        return error.SignatureFailed;
    if (size == 0 or size > 16 * 1024) return error.SignatureFailed;
    const bytes = try gpa.alloc(u8, size);
    errdefer gpa.free(bytes);
    if (EVP_DigestSign(ctx, bytes.ptr, &size, message.ptr, message.len) != 1)
        return error.SignatureFailed;
    if (size == 0 or size > bytes.len) return error.SignatureFailed;
    return gpa.realloc(bytes, size);
}

pub fn verify(key: *Key, message: []const u8, signature: []const u8) !bool {
    defer ERR_clear_error();
    const ctx = EVP_MD_CTX_new() orelse return error.OpenSSLAllocationFailed;
    defer EVP_MD_CTX_free(ctx);
    const digest = try digestName(key);
    if (EVP_DigestVerifyInit_ex(ctx, null, digest, null, null, key, null) != 1)
        return error.VerificationInitializationFailed;
    return switch (EVP_DigestVerify(ctx, signature.ptr, signature.len, message.ptr, message.len)) {
        1 => true,
        0 => false,
        else => error.VerificationFailed,
    };
}

pub fn makeCertificate(
    gpa: Allocator,
    io: std.Io,
    key: *Key,
    subject: []const u8,
    days: u32,
    request: bool,
) ![]u8 {
    if (subject.len == 0 or subject.len > 128) return error.InvalidCertificateName;
    if (days < 1 or days > 3650) return error.InvalidCertificateValidity;
    defer ERR_clear_error();
    const digest = if ((try digestName(key)) == null) null else EVP_sha256();
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    const mbstring_utf8 = 0x1000;
    if (request) {
        const csr = X509_REQ_new() orelse return error.OpenSSLAllocationFailed;
        defer X509_REQ_free(csr);
        const name = X509_REQ_get_subject_name(csr) orelse return error.CertificateFailed;
        if (X509_NAME_add_entry_by_txt(name, "CN", mbstring_utf8, subject.ptr, @intCast(subject.len), -1, 0) != 1 or X509_REQ_set_pubkey(csr, key) != 1 or
            X509_REQ_sign(csr, key, digest) <= 0 or PEM_write_bio_X509_REQ(output, csr) != 1)
            return error.CertificateFailed;
    } else {
        const cert = X509_new() orelse return error.OpenSSLAllocationFailed;
        defer X509_free(cert);
        const name = X509_get_subject_name(cert) orelse return error.CertificateFailed;
        const start = X509_getm_notBefore(cert) orelse return error.CertificateFailed;
        const end = X509_getm_notAfter(cert) orelse return error.CertificateFailed;
        const serial = X509_get_serialNumber(cert) orelse return error.CertificateFailed;
        if (X509_set_version(cert, 2) != 1) return error.CertificateFailed;
        try extension(cert, "basicConstraints", "critical,CA:FALSE");
        try extension(cert, "keyUsage", "critical,digitalSignature");
        var nonce: u64 = undefined;
        try io.randomSecure(std.mem.asBytes(&nonce));
        if (X509_NAME_add_entry_by_txt(name, "CN", mbstring_utf8, subject.ptr, @intCast(subject.len), -1, 0) != 1 or X509_set_issuer_name(cert, name) != 1 or
            ASN1_INTEGER_set_uint64(serial, @max(1, nonce)) != 1 or
            X509_gmtime_adj(start, 0) == null or
            X509_gmtime_adj(end, @as(c_long, days) * 86400) == null or
            X509_set_pubkey(cert, key) != 1 or X509_sign(cert, key, digest) <= 0 or
            PEM_write_bio_X509(output, cert) != 1) return error.CertificateFailed;
    }
    return gpa.dupe(u8, try bioBytes(output));
}

fn extension(cert: *Certificate, name: [*:0]const u8, value: [*:0]const u8) !void {
    const item = X509V3_EXT_conf(null, null, name, value) orelse
        return error.CertificateFailed;
    defer X509_EXTENSION_free(item);
    if (X509_add_ext(cert, item, -1) != 1) return error.CertificateFailed;
}

pub fn certificateInfo(gpa: Allocator, data: []const u8) ![]u8 {
    defer ERR_clear_error();
    const cert = try readCertificate(data);
    defer X509_free(cert);
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    var fingerprint_bytes: [32]u8 = undefined;
    var length: c_uint = 0;
    if (X509_digest(cert, EVP_sha256(), &fingerprint_bytes, &length) != 1 or length != 32)
        return error.CertificateFailed;
    const subject = X509_get_subject_name(cert) orelse return error.CertificateFailed;
    const issuer = X509_get_issuer_name(cert) orelse return error.CertificateFailed;
    const start = X509_get0_notBefore(cert) orelse return error.CertificateFailed;
    const end = X509_get0_notAfter(cert) orelse return error.CertificateFailed;
    const flags = 0x1000000 | 0x10000 | 0x100 | 0x10 | 0x4 | 0x2 | 0x1;
    if (X509_NAME_print_ex(output, subject, 0, flags) < 0) return error.CertificateFailed;
    const subject_info = try gpa.dupe(u8, try bioBytes(output));
    defer gpa.free(subject_info);
    var issuer_info: ?[]u8 = null;
    var valid_from: ?[]u8 = null;
    defer if (issuer_info) |value| gpa.free(value);
    defer if (valid_from) |value| gpa.free(value);
    {
        const scratch = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
        defer _ = BIO_free(scratch);
        if (X509_NAME_print_ex(scratch, issuer, 0, flags) < 0) return error.CertificateFailed;
        issuer_info = try gpa.dupe(u8, try bioBytes(scratch));
    }
    {
        const scratch = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
        defer _ = BIO_free(scratch);
        if (ASN1_TIME_print(scratch, start) != 1) return error.CertificateFailed;
        valid_from = try gpa.dupe(u8, try bioBytes(scratch));
    }
    const until = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(until);
    if (ASN1_TIME_print(until, end) != 1) return error.CertificateFailed;
    const cert_key = X509_get_pubkey(cert) orelse return error.PublicKeyImportFailed;
    defer free(cert_key);
    return gpa.print(
        "Subject: {s}\nIssuer: {s}\nPublic key: {s}\nValid from: {s}\nValid until: {s}\nSHA-256: {s}",
        .{
            subject_info,                                  issuer_info.?, keyAlgorithm(cert_key), valid_from.?, try bioBytes(until),
            std.fmt.bytesToHex(fingerprint_bytes, .lower),
        },
    );
}

pub fn certificateFormat(gpa: Allocator, data: []const u8, der: bool) ![]u8 {
    defer ERR_clear_error();
    const cert = try readCertificate(data);
    defer X509_free(cert);
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    const ok = if (der) i2d_X509_bio(output, cert) else PEM_write_bio_X509(output, cert);
    if (ok != 1) return error.CertificateExportFailed;
    return gpa.dupe(u8, try bioBytes(output));
}

pub const Bundle = struct { key: *Key, certificate: []u8 };

pub fn readBundle(gpa: Allocator, data: []const u8, password: []const u8) !Bundle {
    defer ERR_clear_error();
    if (data.len == 0 or data.len > 256 * 1024) return error.InvalidKeyLength;
    if (password.len > 4096 or std.mem.indexOfScalar(u8, password, 0) != null)
        return error.InvalidBundlePassword;
    var cursor = data.ptr;
    const bundle = d2i_PKCS12(null, &cursor, @intCast(data.len)) orelse
        return error.NotPKCS12;
    defer PKCS12_free(bundle);
    if (cursor != data.ptr + data.len) return error.TrailingKeyData;
    const pass = try gpa.dupeSentinel(u8, password, 0);
    defer {
        std.crypto.secureZero(u8, pass);
        gpa.free(pass);
    }
    var key: ?*Key = null;
    var cert: ?*Certificate = null;
    errdefer if (key) |value| free(value);
    defer if (cert) |value| X509_free(value);
    if (PKCS12_parse(bundle, pass.ptr, &key, &cert, null) != 1) return error.BundleImportFailed;
    if (key == null or cert == null) return error.BundleMissingIdentity;
    if (X509_check_private_key(cert.?, key.?) != 1) return error.BundleKeyMismatch;
    _ = try digestName(key.?);
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    if (PEM_write_bio_X509(output, cert.?) != 1) return error.CertificateExportFailed;
    return .{ .key = key.?, .certificate = try gpa.dupe(u8, try bioBytes(output)) };
}

pub fn writeBundle(
    gpa: Allocator,
    key: *Key,
    certificate: []const u8,
    password: []const u8,
) ![]u8 {
    defer ERR_clear_error();
    if (password.len == 0 or password.len > 4096 or std.mem.indexOfScalar(u8, password, 0) != null)
        return error.InvalidBundlePassword;
    const cert = try readCertificate(certificate);
    defer X509_free(cert);
    if (X509_check_private_key(cert, key) != 1) return error.BundleKeyMismatch;
    const pass = try gpa.dupeSentinel(u8, password, 0);
    defer {
        std.crypto.secureZero(u8, pass);
        gpa.free(pass);
    }
    const bundle = PKCS12_create(pass.ptr, "Solune identity", key, cert, null, 0, 0, 0, 0, 0) orelse
        return error.BundleExportFailed;
    defer PKCS12_free(bundle);
    const output = BIO_new(BIO_s_mem()) orelse return error.OpenSSLAllocationFailed;
    defer _ = BIO_free(output);
    if (i2d_PKCS12_bio(output, bundle) != 1) return error.BundleExportFailed;
    const encoded = try bioBytes(output);
    defer std.crypto.secureZero(u8, encoded);
    return gpa.dupe(u8, encoded);
}

test "OpenSSL signatures, PKCS#8, X.509, CSR and PKCS#12 interoperate" {
    const allocator = std.testing.allocator;
    const passphrase = "synthetic private key passphrase";
    const message = "Solune detached signature";
    inline for (.{ Algorithm.ed25519, Algorithm.p256, Algorithm.ml_dsa_65 }) |algorithm| {
        if (available(algorithm)) {
            const generated = try generate(algorithm);
            defer free(generated);
            const private_text = try privatePem(allocator, generated, passphrase);
            defer @import("../vault.zig").wipeFree(allocator, private_text);
            const imported = try readPrivate(private_text, passphrase);
            defer free(imported);
            const public_text = try publicPem(allocator, generated);
            defer allocator.free(public_text);
            const public = try readPublic(public_text);
            defer free(public);
            const signature = try sign(allocator, imported, message);
            defer allocator.free(signature);
            try std.testing.expect(try verify(public, message, signature));
            try std.testing.expect(!try verify(public, "tampered", signature));
        }
    }
    const key = try generate(.ed25519);
    defer free(key);
    const cert = try makeCertificate(allocator, std.testing.io, key, "Solune Test", 1, false);
    defer allocator.free(cert);
    const der = try certificateFormat(allocator, cert, true);
    defer allocator.free(der);
    const info = try certificateInfo(allocator, der);
    defer allocator.free(info);
    try std.testing.expect(std.mem.indexOf(u8, info, "Solune Test") != null);
    const csr = try makeCertificate(allocator, std.testing.io, key, "Solune Test", 1, true);
    defer allocator.free(csr);
    try std.testing.expect(std.mem.startsWith(u8, csr, "-----BEGIN CERTIFICATE REQUEST-----"));
    const bundle = try writeBundle(allocator, key, cert, passphrase);
    defer @import("../vault.zig").wipeFree(allocator, bundle);
    const opened = try readBundle(allocator, bundle, passphrase);
    defer free(opened.key);
    defer allocator.free(opened.certificate);
    try std.testing.expectEqual(try fingerprint(allocator, opened.key), try fingerprint(allocator, key));
}
