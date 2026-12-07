const std = @import("std");

const Key = opaque {};
const DigestContext = opaque {};

extern "c" fn EVP_PKEY_Q_keygen(?*anyopaque, ?[*:0]const u8, [*:0]const u8, ...) ?*Key;
extern "c" fn EVP_PKEY_new_raw_public_key_ex(
    ?*anyopaque,
    [*:0]const u8,
    ?[*:0]const u8,
    [*]const u8,
    usize,
) ?*Key;
extern "c" fn EVP_PKEY_free(*Key) void;
extern "c" fn EVP_PKEY_get_raw_public_key(*const Key, [*]u8, *usize) c_int;
extern "c" fn EVP_MD_CTX_new() ?*DigestContext;
extern "c" fn EVP_MD_CTX_free(*DigestContext) void;
extern "c" fn EVP_DigestSignInit_ex(
    *DigestContext,
    ?*?*anyopaque,
    ?[*:0]const u8,
    ?*anyopaque,
    ?[*:0]const u8,
    *Key,
    ?*const anyopaque,
) c_int;
extern "c" fn EVP_DigestVerifyInit_ex(
    *DigestContext,
    ?*?*anyopaque,
    ?[*:0]const u8,
    ?*anyopaque,
    ?[*:0]const u8,
    *Key,
    ?*const anyopaque,
) c_int;
extern "c" fn EVP_DigestSign(*DigestContext, [*]u8, *usize, [*]const u8, usize) c_int;
extern "c" fn EVP_DigestVerify(*DigestContext, [*]const u8, usize, [*]const u8, usize) c_int;

pub const PublicKey = [32]u8;
pub const Signature = [64]u8;

pub const Ed25519 = struct {
    key: *Key,

    /// The caller owns the handle and must call deinit exactly once.
    pub fn generate() !Ed25519 {
        return .{ .key = EVP_PKEY_Q_keygen(null, null, "ED25519") orelse
            return error.KeyGenerationFailed };
    }

    pub fn deinit(self: *Ed25519) void {
        EVP_PKEY_free(self.key);
        self.* = undefined;
    }

    pub fn publicKey(self: *const Ed25519) !PublicKey {
        var output: PublicKey = undefined;
        var length: usize = output.len;
        if (EVP_PKEY_get_raw_public_key(self.key, &output, &length) != 1)
            return error.PublicKeyFailed;
        if (length != output.len) return error.UnexpectedPublicKeyLength;
        return output;
    }

    pub fn sign(self: *const Ed25519, message: []const u8) !Signature {
        const context = EVP_MD_CTX_new() orelse return error.OpenSSLAllocationFailed;
        defer EVP_MD_CTX_free(context);
        if (EVP_DigestSignInit_ex(context, null, null, null, null, self.key, null) != 1)
            return error.SignatureInitializationFailed;
        var output: Signature = undefined;
        var length: usize = output.len;
        if (EVP_DigestSign(context, &output, &length, message.ptr, message.len) != 1)
            return error.SignatureFailed;
        if (length != output.len) return error.UnexpectedSignatureLength;
        return output;
    }
};

/// A true result establishes that the supplied key validates the signature.
pub fn verify(public_key: *const PublicKey, message: []const u8, signature: *const Signature) !bool {
    const imported = EVP_PKEY_new_raw_public_key_ex(
        null,
        "ED25519",
        null,
        public_key,
        public_key.len,
    );
    const key = imported orelse return error.PublicKeyImportFailed;
    defer EVP_PKEY_free(key);
    const context = EVP_MD_CTX_new() orelse return error.OpenSSLAllocationFailed;
    defer EVP_MD_CTX_free(context);
    if (EVP_DigestVerifyInit_ex(context, null, null, null, null, key, null) != 1)
        return error.VerificationInitializationFailed;
    return switch (EVP_DigestVerify(context, signature, signature.len, message.ptr, message.len)) {
        1 => true,
        0 => false,
        else => error.VerificationFailed,
    };
}

test "RFC 8032 Ed25519 empty-message signature" {
    var public_key: PublicKey = undefined;
    var signature: Signature = undefined;
    _ = try std.fmt.hexToBytes(
        &public_key,
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
    const signature_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" ++
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    _ = try std.fmt.hexToBytes(&signature, signature_hex);
    try std.testing.expect(try verify(&public_key, "", &signature));
    try std.testing.expect(!(try verify(&public_key, "changed", &signature)));
}

test "generated key signs and returns a usable public key" {
    var key = try Ed25519.generate();
    defer key.deinit();
    const public_key = try key.publicKey();
    const signature = try key.sign("conventional detached signature");
    try std.testing.expect(try verify(&public_key, "conventional detached signature", &signature));
    try std.testing.expect(!(try verify(&public_key, "other content", &signature)));
}
