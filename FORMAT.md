# Solune experimental envelope, version 1

This specification covers the encrypted envelope and desktop credential payload. The command line can also seal an opaque file as the payload. All envelope integers are unsigned little-endian. There is no compression or padding.

| Offset | Bytes | Value |
| ---: | ---: | --- |
| 0 | 8 | Hex 53 4f 4c 55 4e 45 0d 0a |
| 8 | 2 | Version 1 |
| 10 | 2 | Suite 1 |
| 12 | 4 | Argon2 memory in KiB |
| 16 | 4 | Argon2 iterations |
| 20 | 4 | Argon2 lanes |
| 24 | 8 | Payload length |
| 32 | 32 | Argon2 salt |
| 64 | 12 | AES nonce |
| 76 | 16 | Threefish counter prefix |
| 92 | 16 | Threefish tweak |
| 108 | payload length + 16 | Wrapped AES ciphertext and its tag |
| 124 + payload length | 32 | HMAC-SHA-256 |

Suite 1 accepts 19,456–262,144 KiB, 2–8 iterations, 1–8 lanes, at most 64 MiB of payload, 4 KiB of password bytes and 16 MiB of keyfile bytes. Empty passwords are accepted only with a nonempty keyfile. The KDF receives exact password bytes and the header salt. For a keyfile, set the Argon2 secret to SHA-512 of its entire contents. With no keyfile the secret length is zero. Argon2id v1.3 has no associated data and yields 64 bytes. Use this pseudorandom output directly as the HKDF-SHA-512 PRK. HKDF-Expand uses the following exact ASCII labels, without trailing NUL.

| Label | Output bytes |
| --- | ---: |
| solune/v1/suite1/aes-256-gcm-siv | 32 |
| solune/v1/suite1/threefish-1024-ctr | 128 |
| solune/v1/suite1/hmac-sha256 | 32 |

Generate all 76 bytes at offsets 32–107 afresh with the OS CSPRNG on every encryption, including rewrites and retries. First apply AES-256-GCM-SIV (RFC 8452) with the header as associated data. Append its 16-byte tag. Wrap both ciphertext and tag with Threefish-1024 in counter mode. For block index i starting at zero, encrypt the 128-byte block prefix[16] || LE64(i) || zero[104] with the fixed header tweak for this envelope and XOR the relevant bytes of the keystream. Finally compute HMAC-SHA-256 over the header and wrapped bytes.

The reader checks magic, version, suite, policy bounds and exact total length before allocating KDF workspace. Verify the outer MAC in constant time before undoing Threefish. Complete AES authentication before returning plaintext. Unknown versions or suites fail closed. A migration must authenticate and open the original envelope, then reseal with fresh randomness under a supported destination suite.

# Construction rationale

Both independently derived keys are under the same Argon2 root. Under the usual key separation and primitive assumptions, recovering one encryption key still leaves the other encryption layer to defeat. Wrapping the AES tag keeps it inside the Threefish confidentiality boundary. The outer encrypt-then-MAC validates public parameters and prevents exposing the Threefish counter layer as a decryption oracle. AES-GCM-SIV provides an inner integrity check and nonce misuse resistance. Threefish counter mode requires distinct counter inputs for any repeated key and tweak. Independent random salts and prefixes make reuse unlikely with a functioning OS CSPRNG. Counting from zero under the size limit rules out wraparound. This composition has no independent security audit. KDF output expansion provides key width and domain separation. Effective security is bounded by credential entropy and by the primitives.

The MAC detects mutation, truncation, trailing data and substitution of individual regions. A complete authentic file can still be replayed or swapped with another valid file using the same credentials. An external trusted state would be required to detect arbitrary rollback. File length, KDF parameters, versions and filesystem metadata remain visible.

[Threefish specification and vectors](https://www.schneier.com/academic/skein/threefish/) · [AES-GCM-SIV](https://www.rfc-editor.org/rfc/rfc8452) · [Argon2](https://www.rfc-editor.org/rfc/rfc9106) · [HKDF](https://www.rfc-editor.org/rfc/rfc5869)

## Hardware envelope version 2

Version 2 extends suite 1 for YubiKey HMAC-SHA1 challenge-response. Bytes 0–107 keep their meaning from version 1, with the version integer set to 2. The header adds 36 bytes and the wrapped body begins at offset 144.

| Offset | Bytes | Value |
| ---: | ---: | --- |
| 108 | 32 | Random public hardware challenge |
| 140 | 1 | Factor mask. Bit 0 requires a password and bit 1 requires a keyfile. A token is always required. |
| 141 | 1 | YubiKey HMAC slot number, 1 or 2 |
| 142 | 2 | Reserved zero bytes |

Generate the public challenge at hardware enrollment and again on hardware credential rotation. Retain it across routine saves and backups. Request the raw 20-byte response to those exact challenge bytes from the enrolled YubiKey slot. The response is a secret equivalent to that factor for this vault. Apply the Argon2id parameters in the header with the password as before. Set the Argon2 secret to SHA-512 of the concatenation of the exact ASCII text `solune/v2/yubikey-hmac-secret`, the bytes at header offsets 108–141, the raw token response, and SHA-512 of the keyfile contents when the keyfile bit is set. The Argon2 secret contains a fixed-width encoding for each present factor.

Use the version 1 HKDF labels with `/v1/` replaced by `/v2/`. Generate the salt, AES nonce, Threefish counter prefix and tweak afresh at offsets 32–107. AES associated data and the outer HMAC cover all 144 header bytes. The hardware response is never stored in the envelope. Existing v1 vaults are used as before.

Hardware enrollment requires a properly configured YubiKey HMAC-SHA1 slot. Touch or device-user-presence policy is configured on the device. Anyone who acquires the response can reuse that response for this vault. The format cannot discover a recovery secret if the token fails. A backup encrypted with the same token has the same hardware dependency.

## Authenticated desktop payload

The payload starts with the ASCII bytes `SOLREC`, a version byte and a reserved zero byte. Current writers use version 4. The reader also accepts version 1, which contains entries, version 2, which adds attachments, and version 3, which adds revisions. Payload versions are independent of envelope versions. An authenticated payload with an unknown marker or version is rejected by the desktop reader.

The marker is followed by a little-endian u32 entry count and u64 next identifier. Entry identifiers increase strictly, are greater than zero and are smaller than 2⁶³−1. The next identifier is strictly greater than every existing identifier, including when the highest entry was deleted. The maximum entry count is 100,000. Each entry then contains these packed fields.

| Field | Encoding |
| --- | --- |
| Identifier | u64 |
| Credential type | u8, in the order given below |
| Status | u8, 0 active, 1 archived, 2 recycled |
| Favorite | u8, 0 or 1 |
| Reserved | u8, zero |
| Created, modified, accessed, expiration | Four i64 Unix timestamps in seconds. An expiration of zero means none. |
| Text values | Nine independent fields. Each starts with a u32 byte length followed by UTF-8 bytes. |

Credential type numbers 0–15 mean website, email, SSH, OpenPGP, signing, TOTP, HOTP, API key, access token, recovery codes, secure note, certificate, symmetric key, Wi-Fi, database and custom. The nine text fields in order are title, account, target, public data, folder, tags, secret, auxiliary and notes. Their interpretation depends on type. Secret, auxiliary and notes are excluded from metadata search. A field is limited to 256 KiB and cannot contain a NUL byte. Folder paths use slash-separated nonempty segments with depth at most 16 and total length at most 1,024 bytes.

Version 2 and later add a u32 attachment count after the entries. Each consists of an existing u64 owner identifier, a u32 name length, a u32 data length, the UTF-8 name and the raw data. There may be at most 8,192 attachments. Names are bounded to 1,024 bytes and cannot contain path separators, NUL, CR or LF. Each attachment is limited to 32 MiB.

Version 3 adds a u32 revision count after the attachments. Each revision uses the entry encoding above with the identifier of the existing item it describes. Revisions are recorded in append order. A vault can hold at most 100,000 revisions and ten per credential. Desktop restoration retains attachments on the current entry. HOTP counters are advanced without recording a history revision and the desktop rejects restoration to or from a HOTP revision.

Version 4 adds a u32 custom-field count after the revisions. Each field consists of an existing u64 owner identifier, one u8 sensitivity flag with value 0 or 1, a u32 name length, a u32 value length, the UTF-8 name and the UTF-8 value. A name is at most 1,024 bytes and the value is at most 256 KiB. Sensitive values are concealed by default. Neither their names nor their values are indexed in ordinary search. Custom fields and attachments are associated with the current record independently of its revisions.

The entire payload remains subject to the 64 MiB envelope limit. Unknown flags, unsupported field encoding, invalid references, truncation and trailing bytes cause the desktop reader to reject the payload.
