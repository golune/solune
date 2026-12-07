# Cryptography

The experimental envelope uses Argon2id, HKDF expansion, AES-256-GCM-SIV, Threefish-1024 CTR and encrypt-then-HMAC. See the format for byte ordering, domain labels, authentication order, collision assumptions and replay limitations. [Envelope format](FORMAT.md)

The standard library supplies Argon2id, AES-256-GCM-SIV, SHA-512, HKDF and HMAC. Threefish uses explicit little-endian words, wrapping addition and fixed rotations. Zig tests cover zero and nonzero Threefish blocks, an RFC 8452 AES-256-GCM-SIV vector, and a complete composite-factor envelope generated independently using OpenSSL and the local Threefish C implementation. That fixture tests agreement on KDF inputs, key derivation, field encoding, mode composition and tags. The C writer is test-only and uses fixed randomness for reproducibility.

The desktop can generate message-length pad material from the OS CSPRNG and store it as an encrypted attachment. Information-theoretic one-time pad security requires truly uniform independent key material, secure independent distribution, and strictly single use for every byte. Solune does not track consumption. An OTP authenticator is a separate feature that derives short codes for authentication. Pseudorandom expansion of a smaller seed provides computational security.

Hardware envelopes add the YubiKey's HMAC-SHA1 response as an Argon2 secret contribution, optionally with a password and keyfile. The response is a reusable secret for the enrolled challenge and stays in the session's factor memory. Cryptographic checks use an independently generated OpenSSL fixture and synthetic responses. Physical YubiKey enrollment has not been verified.

The optional conventional signature module uses OpenSSL EVP for Ed25519. Its tests include the RFC 8032 empty-message signature and rejection of a modified message. Verification establishes validity under the supplied public key. Identity trust remains a separate judgment. [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)
