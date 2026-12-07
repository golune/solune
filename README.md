# Solune

Solune is an experimental local Linux credential manager and cryptographic workspace. The Qt desktop edits encrypted vaults, manages credentials and identities, and provides OpenPGP, OpenSSH and OpenSSL operations. The Zig command line can also seal and verify opaque files. Both use the native .sol envelope with Argon2id, AES-256-GCM-SIV, Threefish-1024 and HMAC-SHA-256.

## Build and test

Use Zig 0.17.1, Qt 6 Widgets, a C++20 compiler, pkg-config and OpenSSL development files. On a native Linux build, the desktop is installed to `zig-out/bin/solune-desktop` and the CLI to `zig-out/bin/solune`. Building with `-Ddesktop=false` builds the CLI without Qt.

```sh
zig build -Doptimize=safe
zig build -Doptimize=safe test test-openssl test-desktop-core test-desktop
python3 tests/cli.py zig-out/bin/solune
zig-out/bin/solune-desktop
```

`zig build -Doptimize=safe test-wayland` exercises the desktop on the active Wayland session. `zig build -Doptimize=safe test-wayland-clipboard` uses a separate Weston and Xvfb session with synthetic selections. Integration checks can also use installed reference tools by setting `SOLUNE_TEST_KEEPASSXC`, `SOLUNE_TEST_KEEPASS_FIXTURES`, `SOLUNE_TEST_OPENPGP`, `SOLUNE_TEST_PGPONY`, and `SOLUNE_TEST_ASKPASS`.

`solune --help` lists the commands. Passwords are exact bytes read from redirected stdin until EOF, including any newline. Pass credentials from a trusted secret source or use keyfile-only authentication with stdin redirected from `/dev/null`. Keep a backup of any required keyfile. These commands demonstrate keyfile-only use with synthetic input.

```sh
solune keyfile example.key
solune seal example.txt example.sol example.key </dev/null
solune verify example.sol example.key </dev/null
solune export example.sol restored.txt example.key </dev/null
```

Export creates a new mode-0600 plaintext file. The CLI password generator seals the generated password directly into a new envelope. Desktop generation can save directly to a credential. The default passphrase generator uses the bundled EFF English list. An alternate list uses one ASCII word per line and must contain at least 2,048 distinct words.

Desktop exchange supports CSV, Solune JSON and KDBX through an installed `keepassxc-cli`. OpenPGP uses GnuPG and SSH uses OpenSSH. Agent actions require an available `SSH_AUTH_SOCK`. Desktop YubiKey unlock requires `ykchalresp` and a preconfigured HMAC-SHA1 slot. A hardware-bound vault and its ordinary encrypted backups need the enrolled hardware factor. See the recovery guidance before enabling it. The application and format have yet to receive independent security review.

[Format](FORMAT.md) · [Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Compatibility](COMPATIBILITY.md) · [Roadmap](ROADMAP.md)
