# Security

Solune is under development and the envelope has had no independent security review. Report suspected issues privately to the project maintainer with synthetic reproduction data. Keep passwords, private keys, keyfiles and decrypted vaults out of reports.

The CLI and desktop disable ordinary Linux process dumps before opening vault secrets. The envelope and native record model wipe owned plaintext buffers. Retained unlock factors use dedicated pages and attempt memory locking. Qt, imported key engines, the kernel, and compiler-generated copies can retain plaintext. Keep vault directories under trusted ownership. Exported plaintext can persist in backups and on the underlying storage device.

Clipboard clearing removes a live offer Solune can identify as its own. Apps and history managers can retain copies. A vault lock does not remove keys explicitly added to an external SSH agent. Use agent lifetime and identity removal controls for those keys.

Backups from before credential rotation retain their previous unlock credentials. For a hardware-bound vault, use **Save independent recovery copy** to protect a separate snapshot with another password, keyfile or both. Store the recovery copy separately from its unlock factors. KDBX imports retain the original KDBX and its XML export as encrypted native attachments. Both require care when exported. Physical YubiKey operation has yet to be tested, and FIDO2, PIV and OpenPGP card workflows remain open. [Threat model](THREAT_MODEL.md)
