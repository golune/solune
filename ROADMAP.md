# Roadmap

1. Review the native cascade, payload parser and process boundaries independently. Extend fuzzing, forced power-loss testing and filesystem race coverage.
2. Extend KeePass coverage for historical attachments and ambiguous attachment paths. Verify imported custom icons, history and keyfile combinations against a larger external fixture matrix.
3. Validate native hardware unlock, recovery credentials and separate hardware-backed private-key references with real devices. Add dedicated FIDO2, PIV, and OpenPGP card workflows.
4. Add compatible standardized PQ OpenPGP algorithms when an evaluated engine supports them. Extend SSH CA serial and revocation management.
5. Exercise Wayland and X11 clipboard ownership with real clipboard managers. Validate fractional scaling and assistive technology alongside keyboard-driven workflow tests.
6. Measure sustained large-vault editing, crypto throughput and attachment-heavy imports. Profile and reduce toolkit copies of vault metadata, and improve unlock and operation cancellation.
