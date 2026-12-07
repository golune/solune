"""Integration tests for the Linux Solune executable with synthetic secrets."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
password = b"sample binary password\x00\n"


def run(*args, secret=password, expected=None):
    result = subprocess.run(
        [binary, *args], input=secret, capture_output=True, check=False, timeout=30
    )
    if expected is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0, args
        assert expected in result.stderr, result.stderr


def check_mode(path):
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


with tempfile.TemporaryDirectory(prefix="solune-cli-") as temporary:
    root = Path(temporary)
    source = root / "input"
    source.write_bytes(bytes(range(256)) * 3)
    key = root / "key"
    vault = root / "vault.sol"
    duplicate = root / "duplicate.sol"
    output = root / "export"
    run("keyfile", key)
    check_mode(key)
    assert key.stat().st_size == 32
    run("seal", source, vault, key)
    run("seal", source, duplicate, key)
    check_mode(vault)
    snapshot = vault.read_bytes()
    assert snapshot != duplicate.read_bytes()
    run("seal", source, vault, key, expected=b"PathAlreadyExists")
    assert snapshot == vault.read_bytes()
    run("verify", vault, key)
    run("verify", vault, key, secret=b"wrong", expected=b"AuthenticationFailed")
    run("export", vault, output, expected=b"AuthenticationFailed")
    assert not output.exists()
    run("export", vault, output, key)
    check_mode(output)
    assert source.read_bytes() == output.read_bytes()
    link = root / "link"
    link.symlink_to(vault)
    run("verify", link, key, expected=b"SymlinkInput")
    run("seal", source, link, key, expected=b"PathAlreadyExists")
    assert link.is_symlink() and vault.read_bytes() == snapshot
    fifo = root / "fifo"
    os.mkfifo(fifo)
    run("seal", fifo, root / "ignored", expected=b"InputNotRegular")
    contested = root / "contested.sol"

    def publish(candidate):
        return subprocess.run(
            [binary, "seal", candidate, contested],
            input=password,
            capture_output=True,
            check=False,
            timeout=30,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(publish, (source, key)))
    assert sum(result.returncode == 0 for result in results) == 1
    assert any(b"PathAlreadyExists" in result.stderr for result in results)
    raced_output = root / "contested-export"
    run("export", contested, raced_output)
    winning_input = source if results[0].returncode == 0 else key
    assert raced_output.read_bytes() == winning_input.read_bytes()

    run("seal", source, root / "key-only.sol", key, secret=b"")
    run("verify", root / "key-only.sol", key, secret=b"")
    run("password", "41", root / "password.sol", "abcde", "ac")
    run("export", root / "password.sol", root / "generated")
    generated = (root / "generated").read_bytes()
    assert len(generated) == 41 and set(generated) <= set(b"bde")
print("Solune CLI integration checks passed.")
