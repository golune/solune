"""Run Linux envelope benchmarks with sparse synthetic payloads and a fake password."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def measure(binary, args):
    with password.open("rb") as stdin:
        start = time.perf_counter()
        process = subprocess.Popen([binary, *args], stdin=stdin)
        _, status, usage = os.wait4(process.pid, 0)
        elapsed = time.perf_counter() - start
    process.returncode = os.waitstatus_to_exitcode(status)
    if process.returncode:
        raise RuntimeError(f"{args[0]} exited with {process.returncode}")
    return elapsed, usage.ru_maxrss


with tempfile.TemporaryDirectory(prefix="solune-benchmark-") as temporary:
    root = Path(temporary)
    password = root / "password"
    password.write_bytes(b"synthetic benchmark password")
    for name in sys.argv[1:]:
        binary = Path(name).resolve()
        print(binary, binary.stat().st_size, "bytes", flush=True)
        for size in (64 * 1024, 1024 * 1024, 16 * 1024 * 1024):
            source = root / "input"
            with source.open("wb") as stream:
                stream.truncate(size)
            vault = root / "sample.sol"
            for args in (["seal", source, vault], ["verify", vault]):
                seconds, kib = measure(binary, args)
                print(size, args[0], f"{seconds:.3f} s", f"{kib} KiB", flush=True)
            vault.unlink()
