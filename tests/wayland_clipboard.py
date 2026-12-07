"""Exercise two clipboard owners on an isolated Wayland seat."""
import ctypes
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

program = Path(sys.argv[1]).resolve()
xvfb = os.environ.get("SOLUNE_TEST_XVFB", "Xvfb")
weston_root_value = os.environ.get("SOLUNE_TEST_WESTON_ROOT")
weston_root = Path(weston_root_value).resolve() if weston_root_value else None
weston = str(weston_root / "usr/bin/weston") if weston_root else "weston"
shell = str(weston_root / "usr/lib/weston/kiosk-shell.so") if weston_root else "kiosk"
xserver = None
compositor = None
x_display = None
app = None
with tempfile.TemporaryDirectory(prefix="solune-isolated-wayland-") as runtime:
    try:
        read, write = os.pipe()
        xserver = subprocess.Popen([xvfb, "-displayfd", str(write), "-screen", "0", "1280x800x24",
                                    "-nolisten", "tcp", "-noreset"], pass_fds=(write,))
        os.close(write)
        with selectors.DefaultSelector() as wait:
            wait.register(read, selectors.EVENT_READ)
            if not wait.select(5):
                raise RuntimeError("Xvfb did not start")
        display = os.read(read, 32).decode().strip()
        os.close(read)
        if not display:
            raise RuntimeError("Xvfb could not select a free display")
        environment = dict(os.environ, XDG_RUNTIME_DIR=runtime, DISPLAY=":" + display,
                           WAYLAND_DISPLAY="solune-test", QT_QPA_PLATFORM="wayland")
        environment.pop("DBUS_SESSION_BUS_ADDRESS", None)
        environment["XDG_CONFIG_HOME"] = str(Path(runtime) / "config")
        environment["XDG_DATA_HOME"] = str(Path(runtime) / "data")
        if weston_root:
            environment["LD_LIBRARY_PATH"] = (
                f"{weston_root}/usr/lib:{weston_root}/usr/lib/weston"
            )
            environment["WESTON_MODULE_MAP"] = (
                f"x11-backend.so={weston_root}/usr/lib/libweston-15/x11-backend.so"
            )
            environment["WESTON_DATA_DIR"] = str(weston_root / "usr/share/weston")
        log = Path(runtime) / "weston.log"
        compositor = subprocess.Popen([weston, "--backend=x11", f"--shell={shell}",
                                       "--socket=solune-test", "--renderer=pixman", "--width=1280",
                                       "--height=800", "--no-config", f"--log={log}"], env=environment)
        for _ in range(100):
            if (Path(runtime) / "solune-test").exists():
                break
            if compositor.poll() is not None:
                raise RuntimeError(log.read_text())
            time.sleep(.05)
        x11 = ctypes.CDLL("libX11.so.6")
        xtst = ctypes.CDLL("libXtst.so.6")
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XFlush.argtypes = [ctypes.c_void_p]
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
        xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                            ctypes.c_int, ctypes.c_ulong]
        xtst.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                            ctypes.c_int, ctypes.c_ulong]
        x_display = x11.XOpenDisplay(environment["DISPLAY"].encode())
        if not x_display:
            raise RuntimeError("Could not connect to isolated X server for input")
        app = subprocess.Popen([program, "--wayland-clipboard-test"], env=environment,
                               stdout=subprocess.PIPE, bufsize=0)
        start = time.monotonic()
        with selectors.DefaultSelector() as wait:
            wait.register(app.stdout, selectors.EVENT_READ)
            while time.monotonic() - start < 40:
                if not wait.select(1):
                    if app.poll() is not None:
                        break
                    continue
                line = app.stdout.readline()
                if not line:
                    break
                print(line.decode().strip(), flush=True)
                if line.strip() in {b"wayland-main-ready", b"wayland-main-second-ready",
                                    b"wayland-other-ready"}:
                    xtst.XTestFakeMotionEvent(x_display, 0, 640, 400, 0)
                    xtst.XTestFakeButtonEvent(x_display, 1, 1, 0)
                    xtst.XTestFakeButtonEvent(x_display, 1, 0, 0)
                    x11.XFlush(x_display)
        if app.wait(timeout=2) != 0:
            raise RuntimeError("Isolated Wayland clipboard probe failed")
    finally:
        if x_display:
            x11.XCloseDisplay(x_display)
        for child in (app, compositor, xserver):
            if child and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
