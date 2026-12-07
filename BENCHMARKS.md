# Benchmarks

Measured on x86-64 Linux with an Intel Core i5-8365U and Zig 0.17.1. Each measured operation launched one process. Elapsed wall time and Linux `wait4` peak RSS include startup and file I/O. Seal includes filesystem synchronization. Verify authenticates and opens the payload, then wipes it without exporting. The synthetic files contain zero bytes and were tested once per build and size. Both builds used 64 MiB Argon2id, three iterations and one lane.

| Build | Payload | Seal time | Seal RSS | Verify time | Verify RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Debug | 64 KiB | 4.369 s | 70,636 KiB | 3.545 s | 70,584 KiB |
| Debug | 1 MiB | 3.957 s | 72,876 KiB | 3.730 s | 71,508 KiB |
| Debug | 16 MiB | 7.163 s | 103,324 KiB | 6.206 s | 86,844 KiB |
| ReleaseSafe | 64 KiB | 0.174 s | 66,496 KiB | 0.173 s | 66,332 KiB |
| ReleaseSafe | 1 MiB | 0.180 s | 68,376 KiB | 0.182 s | 67,312 KiB |
| ReleaseSafe | 16 MiB | 0.444 s | 99,048 KiB | 0.356 s | 82,672 KiB |

The unstripped Debug executable measured 13,766,818 bytes and ReleaseSafe measured 4,490,176 bytes in the original CLI measurements. This table covers opaque payloads. Desktop model results are below.

```sh
zig build -Doptimize=debug --prefix /tmp/solune-debug
zig build -Doptimize=safe --prefix /tmp/solune-safe
python3 tests/benchmark.py /tmp/solune-debug/bin/solune /tmp/solune-safe/bin/solune
```

## Native Wayland toolkit probe

The existing Hyprland session hosted one 640 × 420 window with a text label per trial. Each configuration ran three times in fresh processes with the Wayland backend forced. The table shows medians. Startup is elapsed time until GTK reports the widget mapped or Qt reports the window exposed. These toolkit signals differ. Memory comes from `/proc/<pid>/smaps_rollup` about 500 ms later. PSS apportions shared pages among processes and depends on what else is running.

| Toolkit and renderer | Startup | RSS | PSS |
| --- | ---: | ---: | ---: |
| GTK 3.24.52 default | 99.3 ms | 36,844 KiB | 15,948 KiB |
| GTK 4.24.2 default | 206.1 ms | 142,364 KiB | 77,653 KiB |
| GTK 4.24.2 Cairo | 151.1 ms | 47,904 KiB | 26,604 KiB |
| Qt 6.12.1 Widgets default | 64.7 ms | 49,988 KiB | 13,960 KiB |

The one-label probe excludes compositor memory and does not characterize rendering quality or accessibility.

## Populated Qt desktop

The Wayland integration harness populated one Solune window with synthetic credentials and ran a metadata search, save, reopen, conflict check and lock. Model time covers hydrating the in-memory view and creating the visible catalog. Search time covers one case-insensitive two-word query. These are individual runs with millisecond clock resolution. Memory values after lock include the test process and Qt allocator state. They do not estimate peak unlock memory.

| Zig build | Credentials | Catalog | Search | Post-lock RSS | Post-lock PSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Debug | 1,000 | 104 ms | <1 ms | 76,508 KiB | 32,646 KiB |
| Debug | 10,000 | 257 ms | 6 ms | 93,308 KiB | 49,702 KiB |
| ReleaseSafe | 8 | 29 ms | <1 ms | 66,744 KiB | 25,849 KiB |
| ReleaseSafe | 1,000 | 105 ms | <1 ms | 74,700 KiB | 34,162 KiB |
| ReleaseSafe | 10,000 | 269 ms | 6 ms | 91,544 KiB | 51,275 KiB |

The ReleaseSafe desktop executable in that run was 5,507,976 bytes, excluding dynamically linked Qt and OpenSSL. The separately installed askpass helper was 351,336 bytes. The C++ Qt adapter uses the same optimization flags in both builds.

With 10,000 credentials and a 16 MiB synthetic attachment, a ReleaseSafe run measured 376 ms for the catalog and 8 ms for the query. The loaded process reported 116,024 KiB RSS and 73,847 KiB PSS. After locking it reported 91,616 KiB RSS and 51,122 KiB PSS. These are resident memory snapshots from the integration harness. They exclude the compositor and transient unlock peaks.

```sh
zig build -Doptimize=safe test-wayland -- 10000
SOLUNE_TEST_ATTACHMENT_MIB=16 zig build -Doptimize=safe test-wayland -- 10000
```

### Flat catalog and streamed backups

ReleaseSafe builds before and after the changes were run in alternating order on the same Wayland session. Each test populated a fresh vault with synthetic entries and one 16 MiB attachment. It built the catalog, searched, saved, reopened, saved again, checked a competing write, and locked. The table shows medians of three trials per build and size. Loaded RSS is sampled just after building the catalog. Peak RSS is Linux's process high-water mark and includes saving and the second open vault. The compositor is outside these measurements.

| Credentials | Build | Catalog | Search | Loaded RSS | Peak RSS |
| ---: | --- | ---: | ---: | ---: | ---: |
| 10,000 | Baseline | 321 ms | 8 ms | 119,792 KiB | 211,820 KiB |
| 10,000 | Optimized | 146 ms | 4 ms | 105,548 KiB | 184,476 KiB |
| 100,000 | Baseline | 2,596 ms | 76 ms | 297,424 KiB | 481,792 KiB |
| 100,000 | Optimized | 648 ms | 38 ms | 193,760 KiB | 362,580 KiB |

The optimized desktop executable measured 5,536,856 bytes. The 135 ms heading animation affects only a single label and releases its opacity effect at completion. The measurements cover catalog and vault workflows. Compositor frame pacing and idle CPU were not measured.

```sh
SOLUNE_TEST_ATTACHMENT_MIB=16 zig build -Doptimize=safe test-wayland -- 100000
```
