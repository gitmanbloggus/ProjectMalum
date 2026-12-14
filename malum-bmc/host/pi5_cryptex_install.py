#!/usr/bin/env python3
"""BaseSystem SU: mount the sealed SystemOS cryptex read-only and install its
real content into the OS Preboot volume's Cryptexes/OS.

Usage: python3 malum-bmc/host/pi5_cryptex_install.py <tty> <log> [--copy]

Without --copy it only probes the read-only mount variants and reports.
"""
import errno
import os
import re
import select
import sys
import termios
import time

tty, log_path = sys.argv[1], sys.argv[2]
do_copy = "--copy" in sys.argv[3:]

fd = None
for _ in range(60):
    try:
        fd = os.open(tty, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        break
    except OSError as e:
        if e.errno not in (errno.ENXIO, errno.ENOENT):
            raise
        time.sleep(0.5)
if fd is None:
    raise SystemExit("could not open serial tty")

a = termios.tcgetattr(fd)
a[0] = 0
a[1] = 0
a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
a[3] = 0
a[4] = termios.B115200
a[5] = termios.B115200
termios.tcsetattr(fd, termios.TCSANOW, a)

buf = b""
log = open(log_path, "wb")
MARK = 0
deadline = time.time() + 5400
P = b"-sh-3.2#"


def pump(pat, timeout):
    global buf
    mark = MARK
    end = time.time() + timeout
    while time.time() < end and time.time() < deadline:
        if pat in buf[mark:]:
            return True
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            c = os.read(fd, 65536)
            if c:
                buf += c
                log.write(c)
                log.flush()
    return pat in buf[mark:]


def slow(cmd):
    for ch in cmd:
        os.write(fd, ch.encode())
        time.sleep(0.008)
    time.sleep(0.12)
    os.write(fd, b"\r")
    time.sleep(0.18)


def run(cmd, timeout=300):
    global MARK
    MARK = len(buf)
    print(f"\n[CX] >>> {cmd}", flush=True)
    slow(cmd)
    ok = pump(P, timeout)
    out = buf[MARK:].decode("utf-8", errors="replace")
    print(f"[CX] {out.strip()[-600:]}", flush=True)
    if not ok:
        os.write(fd, b"\x03")
        pump(P, 10)
    return out


try:
    os.write(fd, b"\r")
    time.sleep(0.5)
    print("[CX] waiting for single-user prompt...", flush=True)
    if not pump(P, 600):
        print("[CX] no prompt", flush=True)
        sys.exit(1)
    os.write(fd, b"\x03")
    time.sleep(0.3)
    pump(P, 8)
    run("")
    run("ls /dev/disk*", timeout=180)

    # /Volumes on the BaseSystem root is read-only, so create the mount points
    # inside a small tmpfs instead of on the root filesystem.
    run("umount /Volumes", timeout=60)
    run("mount_tmpfs -s 128m tmpfs /Volumes", timeout=180)
    run("mkdir -p /Volumes/cx", timeout=120)

    cryptex = None
    # Probe RO variants on the 8 GiB Cryptex partition (disk0s4 on the card).
    for cmd in (
        "mount_apfs -o ro /dev/disk0s4 /Volumes/cx",
        "mount_apfs -o rdonly /dev/disk0s4 /Volumes/cx",
        "mount_apfs -o ro,nobrowse /dev/disk0s4 /Volumes/cx",
    ):
        out = run(cmd, timeout=300)
        if "mount-complete" in out:
            cryptex = cmd
            break
        run("umount /Volumes/cx", timeout=60)

    if cryptex is None:
        # Fallback: authenticated variant needs the root hash + ticket. They are
        # staged raw on partition 5 at 0x10000 / 0x20000.
        run("dd if=/dev/rdisk0s5 of=/Volumes/rh.im4p bs=512 skip=128 count=1", timeout=120)
        run("dd if=/dev/rdisk0s5 of=/Volumes/ap.im4m bs=512 skip=256 count=7", timeout=120)
        out = run("mount_apfs -o ro -P /Volumes/rh.im4p -M /Volumes/ap.im4m /dev/disk0s4 /Volumes/cx",
                  timeout=300)
        if "mount-complete" in out:
            cryptex = "authenticated -o ro"

    if cryptex is None:
        print("[CX] cryptex read-only mount failed; stop", flush=True)
        sys.exit(2)
    print(f"[CX] cryptex mounted via: {cryptex}", flush=True)

    run("ls /Volumes/cx", timeout=180)
    run("ls /Volumes/cx/usr/lib/libSystem.B.dylib", timeout=120)
    run("ls /Volumes/cx/System/Library/dyld | head -3", timeout=180)

    # Locate the OS Preboot volume (160 GiB container, role Preboot).
    pb = None
    run("mkdir -p /Volumes/pb", timeout=120)
    for n in (1, 2, 3, 4):
        out = run(f"mount_apfs /dev/disk{n}s3 /Volumes/pb", timeout=240)
        if "volume Preboot" in out and "41943040" in out:
            pb = n
            break
        if "mount-complete" in out:
            run("umount /Volumes/pb", timeout=60)
    if pb is None:
        print("[CX] OS Preboot volume not found; mount table follows", flush=True)
        run("df -h", timeout=180)
        sys.exit(3)
    print(f"[CX] OS Preboot = disk{pb}s3", flush=True)

    if not do_copy:
        print("[CX] probe only (pass --copy to install)", flush=True)
        sys.exit(0)

    run("mkdir -p /Volumes/pb/Cryptexes/OS.new", timeout=180)
    # ditto preserves modes/ownership/xattrs/resource forks; cp -R is the
    # fallback. Either way the guest APFS hands us decmpfs-decoded data.
    run("which ditto", timeout=120)
    out = run("ditto /Volumes/cx /Volumes/pb/Cryptexes/OS.new", timeout=6000)
    if "not found" in out or "ditto:" in out:
        run("cp -R /Volumes/cx/. /Volumes/pb/Cryptexes/OS.new/", timeout=6000)
    run("ls /Volumes/pb/Cryptexes/OS.new", timeout=300)
    run("ls -l /Volumes/pb/Cryptexes/OS.new/usr/lib/libSystem.B.dylib", timeout=300)
    run("df -h", timeout=180)
    run("rm -rf /Volumes/pb/Cryptexes/OS", timeout=1800)
    run("mv /Volumes/pb/Cryptexes/OS.new /Volumes/pb/Cryptexes/OS", timeout=300)
    run("ls -l /Volumes/pb/Cryptexes/OS/usr/lib/libSystem.B.dylib", timeout=180)
    run("ls /Volumes/pb/Cryptexes/OS/System/Library/dyld | head -5", timeout=300)
    print("[CX] done", flush=True)
finally:
    log.close()
    os.close(fd)
