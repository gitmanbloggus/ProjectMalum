# Project Malum — Engineering Roadmap

**Project Malum** runs genuine Apple Silicon **macOS 27.2.1 (Golden Gate, `26B131`)** bare-metal at **pure EL1 (`HCR_EL2.VM = 0`)** on **Raspberry Pi 5 (`BCM2712`)** with native **Broadcom VideoCore VII (`V3D 7.1.7`, 16-QPU @ 1.0 GHz)** Metal GPU acceleration.

This roadmap has two tracks:

- **Track A — Reproducible install & first boot.** From a bare clone and Apple's
  stock IPSW to a booted macOS on a blank SD card. This is what the current
  worktree is proving; it is the prerequisite for everything in Track B on a
  fresh card.
- **Track B — Feature milestones.** Desktop, GPU, networking, storage and audio.
  These are reported from the upstream bench (see `docs/EXECUTION-LEDGER.md`
  §2B) and are not re-verified in this worktree.

### How to read status

Status labels are evidence classes, not aspirations:

| Label | Meaning |
|---|---|
| `[CI]` | Verified on the host by `./scripts/check.sh` (no Apple binaries needed) |
| `[QEMU]` | Verified in the QEMU harness with a reproducible command |
| `[HW]` | Verified on the physical Pi 5 with captured serial evidence |
| `[WIP]` | Partially verified; the remaining acceptance test is named |
| `[BLOCKED]` | A specific external/technical gate is documented |
| `[UPSTREAM]` | Documented in `docs/EXECUTION-LEDGER.md`; not re-verified here |

No item is marked done without a named test and its evidence location. Per
`AGENTS.md`, "boots", "verified" and "supported" are scoped to the evidence
class above.

---

## Track A — Reproducible install & first boot

Reference material: `docs/INSTALL-TRACE.md` (the original static trace and its
six open questions), `docs/TAKEOVER-PROGRESS.md` (log of everything verified
since), `docs/MACOS-27-PI5-PORTING-GUIDE.md` (upstream recipe).

### A1. Tooling for a bare checkout `[WIP]`

Close the gaps that stopped the chain at a bare clone.

| Item | Status | Evidence / remaining work |
|---|---|---|
| Flattened DeviceTree parser/serializer (`appledt.py`, `nvram.py`) | `[CI]` | Tracked with `tests/test_appledt.py`; real DT round-trips byte-identically (61,212 B) |
| TrustCache parse/merge + external container CLI | `[CI]` | `malum-xlate/trustcache.py`, `build_trustcache.py`, `tests/test_trustcache.py` |
| Raw APFS container → GPT image | `[CI]` | `malum-xlate/wrap_apfs_gpt.py`, `tests/test_wrap_apfs_gpt.py` |
| Blank-media provisioner | `[CI]` | `malum-bmc/host/pi5_provision_sd.py`, `tests/test_pi5_provision_sd.py` |
| IPSW member extraction → `vma2_raw.img` + DeviceTree | `[CI]` | `malum-xlate/ipsw_unwrap.py` (+ `tests/test_ipsw_unwrap.py`) parses the DER IM4P strictly and decodes LZFSE via `liblzfse`; on the real members it reproduces `vma2_raw.img` (81,674,240 B) and `DeviceTree.vma2macosap.bin` (61,212 B) byte-identically |
| End-to-end "IPSW → boot image" build entry point | `[CI]` | `malum-xlate/build_pi5_boot.py` (+ `tests/test_build_pi5_boot.py`) runs the six stages with explicit argv, validates every input, and can refuse a mismatched IPSW with `--expect-build`; with `--random-seed` two independent builds are byte-identical, otherwise only the 256-byte DeviceTree `random-seed` differs |

**Acceptance:** from a clean clone plus a user-supplied IPSW and `liblzfse`, one
documented command builds a boot image; `--expect-build 26B131` refuses a
mismatched IPSW (unit-tested); and two builds with the same `--random-seed`
are byte-identical (verified locally). Remaining limitation: the TrustCache set
is still passed on the command line rather than derived from the IPSW groups.

### A2. Blank-media provisioning `[WIP]`

GPT layout `p1` EFI 512 MiB, `p2` Base 3 GiB, `p3` OS 160 GiB, `p4` Cryptex
8 GiB, `p5` remainder; APFS containers written to `p2`/`p3`.

- `[HW]` Card provisioned and verified (GPT, EFI contents, APFS slice heads).
- `[HW]` Base container grown 1.72 → 3.00 GiB with `VM` + `Preboot`.
- `[HW]` OS container grown 13.3 → 160 GiB with `VM` / `Preboot` / `Data`, and
  `Data` populated from `/System/Library/Templates/Data`.
- Remaining: bind `Macintosh HD` + `Data` into an APFS volume group
  (`AppleAPFSUserClient` selector 41), make the provisioner idempotent, keep
  dry-run as the default, and refuse non-identified target devices.

**Acceptance:** a second run on a blank card reproduces the same layout and
volume set; the volume group exists and `Data` is a member; a wrong device is
refused before any write.

### A3. Boot to BaseSystem single-user `[HW]`

Pi 5 boots the packed kernel over the SDHCI driver into the BaseSystem APFS
volume and reaches `-sh-3.2#` with the root mounted.

**Acceptance:** serial log shows `mount-complete volume macOS Base System`,
`load_init_program`, and the single-user shell; no panic in the capture.

### A4. OS container root mount `[HW]`

- `[HW]` Root mounts and `libignition` starts when the card is mounted
  writeable (`ravyn_sdhci_rw=1`, `ro=0`): the earlier `I/O error` at
  `apfs_vfsop_mountroot` was APFS needing to replay/write a checkpoint after
  guest read-write mounts, which a read-only mount cannot do.
- Evidence: `BSD root: disk0s3` -> `apfs: mountroot called!` ->
  `disk1s1 mount-complete volume Macintosh HD` (2026-12-14, serial capture).

**Acceptance:** met - OS boot reaches `mount-complete volume Macintosh HD` and
`libignition`.

### A5. Ignition's Preboot mount `[HW]`

The path-dependent `EPERM` was root-caused to the MACF mount check, which
evaluates the sandbox/AppleSystemPolicy `file-mount` rule (op 23).
`malum-xlate/inject_el1_shim.py` makes `_hook_mount_check_mount` return
"allowed" (byte-verified prologue and op-id site).

- `[QEMU]` With the patch, `mount_tmpfs` under `/System/Volumes` succeeds and
  no `System Policy: … deny` line appears.
- `[HW]` OS boot logs `libignition: preboot: mounting preboot: dev = /dev/disk1s3`
  and APFS logs `disk1s3 mount-complete volume Preboot, requested by: launchd
  (pid 1)`; the following failure is the separate volume-group directory item
  (A7).

**Acceptance:** met - ignition mounts Preboot on hardware.

### A6. Cryptex provisioning `[BLOCKED]`

The OS root has no `/usr/lib/libSystem.B.dylib`; it resolves through
`/System/Cryptexes/OS → Preboot/Cryptexes/OS`, so the SystemOS cryptex content
must be installed there.

- `[QEMU]` The sealed `FizzB26B131.arm64eSystemCryptex` mounts read-only **as a
  root device** (`rd=disk1s1`) and reports `mount-complete`.
- `[HW]` `mount_apfs -o ro` (also `rdonly`, `ro,nobrowse`, and with
  `-P`/`-M`) is refused with `EFTYPE` (79) and no `nx_mount` on a **pristine,
  byte-verified** container. `fsck_apfs` reads the same container fine.
- Therefore user-space installation of the real cryptex needs either the
  mountroot path or the real `cryptexd`/`Cryptex1` validation flow.
- Interim `[HW]`: `Preboot/Cryptexes/OS` is populated from BaseSystem's
  `usr/lib` and `System/Library/dyld` (same `26B131` build). This unblocks dyld
  but is not the real cryptex and must not be presented as such.

**Acceptance:** the OS boot loads `libSystem` and completes the cryptex stage
without the BaseSystem fallback, or the fallback is explicitly documented as an
experimental bring-up shim with removal criteria.

### A7. `mount-phase-1`, volume group and Data firmlinks `[WIP]`

Current gate. After mounting Preboot, ignition stops at
`preboot: failed to open preboot group directory: 2` (`ENOENT`) because the OS
container has no APFS volume group: `Macintosh HD` (System) and `Data` are not
bound, so there is no `/System/Volumes/Preboot/<VolumeGroupUUID>` directory.
Upstream's `malum-xlate/apfs_grow.c` implements the bind (`vgadd`, selector 41)
and is built/signed for the next BaseSystem SU session.

Progress: System+Data are bound (`VolGroupUUID = 5BCAC442-...`, confirmed in
`ioreg`) and `<OS Preboot>/5BCAC442-...` exists. Ignition still reported the preboot group directory missing because its config
field `volume group uuid` came from DT `/chosen/boot-uuid`, which was zero
(`--preboot-uuid` now fills it, but that also switches XNU to boot-uuid
rooting, which needs the `IOBSD` IOResources resource that never exists at
IOFindBSDRoot time on this port; the one-time patches now relax the serialized
IOUUIDMatching literal to require only `boot-uuid-media`).
Still to do: verify ignition passes the group directory, then let
`mount-phase-1` mount Data and stitch the firmlinks.

**Acceptance:** boot task `mount-phase-1` exits 0; `/System/Volumes/Data` is
mounted and stitched; no `mount_by_role` failures.

### A8. Graphics bring-up to the installer/desktop `[WIP upstream]`

With A4–A7 passing, continue to `WindowServer` and the Installer/Aqua UI. Track
B work (HDMI, Metal, HID) becomes relevant here.

**Acceptance:** `WindowServer` runs and the Installer or desktop renders on
HDMI, with GPU completion evidence — not a screenshot alone.

### A9. Installer run and first boot of an installed OS

Run the macOS Installer against the provisioned volumes, then boot the installed
system with no BaseSystem dependency.

**Acceptance:** installer completes; the installed system boots to login/desktop
from its own volume set; install log and serial capture archived.

---

## Track B — Feature milestones `[UPSTREAM]`

The following is the upstream bench state as recorded in
`docs/EXECUTION-LEDGER.md` §2B. It is reproduced here for planning continuity;
this worktree has not re-verified it, and it assumes a macOS install already
exists (Track A).

### Reported completed

- **Pure-EL1 `arm64e` → ARMv8.2-A static binary translation** (`malum-xlate`):
  `HCR_EL2.VM = 0`, 4× Cortex-A76 SMP at native speed.
- **Clean-room C++20 BCM2712 kernel driver suite** (`malum-kext`): SDHCI APFS
  root, VideoCore mailbox, 1080p HDMI, `V3D 7.1.7` GPU driver.
- **Aqua desktop** (`WindowServer`, `Finder`, `Dock`, `WallpaperAgent`).
- **V3D 7.1.7 Metal engine** (`malum-metal`): 29 shaders, live 3D/2D/compute.
- **AIR → NIR → V3D compiler** (`malum-air2v3d`): 33/33 SkyLight shaders.
- **Native on-device Apple toolchain**, USB mass storage and FSKit mounts.
- **RP1 USB 3.0 xHCI + HID:** both controllers online, hub enumeration logged
  (`05e3:0608`, class 9, 4 downstream ports — the Pi 5's 2× USB 3.0 + 2× USB 2.0
  ports), and attached devices initialise and are usable on plug-in
  (bench-owner report; downstream classes/stress not yet captured).
- **RP1 Cadence GEM Gigabit Ethernet:** `en0` link/PHY and the hardware-checksum
  data path are verified from the first bring-up (ledger §2B: 920.5 Mbps RX /
  864.9 Mbps TX, 127.8 µs p50 RTT, 0% loss).

### P0 — Interactive desktop & hardware I/O

1. **RP1 USB peripheral coverage** — controllers, hub enumeration and
   plug-in use are already observed; capture per-class evidence (HID input
   driving `WindowServer`, storage, nested hubs) and sustained stress.
2. **Zero-copy HDMI double-buffered VSync scanout** — wire `presentDrawable:`
   to TFU + mailbox page flip at 60 Hz.
3. **Real wall-clock time** — `PCF85063` RTC + NTP once `en0` is online.

### P1 — Runtime shader compilation & UIF textures

4. **On-device runtime `malum-air2v3d`** for arbitrary Metal apps/games
   (`newLibraryWithData:` / `newLibraryWithSource:`), with disk shader cache.
5. **Full mipmap chains and anisotropic filtering** on hardware TMU UIF.

### P2 — Networking, storage, audio

6. **Ethernet activation + Wi-Fi/Bluetooth** — the GbE controller/link is
   already verified (above); wire `IONetworkController` interface-up so
   `configd` acquires a DHCP lease without manual `ifconfig en0 up`, then
   CYW43455 SDIO Wi-Fi/Bluetooth.
7. **BCM2712 PCIe Gen 3 NVMe boot** — `IONVMeFamily` for 800+ MB/s storage.
8. **HDMI audio** via `IOAudioEngine`.

### P3 — Portability beyond Raspberry Pi 5

- Generalize `malum-xlate` + `malum-kext` across ARMv8.2+ SBCs and non-Apple
  ARM64 laptops via board-support manifests.

---

## Immediate next actions

1. **A4:** boot the installed `ravyn_sdhci_rw=1` OS kernel; if root mount still
   fails with `EIO`, capture the failing APFS read under gdb on the QEMU PCIe
   harness instead of guessing.
2. **A5:** once A4 passes, confirm ignition's Preboot mount on hardware.
3. **A1:** add the missing IPSW → `vma2_raw.img` / DeviceTree producer script
   with tests, so the chain no longer depends on ad-hoc commands.
4. **A2:** implement the APFS volume-group bind and make the provisioner
   idempotent with dry-run defaults.
