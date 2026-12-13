# Install-chain trace (read-only)

Question: starting from a bare clone, what are the exact steps/inputs to build a Pi 5
boot image and prepare its macOS root volume — and where does the chain break?

Scope: static analysis only. No downloads, no builds, no disk writes.
Date: 2026-12-13. Tree inspected: `main` at clone time (working tree clean).

## 0. What already verifies without Apple files

- `./scripts/check.sh` — repo hygiene/audit, `git diff --check`, ruff, clang-format,
  `python3 -m unittest discover -s tests -v`, freestanding EL2 gcc build,
  `malum-kext` clang++ `--synthetic-kpi --compile-only`, optional `malum-air2v3d` CTest.
- This is what the reported “18 tests + 8 stages pass” covers. It does not produce
  any bootable artifact and does not touch Apple binaries.

## 1. User-supplied Apple inputs (nothing in repo)

- IPSW: `UniversalMac_27.2.1_26B131_Restore.ipsw`
  - `malum-xlate/probe_macos27_ipsw.py:8` (`URL = ...`)
  - `malum-xlate/fetch_macos27_rootfs.py:36-43` (`IPSW_URL = ...`)
- `probe_macos27_ipsw.py:67-79` range-extracts: `BuildManifest.plist`,
  `Restore.plist`, `SystemVersion.plist`, 4 `DeviceTree.*.im4p`, 4 kernelcaches
  (`vma2`, `mac13g`, `mac17p`, `mac18g`) into
  `build/downloads/macos27-27.2.1-26B131/` (`MALUM_DOWNLOADS_DIR`).
- `fetch_macos27_rootfs.py:45-64` groups: `trustcaches`, `basesystem`, `appos`,
  `systemos`, `os` (`Firmware/022-22150-178...`, `141-12228-174.dmg.aea`,
  `141-12293-176.dmg.aea`, `141-12233-179.dmg`, plus `.trustcache` files).
- AEA decryption (`fetch_macos27_rootfs.py:175-297`) needs `MALUM_LZFSE_SO`
  (default `build/lzfse/liblzfse.so`, not vendored) and the `cryptography` package.
- `malum-xlate/dmg_to_raw.py` converts UDIF `.dmg` → raw GPT/APFS (also needs liblzfse).

## 2. Hard blocker: `appledt` + `nvram` are external (`MALUM_PROBES_DIR`)

These three scripts cannot run from a bare clone — imports fail before any work:

- `malum-xlate/malum_pack.py:18-20`
- `malum-xlate/boot_vma2_qemu.py:7-10`
- `malum-xlate/boot_vma2_pcie.py:8-10`

Each does `sys.path.insert(0, os.environ["MALUM_PROBES_DIR"])` then
`from appledt import DeviceTree[, Property]` / `from nvram import ...`.
Repo-wide search finds no `appledt.py`, no `nvram.py`, and no file defining
`DeviceTree` / `NVRAMBootSpec` / `empty_bank` outside those import lines.
Consequence: **no pack, no QEMU/PCIe boot harness runs until upstream publishes
the exact `MALUM_PROBES_DIR` contents.**

## 3. Undocumented intermediate: `build/work/vma2_raw.img`

- `malum-xlate/malum_xlate.py:115-116`:
  `--in` default `build/work/vma2_raw.img` → `--out` default `build/work/vma2_arm64.img`
  (`MALUM_WORK_DIR`).
- `malum-xlate/malum_audit.py:11` instead reads a Mach-O directly:
  `MALUM_KC_MACHO` default
  `build/downloads/.../kernelcache.release.vma2.macho`.
- No script in the repo was found that produces `vma2_raw.img` from
  `kernelcache.release.vma2` (`.macho`/`.im4p`). This is an open upstream question.

## 4. Translate → shim → kext (real kernelcache required; CI uses stubs)

A. `python3 malum-xlate/malum_xlate.py [--in build/work/vma2_raw.img]`
   `[--out build/work/vma2_arm64.img]` — static arm64e→ARMv8.2-A rewrite
   (`[MALUM_WORK_DIR]`).

B. `python3 malum-kext/gen_vma2_kpi.py --kc build/work/vma2_arm64.img --out-dir <build>`
   (`[MALUM_KC_REF]`) → `vma2_kpi_addrs.ld` + `vma2_kpi_slots.hpp`.
   `--synthetic` emits stub addresses for CI only and must not deploy.

C. `python3 malum-xlate/inject_el1_shim.py [--kc-in build/work/vma2_arm64.img]`
   `[--kc-out build/work/vma2_arm64_e.img] [--work-dir DIR] [--reinject]`
   — compiles `malum_el1_shim.c` with `aarch64-linux-gnu-gcc`, asserts exact hook
   bytes, installs shim + GICv2 trampolines + one-time boot patches
   (`inject_el1_shim.py:206-281`).

D. Real kext build (drop CI-only `--synthetic-kpi --compile-only`):
   `python3 malum-kext/build_malum_kext.py --kc-ref <vma2_arm64.img>`
   `--kc-in/--kc-out <vma2_arm64_e.img> --build-dir DIR`
   (`[MALUM_KC_REF] [MALUM_KC_IN] [MALUM_BUILD_DIR]`)
   — `clang++ --target=aarch64-none-elf -std=c++20 -Werror` × 11 sources,
   links RX `@0xfffffe0008d88000` / RW `@0xfffffe000ad1e000`, hooks `bsd_init` BL
   (`build_malum_kext.py:52-227`).

## 5. Pack `kernel_2712.img` (Pi 5 boot image)

- `python3 malum-xlate/malum_pack.py [--out build/work/kernel_2712_macos27.img]`
  `[--trustcache F | --trustcaches F,F,...] [--extra-bins MACHO,...]`
  `[--extra-cdhashes HEX,...] [--root-dev disk0s3] [--extra-args ...]`
  `[--with-ramdisk] [--mem-gb 3|7] [--deploy-tftp]` (`[MALUM_WORK_DIR]`,
  `[MALUM_DOWNLOADS_DIR]`, `[MALUM_TFTP_DIR]`).
- Defaults (`malum_pack.py:23-43`): `DT_IN =
  build/downloads/.../DeviceTree.vma2macosap.bin`, `KC_IMG = WORK/vma2_arm64_e.img`,
  `TC_IMG = WORK/ramdisk.trustcache.ext`, `RD_IMG = WORK/ramdisk_gpt.raw`.
- Builds `vma2_el2_pi5.bin`, patched DT, 4 KiB `boot_args`, ARM64 stage-1 loader.
- SD firmware template: `malum-xlate/config.pi5.txt` (`kernel=kernel_2712.img`).
- Blocked on: Apple DT + translated/injected kernel + TrustCache set + §2 helpers.
- Legacy Big-Sur-era packer (different XNU layout, not the macOS-27 path):
  `malum-bmc/host/pack_pi5_netboot_xnu.py --kernel <Mach-O> --out-dir <tftp> [...]`.

## 6. SD preparation — no general installer exists

`malum-bmc/host/pi5_flash_apfs_to_sd.py` is bench-specific, not reusable as-is:

- CLI: `--verify-report <json> --image <apfs-root-desktop.raw> --sparse-writer-bin <ELF>`.
- Hardcodes `PI5_HOST=192.168.77.2`, control `:2324`, data `:2326`, 1 MiB chunks.
- Safety gate demands an unrelated Nintendo-3DS backup report
  (`verified`, `missing_count==0`, `mismatch_count==0`, `pi5_file_count>=1000`).
- Performs `BLKZEROOUT` of `/dev/mmcblk0`, streams non-zero chunks, verifies only
  sampled slices. Destructive by design.
- No script creates the documented 256 GB multi-partition layout
  (EFI + Base + OS + Cryptex + Data) on a blank card. QEMU/PCIe harnesses boot
  RAMDisk/virtio images and do not prepare physical SD media.

## 7. Bench-only patchers (need maintainer's private images)

- `malum-xlate/patch_boot12_tc.py` — mutates `build/tftp/kernel_2712.boot10.bak`
  → `kernel_2712.boot12.img` + `kernel_2712.basesys12.img` (TrustCache CDHash swap).
- `malum-xlate/patch_boot26_full.py` — mutates `build/tftp/kernel_2712.boot12.img`
  → `kernel_2712.boot32.img` (EL1 shim re-inject + `AppleVPKeyStore`/`XART` patches).
- Not part of a clean build; included for completeness only.

## 8. Metal bundle side chain (feeds hashes back into pack)

- `malum-metal/build_metal_bundle.py` — needs Apple-target clang + `.tbd` SDK files
  (`libSystem/libobjc/Foundation/IOKit/IOSurface/Metal`), writes
  `/tmp/macos27_metal`, converts arm64 chained-fixups → arm64e USERLAND24,
  re-hashes code pages.
- Resulting binary's CDHashes must be supplied to `malum_pack.py` via
  `--extra-bins` / `--extra-cdhashes`.
- `malum-air2v3d/` needs `MESA_SRC_DIR` / `MESA_BUILD_DIR` (Mesa not vendored).

## 9. Environment variables honored

`MALUM_WORK_DIR`, `MALUM_DOWNLOADS_DIR`, `MALUM_KC_REF`, `MALUM_KC_IN`,
`MALUM_TFTP_DIR`, `MALUM_ROOTFS_DIR`, `MALUM_LZFSE_SO`, `MALUM_PROBES_DIR`,
`MALUM_BUILD_DIR`, `MESA_SRC_DIR`, `MESA_BUILD_DIR`, `MALUM_DIFF_BASE`.

## 10. Six questions that unblock a reproducible install

1. Where do `appledt.py` + `nvram.py` live (exact `MALUM_PROBES_DIR` contents)?
2. Exact command producing `build/work/vma2_raw.img` from `kernelcache.release.vma2`?
3. Exact `DeviceTree.vma2macosap.bin` extraction (IM4P unwrap → raw DT) command?
4. Exact TrustCache file set + merge command for the reported desktop boot?
5. Exact blank-256 GB-SD partitioning/format commands (EFI/Base/OS/Cryptex/Data)?
6. Minimal UART/serial boot-log capture procedure for a failed Pi boot?

## Bottom line

From a bare clone the chain stops at **§2** (`appledt`/`nvram` missing), then hits
**§3** (`vma2_raw.img` producer unknown), and even a successful kernel build would
stall at **§6** (no blank-SD installer). The 256 GB card should stay untouched
until upstream answers Q1–Q6 — or we reconstruct those three missing pieces
ourselves from first principles.
